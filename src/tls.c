// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "tls.h"
#include "ca.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/error.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#define MH_CRED_FILE_MAX (16u * 1024u * 1024u)

static int rng_callback(void *ctx, unsigned char *out, size_t len)
{
    (void)ctx;
    return psa_generate_random(out, len) == PSA_SUCCESS ? 0 : -1;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    mh_sock s = *(mh_sock *)ctx;
    int r = mh_sock_send(s, buf, len);

    if (r < 0)
        return mh_is_wouldblock(mh_last_error()) ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    return r;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    mh_sock s = *(mh_sock *)ctx;
    int r = mh_sock_recv(s, buf, len);

    if (r < 0)
        return mh_is_wouldblock(mh_last_error()) ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    return r;
}

// Inner TLS BIO when tunneling through an https:// proxy; WANT_READ/WANT_WRITE propagate straight out to handshake()/mh_conn_*
static int bio_proxy_send(void *ctx, const unsigned char *buf, size_t len)
{
    mh_conn *c = ctx;
    int ret = mbedtls_ssl_write(&c->proxy_tls.ssl, buf, len);

    if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
        return ret;

    if (ret < 0)
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;

    return ret;
}

static int bio_proxy_recv(void *ctx, unsigned char *buf, size_t len)
{
    mh_conn *c = ctx;

    for (;;)
    {
        int ret = mbedtls_ssl_read(&c->proxy_tls.ssl, buf, len);

        if (ret > 0)
            return ret;

        if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || ret == MBEDTLS_ERR_SSL_CONN_EOF)
            return 0;

        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
            return ret;

        if (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
            continue;

        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
}

mhttp_error mh_tls_fail(mh_conn *c, mhttp_error code, int ret, const char *what)
{
    char text[128];
    mbedtls_strerror(ret, text, sizeof text);
    return mh_fail(c->res, code, "%s: %s (-0x%04X)", what, text, (unsigned)(-ret));
}

static mhttp_error cert_verify_fail(mh_conn *c, mh_tls_ctx *ctx)
{
    char info[256];
    size_t n;
    uint32_t flags = mbedtls_ssl_get_verify_result(&ctx->ssl);

    mbedtls_x509_crt_verify_info(info, sizeof info, "", flags);

    n = strlen(info);
    while (n && (info[n - 1] == '\n' || info[n - 1] == ' ')) info[--n] = 0;

    return mh_fail(c->res, MHTTP_ERR_TLS, "certificate verification failed: %s", info);
}

static int buf_contains_pem(const uint8_t *buf, size_t len)
{
    static const char marker[] = "-----BEGIN ";
    size_t mlen = sizeof marker - 1;

    if (len < mlen)
        return 0;

    for (size_t i = 0; i <= len - mlen; i++)
    {
        if (buf[i] == '-' && memcmp(buf + i, marker, mlen) == 0)
            return 1;
    }

    return 0;
}

static mhttp_error read_cred_file(mh_conn *c, const char *path, uint8_t **out_buf, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf = NULL;
    size_t len = 0, cap = 4096;

    if (!f)
        return mh_fail(c->res, MHTTP_ERR_IO, "cannot open %s", path);

    buf = malloc(cap);
    if (!buf)
    {
        fclose(f);
        return mh_fail(c->res, MHTTP_ERR_NOMEM, "out of memory");
    }

    for (;;)
    {
        size_t space = cap - len - 1;
        size_t n;

        if (space == 0)
        {
            uint8_t *grown;
            if (cap >= MH_CRED_FILE_MAX)
            {
                free(buf);
                fclose(f);
                return mh_fail(c->res, MHTTP_ERR_IO, "credential file too large: %s", path);
            }
            cap *= 2;
            if (cap > MH_CRED_FILE_MAX + 1)
                cap = MH_CRED_FILE_MAX + 1;
            grown = realloc(buf, cap);
            if (!grown)
            {
                free(buf);
                fclose(f);
                return mh_fail(c->res, MHTTP_ERR_NOMEM, "out of memory");
            }
            buf = grown;
            space = cap - len - 1;
        }

        n = fread(buf + len, 1, space, f);
        len += n;
        if (n < space)
        {
            if (ferror(f))
            {
                free(buf);
                fclose(f);
                return mh_fail(c->res, MHTTP_ERR_IO, "failed reading %s", path);
            }
            break;
        }
    }

    fclose(f);
    buf[len] = 0;
    *out_buf = buf;
    // Mbed TLS expects buflen to include the trailing NUL for PEM, but exact byte length for DER
    *out_len = buf_contains_pem(buf, len) ? (len + 1) : len;
    return MHTTP_OK;
}

static mhttp_error normalize_pem_or_der(mh_conn *c, const void *src, size_t src_len, const uint8_t **out_buf, size_t *out_len, uint8_t **owned)
{
    const uint8_t *p = (const uint8_t *)src;

    *owned = NULL;
    if (src_len == 0)
    {
        *out_buf = p;
        *out_len = strlen((const char *)src) + 1;
        return MHTTP_OK;
    }

    if (p[src_len - 1] != 0 && buf_contains_pem(p, src_len))
    {
        uint8_t *copy = malloc(src_len + 1);
        if (!copy)
            return mh_fail(c->res, MHTTP_ERR_NOMEM, "out of memory");
        memcpy(copy, p, src_len);
        copy[src_len] = 0;
        *owned = copy;
        *out_buf = copy;
        *out_len = src_len + 1;
        return MHTTP_OK;
    }

    *out_buf = p;
    *out_len = src_len;
    return MHTTP_OK;
}

static mhttp_error load_client_credentials(mh_conn *c, mh_tls_ctx *ctx)
{
    const mhttp_request *req = c->req;
    uint8_t *cert_owned = NULL, *key_owned = NULL;
    const uint8_t *cert_buf = NULL, *key_buf = NULL;
    size_t cert_len = 0, key_len = 0;
    mhttp_error e;
    int ret;

    if (req->client_cert_path)
    {
        e = read_cred_file(c, req->client_cert_path, &cert_owned, &cert_len);
        if (e)
            return e;
        cert_buf = cert_owned;
    }
    else
    {
        e = normalize_pem_or_der(c, req->client_cert_pem, req->client_cert_pem_len, &cert_buf, &cert_len, &cert_owned);
        if (e)
            return e;
    }

    ret = mbedtls_x509_crt_parse(&ctx->client_cert, cert_buf, cert_len);
    free(cert_owned);
    if (ret != 0)
        return mh_tls_fail(c, MHTTP_ERR_TLS, ret, "load client certificate");

    if (req->client_key_path)
    {
        e = read_cred_file(c, req->client_key_path, &key_owned, &key_len);
        if (e)
            return e;
        key_buf = key_owned;
    }
    else
    {
        e = normalize_pem_or_der(c, req->client_key_pem, req->client_key_pem_len, &key_buf, &key_len, &key_owned);
        if (e)
            return e;
    }

    {
        const unsigned char *pwd = (const unsigned char *)req->client_key_password;
        size_t pwd_len = req->client_key_password ? strlen(req->client_key_password) : 0;

        ret = mbedtls_pk_parse_key(&ctx->client_key, key_buf, key_len, pwd, pwd_len, rng_callback, NULL);
    }

    if (key_owned)
        memset(key_owned, 0, key_len);
    free(key_owned);

    if (ret != 0)
        return mh_tls_fail(c, MHTTP_ERR_TLS, ret, "load client private key");

    ret = mbedtls_ssl_conf_own_cert(&ctx->conf, &ctx->client_cert, &ctx->client_key);
    if (ret != 0)
        return mh_tls_fail(c, MHTTP_ERR_TLS, ret, "ssl_conf_own_cert");

    return MHTTP_OK;
}

static mhttp_error verify_pinned_pubkey(mh_conn *c, mh_tls_ctx *ctx, const char *pins)
{
    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&ctx->ssl);
    uint8_t spki[4096];
    int spki_len;
    uint8_t hash[32];
    size_t hash_len = 0;
    char actual_b64[64];
    size_t actual_len;
    const char *p = pins;
    psa_status_t st;

    if (!peer)
        return mh_fail(c->res, MHTTP_ERR_TLS, "no peer certificate for public key pinning");

    spki_len = mbedtls_pk_write_pubkey_der(&peer->pk, spki, sizeof spki);
    if (spki_len <= 0)
        return mh_tls_fail(c, MHTTP_ERR_TLS, spki_len, "pk_write_pubkey_der");

    // mbedtls_pk_write_pubkey_der writes SubjectPublicKeyInfo aligned to the end of the buffer
    st = psa_hash_compute(PSA_ALG_SHA_256, spki + sizeof spki - (size_t)spki_len, (size_t)spki_len, hash, sizeof hash, &hash_len);
    if (st != PSA_SUCCESS || hash_len != sizeof hash)
        return mh_fail(c->res, MHTTP_ERR_TLS, "failed to hash peer public key");

    mh_base64(hash, hash_len, actual_b64);
    actual_len = strlen(actual_b64);

    while (*p)
    {
        const char *semi = strchr(p, ';');
        const char *end = semi ? semi : p + strlen(p);

        while (p < end && (*p == ' ' || *p == '\t'))
            p++;
        while (end > p && (end[-1] == ' ' || end[-1] == '\t'))
            end--;

        if ((size_t)(end - p) == 8 + actual_len && strncmp(p, "sha256//", 8) == 0 && memcmp(p + 8, actual_b64, actual_len) == 0)
            return MHTTP_OK;

        p = semi ? semi + 1 : end;
    }

    return mh_fail(c->res, MHTTP_ERR_TLS, "public key pinning verification failed");
}

static mhttp_error configure(mh_conn *c, mh_tls_ctx *ctx, const mh_url *u, int via_proxy_tls, int is_proxy)
{
    int ret;

    ret = mbedtls_ssl_config_defaults(&ctx->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret)
        return mh_tls_fail(c, MHTTP_ERR_TLS, ret, "ssl_config_defaults");

    mbedtls_ssl_conf_min_tls_version(&ctx->conf, MBEDTLS_SSL_VERSION_TLS1_2);

    mbedtls_ssl_conf_rng(&ctx->conf, rng_callback, NULL);

    if (c->req->insecure)
    {
        mbedtls_ssl_conf_authmode(&ctx->conf, MBEDTLS_SSL_VERIFY_NONE);
    }
    else
    {
        // The connection holds the bundle until it is closed, even if another thread loads a different one in the meantime
        ctx->ca = mh_ca_acquire();
        if (!ctx->ca)
            return mh_fail(c->res, MHTTP_ERR_NO_CA, "no CA certificates loaded; set mhttp_request.insecure = 1 (or --insecure in the CLI) to skip verification at your own risk");
        mbedtls_ssl_conf_authmode(&ctx->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&ctx->conf, mh_ca_crt(ctx->ca), NULL);
    }

    if (!is_proxy && (c->req->client_cert_path || c->req->client_cert_pem))
    {
        mhttp_error e = load_client_credentials(c, ctx);
        if (e)
            return e;
    }

    ret = mbedtls_ssl_setup(&ctx->ssl, &ctx->conf);
    if (ret)
        return mh_tls_fail(c, MHTTP_ERR_TLS, ret, "ssl_setup");

    ret = mbedtls_ssl_set_hostname(&ctx->ssl, u->host);
    if (ret)
        return mh_tls_fail(c, MHTTP_ERR_TLS, ret, "set_hostname");

    if (via_proxy_tls)
        mbedtls_ssl_set_bio(&ctx->ssl, c, bio_proxy_send, bio_proxy_recv, NULL);
    else
        mbedtls_ssl_set_bio(&ctx->ssl, &c->sock, bio_send, bio_recv, NULL);

    return MHTTP_OK;
}

static mhttp_error handshake(mh_conn *c, mh_tls_ctx *ctx)
{
    for (;;)
    {
        int ret = mbedtls_ssl_handshake(&ctx->ssl);

        if (ret == 0)
            return MHTTP_OK;

        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
        {
            mhttp_error e = mh_conn_wait(c, ret == MBEDTLS_ERR_SSL_WANT_WRITE, c->deadline);
            if (e)
                return mh_fail_wait(c->res, e);
            continue;
        }
        if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED)
            return cert_verify_fail(c, ctx);

        return mh_tls_fail(c, MHTTP_ERR_TLS, ret, "TLS handshake");
    }
}

static mhttp_error tls_start_ctx(mh_conn *c, mh_tls_ctx *ctx, const mh_url *u, int via_proxy_tls, int is_proxy)
{
    mhttp_error e;

    mbedtls_ssl_init(&ctx->ssl);
    mbedtls_ssl_config_init(&ctx->conf);
    mbedtls_x509_crt_init(&ctx->client_cert);
    mbedtls_pk_init(&ctx->client_key);
    ctx->init = 1;

    if ((e = configure(c, ctx, u, via_proxy_tls, is_proxy)))
        return e;
    if ((e = handshake(c, ctx)))
        return e;

    if (!is_proxy && c->req->pinned_public_key && c->req->pinned_public_key[0])
    {
        if ((e = verify_pinned_pubkey(c, ctx, c->req->pinned_public_key)))
            return e;
    }

    ctx->on = 1;
    return MHTTP_OK;
}

static void tls_close_ctx(mh_tls_ctx *ctx)
{
    if (!ctx->init)
        return;

    if (ctx->on)
        mbedtls_ssl_close_notify(&ctx->ssl);
    mbedtls_ssl_free(&ctx->ssl);
    mbedtls_ssl_config_free(&ctx->conf);
    mbedtls_x509_crt_free(&ctx->client_cert);
    mbedtls_pk_free(&ctx->client_key);
    mh_ca_release(ctx->ca);
    ctx->ca = NULL;
    ctx->init = ctx->on = 0;
}

mhttp_error mh_tls_start(mh_conn *c, const mh_url *u)
{
    return tls_start_ctx(c, &c->tls, u, c->proxy_tls.on, 0);
}

mhttp_error mh_tls_start_proxy(mh_conn *c, const mh_url *proxy)
{
    return tls_start_ctx(c, &c->proxy_tls, proxy, 0, 1);
}

void mh_tls_close(mh_conn *c)
{
    // Tear down the inner session first so its close_notify travels inside the proxy tunnel
    tls_close_ctx(&c->tls);
    tls_close_ctx(&c->proxy_tls);
}

const char *mhttp_tls_version(void)
{
    static MH_THREAD_LOCAL char buf[32];
    mbedtls_version_get_string_full(buf);
    return buf;
}