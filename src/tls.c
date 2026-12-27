// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "tls.h"
#include "ca.h"
#include "util.h"

#include <string.h>

#include <mbedtls/error.h>
#include <mbedtls/version.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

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

static mhttp_error configure(mh_conn *c, mh_tls_ctx *ctx, const mh_url *u, int via_proxy_tls)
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

static mhttp_error tls_start_ctx(mh_conn *c, mh_tls_ctx *ctx, const mh_url *u, int via_proxy_tls)
{
    mhttp_error e;

    mbedtls_ssl_init(&ctx->ssl);
    mbedtls_ssl_config_init(&ctx->conf);
    ctx->init = 1;

    if ((e = configure(c, ctx, u, via_proxy_tls)))
        return e;
    if ((e = handshake(c, ctx)))
        return e;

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
    mh_ca_release(ctx->ca);
    ctx->ca = NULL;
    ctx->init = ctx->on = 0;
}

mhttp_error mh_tls_start(mh_conn *c, const mh_url *u)
{
    return tls_start_ctx(c, &c->tls, u, c->proxy_tls.on);
}

mhttp_error mh_tls_start_proxy(mh_conn *c, const mh_url *proxy)
{
    return tls_start_ctx(c, &c->proxy_tls, proxy, 0);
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