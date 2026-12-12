// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "ca.h"
#include "mHTTP.h"
#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#include <wincrypt.h>
#endif

#define CA_URL "https://curl.se/ca/cacert.pem"
#define CA_DOWNLOAD_LIMIT (8u * 1024u * 1024u)

static mbedtls_x509_crt *g_ca = NULL;
static int g_ca_inited = 0;
static int g_ca_ready = 0;
static char g_ca_system_source[256] = "";

static mbedtls_x509_crt *crt_new(void)
{
    mbedtls_x509_crt *c = malloc(sizeof *c);

    if (c)
        mbedtls_x509_crt_init(c);

    return c;
}

static void crt_delete(mbedtls_x509_crt *c)
{
    if (c)
    {
        mbedtls_x509_crt_free(c);
        free(c);
    }
}

static int crt_has_certs(const mbedtls_x509_crt *c)
{
    return c != NULL && c->raw.p != NULL;
}

// Replaces the active CA chain with an already parsed one. Takes ownership of fresh
static void ca_install(mbedtls_x509_crt *fresh)
{
    crt_delete(g_ca);
    g_ca = fresh;
    g_ca_ready = 1;
    g_ca_system_source[0] = 0;
}

int mh_ca_init(void)
{
    crt_delete(g_ca);
    g_ca = crt_new();

    if (!g_ca)
        return -1;

    g_ca_ready = 0;
    g_ca_inited = 1;
    g_ca_system_source[0] = 0;
    return 0;
}

void mh_ca_free(void)
{
    crt_delete(g_ca);
    g_ca = NULL;
    g_ca_ready = 0;
    g_ca_inited = 0;
    g_ca_system_source[0] = 0;
}

mbedtls_x509_crt *mh_ca_chain(void)
{
    return g_ca;
}

int mhttp_ca_ready(void)
{
    return g_ca_ready;
}

const char *mhttp_ca_system_source(void)
{
    return g_ca_system_source;
}

mhttp_error mhttp_set_ca_pem(const void *pem, size_t len)
{
    mbedtls_x509_crt *fresh;
    char *tmp;
    int ret;

    if (!g_ca_inited)
        return MHTTP_ERR_INIT;

    if (!pem || len == 0)
        return MHTTP_ERR_PARAM;

    tmp = malloc(len + 1);
    if (!tmp)
        return MHTTP_ERR_NOMEM;

    memcpy(tmp, pem, len);
    tmp[len] = 0;

    fresh = crt_new();
    if (!fresh)
    {
        free(tmp);
        return MHTTP_ERR_NOMEM;
    }

    ret = mbedtls_x509_crt_parse(fresh, (const unsigned char *)tmp, len + 1);
    free(tmp);

    // The old chain stays active if the new bundle is unusable
    if (ret < 0 || !crt_has_certs(fresh))
    {
        crt_delete(fresh);
        return MHTTP_ERR_NO_CA;
    }

    ca_install(fresh);
    return MHTTP_OK;
}

static char *read_file(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    long len;
    char *buf;

    if (!f)
        return NULL;

    fseek(f, 0, SEEK_END);
    len = ftell(f);
    fseek(f, 0, SEEK_SET);

    // CA bundles are small; refuse anything absurd instead of mis-sizing it
    if (len <= 0 || len > (long)CA_DOWNLOAD_LIMIT)
    {
        fclose(f);
        return NULL;
    }

    buf = malloc((size_t)len + 1);
    if (!buf)
    {
        fclose(f);
        return NULL;
    }

    if (fread(buf, 1, (size_t)len, f) != (size_t)len)
    {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);

    buf[len] = 0;
    *size = (size_t)len;
    return buf;
}

mhttp_error mhttp_set_ca_file(const char *path)
{
    size_t size = 0;
    char *buf = read_file(path, &size);
    mhttp_error e;

    if (!buf)
        return MHTTP_ERR_IO;

    e = mhttp_set_ca_pem(buf, size);
    free(buf);

    return e;
}

#if defined(_WIN32)

static mhttp_error load_system(void)
{
    HCERTSTORE store = CertOpenSystemStoreA(0, "ROOT");
    PCCERT_CONTEXT cert = NULL;
    mbedtls_x509_crt *fresh;
    int count = 0;

    if (!store)
        return MHTTP_ERR_NO_CA;

    fresh = crt_new();
    if (!fresh)
    {
        CertCloseStore(store, 0);
        return MHTTP_ERR_NOMEM;
    }

    while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL)
    {
        if ((cert->dwCertEncodingType & X509_ASN_ENCODING) &&
            mbedtls_x509_crt_parse_der(fresh, cert->pbCertEncoded, cert->cbCertEncoded) == 0)
        {
            count++;
        }
    }
    CertCloseStore(store, 0);

    if (count == 0)
    {
        crt_delete(fresh);
        return MHTTP_ERR_NO_CA;
    }

    ca_install(fresh);
    snprintf(g_ca_system_source, sizeof g_ca_system_source, "Windows ROOT certificate store (%d certs)", count);
    return MHTTP_OK;
}

#elif defined(__ANDROID__)

static mhttp_error load_system(void)
{
    static const char *dirs[] =
    {
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
        NULL
    };

    for (int i = 0; dirs[i]; i++)
    {
        mbedtls_x509_crt *fresh = crt_new();

        if (!fresh)
            return MHTTP_ERR_NOMEM;

        if (mbedtls_x509_crt_parse_path(fresh, dirs[i]) >= 0 && crt_has_certs(fresh))
        {
            ca_install(fresh);
            snprintf(g_ca_system_source, sizeof g_ca_system_source, "%s", dirs[i]);
            return MHTTP_OK;
        }
        crt_delete(fresh);
    }
    return MHTTP_ERR_NO_CA;
}

#else

static mhttp_error load_system(void)
{
    static const char *files[] =
    {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/ssl/ca-bundle.pem",
        NULL
    };

    for (int i = 0; files[i]; i++)
    {
        if (mhttp_set_ca_file(files[i]) == MHTTP_OK)
        {
            snprintf(g_ca_system_source, sizeof g_ca_system_source, "%s", files[i]);
            return MHTTP_OK;
        }
    }
    return MHTTP_ERR_NO_CA;
}

#endif

mhttp_error mhttp_load_system_ca(void)
{
    mhttp_error e;

    if (!g_ca_inited)
        return MHTTP_ERR_INIT;

    g_ca_system_source[0] = 0;
    e = load_system();

    if (e != MHTTP_OK)
        g_ca_system_source[0] = 0;

    return e;
}

static void mkdirs_for_file(const char *path)
{
    char tmp[512];
    size_t n = strlen(path);

    if (n >= sizeof tmp)
        return;

    memcpy(tmp, path, n + 1);

    for (size_t i = 1; i < n; i++)
    {
        if (tmp[i] == '/' || tmp[i] == '\\')
        {
            char sep = tmp[i];
            tmp[i] = 0;
            mh_mkdir(tmp);
            tmp[i] = sep;
        }
    }
}

static int save_atomically(const char *path, const uint8_t *data, size_t len)
{
    char tmp[600];
    FILE *f;
    size_t written;

    mkdirs_for_file(path);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);

    f = fopen(tmp, "wb");
    if (!f)
        return 0;

    written = fwrite(data, 1, len, f);

    if (fclose(f) != 0 || written != len)
    {
        remove(tmp);
        return 0;
    }

#ifdef _WIN32
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING))
    {
        remove(tmp);
        return 0;
    }
    return 1;
#else
    /* rename() atomically replaces an existing file on POSIX */
    if (rename(tmp, path) != 0)
    {
        remove(tmp);
        return 0;
    }
    return 1;
#endif
}

static int download_bundle(const char *path)
{
    mhttp_request rq;
    mhttp_response r;
    int saved = 0;

    // Never fetch trust anchors over an unverified connection: a MITM could hand us its own root certificate
    if (!g_ca_ready)
        return 0;

    mhttp_request_init(&rq, CA_URL);
    rq.timeout_ms = 30000;
    rq.follow_redirects = 1;
    rq.max_body_size = CA_DOWNLOAD_LIMIT;
    rq.insecure = 0;

    if (mhttp_perform(&rq, &r) == MHTTP_OK && r.body_len > 0)
    {
        mbedtls_x509_crt probe;
        mbedtls_x509_crt_init(&probe);

        if (mbedtls_x509_crt_parse(&probe, r.body, r.body_len + 1) >= 0 && probe.raw.p != NULL)
            saved = save_atomically(path, r.body, r.body_len);

        mbedtls_x509_crt_free(&probe);
    }

    mhttp_response_free(&r);
    return saved;
}

mhttp_error mhttp_ca_update(const char *path, int max_age_sec)
{
    struct stat st;
    int have  = (stat(path, &st) == 0 && st.st_size > 0);
    int fresh = have && difftime(time(NULL), st.st_mtime) < (double)max_age_sec;

    if (!g_ca_inited)
        return MHTTP_ERR_INIT;

    // A fresh bundle is used as is. An outdated one is still good enough to verify the connection that downloads its replacement
    if (have && (fresh || !g_ca_ready))
        mhttp_set_ca_file(path);

    if (!fresh && download_bundle(path))
        mhttp_set_ca_file(path);

    return g_ca_ready ? MHTTP_OK : MHTTP_ERR_NO_CA;
}

const char *mhttp_ca_download_url(void)
{
    return CA_URL;
}

int mhttp_ca_cert_count(void)
{
    int n = 0;
    const mbedtls_x509_crt *c = g_ca;

    if (!g_ca_ready)
        return 0;

    for (; c != NULL; c = c->next)
        n++;

    return n;
}