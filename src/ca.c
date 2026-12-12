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

struct mh_ca
{
    mbedtls_x509_crt crt;
    int refs;
    int count;
    char source[256];
};

// One lock guards the pointer to the active bundle and the reference counts
static mh_mutex g_lock = MH_MUTEX_INIT;
static struct mh_ca *g_ca = NULL;
static int g_ca_inited = 0;

static struct mh_ca *ca_new(void)
{
    struct mh_ca *ca = calloc(1, sizeof *ca);

    if (ca)
    {
        mbedtls_x509_crt_init(&ca->crt);
        ca->refs = 1;
    }
    return ca;
}

// A bundle nobody else has seen yet
static void ca_discard(struct mh_ca *ca)
{
    mbedtls_x509_crt_free(&ca->crt);
    free(ca);
}

void mh_ca_release(struct mh_ca *ca)
{
    int last;

    if (!ca)
        return;

    mh_mutex_lock(&g_lock);
    last = --ca->refs == 0;
    mh_mutex_unlock(&g_lock);

    if (last)
        ca_discard(ca);
}

struct mh_ca *mh_ca_acquire(void)
{
    struct mh_ca *ca;

    mh_mutex_lock(&g_lock);
    ca = g_ca;
    if (ca)
        ca->refs++;
    mh_mutex_unlock(&g_lock);

    return ca;
}

mbedtls_x509_crt *mh_ca_crt(struct mh_ca *ca)
{
    return &ca->crt;
}

static int ca_is_inited(void)
{
    int r;

    mh_mutex_lock(&g_lock);
    r = g_ca_inited;
    mh_mutex_unlock(&g_lock);
    return r;
}

// Makes a parsed bundle the active one. Takes ownership of fresh. Requests that already use the old bundle keep it until they finish
static void ca_install(struct mh_ca *fresh, const char *source)
{
    struct mh_ca *old;

    fresh->count = 0;
    for (const mbedtls_x509_crt *c = &fresh->crt; c != NULL && c->raw.p != NULL; c = c->next)
        fresh->count++;

    snprintf(fresh->source, sizeof fresh->source, "%s", source ? source : "");

    mh_mutex_lock(&g_lock);
    old = g_ca;
    g_ca = fresh;
    mh_mutex_unlock(&g_lock);

    mh_ca_release(old);
}

int mh_ca_init(void)
{
    mh_mutex_lock(&g_lock);
    g_ca_inited = 1;
    mh_mutex_unlock(&g_lock);
    return 0;
}

void mh_ca_free(void)
{
    struct mh_ca *old;

    mh_mutex_lock(&g_lock);
    old = g_ca;
    g_ca = NULL;
    g_ca_inited = 0;
    mh_mutex_unlock(&g_lock);

    mh_ca_release(old);
}

int mhttp_ca_ready(void)
{
    int r;

    mh_mutex_lock(&g_lock);
    r = g_ca != NULL;
    mh_mutex_unlock(&g_lock);
    return r;
}

// Valid until the next call in the same thread
const char *mhttp_ca_system_source(void)
{
    static MH_THREAD_LOCAL char copy[256];

    mh_mutex_lock(&g_lock);
    snprintf(copy, sizeof copy, "%s", g_ca ? g_ca->source : "");
    mh_mutex_unlock(&g_lock);

    return copy;
}

static mhttp_error set_ca_pem(const void *pem, size_t len, const char *source)
{
    struct mh_ca *fresh;
    char *tmp;
    int ret;

    if (!ca_is_inited())
        return MHTTP_ERR_INIT;

    if (!pem || len == 0)
        return MHTTP_ERR_PARAM;

    tmp = malloc(len + 1);
    if (!tmp)
        return MHTTP_ERR_NOMEM;

    memcpy(tmp, pem, len);
    tmp[len] = 0;

    fresh = ca_new();
    if (!fresh)
    {
        free(tmp);
        return MHTTP_ERR_NOMEM;
    }

    ret = mbedtls_x509_crt_parse(&fresh->crt, (const unsigned char *)tmp, len + 1);
    free(tmp);

    // The old bundle stays active if the new one is unusable
    if (ret < 0 || fresh->crt.raw.p == NULL)
    {
        ca_discard(fresh);
        return MHTTP_ERR_NO_CA;
    }

    ca_install(fresh, source);
    return MHTTP_OK;
}

mhttp_error mhttp_set_ca_pem(const void *pem, size_t len)
{
    return set_ca_pem(pem, len, NULL);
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

static mhttp_error set_ca_file(const char *path, const char *source)
{
    size_t size = 0;
    char *buf = read_file(path, &size);
    mhttp_error e;

    if (!buf)
        return MHTTP_ERR_IO;

    e = set_ca_pem(buf, size, source);
    free(buf);

    return e;
}

mhttp_error mhttp_set_ca_file(const char *path)
{
    return set_ca_file(path, NULL);
}

#if defined(_WIN32)

static mhttp_error load_system(void)
{
    HCERTSTORE store = CertOpenSystemStoreA(0, "ROOT");
    PCCERT_CONTEXT cert = NULL;
    struct mh_ca *fresh;
    char source[96];
    int count = 0;

    if (!store)
        return MHTTP_ERR_NO_CA;

    fresh = ca_new();
    if (!fresh)
    {
        CertCloseStore(store, 0);
        return MHTTP_ERR_NOMEM;
    }

    while ((cert = CertEnumCertificatesInStore(store, cert)) != NULL)
    {
        if ((cert->dwCertEncodingType & X509_ASN_ENCODING) &&
            mbedtls_x509_crt_parse_der(&fresh->crt, cert->pbCertEncoded, cert->cbCertEncoded) == 0)
        {
            count++;
        }
    }
    CertCloseStore(store, 0);

    if (count == 0)
    {
        ca_discard(fresh);
        return MHTTP_ERR_NO_CA;
    }

    snprintf(source, sizeof source, "Windows ROOT certificate store (%d certs)", count);
    ca_install(fresh, source);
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
        struct mh_ca *fresh = ca_new();

        if (!fresh)
            return MHTTP_ERR_NOMEM;

        if (mbedtls_x509_crt_parse_path(&fresh->crt, dirs[i]) >= 0 && fresh->crt.raw.p != NULL)
        {
            ca_install(fresh, dirs[i]);
            return MHTTP_OK;
        }
        ca_discard(fresh);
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
        if (set_ca_file(files[i], files[i]) == MHTTP_OK)
            return MHTTP_OK;
    }
    return MHTTP_ERR_NO_CA;
}

#endif

mhttp_error mhttp_load_system_ca(void)
{
    if (!ca_is_inited())
        return MHTTP_ERR_INIT;

    return load_system();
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
    // rename() atomically replaces an existing file on POSIX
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
    if (!mhttp_ca_ready())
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

    if (!ca_is_inited())
        return MHTTP_ERR_INIT;

    // A fresh bundle is used as is. An outdated one is still good enough to verify the connection that downloads its replacement
    if (have && (fresh || !mhttp_ca_ready()))
        mhttp_set_ca_file(path);

    if (!fresh && download_bundle(path))
        mhttp_set_ca_file(path);

    return mhttp_ca_ready() ? MHTTP_OK : MHTTP_ERR_NO_CA;
}

const char *mhttp_ca_download_url(void)
{
    return CA_URL;
}

int mhttp_ca_cert_count(void)
{
    int n;

    mh_mutex_lock(&g_lock);
    n = g_ca ? g_ca->count : 0;
    mh_mutex_unlock(&g_lock);

    return n;
}
