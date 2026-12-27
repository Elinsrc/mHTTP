// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "mHTTP.h"
#include "ca.h"
#include "http.h"
#include "platform.h"
#include "pool.h"
#include "proxy.h"
#include "threading.h"
#include "url.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/ecp.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

#ifdef MHTTP_WITH_ZLIB
#include <zlib.h>
#endif

#ifdef MHTTP_WITH_BROTLI
#include <brotli/decode.h>
#endif

#ifdef MHTTP_WITH_ZSTD
#include <zstd.h>
#endif

#define DEFAULT_TIMEOUT_MS    10000
#define DEFAULT_MAX_REDIRECTS 5
#define DEFAULT_MAX_BODY      (64u * 1024u * 1024u)

// Init and cleanup are counted: every successful mhttp_global_init() needs one mhttp_global_cleanup(), and the library is torn down by the last one. Both may be called from any thread
static mh_mutex g_init_lock = MH_MUTEX_INIT;
static int g_init_count = 0;

static mhttp_error global_setup(void)
{
    // Mbed TLS needs its mutexes before any other call
    mh_threading_init();

    if (mh_net_init() != 0)
    {
        mh_threading_free();
        return MHTTP_ERR_INIT;
    }

    if (psa_crypto_init() != PSA_SUCCESS)
    {
        mh_net_cleanup();
        mh_threading_free();
        return MHTTP_ERR_TLS;
    }

    if (mh_ca_init() != 0)
    {
        mbedtls_psa_crypto_free();
        mh_net_cleanup();
        mh_threading_free();
        return MHTTP_ERR_NOMEM;
    }

    // Mbed TLS fills these tables the first time somebody asks for them, without locking. Ask once now, while no other thread can be inside the library
    (void)mbedtls_ssl_list_ciphersuites();
    (void)mbedtls_ecp_grp_id_list();
    (void)mbedtls_ecp_curve_list();

    return MHTTP_OK;
}

static void global_teardown(void)
{
    mh_ca_free();
    mbedtls_psa_crypto_free();
    mh_net_cleanup();
    mh_threading_free();
}

mhttp_error mhttp_global_init(void)
{
    mhttp_error e = MHTTP_OK;

    mh_mutex_lock(&g_init_lock);

    if (g_init_count == 0)
        e = global_setup();

    if (e == MHTTP_OK)
        g_init_count++;

    mh_mutex_unlock(&g_init_lock);
    return e;
}

void mhttp_global_cleanup(void)
{
    mh_mutex_lock(&g_init_lock);

    if (g_init_count > 0 && --g_init_count == 0)
        global_teardown();

    mh_mutex_unlock(&g_init_lock);
}

static int is_initialized(void)
{
    int r;

    mh_mutex_lock(&g_init_lock);
    r = g_init_count > 0;
    mh_mutex_unlock(&g_init_lock);
    return r;
}

void mhttp_request_init(mhttp_request *req, const char *url)
{
    memset(req, 0, sizeof *req);
    req->url = url;
    req->timeout_ms = DEFAULT_TIMEOUT_MS;
    req->connect_timeout_ms = 0;
    req->max_redirects = DEFAULT_MAX_REDIRECTS;
    req->max_body_size = DEFAULT_MAX_BODY;
#if defined(MHTTP_WITH_ZLIB) || defined(MHTTP_WITH_BROTLI) || defined(MHTTP_WITH_ZSTD)
    req->accept_decompression = MHTTP_DECOMPRESS_ALL;
#endif
}

void mhttp_response_free(mhttp_response *res)
{
    if (!res)
        return;
    free(res->body);
    free(res->headers);
    free(res->effective_url);
    memset(res, 0, sizeof *res);
}

static char *url_string(const mh_url *u)
{
    size_t n = strlen(u->hostport) + strlen(u->path) + 16;
    char *s = malloc(n);

    if (s)
        snprintf(s, n, "%s://%s%s", u->https ? "https" : "http", u->hostport, u->path);

    return s;
}

static void origin_key(const mh_url *u, char *out, size_t size)
{
    snprintf(out, size, "%d|%s", u->https, u->hostport);
}

static int redirect_becomes_get(int status)
{
    return status == 301 || status == 302 || status == 303;
}

static mhttp_error finalize(mhttp_response *res)
{
    res->code = MHTTP_OK;
    if (res->status >= 200 && res->status < 300)
    {
        res->ok = 1;
    }
    else
    {
        res->code = MHTTP_ERR_HTTP;
        snprintf(res->error, sizeof res->error, "HTTP %d", res->status);
    }
    return res->code;
}

// RFC 9110 token: letters, digits and !#$%&'*+-.^_`|~
static int is_token_char(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

static int valid_method(const char *m)
{
    if (!*m)
        return 0;
    for (; *m; m++)
        if (!is_token_char((unsigned char)*m))
            return 0;
    return 1;
}

// "Name: value" without control characters, so a header can never smuggle in extra headers or a second request
static int valid_header(const char *h)
{
    const char *colon = strchr(h, ':');

    if (!colon || colon == h)
        return 0;

    for (const char *q = h; q < colon; q++)
        if (!is_token_char((unsigned char)*q))
            return 0;

    for (const char *q = colon + 1; *q; q++)
        if (((unsigned char)*q < 0x20 && *q != '\t') || *q == 0x7f)
            return 0;

    return 1;
}

static mhttp_error validate_request(const mhttp_request *req, mhttp_response *res)
{
    if (req->method && !valid_method(req->method))
        return mh_fail(res, MHTTP_ERR_PARAM, "invalid HTTP method");

    if (req->body && req->on_read)
        return mh_fail(res, MHTTP_ERR_PARAM, "cannot set both body and on_read");

    for (size_t i = 0; req->headers && req->headers[i]; i++)
    {
        if (!valid_header(req->headers[i]))
            return mh_fail(res, MHTTP_ERR_PARAM, "invalid header: %s", req->headers[i]);

        if (req->on_read && req->body_len == 0 && mh_header_value(req->headers[i], "Content-Length"))
            return mh_fail(res, MHTTP_ERR_PARAM, "set body_len instead of Content-Length when using on_read");
    }

    return MHTTP_OK;
}

static int is_sensitive_header(const char *h)
{
    return mh_header_value(h, "Authorization") != NULL || mh_header_value(h, "Proxy-Authorization") != NULL || mh_header_value(h, "Cookie") != NULL;
}

// Copy of the header list without credentials, used after a redirect to another origin. Other headers (Range, Content-Type, ...) are kept
static const char **strip_sensitive_headers(const char *const *headers)
{
    const char **out;
    size_t n = 0, k = 0;

    while (headers[n])
        n++;

    out = malloc((n + 1) * sizeof *out);
    if (!out)
        return NULL;

    for (size_t i = 0; i < n; i++)
        if (!is_sensitive_header(headers[i]))
            out[k++] = headers[i];

    out[k] = NULL;
    return out;
}

static mhttp_error perform_url(const mhttp_request *req, const char *start_url, mhttp_response *res)
{
    mhttp_error e = MHTTP_OK;
    mh_message msg;
    char location[MH_LOCATION_MAX];
    char first_origin[320] = "";
    char first_userinfo[sizeof(((mh_url *)0)->userinfo)] = "";
    const char **safe_headers = NULL;
    int crossed_origin = 0;
    char *url;
    int64_t total_deadline;
    int connect_timeout_ms;
    int stall_timeout_ms;
    int max_redirects;

    memset(res, 0, sizeof *res);

    msg.method = req->method ? req->method : "GET";
    msg.headers = req->headers;
    msg.body = req->body;
    msg.body_len = req->body_len;
    msg.on_read = req->on_read;
    msg.on_read_user = req->on_read_user;

    connect_timeout_ms = req->connect_timeout_ms > 0 ? req->connect_timeout_ms : (req->timeout_ms > 0 ? req->timeout_ms : DEFAULT_TIMEOUT_MS);

    stall_timeout_ms = req->timeout_ms;

    max_redirects = req->max_redirects > 0 ? req->max_redirects : DEFAULT_MAX_REDIRECTS;

    total_deadline = req->total_timeout_ms > 0 ? mh_now_ms() + req->total_timeout_ms : INT64_MAX;

    url = mh_strdup(start_url);
    if (!url)
        return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");

    for (int hop = 0;; hop++)
    {
        mh_url u, proxy_u;
        mh_route route;
        char origin[320];
        char *jar_cookie = NULL;
        char *next;
        int64_t connect_deadline;
        int was_https, use_proxy = 0;

        if (hop > 0 && mh_now_ms() >= total_deadline)
        {
            e = mh_fail(res, MHTTP_ERR_TIMEOUT, "request timed out");
            break;
        }

        if ((e = mh_url_parse(url, &u, res)))
            break;

        // Publish effective_url before the transfer so streaming callbacks see the resolved hop URL
        free(res->effective_url);
        res->effective_url = url_string(&u);

        origin_key(&u, origin, sizeof origin);
        if (!first_origin[0])
        {
            memcpy(first_origin, origin, sizeof first_origin);
            memcpy(first_userinfo, u.userinfo, sizeof first_userinfo);
        }
        else if (!crossed_origin && strcmp(first_origin, origin) != 0)
        {
            crossed_origin = 1;
            if (req->headers)
            {
                safe_headers = strip_sensitive_headers(req->headers);
                if (!safe_headers)
                {
                    mh_url_free(&u);
                    e = mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");
                    break;
                }
                msg.headers = safe_headers;
            }
        }

        connect_deadline = mh_now_ms() + connect_timeout_ms;

        e = mh_proxy_select(req, &u, &proxy_u, &use_proxy, res);
        if (e)
        {
            mh_url_free(&u);
            break;
        }

        if (req->session)
        {
            e = mh_session_cookie_header(req->session, &u, &jar_cookie);
            if (e)
            {
                mh_url_free(&proxy_u);
                mh_url_free(&u);
                mh_fail(res, e, "out of memory");
                break;
            }
        }

        // Credentials of the URL itself win, otherwise those of the first URL are kept for the same origin only
        route.proxy = use_proxy ? &proxy_u : NULL;
        route.origin_auth = u.userinfo[0] ? u.userinfo : (crossed_origin ? NULL : first_userinfo);
        route.cookie_header = jar_cookie;
        route.total_deadline = total_deadline;
        route.session = req->session;

        e = mh_http_exchange(req, &msg, &u, &route, connect_deadline, stall_timeout_ms, res, location);
        free(jar_cookie);
        mh_url_free(&proxy_u);

        if (!e && req->session && res->headers)
            mh_session_ingest_cookies(req->session, &u, res);

        if (e || !location[0])
        {
            mh_url_free(&u);
            break;
        }

        if (hop >= max_redirects)
        {
            mh_url_free(&u);
            e = mh_fail(res, MHTTP_ERR_TOO_MANY_REDIRECTS, "too many redirects");
            break;
        }

        if (!redirect_becomes_get(res->status) && msg.on_read)
        {
            mh_url_free(&u);
            e = mh_fail(res, MHTTP_ERR_READ_CB, "cannot redirect streaming upload body");
            break;
        }

        next = mh_url_resolve(&u, location);
        was_https = u.https;
        mh_url_free(&u);
        if (!next)
        {
            e = mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");
            break;
        }
        if (was_https && mh_ci_ncmp(next, "http://", 7) == 0)
        {
            free(next);
            e = mh_fail(res, MHTTP_ERR_PROTOCOL, "refusing redirect from https to http");
            break;
        }
        free(url);
        url = next;

        if (redirect_becomes_get(res->status))
        {
            if (strcmp(msg.method, "HEAD") != 0)
                msg.method = "GET";
            msg.body = NULL;
            msg.body_len = 0;
            msg.on_read = NULL;
            msg.on_read_user = NULL;
        }
    }
    free(url);
    free(safe_headers);

    if (e)
    {
        free(res->body);
        res->body = NULL;
        res->body_len = 0;
        return e;
    }
    return finalize(res);
}

static int has_scheme(const char *url)
{
    const char *sep = strstr(url, "://");
    return sep && sep < url + strcspn(url, "/?#");
}

/* A URL without a scheme is always treated as https. Falling back to plain
   http when the connection fails would let anyone who blocks port 443 force
   the request, headers and body to travel unencrypted */
static mhttp_error perform_guess_scheme(const mhttp_request *req, mhttp_response *res)
{
    static const char prefix[] = "https://";
    size_t len = sizeof prefix + strlen(req->url);
    char *full = malloc(len);
    mhttp_error e;

    if (!full)
        return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");

    snprintf(full, len, "%s%s", prefix, req->url);
    e = perform_url(req, full, res);
    free(full);
    return e;
}

mhttp_error mhttp_perform(const mhttp_request *req, mhttp_response *res)
{
    if (!res)
        return MHTTP_ERR_PARAM;

    memset(res, 0, sizeof *res);

    if (!req || !req->url)
        return mh_fail(res, MHTTP_ERR_PARAM, "no url");

    if (!is_initialized())
        return mh_fail(res, MHTTP_ERR_PARAM, "mhttp_global_init() was not called");

    {
        mhttp_error ve = validate_request(req, res);
        if (ve != MHTTP_OK)
            return ve;
    }

    if (has_scheme(req->url))
        return perform_url(req, req->url, res);

    return perform_guess_scheme(req, res);
}

mhttp_error mhttp_get(const char *url, int timeout_ms, mhttp_response *res)
{
    mhttp_request req;
    mhttp_request_init(&req, url);
    req.timeout_ms = timeout_ms;
    return mhttp_perform(&req, res);
}

mhttp_error mhttp_post(const char *url, const char *content_type, const void *body, size_t len, int timeout_ms, mhttp_response *res)
{
    mhttp_request req;
    char ct_header[256];
    const char *headers[2];

    mhttp_request_init(&req, url);
    req.method = "POST";
    req.body = body;
    req.body_len = len;
    req.timeout_ms = timeout_ms;

    if (content_type && content_type[0])
    {
        snprintf(ct_header, sizeof ct_header, "Content-Type: %s", content_type);
        headers[0] = ct_header;
        headers[1] = NULL;
        req.headers = headers;
    }
    return mhttp_perform(&req, res);
}

static void copy_span(char *dst, size_t dstsz, const char *src, size_t len)
{
    size_t n;

    if (!dst || !dstsz)
        return;

    n = len < dstsz - 1 ? len : dstsz - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
}

// Walks res->headers line by line without fixed-size stack buffers so long headers are never dropped
static int next_header_span(const mhttp_response *res, const char **cursor, const char **name_p, size_t *name_len, const char **val_p, size_t *val_len)
{
    const char *p;

    if (!res || !res->headers || !cursor)
        return 0;

    p = *cursor;
    if (!p)
    {
        p = strchr(res->headers, '\n');
        if (!p)
            return 0;
        p++;
    }

    while (*p)
    {
        size_t len = strcspn(p, "\n");
        const char *line_end = p + len;
        const char *colon = memchr(p, ':', len);

        *cursor = (*line_end == '\n') ? (line_end + 1) : line_end;

        if (colon && colon > p)
        {
            const char *v = colon + 1;
            const char *vend = line_end;

            while (v < vend && (*v == ' ' || *v == '\t'))
                v++;
            while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t' || vend[-1] == '\r'))
                vend--;

            *name_p = p;
            *name_len = (size_t)(colon - p);
            *val_p = v;
            *val_len = (size_t)(vend - v);
            return 1;
        }

        p = *cursor;
    }

    *cursor = p;
    return 0;
}

int mhttp_response_header(const mhttp_response *res, const char *name, char *out, size_t outsz)
{
    const char *cursor = NULL;
    const char *n, *v;
    size_t nlen, vlen, target_len;

    if (!res || !res->headers || !name || !name[0] || !out || !outsz)
        return 0;

    target_len = strlen(name);

    while (next_header_span(res, &cursor, &n, &nlen, &v, &vlen))
    {
        if (nlen == target_len && mh_ci_ncmp(n, name, nlen) == 0)
        {
            copy_span(out, outsz, v, vlen);
            return 1;
        }
    }

    return 0;
}

int mhttp_response_header_next(const mhttp_response *res, const char **cursor, char *name, size_t namesz, char *val, size_t valsz)
{
    const char *n, *v;
    size_t nlen, vlen;

    if (!next_header_span(res, cursor, &n, &nlen, &v, &vlen))
        return 0;

    copy_span(name, namesz, n, nlen);
    copy_span(val, valsz, v, vlen);
    return 1;
}

const char *mhttp_strerror(mhttp_error code)
{
    switch (code)
    {
        case MHTTP_OK:
            return "no error";
        case MHTTP_ERR_PARAM:
            return "invalid parameter";
        case MHTTP_ERR_URL:
            return "malformed URL";
        case MHTTP_ERR_NOMEM:
            return "out of memory";
        case MHTTP_ERR_DNS:
            return "DNS resolution failed";
        case MHTTP_ERR_CONNECT:
            return "connection failed";
        case MHTTP_ERR_TLS:
            return "TLS handshake failed";
        case MHTTP_ERR_NO_CA:
            return "no valid CA certificates";
        case MHTTP_ERR_SEND:
            return "failed to send request";
        case MHTTP_ERR_RECV:
            return "failed to receive response";
        case MHTTP_ERR_TIMEOUT:
            return "operation timed out";
        case MHTTP_ERR_CANCELLED:
            return "operation cancelled";
        case MHTTP_ERR_PROTOCOL:
            return "protocol error";
        case MHTTP_ERR_TOO_BIG:
            return "response too large";
        case MHTTP_ERR_TOO_MANY_REDIRECTS:
            return "too many redirects";
        case MHTTP_ERR_WRITE_CB:
            return "write callback failed";
        case MHTTP_ERR_HTTP:
            return "HTTP error status";
        case MHTTP_ERR_INIT:
            return "subsystem not initialized";
        case MHTTP_ERR_IO:
            return "file I/O error";
        case MHTTP_ERR_READ_CB:
            return "read callback failed";
        default:
            return "unknown error";
    }
}

const char *mhttp_zlib_version(void)
{
#ifdef MHTTP_WITH_ZLIB
    static MH_THREAD_LOCAL char buf[64];
    snprintf(buf, sizeof buf, "zlib/%s", zlibVersion());
    return buf;
#else
    return "zlib/none";
#endif
}

const char *mhttp_brotli_version(void)
{
#ifdef MHTTP_WITH_BROTLI
    static MH_THREAD_LOCAL char buf[64];
    uint32_t v = BrotliDecoderVersion();
    snprintf(buf, sizeof buf, "brotli/%u.%u.%u", v >> 24, (v >> 12) & 0xfffu, v & 0xfffu);
    return buf;
#else
    return "brotli/none";
#endif
}

const char *mhttp_zstd_version(void)
{
#ifdef MHTTP_WITH_ZSTD
    static MH_THREAD_LOCAL char buf[64];
    snprintf(buf, sizeof buf, "zstd/%s", ZSTD_versionString());
    return buf;
#else
    return "zstd/none";
#endif
}