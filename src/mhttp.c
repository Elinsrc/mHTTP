// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "mHTTP.h"
#include "ca.h"
#include "conn.h"
#include "http.h"
#include "multipart.h"
#include "platform.h"
#include "pool.h"
#include "proxy.h"
#include "threading.h"
#include "url.h"
#include "util.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

#define DEFAULT_TIMEOUT_MS 10000
#define DEFAULT_MAX_REDIRECTS 5
#define DEFAULT_MAX_BODY (64u * 1024u * 1024u)
#define DEFAULT_RETRY_DELAY_MS 500
#define DEFAULT_RETRY_MAX_DELAY_MS 30000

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

static int valid_pinned_keys(const char *pins)
{
    const char *p = pins;
    int count = 0;

    while (*p)
    {
        const char *semi = strchr(p, ';');
        const char *end = semi ? semi : p + strlen(p);

        while (p < end && (*p == ' ' || *p == '\t'))
            p++;
        while (end > p && (end[-1] == ' ' || end[-1] == '\t'))
            end--;

        if (end > p)
        {
            if ((size_t)(end - p) <= 8 || strncmp(p, "sha256//", 8) != 0)
                return 0;
            count++;
        }

        p = semi ? semi + 1 : end;
    }

    return count > 0;
}

static int header_list_has(const char *const *headers, const char *name)
{
    if (!headers)
        return 0;

    for (size_t i = 0; headers[i]; i++)
        if (mh_header_value(headers[i], name))
            return 1;

    return 0;
}

static mhttp_error validate_request(const mhttp_request *req, mhttp_response *res)
{
    int has_cert, has_key;
    int body_sources = (req->body != NULL) + (req->on_read != NULL) + (req->multipart != NULL);

    if (req->method && !valid_method(req->method))
        return mh_fail(res, MHTTP_ERR_PARAM, "invalid HTTP method");

    if (body_sources > 1)
        return mh_fail(res, MHTTP_ERR_PARAM, "cannot combine body, on_read and multipart");

    if (req->client_cert_path && req->client_cert_pem)
        return mh_fail(res, MHTTP_ERR_PARAM, "cannot set both client_cert_path and client_cert_pem");

    if (req->client_key_path && req->client_key_pem)
        return mh_fail(res, MHTTP_ERR_PARAM, "cannot set both client_key_path and client_key_pem");

    has_cert = (req->client_cert_path != NULL || req->client_cert_pem != NULL);
    has_key = (req->client_key_path != NULL || req->client_key_pem != NULL);
    if (has_cert != has_key)
        return mh_fail(res, MHTTP_ERR_PARAM, "client certificate requires both cert and key");

    if (req->pinned_public_key && req->pinned_public_key[0] && !valid_pinned_keys(req->pinned_public_key))
        return mh_fail(res, MHTTP_ERR_PARAM, "invalid pinned_public_key; expected sha256//<base64>");

    for (size_t i = 0; req->resolve && req->resolve[i]; i++)
    {
        if (!mh_resolve_entry_valid(req->resolve[i]))
            return mh_fail(res, MHTTP_ERR_PARAM, "invalid resolve entry: %s", req->resolve[i]);
    }

    for (size_t i = 0; req->headers && req->headers[i]; i++)
    {
        if (!valid_header(req->headers[i]))
            return mh_fail(res, MHTTP_ERR_PARAM, "invalid header: %s", req->headers[i]);

        if (req->on_read && req->body_len == 0 && mh_header_value(req->headers[i], "Content-Length"))
            return mh_fail(res, MHTTP_ERR_PARAM, "set body_len instead of Content-Length when using on_read");

        if (req->multipart && mh_header_value(req->headers[i], "Content-Length"))
            return mh_fail(res, MHTTP_ERR_PARAM, "Content-Length is managed automatically for multipart");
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

static const char **append_header_line(const char *const *headers, const char *extra)
{
    size_t n = 0;
    const char **out;

    if (headers)
        while (headers[n])
            n++;

    out = malloc((n + 2) * sizeof *out);
    if (!out)
        return NULL;

    for (size_t i = 0; i < n; i++)
        out[i] = headers[i];

    out[n] = extra;
    out[n + 1] = NULL;
    return out;
}

static int is_retryable_status(int status)
{
    return status == 429 || status == 502 || status == 503 || status == 504;
}

static int is_idempotent_method(const char *method)
{
    const char *m = method ? method : "GET";
    return !strcmp(m, "GET") || !strcmp(m, "HEAD") || !strcmp(m, "PUT") || !strcmp(m, "DELETE") || !strcmp(m, "OPTIONS") || !strcmp(m, "TRACE");
}

static int64_t days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    {
        int era = (y >= 0 ? y : y - 399) / 400;
        unsigned yoe = (unsigned)(y - era * 400);
        unsigned doy = (153u * (unsigned)(m + (m > 2 ? -3 : 9)) + 2u) / 5u + (unsigned)d - 1u;
        unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
        return (int64_t)era * 146097 + (int64_t)doe - 719468;
    }
}

static int parse_month(const char *s)
{
    static const char *const months[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };

    for (int i = 0; i < 12; i++)
        if (mh_ci_ncmp(s, months[i], 3) == 0)
            return i + 1;

    return 0;
}

static int parse_uint_span(const char **p, int max_digits, int *out)
{
    const char *s = *p;
    int v = 0, n = 0;

    while (n < max_digits && *s >= '0' && *s <= '9')
    {
        v = v * 10 + (*s - '0');
        s++;
        n++;
    }

    if (n == 0)
        return 0;

    *p = s;
    *out = v;
    return 1;
}

// Parses RFC 9110 HTTP-date (IMF-fixdate, RFC 850, asctime) to UTC Unix seconds
static int parse_http_date_sec(const char *s, int64_t *out_sec)
{
    const char *comma = strchr(s, ',');
    int day = 0, mon = 0, year = 0, hour = 0, min = 0, sec = 0;

    if (comma)
    {
        const char *p = comma + 1;
        while (*p == ' ' || *p == '\t')
            p++;

        if (!parse_uint_span(&p, 2, &day) || (*p != ' ' && *p != '-'))
            return 0;
        p++;

        mon = parse_month(p);
        if (!mon)
            return 0;
        p += 3;

        if (*p != ' ' && *p != '-')
            return 0;
        p++;

        if (!parse_uint_span(&p, 4, &year))
            return 0;
        if (year < 100)
            year += (year < 70) ? 2000 : 1900;

        while (*p == ' ')
            p++;

        if (!parse_uint_span(&p, 2, &hour) || *p != ':')
            return 0;
        p++;
        if (!parse_uint_span(&p, 2, &min) || *p != ':')
            return 0;
        p++;
        if (!parse_uint_span(&p, 2, &sec))
            return 0;
    }
    else
    {
        const char *p = s;
        while (*p && *p != ' ')
            p++;
        while (*p == ' ')
            p++;

        mon = parse_month(p);
        if (!mon)
            return 0;
        p += 3;

        while (*p == ' ')
            p++;
        if (!parse_uint_span(&p, 2, &day))
            return 0;
        while (*p == ' ')
            p++;

        if (!parse_uint_span(&p, 2, &hour) || *p != ':')
            return 0;
        p++;
        if (!parse_uint_span(&p, 2, &min) || *p != ':')
            return 0;
        p++;
        if (!parse_uint_span(&p, 2, &sec))
            return 0;

        while (*p == ' ')
            p++;
        if (!parse_uint_span(&p, 4, &year))
            return 0;
    }

    if (year < 1970 || mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 60)
        return 0;

    *out_sec = days_from_civil(year, mon, day) * 86400 + (int64_t)hour * 3600 + (int64_t)min * 60 + sec;
    return 1;
}

// Parses Retry-After (seconds or HTTP-date); returns >= 0 ms if present and valid, or -1
static int parse_retry_after_ms(const mhttp_response *res, int max_delay_ms)
{
    char val[128];
    const char *p;
    size_t len;
    int all_digits = 1;

    if (mhttp_response_header(res, "Retry-After", val, sizeof val) <= 0)
        return -1;

    p = val;
    while (*p == ' ' || *p == '\t')
        p++;

    len = strlen(p);
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t'))
        len--;

    if (len == 0)
        return -1;

    for (size_t i = 0; i < len; i++)
    {
        if (p[i] < '0' || p[i] > '9')
        {
            all_digits = 0;
            break;
        }
    }

    if (all_digits)
    {
        char *endp = NULL;
        unsigned long long secs;

        errno = 0;
        secs = strtoull(p, &endp, 10);
        if (errno == ERANGE || secs > (unsigned long long)(max_delay_ms / 1000))
            return max_delay_ms;

        {
            int ms = (int)(secs * 1000ULL);
            return ms > max_delay_ms ? max_delay_ms : ms;
        }
    }

    {
        int64_t target_sec = 0;
        if (parse_http_date_sec(p, &target_sec))
        {
            int64_t now_sec = (int64_t)time(NULL);
            int64_t diff_sec = target_sec - now_sec;

            if (diff_sec <= 0)
                return 0;
            if (diff_sec > (int64_t)(max_delay_ms / 1000))
                return max_delay_ms;

            {
                int ms = (int)(diff_sec * 1000);
                return ms > max_delay_ms ? max_delay_ms : ms;
            }
        }
    }

    return -1;
}

static int compute_retry_delay_ms(const mhttp_request *req, const mhttp_response *res, int attempt)
{
    int base = req->retry_delay_ms > 0 ? req->retry_delay_ms : DEFAULT_RETRY_DELAY_MS;
    int cap = req->retry_max_delay_ms > 0 ? req->retry_max_delay_ms : DEFAULT_RETRY_MAX_DELAY_MS;
    int shift;
    int64_t delay;

    if (res && res->status > 0)
    {
        int ra = parse_retry_after_ms(res, cap);
        if (ra >= 0)
            return ra;
    }

    shift = attempt < 20 ? attempt : 20;
    delay = (int64_t)base << shift;
    if (delay > cap)
        delay = cap;

    // +/- 20% jitter so multiple clients retrying together spread out
    if (delay >= 5)
    {
        uint64_t seed = (uint64_t)mh_now_ms() ^ ((uint64_t)(uintptr_t)res >> 4) ^ (uint64_t)(attempt * 2654435761u);
        int64_t span = delay / 5;
        int64_t offset = (int64_t)(seed % (uint64_t)(span * 2 + 1)) - span;
        delay += offset;
        if (delay < 0)
            delay = 0;
        if (delay > cap)
            delay = cap;
    }

    return (int)delay;
}

// Sleeps in short slices so cancellation callbacks and total_deadline take effect promptly.
// Returns 1 if finished, 0 if cancelled, -1 if total_deadline expired
static int sleep_interruptible(const mhttp_request *req, int delay_ms, int64_t total_deadline)
{
    int64_t end = mh_now_ms() + delay_ms;

    if (total_deadline != INT64_MAX && end >= total_deadline)
        return -1;

    for (;;)
    {
        int64_t now;
        int64_t rem;

        if (mh_is_cancelled(req))
            return 0;

        now = mh_now_ms();
        if (total_deadline != INT64_MAX && now >= total_deadline)
            return -1;

        rem = end - now;
        if (rem <= 0)
            return 1;

        mh_sleep_ms(rem > 50 ? 50 : (int)rem);
    }
}

typedef struct
{
    mhttp_read_fn orig_read;
    void *orig_read_user;
    int read_called;

    const mhttp_request *orig_req;
    const mhttp_response *res;
    mhttp_write_fn orig_data;
    void *orig_data_user;
    mhttp_progress_fn orig_progress;
    void *orig_progress_user;
    int retries_left;
    int data_forwarded;
} retry_guard_ctx;

static size_t guarded_on_read(void *dst, size_t max_len, void *user)
{
    retry_guard_ctx *ctx = (retry_guard_ctx *)user;
    ctx->read_called = 1;
    return ctx->orig_read(dst, max_len, ctx->orig_read_user);
}

static size_t guarded_on_data(const void *data, size_t len, void *user)
{
    retry_guard_ctx *ctx = (retry_guard_ctx *)user;

    // Drain retryable HTTP error bodies silently instead of corrupting the caller's stream
    if (ctx->retries_left > 0 && is_retryable_status(ctx->res->status))
        return len;

    ctx->data_forwarded = 1;
    return ctx->orig_data(data, len, ctx->orig_data_user);
}

static int guarded_on_progress(int64_t now, int64_t total, void *user)
{
    retry_guard_ctx *ctx = (retry_guard_ctx *)user;

    if (ctx->retries_left > 0 && is_retryable_status(ctx->res->status))
        return mh_is_cancelled(ctx->orig_req);

    return ctx->orig_progress(now, total, ctx->orig_progress_user);
}

static int should_retry(const mhttp_request *req, mhttp_error e, const mhttp_response *res, const retry_guard_ctx *guard)
{
    const char *eff_method = req->method ? req->method : (req->multipart ? "POST" : "GET");

    if (guard->retries_left <= 0 || guard->read_called || guard->data_forwarded)
        return 0;

    if (e == MHTTP_OK)
        return is_retryable_status(res->status);

    // DNS / connect failures never sent any request bytes, so any method can retry safely
    if (e == MHTTP_ERR_DNS || e == MHTTP_ERR_CONNECT)
        return 1;

    if (e == MHTTP_ERR_TIMEOUT || e == MHTTP_ERR_SEND || e == MHTTP_ERR_RECV || e == MHTTP_ERR_IO)
        return is_idempotent_method(eff_method);

    return 0;
}

static mhttp_error perform_once(const mhttp_request *req, const char *start_url, int64_t total_deadline, mhttp_response *res, int *stream_started)
{
    mhttp_error e = MHTTP_OK;
    mh_message msg;
    mh_mp_reader mp_reader;
    char mp_ct[128] = "";
    const char **mp_headers = NULL;
    const char *const *base_headers = req->headers;
    int mp_active = 0;
    char location[MH_LOCATION_MAX];
    char first_origin[320] = "";
    char first_userinfo[sizeof(((mh_url *)0)->userinfo)] = "";
    const char **safe_headers = NULL;
    int crossed_origin = 0;
    char *url;
    int connect_timeout_ms;
    int stall_timeout_ms;
    int max_redirects;

    memset(res, 0, sizeof *res);
    memset(&mp_reader, 0, sizeof mp_reader);

    msg.method = req->method ? req->method : (req->multipart ? "POST" : "GET");
    msg.headers = req->headers;
    msg.body = req->body;
    msg.body_len = req->body_len;
    msg.on_read = req->on_read;
    msg.on_read_user = req->on_read_user;

    if (req->multipart)
    {
        size_t mp_len = 0;

        mp_active = 1;
        mh_mp_reader_init(&mp_reader, req->multipart, stream_started);
        msg.on_read = mh_mp_reader_read;
        msg.on_read_user = &mp_reader;
        msg.body = NULL;
        msg.body_len = mh_multipart_total_size(req->multipart, &mp_len) ? mp_len : 0;

        if (!header_list_has(req->headers, "Content-Type"))
        {
            snprintf(mp_ct, sizeof mp_ct, "Content-Type: multipart/form-data; boundary=%s", mhttp_multipart_boundary(req->multipart));
            mp_headers = append_header_line(req->headers, mp_ct);
            if (!mp_headers)
                return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");

            base_headers = mp_headers;
            msg.headers = mp_headers;
        }
    }

    connect_timeout_ms = req->connect_timeout_ms > 0 ? req->connect_timeout_ms : (req->timeout_ms > 0 ? req->timeout_ms : DEFAULT_TIMEOUT_MS);

    stall_timeout_ms = req->timeout_ms;

    max_redirects = req->max_redirects > 0 ? req->max_redirects : DEFAULT_MAX_REDIRECTS;

    url = mh_strdup(start_url);
    if (!url)
    {
        free(mp_headers);
        return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");
    }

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
            if (base_headers)
            {
                safe_headers = strip_sensitive_headers(base_headers);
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

            // Drop injected multipart Content-Type when switching to GET
            if (mp_headers)
            {
                base_headers = req->headers;
                if (!crossed_origin)
                {
                    msg.headers = req->headers;
                }
                else
                {
                    free(safe_headers);
                    safe_headers = req->headers ? strip_sensitive_headers(req->headers) : NULL;
                    msg.headers = safe_headers;
                }
            }
        }
    }

    if (mp_active)
        mh_mp_reader_cleanup(&mp_reader);

    free(url);
    free(mp_headers);
    free(safe_headers);

    if (e)
    {
        free(res->body);
        res->body = NULL;
        res->body_len = 0;
    }
    return e;
}

static mhttp_error perform_url(const mhttp_request *req, const char *start_url, mhttp_response *res)
{
    int64_t total_deadline = req->total_timeout_ms > 0 ? mh_now_ms() + req->total_timeout_ms : INT64_MAX;
    int max_retries = req->max_retries > 0 ? req->max_retries : 0;
    mhttp_error e;

    if (max_retries == 0)
    {
        e = perform_once(req, start_url, total_deadline, res, NULL);
        return e ? e : finalize(res);
    }

    for (int attempt = 0;; attempt++)
    {
        mhttp_request attempt_req = *req;
        retry_guard_ctx guard = {0};
        int delay_ms;
        int sleep_rc;

        guard.orig_req = req;
        guard.res = res;
        guard.retries_left = max_retries - attempt;

        if (req->on_read)
        {
            guard.orig_read = req->on_read;
            guard.orig_read_user = req->on_read_user;
            attempt_req.on_read = guarded_on_read;
            attempt_req.on_read_user = &guard;
        }
        if (req->on_data)
        {
            guard.orig_data = req->on_data;
            guard.orig_data_user = req->on_data_user;
            attempt_req.on_data = guarded_on_data;
            attempt_req.on_data_user = &guard;
        }
        if (req->on_progress)
        {
            guard.orig_progress = req->on_progress;
            guard.orig_progress_user = req->on_progress_user;
            attempt_req.on_progress = guarded_on_progress;
            attempt_req.on_progress_user = &guard;
        }

        e = perform_once(&attempt_req, start_url, total_deadline, res, &guard.read_called);

        if (!should_retry(req, e, res, &guard))
            return e ? e : finalize(res);

        delay_ms = compute_retry_delay_ms(req, res, attempt);
        sleep_rc = sleep_interruptible(req, delay_ms, total_deadline);

        if (sleep_rc <= 0)
        {
            mhttp_response_free(res);
            if (sleep_rc == 0)
                return mh_fail(res, MHTTP_ERR_CANCELLED, "operation cancelled");
            return mh_fail(res, MHTTP_ERR_TIMEOUT, "request timed out");
        }

        mhttp_response_free(res);
    }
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