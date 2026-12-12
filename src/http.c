// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "http.h"
#include "conn.h"
#include "pool.h"
#include "proxy.h"
#include "tls.h"
#include "util.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef MHTTP_WITH_ZLIB
#include <zlib.h>
#endif

#define MH_LINE_MAX 8192
#define MH_HEADERS_MAX 65536
#define MH_DRAIN_MAX 65536      /* redirect bodies up to this size are read to keep the connection */

static int needs_content_length(const mh_message *m)
{
    return m->body_len || !strcmp(m->method, "POST") || !strcmp(m->method, "PUT") || !strcmp(m->method, "PATCH");
}

static int has_header(const char *const *headers, const char *name)
{
    if (!headers)
        return 0;

    for (; *headers; headers++)
        if (mh_header_value(*headers, name))
            return 1;

    return 0;
}

static int want_decompression(const mhttp_request *req, const mh_message *msg)
{
#ifdef MHTTP_WITH_ZLIB
    return req->accept_decompression && !has_header(msg->headers, "Range") && !has_header(msg->headers, "Accept-Encoding");
#else
    (void)req;
    (void)msg;
    return 0;
#endif
}

static const char *accept_encoding_line(const mhttp_request *req, const mh_message *msg)
{
    if (has_header(msg->headers, "Accept-Encoding"))
        return "";

    return want_decompression(req, msg) ? "Accept-Encoding: gzip, deflate\r\n" : "Accept-Encoding: identity\r\n";
}

static void refresh_stall(mh_conn *c, int stall_timeout_ms)
{
    int64_t d = stall_timeout_ms > 0 ? mh_now_ms() + stall_timeout_ms : INT64_MAX;
    mh_conn_set_deadline(c, d);
}

static mhttp_error send_request(mh_conn *c, const mhttp_request *req, const mh_message *msg, const mh_url *url, const mh_route *route, int stall_timeout_ms)
{
    mh_strbuf head = {0};
    mhttp_error e;
    int ok = 1;
    int via_proxy = route->proxy && !url->https; // https goes through a CONNECT tunnel

    // A proxy wants the full URL, a server only the path
    if (via_proxy)
        ok &= mh_sb_addf(&head, "%s http://%s%s HTTP/1.1\r\n", msg->method, url->hostport, url->path);
    else
        ok &= mh_sb_addf(&head, "%s %s HTTP/1.1\r\n", msg->method, url->path);

    if (!has_header(msg->headers, "Host"))
        ok &= mh_sb_addf(&head, "Host: %s\r\n", url->hostport);

    if (!has_header(msg->headers, "User-Agent"))
        ok &= mh_sb_addf(&head, "User-Agent: %s\r\n", req->user_agent ? req->user_agent : MH_DEFAULT_USER_AGENT);

    if (!has_header(msg->headers, "Accept"))
        ok &= mh_sb_addf(&head, "Accept: */*\r\n");

    ok &= mh_sb_addf(&head, "%s", accept_encoding_line(req, msg));

    // HTTP/1.1 connections stay open by default, ask for a close only when nobody reuses them
    if (!route->session && !has_header(msg->headers, "Connection"))
        ok &= mh_sb_addf(&head, "Connection: close\r\n");

    if (route->origin_auth && *route->origin_auth && !has_header(msg->headers, "Authorization"))
    {
        char enc[400];
        mh_base64(route->origin_auth, strlen(route->origin_auth), enc);
        ok &= mh_sb_addf(&head, "Authorization: Basic %s\r\n", enc);
    }

    if (via_proxy && route->proxy->userinfo[0] && !has_header(msg->headers, "Proxy-Authorization"))
    {
        char enc[400];
        mh_base64(route->proxy->userinfo, strlen(route->proxy->userinfo), enc);
        ok &= mh_sb_addf(&head, "Proxy-Authorization: Basic %s\r\n", enc);
    }

    if (msg->headers)
    {
        for (const char *const *h = msg->headers; *h; h++)
            ok &= mh_sb_addf(&head, "%s\r\n", *h);
    }

    if (!has_header(msg->headers, "Content-Length") && needs_content_length(msg))
        ok &= mh_sb_addf(&head, "Content-Length: %llu\r\n", (unsigned long long)msg->body_len);

    ok &= mh_sb_addf(&head, "\r\n");

    if (!ok)
    {
        mh_sb_free(&head);
        return mh_fail(c->res, MHTTP_ERR_NOMEM, "out of memory");
    }

    e = mh_conn_write(c, (const uint8_t *)head.p, head.len);
    mh_sb_free(&head);
    if (e)
        return e;

    refresh_stall(c, stall_timeout_ms);

    if (msg->body_len)
    {
        e = mh_conn_write(c, msg->body, msg->body_len);
        if (e)
            return e;
        refresh_stall(c, stall_timeout_ms);
    }

    return MHTTP_OK;
}

static int is_informational(int status)
{
    return status >= 100 && status < 200 && status != 101;
}

static int is_redirect(int st)
{
    return st == 301 || st == 302 || st == 303 || st == 307 || st == 308;
}

static mhttp_error read_header_fields(mh_conn *c, mh_strbuf *raw, mh_head *h, int stall_timeout_ms)
{
    char line[MH_LINE_MAX];

    for (;;)
    {
        const char *v;
        mhttp_error e = mh_conn_read_line(c, line, sizeof line);

        if (e)
            return e;

        refresh_stall(c, stall_timeout_ms);

        if (!line[0])
            return MHTTP_OK;

        if (raw->len + strlen(line) > MH_HEADERS_MAX)
            return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "headers too large");

        if (!mh_sb_addf(raw, "%s\n", line))
            return mh_fail(c->res, MHTTP_ERR_NOMEM, "out of memory");

        if ((v = mh_header_value(line, "Content-Length")))
        {
            char *endp;
            unsigned long long x = strtoull(v, &endp, 10);

            if (endp != v && x <= (unsigned long long)INT64_MAX)
            {
                // Several different lengths make the body boundary ambiguous (RFC 9112 6.3)
                if (h->content_length >= 0 && h->content_length != (int64_t)x)
                    return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "conflicting Content-Length headers");

                h->content_length = (int64_t)x;
            }
        }
        else if ((v = mh_header_value(line, "Transfer-Encoding")))
        {
            if (mh_ci_contains(v, "chunked"))
                h->chunked = 1;
        }
        else if ((v = mh_header_value(line, "Content-Encoding")))
        {
            if (mh_ci_contains(v, "gzip") || mh_ci_contains(v, "deflate"))
                h->compressed = 1;
        }
        else if ((v = mh_header_value(line, "Location")))
        {
            snprintf(h->location, sizeof h->location, "%s", v);
        }
        else if ((v = mh_header_value(line, "Connection")))
        {
            if (mh_ci_contains(v, "close"))
                h->keepalive = 0;
        }
    }
}

static mhttp_error read_head(mh_conn *c, mhttp_response *res, mh_head *h, int stall_timeout_ms)
{
    char line[MH_LINE_MAX];
    mh_strbuf raw = {0};
    mhttp_error e;

    for (;;)
    {
        e = mh_conn_read_line(c, line, sizeof line);
        if (e)
            goto fail;

        refresh_stall(c, stall_timeout_ms);

        // "HTTP/1.x SSS[ reason]" with exactly three status digits
        if (strncmp(line, "HTTP/1.", 7) != 0 || strlen(line) < 12 || line[7] < '0' || line[7] > '9' || line[8] != ' ' || line[9] < '0' || line[9] > '9' || line[10] < '0' || line[10] > '9' || line[11] < '0' || line[11] > '9' || (line[12] != 0 && line[12] != ' '))
        {
            e = mh_fail(res, MHTTP_ERR_PROTOCOL, "bad status line");
            goto fail;
        }

        h->status = (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
        h->keepalive = (line[7] == '1'); // HTTP/1.1 stays open unless told otherwise
        h->content_length = -1;
        h->chunked = 0;
        h->compressed = 0;
        h->location[0] = 0;

        mh_sb_free(&raw);
        if (!mh_sb_addf(&raw, "%s\n", line))
        {
            e = mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");
            goto fail;
        }

        e = read_header_fields(c, &raw, h, stall_timeout_ms);
        if (e)
            goto fail;

        if (!is_informational(h->status))
            break;
    }

    if (!raw.p)
    {
        e = mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");
        goto fail;
    }

    free(res->headers);
    res->headers = raw.p;
    return MHTTP_OK;

fail:
    mh_sb_free(&raw);
    return e;
}

#ifdef MHTTP_WITH_ZLIB
typedef struct
{
    z_stream zs;
    int zdone;
    int started;
    int raw_tried;
} mh_zdecoder;
#endif

typedef struct
{
    const mhttp_request *req;
    mhttp_response *res;
    int64_t received;
    int64_t total;
    size_t cap;
    int discard; // read and throw away, at most limit bytes
    int64_t limit;
#ifdef MHTTP_WITH_ZLIB
    mh_zdecoder *z;
#endif
} mh_sink;

static mhttp_error sink_append(mh_sink *k, const uint8_t *data, size_t n)
{
    mhttp_response *res = k->res;
    size_t need;

    if (k->req->max_body_size && res->body_len + n > k->req->max_body_size)
        return mh_fail(res, MHTTP_ERR_TOO_BIG, "response exceeds max_body_size");

    need = res->body_len + n + 1;
    if (need < n)
        return mh_fail(res, MHTTP_ERR_NOMEM, "size overflow");

    if (need > k->cap)
    {
        size_t cap = k->cap ? k->cap : 4096;
        uint8_t *grown;

        while (cap < need)
        {
            if (cap > SIZE_MAX / 2)
                return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");
            cap *= 2;
        }

        grown = realloc(res->body, cap);
        if (!grown)
            return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");

        res->body = grown;
        k->cap = cap;
    }

    memcpy(res->body + res->body_len, data, n);
    res->body_len += n;
    res->body[res->body_len] = 0;
    return MHTTP_OK;
}

static mhttp_error sink_emit(mh_sink *k, const uint8_t *data, size_t n)
{
    if (!n)
        return MHTTP_OK;

    if (k->req->on_data)
    {
        if (k->req->on_data(data, n, k->req->on_data_user) != n)
            return mh_fail(k->res, MHTTP_ERR_WRITE_CB, "write callback aborted transfer");
        return MHTTP_OK;
    }

    return sink_append(k, data, n);
}

#ifdef MHTTP_WITH_ZLIB
static int zdecoder_init(mh_zdecoder *z, int windowBits)
{
    memset(&z->zs, 0, sizeof z->zs);
    return inflateInit2(&z->zs, windowBits) == Z_OK;
}

static int zdecoder_fallback_raw(mh_zdecoder *z)
{
    inflateEnd(&z->zs);
    return zdecoder_init(z, -15);
}

static mhttp_error sink_inflate(mh_sink *k, const uint8_t *data, size_t n)
{
    uint8_t out[16384];
    mh_zdecoder *z = k->z;
    z_stream *zs = &z->zs;

    if (z->zdone)
        return MHTTP_OK;

    zs->next_in = (Bytef *)data;
    zs->avail_in = (uInt)n;

    while (zs->avail_in > 0)
    {
        mhttp_error e;
        int r;

        zs->next_out = out;
        zs->avail_out = sizeof out;

        r = inflate(zs, Z_NO_FLUSH);

        if (r == Z_DATA_ERROR && !z->started && !z->raw_tried)
        {
            z->raw_tried = 1;
            if (!zdecoder_fallback_raw(z))
                return mh_fail(k->res, MHTTP_ERR_NOMEM, "cannot init decompressor");

            zs = &z->zs;
            zs->next_in = (Bytef *)data;
            zs->avail_in = (uInt)n;
            continue;
        }

        if (r != Z_OK && r != Z_STREAM_END && r != Z_BUF_ERROR)
            return mh_fail(k->res, MHTTP_ERR_PROTOCOL, "corrupt compressed data (zlib %d)", r);

        z->started = 1;

        e = sink_emit(k, out, sizeof out - zs->avail_out);
        if (e)
            return e;

        if (r == Z_STREAM_END)
        {
            z->zdone = 1;
            break;
        }

        if (r == Z_BUF_ERROR)
        {
            if (zs->avail_in == 0)
                break;

            return mh_fail(k->res, MHTTP_ERR_PROTOCOL, "decompressor stalled with pending input");
        }
    }
    return MHTTP_OK;
}
#endif

static mhttp_error sink_put(mh_sink *k, const uint8_t *data, size_t n)
{
    const mhttp_request *req = k->req;
    mhttp_error e;

    if (!n)
        return MHTTP_OK;

    if (mh_is_cancelled(req))
        return mh_fail_wait(k->res, MHTTP_ERR_CANCELLED);

    if (k->discard)
    {
        k->received += (int64_t)n;
        return k->received > k->limit ? mh_fail(k->res, MHTTP_ERR_TOO_BIG, "body too large to skip") : MHTTP_OK;
    }

#ifdef MHTTP_WITH_ZLIB
    if (k->z)
        e = sink_inflate(k, data, n);
    else
#endif
        e = sink_emit(k, data, n);

    if (e)
        return e;

    k->received += (int64_t)n;

    if (req->on_progress && req->on_progress(k->received, k->total, req->on_progress_user))
        return mh_fail(k->res, MHTTP_ERR_CANCELLED, "aborted by progress callback");

    return MHTTP_OK;
}

static mhttp_error pump(mh_conn *c, mh_sink *k, uint64_t remaining, int stall_timeout_ms, mhttp_error eof_code, const char *eof_msg)
{
    while (remaining)
    {
        const uint8_t *p;
        size_t n;
        size_t want = remaining > SIZE_MAX ? SIZE_MAX : (size_t)remaining;
        mhttp_error e = mh_conn_read_buffered(c, &p, &n, want);

        if (e)
            return e;

        if (!n)
            return mh_fail(c->res, eof_code, "%s", eof_msg);

        refresh_stall(c, stall_timeout_ms);

        e = sink_put(k, p, n);
        if (e)
            return e;

        remaining -= n;
    }
    return MHTTP_OK;
}

static mhttp_error skip_trailers(mh_conn *c, int stall_timeout_ms)
{
    char line[MH_LINE_MAX];

    for (;;)
    {
        mhttp_error e = mh_conn_read_line(c, line, sizeof line);

        if (e)
            return e;

        refresh_stall(c, stall_timeout_ms);

        if (!line[0])
            return MHTTP_OK;
    }
}

static mhttp_error read_body_chunked(mh_conn *c, mh_sink *k, int stall_timeout_ms)
{
    char line[MH_LINE_MAX];

    for (;;)
    {
        char *endp;
        unsigned long long size;
        mhttp_error e = mh_conn_read_line(c, line, sizeof line);

        if (e)
            return e;

        refresh_stall(c, stall_timeout_ms);

        errno = 0;
        size = strtoull(line, &endp, 16);
        if (endp == line || errno == ERANGE || line[0] == '-' || line[0] == '+' ||
            (*endp != 0 && *endp != ';' && *endp != ' ' && *endp != '\t'))
            return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "bad chunk size");

        if (size == 0)
            return skip_trailers(c, stall_timeout_ms);

        e = pump(c, k, size, stall_timeout_ms, MHTTP_ERR_PROTOCOL, "connection closed inside chunk");
        if (e)
            return e;

        e = mh_conn_read_line(c, line, sizeof line);
        if (e)
            return e;

        if (line[0])
            return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "missing CRLF after chunk data");

        refresh_stall(c, stall_timeout_ms);
    }
}

static mhttp_error read_body_until_close(mh_conn *c, mh_sink *k, int stall_timeout_ms)
{
    for (;;)
    {
        const uint8_t *p;
        size_t n;
        mhttp_error e = mh_conn_read_buffered(c, &p, &n, (size_t)INT_MAX);

        if (e)
            return e;

        if (!n)
            return MHTTP_OK;

        refresh_stall(c, stall_timeout_ms);

        e = sink_put(k, p, n);
        if (e)
            return e;
    }
}

static mhttp_error read_body(mh_conn *c, const mhttp_request *req, mhttp_response *res, const mh_head *h, int stall_timeout_ms, int decode)
{
    mh_sink sink = {0};
    mhttp_error e;

    sink.req = req;
    sink.res = res;

    if (!h->chunked && h->content_length > 0)
        sink.total = h->content_length;

#ifdef MHTTP_WITH_ZLIB
    if (decode)
    {
        sink.z = calloc(1, sizeof *sink.z);
        if (!sink.z || !zdecoder_init(sink.z, 15 + 32))
        {
            free(sink.z);
            return mh_fail(res, MHTTP_ERR_NOMEM, "cannot init decompressor");
        }
    }
#else
    (void)decode;
#endif

    if (h->chunked)
        e = read_body_chunked(c, &sink, stall_timeout_ms);
    else if (h->content_length >= 0)
        e = pump(c, &sink, (uint64_t)h->content_length, stall_timeout_ms, MHTTP_ERR_RECV, "connection closed before full body received");
    else
        e = read_body_until_close(c, &sink, stall_timeout_ms);

#ifdef MHTTP_WITH_ZLIB
    if (sink.z)
    {
        if (!e && !sink.z->zdone && sink.received > 0)
            e = mh_fail(res, MHTTP_ERR_PROTOCOL, "compressed stream truncated");

        inflateEnd(&sink.z->zs);
        free(sink.z);
    }
#endif

    return e;
}

static int response_has_body(const char *method, int status)
{
    return strcmp(method, "HEAD") != 0 && status != 204 && status != 304 && !(status >= 100 && status < 200);
}

// Reads and drops a small body so that the connection can be used again
static int drain_body(mh_conn *c, const mh_head *h, int stall_timeout_ms)
{
    mhttp_response *res = c->res;
    char saved_error[sizeof res->error];
    mhttp_error saved_code = res->code;
    mh_sink k = {0};
    mhttp_error e;

    if (!h->chunked && (h->content_length < 0 || h->content_length > MH_DRAIN_MAX))
        return 0;

    memcpy(saved_error, res->error, sizeof saved_error);

    k.req = c->req;
    k.res = res;
    k.discard = 1;
    k.limit = MH_DRAIN_MAX;

    if (h->chunked)
        e = read_body_chunked(c, &k, stall_timeout_ms);
    else
        e = pump(c, &k, (uint64_t)h->content_length, stall_timeout_ms, MHTTP_ERR_RECV, "connection closed before full body received");

    // a failed drain only costs the connection, the redirect itself still works
    memcpy(res->error, saved_error, sizeof saved_error);
    res->code = saved_code;
    return e == MHTTP_OK;
}

static int is_idempotent(const char *m)
{
    return !strcmp(m, "GET") || !strcmp(m, "HEAD") || !strcmp(m, "PUT") || !strcmp(m, "DELETE") || !strcmp(m, "OPTIONS") || !strcmp(m, "TRACE");
}

// The connection is in a clean state: the whole response was read and the server did not announce a close
static int can_keep(const mh_conn *c, const mh_head *h, const mh_message *msg, int had_body)
{
    if (!h->keepalive || h->status == 101 || has_header(msg->headers, "Connection"))
        return 0;

    if (c->reof || c->rpos != c->rlen)
        return 0;

    return !had_body || h->chunked || h->content_length >= 0;
}

static void make_key(char *key, size_t size, const mh_url *url, const mh_route *r, const mhttp_request *req)
{
    if (r->proxy && !url->https)
        snprintf(key, size, "proxy|%s", r->proxy->hostport); // one proxy connection serves every host
    else
        snprintf(key, size, "%d|%s|%d|%s", url->https, url->hostport, url->https && req->insecure, r->proxy ? r->proxy->hostport : "-");
}

static mhttp_error open_connection(mh_conn *c, const mh_url *url, const mh_route *route, int64_t connect_deadline)
{
    mhttp_error e = mh_conn_connect(c, route->proxy ? route->proxy : url, connect_deadline);

    if (e)
        return e;

    if (route->proxy && url->https && (e = mh_proxy_tunnel(c, url, route->proxy->userinfo)))
        return e;

    return url->https ? mh_tls_start(c, url) : MHTTP_OK;
}

mhttp_error mh_http_exchange(const mhttp_request *req, const mh_message *msg, const mh_url *url, const mh_route *route, int64_t connect_deadline, int stall_timeout_ms, mhttp_response *res, char *location)
{
    char key[MH_POOL_KEY_MAX];
    mh_conn *c;
    mh_head head;
    mhttp_error e;
    int fresh_only = 0, keep = 0, had_body;

    location[0] = 0;
    make_key(key, sizeof key, url, route, req);

    for (;;)
    {
        int reused = 0;

        c = (route->session && !fresh_only) ? mh_pool_take(route->session, key) : NULL;

        if (c)
        {
            reused = 1;
            mh_conn_bind(c, req, res, route->total_deadline);
            e = MHTTP_OK;
        }
        else
        {
            c = mh_conn_new(req, res, connect_deadline, route->total_deadline);
            if (!c)
                return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");

            e = open_connection(c, url, route, connect_deadline);
        }

        if (!e)
        {
            refresh_stall(c, stall_timeout_ms);
            e = send_request(c, req, msg, url, route, stall_timeout_ms);
        }

        if (!e)
            e = read_head(c, res, &head, stall_timeout_ms);

        /* A kept connection may have been closed by the server in the meantime.
           When that is all that went wrong, the request never got a single
           answer byte, so it is safe to try once more on a new connection */
        if (e && reused && c->rx_bytes == 0 &&
            (e == MHTTP_ERR_SEND || ((e == MHTTP_ERR_RECV || e == MHTTP_ERR_PROTOCOL) && is_idempotent(msg->method))))
        {
            mh_conn_free(c);
            res->error[0] = 0;
            res->code = MHTTP_OK;
            fresh_only = 1;
            continue;
        }
        break;
    }

    if (e)
        goto done;

    res->status = head.status;
    had_body = response_has_body(msg->method, head.status);

    if (req->follow_redirects && is_redirect(head.status) && head.location[0])
    {
        snprintf(location, MH_LOCATION_MAX, "%s", head.location);

        if (!had_body || drain_body(c, &head, stall_timeout_ms))
            keep = can_keep(c, &head, msg, 0);
        goto done;
    }

    if (had_body)
        e = read_body(c, req, res, &head, stall_timeout_ms, want_decompression(req, msg) && head.compressed);

    if (!e)
        keep = can_keep(c, &head, msg, had_body);

done:
    if (keep && route->session)
        mh_pool_put(route->session, key, c);
    else
        mh_conn_free(c);

    return e;
}
