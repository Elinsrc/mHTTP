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

#include <mbedtls/ssl.h>

#ifdef MHTTP_WITH_ZLIB
#include <zlib.h>
#endif

#ifdef MHTTP_WITH_BROTLI
#include <brotli/decode.h>
#endif

#ifdef MHTTP_WITH_ZSTD
#include <zstd.h>
#endif

#define MH_LINE_MAX 8192
#define MH_HEADERS_MAX 65536
#define MH_DRAIN_MAX 65536 /* redirect bodies up to this size are read to keep the connection */
#define MH_UPLOAD_CHUNK 16384

static int needs_content_length(const mh_message *m)
{
    if (m->on_read)
        return m->body_len > 0;

    return m->body_len || !strcmp(m->method, "POST") || !strcmp(m->method, "PUT") || !strcmp(m->method, "PATCH");
}

static int needs_chunked_upload(const mh_message *m)
{
    return m->on_read != NULL && m->body_len == 0;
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

/* Resolves requested decompression flags against the decoders built into the library.
   Range requests opt out so partial byte ranges are never fed into a stream decoder;
   caller-supplied Accept-Encoding still auto-decompresses unless MHTTP_DECOMPRESS_NONE is set */
static int effective_encodings(const mhttp_request *req, const mh_message *msg)
{
    int mask;

    if (!req->accept_decompression || has_header(msg->headers, "Range"))
        return 0;

    if (req->accept_decompression == MHTTP_DECOMPRESS_ALL)
        mask = MHTTP_DECOMPRESS_GZIP | MHTTP_DECOMPRESS_DEFLATE | MHTTP_DECOMPRESS_BR | MHTTP_DECOMPRESS_ZSTD;
    else
        mask = req->accept_decompression;

#ifndef MHTTP_WITH_ZLIB
    mask &= ~(MHTTP_DECOMPRESS_GZIP | MHTTP_DECOMPRESS_DEFLATE);
#endif
#ifndef MHTTP_WITH_BROTLI
    mask &= ~MHTTP_DECOMPRESS_BR;
#endif
#ifndef MHTTP_WITH_ZSTD
    mask &= ~MHTTP_DECOMPRESS_ZSTD;
#endif

    return mask;
}

static int append_accept_encoding(mh_strbuf *head, const mhttp_request *req, const mh_message *msg)
{
    int mask;
    int first = 1;

    if (has_header(msg->headers, "Accept-Encoding"))
        return 1;

    mask = effective_encodings(req, msg);
    if (!mask)
        return mh_sb_addf(head, "Accept-Encoding: identity\r\n");

    if (!mh_sb_addf(head, "Accept-Encoding: "))
        return 0;

    if (mask & MHTTP_DECOMPRESS_GZIP)
    {
        if (!mh_sb_addf(head, "%sgzip", first ? "" : ", "))
            return 0;
        first = 0;
    }
    if (mask & MHTTP_DECOMPRESS_DEFLATE)
    {
        if (!mh_sb_addf(head, "%sdeflate", first ? "" : ", "))
            return 0;
        first = 0;
    }
    if (mask & MHTTP_DECOMPRESS_BR)
    {
        if (!mh_sb_addf(head, "%sbr", first ? "" : ", "))
            return 0;
        first = 0;
    }
    if (mask & MHTTP_DECOMPRESS_ZSTD)
    {
        if (!mh_sb_addf(head, "%szstd", first ? "" : ", "))
            return 0;
        first = 0;
    }

    return mh_sb_addf(head, "\r\n");
}

static void refresh_stall(mh_conn *c, int stall_timeout_ms)
{
    int64_t d = stall_timeout_ms > 0 ? mh_now_ms() + stall_timeout_ms : INT64_MAX;
    mh_conn_set_deadline(c, d);
}

static int is_http_proxy(const mh_route *r)
{
    return r->proxy && (r->proxy->scheme == MH_SCHEME_HTTP || r->proxy->scheme == MH_SCHEME_HTTPS);
}

static mhttp_error stream_body_fixed(mh_conn *c, const mhttp_request *req, const mh_message *msg, int stall_timeout_ms, int *read_started)
{
    uint8_t buf[MH_UPLOAD_CHUNK];
    size_t remaining = msg->body_len;

    while (remaining > 0)
    {
        size_t want = remaining < sizeof buf ? remaining : sizeof buf;
        size_t n;
        mhttp_error e;

        if (mh_is_cancelled(req))
            return mh_fail_wait(c->res, MHTTP_ERR_CANCELLED);

        *read_started = 1;
        n = msg->on_read(buf, want, msg->on_read_user);

        if (n == MHTTP_READ_ABORT || n > want)
            return mh_fail(c->res, MHTTP_ERR_READ_CB, "read callback aborted transfer");
        if (n == 0)
            return mh_fail(c->res, MHTTP_ERR_READ_CB, "read callback hit EOF before body_len");

        e = mh_conn_write(c, buf, n);
        if (e)
            return e;

        refresh_stall(c, stall_timeout_ms);
        remaining -= n;
    }

    return MHTTP_OK;
}

static mhttp_error stream_body_chunked(mh_conn *c, const mhttp_request *req, const mh_message *msg, int stall_timeout_ms, int *read_started)
{
    // Leave 32 bytes ahead of buf so each chunk header+data+CRLF goes out in a single write
    uint8_t frame[32 + MH_UPLOAD_CHUNK + 2];
    uint8_t *buf = frame + 32;

    for (;;)
    {
        char hdr[32];
        int hlen;
        size_t n;
        mhttp_error e;

        if (mh_is_cancelled(req))
            return mh_fail_wait(c->res, MHTTP_ERR_CANCELLED);

        *read_started = 1;
        n = msg->on_read(buf, MH_UPLOAD_CHUNK, msg->on_read_user);

        if (n == MHTTP_READ_ABORT || n > MH_UPLOAD_CHUNK)
            return mh_fail(c->res, MHTTP_ERR_READ_CB, "read callback aborted transfer");

        if (n == 0)
        {
            e = mh_conn_write(c, (const uint8_t *)"0\r\n\r\n", 5);
            if (e)
                return e;
            refresh_stall(c, stall_timeout_ms);
            return MHTTP_OK;
        }

        hlen = snprintf(hdr, sizeof hdr, "%zx\r\n", n);
        memcpy(buf - hlen, hdr, (size_t)hlen);
        buf[n] = '\r';
        buf[n + 1] = '\n';

        e = mh_conn_write(c, buf - hlen, (size_t)hlen + n + 2);
        if (e)
            return e;

        refresh_stall(c, stall_timeout_ms);
    }
}

static mhttp_error send_request(mh_conn *c, const mhttp_request *req, const mh_message *msg, const mh_url *url, const mh_route *route, int stall_timeout_ms, int *read_started)
{
    mh_strbuf head = {0};
    mhttp_error e;
    int ok = 1;
    int via_proxy = is_http_proxy(route) && !url->https; // https and SOCKS5 use a byte tunnel, not absolute-form requests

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

    ok &= append_accept_encoding(&head, req, msg);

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

    if (route->cookie_header && route->cookie_header[0] && !has_header(msg->headers, "Cookie"))
        ok &= mh_sb_addf(&head, "Cookie: %s\r\n", route->cookie_header);

    if (msg->headers)
    {
        for (const char *const *h = msg->headers; *h; h++)
            ok &= mh_sb_addf(&head, "%s\r\n", *h);
    }

    if (needs_chunked_upload(msg) && !has_header(msg->headers, "Transfer-Encoding"))
        ok &= mh_sb_addf(&head, "Transfer-Encoding: chunked\r\n");
    else if (!has_header(msg->headers, "Content-Length") && needs_content_length(msg))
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

    if (msg->on_read)
    {
        if (msg->body_len > 0)
            return stream_body_fixed(c, req, msg, stall_timeout_ms, read_started);
        return stream_body_chunked(c, req, msg, stall_timeout_ms, read_started);
    }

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

// Match a single encoding token exactly so substrings like "br" inside other names never trigger decompression
static mh_encoding parse_content_encoding(const char *v)
{
    size_t len;

    while (*v == ' ' || *v == '\t')
        v++;

    len = strlen(v);
    while (len > 0 && (v[len - 1] == ' ' || v[len - 1] == '\t'))
        len--;

    if (len == 4 && mh_ci_ncmp(v, "gzip", 4) == 0)
        return MH_ENC_GZIP;
    if (len == 6 && mh_ci_ncmp(v, "x-gzip", 6) == 0)
        return MH_ENC_GZIP;
    if (len == 7 && mh_ci_ncmp(v, "deflate", 7) == 0)
        return MH_ENC_DEFLATE;
    if (len == 2 && mh_ci_ncmp(v, "br", 2) == 0)
        return MH_ENC_BR;
    if (len == 4 && mh_ci_ncmp(v, "zstd", 4) == 0)
        return MH_ENC_ZSTD;

    // Unknown or stacked encodings are left for the caller as-is
    return MH_ENC_NONE;
}

static mh_encoding want_decode_encoding(const mhttp_request *req, const mh_message *msg, mh_encoding enc)
{
    int mask = effective_encodings(req, msg);

    if (enc == MH_ENC_GZIP && (mask & MHTTP_DECOMPRESS_GZIP))
        return enc;
    if (enc == MH_ENC_DEFLATE && (mask & MHTTP_DECOMPRESS_DEFLATE))
        return enc;
    if (enc == MH_ENC_BR && (mask & MHTTP_DECOMPRESS_BR))
        return enc;
    if (enc == MH_ENC_ZSTD && (mask & MHTTP_DECOMPRESS_ZSTD))
        return enc;

    return MH_ENC_NONE;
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
            h->encoding = parse_content_encoding(v);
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

mhttp_error mh_http_read_head(mh_conn *c, mhttp_response *res, mh_head *h, int stall_timeout_ms)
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
        h->encoding = MH_ENC_NONE;
        h->location[0] = 0;

        snprintf(res->http_version, sizeof res->http_version, "HTTP/1.%c", line[7]);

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

typedef struct
{
    mh_encoding enc;
    int done;
    uint64_t bytes_in;
#ifdef MHTTP_WITH_ZLIB
    z_stream zs;
    int started;
    int raw_tried;
#endif
#ifdef MHTTP_WITH_BROTLI
    BrotliDecoderState *br;
#endif
#ifdef MHTTP_WITH_ZSTD
    ZSTD_DStream *zstd;
#endif
} mh_decoder;

typedef struct
{
    const mhttp_request *req;
    mhttp_response *res;
    int64_t received;
    int64_t total;
    size_t cap;
    int discard; // read and throw away, at most limit bytes
    int64_t limit;
    mh_decoder *dec;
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
static int zdecoder_init(mh_decoder *d, int windowBits)
{
    memset(&d->zs, 0, sizeof d->zs);
    return inflateInit2(&d->zs, windowBits) == Z_OK;
}

static int zdecoder_fallback_raw(mh_decoder *d)
{
    inflateEnd(&d->zs);
    return zdecoder_init(d, -15);
}

static mhttp_error sink_zlib(mh_sink *k, const uint8_t *data, size_t n)
{
    uint8_t out[16384];
    mh_decoder *d = k->dec;
    z_stream *zs = &d->zs;

    if (d->done)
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

        // Some servers send raw deflate without a zlib wrapper despite saying "deflate"
        if (r == Z_DATA_ERROR && !d->started && !d->raw_tried)
        {
            d->raw_tried = 1;
            if (!zdecoder_fallback_raw(d))
                return mh_fail(k->res, MHTTP_ERR_NOMEM, "cannot init decompressor");

            zs = &d->zs;
            zs->next_in = (Bytef *)data;
            zs->avail_in = (uInt)n;
            continue;
        }

        if (r != Z_OK && r != Z_STREAM_END && r != Z_BUF_ERROR)
            return mh_fail(k->res, MHTTP_ERR_PROTOCOL, "corrupt compressed data (zlib %d)", r);

        d->started = 1;

        e = sink_emit(k, out, sizeof out - zs->avail_out);
        if (e)
            return e;

        if (r == Z_STREAM_END)
        {
            d->done = 1;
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

#ifdef MHTTP_WITH_BROTLI
static mhttp_error sink_brotli(mh_sink *k, const uint8_t *data, size_t n)
{
    mh_decoder *d = k->dec;
    size_t avail_in = n;
    const uint8_t *next_in = data;

    if (d->done)
        return MHTTP_OK;

    for (;;)
    {
        uint8_t out[16384];
        size_t avail_out = sizeof out;
        uint8_t *next_out = out;
        BrotliDecoderResult r = BrotliDecoderDecompressStream(d->br, &avail_in, &next_in, &avail_out, &next_out, NULL);
        size_t produced = sizeof out - avail_out;

        if (produced)
        {
            mhttp_error e = sink_emit(k, out, produced);
            if (e)
                return e;
        }

        if (r == BROTLI_DECODER_RESULT_SUCCESS)
        {
            d->done = 1;
            return MHTTP_OK;
        }

        if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT)
            continue;

        if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT)
            return MHTTP_OK;

        return mh_fail(k->res, MHTTP_ERR_PROTOCOL, "corrupt brotli data (%s)", BrotliDecoderErrorString(BrotliDecoderGetErrorCode(d->br)));
    }
}
#endif

#ifdef MHTTP_WITH_ZSTD
static mhttp_error sink_zstd(mh_sink *k, const uint8_t *data, size_t n)
{
    mh_decoder *d = k->dec;
    ZSTD_inBuffer in = { data, n, 0 };

    for (;;)
    {
        uint8_t out_buf[16384];
        ZSTD_outBuffer out = { out_buf, sizeof out_buf, 0 };
        size_t ret = ZSTD_decompressStream(d->zstd, &out, &in);

        if (ZSTD_isError(ret))
            return mh_fail(k->res, MHTTP_ERR_PROTOCOL, "corrupt zstd data (%s)", ZSTD_getErrorName(ret));

        if (out.pos)
        {
            mhttp_error e = sink_emit(k, out_buf, out.pos);
            if (e)
                return e;
        }

        // ret == 0 means the current zstd frame is complete; keep looping if the output buffer was filled
        d->done = (ret == 0);
        if (in.pos == in.size && out.pos < out.size)
            break;
    }
    return MHTTP_OK;
}
#endif

static mh_decoder *decoder_new(mh_encoding enc)
{
    mh_decoder *d = calloc(1, sizeof *d);

    if (!d)
        return NULL;

    d->enc = enc;

    switch (enc)
    {
#ifdef MHTTP_WITH_ZLIB
    case MH_ENC_GZIP:
    case MH_ENC_DEFLATE:
        // 15 + 32 accepts both zlib and gzip headers automatically
        if (!zdecoder_init(d, 15 + 32))
            goto fail;
        return d;
#endif
#ifdef MHTTP_WITH_BROTLI
    case MH_ENC_BR:
        d->br = BrotliDecoderCreateInstance(NULL, NULL, NULL);
        if (!d->br)
            goto fail;
        return d;
#endif
#ifdef MHTTP_WITH_ZSTD
    case MH_ENC_ZSTD:
        d->zstd = ZSTD_createDStream();
        if (!d->zstd)
            goto fail;
        ZSTD_initDStream(d->zstd);
        return d;
#endif
    default:
        break;
    }

fail:
    free(d);
    return NULL;
}

static void decoder_free(mh_decoder *d)
{
    if (!d)
        return;

#ifdef MHTTP_WITH_ZLIB
    if (d->enc == MH_ENC_GZIP || d->enc == MH_ENC_DEFLATE)
        inflateEnd(&d->zs);
#endif
#ifdef MHTTP_WITH_BROTLI
    if (d->br)
        BrotliDecoderDestroyInstance(d->br);
#endif
#ifdef MHTTP_WITH_ZSTD
    if (d->zstd)
        ZSTD_freeDStream(d->zstd);
#endif
    free(d);
}

static mhttp_error sink_decode(mh_sink *k, const uint8_t *data, size_t n)
{
    k->dec->bytes_in += n;

    switch (k->dec->enc)
    {
#ifdef MHTTP_WITH_ZLIB
    case MH_ENC_GZIP:
    case MH_ENC_DEFLATE:
        return sink_zlib(k, data, n);
#endif
#ifdef MHTTP_WITH_BROTLI
    case MH_ENC_BR:
        return sink_brotli(k, data, n);
#endif
#ifdef MHTTP_WITH_ZSTD
    case MH_ENC_ZSTD:
        return sink_zstd(k, data, n);
#endif
    default:
        return sink_emit(k, data, n);
    }
}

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

    if (k->dec)
        e = sink_decode(k, data, n);
    else
        e = sink_emit(k, data, n);

    if (e)
        return e;

    k->received += (int64_t)n;
    k->res->raw_body_len = (uint64_t)k->received;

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

static mhttp_error read_body(mh_conn *c, const mhttp_request *req, mhttp_response *res, const mh_head *h, int stall_timeout_ms, mh_encoding decode)
{
    mh_sink sink = {0};
    mhttp_error e;

    sink.req = req;
    sink.res = res;

    if (!h->chunked && h->content_length > 0)
        sink.total = h->content_length;

    if (decode != MH_ENC_NONE)
    {
        sink.dec = decoder_new(decode);
        if (!sink.dec)
            return mh_fail(res, MHTTP_ERR_NOMEM, "cannot init decompressor");

        // Expose decompression flag before progress callbacks run
        res->decompressed = 1;
    }

    if (h->chunked)
        e = read_body_chunked(c, &sink, stall_timeout_ms);
    else if (h->content_length >= 0)
        e = pump(c, &sink, (uint64_t)h->content_length, stall_timeout_ms, MHTTP_ERR_RECV, "connection closed before full body received");
    else
        e = read_body_until_close(c, &sink, stall_timeout_ms);

    res->raw_body_len = (uint64_t)sink.received;
    res->decompressed = (sink.dec != NULL && sink.dec->bytes_in > 0);

    if (sink.dec)
    {
        // An empty compressed body (0 input bytes) has no stream trailer; otherwise require clean completion
        if (!e && !sink.dec->done && sink.dec->bytes_in > 0)
            e = mh_fail(res, MHTTP_ERR_PROTOCOL, "compressed stream truncated");

        decoder_free(sink.dec);
    }

    return e;
}

int mh_http_response_has_body(const char *method, int status)
{
    return strcmp(method, "HEAD") != 0 && status != 204 && status != 304 && !(status >= 100 && status < 200);
}

// Reads and drops a small body so that the connection can be used again
int mh_http_drain_body(mh_conn *c, const mh_head *h, int stall_timeout_ms)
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

mhttp_error mh_http_read_body_bytes(mh_conn *c, const mhttp_request *req, mhttp_response *res, const mh_head *h, int stall_timeout_ms)
{
    mh_message msg = {0};
    return read_body(c, req, res, h, stall_timeout_ms, want_decode_encoding(req, &msg, h->encoding));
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

static uint64_t fnv1a_bytes(uint64_t h, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++)
    {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t fnv1a_str(uint64_t h, const char *s)
{
    h = fnv1a_bytes(h, s ? s : "", s ? strlen(s) + 1 : 1);
    return h;
}

// Separates pooled TLS connections that use different client certs or SPKI pins
static uint64_t tls_identity_hash(const mhttp_request *req)
{
    uint64_t h = 14695981039346656037ULL;

    h = fnv1a_str(h, req->client_cert_path);
    h = fnv1a_str(h, req->client_key_path);
    if (req->client_cert_pem)
    {
        size_t len = req->client_cert_pem_len ? req->client_cert_pem_len : strlen((const char *)req->client_cert_pem);
        h = fnv1a_bytes(h, req->client_cert_pem, len);
    }
    if (req->client_key_pem)
    {
        size_t len = req->client_key_pem_len ? req->client_key_pem_len : strlen((const char *)req->client_key_pem);
        h = fnv1a_bytes(h, req->client_key_pem, len);
    }
    h = fnv1a_str(h, req->client_key_password);
    h = fnv1a_str(h, req->pinned_public_key);
    return h;
}

// Separates pooled connections when custom --resolve overrides differ
static uint64_t resolve_hash(const mhttp_request *req)
{
    uint64_t h = 14695981039346656037ULL;

    if (!req || !req->resolve)
        return 0;

    for (size_t i = 0; req->resolve[i]; i++)
        h = fnv1a_str(h, req->resolve[i]);

    return h;
}

static void make_key(char *key, size_t size, const mh_url *url, const mh_route *r, const mhttp_request *req)
{
    int proxy_tls = r->proxy && r->proxy->scheme == MH_SCHEME_HTTPS;
    unsigned long long rhash = (unsigned long long)resolve_hash(req);

    if (is_http_proxy(r) && !url->https)
        snprintf(key, size, "proxy|%016llx|%d|%s|%d", rhash, (int)r->proxy->scheme, r->proxy->hostport, proxy_tls && req->insecure); // one HTTP(S) proxy connection serves every plain HTTP host
    else
        snprintf(key, size, "%d|%016llx|%016llx|%s|%d|%d|%s", url->https, url->https ? (unsigned long long)tls_identity_hash(req) : 0ULL, rhash, url->hostport, (url->https || proxy_tls) && req->insecure, r->proxy ? (int)r->proxy->scheme : 0, r->proxy ? r->proxy->hostport : "-");
}

mhttp_error mh_http_open_conn(mh_conn *c, const mh_url *url, const mh_route *route, int64_t connect_deadline)
{
    mhttp_error e = mh_conn_connect(c, route->proxy ? route->proxy : url, connect_deadline);

    if (e)
        return e;

    if (route->proxy)
    {
        if (route->proxy->scheme == MH_SCHEME_SOCKS5 || route->proxy->scheme == MH_SCHEME_SOCKS5H)
        {
            e = mh_proxy_socks5(c, url, route->proxy->userinfo, route->proxy->scheme == MH_SCHEME_SOCKS5H);
            if (e)
                return e;
        }
        else
        {
            if (route->proxy->scheme == MH_SCHEME_HTTPS && (e = mh_tls_start_proxy(c, route->proxy)))
                return e;

            // Tunnel TLS and WebSocket connections so HTTP proxies never strip Upgrade headers
            if ((url->https || url->scheme == MH_SCHEME_WS) && (e = mh_proxy_tunnel(c, url, route->proxy->userinfo)))
                return e;
        }
    }

    return url->https ? mh_tls_start(c, url) : MHTTP_OK;
}

mhttp_error mh_http_exchange(const mhttp_request *req, const mh_message *msg, const mh_url *url, const mh_route *route, int64_t connect_deadline, int stall_timeout_ms, mhttp_response *res, char *location)
{
    char key[MH_POOL_KEY_MAX];
    mh_conn *c;
    mh_head head;
    mhttp_error e;
    int64_t exchange_start = mh_now_ms();
    int fresh_only = 0, keep = 0, had_body;

    location[0] = 0;
    res->raw_body_len = 0;
    res->decompressed = 0;
    res->http_version[0] = 0;
    res->tls_version[0] = 0;
    res->tls_cipher[0] = 0;
    res->ttfb_ms = 0;
    make_key(key, sizeof key, url, route, req);

    for (;;)
    {
        int reused = 0;
        int read_started = 0;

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

            e = mh_http_open_conn(c, url, route, connect_deadline);
        }

        if (!e)
        {
            refresh_stall(c, stall_timeout_ms);
            e = send_request(c, req, msg, url, route, stall_timeout_ms, &read_started);
        }

        if (!e)
            e = mh_http_read_head(c, res, &head, stall_timeout_ms);

        /* A kept connection may have been closed by the server in the meantime.
           When that is all that went wrong, the request never got a single
           answer byte, so it is safe to try once more on a new connection
           (unless a non-rewindable on_read callback was already called) */
        if (e && reused && !read_started && c->rx_bytes == 0 &&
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

    {
        int64_t ttfb = mh_now_ms() - exchange_start;
        res->ttfb_ms = ttfb > 0 ? (int)ttfb : 0;
    }

    if (c->tls.on)
    {
        const char *ver = mbedtls_ssl_get_version(&c->tls.ssl);
        const char *cipher = mbedtls_ssl_get_ciphersuite(&c->tls.ssl);

        snprintf(res->tls_version, sizeof res->tls_version, "%s", ver ? ver : "");
        snprintf(res->tls_cipher, sizeof res->tls_cipher, "%s", cipher ? cipher : "");
    }

    res->status = head.status;
    had_body = mh_http_response_has_body(msg->method, head.status);

    if (req->follow_redirects && is_redirect(head.status) && head.location[0])
    {
        snprintf(location, MH_LOCATION_MAX, "%s", head.location);

        if (!had_body || mh_http_drain_body(c, &head, stall_timeout_ms))
            keep = can_keep(c, &head, msg, 0);
        goto done;
    }

    if (had_body)
        e = read_body(c, req, res, &head, stall_timeout_ms, want_decode_encoding(req, msg, head.encoding));

    if (!e)
        keep = can_keep(c, &head, msg, had_body);

done:
    if (keep && route->session)
        mh_pool_put(route->session, key, c);
    else
        mh_conn_free(c);

    return e;
}