// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "mHTTP.h"
#include "conn.h"
#include "http.h"
#include "platform.h"
#include "pool.h"
#include "proxy.h"
#include "url.h"
#include "util.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/ssl.h>
#include <psa/crypto.h>

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define WS_DEFAULT_MAX_FRAME (16u * 1024u * 1024u)
#define WS_DEFAULT_STALL_MS 10000

struct mhttp_ws
{
    mh_conn *conn;
    mhttp_request req_meta;
    mhttp_response res_state;
    int64_t total_deadline;
    int stall_timeout_ms;
    char *subprotocol;
    int auto_pong;
    size_t max_frame_size;
    int open;
    int close_sent;
    int close_received;
};

static uint32_t ws_rotl32(uint32_t v, unsigned int bits)
{
    return (v << bits) | (v >> (32u - bits));
}

static void ws_sha1(const unsigned char *data, size_t len, unsigned char out[20])
{
    uint32_t h0 = 0x67452301u;
    uint32_t h1 = 0xEFCDAB89u;
    uint32_t h2 = 0x98BADCFEu;
    uint32_t h3 = 0x10325476u;
    uint32_t h4 = 0xC3D2E1F0u;
    size_t padded_len;
    unsigned char *buf;
    uint64_t bit_len;

    padded_len = ((len + 8u) / 64u + 1u) * 64u;
    buf = calloc(1, padded_len);
    if (!buf)
    {
        memset(out, 0, 20);
        return;
    }

    if (len > 0)
        memcpy(buf, data, len);
    buf[len] = 0x80u;

    bit_len = (uint64_t)len * 8u;
    for (int i = 0; i < 8; i++)
        buf[padded_len - 1u - (size_t)i] = (unsigned char)((bit_len >> (i * 8)) & 0xFFu);

    for (size_t off = 0; off < padded_len; off += 64u)
    {
        uint32_t w[80];
        uint32_t a = h0;
        uint32_t b = h1;
        uint32_t c = h2;
        uint32_t d = h3;
        uint32_t e = h4;

        for (int i = 0; i < 16; i++)
        {
            size_t p = off + (size_t)i * 4u;
            w[i] = ((uint32_t)buf[p] << 24)
                | ((uint32_t)buf[p + 1] << 16)
                | ((uint32_t)buf[p + 2] << 8)
                | (uint32_t)buf[p + 3];
        }

        for (int i = 16; i < 80; i++)
            w[i] = ws_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);

        for (int i = 0; i < 80; i++)
        {
            uint32_t f, k, temp;

            if (i < 20)
            {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999u;
            }
            else if (i < 40)
            {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            }
            else if (i < 60)
            {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            }
            else
            {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }

            temp = ws_rotl32(a, 5u) + f + e + k + w[i];
            e = d;
            d = c;
            c = ws_rotl32(b, 30u);
            b = a;
            a = temp;
        }

        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
        h4 += e;
    }

    free(buf);

    {
        uint32_t hs[5] = { h0, h1, h2, h3, h4 };

        for (int i = 0; i < 5; i++)
        {
            out[i * 4] = (unsigned char)((hs[i] >> 24) & 0xFFu);
            out[i * 4 + 1] = (unsigned char)((hs[i] >> 16) & 0xFFu);
            out[i * 4 + 2] = (unsigned char)((hs[i] >> 8) & 0xFFu);
            out[i * 4 + 3] = (unsigned char)(hs[i] & 0xFFu);
        }
    }
}

static int ws_has_header(const char *const *headers, const char *name)
{
    if (!headers)
        return 0;

    for (; *headers; headers++)
    {
        if (mh_header_value(*headers, name))
            return 1;
    }

    return 0;
}

static int ws_header_is_managed(const char *line, int has_origin, int has_proto)
{
    if (mh_header_value(line, "Host")
        || mh_header_value(line, "Upgrade")
        || mh_header_value(line, "Connection")
        || mh_header_value(line, "Sec-WebSocket-Key")
        || mh_header_value(line, "Sec-WebSocket-Version")
        || mh_header_value(line, "Content-Length")
        || mh_header_value(line, "Transfer-Encoding"))
        return 1;

    if (has_origin && mh_header_value(line, "Origin"))
        return 1;

    if (has_proto && mh_header_value(line, "Sec-WebSocket-Protocol"))
        return 1;

    return 0;
}

static const char *ws_trim_range(const char *s, size_t *len_out)
{
    size_t len = strlen(s);

    while (len > 0 && (*s == ' ' || *s == '\t'))
    {
        s++;
        len--;
    }
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;

    *len_out = len;
    return s;
}

static int ws_header_has_token(const char *val, const char *token)
{
    size_t tlen = strlen(token);
    const char *p = val;

    if (!val || !token)
        return 0;

    while (*p)
    {
        const char *comma = strchr(p, ',');
        size_t seg_len = comma ? (size_t)(comma - p) : strlen(p);
        const char *s = p;

        while (seg_len > 0 && (*s == ' ' || *s == '\t'))
        {
            s++;
            seg_len--;
        }
        while (seg_len > 0 && (s[seg_len - 1] == ' ' || s[seg_len - 1] == '\t'))
            seg_len--;

        if (seg_len == tlen && mh_ci_ncmp(s, token, tlen) == 0)
            return 1;

        if (!comma)
            break;
        p = comma + 1;
    }

    return 0;
}

static int ws_list_contains_exact(const char *csv, const char *item)
{
    size_t ilen;
    const char *p;

    if (!csv || !item || !item[0])
        return 0;

    ilen = strlen(item);
    p = csv;

    while (*p)
    {
        const char *comma = strchr(p, ',');
        size_t seg_len = comma ? (size_t)(comma - p) : strlen(p);
        const char *s = p;

        while (seg_len > 0 && (*s == ' ' || *s == '\t'))
        {
            s++;
            seg_len--;
        }
        while (seg_len > 0 && (s[seg_len - 1] == ' ' || s[seg_len - 1] == '\t'))
            seg_len--;

        if (seg_len == ilen && memcmp(s, item, ilen) == 0)
            return 1;

        if (!comma)
            break;
        p = comma + 1;
    }

    return 0;
}

static char *ws_url_string(const mh_url *u)
{
    size_t n = strlen(u->hostport) + strlen(u->path) + 16;
    char *s = malloc(n);

    if (s)
        snprintf(s, n, "%s://%s%s", u->https ? "wss" : "ws", u->hostport, u->path);

    return s;
}

static int64_t ws_deadline_from_ms(int timeout_ms)
{
    return timeout_ms > 0 ? mh_now_ms() + timeout_ms : INT64_MAX;
}

static mhttp_error ws_read_exact(mh_conn *c, uint8_t *dst, size_t len, int64_t first_deadline, int stall_ms, int *started)
{
    size_t got = 0;

    mh_conn_set_deadline(c, first_deadline);

    while (got < len)
    {
        const uint8_t *p = NULL;
        size_t n = 0;
        mhttp_error e = mh_conn_read_buffered(c, &p, &n, len - got);

        if (e)
            return e;

        if (n == 0)
            return mh_fail(c->res, MHTTP_ERR_RECV, "connection closed during WebSocket frame");

        memcpy(dst + got, p, n);
        got += n;

        if (started)
            *started = 1;

        // Once the first byte of a frame arrives, finish reading the frame using the stall deadline
        if (got < len)
            mh_conn_set_deadline(c, ws_deadline_from_ms(stall_ms));
    }

    return MHTTP_OK;
}

static mhttp_error ws_send_frame(mhttp_ws *ws, int fin, uint8_t opcode, const void *data, size_t len)
{
    uint8_t hdr[14];
    size_t hlen = 0;
    uint8_t mask[4];
    uint8_t *masked = NULL;
    mhttp_error e;

    if (!ws || !ws->conn)
        return MHTTP_ERR_PARAM;

    if ((opcode & 0x08u) != 0 && (!fin || len > 125u))
        return mh_fail(&ws->res_state, MHTTP_ERR_PARAM, "invalid WebSocket control frame");

    if (psa_generate_random(mask, sizeof mask) != PSA_SUCCESS)
        return mh_fail(&ws->res_state, MHTTP_ERR_IO, "RNG failure");

    hdr[hlen++] = (uint8_t)((fin ? 0x80u : 0x00u) | (opcode & 0x0Fu));

    if (len <= 125u)
    {
        hdr[hlen++] = (uint8_t)(0x80u | len);
    }
    else if (len <= 65535u)
    {
        hdr[hlen++] = (uint8_t)(0x80u | 126u);
        hdr[hlen++] = (uint8_t)((len >> 8) & 0xFFu);
        hdr[hlen++] = (uint8_t)(len & 0xFFu);
    }
    else
    {
        uint64_t l64 = (uint64_t)len;

        hdr[hlen++] = (uint8_t)(0x80u | 127u);
        for (int i = 7; i >= 0; i--)
            hdr[hlen++] = (uint8_t)((l64 >> (i * 8)) & 0xFFu);
    }

    memcpy(hdr + hlen, mask, 4);
    hlen += 4;

    if (len > 0)
    {
        const uint8_t *src = (const uint8_t *)data;

        masked = malloc(len);
        if (!masked)
            return mh_fail(&ws->res_state, MHTTP_ERR_NOMEM, "out of memory");

        for (size_t i = 0; i < len; i++)
            masked[i] = src[i] ^ mask[i & 3u];
    }

    mh_conn_set_deadline(ws->conn, ws_deadline_from_ms(ws->stall_timeout_ms));
    e = mh_conn_write(ws->conn, hdr, hlen);
    if (e == MHTTP_OK && len > 0)
        e = mh_conn_write(ws->conn, masked, len);

    free(masked);
    return e;
}

static void ws_send_close_internal(mhttp_ws *ws, uint16_t code, const char *reason)
{
    uint8_t payload[125];
    size_t plen = 0;

    if (!ws || !ws->conn || ws->close_sent)
        return;

    if (code != 0)
    {
        payload[0] = (uint8_t)((code >> 8) & 0xFFu);
        payload[1] = (uint8_t)(code & 0xFFu);
        plen = 2;

        if (reason && reason[0])
        {
            size_t rlen = strlen(reason);

            if (rlen > sizeof payload - 2u)
                rlen = sizeof payload - 2u;
            memcpy(payload + 2, reason, rlen);
            plen += rlen;
        }
    }

    ws->close_sent = 1;
    (void)ws_send_frame(ws, 1, MHTTP_WS_CLOSE, payload, plen);
}

void mhttp_ws_options_init(mhttp_ws_options *opt)
{
    if (!opt)
        return;

    memset(opt, 0, sizeof *opt);
    opt->auto_pong = 1;
    opt->max_frame_size = WS_DEFAULT_MAX_FRAME;
}

mhttp_error mhttp_ws_connect(const mhttp_request *req, const mhttp_ws_options *opt, mhttp_ws **ws_out, mhttp_response *res)
{
    mhttp_ws_options def_opt;
    mhttp_response local_res;
    mhttp_response *r = res ? res : &local_res;
    mh_url url, proxy_u;
    mh_route route;
    mh_conn *conn = NULL;
    mh_head head;
    mh_strbuf req_sb = {0};
    char *jar_cookie = NULL;
    uint8_t nonce[16];
    char sec_key[32];
    char accept_input[80];
    uint8_t sha1_digest[20];
    char expected_accept[32];
    char hdr_buf[1024];
    mhttp_ws *ws = NULL;
    mhttp_error e;
    int use_proxy = 0;
    int has_origin, has_proto;
    int connect_timeout_ms, stall_timeout_ms;
    int64_t connect_deadline, total_deadline, exchange_start;

    memset(r, 0, sizeof *r);
    if (ws_out)
        *ws_out = NULL;

    if (!req || !req->url || !ws_out)
        return mh_fail(r, MHTTP_ERR_PARAM, "invalid argument");

    if (!mh_is_initialized())
        return mh_fail(r, MHTTP_ERR_INIT, "mhttp_global_init() was not called");

    e = mh_validate_request(req, r);
    if (e != MHTTP_OK)
        return e;

    if (!opt)
    {
        mhttp_ws_options_init(&def_opt);
        opt = &def_opt;
    }

    memset(&url, 0, sizeof url);
    memset(&proxy_u, 0, sizeof proxy_u);

    e = mh_url_parse_ws(req->url, &url, r);
    if (e != MHTTP_OK)
        return e;

    r->effective_url = ws_url_string(&url);

    e = mh_proxy_select(req, &url, &proxy_u, &use_proxy, r);
    if (e != MHTTP_OK)
    {
        mh_url_free(&url);
        return e;
    }

    if (req->session)
    {
        e = mh_session_cookie_header(req->session, &url, &jar_cookie);
        if (e != MHTTP_OK)
        {
            mh_url_free(&proxy_u);
            mh_url_free(&url);
            return mh_fail(r, e, "out of memory");
        }
    }

    connect_timeout_ms = req->connect_timeout_ms > 0 ? req->connect_timeout_ms : (req->timeout_ms > 0 ? req->timeout_ms : WS_DEFAULT_STALL_MS);
    stall_timeout_ms = req->timeout_ms;
    total_deadline = req->total_timeout_ms > 0 ? mh_now_ms() + req->total_timeout_ms : INT64_MAX;
    connect_deadline = mh_now_ms() + connect_timeout_ms;

    route.proxy = use_proxy ? &proxy_u : NULL;
    route.origin_auth = url.userinfo[0] ? url.userinfo : NULL;
    route.cookie_header = jar_cookie;
    route.total_deadline = total_deadline;
    route.session = NULL;

    exchange_start = mh_now_ms();
    conn = mh_conn_new(req, r, connect_deadline, total_deadline);
    if (!conn)
    {
        e = mh_fail(r, MHTTP_ERR_NOMEM, "out of memory");
        goto fail;
    }

    e = mh_http_open_conn(conn, &url, &route, connect_deadline);
    if (e != MHTTP_OK)
        goto fail;

    if (psa_generate_random(nonce, sizeof nonce) != PSA_SUCCESS)
    {
        e = mh_fail(r, MHTTP_ERR_IO, "RNG failure");
        goto fail;
    }

    mh_base64(nonce, sizeof nonce, sec_key);
    snprintf(accept_input, sizeof accept_input, "%s%s", sec_key, WS_GUID);
    ws_sha1((const uint8_t *)accept_input, strlen(accept_input), sha1_digest);
    mh_base64(sha1_digest, sizeof sha1_digest, expected_accept);

    has_origin = (opt->origin && opt->origin[0]);
    has_proto = (opt->subprotocols && opt->subprotocols[0]);

    {
        int ok = 1;

        ok &= mh_sb_addf(&req_sb, "GET %s HTTP/1.1\r\n", url.path[0] ? url.path : "/");
        ok &= mh_sb_addf(&req_sb, "Host: %s\r\n", url.hostport);
        ok &= mh_sb_addf(&req_sb, "Upgrade: websocket\r\n");
        ok &= mh_sb_addf(&req_sb, "Connection: Upgrade\r\n");
        ok &= mh_sb_addf(&req_sb, "Sec-WebSocket-Key: %s\r\n", sec_key);
        ok &= mh_sb_addf(&req_sb, "Sec-WebSocket-Version: 13\r\n");

        if (has_origin)
            ok &= mh_sb_addf(&req_sb, "Origin: %s\r\n", opt->origin);
        if (has_proto)
            ok &= mh_sb_addf(&req_sb, "Sec-WebSocket-Protocol: %s\r\n", opt->subprotocols);

        if (!ws_has_header(req->headers, "User-Agent"))
            ok &= mh_sb_addf(&req_sb, "User-Agent: %s\r\n", req->user_agent ? req->user_agent : MH_DEFAULT_USER_AGENT);

        if (route.origin_auth && *route.origin_auth && !ws_has_header(req->headers, "Authorization"))
        {
            char enc[400];
            mh_base64(route.origin_auth, strlen(route.origin_auth), enc);
            ok &= mh_sb_addf(&req_sb, "Authorization: Basic %s\r\n", enc);
        }

        if (route.cookie_header && route.cookie_header[0] && !ws_has_header(req->headers, "Cookie"))
            ok &= mh_sb_addf(&req_sb, "Cookie: %s\r\n", route.cookie_header);

        for (size_t i = 0; req->headers && req->headers[i]; i++)
        {
            if (ws_header_is_managed(req->headers[i], has_origin, has_proto))
                continue;
            ok &= mh_sb_addf(&req_sb, "%s\r\n", req->headers[i]);
        }

        ok &= mh_sb_addf(&req_sb, "\r\n");

        if (!ok || !req_sb.p)
        {
            e = mh_fail(r, MHTTP_ERR_NOMEM, "out of memory");
            goto fail;
        }
    }

    mh_conn_set_deadline(conn, ws_deadline_from_ms(stall_timeout_ms));
    e = mh_conn_write(conn, (const uint8_t *)req_sb.p, req_sb.len);
    mh_sb_free(&req_sb);
    if (e != MHTTP_OK)
        goto fail;

    e = mh_http_read_head(conn, r, &head, stall_timeout_ms);
    if (e != MHTTP_OK)
        goto fail;

    {
        int64_t ttfb = mh_now_ms() - exchange_start;
        r->ttfb_ms = ttfb > 0 ? (int)ttfb : 0;
    }

    if (conn->tls.on)
    {
        const char *ver = mbedtls_ssl_get_version(&conn->tls.ssl);
        const char *cipher = mbedtls_ssl_get_ciphersuite(&conn->tls.ssl);

        snprintf(r->tls_version, sizeof r->tls_version, "%s", ver ? ver : "");
        snprintf(r->tls_cipher, sizeof r->tls_cipher, "%s", cipher ? cipher : "");
    }

    r->status = head.status;

    if (req->session && r->headers)
        mh_session_ingest_cookies(req->session, &url, r);

    if (head.status != 101)
    {
        if (mh_http_response_has_body("GET", head.status))
            (void)mh_http_read_body_bytes(conn, req, r, &head, stall_timeout_ms);
        e = mh_fail(r, MHTTP_ERR_PROTOCOL, "expected HTTP 101 Switching Protocols, got %d", head.status);
        goto fail;
    }

    if (mhttp_response_header(r, "Upgrade", hdr_buf, sizeof hdr_buf) <= 0)
    {
        e = mh_fail(r, MHTTP_ERR_PROTOCOL, "missing Upgrade header");
        goto fail;
    }
    else
    {
        size_t vlen = 0;
        const char *v = ws_trim_range(hdr_buf, &vlen);

        if (vlen != 9 || mh_ci_ncmp(v, "websocket", 9) != 0)
        {
            e = mh_fail(r, MHTTP_ERR_PROTOCOL, "invalid Upgrade header");
            goto fail;
        }
    }

    if (mhttp_response_header(r, "Connection", hdr_buf, sizeof hdr_buf) <= 0
        || !ws_header_has_token(hdr_buf, "Upgrade"))
    {
        e = mh_fail(r, MHTTP_ERR_PROTOCOL, "missing Connection: Upgrade header");
        goto fail;
    }

    if (mhttp_response_header(r, "Sec-WebSocket-Accept", hdr_buf, sizeof hdr_buf) <= 0)
    {
        e = mh_fail(r, MHTTP_ERR_PROTOCOL, "missing Sec-WebSocket-Accept header");
        goto fail;
    }
    else
    {
        size_t vlen = 0;
        const char *v = ws_trim_range(hdr_buf, &vlen);

        if (vlen != strlen(expected_accept) || memcmp(v, expected_accept, vlen) != 0)
        {
            e = mh_fail(r, MHTTP_ERR_PROTOCOL, "Sec-WebSocket-Accept mismatch");
            goto fail;
        }
    }

    if (mhttp_response_header(r, "Sec-WebSocket-Extensions", hdr_buf, sizeof hdr_buf) > 0)
    {
        size_t vlen = 0;
        (void)ws_trim_range(hdr_buf, &vlen);
        if (vlen > 0)
        {
            e = mh_fail(r, MHTTP_ERR_PROTOCOL, "unexpected WebSocket extension");
            goto fail;
        }
    }

    ws = calloc(1, sizeof *ws);
    if (!ws)
    {
        e = mh_fail(r, MHTTP_ERR_NOMEM, "out of memory");
        goto fail;
    }

    if (mhttp_response_header(r, "Sec-WebSocket-Protocol", hdr_buf, sizeof hdr_buf) > 0)
    {
        size_t vlen = 0;
        const char *v = ws_trim_range(hdr_buf, &vlen);

        if (vlen > 0)
        {
            char *sp = malloc(vlen + 1u);

            if (!sp)
            {
                e = mh_fail(r, MHTTP_ERR_NOMEM, "out of memory");
                goto fail;
            }
            memcpy(sp, v, vlen);
            sp[vlen] = '\0';

            if (!opt->subprotocols || !ws_list_contains_exact(opt->subprotocols, sp))
            {
                free(sp);
                e = mh_fail(r, MHTTP_ERR_PROTOCOL, "unexpected Sec-WebSocket-Protocol");
                goto fail;
            }
            ws->subprotocol = sp;
        }
    }

    // Bind conn to ws-owned request metadata and response state so caller's req/res need not outlive connect
    ws->req_meta.timeout_ms = req->timeout_ms;
    ws->req_meta.total_timeout_ms = req->total_timeout_ms;
    ws->req_meta.is_cancelled = req->is_cancelled;
    ws->req_meta.is_cancelled_user = req->is_cancelled_user;
    ws->total_deadline = total_deadline;
    ws->stall_timeout_ms = stall_timeout_ms > 0 ? stall_timeout_ms : WS_DEFAULT_STALL_MS;
    ws->conn = conn;
    ws->auto_pong = opt->auto_pong ? 1 : 0;
    ws->max_frame_size = opt->max_frame_size ? opt->max_frame_size : WS_DEFAULT_MAX_FRAME;
    ws->open = 1;

    mh_conn_bind(ws->conn, &ws->req_meta, &ws->res_state, ws->total_deadline);

    r->ok = 1;
    r->code = MHTTP_OK;

    *ws_out = ws;

    free(jar_cookie);
    mh_url_free(&proxy_u);
    mh_url_free(&url);
    if (!res)
        mhttp_response_free(&local_res);
    return MHTTP_OK;

fail:
    mh_sb_free(&req_sb);
    free(jar_cookie);
    if (ws)
    {
        free(ws->subprotocol);
        free(ws);
    }
    mh_conn_free(conn);
    mh_url_free(&proxy_u);
    mh_url_free(&url);
    if (!res)
        mhttp_response_free(&local_res);
    return e;
}

mhttp_error mhttp_ws_send_text(mhttp_ws *ws, const char *text, size_t len)
{
    if (!ws || !ws->open || ws->close_sent)
        return MHTTP_ERR_PARAM;
    if (len > 0 && !text)
        return mh_fail(&ws->res_state, MHTTP_ERR_PARAM, "null text payload");

    return ws_send_frame(ws, 1, MHTTP_WS_TEXT, text, len);
}

mhttp_error mhttp_ws_send_binary(mhttp_ws *ws, const void *data, size_t len)
{
    if (!ws || !ws->open || ws->close_sent)
        return MHTTP_ERR_PARAM;
    if (len > 0 && !data)
        return mh_fail(&ws->res_state, MHTTP_ERR_PARAM, "null binary payload");

    return ws_send_frame(ws, 1, MHTTP_WS_BINARY, data, len);
}

mhttp_error mhttp_ws_ping(mhttp_ws *ws, const void *data, size_t len)
{
    if (!ws || !ws->open || ws->close_sent || len > 125u)
        return MHTTP_ERR_PARAM;
    if (len > 0 && !data)
        return mh_fail(&ws->res_state, MHTTP_ERR_PARAM, "null ping payload");

    return ws_send_frame(ws, 1, MHTTP_WS_PING, data, len);
}

mhttp_error mhttp_ws_pong(mhttp_ws *ws, const void *data, size_t len)
{
    if (!ws || !ws->open || ws->close_sent || len > 125u)
        return MHTTP_ERR_PARAM;
    if (len > 0 && !data)
        return mh_fail(&ws->res_state, MHTTP_ERR_PARAM, "null pong payload");

    return ws_send_frame(ws, 1, MHTTP_WS_PONG, data, len);
}

mhttp_error mhttp_ws_recv(mhttp_ws *ws, mhttp_ws_message *msg, int timeout_ms)
{
    uint8_t *frag_buf = NULL;
    size_t frag_len = 0;
    int frag_active = 0;
    mhttp_ws_opcode frag_opcode = MHTTP_WS_TEXT;
    mhttp_error e = MHTTP_OK;
    int64_t idle_deadline;

    if (!ws || !msg)
        return MHTTP_ERR_PARAM;

    memset(msg, 0, sizeof *msg);

    if (!ws->conn || ws->close_received)
        return mh_fail(&ws->res_state, MHTTP_ERR_RECV, "WebSocket is closed");

    ws->res_state.code = MHTTP_OK;
    ws->res_state.error[0] = '\0';
    idle_deadline = ws_deadline_from_ms(timeout_ms);

    for (;;)
    {
        uint8_t h2[2];
        int fin;
        uint8_t rsv, opcode;
        int masked;
        uint64_t plen64;
        size_t plen;
        uint8_t *payload = NULL;
        int frame_started = 0;
        int64_t hdr_deadline = frag_active ? ws_deadline_from_ms(ws->stall_timeout_ms) : idle_deadline;

        e = ws_read_exact(ws->conn, h2, 2, hdr_deadline, ws->stall_timeout_ms, &frame_started);
        if (e != MHTTP_OK)
        {
            // Clean idle timeout before any frame byte is read keeps the socket open
            if (e == MHTTP_ERR_TIMEOUT && !frame_started && !frag_active)
            {
                free(frag_buf);
                return MHTTP_ERR_TIMEOUT;
            }
            goto fail;
        }

        fin = (h2[0] & 0x80u) != 0;
        rsv = (uint8_t)((h2[0] >> 4) & 0x07u);
        opcode = (uint8_t)(h2[0] & 0x0Fu);
        masked = (h2[1] & 0x80u) != 0;
        plen64 = (uint64_t)(h2[1] & 0x7Fu);

        // Server-to-client frames must never be masked or use unnegotiated RSV bits
        if (rsv != 0 || masked)
        {
            ws_send_close_internal(ws, 1002, "Protocol error");
            e = mh_fail(&ws->res_state, MHTTP_ERR_PROTOCOL, "invalid server frame flags");
            goto fail;
        }

        if (plen64 == 126u)
        {
            uint8_t ext[2];

            e = ws_read_exact(ws->conn, ext, 2, ws_deadline_from_ms(ws->stall_timeout_ms), ws->stall_timeout_ms, NULL);
            if (e != MHTTP_OK)
                goto fail;
            plen64 = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
        }
        else if (plen64 == 127u)
        {
            uint8_t ext[8];

            e = ws_read_exact(ws->conn, ext, 8, ws_deadline_from_ms(ws->stall_timeout_ms), ws->stall_timeout_ms, NULL);
            if (e != MHTTP_OK)
                goto fail;
            if (ext[0] & 0x80u)
            {
                ws_send_close_internal(ws, 1002, "Protocol error");
                e = mh_fail(&ws->res_state, MHTTP_ERR_PROTOCOL, "invalid 64-bit payload length");
                goto fail;
            }
            plen64 = 0;
            for (int i = 0; i < 8; i++)
                plen64 = (plen64 << 8) | (uint64_t)ext[i];
        }

        if ((opcode & 0x08u) != 0)
        {
            if (!fin || plen64 > 125u)
            {
                ws_send_close_internal(ws, 1002, "Invalid control frame");
                e = mh_fail(&ws->res_state, MHTTP_ERR_PROTOCOL, "invalid WebSocket control frame");
                goto fail;
            }
        }

        if (plen64 > (uint64_t)ws->max_frame_size || plen64 > (uint64_t)SIZE_MAX - 1u)
        {
            ws_send_close_internal(ws, 1009, "Message too big");
            e = mh_fail(&ws->res_state, MHTTP_ERR_TOO_BIG, "WebSocket frame exceeds max_frame_size");
            goto fail;
        }

        plen = (size_t)plen64;
        if (plen > 0)
        {
            payload = malloc(plen + 1u);
            if (!payload)
            {
                e = mh_fail(&ws->res_state, MHTTP_ERR_NOMEM, "out of memory");
                goto fail;
            }
            e = ws_read_exact(ws->conn, payload, plen, ws_deadline_from_ms(ws->stall_timeout_ms), ws->stall_timeout_ms, NULL);
            if (e != MHTTP_OK)
            {
                free(payload);
                goto fail;
            }
            payload[plen] = '\0';
        }

        if (opcode == MHTTP_WS_CLOSE)
        {
            uint16_t code = 0;

            if (plen == 1u)
            {
                free(payload);
                ws_send_close_internal(ws, 1002, "Invalid close frame");
                e = mh_fail(&ws->res_state, MHTTP_ERR_PROTOCOL, "invalid WebSocket close payload");
                goto fail;
            }

            if (plen >= 2u)
            {
                size_t rlen = plen - 2u;

                code = (uint16_t)(((uint16_t)payload[0] << 8) | (uint16_t)payload[1]);
                if (rlen > sizeof msg->close_reason - 1u)
                    rlen = sizeof msg->close_reason - 1u;
                if (rlen > 0)
                    memcpy(msg->close_reason, payload + 2, rlen);
                msg->close_reason[rlen] = '\0';
            }

            free(payload);
            ws->close_received = 1;
            ws->open = 0;

            if (!ws->close_sent)
                ws_send_close_internal(ws, code ? code : 1000u, "");

            free(frag_buf);
            msg->opcode = MHTTP_WS_CLOSE;
            msg->close_code = code;
            msg->data = NULL;
            msg->len = 0;
            return MHTTP_OK;
        }

        if (opcode == MHTTP_WS_PING)
        {
            if (ws->auto_pong)
            {
                if (!ws->close_sent)
                    (void)ws_send_frame(ws, 1, MHTTP_WS_PONG, payload, plen);
                free(payload);
                continue;
            }

            msg->opcode = MHTTP_WS_PING;
            msg->data = payload;
            msg->len = plen;
            return MHTTP_OK;
        }

        if (opcode == MHTTP_WS_PONG)
        {
            msg->opcode = MHTTP_WS_PONG;
            msg->data = payload;
            msg->len = plen;
            return MHTTP_OK;
        }

        if (opcode == 0)
        {
            uint8_t *nb;

            if (!frag_active)
            {
                free(payload);
                ws_send_close_internal(ws, 1002, "Unexpected continuation");
                e = mh_fail(&ws->res_state, MHTTP_ERR_PROTOCOL, "unexpected continuation frame");
                goto fail;
            }

            if (plen > ws->max_frame_size - frag_len)
            {
                free(payload);
                ws_send_close_internal(ws, 1009, "Message too big");
                e = mh_fail(&ws->res_state, MHTTP_ERR_TOO_BIG, "fragmented message exceeds max_frame_size");
                goto fail;
            }

            if (plen > 0)
            {
                nb = realloc(frag_buf, frag_len + plen + 1u);
                if (!nb)
                {
                    free(payload);
                    e = mh_fail(&ws->res_state, MHTTP_ERR_NOMEM, "out of memory");
                    goto fail;
                }
                frag_buf = nb;
                memcpy(frag_buf + frag_len, payload, plen);
                frag_len += plen;
                frag_buf[frag_len] = '\0';
            }
            free(payload);

            if (fin)
            {
                if (!frag_buf)
                {
                    frag_buf = calloc(1, 1);
                    if (!frag_buf)
                    {
                        e = mh_fail(&ws->res_state, MHTTP_ERR_NOMEM, "out of memory");
                        goto fail;
                    }
                }
                msg->opcode = frag_opcode;
                msg->data = frag_buf;
                msg->len = frag_len;
                return MHTTP_OK;
            }
            continue;
        }

        if (opcode == MHTTP_WS_TEXT || opcode == MHTTP_WS_BINARY)
        {
            if (frag_active)
            {
                free(payload);
                ws_send_close_internal(ws, 1002, "Interrupted fragmented message");
                e = mh_fail(&ws->res_state, MHTTP_ERR_PROTOCOL, "new data frame before fragmented message ended");
                goto fail;
            }

            if (fin)
            {
                if (!payload)
                {
                    payload = calloc(1, 1);
                    if (!payload)
                    {
                        e = mh_fail(&ws->res_state, MHTTP_ERR_NOMEM, "out of memory");
                        goto fail;
                    }
                }
                msg->opcode = (mhttp_ws_opcode)opcode;
                msg->data = payload;
                msg->len = plen;
                return MHTTP_OK;
            }

            frag_active = 1;
            frag_opcode = (mhttp_ws_opcode)opcode;
            frag_buf = payload;
            frag_len = plen;
            continue;
        }

        free(payload);
        ws_send_close_internal(ws, 1002, "Unsupported opcode");
        e = mh_fail(&ws->res_state, MHTTP_ERR_PROTOCOL, "unsupported WebSocket opcode %u", opcode);
        goto fail;
    }

fail:
    free(frag_buf);
    ws->open = 0;
    return e;
}

void mhttp_ws_message_free(mhttp_ws_message *msg)
{
    if (!msg)
        return;

    free(msg->data);
    memset(msg, 0, sizeof *msg);
}

mhttp_error mhttp_ws_close(mhttp_ws *ws, uint16_t code, const char *reason)
{
    mhttp_error e = MHTTP_OK;

    if (!ws)
        return MHTTP_ERR_PARAM;

    if (!ws->close_sent && ws->conn)
    {
        uint8_t payload[125];
        size_t plen = 0;

        if (code != 0)
        {
            payload[0] = (uint8_t)((code >> 8) & 0xFFu);
            payload[1] = (uint8_t)(code & 0xFFu);
            plen = 2;

            if (reason && reason[0])
            {
                size_t rlen = strlen(reason);

                if (rlen > sizeof payload - 2u)
                    rlen = sizeof payload - 2u;
                memcpy(payload + 2, reason, rlen);
                plen += rlen;
            }
        }

        ws->close_sent = 1;
        e = ws_send_frame(ws, 1, MHTTP_WS_CLOSE, payload, plen);

        // Briefly drain peer close frame so TCP shutdown completes cleanly
        if (e == MHTTP_OK && !ws->close_received)
        {
            mhttp_ws_message msg;

            while (!ws->close_received)
            {
                if (mhttp_ws_recv(ws, &msg, 300) != MHTTP_OK)
                    break;
                mhttp_ws_message_free(&msg);
            }
        }
    }

    ws->open = 0;
    return e;
}

void mhttp_ws_free(mhttp_ws *ws)
{
    if (!ws)
        return;

    mh_conn_free(ws->conn);
    free(ws->subprotocol);
    free(ws);
}

const char *mhttp_ws_subprotocol(const mhttp_ws *ws)
{
    return ws ? ws->subprotocol : NULL;
}

int mhttp_ws_is_open(const mhttp_ws *ws)
{
    return (ws && ws->open) ? 1 : 0;
}

const char *mhttp_ws_error(const mhttp_ws *ws)
{
    if (!ws)
        return "invalid parameter";
    return ws->res_state.error;
}