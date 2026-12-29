// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "mHTTP.h"
#include "util.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

#define SSE_DEFAULT_RETRY_MS 3000
#define SSE_DEFAULT_MAX_RECONNECTS 5

typedef struct
{
    mh_strbuf line_buf;
    mh_strbuf event_buf;
    mh_strbuf data_buf;
    mh_strbuf id_buf;
    int has_data;
    int has_id;
    int retry_ms;
    int prev_cr;
    int bom_pos;
    int bom_done;
    int nomem;
    int user_rc;
    const mhttp_sse_options *opt;
} sse_ctx;

static int64_t sse_now_ms(void)
{
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
#endif
}

static void sse_sleep_ms(int ms)
{
    if (ms <= 0)
        return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

static int sb_append_bytes(mh_strbuf *b, const char *s, size_t n)
{
    if (n > SIZE_MAX - b->len - 1)
        return 0;

    if (b->len + n + 1 > b->cap)
    {
        size_t ncap = b->cap ? b->cap * 2 : 128;
        while (ncap < b->len + n + 1)
        {
            if (ncap > SIZE_MAX / 2)
            {
                ncap = b->len + n + 1;
                break;
            }
            ncap *= 2;
        }

        char *np = realloc(b->p, ncap);
        if (!np)
            return 0;

        b->p = np;
        b->cap = ncap;
    }

    if (n > 0)
        memcpy(b->p + b->len, s, n);

    b->len += n;
    b->p[b->len] = '\0';
    return 1;
}

static int sb_set_bytes(mh_strbuf *b, const char *s, size_t n)
{
    b->len = 0;
    return sb_append_bytes(b, s, n);
}

static void sse_reset_buffers_for_attempt(sse_ctx *ctx)
{
    ctx->line_buf.len = 0;
    ctx->event_buf.len = 0;
    ctx->data_buf.len = 0;
    ctx->has_data = 0;
    ctx->prev_cr = 0;
    ctx->bom_pos = 0;
    ctx->bom_done = 0;
    ctx->nomem = 0;
    ctx->user_rc = 0;
}

static void sse_ctx_free(sse_ctx *ctx)
{
    mh_sb_free(&ctx->line_buf);
    mh_sb_free(&ctx->event_buf);
    mh_sb_free(&ctx->data_buf);
    mh_sb_free(&ctx->id_buf);
}

static int parse_retry_digits(const char *s, size_t n, int *out_ms)
{
    uint64_t val = 0;

    if (n == 0)
        return 0;

    for (size_t i = 0; i < n; i++)
    {
        if (s[i] < '0' || s[i] > '9')
            return 0;

        val = val * 10ULL + (uint64_t)(s[i] - '0');
        if (val > (uint64_t)INT_MAX)
            val = (uint64_t)INT_MAX;
    }

    *out_ms = (int)val;
    return 1;
}

static int sse_dispatch(sse_ctx *ctx)
{
    if (ctx->has_data)
    {
        mhttp_sse_event ev;

        if (ctx->data_buf.len > 0 && ctx->data_buf.p[ctx->data_buf.len - 1] == '\n')
        {
            ctx->data_buf.len--;
            ctx->data_buf.p[ctx->data_buf.len] = '\0';
        }

        ev.event = (ctx->event_buf.len > 0 && ctx->event_buf.p) ? ctx->event_buf.p : "message";
        ev.data = ctx->data_buf.p ? ctx->data_buf.p : "";
        ev.data_len = ctx->data_buf.len;
        ev.id = ctx->has_id ? (ctx->id_buf.p ? ctx->id_buf.p : "") : NULL;
        ev.retry_ms = ctx->retry_ms;

        ctx->data_buf.len = 0;
        ctx->has_data = 0;
        ctx->event_buf.len = 0;

        int rc = ctx->opt->on_event(&ev, ctx->opt->user);
        if (rc != 0)
        {
            ctx->user_rc = rc;
            return 0;
        }
    }
    else
    {
        ctx->event_buf.len = 0;
    }

    return 1;
}

static int sse_process_line(sse_ctx *ctx)
{
    const char *line = ctx->line_buf.p ? ctx->line_buf.p : "";
    size_t len = ctx->line_buf.len;
    const char *colon;
    const char *field;
    size_t flen;
    const char *val;
    size_t vlen;

    if (len == 0)
        return sse_dispatch(ctx);

    if (line[0] == ':')
        return 1;

    colon = memchr(line, ':', len);
    if (colon)
    {
        flen = (size_t)(colon - line);
        field = line;
        val = colon + 1;
        vlen = len - flen - 1;

        // WHATWG SSE strips at most one leading space after ':'
        if (vlen > 0 && val[0] == ' ')
        {
            val++;
            vlen--;
        }
    }
    else
    {
        field = line;
        flen = len;
        val = "";
        vlen = 0;
    }

    if (flen == 5 && memcmp(field, "event", 5) == 0)
    {
        if (!sb_set_bytes(&ctx->event_buf, val, vlen))
        {
            ctx->nomem = 1;
            return 0;
        }
    }
    else if (flen == 4 && memcmp(field, "data", 4) == 0)
    {
        if (!sb_append_bytes(&ctx->data_buf, val, vlen) || !sb_append_bytes(&ctx->data_buf, "\n", 1))
        {
            ctx->nomem = 1;
            return 0;
        }
        ctx->has_data = 1;
    }
    else if (flen == 2 && memcmp(field, "id", 2) == 0)
    {
        if (memchr(val, '\0', vlen) == NULL)
        {
            if (!sb_set_bytes(&ctx->id_buf, val, vlen))
            {
                ctx->nomem = 1;
                return 0;
            }
            ctx->has_id = 1;
        }
    }
    else if (flen == 5 && memcmp(field, "retry", 5) == 0)
    {
        int ms = 0;
        if (parse_retry_digits(val, vlen, &ms))
            ctx->retry_ms = ms;
    }

    return 1;
}

static size_t sse_write_cb(const void *data, size_t len, void *user)
{
    static const uint8_t utf8_bom[3] = { 0xEF, 0xBB, 0xBF };
    sse_ctx *ctx = (sse_ctx *)user;
    const uint8_t *p = (const uint8_t *)data;
    size_t i = 0;

    if (!ctx->bom_done)
    {
        while (i < len && ctx->bom_pos < 3)
        {
            if (p[i] == utf8_bom[ctx->bom_pos])
            {
                ctx->bom_pos++;
                i++;
                if (ctx->bom_pos == 3)
                {
                    ctx->bom_done = 1;
                    break;
                }
            }
            else
            {
                if (ctx->bom_pos > 0)
                {
                    if (!sb_append_bytes(&ctx->line_buf, (const char *)utf8_bom, (size_t)ctx->bom_pos))
                    {
                        ctx->nomem = 1;
                        return 0;
                    }
                }
                ctx->bom_done = 1;
                break;
            }
        }
    }

    for (; i < len; i++)
    {
        char c = (char)p[i];

        if (ctx->prev_cr)
        {
            ctx->prev_cr = 0;
            if (c == '\n')
                continue;
        }

        if (c == '\r')
        {
            ctx->prev_cr = 1;
            if (!sse_process_line(ctx))
                return 0;
            ctx->line_buf.len = 0;
        }
        else if (c == '\n')
        {
            if (!sse_process_line(ctx))
                return 0;
            ctx->line_buf.len = 0;
        }
        else
        {
            if (!sb_append_bytes(&ctx->line_buf, &c, 1))
            {
                ctx->nomem = 1;
                return 0;
            }
        }
    }

    return len;
}

static int has_header_name(const char *const *headers, const char *name)
{
    size_t nlen = strlen(name);

    if (!headers)
        return 0;

    for (size_t i = 0; headers[i]; i++)
    {
        if (mh_ci_ncmp(headers[i], name, nlen) == 0 && headers[i][nlen] == ':')
            return 1;
    }

    return 0;
}

static int build_sse_headers(const char *const *orig, const char *last_id, const char ***out_headers, char **out_last_id_hdr)
{
    size_t orig_count = 0;
    int add_accept = !has_header_name(orig, "Accept");
    int add_cache = !has_header_name(orig, "Cache-Control");
    int add_id = (last_id != NULL) && !has_header_name(orig, "Last-Event-ID");
    const char **arr;
    size_t idx = 0;

    *out_last_id_hdr = NULL;

    if (orig)
        while (orig[orig_count])
            orig_count++;

    arr = calloc(orig_count + 4, sizeof *arr);
    if (!arr)
        return 0;

    for (size_t i = 0; i < orig_count; i++)
        arr[idx++] = orig[i];

    if (add_accept)
        arr[idx++] = "Accept: text/event-stream";

    if (add_cache)
        arr[idx++] = "Cache-Control: no-cache";

    if (add_id)
    {
        size_t hlen = 15 + strlen(last_id) + 1;
        char *h = malloc(hlen);
        if (!h)
        {
            free(arr);
            return 0;
        }
        snprintf(h, hlen, "Last-Event-ID: %s", last_id);
        *out_last_id_hdr = h;
        arr[idx++] = h;
    }

    arr[idx] = NULL;
    *out_headers = arr;
    return 1;
}

static int should_reconnect_sse(mhttp_error err, const mhttp_response *res)
{
    if (err == MHTTP_OK)
        return res->status != 204;

    if (err == MHTTP_ERR_HTTP)
        return res->status == 429 || res->status == 502 || res->status == 503 || res->status == 504;

    return err == MHTTP_ERR_TIMEOUT || err == MHTTP_ERR_RECV || err == MHTTP_ERR_SEND || err == MHTTP_ERR_CONNECT || err == MHTTP_ERR_DNS || err == MHTTP_ERR_IO;
}

static int sse_wait_delay(const mhttp_request *req, int delay_ms, int64_t deadline_ms)
{
    int64_t end_ms = sse_now_ms() + (int64_t)delay_ms;

    if (deadline_ms > 0 && end_ms > deadline_ms)
        end_ms = deadline_ms;

    for (;;)
    {
        if (mh_is_cancelled(req))
            return -1;

        int64_t now = sse_now_ms();
        if (deadline_ms > 0 && now >= deadline_ms)
            return -2;
        if (now >= end_ms)
            return 0;

        int64_t rem = end_ms - now;
        sse_sleep_ms(rem > 50 ? 50 : (int)rem);
    }
}

void mhttp_sse_options_init(mhttp_sse_options *opt, mhttp_sse_fn on_event, void *user)
{
    if (!opt)
        return;

    memset(opt, 0, sizeof *opt);
    opt->on_event = on_event;
    opt->user = user;
}

mhttp_error mhttp_sse_perform(const mhttp_request *req, const mhttp_sse_options *opt, mhttp_response *res)
{
    sse_ctx ctx;
    int64_t deadline_ms = 0;
    int max_reconnects;
    int reconnects = 0;
    mhttp_error final_err = MHTTP_OK;

    if (!res)
        return MHTTP_ERR_PARAM;

    memset(res, 0, sizeof *res);

    if (!req || !opt || !opt->on_event)
        return mh_fail(res, MHTTP_ERR_PARAM, "invalid SSE arguments");

    if (req->on_data)
        return mh_fail(res, MHTTP_ERR_PARAM, "req->on_data cannot be set with mhttp_sse_perform()");

    memset(&ctx, 0, sizeof ctx);
    ctx.opt = opt;
    ctx.retry_ms = opt->retry_ms > 0 ? opt->retry_ms : SSE_DEFAULT_RETRY_MS;

    if (opt->last_event_id)
    {
        if (!sb_set_bytes(&ctx.id_buf, opt->last_event_id, strlen(opt->last_event_id)))
        {
            sse_ctx_free(&ctx);
            return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");
        }
        ctx.has_id = 1;
    }

    if (req->total_timeout_ms > 0)
        deadline_ms = sse_now_ms() + (int64_t)req->total_timeout_ms;

    max_reconnects = !opt->reconnect ? 0 : (opt->max_reconnects == 0 ? SSE_DEFAULT_MAX_RECONNECTS : opt->max_reconnects);

    for (;;)
    {
        mhttp_request attempt_req = *req;
        mhttp_response attempt_res;
        const char **hdrs = NULL;
        char *last_id_hdr = NULL;
        mhttp_error err;

        if (deadline_ms > 0)
        {
            int64_t rem = deadline_ms - sse_now_ms();
            if (rem <= 0)
            {
                final_err = mh_fail(res, MHTTP_ERR_TIMEOUT, "total timeout exceeded");
                break;
            }
            attempt_req.total_timeout_ms = rem > (int64_t)INT_MAX ? INT_MAX : (int)rem;
        }

        if (!build_sse_headers(req->headers, ctx.has_id ? (ctx.id_buf.p ? ctx.id_buf.p : "") : NULL, &hdrs, &last_id_hdr))
        {
            final_err = mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");
            break;
        }

        sse_reset_buffers_for_attempt(&ctx);
        attempt_req.headers = hdrs;
        attempt_req.on_data = sse_write_cb;
        attempt_req.on_data_user = &ctx;
        attempt_req.max_body_size = 0;

        err = mhttp_perform(&attempt_req, &attempt_res);

        free(last_id_hdr);
        free(hdrs);

        if (err == MHTTP_ERR_WRITE_CB)
        {
            if (ctx.nomem)
            {
                mhttp_response_free(&attempt_res);
                final_err = mh_fail(res, MHTTP_ERR_NOMEM, "out of memory while parsing SSE event");
                break;
            }

            if (ctx.user_rc > 0)
            {
                attempt_res.code = MHTTP_OK;
                attempt_res.ok = 1;
                attempt_res.error[0] = '\0';
                mhttp_response_free(res);
                *res = attempt_res;
                final_err = MHTTP_OK;
                break;
            }

            if (ctx.user_rc < 0)
            {
                mhttp_response_free(res);
                *res = attempt_res;
                final_err = mh_fail(res, MHTTP_ERR_CANCELLED, "aborted by SSE callback");
                break;
            }
        }

        mhttp_response_free(res);
        *res = attempt_res;
        final_err = err;

        if (!opt->reconnect || !should_reconnect_sse(err, res))
            break;

        if (max_reconnects >= 0 && reconnects >= max_reconnects)
            break;

        reconnects++;

        {
            int delay = ctx.retry_ms > 0 ? ctx.retry_ms : SSE_DEFAULT_RETRY_MS;
            int w = sse_wait_delay(req, delay, deadline_ms);
            if (w == -1)
            {
                final_err = mh_fail(res, MHTTP_ERR_CANCELLED, "cancelled");
                break;
            }
            if (w == -2)
            {
                final_err = mh_fail(res, MHTTP_ERR_TIMEOUT, "total timeout exceeded");
                break;
            }
        }
    }

    sse_ctx_free(&ctx);
    return final_err;
}