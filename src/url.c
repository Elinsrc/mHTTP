// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "url.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void mh_url_free(mh_url *u)
{
    free(u->path);
    u->path = NULL;
}

static int hex_val(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

// Splits "user:password@" off the authority and stores it percent-decoded in u->userinfo. Returns the start of the host part
static const char *parse_userinfo(const char *p, const char *end, mh_url *u, mhttp_response *res, mhttp_error *err)
{
    const char *at = NULL;
    size_t n = 0;
    int has_colon = 0;

    *err = MHTTP_OK;

    for (const char *q = p; q < end; q++)
        if (*q == '@')
            at = q;

    if (!at)
        return p;

    for (const char *q = p; q < at; q++)
    {
        int c = (unsigned char)*q;

        if (c == '%' && q + 2 < at && hex_val(q[1]) >= 0 && hex_val(q[2]) >= 0)
        {
            c = hex_val(q[1]) * 16 + hex_val(q[2]);
            q += 2;
        }
        else if (c == ':')
        {
            has_colon = 1;
        }

        if (n + 2 >= sizeof u->userinfo)
        {
            *err = mh_fail(res, MHTTP_ERR_URL, "user name or password in URL is too long");
            return at + 1;
        }
        u->userinfo[n++] = (char)c;
    }

    // Basic authentication always has the form "user:password"
    if (n && !has_colon)
        u->userinfo[n++] = ':';

    u->userinfo[n] = 0;
    return at + 1;
}

// Characters that must never appear in a host name: they would allow request/header injection or change the meaning of the authority
static int bad_host_char(unsigned char c)
{
    return c <= 0x20 || c >= 0x7f || strchr("\"#%/<>?@[\\]^`{|}", c) != NULL;
}

static mhttp_error parse_host(const char **pp, const char *end, mh_url *u, int *ipv6, mhttp_response *res)
{
    const char *p = *pp;
    size_t len;

    if (*p == '[')
    {
        const char *close = memchr(p, ']', (size_t)(end - p));
        if (!close)
            return mh_fail(res, MHTTP_ERR_URL, "bad IPv6 literal");
        len = (size_t)(close - p - 1);
        if (len == 0 || len >= sizeof u->host)
            return mh_fail(res, MHTTP_ERR_URL, "bad host");
        for (size_t i = 0; i < len; i++)
        {
            char c = p[1 + i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == ':' || c == '.'))
                return mh_fail(res, MHTTP_ERR_URL, "bad IPv6 literal");
        }
        memcpy(u->host, p + 1, len);
        *pp = close + 1;
        *ipv6 = 1;
    }
    else
    {
        const char *colon = memchr(p, ':', (size_t)(end - p));
        const char *host_end = colon ? colon : end;
        len = (size_t)(host_end - p);
        if (len == 0 || len >= sizeof u->host)
            return mh_fail(res, MHTTP_ERR_URL, "bad host");
        for (size_t i = 0; i < len; i++)
            if (bad_host_char((unsigned char)p[i]))
                return mh_fail(res, MHTTP_ERR_URL, "bad character in host");
        memcpy(u->host, p, len);
        *pp = host_end;
    }
    return MHTTP_OK;
}

static mhttp_error parse_port(const char *p, const char *end, mh_url *u, mhttp_response *res)
{
    if (p >= end)
        return MHTTP_OK;

    if (*p != ':')
        return mh_fail(res, MHTTP_ERR_URL, "unexpected characters after host");

    p++;

    // "http://host:/" means the default port
    if (p == end)
        return MHTTP_OK;

    int port = 0;
    for (; p < end; p++)
    {
        if (*p < '0' || *p > '9')
            return mh_fail(res, MHTTP_ERR_URL, "bad port");
        port = port * 10 + (*p - '0');
        if (port > 65535)
            return mh_fail(res, MHTTP_ERR_URL, "bad port");
    }

    if (port == 0)
        return mh_fail(res, MHTTP_ERR_URL, "bad port");

    u->port = port;
    return MHTTP_OK;
}

static void format_hostport(mh_url *u, int default_port, int ipv6)
{
    const char *open  = ipv6 ? "[" : "";
    const char *close = ipv6 ? "]" : "";

    if (u->port != default_port)
        snprintf(u->hostport, sizeof u->hostport, "%s%s%s:%d", open, u->host, close, u->port);
    else
        snprintf(u->hostport, sizeof u->hostport, "%s%s%s", open, u->host, close);
}

// Bytes that are not allowed raw in a request target: control characters, space, non-ASCII and a few characters browsers also escape
static int needs_escape(unsigned char c)
{
    return c <= 0x20 || c >= 0x7f || c == '"' || c == '<' || c == '>' || c == '`';
}

static mhttp_error parse_path(const char *rest, mh_url *u, mhttp_response *res)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t len = strcspn(rest, "#");
    char *w;

    u->path = malloc(len * 3 + 2);
    if (!u->path)
        return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");

    w = u->path;

    if (len == 0 || *rest == '?')
        *w++ = '/';

    for (size_t i = 0; i < len; i++)
    {
        unsigned char c = (unsigned char)rest[i];

        if (needs_escape(c))
        {
            *w++ = '%';
            *w++ = hex[c >> 4];
            *w++ = hex[c & 15];
        }
        else
        {
            *w++ = (char)c;
        }
    }
    *w = 0;
    return MHTTP_OK;
}

static mhttp_error parse_url_common(const char *s, int allow_proxy_schemes, int allow_ws_schemes, mh_url *u, mhttp_response *res)
{
    const char *p, *authority_end;
    int default_port, ipv6 = 0;
    mhttp_error e;

    memset(u, 0, sizeof *u);

    if (allow_ws_schemes && mh_ci_ncmp(s, "wss://", 6) == 0)
    {
        u->scheme = MH_SCHEME_WSS;
        u->https = 1;
        p = s + 6;
        default_port = 443;
    }
    else if (allow_ws_schemes && mh_ci_ncmp(s, "ws://", 5) == 0)
    {
        u->scheme = MH_SCHEME_WS;
        p = s + 5;
        default_port = 80;
    }
    else if (mh_ci_ncmp(s, "https://", 8) == 0)
    {
        u->scheme = MH_SCHEME_HTTPS;
        u->https = 1;
        p = s + 8;
        default_port = 443;
    }
    else if (mh_ci_ncmp(s, "http://", 7) == 0)
    {
        u->scheme = MH_SCHEME_HTTP;
        p = s + 7;
        default_port = 80;
    }
    else if (allow_proxy_schemes && mh_ci_ncmp(s, "socks5h://", 10) == 0)
    {
        u->scheme = MH_SCHEME_SOCKS5H;
        p = s + 10;
        default_port = 1080;
    }
    else if (allow_proxy_schemes && mh_ci_ncmp(s, "socks5://", 9) == 0)
    {
        u->scheme = MH_SCHEME_SOCKS5;
        p = s + 9;
        default_port = 1080;
    }
    else
    {
        return mh_fail(res, MHTTP_ERR_URL, "unsupported URL scheme");
    }
    u->port = default_port;

    authority_end = p + strcspn(p, "/?#");
    p = parse_userinfo(p, authority_end, u, res, &e);
    if (e)
        return e;

    if ((e = parse_host(&p, authority_end, u, &ipv6, res)))
        return e;
    if ((e = parse_port(p, authority_end, u, res)))
        return e;

    format_hostport(u, default_port, ipv6);

    return parse_path(authority_end, u, res);
}

mhttp_error mh_url_parse(const char *s, mh_url *u, mhttp_response *res)
{
    return parse_url_common(s, 0, 0, u, res);
}

mhttp_error mh_url_parse_proxy(const char *s, mh_url *u, mhttp_response *res)
{
    return parse_url_common(s, 1, 0, u, res);
}

mhttp_error mh_url_parse_ws(const char *s, mh_url *u, mhttp_response *res)
{
    return parse_url_common(s, 0, 1, u, res);
}

// RFC 3986 5.2.4: removes "." and ".." segments from the path part of "p" (everything before '?'), keeping the query string intact
static void remove_dot_segments(char *p)
{
    char *end = p + strcspn(p, "?");
    size_t tail_len = strlen(end) + 1;
    char *tail = end;
    char *out = p;
    const char *in = p;

    if (*p != '/')
        return;

    while (in < end)
    {
        const char *seg = in + 1;
        const char *se = memchr(seg, '/', (size_t)(end - seg));
        size_t n;
        int last;

        if (!se)
            se = end;

        n = (size_t)(se - seg);
        last = (se == end);

        if (n == 1 && seg[0] == '.')
        {
            if (last)
                *out++ = '/';
        }
        else if (n == 2 && seg[0] == '.' && seg[1] == '.')
        {
            while (out > p && *--out != '/')
                ;
            if (last)
                *out++ = '/';
        }
        else
        {
            memmove(out, in, n + 1);
            out += n + 1;
        }
        in = se;
    }

    if (out == p)
        *out++ = '/';

    memmove(out, tail, tail_len);
}

static const char *scheme_name(const mh_url *u)
{
    if (u->scheme == MH_SCHEME_WSS)
        return "wss";
    if (u->scheme == MH_SCHEME_WS)
        return "ws";
    return u->https ? "https" : "http";
}

char *mh_url_resolve(const mh_url *base, const char *loc)
{
    const char *scheme = scheme_name(base);
    size_t loclen = strcspn(loc, "#"); // fragments are never sent
    size_t cap = loclen + strlen(base->path) + strlen(base->hostport) + 16;
    char *out = malloc(cap);
    char *path;
    int n;

    if (!out)
        return NULL;

    if (mh_ci_ncmp(loc, "http://", 7) == 0 || mh_ci_ncmp(loc, "https://", 8) == 0 || mh_ci_ncmp(loc, "ws://", 5) == 0 || mh_ci_ncmp(loc, "wss://", 6) == 0)
    {
        snprintf(out, cap, "%.*s", (int)loclen, loc);
        return out;
    }

    if (loc[0] == '/' && loc[1] == '/')
    {
        snprintf(out, cap, "%s:%.*s", scheme, (int)loclen, loc);
        return out;
    }

    n = snprintf(out, cap, "%s://%s", scheme, base->hostport);
    path = out + n;

    if (loc[0] == '/')
    {
        snprintf(path, cap - (size_t)n, "%.*s", (int)loclen, loc);
    }
    else if (loclen == 0)
    {
        snprintf(path, cap - (size_t)n, "%s", base->path);
    }
    else if (loc[0] == '?')
    {
        size_t keep = strcspn(base->path, "?");
        snprintf(path, cap - (size_t)n, "%.*s%.*s", (int)keep, base->path, (int)loclen, loc);
    }
    else
    {
        size_t dir = strcspn(base->path, "?");
        while (dir > 0 && base->path[dir - 1] != '/')
            dir--;
        snprintf(path, cap - (size_t)n, "%.*s%.*s", (int)dir, base->path, (int)loclen, loc);
    }

    remove_dot_segments(path);
    return out;
}