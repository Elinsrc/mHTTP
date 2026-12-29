// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "proxy.h"
#include "http.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *env_first(const char *a, const char *b)
{
    const char *v = getenv(a);

    if ((!v || !*v) && b)
        v = getenv(b);

    return (v && *v) ? v : NULL;
}

// One entry of no_proxy: "*", "host", ".domain", "domain:port"
static int no_proxy_entry_matches(const char *entry, size_t len, const mh_url *u)
{
    char tok[256];
    size_t hl, tl;
    const char *colon;

    if (len == 0 || len >= sizeof tok)
        return 0;

    memcpy(tok, entry, len);
    tok[len] = 0;

    if (strcmp(tok, "*") == 0)
        return 1;

    // optional ":port" (IPv6 literals have several colons and carry no port here)
    colon = strchr(tok, ':');
    if (colon && strchr(colon + 1, ':') == NULL)
    {
        int port = atoi(colon + 1);
        tok[colon - tok] = 0;
        if (port > 0 && port != u->port)
            return 0;
    }

    tl = strlen(tok);
    if (tl >= 2 && tok[0] == '*' && tok[1] == '.')
        memmove(tok, tok + 1, tl--);

    if (tok[0] == '.')
        memmove(tok, tok + 1, tl--);

    if (tl == 0)
        return 0;

    hl = strlen(u->host);
    if (hl == tl)
        return mh_ci_ncmp(u->host, tok, tl) == 0;

    return hl > tl && u->host[hl - tl - 1] == '.' && mh_ci_ncmp(u->host + hl - tl, tok, tl) == 0;
}

static int no_proxy_matches(const mh_url *u)
{
    const char *np = env_first("no_proxy", "NO_PROXY");

    while (np && *np)
    {
        size_t n;

        while (*np == ',' || *np == ' ' || *np == '\t')
            np++;

        n = strcspn(np, ", \t");
        if (no_proxy_entry_matches(np, n, u))
            return 1;
        np += n;
    }
    return 0;
}

// http_proxy is only read in lower case: HTTP_PROXY can be set by a web server from the Proxy request header of a client (httpoxy)
static const char *env_proxy(int https)
{
    const char *v = https ? env_first("https_proxy", "HTTPS_PROXY") : getenv("http_proxy");

    if (!v || !*v)
        v = env_first("all_proxy", "ALL_PROXY");

    return (v && *v) ? v : NULL;
}

mhttp_error mh_proxy_select(const mhttp_request *req, const mh_url *target, mh_url *proxy, int *use, mhttp_response *res)
{
    const char *spec = NULL;
    char *full = NULL;
    mhttp_error e;

    *use = 0;
    memset(proxy, 0, sizeof *proxy);

    if (req->proxy)
        spec = req->proxy; // explicit setting wins over no_proxy
    else if (req->proxy_from_env && !no_proxy_matches(target))
        spec = env_proxy(target->https);

    if (!spec || !*spec)
        return MHTTP_OK;

    if (strstr(spec, "://"))
    {
        if (mh_ci_ncmp(spec, "http://", 7) != 0 &&
            mh_ci_ncmp(spec, "https://", 8) != 0 &&
            mh_ci_ncmp(spec, "socks5://", 9) != 0 &&
            mh_ci_ncmp(spec, "socks5h://", 10) != 0)
            return mh_fail(res, MHTTP_ERR_URL, "unsupported proxy scheme: %s", spec);

        full = mh_strdup(spec);
    }
    else
    {
        full = malloc(strlen(spec) + 8);
        if (full)
            snprintf(full, strlen(spec) + 8, "http://%s", spec);
    }

    if (!full)
        return mh_fail(res, MHTTP_ERR_NOMEM, "out of memory");

    e = mh_url_parse_proxy(full, proxy, res);
    free(full);

    if (e)
        return mh_fail(res, MHTTP_ERR_URL, "bad proxy URL '%s'", spec);

    *use = 1;
    return MHTTP_OK;
}

static mhttp_error read_status(mh_conn *c, char *line, size_t size, int *status)
{
    mhttp_error e = mh_conn_read_line(c, line, size);

    if (e)
        return e;

    if (strncmp(line, "HTTP/1.", 7) != 0 || strlen(line) < 12 || line[8] != ' ' || line[9] < '0' || line[9] > '9' || line[10] < '0' || line[10] > '9' || line[11] < '0' || line[11] > '9')
        return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "bad response from proxy");

    *status = (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
    return MHTTP_OK;
}

mhttp_error mh_proxy_tunnel(mh_conn *c, const mh_url *target, const char *proxy_userinfo)
{
    mh_strbuf b = {0};
    char line[8192];
    char target_hp[300];
    mhttp_error e;
    int status = 0, ok = 1;

    snprintf(target_hp, sizeof target_hp, strchr(target->host, ':') ? "[%s]:%d" : "%s:%d", target->host, target->port);

    ok &= mh_sb_addf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target_hp, target_hp);
    ok &= mh_sb_addf(&b, "User-Agent: %s\r\n", c->req->user_agent ? c->req->user_agent : MH_DEFAULT_USER_AGENT);

    if (proxy_userinfo && *proxy_userinfo)
    {
        char enc[400];
        mh_base64(proxy_userinfo, strlen(proxy_userinfo), enc);
        ok &= mh_sb_addf(&b, "Proxy-Authorization: Basic %s\r\n", enc);
    }
    ok &= mh_sb_addf(&b, "\r\n");

    if (!ok)
    {
        mh_sb_free(&b);
        return mh_fail(c->res, MHTTP_ERR_NOMEM, "out of memory");
    }

    e = mh_conn_write(c, (const uint8_t *)b.p, b.len);
    mh_sb_free(&b);
    if (e)
        return e;

    e = read_status(c, line, sizeof line, &status);
    if (e)
        return e;

    // the headers of the answer carry nothing we need
    for (int i = 0;; i++)
    {
        e = mh_conn_read_line(c, line, sizeof line);
        if (e)
            return e;
        if (!line[0])
            break;
        if (i > 100)
            return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "too many headers from proxy");
    }

    if (status == 407)
        return mh_fail(c->res, MHTTP_ERR_CONNECT, "proxy authentication required (HTTP 407)");

    if (status < 200 || status >= 300)
        return mh_fail(c->res, MHTTP_ERR_CONNECT, "proxy refused to connect to %s (HTTP %d)", target_hp, status);

    // Whatever follows now belongs to the TLS handshake, which reads the socket directly
    if (c->rpos != c->rlen)
        return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "unexpected data from proxy after CONNECT");

    return MHTTP_OK;
}

static mhttp_error read_exact(mh_conn *c, uint8_t *dst, size_t len)
{
    while (len)
    {
        const uint8_t *p;
        size_t n;
        mhttp_error e = mh_conn_read_buffered(c, &p, &n, len);

        if (e)
            return e;
        if (!n)
            return mh_fail(c->res, MHTTP_ERR_CONNECT, "socks5 proxy closed connection");

        memcpy(dst, p, n);
        dst += n;
        len -= n;
    }
    return MHTTP_OK;
}

static mhttp_error socks5_auth(mh_conn *c, const char *userinfo)
{
    uint8_t buf[520];
    uint8_t rep[2];
    const char *colon;
    size_t ulen, plen, pos = 0;
    mhttp_error e;

    if (!userinfo || !*userinfo)
        return mh_fail(c->res, MHTTP_ERR_CONNECT, "socks5 proxy requires authentication");

    colon = strchr(userinfo, ':');
    ulen = colon ? (size_t)(colon - userinfo) : strlen(userinfo);
    plen = colon ? strlen(colon + 1) : 0;

    if (ulen > 255 || plen > 255)
        return mh_fail(c->res, MHTTP_ERR_PARAM, "socks5 credentials too long");

    // RFC 1929 username/password subnegotiation
    buf[pos++] = 0x01;
    buf[pos++] = (uint8_t)ulen;
    memcpy(buf + pos, userinfo, ulen);
    pos += ulen;
    buf[pos++] = (uint8_t)plen;
    memcpy(buf + pos, colon ? colon + 1 : "", plen);
    pos += plen;

    if ((e = mh_conn_write(c, buf, pos)))
        return e;

    if ((e = read_exact(c, rep, sizeof rep)))
        return e;

    if (rep[0] != 0x01 || rep[1] != 0x00)
        return mh_fail(c->res, MHTTP_ERR_CONNECT, "socks5 authentication rejected");

    return MHTTP_OK;
}

mhttp_error mh_proxy_socks5(mh_conn *c, const mh_url *target, const char *proxy_userinfo, int remote_dns)
{
    uint8_t buf[520];
    uint8_t hdr[4];
    uint8_t ip[16];
    size_t ip_len = 0, pos = 0;
    int has_auth = proxy_userinfo && *proxy_userinfo;
    mhttp_error e;

    // Method greeting: VER=5, NMETHODS, [NO AUTH, USERNAME/PASSWORD]
    buf[pos++] = 0x05;
    if (has_auth)
    {
        buf[pos++] = 0x02;
        buf[pos++] = 0x00;
        buf[pos++] = 0x02;
    }
    else
    {
        buf[pos++] = 0x01;
        buf[pos++] = 0x00;
    }

    if ((e = mh_conn_write(c, buf, pos)))
        return e;

    if ((e = read_exact(c, hdr, 2)))
        return e;

    if (hdr[0] != 0x05 || hdr[1] == 0xff)
        return mh_fail(c->res, MHTTP_ERR_CONNECT, "socks5 auth negotiation failed");

    if (hdr[1] == 0x02)
    {
        if ((e = socks5_auth(c, proxy_userinfo)))
            return e;
    }
    else if (hdr[1] != 0x00)
    {
        return mh_fail(c->res, MHTTP_ERR_CONNECT, "socks5 unsupported auth method %u", hdr[1]);
    }

    // CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT
    pos = 0;
    buf[pos++] = 0x05;
    buf[pos++] = 0x01;
    buf[pos++] = 0x00;

    if (mh_conn_resolve_ip(target->host, 1, ip, &ip_len) == MHTTP_OK)
    {
        buf[pos++] = (ip_len == 4) ? 0x01 : 0x04;
        memcpy(buf + pos, ip, ip_len);
        pos += ip_len;
    }
    else if (remote_dns)
    {
        size_t hlen = strlen(target->host);
        if (hlen == 0 || hlen > 255)
            return mh_fail(c->res, MHTTP_ERR_URL, "hostname too long for socks5h");
        buf[pos++] = 0x03;
        buf[pos++] = (uint8_t)hlen;
        memcpy(buf + pos, target->host, hlen);
        pos += hlen;
    }
    else
    {
        e = mh_conn_resolve_ip_for(c, target->host, target->port, c->deadline, ip, &ip_len);
        if (e != MHTTP_OK)
        {
            if (e == MHTTP_ERR_TIMEOUT || e == MHTTP_ERR_CANCELLED)
                return mh_fail_wait(c->res, e);
            return mh_fail(c->res, MHTTP_ERR_DNS, "cannot resolve host '%s'", target->host);
        }
        buf[pos++] = (ip_len == 4) ? 0x01 : 0x04;
        memcpy(buf + pos, ip, ip_len);
        pos += ip_len;
    }

    buf[pos++] = (uint8_t)(target->port >> 8);
    buf[pos++] = (uint8_t)(target->port & 0xff);

    if ((e = mh_conn_write(c, buf, pos)))
        return e;

    if ((e = read_exact(c, hdr, 4)))
        return e;

    if (hdr[0] != 0x05)
        return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "bad socks5 reply");

    if (hdr[1] != 0x00)
        return mh_fail(c->res, MHTTP_ERR_CONNECT, "socks5 connect failed (code %u)", hdr[1]);

    // Consume BND.ADDR + BND.PORT so nothing remains buffered before TLS/HTTP starts
    if (hdr[3] == 0x01)
        e = read_exact(c, buf, 4 + 2);
    else if (hdr[3] == 0x04)
        e = read_exact(c, buf, 16 + 2);
    else if (hdr[3] == 0x03)
    {
        uint8_t alen;
        e = read_exact(c, &alen, 1);
        if (!e)
            e = read_exact(c, buf, (size_t)alen + 2);
    }
    else
    {
        return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "bad socks5 address type");
    }

    if (e)
        return e;

    // Whatever follows belongs to the origin TLS handshake or HTTP response
    if (c->rpos != c->rlen)
        return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "unexpected data from socks5 proxy after CONNECT");

    return MHTTP_OK;
}