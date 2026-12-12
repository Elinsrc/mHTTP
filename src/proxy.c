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

    if (mh_ci_ncmp(spec, "https://", 8) == 0)
        return mh_fail(res, MHTTP_ERR_URL, "https proxies are not supported: %s", spec);

    if (strstr(spec, "://") && mh_ci_ncmp(spec, "http://", 7) != 0)
        return mh_fail(res, MHTTP_ERR_URL, "unsupported proxy scheme: %s", spec);

    if (strstr(spec, "://"))
    {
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

    e = mh_url_parse(full, proxy, res);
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
