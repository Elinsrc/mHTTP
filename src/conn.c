// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "conn.h"
#include "pool.h"
#include "tls.h"
#include "util.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <netinet/in.h>
#endif

#define WAIT_SLICE_MS 100
#define DNS_WAIT_SLICE_MS 50
#define EYEBALLS_DELAY_MS 250
#define MH_DNS_DEFAULT_TTL_MS 60000

static mh_tls_ctx *active_tls(mh_conn *c)
{
    if (c->tls.on)
        return &c->tls;
    if (c->proxy_tls.on)
        return &c->proxy_tls;
    return NULL;
}

mh_conn *mh_conn_new(const mhttp_request *req, mhttp_response *res, int64_t deadline, int64_t hard_deadline)
{
    mh_conn *c = calloc(1, sizeof *c);
    if (!c)
        return NULL;

    c->sock = MH_INVALID_SOCK;
    c->req = req;
    c->res = res;
    c->deadline = deadline;
    c->hard_deadline = hard_deadline;
    return c;
}

void mh_conn_bind(mh_conn *c, const mhttp_request *req, mhttp_response *res, int64_t hard_deadline)
{
    c->req = req;
    c->res = res;
    c->hard_deadline = hard_deadline;
    c->deadline = hard_deadline;
    c->rx_bytes = 0;
}

int mh_conn_is_stale(mh_conn *c)
{
    if (c->sock == MH_INVALID_SOCK || c->reof || c->rpos < c->rlen)
        return 1;

    if (c->tls.on && mbedtls_ssl_get_bytes_avail(&c->tls.ssl) > 0)
        return 1;

    if (c->proxy_tls.on && mbedtls_ssl_get_bytes_avail(&c->proxy_tls.ssl) > 0)
        return 1;

    // An idle connection has nothing to say. If it is readable, the peer closed it (or sent something we do not expect)
    return mh_sock_wait(c->sock, 0, 0) != 0;
}

void mh_conn_set_deadline(mh_conn *c, int64_t deadline)
{
    c->deadline = deadline;
}

void mh_conn_free(mh_conn *c)
{
    if (!c)
        return;

    mh_tls_close(c);

    if (c->sock != MH_INVALID_SOCK)
        mh_sock_close(c->sock);

    free(c);
}

mhttp_error mh_conn_wait(mh_conn *c, int for_write, int64_t deadline)
{
    for (;;)
    {
        int64_t left;
        int slice, r;

        if (mh_is_cancelled(c->req))
            return MHTTP_ERR_CANCELLED;

        if (c->hard_deadline < deadline)
            deadline = c->hard_deadline;

        left = deadline - mh_now_ms();
        if (left <= 0)
            return MHTTP_ERR_TIMEOUT;

        slice = left > WAIT_SLICE_MS ? WAIT_SLICE_MS : (int)left;
        r = mh_sock_wait(c->sock, for_write, slice);

        if (r < 0)
            return MHTTP_ERR_RECV;
        if (r > 0)
            return MHTTP_OK;
    }
}

static mhttp_error wait_io(mh_conn *c, int for_write)
{
    mhttp_error e = mh_conn_wait(c, for_write, c->deadline);
    return e ? mh_fail_wait(c->res, e) : MHTTP_OK;
}

static int addr_equal(const mh_addr_entry *a, const mh_addr_entry *b)
{
    if (a->family != b->family)
        return 0;

    if (a->family == AF_INET)
    {
        const struct sockaddr_in *sa = (const struct sockaddr_in *)&a->addr;
        const struct sockaddr_in *sb = (const struct sockaddr_in *)&b->addr;
        return memcmp(&sa->sin_addr, &sb->sin_addr, 4) == 0 && sa->sin_port == sb->sin_port;
    }

    if (a->family == AF_INET6)
    {
        const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)&a->addr;
        const struct sockaddr_in6 *sb = (const struct sockaddr_in6 *)&b->addr;
        return memcmp(&sa->sin6_addr, &sb->sin6_addr, 16) == 0 && sa->sin6_port == sb->sin6_port;
    }

    return 0;
}

static void addr_list_push(mh_addr_list *list, const struct sockaddr *sa, socklen_t len)
{
    mh_addr_entry e;

    if (list->count >= MH_DNS_MAX_ADDRS)
        return;
    if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)
        return;
    if ((size_t)len > sizeof e.addr)
        return;

    memset(&e, 0, sizeof e);
    memcpy(&e.addr, sa, (size_t)len);
    e.len = len;
    e.family = sa->sa_family;

    for (int i = 0; i < list->count; i++)
        if (addr_equal(&list->items[i], &e))
            return;

    list->items[list->count++] = e;
}

// Parses "HOST:PORT:ADDR[,ADDR...]" into its components (supports [ipv6] host/addr)
static int split_resolve_entry(const char *entry, char *host, size_t hostsz, int *port, const char **addrs_out)
{
    const char *p = entry;
    const char *colon;
    size_t hlen;
    long port_val;
    char *endp;

    if (!entry || !*entry)
        return 0;

    if (*p == '[')
    {
        const char *rb = strchr(p + 1, ']');
        if (!rb || rb[1] != ':')
            return 0;
        hlen = (size_t)(rb - (p + 1));
        if (hlen == 0 || hlen >= hostsz)
            return 0;
        memcpy(host, p + 1, hlen);
        host[hlen] = 0;
        colon = rb + 1;
    }
    else
    {
        colon = strchr(p, ':');
        if (!colon || colon == p)
            return 0;
        hlen = (size_t)(colon - p);
        if (hlen >= hostsz)
            return 0;
        memcpy(host, p, hlen);
        host[hlen] = 0;
    }

    port_val = strtol(colon + 1, &endp, 10);
    if (endp == colon + 1 || *endp != ':' || port_val < 1 || port_val > 65535)
        return 0;

    if (!endp[1])
        return 0;

    *port = (int)port_val;
    *addrs_out = endp + 1;
    return 1;
}

static int parse_numeric_addr(const char *tok, size_t len, int port, mh_addr_list *out)
{
    char ipbuf[128];
    char portbuf[16];
    struct addrinfo hints, *res = NULL;

    if (len >= 2 && tok[0] == '[' && tok[len - 1] == ']')
    {
        tok++;
        len -= 2;
    }

    if (len == 0 || len >= sizeof ipbuf)
        return 0;

    memcpy(ipbuf, tok, len);
    ipbuf[len] = 0;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST;
    snprintf(portbuf, sizeof portbuf, "%d", port);

    if (getaddrinfo(ipbuf, portbuf, &hints, &res) != 0 || !res)
        return 0;

    if (out)
    {
        for (const struct addrinfo *ai = res; ai; ai = ai->ai_next)
            addr_list_push(out, ai->ai_addr, (socklen_t)ai->ai_addrlen);
    }

    freeaddrinfo(res);
    return 1;
}

int mh_resolve_entry_valid(const char *entry)
{
    char host[256];
    int port = 0;
    const char *p = NULL;
    int count = 0;

    if (!split_resolve_entry(entry, host, sizeof host, &port, &p))
        return 0;

    while (*p)
    {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);

        if (!parse_numeric_addr(p, len, port, NULL))
            return 0;

        count++;
        if (!comma)
            break;
        p = comma + 1;
    }

    return count > 0;
}

static int resolve_from_overrides(const mhttp_request *req, const char *host, int port, mh_addr_list *out)
{
    if (!req || !req->resolve)
        return 0;

    for (size_t i = 0; req->resolve[i]; i++)
    {
        char rhost[256];
        int rport = 0;
        const char *addrs = NULL;

        if (!split_resolve_entry(req->resolve[i], rhost, sizeof rhost, &rport, &addrs))
            continue;

        if (rport != port)
            continue;

        if (strcmp(rhost, "*") != 0 && (strlen(rhost) != strlen(host) || mh_ci_ncmp(rhost, host, strlen(host)) != 0))
            continue;

        memset(out, 0, sizeof *out);
        while (*addrs)
        {
            const char *comma = strchr(addrs, ',');
            size_t len = comma ? (size_t)(comma - addrs) : strlen(addrs);
            parse_numeric_addr(addrs, len, port, out);
            if (!comma)
                break;
            addrs = comma + 1;
        }
        return out->count > 0;
    }

    return 0;
}

typedef struct
{
    mh_mutex lock;
    mh_cond cond;
    int done;
    int refcount;
    int gai_err;
    char host[256];
    char port[16];
    mh_addr_list list;
} mh_dns_job;

static void dns_job_release(mh_dns_job *job)
{
    int free_it;

    mh_mutex_lock(&job->lock);
    free_it = (--job->refcount == 0);
    mh_mutex_unlock(&job->lock);

    if (free_it)
    {
        mh_cond_destroy(&job->cond);
        mh_mutex_destroy(&job->lock);
        free(job);
    }
}

static void dns_worker(void *arg)
{
    mh_dns_job *job = (mh_dns_job *)arg;
    struct addrinfo hints, *res = NULL;
    mh_addr_list list = {0};
    int rc;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    rc = getaddrinfo(job->host, job->port, &hints, &res);
    if (rc == 0 && res)
    {
        for (const struct addrinfo *ai = res; ai; ai = ai->ai_next)
            addr_list_push(&list, ai->ai_addr, (socklen_t)ai->ai_addrlen);
        freeaddrinfo(res);
    }

    mh_mutex_lock(&job->lock);
    job->gai_err = rc;
    job->list = list;
    job->done = 1;
    mh_cond_signal(&job->cond);
    mh_mutex_unlock(&job->lock);

    dns_job_release(job);
}

static mhttp_error resolve_async(mh_conn *c, const char *host, int port, int64_t deadline, mh_addr_list *out)
{
    mh_dns_job *job;
    int64_t eff_deadline = deadline;
    mhttp_error err = MHTTP_OK;

    memset(out, 0, sizeof *out);

    // Skip spawning a worker thread when host is already a numeric IP literal
    if (parse_numeric_addr(host, strlen(host), port, out) && out->count > 0)
        return MHTTP_OK;

    if (strlen(host) >= sizeof job->host)
        return MHTTP_ERR_DNS;

    if (c->hard_deadline < eff_deadline)
        eff_deadline = c->hard_deadline;

    job = calloc(1, sizeof *job);
    if (!job)
        return MHTTP_ERR_NOMEM;

    mh_mutex_init(&job->lock);
    mh_cond_init(&job->cond);
    job->refcount = 2;
    snprintf(job->host, sizeof job->host, "%s", host);
    snprintf(job->port, sizeof job->port, "%d", port);

    if (mh_thread_detach(dns_worker, job) != 0)
    {
        mh_cond_destroy(&job->cond);
        mh_mutex_destroy(&job->lock);
        free(job);
        return MHTTP_ERR_DNS;
    }

    for (;;)
    {
        int64_t left;
        int slice;

        if (mh_is_cancelled(c->req))
        {
            err = MHTTP_ERR_CANCELLED;
            break;
        }

        left = eff_deadline - mh_now_ms();
        if (left <= 0)
        {
            err = MHTTP_ERR_TIMEOUT;
            break;
        }

        slice = left > DNS_WAIT_SLICE_MS ? DNS_WAIT_SLICE_MS : (int)left;

        mh_mutex_lock(&job->lock);
        if (!job->done)
            mh_cond_wait_ms(&job->cond, &job->lock, slice);

        if (job->done)
        {
            *out = job->list;
            if (job->gai_err != 0 || out->count == 0)
                err = MHTTP_ERR_DNS;
            mh_mutex_unlock(&job->lock);
            break;
        }
        mh_mutex_unlock(&job->lock);
    }

    dns_job_release(job);
    return err;
}

static mhttp_error resolve_host(mh_conn *c, const char *host, int port, int64_t deadline, mh_addr_list *out, int *from_cache)
{
    mhttp_session *s = c->req ? c->req->session : NULL;
    int ttl = c->req ? c->req->dns_cache_ttl_ms : 0;
    mhttp_error e;

    *from_cache = 0;

    if (resolve_from_overrides(c->req, host, port, out))
        return MHTTP_OK;

    if (s && ttl >= 0 && mh_dns_cache_get(s, host, port, out))
    {
        *from_cache = 1;
        return MHTTP_OK;
    }

    e = resolve_async(c, host, port, deadline, out);
    if (e == MHTTP_OK && s && ttl >= 0)
        mh_dns_cache_put(s, host, port, out, ttl > 0 ? ttl : MH_DNS_DEFAULT_TTL_MS);

    return e;
}

// Interleaves IPv6 and IPv4 candidates per RFC 8305 while preserving the preferred first family
static void build_eyeballs_list(const mh_addr_list *src, mh_addr_list *dst)
{
    mh_addr_entry v6[MH_DNS_MAX_ADDRS];
    mh_addr_entry v4[MH_DNS_MAX_ADDRS];
    int n6 = 0, n4 = 0, i6 = 0, i4 = 0;
    int prefer_v6;

    memset(dst, 0, sizeof *dst);
    if (src->count <= 0)
        return;

    for (int i = 0; i < src->count; i++)
    {
        if (src->items[i].family == AF_INET6 && n6 < MH_DNS_MAX_ADDRS)
            v6[n6++] = src->items[i];
        else if (src->items[i].family == AF_INET && n4 < MH_DNS_MAX_ADDRS)
            v4[n4++] = src->items[i];
    }

    prefer_v6 = (src->items[0].family == AF_INET6) || (n6 > 0 && n4 == 0);

    while (dst->count < MH_DNS_MAX_ADDRS && (i6 < n6 || i4 < n4))
    {
        if (prefer_v6)
        {
            if (i6 < n6)
                dst->items[dst->count++] = v6[i6++];
            if (dst->count < MH_DNS_MAX_ADDRS && i4 < n4)
                dst->items[dst->count++] = v4[i4++];
        }
        else
        {
            if (i4 < n4)
                dst->items[dst->count++] = v4[i4++];
            if (dst->count < MH_DNS_MAX_ADDRS && i6 < n6)
                dst->items[dst->count++] = v6[i6++];
        }
    }
}

static void close_socks(mh_sock *socks, int count, int skip)
{
    for (int i = 0; i < count; i++)
    {
        if (i != skip && socks[i] != MH_INVALID_SOCK)
            mh_sock_close(socks[i]);
    }
}

static mhttp_error start_candidate(const mh_addr_entry *ae, mh_sock *out_sock, int *connected, int *sys_err)
{
    int one = 1;
    mh_sock sk = socket(ae->family, SOCK_STREAM, IPPROTO_TCP);

    *out_sock = MH_INVALID_SOCK;
    *connected = 0;

    if (sk == MH_INVALID_SOCK)
    {
        *sys_err = mh_last_error();
        return MHTTP_ERR_CONNECT;
    }

    mh_sock_set_nonblock(sk);
    setsockopt(sk, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);

    if (connect(sk, (const struct sockaddr *)&ae->addr, (int)ae->len) == 0)
    {
        *out_sock = sk;
        *connected = 1;
        return MHTTP_OK;
    }

    *sys_err = mh_last_error();
    if (!mh_is_inprogress(*sys_err))
    {
        mh_sock_close(sk);
        return MHTTP_ERR_CONNECT;
    }

    *out_sock = sk;
    return MHTTP_OK;
}

static mhttp_error happy_eyeballs_connect(mh_conn *c, const mh_addr_list *raw, int64_t deadline, int *sys_err)
{
    mh_addr_list list;
    mh_sock socks[MH_DNS_MAX_ADDRS];
    int ready[MH_DNS_MAX_ADDRS];
    int active = 0;
    int next_idx = 0;
    int64_t next_attempt_at = 0;
    int64_t eff_deadline = deadline;

    build_eyeballs_list(raw, &list);
    if (list.count <= 0)
        return MHTTP_ERR_CONNECT;

    if (c->hard_deadline < eff_deadline)
        eff_deadline = c->hard_deadline;

    for (;;)
    {
        int64_t now;
        int64_t wait_ms;
        int r;

        if (mh_is_cancelled(c->req))
        {
            close_socks(socks, active, -1);
            return MHTTP_ERR_CANCELLED;
        }

        now = mh_now_ms();
        if (now >= eff_deadline)
        {
            close_socks(socks, active, -1);
            return MHTTP_ERR_TIMEOUT;
        }

        // Launch the first attempt right away, then stagger subsequent address families by EYEBALLS_DELAY_MS
        while (next_idx < list.count && active < MH_DNS_MAX_ADDRS && (active == 0 || now >= next_attempt_at))
        {
            mh_sock sk;
            int connected = 0;
            mhttp_error e = start_candidate(&list.items[next_idx], &sk, &connected, sys_err);

            next_idx++;
            if (e == MHTTP_OK && connected)
            {
                close_socks(socks, active, -1);
                c->sock = sk;
                return MHTTP_OK;
            }
            if (e == MHTTP_OK)
            {
                socks[active++] = sk;
                next_attempt_at = now + EYEBALLS_DELAY_MS;
                break;
            }
        }

        if (active == 0)
        {
            if (next_idx < list.count)
                continue;
            return MHTTP_ERR_CONNECT;
        }

        wait_ms = eff_deadline - now;
        if (wait_ms > WAIT_SLICE_MS)
            wait_ms = WAIT_SLICE_MS;
        if (next_idx < list.count && next_attempt_at - now < wait_ms)
            wait_ms = next_attempt_at - now;
        if (wait_ms < 1)
            wait_ms = 1;

        r = mh_sock_wait_any(socks, active, 1, (int)wait_ms, ready);
        if (r < 0)
        {
            *sys_err = mh_last_error();
            close_socks(socks, active, -1);
            return MHTTP_ERR_CONNECT;
        }

        if (r == 0)
            continue;

        for (int i = 0; i < active; i++)
        {
            int so = 0;
            socklen_t sl = sizeof so;

            if (!ready[i])
                continue;

            if (getsockopt(socks[i], SOL_SOCKET, SO_ERROR, (char *)&so, &sl) != 0)
                so = mh_last_error();

            if (so == 0)
            {
                mh_sock winner = socks[i];
                close_socks(socks, active, i);
                c->sock = winner;
                return MHTTP_OK;
            }

            *sys_err = so;
            mh_sock_close(socks[i]);
            socks[i] = socks[--active];
            ready[i] = ready[active];
            i--;
            next_attempt_at = mh_now_ms();
        }
    }
}

mhttp_error mh_conn_connect(mh_conn *c, const mh_url *u, int64_t deadline)
{
    mh_addr_list list;
    mhttp_error e;
    int from_cache = 0;
    int sys_err = 0;

    e = resolve_host(c, u->host, u->port, deadline, &list, &from_cache);
    if (e)
        return e == MHTTP_ERR_DNS ? mh_fail(c->res, MHTTP_ERR_DNS, "cannot resolve host '%s'", u->host) : mh_fail_wait(c->res, e);

    e = happy_eyeballs_connect(c, &list, deadline, &sys_err);

    // Drop stale cached addresses on connect failure and retry once with a fresh DNS lookup
    if (e == MHTTP_ERR_CONNECT && from_cache && c->req && c->req->session)
    {
        mh_dns_cache_invalidate(c->req->session, u->host, u->port);
        e = resolve_host(c, u->host, u->port, deadline, &list, &from_cache);
        if (e)
            return e == MHTTP_ERR_DNS ? mh_fail(c->res, MHTTP_ERR_DNS, "cannot resolve host '%s'", u->host) : mh_fail_wait(c->res, e);

        e = happy_eyeballs_connect(c, &list, deadline, &sys_err);
    }

    if (e == MHTTP_OK)
        return MHTTP_OK;

    if (e == MHTTP_ERR_TIMEOUT || e == MHTTP_ERR_CANCELLED)
        return mh_fail_wait(c->res, e);

    return mh_fail(c->res, MHTTP_ERR_CONNECT, "connect to %s:%d failed (err %d)", u->host, u->port, sys_err);
}

static mhttp_error extract_raw_ip(const mh_addr_list *list, uint8_t *addr, size_t *addr_len)
{
    for (int i = 0; i < list->count; i++)
    {
        if (list->items[i].family == AF_INET)
        {
            const struct sockaddr_in *sa = (const struct sockaddr_in *)&list->items[i].addr;
            memcpy(addr, &sa->sin_addr, 4);
            *addr_len = 4;
            return MHTTP_OK;
        }
        if (list->items[i].family == AF_INET6)
        {
            const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)&list->items[i].addr;
            memcpy(addr, &sa->sin6_addr, 16);
            *addr_len = 16;
            return MHTTP_OK;
        }
    }
    return MHTTP_ERR_DNS;
}

mhttp_error mh_conn_resolve_ip(const char *host, int numeric_only, uint8_t *addr, size_t *addr_len)
{
    struct addrinfo hints, *list = NULL;
    mhttp_error res = MHTTP_ERR_DNS;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (numeric_only)
        hints.ai_flags = AI_NUMERICHOST;

    if (getaddrinfo(host, NULL, &hints, &list) != 0 || !list)
        return MHTTP_ERR_DNS;

    for (const struct addrinfo *ai = list; ai; ai = ai->ai_next)
    {
        if (ai->ai_family == AF_INET)
        {
            const struct sockaddr_in *sa = (const struct sockaddr_in *)ai->ai_addr;
            memcpy(addr, &sa->sin_addr, 4);
            *addr_len = 4;
            res = MHTTP_OK;
            break;
        }
        if (ai->ai_family == AF_INET6)
        {
            const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)ai->ai_addr;
            memcpy(addr, &sa->sin6_addr, 16);
            *addr_len = 16;
            res = MHTTP_OK;
            break;
        }
    }

    freeaddrinfo(list);
    return res;
}

mhttp_error mh_conn_resolve_ip_for(mh_conn *c, const char *host, int port, int64_t deadline, uint8_t *addr, size_t *addr_len)
{
    mh_addr_list list;
    int from_cache = 0;
    mhttp_error e = resolve_host(c, host, port, deadline, &list, &from_cache);

    if (e)
        return e;

    return extract_raw_ip(&list, addr, addr_len);
}

mhttp_error mh_conn_write(mh_conn *c, const uint8_t *p, size_t n)
{
    mh_tls_ctx *tls = active_tls(c);

    while (n)
    {
        int sent;
        size_t chunk = n > INT_MAX ? INT_MAX : n;

        if (tls)
        {
            int ret = mbedtls_ssl_write(&tls->ssl, p, chunk);

            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
            {
                mhttp_error e = wait_io(c, ret == MBEDTLS_ERR_SSL_WANT_WRITE);
                if (e)
                    return e;
                continue;
            }

            if (ret < 0)
                return mh_tls_fail(c, MHTTP_ERR_SEND, ret, "TLS write");

            sent = ret;
        }
        else
        {
            sent = mh_sock_send(c->sock, p, chunk);

            if (sent < 0)
            {
                int err = mh_last_error();

                if (mh_is_wouldblock(err))
                {
                    mhttp_error e = wait_io(c, 1);
                    if (e)
                        return e;
                    continue;
                }

                return mh_fail(c->res, MHTTP_ERR_SEND, "send failed (err %d)", err);
            }
        }

        p += sent;
        n -= (size_t)sent;
    }
    return MHTTP_OK;
}

mhttp_error mh_conn_read(mh_conn *c, uint8_t *buf, size_t n, size_t *got)
{
    mh_tls_ctx *tls = active_tls(c);

    *got = 0;
    if (n > INT_MAX)
        n = INT_MAX;

    for (;;)
    {
        mhttp_error e;

        if (tls)
        {
            int ret = mbedtls_ssl_read(&tls->ssl, buf, n);

            if (ret > 0)
            {
                *got = (size_t)ret;
                return MHTTP_OK;
            }

            if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || ret == MBEDTLS_ERR_SSL_CONN_EOF)
                return MHTTP_OK;

            if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
            {
                e = wait_io(c, ret == MBEDTLS_ERR_SSL_WANT_WRITE);
                if (e)
                    return e;
                continue;
            }

            if (ret == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
                continue;

            return mh_tls_fail(c, MHTTP_ERR_RECV, ret, "TLS read");
        }
        else
        {
            int r = mh_sock_recv(c->sock, buf, n);

            if (r > 0)
            {
                *got = (size_t)r;
                return MHTTP_OK;
            }

            if (r == 0)
                return MHTTP_OK;

            if (mh_is_wouldblock(mh_last_error()))
            {
                e = wait_io(c, 0);
                if (e)
                    return e;
                continue;
            }

            return mh_fail(c->res, MHTTP_ERR_RECV, "recv failed (err %d)", mh_last_error());
        }
    }
}

static mhttp_error fill(mh_conn *c)
{
    size_t got;
    mhttp_error e = mh_conn_read(c, c->rbuf, sizeof c->rbuf, &got);

    if (e)
        return e;

    c->rpos = 0;
    c->rlen = got;
    c->rx_bytes += got;
    if (!got)
        c->reof = 1;

    return MHTTP_OK;
}

mhttp_error mh_conn_read_line(mh_conn *c, char *out, size_t max)
{
    size_t n = 0;

    for (;;)
    {
        char ch;

        if (c->rpos >= c->rlen)
        {
            mhttp_error e;

            if (c->reof)
                return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "unexpected end of stream");

            e = fill(c);
            if (e)
                return e;

            if (c->reof)
                return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "unexpected end of stream");
        }

        ch = (char)c->rbuf[c->rpos++];

        if (ch == '\n')
        {
            if (n && out[n - 1] == '\r')
                n--;
            out[n] = 0;
            return MHTTP_OK;
        }

        if (n + 1 >= max)
            return mh_fail(c->res, MHTTP_ERR_PROTOCOL, "line too long");

        out[n++] = ch;
    }
}

mhttp_error mh_conn_read_buffered(mh_conn *c, const uint8_t **ptr, size_t *n, size_t max)
{
    if (c->rpos >= c->rlen)
    {
        mhttp_error e;

        *n = 0;
        if (c->reof)
            return MHTTP_OK;

        e = fill(c);
        if (e)
            return e;

        if (c->reof)
            return MHTTP_OK;
    }

    *ptr = c->rbuf + c->rpos;
    *n = c->rlen - c->rpos;
    if (*n > max)
        *n = max;

    c->rpos += *n;
    return MHTTP_OK;
}