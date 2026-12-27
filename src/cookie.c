// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "cookie.h"
#include "util.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define MH_COOKIE_MAX 2048

static void cookie_free(mh_cookie *c)
{
    if (!c)
        return;
    free(c->name);
    free(c->value);
    free(c->domain);
    free(c->path);
    free(c);
}

void mh_cookie_jar_clear(mh_cookie_jar *jar)
{
    mh_cookie *c = jar->head;

    while (c)
    {
        mh_cookie *next = c->next;
        cookie_free(c);
        c = next;
    }
    jar->head = NULL;
    jar->count = 0;
}

void mh_cookie_jar_free(mh_cookie_jar *jar)
{
    mh_cookie_jar_clear(jar);
    jar->enabled = 0;
}

static void trim_ows(const char **p, const char **end)
{
    while (*p < *end && (**p == ' ' || **p == '\t'))
        (*p)++;
    while (*end > *p && ((*end)[-1] == ' ' || (*end)[-1] == '\t' || (*end)[-1] == '\r' || (*end)[-1] == '\n'))
        (*end)--;
}

static char *dup_lower(const char *s, size_t len)
{
    char *out = malloc(len + 1);
    if (!out)
        return NULL;

    for (size_t i = 0; i < len; i++)
        out[i] = (char)tolower((unsigned char)s[i]);
    out[len] = 0;
    return out;
}

static char *dup_span(const char *s, size_t len)
{
    char *out = malloc(len + 1);
    if (!out)
        return NULL;

    memcpy(out, s, len);
    out[len] = 0;
    return out;
}

static int is_ip_literal(const char *host)
{
    int dots = 0;
    int seg_digits = 0;
    int val = 0;

    if (!host || !*host)
        return 0;

    if (strchr(host, ':') != NULL)
        return 1;

    for (const char *p = host; *p; p++)
    {
        if (*p == '.')
        {
            if (seg_digits == 0 || ++dots > 3)
                return 0;
            seg_digits = 0;
            val = 0;
        }
        else if (*p >= '0' && *p <= '9')
        {
            val = val * 10 + (*p - '0');
            if (++seg_digits > 3 || val > 255)
                return 0;
        }
        else
        {
            return 0;
        }
    }

    return dots == 3 && seg_digits > 0;
}

// RFC 6265 5.1.3 domain-match (expects both host and dom already lowercased)
static int domain_matches(const char *host, const char *dom, int host_only)
{
    size_t hlen = strlen(host);
    size_t dlen = strlen(dom);

    if (strcmp(host, dom) == 0)
        return 1;

    if (host_only || is_ip_literal(host))
        return 0;

    if (hlen <= dlen)
        return 0;

    return host[hlen - dlen - 1] == '.' && strcmp(host + hlen - dlen, dom) == 0;
}

// Reject bare TLDs like "com" unless it is an exact host match (e.g. "localhost")
static int valid_cookie_domain(const char *host, const char *dom)
{
    if (!*dom)
        return 0;

    if (strcmp(host, dom) == 0)
        return 1;

    if (strchr(dom, '.') == NULL)
        return 0;

    return domain_matches(host, dom, 0);
}

// RFC 6265 5.1.4 default-path from request path (before '?')
static char *default_path_from_url(const char *url_path)
{
    size_t plen = strcspn(url_path, "?");
    const char *last_slash;

    if (plen == 0 || url_path[0] != '/')
        return mh_strdup("/");

    last_slash = NULL;
    for (size_t i = 0; i < plen; i++)
        if (url_path[i] == '/')
            last_slash = url_path + i;

    if (!last_slash || last_slash == url_path)
        return mh_strdup("/");

    return dup_span(url_path, (size_t)(last_slash - url_path));
}

// RFC 6265 5.1.4 path-match
static int path_matches(const char *req_path, size_t req_len, const char *cookie_path)
{
    size_t clen = strlen(cookie_path);

    if (req_len == clen && memcmp(req_path, cookie_path, clen) == 0)
        return 1;

    if (req_len > clen && memcmp(req_path, cookie_path, clen) == 0)
        return cookie_path[clen - 1] == '/' || req_path[clen] == '/';

    return 0;
}

static int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    int64_t era;
    unsigned yoe, doy, doe;

    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (unsigned)(y - era * 400);
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static int days_in_month(int year, int month)
{
    static const int dim[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int leap = (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));

    if (month == 2 && leap)
        return 29;
    return dim[month - 1];
}

static int is_date_delim(unsigned char c)
{
    return c == 0x09 || (c >= 0x20 && c <= 0x2f) || (c >= 0x3b && c <= 0x40) || (c >= 0x5b && c <= 0x60) || (c >= 0x7b && c <= 0x7e);
}

static int parse_time_token(const char *tok, size_t len, int *hh, int *mm, int *ss)
{
    size_t i = 0;
    int parts[3] = {0};

    for (int p = 0; p < 3; p++)
    {
        int digits = 0;
        int val = 0;

        while (i < len && tok[i] >= '0' && tok[i] <= '9')
        {
            if (++digits > 2)
                return 0;
            val = val * 10 + (tok[i] - '0');
            i++;
        }

        if (digits == 0)
            return 0;

        parts[p] = val;

        if (p < 2)
        {
            if (i >= len || tok[i] != ':')
                return 0;
            i++;
        }
    }

    if (i != len)
        return 0;

    *hh = parts[0];
    *mm = parts[1];
    *ss = parts[2];
    return 1;
}

static int parse_digits_token(const char *tok, size_t len, int min_d, int max_d, int *out)
{
    int val = 0;

    if (len < (size_t)min_d || len > (size_t)max_d)
        return 0;

    for (size_t i = 0; i < len; i++)
    {
        if (tok[i] < '0' || tok[i] > '9')
            return 0;
        val = val * 10 + (tok[i] - '0');
    }

    *out = val;
    return 1;
}

static int parse_month_token(const char *tok, size_t len)
{
    static const char *const months[12] = {
        "jan",
        "feb",
        "mar",
        "apr",
        "may",
        "jun",
        "jul",
        "aug",
        "sep",
        "oct",
        "nov",
        "dec"
    };

    if (len < 3)
        return 0;

    for (int i = 0; i < 12; i++)
        if (mh_ci_ncmp(tok, months[i], 3) == 0)
            return i + 1;

    return 0;
}

// RFC 6265 5.1.1 tolerant HTTP cookie date parser (UTC epoch seconds)
static int parse_http_date(const char *s, size_t len, int64_t *out_ts)
{
    const char *p = s;
    const char *end = s + len;
    int found_time = 0, found_day = 0, found_month = 0, found_year = 0;
    int hh = 0, mm = 0, ss = 0, day = 0, month = 0, year = 0;

    while (p < end)
    {
        const char *tok;
        size_t tlen;

        while (p < end && is_date_delim((unsigned char)*p))
            p++;
        if (p >= end)
            break;

        tok = p;
        while (p < end && !is_date_delim((unsigned char)*p))
            p++;
        tlen = (size_t)(p - tok);

        if (!found_time && parse_time_token(tok, tlen, &hh, &mm, &ss))
        {
            found_time = 1;
        }
        else if (!found_day && parse_digits_token(tok, tlen, 1, 2, &day))
        {
            found_day = 1;
        }
        else if (!found_month && (month = parse_month_token(tok, tlen)) > 0)
        {
            found_month = 1;
        }
        else if (!found_year && parse_digits_token(tok, tlen, 2, 4, &year))
        {
            found_year = 1;
        }
    }

    if (!found_time || !found_day || !found_month || !found_year)
        return 0;

    if (year >= 70 && year <= 99)
        year += 1900;
    else if (year >= 0 && year <= 69)
        year += 2000;

    if (year < 1601 || day < 1 || day > days_in_month(year, month) || hh > 23 || mm > 59 || ss > 59)
        return 0;

    *out_ts = days_from_civil(year, (unsigned)month, (unsigned)day) * 86400 + (int64_t)hh * 3600 + (int64_t)mm * 60 + ss;
    return 1;
}

static int parse_max_age(const char *s, size_t len, int64_t now, int64_t *out_ts)
{
    int neg = 0;
    uint64_t val = 0;
    size_t i = 0;

    if (len == 0)
        return 0;

    if (s[0] == '-')
    {
        neg = 1;
        i = 1;
    }

    if (i == len)
        return 0;

    for (; i < len; i++)
    {
        if (s[i] < '0' || s[i] > '9')
            return 0;
        if (val <= (uint64_t)INT64_MAX / 10)
            val = val * 10 + (uint64_t)(s[i] - '0');
        else
            val = (uint64_t)INT64_MAX;
    }

    if (neg || val == 0)
    {
        *out_ts = now - 1;
        return 1;
    }

    if (val > (uint64_t)(INT64_MAX - now))
        *out_ts = INT64_MAX;
    else
        *out_ts = now + (int64_t)val;

    return 1;
}

static int valid_cookie_name(const char *s, size_t len)
{
    if (len == 0)
        return 0;

    for (size_t i = 0; i < len; i++)
    {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f || c == ';' || c == '=')
            return 0;
    }
    return 1;
}

static int valid_cookie_value(const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c >= 0x7f || c == ';')
            return 0;
    }
    return 1;
}

static mh_cookie **find_slot(mh_cookie_jar *jar, const char *name, const char *domain, const char *path)
{
    mh_cookie **pp = &jar->head;

    while (*pp)
    {
        mh_cookie *c = *pp;
        if (strcmp(c->name, name) == 0 && strcmp(c->domain, domain) == 0 && strcmp(c->path, path) == 0)
            return pp;
        pp = &c->next;
    }

    return pp;
}

static void prune_expired(mh_cookie_jar *jar, int64_t now)
{
    mh_cookie **pp = &jar->head;

    while (*pp)
    {
        mh_cookie *c = *pp;
        if (c->persistent && c->expires <= now)
        {
            *pp = c->next;
            cookie_free(c);
            jar->count--;
        }
        else
        {
            pp = &c->next;
        }
    }
}

static void evict_oldest(mh_cookie_jar *jar)
{
    mh_cookie *c = jar->head;
    if (!c)
        return;
    jar->head = c->next;
    cookie_free(c);
    jar->count--;
}

static mhttp_error upsert_cookie(mh_cookie_jar *jar, mh_cookie *nc, int64_t now)
{
    mh_cookie **slot = find_slot(jar, nc->name, nc->domain, nc->path);

    if (nc->persistent && nc->expires <= now)
    {
        if (*slot)
        {
            mh_cookie *old = *slot;
            *slot = old->next;
            cookie_free(old);
            jar->count--;
        }
        cookie_free(nc);
        return MHTTP_OK;
    }

    if (*slot)
    {
        mh_cookie *old = *slot;
        nc->next = old->next;
        *slot = nc;
        cookie_free(old);
        return MHTTP_OK;
    }

    if (jar->count >= MH_COOKIE_MAX)
    {
        prune_expired(jar, now);
        while (jar->count >= MH_COOKIE_MAX)
            evict_oldest(jar);
    }

    // Append at tail so older insertion order is preserved for tie-breaks
    slot = &jar->head;
    while (*slot)
        slot = &(*slot)->next;
    *slot = nc;
    jar->count++;
    return MHTTP_OK;
}

mhttp_error mh_cookie_jar_set_line(mh_cookie_jar *jar, const mh_url *url, const char *line)
{
    const char *p = line;
    const char *semi;
    const char *eq;
    const char *nstart, *nend, *vstart, *vend;
    char *req_host = NULL;
    char *attr_domain = NULL;
    char *attr_path = NULL;
    int has_expires = 0, has_max_age = 0;
    int64_t exp_ts = 0, max_age_ts = 0;
    int secure = 0, http_only = 0;
    int64_t now = (int64_t)time(NULL);
    mh_cookie *c;

    if (!jar || !url || !line)
        return MHTTP_ERR_PARAM;

    semi = strchr(p, ';');
    {
        const char *nv_end = semi ? semi : p + strlen(p);
        eq = memchr(p, '=', (size_t)(nv_end - p));
        if (!eq)
            return MHTTP_OK;

        nstart = p;
        nend = eq;
        vstart = eq + 1;
        vend = nv_end;
        trim_ows(&nstart, &nend);
        trim_ows(&vstart, &vend);

        if (!valid_cookie_name(nstart, (size_t)(nend - nstart)) || !valid_cookie_value(vstart, (size_t)(vend - vstart)))
            return MHTTP_OK;
    }

    req_host = dup_lower(url->host, strlen(url->host));
    if (!req_host)
        return MHTTP_ERR_NOMEM;

    p = semi ? semi + 1 : "";
    while (*p)
    {
        const char *next = strchr(p, ';');
        const char *aend = next ? next : p + strlen(p);
        const char *aeq = memchr(p, '=', (size_t)(aend - p));
        const char *kstart = p, *kend = aeq ? aeq : aend;
        const char *avstart = aeq ? aeq + 1 : aend, *avend = aend;
        size_t klen, avlen;

        trim_ows(&kstart, &kend);
        trim_ows(&avstart, &avend);
        klen = (size_t)(kend - kstart);
        avlen = (size_t)(avend - avstart);

        if (klen == 7 && mh_ci_ncmp(kstart, "Expires", 7) == 0)
        {
            int64_t ts;
            if (parse_http_date(avstart, avlen, &ts))
            {
                has_expires = 1;
                exp_ts = ts;
            }
        }
        else if (klen == 7 && mh_ci_ncmp(kstart, "Max-Age", 7) == 0)
        {
            int64_t ts;
            if (parse_max_age(avstart, avlen, now, &ts))
            {
                has_max_age = 1;
                max_age_ts = ts;
            }
        }
        else if (klen == 6 && mh_ci_ncmp(kstart, "Domain", 6) == 0)
        {
            while (avlen > 0 && *avstart == '.')
            {
                avstart++;
                avlen--;
            }
            free(attr_domain);
            attr_domain = dup_lower(avstart, avlen);
            if (!attr_domain)
            {
                free(req_host);
                free(attr_path);
                return MHTTP_ERR_NOMEM;
            }
        }
        else if (klen == 4 && mh_ci_ncmp(kstart, "Path", 4) == 0)
        {
            if (avlen > 0 && avstart[0] == '/')
            {
                free(attr_path);
                attr_path = dup_span(avstart, avlen);
                if (!attr_path)
                {
                    free(req_host);
                    free(attr_domain);
                    return MHTTP_ERR_NOMEM;
                }
            }
        }
        else if (klen == 6 && mh_ci_ncmp(kstart, "Secure", 6) == 0)
        {
            secure = 1;
        }
        else if (klen == 8 && mh_ci_ncmp(kstart, "HttpOnly", 8) == 0)
        {
            http_only = 1;
        }

        p = next ? next + 1 : aend;
    }

    // Plain HTTP must not set Secure cookies
    if (secure && !url->https)
        goto ignore;

    // Cookie prefix security (RFC 6265bis)
    {
        size_t nlen = (size_t)(nend - nstart);
        if (nlen >= 9 && memcmp(nstart, "__Secure-", 9) == 0 && (!secure || !url->https))
            goto ignore;
        if (nlen >= 7 && memcmp(nstart, "__Host-", 7) == 0)
        {
            if (!secure || !url->https || attr_domain != NULL || !attr_path || strcmp(attr_path, "/") != 0)
                goto ignore;
        }
    }

    if (attr_domain)
    {
        if (!valid_cookie_domain(req_host, attr_domain))
            goto ignore;
    }

    c = calloc(1, sizeof *c);
    if (!c)
    {
        free(req_host);
        free(attr_domain);
        free(attr_path);
        return MHTTP_ERR_NOMEM;
    }

    c->name = dup_span(nstart, (size_t)(nend - nstart));
    c->value = dup_span(vstart, (size_t)(vend - vstart));
    c->host_only = (attr_domain == NULL);
    c->domain = attr_domain ? attr_domain : req_host;
    c->path = attr_path ? attr_path : default_path_from_url(url->path);
    c->secure = secure;
    c->http_only = http_only;

    if (attr_domain)
        free(req_host);

    if (!c->name || !c->value || !c->domain || !c->path)
    {
        cookie_free(c);
        return MHTTP_ERR_NOMEM;
    }

    if (has_max_age)
    {
        c->persistent = 1;
        c->expires = max_age_ts;
    }
    else if (has_expires)
    {
        c->persistent = 1;
        c->expires = exp_ts;
    }

    return upsert_cookie(jar, c, now);

ignore:
    free(req_host);
    free(attr_domain);
    free(attr_path);
    return MHTTP_OK;
}

typedef struct
{
    mh_cookie *c;
    size_t path_len;
} mh_cookie_match;

static int cmp_match_desc(const void *a, const void *b)
{
    const mh_cookie_match *x = a;
    const mh_cookie_match *y = b;

    if (x->path_len != y->path_len)
        return y->path_len > x->path_len ? 1 : -1;
    return 0;
}

mhttp_error mh_cookie_jar_build_header(mh_cookie_jar *jar, const mh_url *url, char **out)
{
    char *req_host;
    size_t req_path_len;
    int64_t now = (int64_t)time(NULL);
    mh_cookie_match *matches = NULL;
    size_t cap = 0, n = 0;
    mh_strbuf sb = {0};

    *out = NULL;

    if (!jar || !jar->enabled || !jar->head || !url)
        return MHTTP_OK;

    prune_expired(jar, now);
    if (!jar->head)
        return MHTTP_OK;

    req_host = dup_lower(url->host, strlen(url->host));
    if (!req_host)
        return MHTTP_ERR_NOMEM;

    req_path_len = strcspn(url->path, "?");

    for (mh_cookie *c = jar->head; c; c = c->next)
    {
        if (c->secure && !url->https)
            continue;
        if (!domain_matches(req_host, c->domain, c->host_only))
            continue;
        if (!path_matches(url->path, req_path_len, c->path))
            continue;

        if (n == cap)
        {
            size_t new_cap = cap ? cap * 2 : 16;
            mh_cookie_match *grown = realloc(matches, new_cap * sizeof *grown);
            if (!grown)
            {
                free(matches);
                free(req_host);
                return MHTTP_ERR_NOMEM;
            }
            matches = grown;
            cap = new_cap;
        }

        matches[n].c = c;
        matches[n].path_len = strlen(c->path);
        n++;
    }

    free(req_host);

    if (n == 0)
        return MHTTP_OK;

    if (n > 1)
        qsort(matches, n, sizeof *matches, cmp_match_desc);

    for (size_t i = 0; i < n; i++)
    {
        if (!mh_sb_addf(&sb, "%s%s=%s", i ? "; " : "", matches[i].c->name, matches[i].c->value))
        {
            mh_sb_free(&sb);
            free(matches);
            return MHTTP_ERR_NOMEM;
        }
    }

    free(matches);
    *out = sb.p;
    return MHTTP_OK;
}

int mh_cookie_jar_count(mh_cookie_jar *jar)
{
    int64_t now = (int64_t)time(NULL);
    prune_expired(jar, now);
    return (int)jar->count;
}

mhttp_error mh_cookie_jar_load(mh_cookie_jar *jar, const char *path)
{
    FILE *f;
    char line[16384];
    int64_t now = (int64_t)time(NULL);

    if (!jar || !path || !path[0])
        return MHTTP_ERR_PARAM;

    f = fopen(path, "rb");
    if (!f)
        return MHTTP_ERR_IO;

    while (fgets(line, sizeof line, f))
    {
        size_t len = strlen(line);
        char *fields[7];
        char *p = line;
        int http_only = 0;
        int ok = 1;
        mh_cookie *c;

        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = 0;

        if (len == 0)
            continue;

        if (strncmp(p, "#HttpOnly_", 10) == 0)
        {
            http_only = 1;
            p += 10;
        }
        else if (p[0] == '#')
        {
            continue;
        }

        for (int i = 0; i < 7; i++)
        {
            fields[i] = p;
            if (i < 6)
            {
                char *tab = strchr(p, '\t');
                if (!tab)
                {
                    ok = 0;
                    break;
                }
                *tab = 0;
                p = tab + 1;
            }
        }
        if (!ok)
            continue;

        while (fields[0][0] == '.')
            fields[0]++;

        if (!fields[0][0] || !fields[2][0] || !valid_cookie_name(fields[5], strlen(fields[5])))
            continue;

        c = calloc(1, sizeof *c);
        if (!c)
        {
            fclose(f);
            return MHTTP_ERR_NOMEM;
        }

        c->domain = dup_lower(fields[0], strlen(fields[0]));
        c->host_only = (mh_ci_ncmp(fields[1], "TRUE", 5) != 0);
        c->path = mh_strdup(fields[2]);
        c->secure = (mh_ci_ncmp(fields[3], "TRUE", 5) == 0);
        c->http_only = http_only;
        c->name = mh_strdup(fields[5]);
        c->value = mh_strdup(fields[6]);

        {
            long long exp = strtoll(fields[4], NULL, 10);
            if (exp > 0)
            {
                c->persistent = 1;
                c->expires = (int64_t)exp;
            }
        }

        if (!c->domain || !c->path || !c->name || !c->value)
        {
            cookie_free(c);
            fclose(f);
            return MHTTP_ERR_NOMEM;
        }

        upsert_cookie(jar, c, now);
    }

    if (ferror(f))
    {
        fclose(f);
        return MHTTP_ERR_IO;
    }

    fclose(f);
    return MHTTP_OK;
}

mhttp_error mh_cookie_jar_save(mh_cookie_jar *jar, const char *path)
{
    FILE *f;
    int64_t now = (int64_t)time(NULL);

    if (!jar || !path || !path[0])
        return MHTTP_ERR_PARAM;

    prune_expired(jar, now);

    f = fopen(path, "wb");
    if (!f)
        return MHTTP_ERR_IO;

    fprintf(f, "# Netscape HTTP Cookie File\n# Generated by mHTTP\n\n");

    for (mh_cookie *c = jar->head; c; c = c->next)
    {
        fprintf(f, "%s%s%s\t%s\t%s\t%s\t%lld\t%s\t%s\n",
            c->http_only ? "#HttpOnly_" : "",
            (!c->host_only && c->domain[0] != '.') ? "." : "",
            c->domain,
            c->host_only ? "FALSE" : "TRUE",
            c->path,
            c->secure ? "TRUE" : "FALSE",
            c->persistent ? (long long)c->expires : 0LL,
            c->name,
            c->value);
    }

    if (ferror(f))
    {
        fclose(f);
        return MHTTP_ERR_IO;
    }

    if (fclose(f) != 0)
        return MHTTP_ERR_IO;

    return MHTTP_OK;
}