// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "pool.h"
#include "cookie.h"
#include "platform.h"
#include "util.h"

#include <stdlib.h>
#include <string.h>

#define MH_POOL_SLOTS    8
#define MH_POOL_IDLE_MS  30000

struct mhttp_session
{
    mh_mutex lock; // a session may be shared by several threads

    struct
    {
        mh_conn *c;
        char key[MH_POOL_KEY_MAX];
        int64_t since;
    } slot[MH_POOL_SLOTS];

    mh_cookie_jar jar;
};

mhttp_session *mhttp_session_new(void)
{
    mhttp_session *s = calloc(1, sizeof *s);

    if (s)
        mh_mutex_init(&s->lock);

    return s;
}

static void drop(mhttp_session *s, int i)
{
    mh_conn_free(s->slot[i].c);
    s->slot[i].c = NULL;
}

void mhttp_session_free(mhttp_session *s)
{
    if (!s)
        return;

    for (int i = 0; i < MH_POOL_SLOTS; i++)
        if (s->slot[i].c)
            drop(s, i);

    mh_cookie_jar_free(&s->jar);
    mh_mutex_destroy(&s->lock);
    free(s);
}

mh_conn *mh_pool_take(mhttp_session *s, const char *key)
{
    int64_t now = mh_now_ms();
    int best = -1;
    mh_conn *taken = NULL;

    // A connection is handed to exactly one request, so threads never share one
    mh_mutex_lock(&s->lock);

    for (int i = 0; i < MH_POOL_SLOTS; i++)
    {
        if (!s->slot[i].c)
            continue;

        if (now - s->slot[i].since > MH_POOL_IDLE_MS || mh_conn_is_stale(s->slot[i].c))
        {
            drop(s, i);
            continue;
        }

        if (strcmp(s->slot[i].key, key) == 0 && (best < 0 || s->slot[i].since > s->slot[best].since))
            best = i;
    }

    if (best >= 0)
    {
        taken = s->slot[best].c;
        s->slot[best].c = NULL;
    }

    mh_mutex_unlock(&s->lock);
    return taken;
}

void mh_pool_put(mhttp_session *s, const char *key, mh_conn *c)
{
    int free_slot = -1, oldest = 0;

    // The request is over, nothing may point into it any more
    c->req = NULL;
    c->res = NULL;

    if (strlen(key) >= MH_POOL_KEY_MAX)
    {
        mh_conn_free(c);
        return;
    }

    mh_mutex_lock(&s->lock);

    for (int i = 0; i < MH_POOL_SLOTS; i++)
    {
        if (!s->slot[i].c)
        {
            if (free_slot < 0)
                free_slot = i;
        }
        else if (s->slot[i].since < s->slot[oldest].since || !s->slot[oldest].c)
        {
            oldest = i;
        }
    }

    if (free_slot < 0)
    {
        drop(s, oldest);
        free_slot = oldest;
    }

    s->slot[free_slot].c = c;
    s->slot[free_slot].since = mh_now_ms();
    memcpy(s->slot[free_slot].key, key, strlen(key) + 1);

    mh_mutex_unlock(&s->lock);
}

void mhttp_session_enable_cookies(mhttp_session *s, int enable)
{
    if (!s)
        return;

    mh_mutex_lock(&s->lock);
    s->jar.enabled = (enable != 0);
    mh_mutex_unlock(&s->lock);
}

void mhttp_session_clear_cookies(mhttp_session *s)
{
    if (!s)
        return;

    mh_mutex_lock(&s->lock);
    mh_cookie_jar_clear(&s->jar);
    mh_mutex_unlock(&s->lock);
}

int mhttp_session_cookie_count(mhttp_session *s)
{
    int n;

    if (!s)
        return 0;

    mh_mutex_lock(&s->lock);
    n = mh_cookie_jar_count(&s->jar);
    mh_mutex_unlock(&s->lock);
    return n;
}

mhttp_error mhttp_session_set_cookie(mhttp_session *s, const char *url, const char *set_cookie)
{
    mhttp_response dummy = {0};
    mh_url u;
    mhttp_error e;

    if (!s || !url || !set_cookie)
        return MHTTP_ERR_PARAM;

    e = mh_url_parse(url, &u, &dummy);
    if (e)
        return e;

    mh_mutex_lock(&s->lock);
    e = mh_cookie_jar_set_line(&s->jar, &u, set_cookie);
    mh_mutex_unlock(&s->lock);

    mh_url_free(&u);
    return e;
}

mhttp_error mhttp_session_load_cookies(mhttp_session *s, const char *path)
{
    mhttp_error e;

    if (!s || !path)
        return MHTTP_ERR_PARAM;

    mh_mutex_lock(&s->lock);
    e = mh_cookie_jar_load(&s->jar, path);
    mh_mutex_unlock(&s->lock);
    return e;
}

mhttp_error mhttp_session_save_cookies(mhttp_session *s, const char *path)
{
    mhttp_error e;

    if (!s || !path)
        return MHTTP_ERR_PARAM;

    mh_mutex_lock(&s->lock);
    e = mh_cookie_jar_save(&s->jar, path);
    mh_mutex_unlock(&s->lock);
    return e;
}

mhttp_error mh_session_cookie_header(mhttp_session *s, const mh_url *url, char **out)
{
    mhttp_error e;

    *out = NULL;
    if (!s || !url)
        return MHTTP_OK;

    mh_mutex_lock(&s->lock);
    e = mh_cookie_jar_build_header(&s->jar, url, out);
    mh_mutex_unlock(&s->lock);
    return e;
}

void mh_session_ingest_cookies(mhttp_session *s, const mh_url *url, const mhttp_response *res)
{
    const char *cursor = NULL;
    char name[64];
    char val[8192];

    if (!s || !url || !res || !res->headers)
        return;

    mh_mutex_lock(&s->lock);
    if (!s->jar.enabled)
    {
        mh_mutex_unlock(&s->lock);
        return;
    }

    while (mhttp_response_header_next(res, &cursor, name, sizeof name, val, sizeof val))
    {
        if (mh_ci_ncmp(name, "Set-Cookie", 10) == 0 && name[10] == 0)
            mh_cookie_jar_set_line(&s->jar, url, val);
    }

    mh_mutex_unlock(&s->lock);
}