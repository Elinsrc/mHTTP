// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_COOKIE_H
#define MHTTP_COOKIE_H

#include "url.h"

#include <stddef.h>
#include <stdint.h>

typedef struct mh_cookie
{
    char *name;
    char *value;
    char *domain;
    char *path;
    int64_t expires;
    int persistent;
    int host_only;
    int secure;
    int http_only;
    struct mh_cookie *next;
} mh_cookie;

typedef struct mh_cookie_jar
{
    int enabled;
    mh_cookie *head;
    size_t count;
} mh_cookie_jar;

void mh_cookie_jar_free(mh_cookie_jar *jar);
void mh_cookie_jar_clear(mh_cookie_jar *jar);
int mh_cookie_jar_count(mh_cookie_jar *jar);

// Parses a Set-Cookie header value in the context of url and inserts/updates/deletes it
mhttp_error mh_cookie_jar_set_line(mh_cookie_jar *jar, const mh_url *url, const char *line);

// Builds "name1=val1; name2=val2" for url into *out (NULL if no cookies match). Caller owns *out
mhttp_error mh_cookie_jar_build_header(mh_cookie_jar *jar, const mh_url *url, char **out);

// Netscape cookies.txt import/export
mhttp_error mh_cookie_jar_load(mh_cookie_jar *jar, const char *path);
mhttp_error mh_cookie_jar_save(mh_cookie_jar *jar, const char *path);

#endif