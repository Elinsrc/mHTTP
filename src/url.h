// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_URL_H
#define MHTTP_URL_H

#include "mHTTP.h"

typedef enum
{
    MH_SCHEME_HTTP = 0,
    MH_SCHEME_HTTPS,
    MH_SCHEME_WS,
    MH_SCHEME_WSS,
    MH_SCHEME_SOCKS5,
    MH_SCHEME_SOCKS5H
} mh_scheme;

typedef struct
{
    mh_scheme scheme;
    int https;
    int port;
    char host[256];
    char hostport[300];
    char userinfo[256]; // decoded "user:password" from the URL, "" if none
    char *path;
} mh_url;

mhttp_error mh_url_parse(const char *s, mh_url *out, mhttp_response *res);
mhttp_error mh_url_parse_proxy(const char *s, mh_url *out, mhttp_response *res);
mhttp_error mh_url_parse_ws(const char *s, mh_url *out, mhttp_response *res);
void mh_url_free(mh_url *u);

char *mh_url_resolve(const mh_url *base, const char *location);

#endif