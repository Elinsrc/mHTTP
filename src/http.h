// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_HTTP_H
#define MHTTP_HTTP_H

#include "mHTTP.h"
#include "url.h"

#include <stddef.h>
#include <stdint.h>

#define MH_LOCATION_MAX 2048
#define MH_DEFAULT_USER_AGENT "mHTTP/r" MHTTP_GIT_COMMIT_COUNT "-" MHTTP_GIT_COMMIT " (" MHTTP_GIT_BRANCH ")"

typedef enum
{
    MH_ENC_NONE = 0,
    MH_ENC_GZIP,
    MH_ENC_DEFLATE,
    MH_ENC_BR,
    MH_ENC_ZSTD
} mh_encoding;

typedef struct
{
    int status;
    int64_t content_length;
    int chunked;
    mh_encoding encoding;
    int keepalive; // HTTP/1.1 response without "Connection: close"
    char location[MH_LOCATION_MAX];
} mh_head;

/* How one exchange reaches the server */
typedef struct
{
    const mh_url *proxy; // NULL = direct connection
    const char *origin_auth; // "user:password" for Basic authentication, or NULL
    const char *cookie_header; // "k1=v1; k2=v2" from session cookie jar, or NULL
    int64_t total_deadline; // INT64_MAX = no limit
    mhttp_session *session; // NULL = do not keep the connection
} mh_route;

typedef struct mh_message
{
    const char *method;
    const char *const *headers;
    const void *body;
    size_t body_len;
    mhttp_read_fn on_read;
    void *on_read_user;
} mh_message;

mhttp_error mh_http_exchange(const mhttp_request *req, const mh_message *msg, const mh_url *url, const mh_route *route, int64_t connect_deadline, int stall_timeout_ms, mhttp_response *res, char *location);

#endif