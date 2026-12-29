// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_POOL_H
#define MHTTP_POOL_H

#include "conn.h"

#define MH_POOL_KEY_MAX 700

/* Takes a usable idle connection for key out of the session, or returns NULL.
   Connections that expired or were closed by the server are dropped on the way */
mh_conn *mh_pool_take(mhttp_session *s, const char *key);

/* Hands a connection that is ready for the next request to the session.
   The session owns it from now on */
void mh_pool_put(mhttp_session *s, const char *key, mh_conn *c);

// Thread-safe session DNS cache helpers
int mh_dns_cache_get(mhttp_session *s, const char *host, int port, mh_addr_list *out);
void mh_dns_cache_put(mhttp_session *s, const char *host, int port, const mh_addr_list *list, int ttl_ms);
void mh_dns_cache_invalidate(mhttp_session *s, const char *host, int port);

// Thread-safe session cookie jar helpers
mhttp_error mh_session_cookie_header(mhttp_session *s, const mh_url *url, char **out);
void mh_session_ingest_cookies(mhttp_session *s, const mh_url *url, const mhttp_response *res);

#endif