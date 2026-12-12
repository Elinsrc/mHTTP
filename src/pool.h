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

#endif
