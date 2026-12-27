// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_PROXY_H
#define MHTTP_PROXY_H

#include "conn.h"
#include "url.h"

/* Decides which proxy, if any, a request to target must use.
   On success *use is 1 and proxy holds the parsed proxy URL (free it with mh_url_free), or *use is 0 for a direct connection */
mhttp_error mh_proxy_select(const mhttp_request *req, const mh_url *target, mh_url *proxy, int *use, mhttp_response *res);

/* Asks the proxy on connection c to open a tunnel to target (HTTP CONNECT).
   proxy_userinfo is "user:password" or NULL */
mhttp_error mh_proxy_tunnel(mh_conn *c, const mh_url *target, const char *proxy_userinfo);

/* Performs the SOCKS5 handshake and CONNECT command to target.
   remote_dns = 1 (socks5h://) forwards the hostname to the proxy; 0 (socks5://) resolves it locally */
mhttp_error mh_proxy_socks5(mh_conn *c, const mh_url *target, const char *proxy_userinfo, int remote_dns);

#endif