// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_CONN_H
#define MHTTP_CONN_H

#include "mHTTP.h"
#include "platform.h"
#include "url.h"

#include <mbedtls/build_info.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

#define MH_DNS_MAX_ADDRS 16

struct mh_ca;

typedef struct
{
    struct sockaddr_storage addr;
    socklen_t len;
    int family;
} mh_addr_entry;

typedef struct
{
    mh_addr_entry items[MH_DNS_MAX_ADDRS];
    int count;
} mh_addr_list;

typedef struct
{
    int on;
    int init;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config  conf;
    mbedtls_x509_crt    client_cert;
    mbedtls_pk_context  client_key;
    struct mh_ca *ca; // CA bundle the TLS configuration points into
} mh_tls_ctx;

typedef struct
{
    mh_sock sock;
    mh_tls_ctx tls;       // TLS session with the origin server
    mh_tls_ctx proxy_tls; // outer TLS session with an https:// proxy

    const mhttp_request *req;
    mhttp_response *res;
    int64_t deadline;
    int64_t hard_deadline; // total request deadline, never exceeded by any wait
    uint64_t rx_bytes; // bytes received since the connection was bound to a request

    uint8_t rbuf[16384];
    size_t rpos, rlen;
    int reof;
} mh_conn;

mh_conn *mh_conn_new(const mhttp_request *req, mhttp_response *res, int64_t deadline, int64_t hard_deadline);
void mh_conn_free(mh_conn *c);

// Attaches a pooled connection to a new request
void mh_conn_bind(mh_conn *c, const mhttp_request *req, mhttp_response *res, int64_t hard_deadline);

// 1 if the server closed an idle connection or sent unexpected data, so it must not be reused
int mh_conn_is_stale(mh_conn *c);

mhttp_error mh_conn_connect(mh_conn *c, const mh_url *u, int64_t deadline);
mhttp_error mh_conn_wait(mh_conn *c, int for_write, int64_t deadline);

// Resolves host to a raw 4-byte IPv4 or 16-byte IPv6 address (numeric_only skips DNS)
mhttp_error mh_conn_resolve_ip(const char *host, int numeric_only, uint8_t *addr, size_t *addr_len);

// Resolves host:port using overrides, session DNS cache and cancellable async DNS
mhttp_error mh_conn_resolve_ip_for(mh_conn *c, const char *host, int port, int64_t deadline, uint8_t *addr, size_t *addr_len);

// 1 if entry matches "HOST:PORT:ADDR[,ADDR...]" with valid numeric IP addresses
int mh_resolve_entry_valid(const char *entry);

void mh_conn_set_deadline(mh_conn *c, int64_t deadline);

mhttp_error mh_conn_write(mh_conn *c, const uint8_t *data, size_t len);
mhttp_error mh_conn_read(mh_conn *c, uint8_t *buf, size_t len, size_t *got);

mhttp_error mh_conn_read_line(mh_conn *c, char *out, size_t max);
mhttp_error mh_conn_read_buffered(mh_conn *c, const uint8_t **ptr, size_t *n, size_t max);

#endif