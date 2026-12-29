// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_H
#define MHTTP_H

#include "mhttp_version.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MHTTP_VERSION "mHTTP r" MHTTP_GIT_COMMIT_COUNT "-" MHTTP_GIT_COMMIT " (" MHTTP_GIT_BRANCH ")"

/* Decompression bitmask for mhttp_request.accept_decompression.
   MHTTP_DECOMPRESS_ALL (1) enables every algorithm compiled into the library */
#define MHTTP_DECOMPRESS_NONE 0
#define MHTTP_DECOMPRESS_ALL 1
#define MHTTP_DECOMPRESS_GZIP (1 << 1)
#define MHTTP_DECOMPRESS_DEFLATE (1 << 2)
#define MHTTP_DECOMPRESS_BR (1 << 3)
#define MHTTP_DECOMPRESS_ZSTD (1 << 4)

// Return value from mhttp_read_fn to abort an upload
#define MHTTP_READ_ABORT ((size_t)-1)

typedef enum mhttp_error
{
    MHTTP_OK = 0,
    MHTTP_ERR_PARAM,
    MHTTP_ERR_URL,
    MHTTP_ERR_NOMEM,
    MHTTP_ERR_DNS,
    MHTTP_ERR_CONNECT,
    MHTTP_ERR_TLS,
    MHTTP_ERR_NO_CA,
    MHTTP_ERR_SEND,
    MHTTP_ERR_RECV,
    MHTTP_ERR_TIMEOUT,
    MHTTP_ERR_CANCELLED,
    MHTTP_ERR_PROTOCOL,
    MHTTP_ERR_TOO_BIG,
    MHTTP_ERR_TOO_MANY_REDIRECTS,
    MHTTP_ERR_WRITE_CB,
    MHTTP_ERR_HTTP,
    MHTTP_ERR_INIT,
    MHTTP_ERR_IO,
    MHTTP_ERR_READ_CB
} mhttp_error;

// Pool of idle keep-alive connections and optional cookie jar, see mhttp_session_new()
typedef struct mhttp_session mhttp_session;

// Streaming multipart/form-data builder, see mhttp_multipart_new()
typedef struct mhttp_multipart mhttp_multipart;

// WebSocket connection handle (ws:// / wss://), see mhttp_ws_connect()
typedef struct mhttp_ws mhttp_ws;

typedef size_t (*mhttp_write_fn)(const void *data, size_t len, void *user);
typedef size_t (*mhttp_read_fn)(void *dst, size_t max_len, void *user);
typedef int (*mhttp_progress_fn)(int64_t now, int64_t total, void *user);
typedef int (*mhttp_cancel_fn)(void *user);

typedef struct mhttp_request
{
    const char *url;
    const char *method;
    const char *const *headers;
    const void *body;
    size_t body_len;
    const char *user_agent;

    /* Streaming request body upload callback (mutually exclusive with body and multipart).
       When body_len > 0, sends Content-Length; when body_len == 0, sends
       Transfer-Encoding: chunked until on_read returns 0. Returning
       MHTTP_READ_ABORT (or > max_len) aborts with MHTTP_ERR_READ_CB */
    mhttp_read_fn on_read;
    void *on_read_user;

    /* Multipart form-data builder (mutually exclusive with body and on_read).
       Defaults method to POST when method == NULL, adds Content-Type with
       the multipart boundary, and streams parts without loading files into RAM */
    mhttp_multipart *multipart;

    int timeout_ms;
    int connect_timeout_ms;

    int follow_redirects;
    int max_redirects;
    int insecure;

    /* Client certificate and private key for mutual TLS (mTLS).
       Provide either file paths or in-memory PEM/DER buffers (for PEM strings,
       len == 0 uses strlen). Password is optional for unencrypted keys */
    const char *client_cert_path;
    const char *client_key_path;
    const void *client_cert_pem;
    size_t client_cert_pem_len;
    const void *client_key_pem;
    size_t client_key_pem_len;
    const char *client_key_password;

    /* Semicolon-separated SPKI SHA-256 pins for the server leaf certificate:
       "sha256//<base64>[;sha256//<base64>...]" */
    const char *pinned_public_key;

    /* Automatic retry settings (disabled when max_retries <= 0).
       Retries transient network errors (for idempotent methods) and
       HTTP 429/502/503/504 responses, honoring Retry-After when present */
    int max_retries;
    int retry_delay_ms; // base exponential backoff delay in ms (0 = default 500 ms)
    int retry_max_delay_ms; // cap for Retry-After and backoff in ms (0 = default 30000 ms)

    // Bitmask of MHTTP_DECOMPRESS_* flags (MHTTP_DECOMPRESS_ALL by default if supported)
    int accept_decompression;

    size_t max_body_size;

    mhttp_write_fn on_data;
    void *on_data_user;
    mhttp_progress_fn on_progress;
    void *on_progress_user;
    mhttp_cancel_fn is_cancelled;
    void *is_cancelled_user;

    /* Limit for the whole request in milliseconds: DNS, connect, TLS, redirects
       and the body together (0 = no limit). timeout_ms above only limits the
       time the connection may stay idle */
    int total_timeout_ms;

    /* Session DNS cache TTL in milliseconds (0 = default 60000 ms, < 0 disables).
       Only used when session != NULL */
    int dns_cache_ttl_ms;

    /* Optional NULL-terminated list of custom DNS overrides, each formatted as
       "HOST:PORT:ADDR[,ADDR...]" (HOST may be "*", IPv6 may use [addr]) */
    const char *const *resolve;

    // Reuse connections (and cookies / DNS cache, if enabled) between requests. NULL = no session
    mhttp_session *session;

    /* Proxy as "http://[user:pass@]host[:port]", "https://...", "socks5://..."
       or "socks5h://...". "" = never use a proxy. NULL = no proxy, unless
       proxy_from_env is set */
    const char *proxy;

    /* With proxy == NULL, use the http_proxy / https_proxy / all_proxy and
       no_proxy environment variables */
    int proxy_from_env;
} mhttp_request;

typedef struct mhttp_response
{
    int ok;
    int status;
    mhttp_error code;
    char error[256];
    char *headers;
    uint8_t *body;
    size_t body_len;

    // Body bytes received over the wire before decompression (populated even with on_data)
    uint64_t raw_body_len;
    int decompressed;

    // Connection and timing metadata populated when response headers arrive
    char http_version[16];
    char tls_version[16];
    char tls_cipher[64];
    int ttfb_ms;

    // URL of the last request after following redirects (freed by mhttp_response_free)
    char *effective_url;
} mhttp_response;

typedef struct mhttp_sse_event
{
    const char *event; // event type ("message" when omitted)
    const char *data; // NUL-terminated event payload
    size_t data_len;
    const char *id; // last event ID, or NULL if never set
    int retry_ms; // server-suggested retry delay in ms, or -1
} mhttp_sse_event;

// Return 0 to continue, > 0 to stop cleanly (MHTTP_OK), < 0 to abort (MHTTP_ERR_CANCELLED)
typedef int (*mhttp_sse_fn)(const mhttp_sse_event *event, void *user);

typedef struct mhttp_sse_options
{
    mhttp_sse_fn on_event;
    void *user;
    int reconnect; // 1 = reconnect on stream end or transient error with Last-Event-ID
    int max_reconnects; // 0 = default (5) when reconnect != 0, < 0 = unlimited
    int retry_ms; // initial reconnect delay in ms (0 = default 3000 ms)
    const char *last_event_id; // optional initial Last-Event-ID
} mhttp_sse_options;

typedef enum mhttp_ws_opcode
{
    MHTTP_WS_TEXT = 1,
    MHTTP_WS_BINARY = 2,
    MHTTP_WS_CLOSE = 8,
    MHTTP_WS_PING = 9,
    MHTTP_WS_PONG = 10
} mhttp_ws_opcode;

typedef struct mhttp_ws_options
{
    const char *subprotocols; // optional comma-separated Sec-WebSocket-Protocol list
    const char *origin; // optional Origin header value
    int auto_pong; // 1 = automatically reply to PING with PONG (default 1)
    size_t max_frame_size; // max message size in bytes (0 = default 16 MiB)
} mhttp_ws_options;

typedef struct mhttp_ws_message
{
    mhttp_ws_opcode opcode;
    uint8_t *data; // payload (NUL-terminated; freed by mhttp_ws_message_free)
    size_t len;
    uint16_t close_code; // for MHTTP_WS_CLOSE: status code or 0 if omitted
    char close_reason[128]; // for MHTTP_WS_CLOSE: UTF-8 reason string
} mhttp_ws_message;

mhttp_error mhttp_global_init(void);
void mhttp_global_cleanup(void);

mhttp_error mhttp_set_ca_file(const char *path);
mhttp_error mhttp_set_ca_pem(const void *pem, size_t len);
mhttp_error mhttp_load_system_ca(void);
mhttp_error mhttp_ca_update(const char *path, int max_age_sec);
int mhttp_ca_ready(void);

void mhttp_request_init(mhttp_request *req, const char *url);
mhttp_error mhttp_perform(const mhttp_request *req, mhttp_response *res);
mhttp_error mhttp_get(const char *url, int timeout_ms, mhttp_response *res);
mhttp_error mhttp_post(const char *url, const char *content_type, const void *body, size_t len, int timeout_ms, mhttp_response *res);
void mhttp_response_free(mhttp_response *res);

/* Server-Sent Events (text/event-stream). Parses events incrementally via on_data
   and optionally reconnects with Last-Event-ID. Do not set req->on_data */
void mhttp_sse_options_init(mhttp_sse_options *opt, mhttp_sse_fn on_event, void *user);
mhttp_error mhttp_sse_perform(const mhttp_request *req, const mhttp_sse_options *opt, mhttp_response *res);

/* WebSocket client (ws:// and wss://, RFC 6455). Establish a connection with
   mhttp_ws_connect(), exchange frames with send/recv, and clean up with
   mhttp_ws_close() + mhttp_ws_free(). A single mhttp_ws is not thread-safe
   for concurrent send/recv calls */
void mhttp_ws_options_init(mhttp_ws_options *opt);
mhttp_error mhttp_ws_connect(const mhttp_request *req, const mhttp_ws_options *opt, mhttp_ws **ws_out, mhttp_response *res);
mhttp_error mhttp_ws_send_text(mhttp_ws *ws, const char *text, size_t len);
mhttp_error mhttp_ws_send_binary(mhttp_ws *ws, const void *data, size_t len);
mhttp_error mhttp_ws_ping(mhttp_ws *ws, const void *data, size_t len);
mhttp_error mhttp_ws_pong(mhttp_ws *ws, const void *data, size_t len);
mhttp_error mhttp_ws_recv(mhttp_ws *ws, mhttp_ws_message *msg, int timeout_ms);
void mhttp_ws_message_free(mhttp_ws_message *msg);
mhttp_error mhttp_ws_close(mhttp_ws *ws, uint16_t code, const char *reason);
void mhttp_ws_free(mhttp_ws *ws);
const char *mhttp_ws_subprotocol(const mhttp_ws *ws);
int mhttp_ws_is_open(const mhttp_ws *ws);
const char *mhttp_ws_error(const mhttp_ws *ws);

/* Keep-alive, DNS cache & cookie jar. Create a session, set it in
   mhttp_request.session and requests to the same server reuse connections.
   Free every session before mhttp_global_cleanup() */
mhttp_session *mhttp_session_new(void);
void mhttp_session_free(mhttp_session *session);
void mhttp_session_clear_dns(mhttp_session *session);

/* Cookie jar controls on a session (disabled by default). When enabled,
   Set-Cookie response headers (including redirects) are stored and matching
   Cookie headers are automatically sent on subsequent requests */
void mhttp_session_enable_cookies(mhttp_session *session, int enable);
void mhttp_session_clear_cookies(mhttp_session *session);
int mhttp_session_cookie_count(mhttp_session *session);
mhttp_error mhttp_session_set_cookie(mhttp_session *session, const char *url, const char *set_cookie);
mhttp_error mhttp_session_load_cookies(mhttp_session *session, const char *path);
mhttp_error mhttp_session_save_cookies(mhttp_session *session, const char *path);

/* Multipart/form-data builder. Build parts before mhttp_perform() and free the
   builder afterwards with mhttp_multipart_free() */
mhttp_multipart *mhttp_multipart_new(void);
void mhttp_multipart_free(mhttp_multipart *mp);
const char *mhttp_multipart_boundary(const mhttp_multipart *mp);
mhttp_error mhttp_multipart_add_field(mhttp_multipart *mp, const char *name, const char *value);
mhttp_error mhttp_multipart_add_data(mhttp_multipart *mp, const char *name, const char *filename, const char *content_type, const void *data, size_t len);
mhttp_error mhttp_multipart_add_file(mhttp_multipart *mp, const char *name, const char *file_path, const char *filename, const char *content_type);
mhttp_error mhttp_multipart_add_stream(mhttp_multipart *mp, const char *name, const char *filename, const char *content_type, mhttp_read_fn on_read, void *user, size_t len);

int mhttp_response_header(const mhttp_response *res, const char *name, char *out, size_t outsz);

/* Iterates through all response headers, including repeated ones (e.g. Set-Cookie).
   Set *cursor = NULL before the first call. Returns 1 while headers remain and
   copies into name/val (either may be NULL), or 0 after the last header */
int mhttp_response_header_next(const mhttp_response *res, const char **cursor, char *name, size_t namesz, char *val, size_t valsz);

const char *mhttp_tls_version(void);
const char *mhttp_strerror(mhttp_error code);
const char *mhttp_ca_download_url(void);
const char *mhttp_ca_system_source(void);
int mhttp_ca_cert_count(void);
const char *mhttp_zlib_version(void);
const char *mhttp_brotli_version(void);
const char *mhttp_zstd_version(void);

#ifdef __cplusplus
}
#endif

#endif