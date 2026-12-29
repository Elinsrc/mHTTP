# mHTTP

A small, dependency-free HTTP/1.1 client library in C11 with HTTPS support, plus a curl-like command line tool.

TLS is provided by [Mbed TLS](https://github.com/Mbed-TLS/mbedtls), and response decompression by [zlib](https://github.com/madler/zlib) (gzip/deflate), [Brotli](https://github.com/google/brotli) (br), and [Zstandard](https://github.com/facebook/zstd) (zstd). All dependencies are included under `external/` and built statically, so no system libraries are required.

## Features

- HTTP and HTTPS (TLS 1.2 / 1.3, certificate verification, mTLS client certificates, SPKI SHA-256 public key pinning)
- `Content-Length`, chunked and read-until-close response bodies
- Transparent `gzip`, `deflate`, `br` (Brotli) and `zstd` (Zstandard) decompression
- Streaming request uploads (fixed `Content-Length` or `Transfer-Encoding: chunked`)
- Streaming `multipart/form-data` builder for fields, memory buffers, files and custom stream parts
- Server-Sent Events (SSE) `text/event-stream` parser with `Last-Event-ID` and automatic reconnect
- WebSockets (`ws://` and `wss://`, RFC 6455): HTTP Upgrade handshake, masked client frames, fragmented message reassembly, `PING`/`PONG`/`CLOSE`, proxy and TLS integration
- Redirects (301, 302, 303, 307, 308) with a configurable limit
- Automatic retries with `Retry-After` (seconds or HTTP-date) and exponential backoff with jitter
- Timeout-aware, cancellable async DNS resolution with Happy Eyeballs (RFC 8305) dual-stack racing, session DNS caching and host overrides (`--resolve`)
- Connect timeout, idle/stall timeout, a total timeout for the whole request and cancellation
- Keep-alive & Cookie Jar: sessions reuse connections (including TLS) and optionally manage RFC 6265 cookies with Netscape `cookies.txt` persistence
- Proxies: `http://`, `https://` (TLS-to-proxy and TLS-in-TLS), `socks5://` and `socks5h://` with authentication, `CONNECT` tunnels, `http_proxy` / `https_proxy` / `all_proxy` / `no_proxy`
- Basic authentication from `user:password@host` in the URL
- Streaming responses through a callback, with progress reporting
- Response telemetry: HTTP version, TLS version/cipher, TTFB, wire vs. decompressed body size
- System CA store on Linux, Android and Windows, or a custom CA bundle

## Building

```sh
git clone --recursive https://github.com/Elinsrc/mHTTP
cd mHTTP
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

If you already cloned without `--recursive`, run `git submodule update --init --recursive`.

Mbed TLS generates some of its sources at build time, which requires Python 3 with `jinja2` and `jsonschema`:

```sh
python -m pip install jinja2 jsonschema
```

CMake options:

| Option              | Default | Description                                |
|---------------------|---------|--------------------------------------------|
| `MHTTP_WITH_ZLIB`   | `ON`    | Enable gzip/deflate response decompression |
| `MHTTP_WITH_BROTLI` | `ON`    | Enable Brotli (`br`) response decompression|
| `MHTTP_WITH_ZSTD`   | `ON`    | Enable Zstandard (`zstd`) decompression    |
| `MHTTP_BUILD_CLI`   | `ON`    | Build the `mhttp-cli` command line tool    |

## Command line tool

```
Usage: mhttp-cli [options] URL

Options:
  -X METHOD              HTTP method (GET, POST, PUT, DELETE, etc.)
  -I, --head             Fetch HTTP headers only (same as -X HEAD -i)
  -H "N: V"              Extra HTTP header (can be repeated, max 32)
  -d DATA                Request body data (sets default method to POST)
  -T FILE                Upload FILE as the request body (sets default method to PUT;
                         use -T - to read from stdin with chunked transfer)
  -F, --form K=V         Multipart form field (K=@FILE[;filename=N;type=T], @- for stdin;
                         sets default method to POST, max 64)
  -b, --cookie ARG       Send cookies from "NAME=VAL; ..." string or Netscape file
  -c, --cookie-jar FILE  Save received cookies to FILE in Netscape format
  -o FILE                Write response body to FILE
  -O                     Save to a file using the remote file name (from
                         Content-Disposition or the URL path); cannot be
                         combined with -o or -C
  -C                     Resume/continue a partially downloaded FILE (requires -o)
  --stdout               Never auto-save, always print the body to stdout
  --sse                  Stream Server-Sent Events (text/event-stream) to stdout
  --ws                   Connect using WebSocket (auto-enabled for ws:// and wss://)
  --ws-protocol LIST     Comma-separated Sec-WebSocket-Protocol subprotocols
  --ws-origin ORIGIN     Origin header value for WebSocket handshake
  -L                     Follow HTTP redirects
  -k, --insecure         Do not verify TLS certificates (at your own risk)
  -i                     Include HTTP response headers in output
  -s                     Do not show the download progress bar
  -v, --verbose          Show connection, TLS and transfer details during download
  --no-decompress        Ask for identity encoding and do not decompress responses
  --retry N              Retry transient errors and 429/502/503/504 up to N times
  --retry-delay MS       Initial retry backoff delay in ms (default: 500)
  --cacert FILE          Path to CA bundle file
  --cert FILE            Client TLS certificate file (PEM or DER)
  --key FILE             Client private key file (defaults to --cert if omitted)
  --key-pass PASS        Password for encrypted client private key
  --pinnedpubkey PIN     Require peer SPKI SHA-256 pin ("sha256//<b64>;...")
  --resolve H:P:ADDR     Resolve HOST:PORT to ADDR[,ADDR...] instead of DNS (max 32)
  -m SEC                 Idle/stall timeout in seconds (0 = no limit, default: 30)
  --max-time SEC         Limit for the whole transfer in seconds (0 = no limit)
  -x, --proxy URL        Proxy URL: http://, https://, socks5:// or socks5h://
                         (e.g. socks5h://user:pass@host:1080, "" = no proxy);
                         http_proxy, https_proxy, all_proxy and no_proxy are used by default
  -h, --help             Show this help text and exit
  -V, --version          Show version and library details and exit
```

If the URL is a direct link to a file and stdout is a terminal, the file is saved automatically (like `-O`). Use `--stdout` to print it instead. Press Ctrl+C to interrupt a download; the partial file is kept and can be resumed with `-C`.

Examples:

```sh
# Print a page
mhttp-cli https://example.com

# Fetch response headers only
mhttp-cli -I https://example.com

# Download a file with verbose TLS/TTFB/compression info, following redirects
mhttp-cli -v -L -O https://example.com/archive.zip

# Resume an interrupted download
mhttp-cli -L -C -o archive.zip https://example.com/archive.zip

# Through a SOCKS5h proxy (remote DNS), with a 60-second total limit
mhttp-cli -x socks5h://user:pass@proxy.example:1080 --max-time 60 -L -O https://example.com/archive.zip

# POST JSON
mhttp-cli -H "Content-Type: application/json" -d '{"name":"test"}' https://example.com/api

# Upload a file (PUT with Content-Length) or stream from stdin (chunked)
mhttp-cli -H "Content-Type: application/json" -T payload.json https://example.com/upload
printf 'hello' | mhttp-cli -X POST -T - https://example.com/upload

# Multipart form upload (fields, JSON part with explicit MIME type, file, and stdin stream)
mhttp-cli -F "user=alice" -F 'meta={"id":1};type=application/json' -F "doc=@note.txt" https://example.com/upload
printf 'hello' | mhttp-cli -F "blob=@-;type=text/plain" https://example.com/upload

# Stream Server-Sent Events (with automatic reconnect using --retry)
mhttp-cli --sse --retry 3 https://example.com/events

# Interactive or piped WebSocket session (supports /ping, /close, /quit, /send)
mhttp-cli --ws-protocol "chat" --ws-origin "https://example.com" wss://example.com/ws

# Store cookies across redirects and reuse them in the next call
mhttp-cli -L -c cookies.txt "https://httpbin.org/cookies/set?session=xyz"
mhttp-cli -b cookies.txt https://httpbin.org/cookies

# Retry transient errors or 429/502/503/504 responses up to 3 times
mhttp-cli --retry 3 --retry-delay 500 https://example.com/api

# Mutual TLS (client certificate) and SPKI SHA-256 public key pinning
mhttp-cli --cacert ca.crt --cert client.crt --key client.key https://api.example.com
mhttp-cli --pinnedpubkey "sha256//FgTQKWduJzm+EU9DWM6ND0SAfAZX/4FkKyqoM34Nqzw=" https://httpbin.org/get

# Override DNS for a host:port while preserving SNI and certificate validation
mhttp-cli --resolve "example.com:443:127.0.0.1" https://example.com/
```

## Library usage

Add mHTTP to your CMake project:

```cmake
add_subdirectory(mHTTP)
target_link_libraries(your_app PRIVATE mhttp)
```

### Simple GET

```c
#include <mHTTP.h>
#include <stdio.h>

int main(void)
{
    mhttp_response res;

    if (mhttp_global_init() != MHTTP_OK)
        return 1;

    mhttp_load_system_ca();

    if (mhttp_get("https://example.com", 10000, &res) == MHTTP_OK)
        printf("%d\n%.*s\n", res.status, (int)res.body_len, (const char *)res.body);
    else
        fprintf(stderr, "error: %s\n", res.error);

    mhttp_response_free(&res);
    mhttp_global_cleanup();
    return 0;
}
```

### Full request

```c
mhttp_request req;
mhttp_response res;
const char *headers[] = { "Accept: application/json", NULL };

mhttp_request_init(&req, "https://example.com/api");
req.method = "PUT";
req.headers = headers;
req.body = "{\"x\":1}";
req.body_len = 7;
req.follow_redirects = 1;
req.timeout_ms = 15000;

mhttp_error e = mhttp_perform(&req, &res);
/* ... */
mhttp_response_free(&res);
```

`res.effective_url` holds the URL of the last request after redirects. After `mhttp_perform()`, `res` also exposes transfer telemetry: `res.http_version`, `res.tls_version`, `res.tls_cipher`, `res.ttfb_ms`, `res.raw_body_len` (wire bytes received before decompression), and `res.decompressed`. Response headers can be inspected with `mhttp_response_header()` or iterated across repeated headers (such as `Set-Cookie`) with `mhttp_response_header_next()`.

`mhttp_request_init` sets sensible defaults: 10 s timeout, up to 5 redirects (redirects are disabled until `follow_redirects` is set), 64 MiB response size limit, and decompression enabled (`req.accept_decompression = MHTTP_DECOMPRESS_ALL`, configurable via `MHTTP_DECOMPRESS_NONE`, `MHTTP_DECOMPRESS_GZIP`, `MHTTP_DECOMPRESS_DEFLATE`, `MHTTP_DECOMPRESS_BR`, `MHTTP_DECOMPRESS_ZSTD`).

### Streaming to a file

```c
static size_t write_cb(const void *data, size_t len, void *user)
{
    return fwrite(data, 1, len, (FILE *)user);
}

static int progress_cb(int64_t now, int64_t total, void *user)
{
    (void)user;
    fprintf(stderr, "\r%lld / %lld", (long long)now, (long long)total);
    return 0; // return non-zero to abort
}

FILE *f = fopen("out.bin", "wb");
mhttp_request_init(&req, "https://example.com/big.bin");
req.on_data = write_cb;
req.on_data_user = f;
req.on_progress = progress_cb;
req.max_body_size = 0; // no limit when streaming
```

When `on_data` is set, the body is passed to the callback and not stored in `res.body`. Returning fewer bytes than `len` aborts the transfer.

### Streaming a request upload

```c
static size_t read_cb(void *dst, size_t max_len, void *user)
{
    FILE *f = (FILE *)user;
    size_t n = fread(dst, 1, max_len, f);
    if (n == 0 && ferror(f))
        return MHTTP_READ_ABORT;
    return n; // 0 indicates EOF
}

FILE *f = fopen("upload.bin", "rb");
mhttp_request_init(&req, "https://example.com/upload");
req.method = "PUT";
req.on_read = read_cb;
req.on_read_user = f;
req.body_len = file_size; // > 0 sends Content-Length; 0 sends Transfer-Encoding: chunked
```

`on_read` cannot be combined with `req.body`. Returning `MHTTP_READ_ABORT` aborts the request with `MHTTP_ERR_READ_CB`. If `req.body_len > 0`, `on_read` must supply at least `req.body_len` bytes before returning `0`; if `req.body_len == 0`, mHTTP sends the stream using `Transfer-Encoding: chunked` until `on_read` returns `0`.

### Multipart form uploads

```c
mhttp_multipart *mp = mhttp_multipart_new();
mhttp_multipart_add_field(mp, "user", "alice");
mhttp_multipart_add_data(mp, "meta", NULL, "application/json", "{\"id\":1}", 8);
mhttp_multipart_add_file(mp, "doc", "note.txt", NULL, NULL);

mhttp_request_init(&req, "https://example.com/upload");
req.multipart = mp; // defaults method to POST and sets Content-Type with boundary
mhttp_perform(&req, &res);

mhttp_response_free(&res);
mhttp_multipart_free(mp);
```

File parts are streamed directly from disk without loading the file into memory. `Content-Length` is calculated automatically when all parts have known sizes; adding a part via `mhttp_multipart_add_stream()` with `len == 0` switches the upload to `Transfer-Encoding: chunked`. `req.multipart` cannot be combined with `req.body` or `req.on_read`.

### Server-Sent Events (SSE)

```c
static int on_event(const mhttp_sse_event *ev, void *user)
{
    (void)user;
    printf("[%s] %.*s\n", ev->event, (int)ev->data_len, ev->data);
    return 0; // > 0 stops cleanly (MHTTP_OK), < 0 aborts (MHTTP_ERR_CANCELLED)
}

mhttp_sse_options sse;
mhttp_sse_options_init(&sse, on_event, NULL);
sse.reconnect = 1;
sse.max_reconnects = 5;

mhttp_request_init(&req, "https://example.com/events");
mhttp_sse_perform(&req, &sse, &res);
mhttp_response_free(&res);
```

`mhttp_sse_perform()` sends `Accept: text/event-stream` and `Cache-Control: no-cache` if not already set in `req.headers`, parses events incrementally (`event:`, multi-line `data:`, `id:`, `retry:`, comments), and when `reconnect` is enabled retries transient failures or closed streams (excluding `204 No Content`) with the latest `Last-Event-ID`. Do not set `req.on_data`.

### WebSockets

```c
mhttp_ws_options opt;
mhttp_ws_options_init(&opt);
opt.subprotocols = "chat";
opt.origin = "https://example.com";

mhttp_request_init(&req, "wss://example.com/ws");
mhttp_ws *ws = NULL;

if (mhttp_ws_connect(&req, &opt, &ws, &res) == MHTTP_OK)
{
    mhttp_ws_send_text(ws, "hello", 5);

    mhttp_ws_message msg;
    if (mhttp_ws_recv(ws, &msg, 5000) == MHTTP_OK)
    {
        if (msg.opcode == MHTTP_WS_TEXT)
            printf("%.*s\n", (int)msg.len, (const char *)msg.data);
        mhttp_ws_message_free(&msg);
    }

    mhttp_ws_close(ws, 1000, "bye");
    mhttp_ws_free(ws);
}
mhttp_response_free(&res);
```

`mhttp_ws_connect()` upgrades a `ws://` or `wss://` connection using all configured TLS, mTLS, SPKI pin, proxy, DNS/Happy Eyeballs, and session cookie settings (the WebSocket connection itself is not returned to the HTTP keep-alive pool). Control frames (`PING`, `PONG`, `CLOSE`) and fragmented data frames are handled per RFC 6455, with automatic `PONG` replies enabled by default (`opt.auto_pong = 1`) and frame/message size capped by `opt.max_frame_size` (16 MiB by default).

Use `mhttp_ws_send_text()`, `mhttp_ws_send_binary()`, `mhttp_ws_ping()`, `mhttp_ws_pong()`, `mhttp_ws_subprotocol()`, `mhttp_ws_is_open()`, and `mhttp_ws_error()` for full-duplex messaging, and always free received payloads with `mhttp_ws_message_free()`. When `mhttp_ws_recv()` returns `MHTTP_ERR_TIMEOUT` before a frame begins, the socket remains open and `mhttp_ws_recv()` can be called again.

### Keep-alive

By default every request opens its own connection. Create a session and requests to the same server reuse one connection instead, which saves the TCP and TLS handshakes:

```c
mhttp_session *session = mhttp_session_new();

for (int i = 0; i < 10; i++)
{
    mhttp_request_init(&req, "https://example.com/api");
    req.session = session;
    mhttp_perform(&req, &res);
    mhttp_response_free(&res);
}

mhttp_session_free(session); // before mhttp_global_cleanup()
```

A session keeps up to 8 idle connections for 30 seconds each. Pooled connections are isolated by target origin, proxy configuration, client certificate identity, public key pin, and custom `resolve` overrides. A connection that the server closed in the meantime is detected and replaced. If a kept connection breaks before the server answered with a single byte, the request is repeated once on a new connection, unless it is a `POST` or `PATCH` whose request was already sent or a streaming upload where `on_read` has already been invoked. A session can be shared by several threads: each request takes a connection for itself, so no two threads ever use the same one.

### Cookies

A session also includes an optional RFC 6265 cookie jar (disabled by default):

```c
mhttp_session *session = mhttp_session_new();
mhttp_session_enable_cookies(session, 1);
mhttp_session_load_cookies(session, "cookies.txt");

mhttp_request_init(&req, "https://example.com/login");
req.session = session;
req.follow_redirects = 1;
mhttp_perform(&req, &res);
mhttp_response_free(&res);

mhttp_session_save_cookies(session, "cookies.txt");
mhttp_session_free(session);
```

When enabled, `Set-Cookie` headers from every response (including intermediate redirects) are stored and matching `Cookie` headers are attached automatically according to domain, path, `Secure`, `Max-Age`/`Expires`, and `__Secure-`/`__Host-` rules. An explicit `Cookie` header passed in `req.headers` overrides the jar for that request. Additional helpers: `mhttp_session_set_cookie()`, `mhttp_session_clear_cookies()`, and `mhttp_session_cookie_count()`.

### Automatic retries

Retries are disabled by default (`max_retries == 0`). Setting `req.max_retries > 0` enables automatic retries for HTTP `429`, `502`, `503`, and `504` responses, DNS/connect failures, and transient I/O errors (`MHTTP_ERR_TIMEOUT`, `MHTTP_ERR_SEND`, `MHTTP_ERR_RECV`, `MHTTP_ERR_IO`) on idempotent methods (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`):

```c
mhttp_request_init(&req, "https://example.com/api");
req.max_retries = 3;
req.retry_delay_ms = 500; // base exponential backoff (default 500 ms)
req.retry_max_delay_ms = 30000; // cap for Retry-After and backoff (default 30000 ms)
```

If the server responds with a `Retry-After` header (either integer seconds or an HTTP-date), mHTTP waits that duration (capped by `retry_max_delay_ms`) instead of computing exponential backoff with ±20% jitter. Delays remain interruptible by `is_cancelled` and respect `total_timeout_ms`. Requests whose streaming `on_read` callback has already been called or whose `on_data` callback has already received body bytes are not retried; error bodies from retryable `429`/`502`/`503`/`504` responses are discarded cleanly without invoking `on_data`.

### Timeouts

`timeout_ms` limits how long DNS resolution or the connection may stay idle while connecting, sending or receiving. A server that sends one byte every few seconds never trips it, so set `total_timeout_ms` to limit the whole request, including DNS resolution, redirects and the body. Both timeouts and `is_cancelled` apply to DNS lookups as well as socket I/O.

### DNS, Happy Eyeballs & overrides

- **Async cancellable DNS**: `getaddrinfo()` runs on a background worker thread so `timeout_ms`, `total_timeout_ms`, and `is_cancelled` interrupt stalled lookups cleanly without blocking indefinitely. Numeric IP literals bypass DNS lookup.
- **Happy Eyeballs (RFC 8305)**: When multiple addresses are returned, IPv6 and IPv4 candidates are interleaved and raced with a 250 ms stagger, using the first socket that connects.
- **Session DNS cache**: When `req.session` is set, resolved addresses are cached for `req.dns_cache_ttl_ms` milliseconds (`0` = 60,000 ms default, `< 0` disables caching). Cached entries are invalidated automatically if a connect attempt fails, or manually with `mhttp_session_clear_dns(session)`.
- **Custom overrides (`req.resolve`)**: Pass a `NULL`-terminated array of `"HOST:PORT:ADDR[,ADDR...]"` strings (wildcard `"*"` matches any host) to bypass DNS for specific hosts while keeping the URL hostname for `Host`, SNI, and certificate validation:

```c
const char *overrides[] = { "api.example.com:443:127.0.0.1", NULL };
mhttp_request_init(&req, "https://api.example.com/v1/status");
req.resolve = overrides;
```

### Proxies

```c
req.proxy = "http://user:password@proxy.example:3128";
// or "https://proxy.example:443"
// or "socks5://user:password@proxy.example:1080"
// or "socks5h://user:password@proxy.example:1080"
```

- `http://` and `https://` proxies: `http://` targets are sent to the proxy in absolute form (over plain TCP or TLS to the proxy), while `https://` targets go through a `CONNECT` tunnel and are verified against the real server certificate (using TLS-in-TLS for `https://` proxies).
- `socks5://` and `socks5h://` proxies: establish a SOCKS5 tunnel (RFC 1928, with optional RFC 1929 username/password auth). `socks5://` resolves the target hostname locally; `socks5h://` forwards the hostname to the proxy for remote DNS resolution.
- `req.proxy = ""` never uses a proxy. With `req.proxy_from_env = 1` and `req.proxy == NULL`, the `http_proxy`, `https_proxy` (or `all_proxy`) and `no_proxy` environment variables are used. `http_proxy` is only read in lower case, because `HTTP_PROXY` can be set by web servers from a client header. An explicit `req.proxy` is not subject to `no_proxy`, and there is never a silent fallback to a direct connection.

### Errors

`mhttp_perform` returns `MHTTP_OK` only for 2xx responses. Other statuses return `MHTTP_ERR_HTTP`, with `res.status` and the body still available. Network and protocol failures return a specific code, and `res.error` holds a human-readable message. `mhttp_strerror()` converts a code to a string.

Always call `mhttp_response_free()`, even after an error.

## Redirects and security

- A URL without a scheme is always treated as `https://`. There is no silent fallback to plain `http://`.
- A redirect from `https://` to `http://` is refused (`MHTTP_ERR_PROTOCOL`).
- When a redirect leads to another origin (scheme, host or port), the `Authorization`, `Proxy-Authorization` and `Cookie` headers are dropped (while an enabled session cookie jar evaluates cookies separately for the new target origin). Other headers such as `Range` and `Content-Type` are kept.
- Relative `Location` values are resolved per RFC 3986, including `?query`, `./`, `../` and fragments. Spaces and non-ASCII bytes in a URL path are percent-encoded.
- `user:password@host` in a URL is sent as Basic authentication to that origin only, and dropped when a redirect leaves it.
- Control characters in the host, the method or a header (for example CR/LF) are rejected, so they cannot be used to inject headers or requests.

## TLS certificates, mTLS and key pinning

HTTPS requests verify the server certificate by default. Load trusted CA certificates once after `mhttp_global_init()`:

- `mhttp_load_system_ca()` uses the system store (Linux bundle files, Android `cacerts`, Windows `ROOT` store)
- `mhttp_set_ca_file(path)` or `mhttp_set_ca_pem(data, len)` loads a custom bundle

`mhttp_ca_update(path, max_age_sec)` keeps a cached bundle in `path` and refreshes it from `https://curl.se/ca/cacert.pem` when it is older than `max_age_sec`. The download itself is always verified: it needs a CA bundle that is already loaded (system store or an older cached file), and mHTTP never fetches trust anchors over an unverified connection.

If no certificates are loaded, HTTPS requests fail with `MHTTP_ERR_NO_CA`. Verification can be disabled with `req.insecure = 1` (or `--insecure` in the CLI) **at your own risk**: the connection can then be intercepted or modified by anyone on the network.

### Client certificates (mTLS)

To authenticate the client with a TLS certificate and private key, supply either file paths or in-memory buffers (PEM or DER, auto-detected):

```c
mhttp_request_init(&req, "https://mtls.example.com/api");
req.client_cert_path = "client.crt";
req.client_key_path = "client.key"; // optional if combined in client_cert_path
req.client_key_password = "secret"; // optional, for encrypted keys
```

For in-memory credentials, set `req.client_cert_pem` / `req.client_cert_pem_len` and `req.client_key_pem` / `req.client_key_pem_len` (when using PEM strings, include the terminating NUL or pass `strlen(...)`, and do not mix path and buffer fields for the same credential).

### Public key pinning

To restrict the server's public key to known SHA-256 SPKI hashes, set `req.pinned_public_key`:

```c
req.pinned_public_key = "sha256//<base64-primary>;sha256//<base64-backup>";
```

The pin is matched against the SHA-256 digest of the peer certificate's SubjectPublicKeyInfo (DER-encoded). If none of the `;`-separated pins match, the handshake fails with `MHTTP_ERR_TLS`.

## Thread safety

mHTTP can be used from any number of threads:

- `mhttp_perform()` and `mhttp_get()` / `mhttp_post()` may run in parallel. Each call needs its own `mhttp_request` and `mhttp_response`.
- One `mhttp_session` may be shared by all threads. Idle connections are kept in a pool, and a connection is handed to one request at a time; cookie jar and DNS cache reads/updates are serialized internally.
- `mhttp_global_init()` and `mhttp_global_cleanup()` are counted and may be called from several threads. Every successful init needs one cleanup, and the library is shut down by the last one.
- CA certificates can be replaced while requests are running (`mhttp_set_ca_file()`, `mhttp_set_ca_pem()`, `mhttp_load_system_ca()`, `mhttp_ca_update()`). Requests that are already running keep the bundle they started with.

Not allowed: calling `mhttp_global_cleanup()` (the last one) or `mhttp_session_free()` while a request that uses it is still running, and sharing one request, response, or `mhttp_ws` connection between threads. `mhttp_tls_version()`, `mhttp_zlib_version()`, `mhttp_brotli_version()`, `mhttp_zstd_version()` and `mhttp_ca_system_source()` return a string that stays valid until the next call in the same thread. Callbacks (`on_read`, `on_data`, `on_progress`, `is_cancelled`, `on_event`) run in the thread that called `mhttp_perform()` or `mhttp_sse_perform()`.

On Linux the library needs pthreads, which CMake links automatically. Mbed TLS is built with its threading support switched on (`src/mbedtls_config/`), using mHTTP's own mutexes, so this works on Windows as well. A project that adds mHTTP with `add_subdirectory` should not set its own `MBEDTLS_USER_CONFIG_FILE` for the bundled Mbed TLS.

Example, worker threads sharing one session:

```c
static mhttp_session *g_session; // created once, before the threads start

static void *worker(void *arg)
{
    mhttp_request req;
    mhttp_response res;

    mhttp_request_init(&req, arg);
    req.session = g_session;
    req.proxy_from_env = 1;

    if (mhttp_perform(&req, &res) == MHTTP_OK)
        handle(res.body, res.body_len);

    mhttp_response_free(&res);
    return NULL;
}
```

## License

BSD 3-Clause. See [LICENSE](LICENSE).