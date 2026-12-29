// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CA_CACHE_PATH "certs/cacert.pem"
#define CA_MAX_AGE_SEC (30 * 24 * 3600)

static int cli_iprefix(const char *s, const char *prefix)
{
    while (*prefix)
    {
        unsigned char ca = (unsigned char)*s++;
        unsigned char cb = (unsigned char)*prefix++;

        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb)
            return 0;
    }

    return 1;
}

void print_version(void)
{
    printf("%s\n%s / %s / %s / %s\n", MHTTP_VERSION, mhttp_tls_version(), mhttp_zlib_version(), mhttp_brotli_version(), mhttp_zstd_version());
}

void print_usage(void)
{
    fprintf(stderr,
        "\n"
        "%s\n"
        "%s / %s / %s / %s\n"
        "\n"
        "Usage: mhttp-cli [options] URL\n"
        "\n"
        "Options:\n"
        "  -X METHOD            HTTP method (GET, POST, PUT, DELETE, etc.)\n"
        "  -I, --head           Fetch HTTP headers only (same as -X HEAD -i)\n"
        "  -H \"N: V\"            Extra HTTP header (can be repeated, max %d)\n"
        "  -d DATA              Request body data (sets default method to POST)\n"
        "  -F, --form K=V       Multipart form field or K=@FILE[;filename=N;type=T]\n"
        "                       (can be repeated, max %d; sets default method to POST)\n"
        "  -T FILE              Upload FILE (streamed; \"-\" for stdin, default method PUT)\n"
        "  -b, --cookie ARG     Send cookies from \"NAME=VAL; ...\" string or Netscape file\n"
        "  -c, --cookie-jar FILE  Save received cookies to FILE in Netscape format\n"
        "  -o FILE              Write response body to FILE\n"
        "  -O                   Save to a file using the remote file name (from\n"
        "                       Content-Disposition or the URL path); cannot be\n"
        "                       combined with -o or -C\n"
        "  -C                   Resume/continue a partially downloaded FILE (requires -o)\n"
        "  --stdout             Never auto-save, always print the body to stdout\n"
        "  --sse                Stream Server-Sent Events (text/event-stream) to stdout\n"
        "  --ws                 Connect using WebSocket (auto-enabled for ws:// and wss://)\n"
        "  --ws-protocol LIST   Comma-separated Sec-WebSocket-Protocol subprotocols\n"
        "  --ws-origin ORIGIN   Origin header value for WebSocket handshake\n"
        "  -L                   Follow HTTP redirects\n"
        "  -k, --insecure       Do not verify TLS certificates (at your own risk)\n"
        "  -i                   Include HTTP response headers in output\n"
        "  -s                   Do not show the download progress bar\n"
        "  -v, --verbose        Show connection, TLS and transfer details during download\n"
        "  --no-decompress      Ask for identity encoding and do not decompress responses\n"
        "  --retry N            Retry transient errors and 429/502/503/504 up to N times\n"
        "  --retry-delay MS     Initial retry backoff delay in ms (default: 500)\n"
        "  --resolve H:P:ADDR   Override DNS for HOST:PORT with IPv4/IPv6 ADDR[,ADDR...]\n"
        "  --cacert FILE        Path to CA bundle file\n"
        "  --cert FILE          Client certificate file (PEM/DER) for mTLS\n"
        "  --key FILE           Client private key file (defaults to --cert if omitted)\n"
        "  --key-pass PASS      Passphrase for encrypted client private key\n"
        "  --pinnedpubkey PIN   SPKI pin(s) as \"sha256//<base64>[;sha256//...]\"\n"
        "  -m SEC               Idle/stall timeout in seconds (0 = no limit, default: 30)\n"
        "  --max-time SEC       Limit for the whole transfer in seconds (0 = no limit)\n"
        "  -x, --proxy URL      Proxy URL: http://, https://, socks5:// or socks5h://\n"
        "                       (e.g. socks5h://user:pass@host:1080, \"\" = no proxy);\n"
        "                       http_proxy, https_proxy, all_proxy and no_proxy are used by default\n"
        "  -h, --help           Show this help text and exit\n"
        "  -V, --version        Show version and library details and exit\n"
        "\n"
        "If URL is a direct link to a file and stdout is a terminal, the file is\n"
        "saved automatically (like -O); Use --stdout to print to the terminal\n"
        "\n"
        "Press Ctrl+C to interrupt a download gracefully (partial file is kept)\n",
        MHTTP_VERSION,
        mhttp_tls_version(),
        mhttp_zlib_version(),
        mhttp_brotli_version(),
        mhttp_zstd_version(),
        MAX_HEADERS,
        MAX_FORMS);
}

int parse_args(int argc, char **argv, cli_options *opts)
{
    memset(opts, 0, sizeof *opts);
    opts->timeout_sec = 30;

    for (int i = 1; i < argc; i++)
    {
        const char *arg = argv[i];

        if (!strcmp(arg, "-h") || !strcmp(arg, "--help"))
        {
            print_usage();
            return 1;
        }
        else if (!strcmp(arg, "-V") || !strcmp(arg, "--version"))
        {
            print_version();
            return 1;
        }
        else if (!strcmp(arg, "-X"))
        {
            if (++i >= argc)
                return -1;
            opts->method = argv[i];
        }
        else if (!strcmp(arg, "-I") || !strcmp(arg, "--head"))
        {
            opts->method = "HEAD";
            opts->show_headers = 1;
        }
        else if (!strcmp(arg, "-H"))
        {
            if (++i >= argc)
                return -1;
            if (opts->num_headers >= MAX_HEADERS)
            {
                fprintf(stderr, "Error: too many -H options (max %d)\n", MAX_HEADERS);
                return -2;
            }
            opts->headers[opts->num_headers++] = argv[i];
        }
        else if (!strcmp(arg, "-F") || !strcmp(arg, "--form"))
        {
            if (++i >= argc)
                return -1;
            if (opts->num_forms >= MAX_FORMS)
            {
                fprintf(stderr, "Error: too many -F options (max %d)\n", MAX_FORMS);
                return -2;
            }
            opts->forms[opts->num_forms++] = argv[i];
        }
        else if (!strcmp(arg, "--resolve"))
        {
            if (++i >= argc)
                return -1;

            if (opts->num_resolves >= MAX_RESOLVES)
            {
                fprintf(stderr, "Error: too many --resolve options (max %d)\n", MAX_RESOLVES);
                return -2;
            }
            opts->resolves[opts->num_resolves++] = argv[i];
        }
        else if (!strcmp(arg, "-d"))
        {
            if (++i >= argc)
                return -1;
            opts->data = argv[i];
        }
        else if (!strcmp(arg, "-T"))
        {
            if (++i >= argc)
                return -1;
            opts->upload_file = argv[i];
        }
        else if (!strcmp(arg, "-b") || !strcmp(arg, "--cookie"))
        {
            if (++i >= argc)
                return -1;
            opts->cookie_in = argv[i];
        }
        else if (!strcmp(arg, "-c") || !strcmp(arg, "--cookie-jar"))
        {
            if (++i >= argc)
                return -1;
            opts->cookie_out = argv[i];
        }
        else if (!strcmp(arg, "-o"))
        {
            if (++i >= argc)
                return -1;
            opts->out_file = argv[i];
        }
        else if (!strcmp(arg, "-O"))
        {
            opts->auto_save = 1;
        }
        else if (!strcmp(arg, "-m"))
        {
            if (++i >= argc)
                return -1;
            opts->timeout_sec = atoi(argv[i]);
        }
        else if (!strcmp(arg, "--max-time"))
        {
            if (++i >= argc)
                return -1;
            opts->max_time_sec = atoi(argv[i]);
        }
        else if (!strcmp(arg, "--retry"))
        {
            if (++i >= argc)
                return -1;
            opts->retries = atoi(argv[i]);
        }
        else if (!strcmp(arg, "--retry-delay"))
        {
            if (++i >= argc)
                return -1;
            opts->retry_delay_ms = atoi(argv[i]);
        }
        else if (!strcmp(arg, "-x") || !strcmp(arg, "--proxy"))
        {
            if (++i >= argc)
                return -1;
            opts->proxy = argv[i];
        }
        else if (!strcmp(arg, "--cacert"))
        {
            if (++i >= argc)
                return -1;
            opts->ca_file = argv[i];
        }
        else if (!strcmp(arg, "--cert"))
        {
            if (++i >= argc)
                return -1;
            opts->client_cert = argv[i];
        }
        else if (!strcmp(arg, "--key"))
        {
            if (++i >= argc)
                return -1;
            opts->client_key = argv[i];
        }
        else if (!strcmp(arg, "--key-pass"))
        {
            if (++i >= argc)
                return -1;
            opts->client_key_pass = argv[i];
        }
        else if (!strcmp(arg, "--pinnedpubkey"))
        {
            if (++i >= argc)
                return -1;
            opts->pinned_public_key = argv[i];
        }
        else if (!strcmp(arg, "--stdout"))
        {
            opts->force_stdout = 1;
        }
        else if (!strcmp(arg, "--sse"))
        {
            opts->sse = 1;
        }
        else if (!strcmp(arg, "--ws"))
        {
            opts->ws = 1;
        }
        else if (!strcmp(arg, "--ws-protocol"))
        {
            if (++i >= argc)
                return -1;
            opts->ws_protocol = argv[i];
        }
        else if (!strcmp(arg, "--ws-origin"))
        {
            if (++i >= argc)
                return -1;
            opts->ws_origin = argv[i];
        }
        else if (!strcmp(arg, "--no-decompress"))
        {
            opts->no_decompress = 1;
        }
        else if (!strcmp(arg, "-L"))
        {
            opts->follow_redirects = 1;
        }
        else if (!strcmp(arg, "-k") || !strcmp(arg, "--insecure"))
        {
            opts->insecure = 1;
        }
        else if (!strcmp(arg, "-i"))
        {
            opts->show_headers = 1;
        }
        else if (!strcmp(arg, "-s"))
        {
            opts->silent = 1;
        }
        else if (!strcmp(arg, "-v") || !strcmp(arg, "--verbose"))
        {
            opts->verbose = 1;
        }
        else if (!strcmp(arg, "-C"))
        {
            opts->resume = 1;
        }
        else if (arg[0] != '-')
        {
            opts->url = arg;
        }
        else
        {
            return -1;
        }
    }

    opts->headers[opts->num_headers] = NULL;
    opts->resolves[opts->num_resolves] = NULL;
    opts->forms[opts->num_forms] = NULL;

    if (!opts->url)
        return -1;

    if (cli_iprefix(opts->url, "ws://") || cli_iprefix(opts->url, "wss://"))
        opts->ws = 1;

    return 0;
}

void setup_ca(const cli_options *opts)
{
    int ok;

    // Nothing is verified in insecure mode, so there is nothing to load
    if (opts->insecure)
        return;

    if (opts->ca_file)
        ok = (mhttp_set_ca_file(opts->ca_file) == MHTTP_OK);
    else
        ok = (mhttp_load_system_ca() == MHTTP_OK) || (mhttp_ca_update(CA_CACHE_PATH, CA_MAX_AGE_SEC) == MHTTP_OK);

    if (!ok)
        fprintf(stderr,
            "Warning: no CA certificates found, HTTPS certificates cannot be verified.\n"
            "Use --cacert FILE, or --insecure to skip verification at your own risk\n"
            "(the connection can be intercepted or modified).\n");
}

// One session for the whole run: redirects to the same server reuse the connection
static mhttp_session *g_session;

void cli_cleanup(void)
{
    mhttp_session_free(g_session);
    g_session = NULL;
}

void fill_request(mhttp_request *req, const cli_options *opts)
{
    mhttp_request_init(req, opts->url);

    if (!g_session)
        g_session = mhttp_session_new();

    if (g_session && ((opts->cookie_in && !strchr(opts->cookie_in, '=')) || opts->cookie_out))
        mhttp_session_enable_cookies(g_session, 1);

    req->session = g_session;
    req->proxy = opts->proxy;
    req->proxy_from_env = 1;
    req->total_timeout_ms = opts->max_time_sec > 0 ? opts->max_time_sec * 1000 : 0;
    req->max_retries = opts->retries;
    req->retry_delay_ms = opts->retry_delay_ms;
    req->resolve = opts->num_resolves ? opts->resolves : NULL;

    req->client_cert_path = opts->client_cert;
    req->client_key_path = opts->client_key ? opts->client_key : opts->client_cert;
    req->client_key_password = opts->client_key_pass;
    req->pinned_public_key = opts->pinned_public_key;

    if (opts->no_decompress)
        req->accept_decompression = MHTTP_DECOMPRESS_NONE;

    if (opts->method)
        req->method = opts->method;
    else if (opts->upload_file)
        req->method = "PUT";
    else if (opts->data || opts->num_forms > 0)
        req->method = "POST";
    else
        req->method = "GET";

    req->headers = opts->num_headers ? opts->headers : NULL;
    req->follow_redirects = opts->follow_redirects;
    req->insecure = opts->insecure;
    req->timeout_ms = opts->timeout_sec * 1000;

    if (opts->data)
    {
        req->body = opts->data;
        req->body_len = strlen(opts->data);
    }
}

const char *basename_of(const char *path)
{
    const char *slash1 = strrchr(path, '/');
    const char *slash2 = strrchr(path, '\\');
    const char *slash = (!slash1 || (slash2 && slash2 > slash1)) ? slash2 : slash1;
    return slash ? slash + 1 : path;
}