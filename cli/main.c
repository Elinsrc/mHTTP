// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "mHTTP.h"
#include "cli.h"
#include "fmt.h"
#include "outname.h"
#include "sighandler.h"
#include "term.h"
#include "transfer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#endif

static int str_ieq(const char *a, const char *b)
{
    while (*a && *b)
    {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;

        if (ca >= 'A' && ca <= 'Z')
            ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z')
            cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb)
            return 0;
    }

    return *a == *b;
}

static int str_iprefix(const char *s, const char *prefix)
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

// ftell() returns long, which is only 32 bits on Windows
static int64_t file_size64(const char *path)
{
#ifdef _WIN32
    struct _stat64 st;
    if (_stat64(path, &st) != 0)
        return -1;
#else
    struct stat st;
    if (stat(path, &st) != 0)
        return -1;
#endif
    return (int64_t)st.st_size;
}

static size_t read_from_file(void *dst, size_t max_len, void *user)
{
    FILE *f = (FILE *)user;
    size_t n = fread(dst, 1, max_len, f);

    if (n == 0 && ferror(f))
        return MHTTP_READ_ABORT;

    return n;
}

static int on_sse_event(const mhttp_sse_event *ev, void *user)
{
    (void)user;

    if (ev->event && strcmp(ev->event, "message") != 0)
        printf("[%s] %.*s\n", ev->event, (int)ev->data_len, ev->data);
    else
        printf("%.*s\n", (int)ev->data_len, ev->data);

    fflush(stdout);
    return 0;
}

static int parse_form_params(const char *p, const char **filename_out, const char **type_out)
{
    *filename_out = NULL;
    *type_out = NULL;

    while (*p)
    {
        if (str_iprefix(p, "filename="))
        {
            p += 9;
            *filename_out = p;
        }
        else if (str_iprefix(p, "type="))
        {
            p += 5;
            *type_out = p;
        }
        else
        {
            return 0;
        }

        p = strchr(p, ';');
        if (!p)
            break;
        p++;
    }
    return 1;
}

// Extracts a trailing ";type=..." / ";filename=..." block without breaking literal ';' in field text
static const char *find_form_param_tail(const char *val, const char **filename_out, const char **type_out)
{
    for (const char *s = strchr(val, ';'); s; s = strchr(s + 1, ';'))
    {
        if (s[1] && parse_form_params(s + 1, filename_out, type_out))
            return s;
    }

    *filename_out = NULL;
    *type_out = NULL;
    return NULL;
}

static int add_form_arg(mhttp_multipart *mp, const char *arg)
{
    const char *eq = strchr(arg, '=');
    size_t name_len;
    char *name;
    const char *val;
    const char *tail = NULL;
    const char *filename = NULL;
    const char *ctype = NULL;
    char *fname_buf = NULL;
    char *ctype_buf = NULL;
    char *path_buf = NULL;
    mhttp_error err;
    int rc = 0;

    if (!eq || eq == arg)
    {
        fprintf(stderr, "mhttp: invalid -F argument (expected NAME=VALUE or NAME=@FILE): %s\n", arg);
        return -1;
    }

    name_len = (size_t)(eq - arg);
    name = malloc(name_len + 1);
    if (!name)
    {
        fprintf(stderr, "mhttp: out of memory\n");
        return -1;
    }
    memcpy(name, arg, name_len);
    name[name_len] = 0;

    val = eq + 1;

    if (val[0] == '@')
    {
        const char *path_start = val + 1;
        const char *semi = strchr(path_start, ';');
        size_t path_len = semi ? (size_t)(semi - path_start) : strlen(path_start);

        if (path_len == 0)
        {
            fprintf(stderr, "mhttp: missing file path in -F %s\n", arg);
            free(name);
            return -1;
        }

        if (semi && !parse_form_params(semi + 1, &filename, &ctype))
        {
            fprintf(stderr, "mhttp: invalid -F parameter in: %s\n", arg);
            free(name);
            return -1;
        }

        path_buf = malloc(path_len + 1);
        if (!path_buf)
        {
            fprintf(stderr, "mhttp: out of memory\n");
            free(name);
            return -1;
        }
        memcpy(path_buf, path_start, path_len);
        path_buf[path_len] = 0;
    }
    else
    {
        tail = find_form_param_tail(val, &filename, &ctype);
    }

    if (filename)
    {
        size_t flen = strcspn(filename, ";");
        fname_buf = malloc(flen + 1);
        if (!fname_buf)
            rc = -1;
        else
        {
            memcpy(fname_buf, filename, flen);
            fname_buf[flen] = 0;
        }
    }

    if (rc == 0 && ctype)
    {
        size_t tlen = strcspn(ctype, ";");
        ctype_buf = malloc(tlen + 1);
        if (!ctype_buf)
            rc = -1;
        else
        {
            memcpy(ctype_buf, ctype, tlen);
            ctype_buf[tlen] = 0;
        }
    }

    if (rc != 0)
    {
        fprintf(stderr, "mhttp: out of memory\n");
        goto out;
    }

    if (path_buf)
    {
        if (strcmp(path_buf, "-") == 0)
            err = mhttp_multipart_add_stream(mp, name, fname_buf ? fname_buf : "stdin", ctype_buf, read_from_file, stdin, 0);
        else
            err = mhttp_multipart_add_file(mp, name, path_buf, fname_buf, ctype_buf);
    }
    else if (tail)
    {
        err = mhttp_multipart_add_data(mp, name, fname_buf, ctype_buf, val, (size_t)(tail - val));
    }
    else
    {
        err = mhttp_multipart_add_field(mp, name, val);
    }

    if (err != MHTTP_OK)
    {
        if (err == MHTTP_ERR_IO && path_buf)
            perror(path_buf);
        else
            fprintf(stderr, "mhttp: failed to add form field '%s': %s\n", name, mhttp_strerror(err));
        rc = -1;
    }

out:
    free(path_buf);
    free(ctype_buf);
    free(fname_buf);
    free(name);
    return rc;
}

struct ws_line_node
{
    char *line;
    struct ws_line_node *next;
};

struct ws_stdin_state
{
    struct ws_line_node *head;
    struct ws_line_node *tail;
    int eof;
    int cancelled;
    int refs;
#ifdef _WIN32
    CRITICAL_SECTION lock;
#else
    pthread_mutex_t lock;
#endif
};

static void ws_stdin_lock(struct ws_stdin_state *st)
{
#ifdef _WIN32
    EnterCriticalSection(&st->lock);
#else
    pthread_mutex_lock(&st->lock);
#endif
}

static void ws_stdin_unlock(struct ws_stdin_state *st)
{
#ifdef _WIN32
    LeaveCriticalSection(&st->lock);
#else
    pthread_mutex_unlock(&st->lock);
#endif
}

static void ws_stdin_release(struct ws_stdin_state *st)
{
    int last;

    ws_stdin_lock(st);
    st->cancelled = 1;
    last = (--st->refs == 0);
    ws_stdin_unlock(st);

    if (last)
    {
        struct ws_line_node *n = st->head;

        while (n)
        {
            struct ws_line_node *next = n->next;
            free(n->line);
            free(n);
            n = next;
        }
#ifdef _WIN32
        DeleteCriticalSection(&st->lock);
#else
        pthread_mutex_destroy(&st->lock);
#endif
        free(st);
    }
}

static int ws_is_close_cmd(const char *line)
{
    if (!line)
        return 0;

    return strcmp(line, "/quit") == 0
        || strcmp(line, "/exit") == 0
        || strcmp(line, "/close") == 0
        || strncmp(line, "/close ", 7) == 0;
}

static int ws_stdin_push(struct ws_stdin_state *st, char *line)
{
    struct ws_line_node *node = malloc(sizeof *node);

    if (!node)
    {
        free(line);
        return 0;
    }
    node->line = line;
    node->next = NULL;

    ws_stdin_lock(st);
    if (st->cancelled)
    {
        ws_stdin_unlock(st);
        free(line);
        free(node);
        return 0;
    }
    if (st->tail)
        st->tail->next = node;
    else
        st->head = node;
    st->tail = node;
    ws_stdin_unlock(st);
    return 1;
}

static void ws_stdin_peek(struct ws_stdin_state *st, int *has_line, int *next_is_close, int *out_eof)
{
    ws_stdin_lock(st);
    *has_line = (st->head != NULL);
    *next_is_close = (st->head != NULL) && ws_is_close_cmd(st->head->line);
    *out_eof = st->eof && !st->head;
    ws_stdin_unlock(st);
}

static char *ws_stdin_pop(struct ws_stdin_state *st, int *out_eof)
{
    struct ws_line_node *node;
    char *line = NULL;

    ws_stdin_lock(st);
    node = st->head;
    if (node)
    {
        st->head = node->next;
        if (!st->head)
            st->tail = NULL;
        line = node->line;
        free(node);
    }
    if (out_eof)
        *out_eof = st->eof && !st->head;
    ws_stdin_unlock(st);
    return line;
}

static void ws_stdin_set_eof(struct ws_stdin_state *st)
{
    ws_stdin_lock(st);
    st->eof = 1;
    ws_stdin_unlock(st);
}

#ifdef _WIN32
static DWORD WINAPI ws_stdin_thread(LPVOID arg)
#else
static void *ws_stdin_thread(void *arg)
#endif
{
    struct ws_stdin_state *st = (struct ws_stdin_state *)arg;
    char buf[8192];

    while (fgets(buf, sizeof buf, stdin))
    {
        size_t len = strlen(buf);
        char *copy;

        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
            buf[--len] = '\0';

        copy = malloc(len + 1u);
        if (!copy)
            break;
        memcpy(copy, buf, len + 1u);
        if (!ws_stdin_push(st, copy))
            break;
    }

    ws_stdin_set_eof(st);
    ws_stdin_release(st);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static int ws_exec_line(mhttp_ws *ws, const cli_options *opts, const char *line, int *running, int *exit_code)
{
    mhttp_error err;

    if (strcmp(line, "/quit") == 0 || strcmp(line, "/exit") == 0)
    {
        (void)mhttp_ws_close(ws, 1000, "bye");
        *running = 0;
    }
    else if (strcmp(line, "/ping") == 0 || strncmp(line, "/ping ", 6) == 0)
    {
        const char *p = (line[5] == ' ') ? (line + 6) : "";
        err = mhttp_ws_ping(ws, p, strlen(p));
        if (err != MHTTP_OK)
        {
            if (!opts->silent)
                fprintf(stderr, "Failed: %s\n", mhttp_ws_error(ws));
            *exit_code = 1;
            *running = 0;
        }
    }
    else if (strcmp(line, "/close") == 0 || strncmp(line, "/close ", 7) == 0)
    {
        uint16_t code = 1000;
        const char *reason = "";

        if (line[6] == ' ')
        {
            char *endp = NULL;
            long c = strtol(line + 7, &endp, 10);

            if (c > 0 && c <= 4999)
                code = (uint16_t)c;
            if (endp && *endp == ' ')
                reason = endp + 1;
        }
        (void)mhttp_ws_close(ws, code, reason);
        *running = 0;
    }
    else if (strncmp(line, "/send ", 6) == 0)
    {
        const char *txt = line + 6;
        err = mhttp_ws_send_text(ws, txt, strlen(txt));
        if (err != MHTTP_OK)
        {
            if (!opts->silent)
                fprintf(stderr, "Failed: %s\n", mhttp_ws_error(ws));
            *exit_code = 1;
            *running = 0;
        }
    }
    else
    {
        err = mhttp_ws_send_text(ws, line, strlen(line));
        if (err != MHTTP_OK)
        {
            if (!opts->silent)
                fprintf(stderr, "Failed: %s\n", mhttp_ws_error(ws));
            *exit_code = 1;
            *running = 0;
        }
    }

    return *running;
}

static int run_ws(const cli_options *opts, mhttp_request *req, mhttp_response *res, transfer_ctx *tc)
{
    char *rewritten_url = NULL;
    mhttp_ws_options ws_opt;
    mhttp_ws *ws = NULL;
    mhttp_error err;
    struct ws_stdin_state *st = NULL;
#ifdef _WIN32
    HANDLE th = NULL;
#else
    pthread_t th;
#endif
    int exit_code = 0;
    int running = 1;
    int eof_ticks = 0;

    if (str_iprefix(req->url, "http://") || str_iprefix(req->url, "https://"))
    {
        int is_tls = str_iprefix(req->url, "https://");
        const char *rest = strstr(req->url, "://");
        size_t rlen = strlen(rest);

        rewritten_url = malloc(rlen + 4u);
        if (!rewritten_url)
        {
            fprintf(stderr, "mhttp: out of memory\n");
            return 1;
        }
        snprintf(rewritten_url, rlen + 4u, "%s%s", is_tls ? "wss" : "ws", rest);
        req->url = rewritten_url;
        tc->url = req->url;
    }

    mhttp_ws_options_init(&ws_opt);
    ws_opt.subprotocols = opts->ws_protocol;
    ws_opt.origin = opts->ws_origin;

    err = mhttp_ws_connect(req, &ws_opt, &ws, res);

    if (opts->cookie_out && req->session && (err == MHTTP_OK || res->status > 0))
    {
        if (mhttp_session_save_cookies(req->session, opts->cookie_out) != MHTTP_OK)
        {
            perror(opts->cookie_out);
            exit_code = 1;
        }
    }

    if (tc->verbose && !tc->verbose_printed && res->status > 0)
        cli_print_verbose_info(tc);

    if (res->headers && opts->show_headers && !tc->headers_printed)
    {
        fputs(res->headers, stdout);
        fflush(stdout);
        tc->headers_printed = 1;
    }

    if (err != MHTTP_OK)
    {
        if (!opts->silent)
        {
            if (tc->use_color)
                fprintf(stderr, C_RED "\xE2\x9C\x98 Failed:" C_RESET " %s\n", res->error);
            else
                fprintf(stderr, "Failed: %s\n", res->error);
        }
        free(rewritten_url);
        return (err == MHTTP_ERR_CANCELLED) ? 130 : 1;
    }

    if (tc->verbose)
    {
        const char *proto = mhttp_ws_subprotocol(ws);

        if (proto)
            fprintf(stderr, "WebSocket connected (subprotocol: %s)\n", proto);
        else
            fprintf(stderr, "WebSocket connected\n");
    }

    st = calloc(1, sizeof *st);
    if (!st)
    {
        mhttp_ws_free(ws);
        free(rewritten_url);
        fprintf(stderr, "mhttp: out of memory\n");
        return 1;
    }
    st->refs = 1;
#ifdef _WIN32
    InitializeCriticalSection(&st->lock);
    st->refs = 2;
    th = CreateThread(NULL, 0, ws_stdin_thread, st, 0, NULL);
    if (th)
        CloseHandle(th);
    else
        st->refs = 1;
#else
    pthread_mutex_init(&st->lock, NULL);
    st->refs = 2;
    if (pthread_create(&th, NULL, ws_stdin_thread, st) == 0)
        pthread_detach(th);
    else
        st->refs = 1;
#endif

    while (running && mhttp_ws_is_open(ws))
    {
        mhttp_ws_message msg;
        int has_line = 0;
        int next_is_close = 0;
        int at_eof = 0;
        int recv_timeout = 50;

        if (is_cancelled_cb(NULL))
        {
            (void)mhttp_ws_close(ws, 1000, "interrupted");
            exit_code = 130;
            break;
        }

        ws_stdin_peek(st, &has_line, &next_is_close, &at_eof);
        if (has_line && !next_is_close)
        {
            char *line = ws_stdin_pop(st, &at_eof);

            eof_ticks = 0;
            if (line)
            {
                ws_exec_line(ws, opts, line, &running, &exit_code);
                free(line);
            }
            if (!running)
                break;

            ws_stdin_peek(st, &has_line, &next_is_close, &at_eof);
            if (has_line && !next_is_close)
                recv_timeout = 1;
            else if (next_is_close)
                recv_timeout = 200;
        }
        else if (next_is_close)
        {
            // Drain any in-flight echo/pong replies before sending the CLOSE frame
            recv_timeout = 200;
        }

        err = mhttp_ws_recv(ws, &msg, recv_timeout);
        if (err == MHTTP_OK)
        {
            eof_ticks = 0;

            if (msg.opcode == MHTTP_WS_TEXT)
            {
                printf("%.*s\n", (int)msg.len, msg.data ? (const char *)msg.data : "");
                fflush(stdout);
            }
            else if (msg.opcode == MHTTP_WS_BINARY)
            {
                printf("[ws binary: %zu bytes]\n", msg.len);
                fflush(stdout);
            }
            else if (msg.opcode == MHTTP_WS_PONG)
            {
                printf("[ws pong: %.*s]\n", (int)msg.len, msg.data ? (const char *)msg.data : "");
                fflush(stdout);
            }
            else if (msg.opcode == MHTTP_WS_CLOSE)
            {
                if (tc->verbose)
                    fprintf(stderr, "WebSocket closed (%u %s)\n", msg.close_code, msg.close_reason);
                running = 0;
            }

            mhttp_ws_message_free(&msg);
        }
        else if (err == MHTTP_ERR_CANCELLED)
        {
            (void)mhttp_ws_close(ws, 1000, "interrupted");
            exit_code = 130;
            running = 0;
        }
        else if (err != MHTTP_ERR_TIMEOUT)
        {
            if (!opts->silent)
            {
                const char *emsg = mhttp_ws_error(ws);
                fprintf(stderr, "Failed: %s\n", (emsg && emsg[0]) ? emsg : mhttp_strerror(err));
            }
            exit_code = 1;
            running = 0;
        }
        else if (next_is_close)
        {
            char *line = ws_stdin_pop(st, &at_eof);

            if (line)
            {
                ws_exec_line(ws, opts, line, &running, &exit_code);
                free(line);
            }
        }
        else if (at_eof)
        {
            eof_ticks++;
            // Wait ~500 ms idle after stdin EOF so echoes/server frames drain cleanly
            if (eof_ticks >= 10)
            {
                (void)mhttp_ws_close(ws, 1000, "EOF");
                running = 0;
            }
        }
    }

    ws_stdin_release(st);
    mhttp_ws_free(ws);
    free(rewritten_url);
    return exit_code;
}

static int run(const cli_options *user_opts)
{
    cli_options local = *user_opts;
    const cli_options *opts = &local;
    mhttp_request req;
    mhttp_response res;
    mhttp_error err;
    transfer_ctx tc;
    FILE *upload_f = NULL;
    mhttp_multipart *mp = NULL;
    const char *combined_headers[MAX_HEADERS + 3];
    int extra_headers = 0;
    char range_value[64];
    char *cookie_header = NULL;
    int save_to_file;
    int show_progress;
    int auto_mode = 0;
    int is_head;
    int exit_code = 0;

    memset(&req, 0, sizeof req);
    memset(&res, 0, sizeof res);
    memset(&tc, 0, sizeof tc);

    if (opts->resume && !opts->out_file)
    {
        fprintf(stderr, "mhttp: -C requires -o FILE\n");
        return 2;
    }

    if (opts->auto_save && opts->out_file)
    {
        fprintf(stderr, "mhttp: -O cannot be combined with -o\n");
        return 2;
    }

    if (opts->auto_save && opts->resume)
    {
        fprintf(stderr, "mhttp: -O cannot be combined with -C (file name is not known in advance)\n");
        return 2;
    }

    if (opts->upload_file && opts->data)
    {
        fprintf(stderr, "mhttp: -T cannot be combined with -d\n");
        return 2;
    }

    if (opts->num_forms > 0 && (opts->data || opts->upload_file))
    {
        fprintf(stderr, "mhttp: -F cannot be combined with -d or -T\n");
        return 2;
    }

    is_head = (local.method && str_ieq(local.method, "HEAD"));

    if (opts->sse && (is_head || opts->out_file || opts->auto_save || opts->resume))
    {
        fprintf(stderr, "mhttp: --sse cannot be combined with -o, -O, -C, or -I\n");
        return 2;
    }

    if (opts->ws && (opts->sse || is_head || opts->out_file || opts->auto_save || opts->resume || opts->data || opts->upload_file || opts->num_forms > 0))
    {
        fprintf(stderr, "mhttp: --ws cannot be combined with --sse, -o, -O, -C, -I, -d, -T, or -F\n");
        return 2;
    }

    // HEAD responses carry no body and uploads/SSE/WS shouldn't accidentally auto-save the server reply
    if (!is_head && !local.sse && !local.ws && !local.upload_file && !local.num_forms && !local.out_file && !local.auto_save && !local.resume && !local.force_stdout && ISATTY(FILENO(stdout)))
    {
        auto_mode = 1;

        if (cli_url_looks_like_file(local.url))
            local.auto_save = 1;
        else
            tc.auto_detect = 1;
    }

    save_to_file = (opts->out_file != NULL) || opts->auto_save;
    show_progress = save_to_file && !opts->silent;

    tc.use_color = term_supports_color();
    tc.term_width = term_width();
    tc.verbose = opts->verbose && !opts->silent;
    tc.show_headers = opts->show_headers;
    tc.res = &res;
    tc.url = opts->url;

    if (!opts->insecure)
        setup_ca(opts);

    fill_request(&req, opts);
    req.is_cancelled = is_cancelled_cb;
    req.is_cancelled_user = NULL;

    for (int i = 0; i < opts->num_headers; i++)
        combined_headers[extra_headers++] = opts->headers[i];

    if (opts->cookie_in)
    {
        if (strchr(opts->cookie_in, '='))
        {
            size_t len = strlen(opts->cookie_in) + 9;
            cookie_header = malloc(len);
            if (!cookie_header)
            {
                fprintf(stderr, "mhttp: out of memory\n");
                return 1;
            }
            snprintf(cookie_header, len, "Cookie: %s", opts->cookie_in);
            combined_headers[extra_headers++] = cookie_header;
        }
        else if (req.session)
        {
            // Allow -b jar.txt -c jar.txt on the first run when jar.txt does not exist yet
            if (file_size64(opts->cookie_in) >= 0)
            {
                if (mhttp_session_load_cookies(req.session, opts->cookie_in) != MHTTP_OK)
                {
                    perror(opts->cookie_in);
                    return 1;
                }
            }
            else if (!opts->cookie_out)
            {
                perror(opts->cookie_in);
                return 1;
            }
        }
    }

    if (extra_headers > 0)
    {
        combined_headers[extra_headers] = NULL;
        req.headers = combined_headers;
    }

    if (opts->ws)
    {
        exit_code = run_ws(opts, &req, &res, &tc);
        free(cookie_header);
        mhttp_response_free(&res);
        return exit_code;
    }

    if (opts->num_forms > 0)
    {
        mp = mhttp_multipart_new();
        if (!mp)
        {
            free(cookie_header);
            fprintf(stderr, "mhttp: out of memory\n");
            return 1;
        }

        for (int i = 0; i < opts->num_forms; i++)
        {
            if (add_form_arg(mp, opts->forms[i]) != 0)
            {
                mhttp_multipart_free(mp);
                free(cookie_header);
                return 1;
            }
        }
        req.multipart = mp;
    }

    if (opts->upload_file)
    {
        if (strcmp(opts->upload_file, "-") == 0)
        {
            upload_f = stdin;
            req.on_read = read_from_file;
            req.on_read_user = upload_f;
            req.body_len = 0; // unknown size -> Transfer-Encoding: chunked
        }
        else
        {
            int64_t sz = file_size64(opts->upload_file);

            if (sz < 0)
            {
                free(cookie_header);
                perror(opts->upload_file);
                return 1;
            }

            if ((uint64_t)sz > (uint64_t)SIZE_MAX)
            {
                free(cookie_header);
                fprintf(stderr, "mhttp: upload file too large: %s\n", opts->upload_file);
                return 1;
            }

            if (sz > 0)
            {
                upload_f = fopen(opts->upload_file, "rb");
                if (!upload_f)
                {
                    free(cookie_header);
                    perror(opts->upload_file);
                    return 1;
                }
                req.on_read = read_from_file;
                req.on_read_user = upload_f;
                req.body_len = (size_t)sz;
            }
            else
            {
                // Keep 0-byte files as Content-Length: 0 rather than empty chunked stream
                req.body = "";
                req.body_len = 0;
            }
        }
    }

    if (auto_mode)
        req.follow_redirects = 1;

    if (save_to_file)
    {
        if (opts->auto_save)
        {
            tc.auto_name = 1;
        }
        else
        {
            tc.out_path = opts->out_file;
            tc.label = basename_of(opts->out_file);
            tc.resume_requested = opts->resume;

            if (opts->resume)
            {
                int64_t sz = file_size64(opts->out_file);
                if (sz > 0)
                    tc.resume_offset = sz;
            }

            tc.f = fopen(opts->out_file, tc.resume_offset > 0 ? "ab" : "wb");
            if (!tc.f)
            {
                mhttp_multipart_free(mp);
                if (upload_f && upload_f != stdin)
                    fclose(upload_f);
                free(cookie_header);
                perror(opts->out_file);
                return 1;
            }

            if (tc.resume_offset > 0)
            {
                char sz_buf[32];

                snprintf(range_value, sizeof range_value, "Range: bytes=%lld-", (long long)tc.resume_offset);
                combined_headers[extra_headers++] = range_value;

                if (!opts->silent)
                {
                    format_size(tc.resume_offset, sz_buf, sizeof sz_buf);
                    if (tc.use_color)
                        fprintf(stderr, C_CYAN "\xE2\x86\xBB Resuming" C_RESET " %s from %s\n", tc.label, sz_buf);
                    else
                        fprintf(stderr, "Resuming %s from %s\n", tc.label, sz_buf);
                }
            }
        }

        req.on_data = write_to_file;
        req.on_data_user = &tc;
        req.max_body_size = 0;

        if (show_progress)
        {
            req.on_progress = on_progress;
            req.on_progress_user = &tc;
        }
    }
    else if (tc.auto_detect)
    {
        req.on_data = write_to_file;
        req.on_data_user = &tc;
        req.max_body_size = 0;

        if (!opts->silent)
        {
            req.on_progress = on_progress;
            req.on_progress_user = &tc;
        }
    }

    if (extra_headers > 0)
    {
        combined_headers[extra_headers] = NULL;
        req.headers = combined_headers;
    }

    if (opts->sse)
    {
        mhttp_sse_options sse_opt;

        mhttp_sse_options_init(&sse_opt, on_sse_event, NULL);
        sse_opt.reconnect = (opts->retries > 0);
        sse_opt.max_reconnects = opts->retries;
        sse_opt.retry_ms = opts->retry_delay_ms;

        err = mhttp_sse_perform(&req, &sse_opt, &res);
    }
    else
    {
        err = mhttp_perform(&req, &res);
    }

    mhttp_multipart_free(mp);
    free(cookie_header);

    if (upload_f && upload_f != stdin)
        fclose(upload_f);

    if (tc.f)
        fclose(tc.f);

    if (opts->cookie_out && req.session && (err == MHTTP_OK || err == MHTTP_ERR_HTTP))
    {
        if (mhttp_session_save_cookies(req.session, opts->cookie_out) != MHTTP_OK)
        {
            perror(opts->cookie_out);
            exit_code = 1;
        }
    }

    if (tc.auto_detect && tc.auto_name)
    {
        save_to_file = 1;
        show_progress = !opts->silent;
    }

    if (err != MHTTP_OK && err != MHTTP_ERR_CANCELLED && opts->out_file
        && tc.resume_offset == 0 && tc.session_bytes == 0)
    {
        remove(opts->out_file);
    }

    if (show_progress && tc.started && ISATTY(FILENO(stderr)))
        fputc('\n', stderr);

    if (tc.verbose && !tc.verbose_printed && res.status > 0)
        cli_print_verbose_info(&tc);

    // Emit headers/body before the final status line unless streaming already printed headers
    if (res.headers && opts->show_headers && !tc.headers_printed)
    {
        fputs(res.headers, stdout);
        tc.headers_printed = 1;
    }

    if (!save_to_file && !opts->sse && res.body)
        fwrite(res.body, 1, res.body_len, stdout);

    if (tc.headers_printed || (!save_to_file && !opts->sse && res.body))
        fflush(stdout);

    if (err == MHTTP_ERR_CANCELLED)
    {
        if (!opts->silent)
        {
            if (tc.out_path)
            {
                int64_t saved = tc.resume_offset + tc.session_bytes;
                char sz_buf[32];

                format_size(saved, sz_buf, sizeof sz_buf);

                if (tc.use_color)
                    fprintf(stderr, "\n" C_YELLOW "\xE2\x9A\xA0 Interrupted" C_RESET " \xE2\x80\x94 %s saved", sz_buf);
                else
                    fprintf(stderr, "\nInterrupted - %s saved", sz_buf);

                fprintf(stderr, " to %s", tc.out_path);

                if (opts->out_file)
                    fprintf(stderr, " (resume with -C)\n");
                else
                    fputc('\n', stderr);
            }
            else
            {
                fprintf(stderr, "\nInterrupted\n");
            }
        }

        exit_code = 130;
    }
    else if (err == MHTTP_ERR_HTTP && res.status == 416 && opts->resume)
    {
        if (!opts->silent)
        {
            if (tc.use_color)
                fprintf(stderr, C_GREEN "\xE2\x9C\x94 Already complete" C_RESET " \xE2\x80\x94 %s\n", tc.label ? tc.label : opts->out_file);
            else
                fprintf(stderr, "Already complete - %s\n", tc.label ? tc.label : opts->out_file);
        }

        if (exit_code == 0)
            exit_code = 0;
    }
    else if (err != MHTTP_OK)
    {
        if (!opts->silent)
        {
            if (tc.use_color)
                fprintf(stderr, C_RED "\xE2\x9C\x98 Failed:" C_RESET " %s\n", res.error);
            else
                fprintf(stderr, "Failed: %s\n", res.error);
        }

        exit_code = 1;
    }
    else if (save_to_file && !opts->silent)
    {
        int64_t total_bytes = tc.resume_offset + tc.session_bytes;
        int64_t elapsed_ms = tc.started ? (now_ms() - tc.start_ms) : 0;
        double avg_speed = tc.started ? (double)tc.session_bytes * 1000.0 / (double)(elapsed_ms > 0 ? elapsed_ms : 1) : 0.0;
        char total_str[32], avg_str[32], time_str[32];
        const char *done_target = tc.out_path ? tc.out_path : (is_head ? "(HEAD request, no body)" : "(empty response, nothing saved)");

        format_size(total_bytes, total_str, sizeof total_str);
        format_speed(avg_speed, avg_str, sizeof avg_str);
        format_duration(elapsed_ms / 1000, time_str, sizeof time_str);

        if (tc.use_color)
            fprintf(stderr, C_GREEN "\xE2\x9C\x94 Done" C_RESET " \xE2\x80\x94 %s", done_target);
        else
            fprintf(stderr, "Done - %s", done_target);

        if (tc.started)
        {
            fprintf(stderr, " (%s in %s, avg %s", total_str, time_str, avg_str);

            if (opts->verbose && res.decompressed && res.raw_body_len > 0 && tc.session_bytes > 0)
            {
                char enc[32] = "";
                char wire_str[32];

                if (mhttp_response_header(&res, "Content-Encoding", enc, sizeof enc) <= 0 || !enc[0])
                    snprintf(enc, sizeof enc, "compressed");

                format_size((int64_t)res.raw_body_len, wire_str, sizeof wire_str);
                if (res.raw_body_len < (uint64_t)tc.session_bytes)
                {
                    double saved_pct = 100.0 * (1.0 - (double)res.raw_body_len / (double)tc.session_bytes);
                    fprintf(stderr, "; %s: %s wire, %.1f%% saved", enc, wire_str, saved_pct);
                }
                else
                {
                    fprintf(stderr, "; %s: %s wire", enc, wire_str);
                }
            }

            fprintf(stderr, ")\n");
        }
        else
        {
            fputc('\n', stderr);
        }
    }

    free(tc.auto_out_path);
    mhttp_response_free(&res);
    return exit_code;
}

int main(int argc, char **argv)
{
    cli_options opts;
    int exit_code;

    term_init();
    install_signal_handlers();

    int pa = parse_args(argc, argv, &opts);
    if (pa != 0)
    {
        if (pa > 0)
            return 0;

        // -2: the error was already reported, no need for the full usage text
        if (pa != -2)
            print_usage();
        return 2;
    }

    if (mhttp_global_init() != MHTTP_OK)
    {
        fprintf(stderr, "Error: Failed to initialize mHTTP library\n");
        return 1;
    }

    exit_code = run(&opts);

    cli_cleanup();
    mhttp_global_cleanup();
    return exit_code;
}