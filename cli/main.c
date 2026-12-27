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

static int run(const cli_options *user_opts)
{
    cli_options local = *user_opts;
    const cli_options *opts = &local;
    mhttp_request req;
    mhttp_response res;
    mhttp_error err;
    transfer_ctx tc;
    FILE *upload_f = NULL;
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

    is_head = (local.method && str_ieq(local.method, "HEAD"));

    // HEAD responses carry no body and -T uploads shouldn't accidentally auto-save the server reply
    if (!is_head && !local.upload_file && !local.out_file && !local.auto_save && !local.resume && !local.force_stdout && ISATTY(FILENO(stdout)))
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

    err = mhttp_perform(&req, &res);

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

    if (!save_to_file && res.body)
        fwrite(res.body, 1, res.body_len, stdout);

    if (tc.headers_printed || (!save_to_file && res.body))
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