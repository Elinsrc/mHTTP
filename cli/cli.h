// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MH_CLI_OPTIONS_H
#define MH_CLI_OPTIONS_H

#include "mHTTP.h"

#define MAX_HEADERS 32
#define MAX_RESOLVES 32
#define MAX_FORMS 64

typedef struct
{
    const char *url;
    const char *out_file;
    const char *upload_file;
    const char *data;
    const char *method;
    const char *ca_file;
    const char *client_cert;
    const char *client_key;
    const char *client_key_pass;
    const char *pinned_public_key;
    const char *cookie_in;
    const char *cookie_out;
    const char *headers[MAX_HEADERS + 1];
    int num_headers;
    const char *resolves[MAX_RESOLVES + 1];
    int num_resolves;
    const char *forms[MAX_FORMS + 1];
    int num_forms;
    int insecure;
    int follow_redirects;
    int show_headers;
    int silent;
    int verbose;
    int resume;
    int auto_save;
    int force_stdout;
    int no_decompress;
    int sse;
    int ws;
    const char *ws_protocol;
    const char *ws_origin;
    int retries;
    int retry_delay_ms;
    int timeout_sec;
    int max_time_sec;
    const char *proxy;
} cli_options;

void print_version(void);
void print_usage(void);

int parse_args(int argc, char **argv, cli_options *opts);

void setup_ca(const cli_options *opts);

void fill_request(mhttp_request *req, const cli_options *opts);

// Frees what fill_request() shares between requests; call before mhttp_global_cleanup()
void cli_cleanup(void);

const char *basename_of(const char *path);

#endif