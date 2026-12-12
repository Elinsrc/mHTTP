// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

// Extra Mbed TLS options for mHTTP (added through MBEDTLS_USER_CONFIG_FILE). Requests run in any number of threads and all of them use the global PSA random generator, so Mbed TLS must protect its global state with mutexes. The mutexes are supplied by mHTTP (src/threading.c), which works on every platform, including Windows.

#ifndef MHTTP_MBEDTLS_CONFIG_H
#define MHTTP_MBEDTLS_CONFIG_H

#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT

// The self tests keep plain global counters that every thread would update
#undef MBEDTLS_SELF_TEST

#endif
