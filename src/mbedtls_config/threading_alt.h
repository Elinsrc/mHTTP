// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

// Mutex type for MBEDTLS_THREADING_ALT

#ifndef MHTTP_THREADING_ALT_H
#define MHTTP_THREADING_ALT_H

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

typedef struct
{
    SRWLOCK lock;
} mbedtls_threading_mutex_t;
#else
#include <pthread.h>

typedef struct
{
    pthread_mutex_t lock;
} mbedtls_threading_mutex_t;
#endif

#endif
