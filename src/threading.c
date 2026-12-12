// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "threading.h"

#include <mbedtls/threading.h>

#ifdef _WIN32

static void mutex_init(mbedtls_threading_mutex_t *m)
{
    InitializeSRWLock(&m->lock);
}

static void mutex_free(mbedtls_threading_mutex_t *m)
{
    (void)m;
}

static int mutex_lock(mbedtls_threading_mutex_t *m)
{
    AcquireSRWLockExclusive(&m->lock);
    return 0;
}

static int mutex_unlock(mbedtls_threading_mutex_t *m)
{
    ReleaseSRWLockExclusive(&m->lock);
    return 0;
}

#else

static void mutex_init(mbedtls_threading_mutex_t *m)
{
    // On failure the mutex stays unusable and lock() reports the error
    if (pthread_mutex_init(&m->lock, NULL) != 0)
        m->lock = (pthread_mutex_t){0};
}

static void mutex_free(mbedtls_threading_mutex_t *m)
{
    pthread_mutex_destroy(&m->lock);
}

static int mutex_lock(mbedtls_threading_mutex_t *m)
{
    return pthread_mutex_lock(&m->lock) == 0 ? 0 : MBEDTLS_ERR_THREADING_MUTEX_ERROR;
}

static int mutex_unlock(mbedtls_threading_mutex_t *m)
{
    return pthread_mutex_unlock(&m->lock) == 0 ? 0 : MBEDTLS_ERR_THREADING_MUTEX_ERROR;
}

#endif

void mh_threading_init(void)
{
    mbedtls_threading_set_alt(mutex_init, mutex_free, mutex_lock, mutex_unlock);
}

void mh_threading_free(void)
{
    mbedtls_threading_free_alt();
}
