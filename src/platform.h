// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_PLATFORM_H
#define MHTTP_PLATFORM_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET mh_sock;
#define MH_INVALID_SOCK INVALID_SOCKET
#else
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int mh_sock;
#define MH_INVALID_SOCK (-1)
#endif

// Mutexes, condition variables and thread-local storage
#ifdef _WIN32
typedef SRWLOCK mh_mutex;
typedef CONDITION_VARIABLE mh_cond;
#define MH_MUTEX_INIT SRWLOCK_INIT
static inline void mh_mutex_init(mh_mutex *m)
{
    InitializeSRWLock(m);
}
static inline void mh_mutex_destroy(mh_mutex *m)
{
    (void)m;
}
static inline void mh_mutex_lock(mh_mutex *m)
{
    AcquireSRWLockExclusive(m);
}
static inline void mh_mutex_unlock(mh_mutex *m)
{
    ReleaseSRWLockExclusive(m);
}
#ifdef _MSC_VER
#define MH_THREAD_LOCAL __declspec(thread)
#else
#define MH_THREAD_LOCAL _Thread_local
#endif
#else
#include <pthread.h>
typedef pthread_mutex_t mh_mutex;
typedef pthread_cond_t mh_cond;
#define MH_MUTEX_INIT PTHREAD_MUTEX_INITIALIZER
static inline void mh_mutex_init(mh_mutex *m)
{
    pthread_mutex_init(m, NULL);
}
static inline void mh_mutex_destroy(mh_mutex *m)
{
    pthread_mutex_destroy(m);
}
static inline void mh_mutex_lock(mh_mutex *m)
{
    pthread_mutex_lock(m);
}
static inline void mh_mutex_unlock(mh_mutex *m)
{
    pthread_mutex_unlock(m);
}
#define MH_THREAD_LOCAL _Thread_local
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

int64_t mh_now_ms(void);
void mh_sleep_ms(int ms);

void mh_cond_init(mh_cond *c);
void mh_cond_destroy(mh_cond *c);
void mh_cond_signal(mh_cond *c);
void mh_cond_broadcast(mh_cond *c);
int mh_cond_wait_ms(mh_cond *c, mh_mutex *m, int timeout_ms);
int mh_thread_detach(void (*fn)(void *), void *arg);

int mh_net_init(void);
void mh_net_cleanup(void);

int mh_last_error(void);
int mh_is_wouldblock(int err);
int mh_is_inprogress(int err);

void mh_sock_close(mh_sock s);
void mh_sock_set_nonblock(mh_sock s);
int mh_sock_send(mh_sock s, const void *buf, size_t len);
int mh_sock_recv(mh_sock s, void *buf, size_t len);

int mh_sock_wait(mh_sock s, int for_write, int timeout_ms);
int mh_sock_wait_any(const mh_sock *socks, int count, int for_write, int timeout_ms, int *ready);

void mh_mkdir(const char *path);

#endif