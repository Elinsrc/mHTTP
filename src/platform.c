// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "platform.h"

#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#include <direct.h>
#endif

int64_t mh_now_ms(void)
{
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

void mh_sleep_ms(int ms)
{
    if (ms <= 0)
        return;

#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec req, rem;
    req.tv_sec = ms / 1000;
    req.tv_nsec = (long)(ms % 1000) * 1000000L;

    while (nanosleep(&req, &rem) == -1 && errno == EINTR)
        req = rem;
#endif
}

void mh_cond_init(mh_cond *c)
{
#ifdef _WIN32
    InitializeConditionVariable(c);
#else
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(c, &attr);
    pthread_condattr_destroy(&attr);
#endif
}

void mh_cond_destroy(mh_cond *c)
{
#ifdef _WIN32
    (void)c;
#else
    pthread_cond_destroy(c);
#endif
}

void mh_cond_signal(mh_cond *c)
{
#ifdef _WIN32
    WakeConditionVariable(c);
#else
    pthread_cond_signal(c);
#endif
}

void mh_cond_broadcast(mh_cond *c)
{
#ifdef _WIN32
    WakeAllConditionVariable(c);
#else
    pthread_cond_broadcast(c);
#endif
}

int mh_cond_wait_ms(mh_cond *c, mh_mutex *m, int timeout_ms)
{
#ifdef _WIN32
    DWORD wait = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
    if (SleepConditionVariableSRW(c, m, wait, 0))
        return 1;
    return GetLastError() == ERROR_TIMEOUT ? 0 : -1;
#else
    if (timeout_ms < 0)
        return pthread_cond_wait(c, m) == 0 ? 1 : -1;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += timeout_ms / 1000;
    ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts.tv_nsec >= 1000000000L)
    {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000L;
    }

    int r = pthread_cond_timedwait(c, m, &ts);
    if (r == 0)
        return 1;
    return r == ETIMEDOUT ? 0 : -1;
#endif
}

typedef struct
{
    void (*fn)(void *);
    void *arg;
} mh_thread_start;

#ifdef _WIN32
static DWORD WINAPI win_thread_trampoline(LPVOID p)
{
    mh_thread_start *st = (mh_thread_start *)p;
    void (*fn)(void *) = st->fn;
    void *arg = st->arg;
    free(st);
    fn(arg);
    return 0;
}
#else
static void *posix_thread_trampoline(void *p)
{
    mh_thread_start *st = (mh_thread_start *)p;
    void (*fn)(void *) = st->fn;
    void *arg = st->arg;
    free(st);
    fn(arg);
    return NULL;
}
#endif

int mh_thread_detach(void (*fn)(void *), void *arg)
{
    mh_thread_start *st = malloc(sizeof *st);
    if (!st)
        return -1;

    st->fn = fn;
    st->arg = arg;

#ifdef _WIN32
    HANDLE h = CreateThread(NULL, 0, win_thread_trampoline, st, 0, NULL);
    if (!h)
    {
        free(st);
        return -1;
    }
    CloseHandle(h);
    return 0;
#else
    pthread_t tid;
    if (pthread_create(&tid, NULL, posix_thread_trampoline, st) != 0)
    {
        free(st);
        return -1;
    }
    pthread_detach(tid);
    return 0;
#endif
}

int mh_net_init(void)
{
#ifdef _WIN32
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? 0 : -1;
#else
    return 0;
#endif
}

void mh_net_cleanup(void)
{
#ifdef _WIN32
    WSACleanup();
#endif
}

int mh_last_error(void)
{
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

int mh_is_wouldblock(int err)
{
#ifdef _WIN32
    return err == WSAEWOULDBLOCK;
#else
    return err == EAGAIN || err == EWOULDBLOCK || err == EINTR;
#endif
}

int mh_is_inprogress(int err)
{
#ifdef _WIN32
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
#else
    return err == EINPROGRESS || err == EINTR;
#endif
}

void mh_sock_close(mh_sock s)
{
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

void mh_sock_set_nonblock(mh_sock s)
{
#ifdef _WIN32
    u_long mode = 1;
    ioctlsocket(s, FIONBIO, &mode);
#else
    int flags = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif
}

int mh_sock_send(mh_sock s, const void *buf, size_t len)
{
    int n = len > INT_MAX ? INT_MAX : (int)len;
    return (int)send(s, (const char *)buf, n, MSG_NOSIGNAL);
}

int mh_sock_recv(mh_sock s, void *buf, size_t len)
{
    int n = len > INT_MAX ? INT_MAX : (int)len;
    return (int)recv(s, (char *)buf, n, 0);
}

int mh_sock_wait(mh_sock s, int for_write, int timeout_ms)
{
#ifdef _WIN32
    fd_set rd, wr, ex;
    struct timeval tv;
    int r;

    FD_ZERO(&rd); FD_ZERO(&wr); FD_ZERO(&ex);
    if (for_write) FD_SET(s, &wr); else FD_SET(s, &rd);
    FD_SET(s, &ex);
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    r = select(0, &rd, &wr, &ex, &tv);
    return r < 0 ? -1 : (r == 0 ? 0 : 1);
#else
    struct pollfd p;
    int r;

    p.fd = s;
    p.events = for_write ? POLLOUT : POLLIN;
    p.revents = 0;

    r = poll(&p, 1, timeout_ms);
    if (r < 0)
        return errno == EINTR ? 0 : -1;
    return r == 0 ? 0 : 1;
#endif
}

int mh_sock_wait_any(const mh_sock *socks, int count, int for_write, int timeout_ms, int *ready)
{
    if (count <= 0)
        return 0;

#ifdef _WIN32
    fd_set rd, wr, ex;
    struct timeval tv;
    int n = count > FD_SETSIZE ? FD_SETSIZE : count;
    int r;

    FD_ZERO(&rd);
    FD_ZERO(&wr);
    FD_ZERO(&ex);

    for (int i = 0; i < n; i++)
    {
        ready[i] = 0;
        if (for_write)
            FD_SET(socks[i], &wr);
        else
            FD_SET(socks[i], &rd);
        FD_SET(socks[i], &ex);
    }

    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    // Use select() instead of WSAPoll() so failed non-blocking connects report via exceptfds
    r = select(0, for_write ? NULL : &rd, for_write ? &wr : NULL, &ex, &tv);
    if (r <= 0)
        return r < 0 ? -1 : 0;

    for (int i = 0; i < n; i++)
    {
        if (FD_ISSET(socks[i], for_write ? &wr : &rd) || FD_ISSET(socks[i], &ex))
            ready[i] = 1;
    }
    return r;
#else
    struct pollfd pfds[64];
    int n = count > 64 ? 64 : count;
    int r;

    for (int i = 0; i < n; i++)
    {
        ready[i] = 0;
        pfds[i].fd = socks[i];
        pfds[i].events = for_write ? POLLOUT : POLLIN;
        pfds[i].revents = 0;
    }

    r = poll(pfds, (nfds_t)n, timeout_ms);
    if (r < 0)
        return errno == EINTR ? 0 : -1;
    if (r == 0)
        return 0;

    for (int i = 0; i < n; i++)
    {
        if (pfds[i].revents != 0)
            ready[i] = 1;
    }
    return r;
#endif
}

void mh_mkdir(const char *path)
{
#ifdef _WIN32
    _mkdir(path);
#else
    mkdir(path, 0755);
#endif
}