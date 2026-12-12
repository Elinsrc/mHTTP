// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_THREADING_H
#define MHTTP_THREADING_H

// Gives Mbed TLS its mutexes. Must run before any other Mbed TLS call and be undone after the last one
void mh_threading_init(void);
void mh_threading_free(void);

#endif
