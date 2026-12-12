// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_CA_H
#define MHTTP_CA_H

#include <mbedtls/x509_crt.h>

// A loaded CA bundle. Bundles are reference counted: a TLS connection keeps its bundle alive until it is closed, so another thread may replace the active bundle (mhttp_set_ca_file, ...) at any time
struct mh_ca;

int  mh_ca_init(void);
void mh_ca_free(void);

// The active bundle with one more reference, or NULL if none is loaded
struct mh_ca *mh_ca_acquire(void);
void mh_ca_release(struct mh_ca *ca);

mbedtls_x509_crt *mh_ca_crt(struct mh_ca *ca);

#endif
