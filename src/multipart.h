// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#ifndef MHTTP_MULTIPART_H
#define MHTTP_MULTIPART_H

#include "mHTTP.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum
{
    MH_MPR_PREAMBLE = 0,
    MH_MPR_BODY,
    MH_MPR_CRLF,
    MH_MPR_CLOSING,
    MH_MPR_DONE
} mh_mp_stage;

typedef struct
{
    const mhttp_multipart *mp;
    size_t part_idx;
    mh_mp_stage stage;
    size_t offset;
    uint64_t file_rem;
    FILE *fp;
    int *read_started;
} mh_mp_reader;

int mh_multipart_has_stream(const mhttp_multipart *mp);

// Computes total encoded byte length when all parts have known size and fit in size_t
int mh_multipart_total_size(const mhttp_multipart *mp, size_t *out_len);

void mh_mp_reader_init(mh_mp_reader *r, const mhttp_multipart *mp, int *read_started);
void mh_mp_reader_cleanup(mh_mp_reader *r);
size_t mh_mp_reader_read(void *dst, size_t max_len, void *user);

#endif