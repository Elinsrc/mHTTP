// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Elinsrc

#include "multipart.h"
#include "util.h"

#include <psa/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

typedef enum
{
    MH_MP_MEM = 0,
    MH_MP_FILE,
    MH_MP_STREAM
} mh_mp_kind;

typedef struct
{
    mh_mp_kind kind;
    char *preamble;
    size_t preamble_len;
    uint8_t *data;
    size_t data_len;
    char *file_path;
    uint64_t file_size;
    mhttp_read_fn on_read;
    void *on_read_user;
    size_t stream_len;
} mh_mp_part;

struct mhttp_multipart
{
    char boundary[64];
    char closing[72];
    size_t closing_len;
    mh_mp_part *parts;
    size_t count;
    size_t cap;
};

static const char *base_name(const char *path)
{
    const char *s1 = strrchr(path, '/');
    const char *s2 = strrchr(path, '\\');
    const char *s = (!s1 || (s2 && s2 > s1)) ? s2 : s1;
    return s ? s + 1 : path;
}

static int ext_ieq(const char *ext, const char *lit)
{
    size_t len = strlen(lit);
    return strlen(ext) == len && mh_ci_ncmp(ext, lit, len) == 0;
}

static const char *guess_mime_type(const char *filename)
{
    const char *dot = strrchr(base_name(filename), '.');

    if (!dot || !dot[1])
        return "application/octet-stream";

    dot++;

    if (ext_ieq(dot, "txt") || ext_ieq(dot, "log"))
        return "text/plain";
    if (ext_ieq(dot, "html") || ext_ieq(dot, "htm"))
        return "text/html";
    if (ext_ieq(dot, "css"))
        return "text/css";
    if (ext_ieq(dot, "js") || ext_ieq(dot, "mjs"))
        return "application/javascript";
    if (ext_ieq(dot, "json"))
        return "application/json";
    if (ext_ieq(dot, "xml"))
        return "application/xml";
    if (ext_ieq(dot, "csv"))
        return "text/csv";
    if (ext_ieq(dot, "pdf"))
        return "application/pdf";
    if (ext_ieq(dot, "zip"))
        return "application/zip";
    if (ext_ieq(dot, "gz"))
        return "application/gzip";
    if (ext_ieq(dot, "tar"))
        return "application/x-tar";
    if (ext_ieq(dot, "png"))
        return "image/png";
    if (ext_ieq(dot, "jpg") || ext_ieq(dot, "jpeg"))
        return "image/jpeg";
    if (ext_ieq(dot, "gif"))
        return "image/gif";
    if (ext_ieq(dot, "webp"))
        return "image/webp";
    if (ext_ieq(dot, "svg"))
        return "image/svg+xml";
    if (ext_ieq(dot, "ico"))
        return "image/x-icon";
    if (ext_ieq(dot, "mp3"))
        return "audio/mpeg";
    if (ext_ieq(dot, "wav"))
        return "audio/wav";
    if (ext_ieq(dot, "mp4"))
        return "video/mp4";
    if (ext_ieq(dot, "wasm"))
        return "application/wasm";

    return "application/octet-stream";
}

static int valid_header_value(const char *s)
{
    for (; *s; s++)
    {
        unsigned char c = (unsigned char)*s;
        if ((c < 0x20 && c != '\t') || c == 0x7f)
            return 0;
    }
    return 1;
}

// Percent-encode quotes and line breaks in Content-Disposition parameter values
static int sb_add_escaped_param(mh_strbuf *sb, const char *s)
{
    for (; *s; s++)
    {
        if (*s == '"')
        {
            if (!mh_sb_addf(sb, "%%22"))
                return 0;
        }
        else if (*s == '\r')
        {
            if (!mh_sb_addf(sb, "%%0D"))
                return 0;
        }
        else if (*s == '\n')
        {
            if (!mh_sb_addf(sb, "%%0A"))
                return 0;
        }
        else
        {
            if (!mh_sb_addf(sb, "%c", *s))
                return 0;
        }
    }
    return 1;
}

static char *build_preamble(const char *boundary, const char *name, const char *filename, const char *content_type, size_t *out_len)
{
    mh_strbuf sb = {0};
    int ok = 1;

    ok &= mh_sb_addf(&sb, "--%s\r\nContent-Disposition: form-data; name=\"", boundary);
    ok &= sb_add_escaped_param(&sb, name);
    ok &= mh_sb_addf(&sb, "\"");

    if (filename)
    {
        ok &= mh_sb_addf(&sb, "; filename=\"");
        ok &= sb_add_escaped_param(&sb, filename);
        ok &= mh_sb_addf(&sb, "\"");
    }

    ok &= mh_sb_addf(&sb, "\r\n");

    if (content_type && content_type[0])
        ok &= mh_sb_addf(&sb, "Content-Type: %s\r\n", content_type);

    ok &= mh_sb_addf(&sb, "\r\n");

    if (!ok)
    {
        mh_sb_free(&sb);
        return NULL;
    }

    *out_len = sb.len;
    return sb.p;
}

static mhttp_error append_part(mhttp_multipart *mp, const mh_mp_part *part)
{
    if (mp->count == mp->cap)
    {
        size_t ncap = mp->cap ? mp->cap * 2 : 8;
        mh_mp_part *grown = realloc(mp->parts, ncap * sizeof *grown);

        if (!grown)
            return MHTTP_ERR_NOMEM;

        mp->parts = grown;
        mp->cap = ncap;
    }

    mp->parts[mp->count++] = *part;
    return MHTTP_OK;
}

static void part_free(mh_mp_part *p)
{
    free(p->preamble);
    free(p->data);
    free(p->file_path);
}

mhttp_multipart *mhttp_multipart_new(void)
{
    mhttp_multipart *mp = calloc(1, sizeof *mp);
    uint8_t rnd[12];
    size_t pos;

    if (!mp)
        return NULL;

    if (psa_generate_random(rnd, sizeof rnd) != PSA_SUCCESS)
    {
        uint64_t seed = (uint64_t)time(NULL) ^ ((uint64_t)(uintptr_t)mp * 11400714819323198485ULL);
        for (size_t i = 0; i < sizeof rnd; i++)
        {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            rnd[i] = (uint8_t)((seed * 2685821657736338717ULL) >> 56);
        }
    }

    pos = (size_t)snprintf(mp->boundary, sizeof mp->boundary, "----mHTTPBoundary");
    for (size_t i = 0; i < sizeof rnd && pos + 2 < sizeof mp->boundary; i++)
        pos += (size_t)snprintf(mp->boundary + pos, sizeof mp->boundary - pos, "%02x", rnd[i]);

    mp->closing_len = (size_t)snprintf(mp->closing, sizeof mp->closing, "--%s--\r\n", mp->boundary);
    return mp;
}

void mhttp_multipart_free(mhttp_multipart *mp)
{
    if (!mp)
        return;

    for (size_t i = 0; i < mp->count; i++)
        part_free(&mp->parts[i]);

    free(mp->parts);
    free(mp);
}

const char *mhttp_multipart_boundary(const mhttp_multipart *mp)
{
    return mp ? mp->boundary : NULL;
}

mhttp_error mhttp_multipart_add_field(mhttp_multipart *mp, const char *name, const char *value)
{
    if (!value)
        return MHTTP_ERR_PARAM;

    return mhttp_multipart_add_data(mp, name, NULL, NULL, value, strlen(value));
}

mhttp_error mhttp_multipart_add_data(mhttp_multipart *mp, const char *name, const char *filename, const char *content_type, const void *data, size_t len)
{
    mh_mp_part p;
    const char *ct;
    mhttp_error e;

    if (!mp || !name || !name[0] || (len > 0 && !data))
        return MHTTP_ERR_PARAM;

    if (content_type && !valid_header_value(content_type))
        return MHTTP_ERR_PARAM;

    memset(&p, 0, sizeof p);
    p.kind = MH_MP_MEM;
    ct = content_type ? content_type : (filename ? guess_mime_type(filename) : NULL);

    p.preamble = build_preamble(mp->boundary, name, filename, ct, &p.preamble_len);
    if (!p.preamble)
        return MHTTP_ERR_NOMEM;

    if (len > 0)
    {
        p.data = malloc(len);
        if (!p.data)
        {
            part_free(&p);
            return MHTTP_ERR_NOMEM;
        }
        memcpy(p.data, data, len);
    }
    p.data_len = len;

    e = append_part(mp, &p);
    if (e != MHTTP_OK)
        part_free(&p);

    return e;
}

mhttp_error mhttp_multipart_add_file(mhttp_multipart *mp, const char *name, const char *file_path, const char *filename, const char *content_type)
{
    mh_mp_part p;
    const char *fname;
    const char *ct;
    int64_t fsize;
    mhttp_error e;

    if (!mp || !name || !name[0] || !file_path || !file_path[0])
        return MHTTP_ERR_PARAM;

    if (content_type && !valid_header_value(content_type))
        return MHTTP_ERR_PARAM;

#ifdef _WIN32
    {
        struct _stat64 st;
        if (_stat64(file_path, &st) != 0 || (st.st_mode & _S_IFDIR) != 0 || st.st_size < 0)
            return MHTTP_ERR_IO;
        fsize = (int64_t)st.st_size;
    }
#else
    {
        struct stat st;
        if (stat(file_path, &st) != 0 || S_ISDIR(st.st_mode) || st.st_size < 0)
            return MHTTP_ERR_IO;
        fsize = (int64_t)st.st_size;
    }
#endif

    fname = filename ? filename : base_name(file_path);
    ct = content_type ? content_type : guess_mime_type(fname);

    memset(&p, 0, sizeof p);
    p.kind = MH_MP_FILE;
    p.file_size = (uint64_t)fsize;

    p.file_path = mh_strdup(file_path);
    if (!p.file_path)
        return MHTTP_ERR_NOMEM;

    p.preamble = build_preamble(mp->boundary, name, fname, ct, &p.preamble_len);
    if (!p.preamble)
    {
        part_free(&p);
        return MHTTP_ERR_NOMEM;
    }

    e = append_part(mp, &p);
    if (e != MHTTP_OK)
        part_free(&p);

    return e;
}

mhttp_error mhttp_multipart_add_stream(mhttp_multipart *mp, const char *name, const char *filename, const char *content_type, mhttp_read_fn on_read, void *user, size_t len)
{
    mh_mp_part p;
    const char *ct;
    mhttp_error e;

    if (!mp || !name || !name[0] || !on_read)
        return MHTTP_ERR_PARAM;

    if (content_type && !valid_header_value(content_type))
        return MHTTP_ERR_PARAM;

    ct = content_type ? content_type : (filename ? guess_mime_type(filename) : "application/octet-stream");

    memset(&p, 0, sizeof p);
    p.kind = MH_MP_STREAM;
    p.on_read = on_read;
    p.on_read_user = user;
    p.stream_len = len;

    p.preamble = build_preamble(mp->boundary, name, filename, ct, &p.preamble_len);
    if (!p.preamble)
        return MHTTP_ERR_NOMEM;

    e = append_part(mp, &p);
    if (e != MHTTP_OK)
        part_free(&p);

    return e;
}

int mh_multipart_has_stream(const mhttp_multipart *mp)
{
    if (!mp)
        return 0;

    for (size_t i = 0; i < mp->count; i++)
        if (mp->parts[i].kind == MH_MP_STREAM)
            return 1;

    return 0;
}

int mh_multipart_total_size(const mhttp_multipart *mp, size_t *out_len)
{
    uint64_t total;

    if (!mp)
        return 0;

    total = mp->closing_len;

    for (size_t i = 0; i < mp->count; i++)
    {
        const mh_mp_part *p = &mp->parts[i];
        uint64_t payload;

        if (p->kind == MH_MP_STREAM && p->stream_len == 0)
            return 0;

        if (p->kind == MH_MP_MEM)
            payload = p->data_len;
        else if (p->kind == MH_MP_FILE)
            payload = p->file_size;
        else
            payload = p->stream_len;

        if (total > UINT64_MAX - (uint64_t)p->preamble_len - 2ULL)
            return 0;
        total += (uint64_t)p->preamble_len + 2ULL;

        if (total > UINT64_MAX - payload)
            return 0;
        total += payload;
    }

    if (total > (uint64_t)SIZE_MAX)
        return 0;

    *out_len = (size_t)total;
    return 1;
}

void mh_mp_reader_init(mh_mp_reader *r, const mhttp_multipart *mp, int *read_started)
{
    memset(r, 0, sizeof *r);
    r->mp = mp;
    r->stage = mp->count ? MH_MPR_PREAMBLE : MH_MPR_CLOSING;
    r->read_started = read_started;
}

void mh_mp_reader_cleanup(mh_mp_reader *r)
{
    if (r && r->fp)
    {
        fclose(r->fp);
        r->fp = NULL;
    }
}

size_t mh_mp_reader_read(void *dst, size_t max_len, void *user)
{
    mh_mp_reader *r = (mh_mp_reader *)user;
    const mhttp_multipart *mp = r->mp;
    uint8_t *out = (uint8_t *)dst;
    size_t filled = 0;

    while (filled < max_len && r->stage != MH_MPR_DONE)
    {
        size_t avail = max_len - filled;
        const mh_mp_part *p = (r->part_idx < mp->count) ? &mp->parts[r->part_idx] : NULL;

        if (r->stage == MH_MPR_PREAMBLE)
        {
            size_t rem = p->preamble_len - r->offset;
            size_t take = avail < rem ? avail : rem;

            memcpy(out + filled, p->preamble + r->offset, take);
            filled += take;
            r->offset += take;

            if (r->offset == p->preamble_len)
            {
                r->stage = MH_MPR_BODY;
                r->offset = 0;
            }
        }
        else if (r->stage == MH_MPR_BODY)
        {
            if (p->kind == MH_MP_MEM)
            {
                size_t rem = p->data_len - r->offset;
                size_t take = avail < rem ? avail : rem;

                if (take > 0)
                {
                    memcpy(out + filled, p->data + r->offset, take);
                    filled += take;
                    r->offset += take;
                }

                if (r->offset == p->data_len)
                {
                    r->stage = MH_MPR_CRLF;
                    r->offset = 0;
                }
            }
            else if (p->kind == MH_MP_FILE)
            {
                if (!r->fp)
                {
                    if (p->file_size == 0)
                    {
                        r->stage = MH_MPR_CRLF;
                        r->offset = 0;
                        continue;
                    }

                    r->fp = fopen(p->file_path, "rb");
                    if (!r->fp)
                        return MHTTP_READ_ABORT;
                    r->file_rem = p->file_size;
                }

                {
                    size_t want = (uint64_t)avail < r->file_rem ? avail : (size_t)r->file_rem;
                    size_t n = fread(out + filled, 1, want, r->fp);

                    if (n == 0)
                    {
                        fclose(r->fp);
                        r->fp = NULL;
                        return MHTTP_READ_ABORT;
                    }

                    filled += n;
                    r->file_rem -= n;

                    if (r->file_rem == 0)
                    {
                        fclose(r->fp);
                        r->fp = NULL;
                        r->stage = MH_MPR_CRLF;
                        r->offset = 0;
                    }
                }
            }
            else
            {
                size_t want = avail;
                size_t n;

                if (p->stream_len > 0)
                {
                    size_t rem = p->stream_len - r->offset;
                    if (want > rem)
                        want = rem;
                }

                if (want == 0)
                {
                    r->stage = MH_MPR_CRLF;
                    r->offset = 0;
                    continue;
                }

                if (r->read_started)
                    *r->read_started = 1;

                n = p->on_read(out + filled, want, p->on_read_user);
                if (n == MHTTP_READ_ABORT || n > want)
                    return MHTTP_READ_ABORT;

                if (n == 0)
                {
                    if (p->stream_len > 0 && r->offset < p->stream_len)
                        return MHTTP_READ_ABORT;

                    r->stage = MH_MPR_CRLF;
                    r->offset = 0;
                    continue;
                }

                filled += n;
                r->offset += n;

                if (p->stream_len > 0 && r->offset == p->stream_len)
                {
                    r->stage = MH_MPR_CRLF;
                    r->offset = 0;
                }
            }
        }
        else if (r->stage == MH_MPR_CRLF)
        {
            size_t rem = 2 - r->offset;
            size_t take = avail < rem ? avail : rem;

            memcpy(out + filled, "\r\n" + r->offset, take);
            filled += take;
            r->offset += take;

            if (r->offset == 2)
            {
                r->part_idx++;
                r->offset = 0;
                r->stage = (r->part_idx < mp->count) ? MH_MPR_PREAMBLE : MH_MPR_CLOSING;
            }
        }
        else if (r->stage == MH_MPR_CLOSING)
        {
            size_t rem = mp->closing_len - r->offset;
            size_t take = avail < rem ? avail : rem;

            memcpy(out + filled, mp->closing + r->offset, take);
            filled += take;
            r->offset += take;

            if (r->offset == mp->closing_len)
                r->stage = MH_MPR_DONE;
        }
    }

    return filled;
}