/*
 * bc_png.c - Boardcast: PNG images, ANSI C (C89)
 */
#include <stdlib.h>
#include <string.h>

#include "bc_png.h"
#include "bc_inflate.h"
#include "bc_deflate.h"

static unsigned long be32(const unsigned char *p)
{
    return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) | ((unsigned long)p[2] << 8) | p[3];
}

static const unsigned char sig[8] = { 137, 80, 78, 71, 13, 10, 26, 10 };

/* ---- reading ---- */

typedef struct {
    const unsigned char *png;
    unsigned long n;
    unsigned long w, h;
    int depth, ctype, channels;
    unsigned char pal[256][3];
    unsigned char alpha[256];             /* palette alpha from tRNS */
    int has_trns;
    unsigned short trns[3];               /* the transparent grey or RGB */
    /* IDAT reader */
    unsigned long chunk, pos, left;       /* current IDAT chunk, read position, bytes left in it */
    int zhead;                            /* zlib header bytes still to skip */
    /* rows */
    unsigned long rowbytes, bpp, got, y;
    unsigned char *cur, *prev, *rgb;
    const BcPngSink *sink;
    int err;
} Dec;

/* Finds the next chunk of a type from offset *at; returns its data offset or 0. */
static unsigned long find_chunk(const Dec *d, unsigned long *at, const char *type, unsigned long *len)
{
    while (*at + 12 <= d->n) {
        unsigned long l = be32(d->png + *at);
        unsigned long data = *at + 8;
        if (data + 4 > d->n || l > d->n - data - 4) return 0;
        *at = data + l + 4;
        if (memcmp(d->png + data - 4, type, 4) == 0) { *len = l; return data; }
        if (memcmp(d->png + data - 4, "IEND", 4) == 0) return 0;
    }
    return 0;
}

static int header(Dec *d)
{
    unsigned long at = 8, len, p;
    static const int chans[7] = { 1, 0, 3, 1, 2, 0, 4 };
    if (d->n < 33 || memcmp(d->png, sig, 8) != 0) return BC_PNG_BAD;
    p = find_chunk(d, &at, "IHDR", &len);
    if (!p || len != 13) return BC_PNG_BAD;
    d->w = be32(d->png + p);
    d->h = be32(d->png + p + 4);
    d->depth = d->png[p + 8];
    d->ctype = d->png[p + 9];
    if (d->png[p + 12] != 0) return BC_PNG_UNSUPPORTED;     /* interlaced */
    if (d->ctype > 6 || chans[d->ctype] == 0) return BC_PNG_BAD;
    if (d->w == 0 || d->h == 0 || d->w > 32768UL || d->h > 32768UL) return BC_PNG_BAD;
    d->channels = chans[d->ctype];
    return BC_PNG_OK;
}

int bc_png_info(const unsigned char *png, unsigned long n, unsigned long *w, unsigned long *h)
{
    Dec d;
    int r;
    memset(&d, 0, sizeof(d));
    d.png = png;
    d.n = n;
    r = header(&d);
    if (r == BC_PNG_OK) { *w = d.w; *h = d.h; }
    return r;
}

static void palette(Dec *d)
{
    unsigned long at = 8, len, p, i;
    for (i = 0; i < 256; ++i) d->alpha[i] = 255;
    p = find_chunk(d, &at, "PLTE", &len);
    if (p) for (i = 0; i < len / 3 && i < 256; ++i) memcpy(d->pal[i], d->png + p + i * 3, 3);
    at = 8;
    p = find_chunk(d, &at, "tRNS", &len);
    if (!p) return;
    if (d->ctype == 3) {
        for (i = 0; i < len && i < 256; ++i) d->alpha[i] = d->png[p + i];
    } else if (d->ctype == 0 && len >= 2) {
        d->has_trns = 1;
        d->trns[0] = (unsigned short)((d->png[p] << 8) | d->png[p + 1]);
    } else if (d->ctype == 2 && len >= 6) {
        d->has_trns = 1;
        for (i = 0; i < 3; ++i) d->trns[i] = (unsigned short)((d->png[p + i * 2] << 8) | d->png[p + i * 2 + 1]);
    }
}

/* the next byte of the IDAT data, hopping from chunk to chunk */
static int idat_get(void *ctx)
{
    Dec *d = (Dec *)ctx;
    for (;;) {
        if (d->left > 0) {
            int c = d->png[d->pos++];
            d->left--;
            if (d->zhead > 0) { d->zhead--; continue; }    /* the zlib header */
            return c;
        }
        {
            unsigned long len, p = find_chunk(d, &d->chunk, "IDAT", &len);
            if (!p) return -1;
            d->pos = p;
            d->left = len;
        }
    }
}

static unsigned char paeth(int a, int b, int c)
{
    int p = a + b - c, pa = abs(p - a), pb = abs(p - b), pc = abs(p - c);
    if (pa <= pb && pa <= pc) return (unsigned char)a;
    return (unsigned char)(pb <= pc ? b : c);
}

static void unfilter(Dec *d)
{
    unsigned char *r = d->cur + 1, *u = d->prev + 1;
    unsigned long i, n = d->rowbytes, b = d->bpp;
    switch (d->cur[0]) {
    case 1: for (i = b; i < n; ++i) r[i] = (unsigned char)(r[i] + r[i - b]); break;
    case 2: for (i = 0; i < n; ++i) r[i] = (unsigned char)(r[i] + u[i]); break;
    case 3:
        for (i = 0; i < n; ++i)
            r[i] = (unsigned char)(r[i] + (((i >= b ? r[i - b] : 0) + u[i]) >> 1));
        break;
    case 4:
        for (i = 0; i < n; ++i)
            r[i] = (unsigned char)(r[i] + paeth(i >= b ? r[i - b] : 0, u[i], i >= b ? u[i - b] : 0));
        break;
    }
}

/* sample x of channel c, scaled to 0..255; raw16 gets the full value */
static unsigned int sample(const Dec *d, const unsigned char *r, unsigned long x, int c, unsigned int *raw16)
{
    unsigned long idx = x * (unsigned long)d->channels + (unsigned long)c;
    if (d->depth == 16) {
        unsigned int v = ((unsigned int)r[idx * 2] << 8) | r[idx * 2 + 1];
        if (raw16) *raw16 = v;
        return v >> 8;
    }
    if (d->depth == 8) {
        if (raw16) *raw16 = r[idx];
        return r[idx];
    }
    {
        unsigned long bit = idx * (unsigned long)d->depth;
        unsigned int v = (r[bit >> 3] >> (8 - d->depth - (int)(bit & 7))) & ((1u << d->depth) - 1);
        if (raw16) *raw16 = v;
        if (d->ctype == 3) return v;                        /* a palette index */
        return v * 255u / ((1u << d->depth) - 1);
    }
}

static unsigned char over_white(unsigned int c, unsigned int a)
{
    return (unsigned char)((c * a + 255u * (255u - a) + 127u) / 255u);
}

static void to_rgb(Dec *d)
{
    const unsigned char *r = d->cur + 1;
    unsigned char *o = d->rgb;
    unsigned long x;
    for (x = 0; x < d->w; ++x, o += 3) {
        unsigned int v, a = 255, raw = 0, rr, gg, bb;
        switch (d->ctype) {
        case 0:
            v = sample(d, r, x, 0, &raw);
            if (d->has_trns && raw == d->trns[0]) v = 255;
            o[0] = o[1] = o[2] = (unsigned char)v;
            break;
        case 2: {
            unsigned int g0, g1, g2;
            rr = sample(d, r, x, 0, &g0); gg = sample(d, r, x, 1, &g1); bb = sample(d, r, x, 2, &g2);
            if (d->has_trns && g0 == d->trns[0] && g1 == d->trns[1] && g2 == d->trns[2]) rr = gg = bb = 255;
            o[0] = (unsigned char)rr; o[1] = (unsigned char)gg; o[2] = (unsigned char)bb;
            break;
        }
        case 3:
            v = sample(d, r, x, 0, NULL);
            a = d->alpha[v & 255];
            o[0] = over_white(d->pal[v & 255][0], a);
            o[1] = over_white(d->pal[v & 255][1], a);
            o[2] = over_white(d->pal[v & 255][2], a);
            break;
        case 4:
            v = sample(d, r, x, 0, NULL); a = sample(d, r, x, 1, NULL);
            o[0] = o[1] = o[2] = over_white(v, a);
            break;
        case 6:
            rr = sample(d, r, x, 0, NULL); gg = sample(d, r, x, 1, NULL);
            bb = sample(d, r, x, 2, NULL); a = sample(d, r, x, 3, NULL);
            o[0] = over_white(rr, a); o[1] = over_white(gg, a); o[2] = over_white(bb, a);
            break;
        }
    }
}

/* takes the unpacked stream and hands out whole rows */
static int idat_put(void *ctx, const unsigned char *p, unsigned long n)
{
    Dec *d = (Dec *)ctx;
    while (n > 0 && d->y < d->h) {
        unsigned long take = d->rowbytes + 1 - d->got;
        if (take > n) take = n;
        memcpy(d->cur + d->got, p, (size_t)take);
        d->got += take; p += take; n -= take;
        if (d->got == d->rowbytes + 1) {
            unsigned char *t;
            if (d->cur[0] > 4) { d->err = BC_PNG_BAD; return 1; }
            unfilter(d);
            to_rgb(d);
            if (d->sink->row(d->sink->ctx, d->y, d->rgb)) { d->err = BC_PNG_STOPPED; return 1; }
            d->y++;
            d->got = 0;
            t = d->prev; d->prev = d->cur; d->cur = t;
        }
    }
    return d->y >= d->h ? 1 : 0;                           /* all rows: no need for more */
}

int bc_png_decode(const unsigned char *png, unsigned long n, const BcPngSink *sink)
{
    Dec d;
    BcInflateIO io;
    int r, bits;
    memset(&d, 0, sizeof(d));
    d.png = png;
    d.n = n;
    d.sink = sink;
    r = header(&d);
    if (r != BC_PNG_OK) return r;
    if (sink->header && sink->header(sink->ctx, d.w, d.h)) return BC_PNG_STOPPED;
    palette(&d);
    bits = d.channels * d.depth;
    d.rowbytes = (d.w * (unsigned long)bits + 7) / 8;
    d.bpp = bits >= 8 ? (unsigned long)bits / 8 : 1;
    d.cur = (unsigned char *)calloc(1, (size_t)d.rowbytes + 1);
    d.prev = (unsigned char *)calloc(1, (size_t)d.rowbytes + 1);
    d.rgb = (unsigned char *)malloc((size_t)d.w * 3);
    if (!d.cur || !d.prev || !d.rgb) { free(d.cur); free(d.prev); free(d.rgb); return BC_PNG_MEM; }
    d.chunk = 8;
    d.zhead = 2;
    io.get = idat_get; io.put = idat_put; io.ctx = &d;
    r = bc_inflate(&io);
    free(d.cur); free(d.prev); free(d.rgb);
    if (d.err) return d.err;
    if (r == BC_INF_MEM) return BC_PNG_MEM;
    if (d.y < d.h) return BC_PNG_BAD;                     /* rows missing */
    return BC_PNG_OK;
}

/* ---- writing ---- */

static unsigned long crc_table[256];
static int crc_ready;

static unsigned long crc32(unsigned long crc, const unsigned char *p, unsigned long n)
{
    unsigned long i;
    if (!crc_ready) {
        unsigned long c, k;
        int j;
        for (k = 0; k < 256; ++k) {
            c = k;
            for (j = 0; j < 8; ++j) c = (c & 1) ? 0xEDB88320UL ^ (c >> 1) : c >> 1;
            crc_table[k] = c;
        }
        crc_ready = 1;
    }
    crc ^= 0xFFFFFFFFUL;
    for (i = 0; i < n; ++i) crc = crc_table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFUL;
}

static void put32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v;
}

/* Writes one chunk at o: length, type, data, CRC; returns the bytes written. */
static unsigned long chunk(unsigned char *o, const char *type, const unsigned char *data, unsigned long n)
{
    put32(o, n);
    memcpy(o + 4, type, 4);
    if (n) memcpy(o + 8, data, (size_t)n);
    put32(o + 8 + n, crc32(0, o + 4, n + 4));
    return n + 12;
}

/* The PNG is built around the compressed stream in place: signature, IHDR
   and the IDAT chunk's head before it, the zlib checksum, the IDAT CRC and
   IEND after it. So the image needs memory only for the raw rows and the
   result. */
#define PNG_HEAD (8 + 25 + 8 + 2)     /* signature, IHDR chunk, IDAT length and type, zlib header */
#define PNG_TAIL (4 + 4 + 12)         /* Adler-32, IDAT CRC, IEND chunk */

unsigned char *bc_png_encode(unsigned long w, unsigned long h, int gray1,
                             BcPngRow row, void *ctx, unsigned long *out_n)
{
    unsigned long rowbytes = gray1 ? (w + 7) / 8 : w * 3, y, x, zn, a = 1, b = 0, i, idat;
    unsigned long rawn = (rowbytes + 1) * h;
    unsigned char *raw = (unsigned char *)malloc((size_t)rawn), *png, ihdr[13], *t;
    if (!raw) return NULL;
    for (y = 0; y < h; ++y) {
        unsigned char *r = raw + y * (rowbytes + 1);
        if (row(ctx, y, r + 1)) { free(raw); return NULL; }
        if (gray1) {
            r[0] = 0;                                      /* no filter */
        } else {                                           /* Sub: packs photos better */
            r[0] = 1;
            for (x = rowbytes - 1; x >= 3; --x) r[1 + x] = (unsigned char)(r[1 + x] - r[1 + x - 3]);
        }
    }
    for (i = 0; i < rawn; ++i) { a = (a + raw[i]) % 65521UL; b = (b + a) % 65521UL; }
    png = bc_deflate_into(raw, rawn, PNG_HEAD, PNG_TAIL, &zn);
    free(raw);
    if (!png) return NULL;
    memcpy(png, sig, 8);
    put32(ihdr, w); put32(ihdr + 4, h);
    ihdr[8] = (unsigned char)(gray1 ? 1 : 8);
    ihdr[9] = (unsigned char)(gray1 ? 0 : 2);
    ihdr[10] = ihdr[11] = ihdr[12] = 0;
    chunk(png + 8, "IHDR", ihdr, 13);
    idat = zn + 6;                                         /* zlib header, stream, Adler-32 */
    put32(png + 33, idat);
    memcpy(png + 37, "IDAT", 4);
    png[41] = 0x78; png[42] = 0x01;                        /* zlib: deflate, 32 KB window */
    t = png + PNG_HEAD + zn;
    put32(t, (b << 16) | a);
    put32(t + 4, crc32(0, png + 37, idat + 4));
    chunk(t + 8, "IEND", NULL, 0);
    *out_n = PNG_HEAD + zn + PNG_TAIL;
    (void)x;
    return png;
}
