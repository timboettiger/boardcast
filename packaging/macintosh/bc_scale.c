/*
 * bc_scale.c - Boardcast: shrinking and dithering images, ANSI C (C89)
 */
#include <stdlib.h>
#include <string.h>

#include "bc_scale.h"

void bc_scale_fit(unsigned long w, unsigned long h, unsigned long max_w, unsigned long max_h,
                  unsigned long *out_w, unsigned long *out_h)
{
    unsigned long dw = w, dh = h;
    if (dw > max_w) { dh = (h * max_w + w / 2) / w; dw = max_w; }
    if (dh > max_h) { dw = (w * max_h + h / 2) / h; dh = max_h; }
    if (dw == 0) dw = 1;
    if (dh == 0) dh = 1;
    *out_w = dw;
    *out_h = dh;
}

int bc_scale_init(BcScaler *s, unsigned long sw, unsigned long sh, unsigned long dw, unsigned long dh,
                  BcRowOut emit, void *ctx)
{
    unsigned long x;
    memset(s, 0, sizeof(*s));
    if (dw > sw) dw = sw;
    if (dh > sh) dh = sh;
    s->sw = sw; s->sh = sh; s->dw = dw; s->dh = dh;
    s->emit = emit; s->ctx = ctx;
    s->xstart = (unsigned long *)malloc(sizeof(unsigned long) * (dw + 1));
    s->sum = (unsigned long *)calloc((size_t)dw * 3, sizeof(unsigned long));
    s->out = (unsigned char *)malloc((size_t)dw * 3);
    if (!s->xstart || !s->sum || !s->out) { bc_scale_free(s); return -1; }
    for (x = 0; x <= dw; ++x) s->xstart[x] = x * sw / dw;
    return 0;
}

static int flush(BcScaler *s)
{
    unsigned long x, i;
    int r;
    for (x = 0; x < s->dw; ++x) {
        unsigned long n = (s->xstart[x + 1] - s->xstart[x]) * s->rows;
        for (i = 0; i < 3; ++i) {
            s->out[x * 3 + i] = (unsigned char)((s->sum[x * 3 + i] + n / 2) / n);
            s->sum[x * 3 + i] = 0;
        }
    }
    r = s->emit(s->ctx, s->dy, s->out);
    s->rows = 0;
    s->dy++;
    return r;
}

int bc_scale_row(BcScaler *s, unsigned long y, const unsigned char *rgb)
{
    unsigned long x, sx, dy = y * s->dh / s->sh;
    if (dy >= s->dh) return 0;
    for (x = 0; x < s->dw; ++x) {
        unsigned long a = 0, b = 0, c = 0;
        for (sx = s->xstart[x]; sx < s->xstart[x + 1]; ++sx) {
            a += rgb[sx * 3]; b += rgb[sx * 3 + 1]; c += rgb[sx * 3 + 2];
        }
        s->sum[x * 3] += a; s->sum[x * 3 + 1] += b; s->sum[x * 3 + 2] += c;
    }
    s->rows++;
    /* the box is complete once the next source row belongs to the next output row */
    if (y + 1 == s->sh || (y + 1) * s->dh / s->sh != dy) return flush(s);
    return 0;
}

void bc_scale_free(BcScaler *s)
{
    free(s->xstart); free(s->sum); free(s->out);
    s->xstart = NULL; s->sum = NULL; s->out = NULL;
}

int bc_dither_init(BcDither *d, unsigned long w)
{
    d->w = w;
    d->err = (long *)calloc((size_t)w + 2, sizeof(long));
    d->next = (long *)calloc((size_t)w + 2, sizeof(long));
    if (!d->err || !d->next) { bc_dither_free(d); return -1; }
    return 0;
}

void bc_dither_row(BcDither *d, const unsigned char *rgb, unsigned char *bits)
{
    unsigned long x;
    long *t;
    memset(bits, 0, (size_t)(d->w + 7) / 8);
    memset(d->next, 0, sizeof(long) * (d->w + 2));
    for (x = 0; x < d->w; ++x) {
        /* luminance (Rec. 601) plus the error carried here, in 1/16 */
        long v = ((long)rgb[x * 3] * 299 + (long)rgb[x * 3 + 1] * 587 + (long)rgb[x * 3 + 2] * 114) / 1000;
        long e;
        v += d->err[x + 1] / 16;
        if (v < 128) { bits[x >> 3] |= (unsigned char)(0x80 >> (x & 7)); e = v; }
        else e = v - 255;
        d->err[x + 2] += e * 7;
        d->next[x] += e * 3;
        d->next[x + 1] += e * 5;
        d->next[x + 2] += e;
    }
    t = d->err; d->err = d->next; d->next = t;
}

void bc_dither_free(BcDither *d)
{
    free(d->err); free(d->next);
    d->err = NULL; d->next = NULL;
}
