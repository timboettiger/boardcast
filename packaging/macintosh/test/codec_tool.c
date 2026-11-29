/*
 * codec_tool.c - host side of test_images.py: runs the Mac's image code
 * (bc_inflate, bc_deflate, bc_png, bc_scale) on files
 *
 *   codec_tool deflate IN OUT            raw deflate of IN
 *   codec_tool inflate IN OUT            IN is raw deflate
 *   codec_tool decode IN.png OUT.rgb [MAXW MAXH]
 *                                        RGB rows (shrunk to fit), prints "w h"
 *   codec_tool encode W H IN.rgb OUT.png PNG (RGB) of raw RGB
 *   codec_tool encode1 W H IN.rgb OUT.png 1-bit PNG of the dithered image
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../bc_inflate.h"
#include "../bc_deflate.h"
#include "../bc_png.h"
#include "../bc_scale.h"

static unsigned char *slurp(const char *path, unsigned long *n)
{
    FILE *f = fopen(path, "rb");
    unsigned char *b;
    long len;
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END); len = ftell(f); fseek(f, 0, SEEK_SET);
    b = (unsigned char *)malloc((size_t)len + 1);
    if (fread(b, 1, (size_t)len, f) != (size_t)len) { perror(path); exit(2); }
    fclose(f);
    *n = (unsigned long)len;
    return b;
}

static void spit(const char *path, const unsigned char *p, unsigned long n)
{
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(p, 1, (size_t)n, f) != (size_t)n) { perror(path); exit(2); }
    fclose(f);
}

/* inflate from memory to a file */
typedef struct { const unsigned char *in; unsigned long n, pos; FILE *out; } Mem;
static int mem_get(void *c) { Mem *m = (Mem *)c; return m->pos < m->n ? m->in[m->pos++] : -1; }
static int mem_put(void *c, const unsigned char *p, unsigned long n)
{
    return fwrite(p, 1, (size_t)n, ((Mem *)c)->out) == (size_t)n ? 0 : 1;
}

/* decode: PNG rows -> scaler -> file */
typedef struct { FILE *out; BcScaler sc; unsigned long maxw, maxh, dw, dh; int scaling; } Dec;
static int out_row(void *c, unsigned long y, const unsigned char *rgb)
{
    Dec *d = (Dec *)c;
    (void)y;
    return fwrite(rgb, 3, (size_t)d->dw, d->out) == (size_t)d->dw ? 0 : 1;
}
static int dec_header(void *c, unsigned long w, unsigned long h)
{
    Dec *d = (Dec *)c;
    bc_scale_fit(w, h, d->maxw, d->maxh, &d->dw, &d->dh);
    printf("%lu %lu\n", d->dw, d->dh);
    return bc_scale_init(&d->sc, w, h, d->dw, d->dh, out_row, d) ? 1 : 0;
}
static int dec_row(void *c, unsigned long y, const unsigned char *rgb)
{
    return bc_scale_row(&((Dec *)c)->sc, y, rgb);
}

/* encode: rows from a raw RGB buffer */
typedef struct { const unsigned char *rgb; unsigned long w; BcDither di; } Enc;
static int enc_rgb(void *c, unsigned long y, unsigned char *dst)
{
    Enc *e = (Enc *)c;
    memcpy(dst, e->rgb + y * e->w * 3, (size_t)e->w * 3);
    return 0;
}
static int enc_bits(void *c, unsigned long y, unsigned char *dst)
{
    Enc *e = (Enc *)c;
    unsigned long i, n = (e->w + 7) / 8;
    bc_dither_row(&e->di, e->rgb + y * e->w * 3, dst);
    for (i = 0; i < n; ++i) dst[i] = (unsigned char)~dst[i];   /* QuickDraw 1 = black, PNG 1 = white */
    return 0;
}

int main(int argc, char **argv)
{
    unsigned long n, on;
    unsigned char *in, *out;
    if (argc < 4) { fprintf(stderr, "see the comment at the top\n"); return 2; }
    if (!strcmp(argv[1], "deflate")) {
        in = slurp(argv[2], &n);
        out = bc_deflate(in, n, &on);
        if (!out) return 1;
        spit(argv[3], out, on);
    } else if (!strcmp(argv[1], "inflate")) {
        Mem m; BcInflateIO io; int r;
        m.in = slurp(argv[2], &m.n); m.pos = 0; m.out = fopen(argv[3], "wb");
        io.get = mem_get; io.put = mem_put; io.ctx = &m;
        r = bc_inflate(&io);
        fclose(m.out);
        if (r) { fprintf(stderr, "inflate: %d\n", r); return 1; }
    } else if (!strcmp(argv[1], "decode")) {
        Dec d; BcPngSink sink; int r;
        memset(&d, 0, sizeof(d));
        d.maxw = argc > 5 ? strtoul(argv[4], NULL, 10) : 100000UL;
        d.maxh = argc > 5 ? strtoul(argv[5], NULL, 10) : 100000UL;
        in = slurp(argv[2], &n);
        d.out = fopen(argv[3], "wb");
        sink.header = dec_header; sink.row = dec_row; sink.ctx = &d;
        r = bc_png_decode(in, n, &sink);
        fclose(d.out);
        bc_scale_free(&d.sc);
        if (r) { fprintf(stderr, "decode: %d\n", r); return 1; }
    } else if (!strcmp(argv[1], "encode") || !strcmp(argv[1], "encode1")) {
        Enc e; unsigned long w = strtoul(argv[2], NULL, 10), h = strtoul(argv[3], NULL, 10);
        int one = !strcmp(argv[1], "encode1");
        e.rgb = slurp(argv[4], &n); e.w = w;
        if (one && bc_dither_init(&e.di, w)) return 1;
        out = bc_png_encode(w, h, one, one ? enc_bits : enc_rgb, &e, &on);
        if (!out) return 1;
        spit(argv[5], out, on);
    } else {
        return 2;
    }
    return 0;
}
