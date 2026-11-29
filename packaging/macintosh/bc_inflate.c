/*
 * bc_inflate.c - Boardcast: deflate decompression (RFC 1951), ANSI C (C89)
 *
 * Canonical Huffman decoding by code-length counts, as RFC 1951 describes it:
 * stored, fixed and dynamic blocks. Output runs through a 32 KB window that
 * is handed to the caller each time it fills.
 */
#include <stdlib.h>
#include <string.h>

#include "bc_inflate.h"

#define WSIZE  32768UL
#define WMASK  (WSIZE - 1)
#define MAXBITS 15

typedef struct {
    short count[MAXBITS + 1];      /* codes per length */
    short symbol[288];             /* symbols ordered by code */
} Huff;

typedef struct {
    const BcInflateIO *io;
    unsigned long bitbuf;
    int bitcnt;
    unsigned char *win;
    unsigned long out, flushed;    /* bytes written, bytes handed out */
    int err;
} St;

static const short lbase[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const short lext[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const unsigned short dbase[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                                          257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                          8193, 12289, 16385, 24577 };
static const short dext[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

static unsigned long bits(St *s, int n)
{
    unsigned long v;
    while (s->bitcnt < n) {
        int c = s->io->get(s->io->ctx);
        if (c < 0) { if (!s->err) s->err = BC_INF_EOF; return 0; }
        s->bitbuf |= (unsigned long)c << s->bitcnt;
        s->bitcnt += 8;
    }
    v = s->bitbuf & ((1UL << n) - 1);
    s->bitbuf >>= n;
    s->bitcnt -= n;
    return v;
}

/* Hands out what the window holds beyond what was handed out already. */
static void flush(St *s)
{
    unsigned long n = s->out - s->flushed;
    if (n == 0 || s->err) return;
    if (s->io->put(s->io->ctx, s->win + (s->flushed & WMASK), n)) s->err = BC_INF_STOP;
    s->flushed = s->out;
}

static void emit(St *s, unsigned char c)
{
    s->win[s->out & WMASK] = c;
    s->out++;
    if ((s->out & WMASK) == 0) flush(s);      /* the window is full */
}

/* Builds a decoding table; returns <0 if the lengths are oversubscribed. */
static int build(Huff *h, const unsigned char *len, int n)
{
    short offs[MAXBITS + 1];
    int i, left = 1;
    for (i = 0; i <= MAXBITS; ++i) h->count[i] = 0;
    for (i = 0; i < n; ++i) h->count[len[i]]++;
    if (h->count[0] == n) return 0;          /* no codes: valid, but cannot decode */
    for (i = 1; i <= MAXBITS; ++i) {
        left <<= 1;
        left -= h->count[i];
        if (left < 0) return -1;
    }
    offs[1] = 0;
    for (i = 1; i < MAXBITS; ++i) offs[i + 1] = (short)(offs[i] + h->count[i]);
    for (i = 0; i < n; ++i)
        if (len[i]) h->symbol[offs[len[i]]++] = (short)i;
    return left;
}

static int decode(St *s, const Huff *h)
{
    int code = 0, first = 0, index = 0, len;
    for (len = 1; len <= MAXBITS; ++len) {
        int count;
        code |= (int)bits(s, 1);
        if (s->err) return -1;
        count = h->count[len];
        if (code - count < first) return h->symbol[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    s->err = BC_INF_BAD;
    return -1;
}

static void stored(St *s)
{
    unsigned long len, nlen, i;
    s->bitbuf = 0;                           /* to the next byte */
    s->bitcnt = 0;
    len = bits(s, 16);
    nlen = bits(s, 16);
    if (s->err) return;
    if (len != (~nlen & 0xFFFF)) { s->err = BC_INF_BAD; return; }
    for (i = 0; i < len && !s->err; ++i) {
        int c = s->io->get(s->io->ctx);
        if (c < 0) { s->err = BC_INF_EOF; return; }
        emit(s, (unsigned char)c);
    }
}

static void codes(St *s, const Huff *lc, const Huff *dc)
{
    for (;;) {
        int sym = decode(s, lc);
        if (s->err) return;
        if (sym < 256) {
            emit(s, (unsigned char)sym);
        } else if (sym == 256) {
            return;
        } else {
            unsigned long len, dist;
            sym -= 257;
            if (sym >= 29) { s->err = BC_INF_BAD; return; }
            len = (unsigned long)lbase[sym] + bits(s, lext[sym]);
            sym = decode(s, dc);
            if (s->err) return;
            if (sym >= 30) { s->err = BC_INF_BAD; return; }
            dist = (unsigned long)dbase[sym] + bits(s, dext[sym]);
            if (s->err) return;
            if (dist > s->out || dist > WSIZE) { s->err = BC_INF_BAD; return; }
            while (len-- && !s->err) emit(s, s->win[(s->out - dist) & WMASK]);
        }
        if (s->err) return;
    }
}

static void fixed(St *s, Huff *lc, Huff *dc)
{
    unsigned char len[288];
    int i;
    for (i = 0; i < 144; ++i) len[i] = 8;
    for (; i < 256; ++i) len[i] = 9;
    for (; i < 280; ++i) len[i] = 7;
    for (; i < 288; ++i) len[i] = 8;
    build(lc, len, 288);
    for (i = 0; i < 30; ++i) len[i] = 5;
    build(dc, len, 30);
    codes(s, lc, dc);
}

static void dynamic(St *s, Huff *lc, Huff *dc)
{
    static const unsigned char order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    unsigned char len[320];
    int nlen, ndist, ncode, i;
    nlen = (int)bits(s, 5) + 257;
    ndist = (int)bits(s, 5) + 1;
    ncode = (int)bits(s, 4) + 4;
    if (s->err) return;
    if (nlen > 286 || ndist > 30) { s->err = BC_INF_BAD; return; }
    memset(len, 0, sizeof(len));
    for (i = 0; i < ncode; ++i) len[order[i]] = (unsigned char)bits(s, 3);
    if (s->err) return;
    if (build(lc, len, 19) != 0) { s->err = BC_INF_BAD; return; }   /* must be complete */
    i = 0;
    while (i < nlen + ndist) {
        int sym = decode(s, lc), rep;
        unsigned char v = 0;
        if (s->err) return;
        if (sym < 16) { len[i++] = (unsigned char)sym; continue; }
        if (sym == 16) {
            if (i == 0) { s->err = BC_INF_BAD; return; }
            v = len[i - 1];
            rep = 3 + (int)bits(s, 2);
        } else if (sym == 17) {
            rep = 3 + (int)bits(s, 3);
        } else {
            rep = 11 + (int)bits(s, 7);
        }
        if (s->err) return;
        if (i + rep > nlen + ndist) { s->err = BC_INF_BAD; return; }
        while (rep--) len[i++] = v;
    }
    if (len[256] == 0) { s->err = BC_INF_BAD; return; }
    if (build(lc, len, nlen) < 0 || build(dc, len + nlen, ndist) < 0) { s->err = BC_INF_BAD; return; }
    codes(s, lc, dc);
}

int bc_inflate(const BcInflateIO *io)
{
    St s;
    Huff *lc, *dc;
    int last;
    memset(&s, 0, sizeof(s));
    s.io = io;
    s.win = (unsigned char *)malloc(WSIZE);
    lc = (Huff *)malloc(sizeof(Huff));
    dc = (Huff *)malloc(sizeof(Huff));
    if (!s.win || !lc || !dc) { free(s.win); free(lc); free(dc); return BC_INF_MEM; }
    do {
        int type;
        last = (int)bits(&s, 1);
        type = (int)bits(&s, 2);
        if (s.err) break;
        if (type == 0) stored(&s);
        else if (type == 1) fixed(&s, lc, dc);
        else if (type == 2) dynamic(&s, lc, dc);
        else s.err = BC_INF_BAD;
    } while (!last && !s.err);
    flush(&s);
    free(s.win); free(lc); free(dc);
    return s.err;
}
