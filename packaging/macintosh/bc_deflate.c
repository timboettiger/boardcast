/*
 * bc_deflate.c - Boardcast: deflate compression (RFC 1951), ANSI C (C89)
 */
#include <stdlib.h>
#include <string.h>

#include "bc_deflate.h"

#define HBITS   12
#define HSIZE   (1 << HBITS)
#define WSIZE   32768UL
#define MINM    3
#define MAXM    258

static const unsigned short lbase[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                          35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const unsigned char lext[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const unsigned short dbase[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                                          257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                          8193, 12289, 16385, 24577 };
static const unsigned char dext[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

typedef struct {
    unsigned char *out;
    unsigned long len, cap, tail;   /* tail: room to keep free at the end */
    unsigned long bitbuf;
    int bitcnt;
    int err;
} W;

static void put_byte(W *w, unsigned char c)
{
    if (w->len + w->tail >= w->cap) {
        unsigned long cap = w->cap * 2 + 1024;
        unsigned char *p = (unsigned char *)realloc(w->out, cap);
        if (!p) { w->err = 1; return; }
        w->out = p;
        w->cap = cap;
    }
    w->out[w->len++] = c;
}

/* n bits of v, least significant first */
static void put_bits(W *w, unsigned long v, int n)
{
    w->bitbuf |= v << w->bitcnt;
    w->bitcnt += n;
    while (w->bitcnt >= 8) {
        put_byte(w, (unsigned char)(w->bitbuf & 0xFF));
        w->bitbuf >>= 8;
        w->bitcnt -= 8;
    }
}

/* a Huffman code, which goes most significant bit first */
static void put_code(W *w, unsigned int code, int n)
{
    unsigned int r = 0;
    int i;
    for (i = 0; i < n; ++i) { r = (r << 1) | (code & 1); code >>= 1; }
    put_bits(w, r, n);
}

static void put_lit(W *w, unsigned int sym)
{
    if (sym < 144) put_code(w, 0x30 + sym, 8);
    else if (sym < 256) put_code(w, 0x190 + (sym - 144), 9);
    else if (sym < 280) put_code(w, sym - 256, 7);
    else put_code(w, 0xC0 + (sym - 280), 8);
}

static void put_match(W *w, unsigned int len, unsigned int dist)
{
    int i;
    for (i = 28; lbase[i] > len; --i) { }
    put_lit(w, 257 + (unsigned int)i);
    put_bits(w, len - lbase[i], lext[i]);
    for (i = 29; dbase[i] > dist; --i) { }
    put_code(w, (unsigned int)i, 5);
    put_bits(w, dist - dbase[i], dext[i]);
}

static unsigned int hash3(const unsigned char *p)
{
    return ((((unsigned int)p[0] << 10) ^ ((unsigned int)p[1] << 5) ^ p[2]) * 2654435761UL >> 8) & (HSIZE - 1);
}

unsigned char *bc_deflate(const unsigned char *in, unsigned long n, unsigned long *out_n)
{
    return bc_deflate_into(in, n, 0, 0, out_n);
}

unsigned char *bc_deflate_into(const unsigned char *in, unsigned long n, unsigned long headroom,
                               unsigned long tail, unsigned long *out_n)
{
    W w;
    long *head;
    unsigned long i = 0;
    memset(&w, 0, sizeof(w));
    w.cap = headroom + n + n / 8 + 64 + tail;
    w.len = headroom;
    w.tail = tail;
    w.out = (unsigned char *)malloc(w.cap);
    head = (long *)malloc(sizeof(long) * HSIZE);
    if (!w.out || !head) { free(w.out); free(head); return NULL; }
    for (i = 0; i < HSIZE; ++i) head[i] = -1;
    i = 0;
    put_bits(&w, 1, 1);                     /* the last block */
    put_bits(&w, 1, 2);                     /* fixed Huffman codes */
    while (i < n && !w.err) {
        unsigned int best = 0;
        unsigned long dist = 0;
        if (i + MINM <= n) {
            unsigned int h = hash3(in + i);
            long cand = head[h];
            head[h] = (long)i;
            if (cand >= 0 && i - (unsigned long)cand <= WSIZE) {
                unsigned long max = n - i, k = 0;
                const unsigned char *a = in + cand, *b = in + i;
                if (max > MAXM) max = MAXM;
                while (k < max && a[k] == b[k]) ++k;
                if (k >= MINM) { best = (unsigned int)k; dist = i - (unsigned long)cand; }
            }
        }
        if (best) {
            unsigned long j;
            put_match(&w, best, (unsigned int)dist);
            for (j = 1; j < best && i + j + MINM <= n; ++j)   /* keep the table current */
                head[hash3(in + i + j)] = (long)(i + j);
            i += best;
        } else {
            put_lit(&w, in[i]);
            i++;
        }
    }
    put_lit(&w, 256);                       /* end of block */
    if (w.bitcnt) put_bits(&w, 0, 8 - w.bitcnt);
    free(head);
    if (w.err) { free(w.out); return NULL; }
    *out_n = w.len - headroom;
    return w.out;
}
