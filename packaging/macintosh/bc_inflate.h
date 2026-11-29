/*
 * bc_inflate.h - Boardcast: deflate decompression (RFC 1951), ANSI C (C89)
 *
 * Small and self-contained, for PNG images on the classic Mac. The input is
 * pulled byte by byte, so it may be spread over several PNG IDAT chunks; the
 * output goes out in pieces through a callback, so only the 32 KB window is
 * held in memory.
 */
#ifndef BC_INFLATE_H
#define BC_INFLATE_H

typedef struct {
    /** Returns the next input byte, or -1 at the end of the input. */
    int (*get)(void *ctx);
    /** Takes n bytes of output; returns 0 to go on, nonzero to stop. */
    int (*put)(void *ctx, const unsigned char *p, unsigned long n);
    void *ctx;
} BcInflateIO;

/* Results */
#define BC_INF_OK      0
#define BC_INF_STOP    1   /* put asked to stop */
#define BC_INF_EOF   (-1)  /* the input ended too early */
#define BC_INF_BAD   (-2)  /* the data is not valid deflate */
#define BC_INF_MEM   (-3)  /* out of memory */

/**
 * Decompresses one raw deflate stream (no zlib header).
 * @param io  where the input comes from and the output goes
 * @return    BC_INF_OK or one of the errors above
 */
int bc_inflate(const BcInflateIO *io);

#endif
