/*
 * bc_scale.h - Boardcast: shrinking images row by row, and dithering them to
 * black and white, ANSI C (C89)
 *
 * The scaler averages boxes of source pixels (never enlarges), taking source
 * rows as they come from the PNG reader and handing out finished rows, so
 * only one row of sums is held.
 */
#ifndef BC_SCALE_H
#define BC_SCALE_H

/**
 * The largest size within max_w x max_h with the shape of w x h, never larger
 * than w x h itself.
 */
void bc_scale_fit(unsigned long w, unsigned long h, unsigned long max_w, unsigned long max_h,
                  unsigned long *out_w, unsigned long *out_h);

typedef int (*BcRowOut)(void *ctx, unsigned long y, const unsigned char *rgb);

typedef struct {
    unsigned long sw, sh, dw, dh;
    unsigned long *xstart;        /* dw + 1 source column bounds */
    unsigned long *sum;           /* dw * 3 sums of the output row being built */
    unsigned long rows;           /* source rows in the sums */
    unsigned long dy;             /* the output row being built */
    unsigned char *out;           /* dw * 3 */
    BcRowOut emit;
    void *ctx;
} BcScaler;

/** Prepares a scaler from sw x sh to dw x dh; returns 0, or -1 without memory. */
int bc_scale_init(BcScaler *s, unsigned long sw, unsigned long sh, unsigned long dw, unsigned long dh,
                  BcRowOut emit, void *ctx);

/** Takes source row y (RGB, rows in order); returns what emit returned, or 0. */
int bc_scale_row(BcScaler *s, unsigned long y, const unsigned char *rgb);

void bc_scale_free(BcScaler *s);

/* Floyd-Steinberg dithering to 1 bit, row by row */
typedef struct {
    unsigned long w;
    long *err;                    /* w + 2 errors carried to the next row */
    long *next;
} BcDither;

int bc_dither_init(BcDither *d, unsigned long w);

/**
 * Dithers one RGB row into bits, QuickDraw style: 1 = black, most
 * significant bit first, (w + 7) / 8 bytes.
 */
void bc_dither_row(BcDither *d, const unsigned char *rgb, unsigned char *bits);

void bc_dither_free(BcDither *d);

#endif
