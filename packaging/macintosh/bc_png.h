/*
 * bc_png.h - Boardcast: PNG images, ANSI C (C89)
 *
 * Reading hands out the image row by row as RGB (8 bits per channel), so a
 * large image never has to be unpacked at once; every colour type and bit
 * depth is read, alpha and tRNS are composed onto white. Interlaced (Adam7)
 * images are not read. Writing makes RGB or 1-bit greyscale images.
 */
#ifndef BC_PNG_H
#define BC_PNG_H

#define BC_PNG_OK            0
#define BC_PNG_BAD         (-1)   /* not a PNG, or damaged */
#define BC_PNG_UNSUPPORTED (-2)   /* interlaced */
#define BC_PNG_MEM         (-3)
#define BC_PNG_STOPPED     (-4)   /* the sink asked to stop */

typedef struct {
    /** The size, before any row; return 0 to go on. */
    int (*header)(void *ctx, unsigned long w, unsigned long h);
    /** Row y as RGB, 3 * w bytes, rows in order; return 0 to go on. */
    int (*row)(void *ctx, unsigned long y, const unsigned char *rgb);
    void *ctx;
} BcPngSink;

/**
 * Reads the size of a PNG image.
 * @return BC_PNG_OK, BC_PNG_BAD or BC_PNG_UNSUPPORTED
 */
int bc_png_info(const unsigned char *png, unsigned long n, unsigned long *w, unsigned long *h);

/** Reads a PNG image into the sink; returns BC_PNG_OK or an error. */
int bc_png_decode(const unsigned char *png, unsigned long n, const BcPngSink *sink);

/** Row y of an image to write: RGB (3 * w bytes) or 1-bit grey (1 = white). */
typedef int (*BcPngRow)(void *ctx, unsigned long y, unsigned char *dst);

/**
 * Writes a PNG image.
 * @param w, h    its size
 * @param gray1   1 for a 1-bit greyscale image, 0 for RGB
 * @param row     fills in each row
 * @param ctx     passed to row
 * @param out_n   set to the PNG's length
 * @return        the PNG (free() it), or NULL if memory ran out
 */
unsigned char *bc_png_encode(unsigned long w, unsigned long h, int gray1,
                             BcPngRow row, void *ctx, unsigned long *out_n);

#endif
