/*
 * mac_image.h - Boardcast for classic Mac OS: pictures between the scrap's
 * 'PICT' and the wire's PNG, with QuickDraw
 *
 * Macs with Color QuickDraw (32-bit QuickDraw, as in System 7 on a colour
 * Mac) get colour pictures: arriving ones through a 16-bit GWorld
 * ("thousands of colours", half the memory), leaving ones through a 32-bit
 * one. The others, or when memory is short, a dithered black-and-white
 * bitmap.
 */
#ifndef MAC_IMAGE_H
#define MAC_IMAGE_H

#define MI_MAX_IN_W   512    /* pictures that arrive are shrunk to fit */
#define MI_MAX_IN_H   384
#define MI_MAX_OUT_W  640    /* pictures that leave, too */
#define MI_MAX_OUT_H  480
#define MI_MAX_PNG    (4L * 1024L * 1024L)   /* larger PNGs are skipped */

/** 1 if this Mac draws in colour offscreen (32-bit QuickDraw). */
int mi_has_color(void);

/**
 * Puts a PNG on the scrap as 'PICT'.
 * @param why  set to a short reason on failure
 * @return 0, or -1
 */
int mi_png_to_scrap(const unsigned char *png, unsigned long n, const char **why);

/**
 * The scrap's 'PICT' as PNG.
 * @param n  set to its length
 * @return   the PNG (free() it), or NULL if the scrap holds no picture
 */
unsigned char *mi_scrap_to_png(unsigned long *n);

/** Why the last mi_scrap_to_png gave NULL ("" if the scrap held no picture). */
extern const char *mi_why;

/** A buffer for an arriving PNG, from temporary memory if there is some. */
unsigned char *mi_alloc(unsigned long n);
void mi_free(unsigned char *p);

#ifdef BC_SELFTEST
/** Test builds: puts a small drawing on the scrap, as an app's Copy would. */
void mi_selftest_copy(void);
#endif

#endif
