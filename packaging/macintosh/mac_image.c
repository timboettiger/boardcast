/*
 * mac_image.c - Boardcast for classic Mac OS: pictures between the scrap's
 * 'PICT' and the wire's PNG, with QuickDraw
 *
 * Arriving: the PNG is read row by row (bc_png), shrunk on the fly
 * (bc_scale) into a 32-bit GWorld, or dithered into a 1-bit bitmap, and
 * recorded as a picture with OpenPicture/CopyBits. Leaving: the picture is
 * drawn offscreen with DrawPicture and its pixels written as PNG.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <Multiverse.h>

#include "mac_image.h"
#include "bc_png.h"
#include "bc_scale.h"

#define QD_32BIT 0x0200                  /* gestalt32BitQD */

int mi_has_color(void)
{
    long v = 0;
#ifdef BC_SELFTEST_BW
    return 0;                            /* test build: act like a Mac Plus or SE */
#endif
    return Gestalt('qd  ', &v) == noErr && v >= QD_32BIT;
}

/* ---- an offscreen to draw into: 32-bit GWorld or 1-bit bitmap ---- */

typedef struct {
    int color;                           /* 0, or the GWorld's depth: 16 or 32 */
    Rect r;
    GWorldPtr gw;
    PixMapHandle pm;
    unsigned char *base;                 /* first pixel */
    long rowbytes;
    GrafPort port;                       /* black and white */
    BitMap bm;
    int port_open;
    int qd32;                            /* GWorld calls exist (not on a Mac Plus or SE) */
    CGrafPtr old_port;
    GDHandle old_dev;
    GrafPtr old;
} Off;

/* An offscreen of w x h: a GWorld of the given depth (16 or 32 bits) where
   colour is possible, else a 1-bit bitmap (depth 0). */
static int off_open(Off *o, unsigned long w, unsigned long h, int depth)
{
    memset(o, 0, sizeof(*o));
    SetRect(&o->r, 0, 0, (short)w, (short)h);
    o->qd32 = mi_has_color();
    if (o->qd32) GetGWorld(&o->old_port, &o->old_dev);
    else GetPort(&o->old);
    if (depth && o->qd32 &&
        (NewGWorld(&o->gw, (short)depth, &o->r, NULL, NULL, useTempMem) == noErr ||   /* the system's memory first */
         NewGWorld(&o->gw, (short)depth, &o->r, NULL, NULL, 0) == noErr) && o->gw) {
        o->color = depth;
        o->pm = GetGWorldPixMap(o->gw);
        LockPixels(o->pm);
        o->base = (unsigned char *)GetPixBaseAddr(o->pm);
        o->rowbytes = (**o->pm).rowBytes & 0x3FFF;
        SetGWorld(o->gw, NULL);
        ForeColor(blackColor);
        BackColor(whiteColor);
    } else {                              /* no colour, or not enough memory for it */
        o->bm.rowBytes = (short)(((w + 15) / 16) * 2);
        o->bm.baseAddr = NewPtr((Size)o->bm.rowBytes * (Size)h);
        if (!o->bm.baseAddr) return -1;
        o->bm.bounds = o->r;
        o->base = (unsigned char *)o->bm.baseAddr;
        o->rowbytes = o->bm.rowBytes;
        OpenPort(&o->port);
        o->port_open = 1;
        SetPortBits(&o->bm);
        PortSize((short)w, (short)h);
        RectRgn(o->port.visRgn, &o->r);
    }
    ClipRect(&o->r);
    EraseRect(&o->r);
    return 0;
}

/* Records what the offscreen holds as a picture. */
static PicHandle off_picture(Off *o)
{
    PicHandle pic = OpenPicture(&o->r);
    if (!pic) return NULL;
    if (o->color) CopyBits((BitMap *)*o->pm, (BitMap *)*o->pm, &o->r, &o->r, srcCopy, NULL);
    else CopyBits(&o->bm, &o->bm, &o->r, &o->r, srcCopy, NULL);
    ClosePicture();
    return pic;
}

static void off_close(Off *o)
{
    if (o->qd32) SetGWorld(o->old_port, o->old_dev);
    else SetPort(o->old);
    if (o->port_open) ClosePort(&o->port);
    if (o->gw) { UnlockPixels(o->pm); DisposeGWorld(o->gw); }
    if (o->bm.baseAddr) DisposePtr(o->bm.baseAddr);
    o->gw = NULL;
    o->bm.baseAddr = NULL;
}

/* ---- PNG -> PICT ---- */

typedef struct {
    Off off;
    int opened;
    BcScaler sc;
    BcDither di;
    int err;
} In;

static int in_row_out(void *ctx, unsigned long y, const unsigned char *rgb)
{
    In *in = (In *)ctx;
    unsigned char *dst = in->off.base + (long)y * in->off.rowbytes;
    unsigned long x;
    if (in->off.color == 16) {           /* 1-5-5-5, "thousands of colours" */
        for (x = 0; x < in->sc.dw; ++x, rgb += 3, dst += 2) {
            unsigned int v = ((unsigned int)(rgb[0] >> 3) << 10) | ((unsigned int)(rgb[1] >> 3) << 5) | (rgb[2] >> 3);
            dst[0] = (unsigned char)(v >> 8); dst[1] = (unsigned char)v;
        }
    } else if (in->off.color) {
        for (x = 0; x < in->sc.dw; ++x, rgb += 3, dst += 4) {
            dst[0] = 0; dst[1] = rgb[0]; dst[2] = rgb[1]; dst[3] = rgb[2];
        }
    } else {
        bc_dither_row(&in->di, rgb, dst);
    }
    return 0;
}

static int in_header(void *ctx, unsigned long w, unsigned long h)
{
    In *in = (In *)ctx;
    unsigned long dw, dh;
    bc_scale_fit(w, h, MI_MAX_IN_W, MI_MAX_IN_H, &dw, &dh);
    /* 16 bits: half the memory of 32 for the GWorld and the picture, as the
       scrap needs a second copy of the picture */
    if (off_open(&in->off, dw, dh, 16) != 0) return 1;
    in->opened = 1;
    if (!in->off.color && bc_dither_init(&in->di, dw) != 0) return 1;
    return bc_scale_init(&in->sc, w, h, dw, dh, in_row_out, in) != 0;
}

static int in_row(void *ctx, unsigned long y, const unsigned char *rgb)
{
    return bc_scale_row(&((In *)ctx)->sc, y, rgb);
}

int mi_png_to_scrap(const unsigned char *png, unsigned long n, const char **why)
{
    In in;
    BcPngSink sink;
    PicHandle pic = NULL;
    int r;
    memset(&in, 0, sizeof(in));
    sink.header = in_header; sink.row = in_row; sink.ctx = &in;
    r = bc_png_decode(png, n, &sink);
    mi_free((unsigned char *)png);       /* read: make room before the picture is recorded */
    if (r == BC_PNG_OK) pic = off_picture(&in.off);
    if (in.opened) off_close(&in.off);
    bc_scale_free(&in.sc);
    bc_dither_free(&in.di);
    if (r != BC_PNG_OK || !pic) {
        *why = r == BC_PNG_UNSUPPORTED ? "interlaced PNG" : (r == BC_PNG_BAD ? "damaged PNG" : "not enough memory");
        return -1;
    }
    ZeroScrap();
    HLock((Handle)pic);
    r = PutScrap(GetHandleSize((Handle)pic), 'PICT', (Ptr)*pic) == noErr ? 0 : -1;
#ifdef BC_SELFTEST
    {   /* does the scrap give the picture back as it was put? */
        static char msg[96];
        Handle h = NewHandle(0);
        long off = 0, len = h ? GetScrap(h, 'PICT', &off) : -1;
        long diff = -1, i, size = GetHandleSize((Handle)pic);
        if (len == size) { for (diff = 0, i = 0; i < len; ++i) if ((*h)[i] != ((char *)*pic)[i]) { diff = i; break; } if (i == len) diff = -2; }
        if (diff == -2) sprintf(msg, "Self-test: the scrap keeps the picture (%ld bytes)", size);
        else sprintf(msg, "Self-test: the scrap CHANGED the picture (%ld of %ld bytes, at %ld)", len, size, diff);
        *why = msg;
        if (h) DisposeHandle(h);
    }
#endif
    KillPicture(pic);
    if (r) *why = "the scrap is full";
    return r;
}

/* ---- PICT -> PNG ---- */

static int out_row(void *ctx, unsigned long y, unsigned char *dst)
{
    Off *o = (Off *)ctx;
    const unsigned char *src = o->base + (long)y * o->rowbytes;
    unsigned long x, w = (unsigned long)o->r.right;
    if (o->color) {
        for (x = 0; x < w; ++x, src += 4, dst += 3) { dst[0] = src[1]; dst[1] = src[2]; dst[2] = src[3]; }
    } else {
        for (x = 0; x < (w + 7) / 8; ++x) dst[x] = (unsigned char)~src[x];   /* QuickDraw 1 = black */
    }
    return 0;
}

const char *mi_why = "";

unsigned char *mi_scrap_to_png(unsigned long *n)
{
    Handle h = NewHandle(0);
    long off = 0, len;
    unsigned char *png = NULL;
    Rect f;
    unsigned long w, ht, dw, dh;
    Off o;
    *n = 0;
    mi_why = "not enough memory";
    if (!h) return NULL;
    len = GetScrap(h, 'PICT', &off);
    if (len < 0 && len != noTypeErr) { DisposeHandle(h); return NULL; }   /* memFullErr */
    mi_why = "";
    if (len < (long)sizeof(Picture)) { DisposeHandle(h); return NULL; }
    HLock(h);
    f = (**(PicHandle)h).picFrame;
    w = (unsigned long)(f.right - f.left);
    ht = (unsigned long)(f.bottom - f.top);
    if (w == 0 || ht == 0 || w > 32767 || ht > 32767) { mi_why = "picture without a size"; DisposeHandle(h); return NULL; }
    bc_scale_fit(w, ht, MI_MAX_OUT_W, MI_MAX_OUT_H, &dw, &dh);
    if (off_open(&o, dw, dh, 32) != 0) { mi_why = "not enough memory to draw it"; DisposeHandle(h); return NULL; }
    DrawPicture((PicHandle)h, &o.r);
    DisposeHandle(h);                    /* drawn: the picture is no longer needed */
    png = bc_png_encode(dw, dh, !o.color, out_row, &o, n);
    if (!png) mi_why = "not enough memory to make a PNG";
    off_close(&o);
    return png;
}

/* ---- buffers ---- */

static Handle g_buf;                     /* one picture arrives at a time */

unsigned char *mi_alloc(unsigned long n)
{
    OSErr err;
    if (g_buf || n == 0 || n > (unsigned long)MI_MAX_PNG) return NULL;
    g_buf = TempNewHandle((Size)n, &err);
    if (!g_buf) g_buf = NewHandle((Size)n);
    if (!g_buf) return NULL;
    HLock(g_buf);
    return (unsigned char *)*g_buf;
}

void mi_free(unsigned char *p)
{
    if (g_buf && p == (unsigned char *)*g_buf) {
        DisposeHandle(g_buf);
        g_buf = NULL;
    }
}

#ifdef BC_SELFTEST
void mi_selftest_copy(void)
{
    Off o;
    PicHandle pic;
    Rect r;
    if (off_open(&o, 160, 120, 32) != 0) return;
    pic = OpenPicture(&o.r);
    if (pic) {
        SetRect(&r, 10, 10, 150, 110);
        ForeColor(redColor);
        PaintOval(&r);
        SetRect(&r, 60, 40, 100, 80);
        ForeColor(blueColor);
        PaintRect(&r);
        ForeColor(blackColor);
        ClosePicture();
        ZeroScrap();
        HLock((Handle)pic);
        PutScrap(GetHandleSize((Handle)pic), 'PICT', (Ptr)*pic);
        KillPicture(pic);
    }
    off_close(&o);
}
#endif
