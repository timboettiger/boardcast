/*
 * bc_leaf.c - Boardcast for classic Mac OS: the leaf side of the protocol
 * (ANSI C, C89)
 *
 * Frame v3 as in main.c: byte0 = version << 4 | flags, byte1 = type << 4 |
 * OS code, bytes 2..3 = sender SID, bytes 4..6 = payload length (big-endian),
 * then the payload and one 0x00 pad byte.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bc_leaf.h"
#include "bc_text.h"

#define PROTO_VER 1
#define FLAG_SYS  0x01

enum { MT_PAYLOAD = 0, MT_OKOK = 1, MT_JOIN = 2, MT_HELO = 3, MT_QUIT = 4,
       MT_UPDT = 5, MT_IDNT = 6, MT_IMAGE = 9 };

unsigned long bc_checksum(const unsigned char *p, unsigned long n)
{
    unsigned long c = 5381UL, i;
    for (i = 0; i < n; ++i) c = (((c << 5) + c) + (unsigned long)p[i]) & 0xFFFFFFFFUL;
    return c;
}

/* Reports a status line through the log callback. */
static void say(BcLeaf *lf, const char *msg)
{
    if (lf->ops.log) lf->ops.log(lf->ops.ctx, msg);
}

/* Builds one frame and sends it; a small one in a single piece, a large one
   in three (header, payload, pad), so it is never copied. */
static int send_frame(BcLeaf *lf, int sys, int type, const char *payload, unsigned long plen)
{
    unsigned char hdr[8], *f;
    int rc;
    if (plen > 0xFFFFFFUL) plen = 0xFFFFFFUL;
    hdr[0] = (unsigned char)((PROTO_VER << 4) | (sys ? FLAG_SYS : 0));
    hdr[1] = (unsigned char)((type << 4) | BC_OS_MAC_CLASSIC);
    hdr[2] = (unsigned char)((lf->sid >> 8) & 0xFF);
    hdr[3] = (unsigned char)(lf->sid & 0xFF);
    hdr[4] = (unsigned char)((plen >> 16) & 0xFF);
    hdr[5] = (unsigned char)((plen >> 8) & 0xFF);
    hdr[6] = (unsigned char)(plen & 0xFF);
    hdr[7] = 0;
    if (plen > 4096) {
        if (lf->ops.send(lf->ops.ctx, hdr, 7) != 0) return BC_ERROR;
        if (lf->ops.send(lf->ops.ctx, (const unsigned char *)payload, plen) != 0) return BC_ERROR;
        return lf->ops.send(lf->ops.ctx, hdr + 7, 1) == 0 ? 0 : BC_ERROR;
    }
    f = (unsigned char *)malloc(plen + 8);
    if (!f) return BC_ERROR;
    memcpy(f, hdr, 7);
    if (plen > 0) memcpy(f + 7, payload, (size_t)plen);
    f[7 + plen] = 0;
    rc = lf->ops.send(lf->ops.ctx, f, plen + 8) == 0 ? 0 : BC_ERROR;
    free(f);
    return rc;
}

/* Remembers text (local encoding) as the last one sent or received. */
static int remember(BcLeaf *lf, const char *p, unsigned long n)
{
    char *copy = (char *)malloc(n ? n : 1);
    if (!copy) return BC_ERROR;
    memcpy(copy, p, (size_t)n);
    if (lf->last) free(lf->last);
    lf->last = copy;
    lf->last_len = n;
    lf->have_last = 1;
    return 0;
}

/* Sends local text as a payload, converted to the wire's UTF-8 with LF. */
static int send_text(BcLeaf *lf, const char *p, unsigned long n)
{
    char *wire;
    unsigned long wn;
    int rc;
    if (!lf->mac_text) return send_frame(lf, 0, MT_PAYLOAD, p, n);
    wire = (char *)malloc(n * 3 + 1);
    if (!wire) return BC_ERROR;
    wn = bc_mac_to_utf8(p, n, wire);
    rc = send_frame(lf, 0, MT_PAYLOAD, wire, wn);
    free(wire);
    return rc;
}

/* A clipboard payload from the hub: onto the local clipboard, then ACK. */
static int got_payload(BcLeaf *lf)
{
    char *local, ack[16], msg[48];
    unsigned long n;
    if (lf->mac_text) {
        local = (char *)malloc(lf->plen + 1);
        if (!local) return BC_ERROR;
        n = bc_utf8_to_mac((const char *)lf->pbuf, lf->plen, local);
    } else {
        local = (char *)malloc(lf->plen + 1);
        if (!local) return BC_ERROR;
        memcpy(local, lf->pbuf, (size_t)lf->plen);
        n = lf->plen;
    }
    if (lf->ops.clip_set(lf->ops.ctx, local, n) != 0) {
        say(lf, "Could not write the clipboard");
    } else {
        if (lf->last) free(lf->last);
        lf->last = local;               /* so the next poll does not echo it */
        lf->last_len = n;
        lf->have_last = 1;
        local = NULL;
        sprintf(msg, "Received %lu bytes", n);
        say(lf, msg);
    }
    if (local) free(local);
    sprintf(ack, "%08lX", bc_checksum(lf->pbuf, lf->plen));
    return send_frame(lf, 1, MT_OKOK, ack, (unsigned long)strlen(ack));
}

/* Handles one complete frame. */
static int handle(BcLeaf *lf)
{
    int sys = (lf->hdr[0] & 0x0F) & FLAG_SYS;
    int type = (lf->hdr[1] >> 4) & 0x0F;
    char msg[48];

    if (!sys && type == MT_IMAGE) {
        char ack[16], msg[48];
        if (!lf->pbuf) { say(lf, "Skipped an image"); return BC_OK; }
        lf->ops.image_done(lf->ops.ctx, lf->pbuf, lf->plen);
        lf->have_last = 0;              /* the clipboard holds a picture now */
        sprintf(msg, "Received an image (%lu bytes)", lf->plen);
        say(lf, msg);
        sprintf(ack, "%08lX", bc_checksum(lf->pbuf, lf->plen));
        return send_frame(lf, 1, MT_OKOK, ack, (unsigned long)strlen(ack));
    }
    if (!sys && type == MT_PAYLOAD) {
        if (lf->plen == 0) return BC_OK;
        if (!lf->pbuf) { say(lf, "Skipped a clipboard that is too large"); return BC_OK; }
        return got_payload(lf);
    }
    if (!sys) return BC_OK;
    switch (type) {
    case MT_HELO:
        if (lf->pbuf && lf->plen == 2) {
            lf->sid = (unsigned short)((lf->pbuf[0] << 8) | lf->pbuf[1]);
            sprintf(msg, "Joined the hub as leaf %04X", (unsigned)lf->sid);
            say(lf, msg);
        }
        return BC_OK;
    case MT_UPDT: {
        unsigned long n = 0;
        char *cur = lf->ops.clip_get ? lf->ops.clip_get(lf->ops.ctx, &n) : NULL;
        int rc = BC_OK;
        if (cur && n > 0) {
            rc = send_text(lf, cur, n);
            if (rc == 0) remember(lf, cur, n);
        } else if (lf->ops.image_get) {   /* no text: perhaps a picture */
            unsigned char *png = lf->ops.image_get(lf->ops.ctx, &n);
            if (png) { rc = bc_leaf_send_image(lf, png, n); free(png); }
        }
        if (cur) free(cur);
        return rc;
    }
    case MT_IDNT:
        return send_frame(lf, 1, MT_JOIN, NULL, 0);
    case MT_QUIT:
        return BC_QUIT;
    }
    return BC_OK;                       /* OKOK and the rest need no answer */
}

void bc_leaf_init(BcLeaf *lf, const BcLeafOps *ops, int mac_text)
{
    memset(lf, 0, sizeof(*lf));
    lf->ops = *ops;
    lf->mac_text = mac_text;
}

/* Forgets a half-read frame. */
static void drop_frame(BcLeaf *lf)
{
    if (lf->pbuf) {
        if (lf->pbuf_image) lf->ops.image_free(lf->ops.ctx, lf->pbuf);
        else free(lf->pbuf);
    }
    lf->pbuf = NULL;
    lf->pbuf_image = 0;
    lf->hdr_got = lf->plen = lf->pgot = 0;
    lf->in_payload = lf->want_pad = 0;
}

void bc_leaf_free(BcLeaf *lf)
{
    drop_frame(lf);
    if (lf->last) free(lf->last);
    lf->last = NULL;
    lf->have_last = 0;
}

int bc_leaf_start(BcLeaf *lf)
{
    drop_frame(lf);
    lf->sid = 0;
    return send_frame(lf, 1, MT_JOIN, NULL, 0);
}

int bc_leaf_feed(BcLeaf *lf, const unsigned char *p, unsigned long n)
{
    while (n > 0) {
        if (lf->want_pad) {             /* the 0x00 after each frame */
            int rc;
            p++; n--;
            lf->want_pad = 0;
            rc = handle(lf);
            drop_frame(lf);
            if (rc != BC_OK) return rc;
        } else if (lf->in_payload) {
            unsigned long take = lf->plen - lf->pgot;
            if (take > n) take = n;
            if (lf->pbuf) memcpy(lf->pbuf + lf->pgot, p, (size_t)take);
            lf->pgot += take; p += take; n -= take;
            if (lf->pgot == lf->plen) { lf->in_payload = 0; lf->want_pad = 1; }
        } else {
            lf->hdr[lf->hdr_got++] = *p++; n--;
            if (lf->hdr_got == 7) {
                lf->plen = ((unsigned long)lf->hdr[4] << 16) | ((unsigned long)lf->hdr[5] << 8)
                         | (unsigned long)lf->hdr[6];
                lf->pgot = 0;
                if (lf->plen == 0) {
                    lf->want_pad = 1;
                } else {
                    int image = !(lf->hdr[0] & FLAG_SYS) && ((lf->hdr[1] >> 4) & 0x0F) == MT_IMAGE;
                    lf->in_payload = 1;
                    if (image) {                /* the glue decides where it goes */
                        if (lf->ops.image_alloc) lf->pbuf = lf->ops.image_alloc(lf->ops.ctx, lf->plen);
                        lf->pbuf_image = lf->pbuf != NULL;
                    } else if (lf->plen <= BC_MAX_PAYLOAD) {
                        lf->pbuf = (unsigned char *)malloc(lf->plen);
                        if (!lf->pbuf) return BC_ERROR;
                    }
                }
            }
        }
    }
    return BC_OK;
}

int bc_leaf_local(BcLeaf *lf, const char *p, unsigned long n)
{
    if (n == 0) return 0;
    if (lf->have_last && n == lf->last_len && memcmp(p, lf->last, (size_t)n) == 0) return 0;
    if (send_text(lf, p, n) != 0) return BC_ERROR;
    if (remember(lf, p, n) != 0) return BC_ERROR;
    return 1;
}

int bc_leaf_seed(BcLeaf *lf, const char *p, unsigned long n)
{
    return remember(lf, p, n);
}

int bc_leaf_send_image(BcLeaf *lf, const unsigned char *png, unsigned long n)
{
    if (send_frame(lf, 0, MT_IMAGE, (const char *)png, n) != 0) return BC_ERROR;
    lf->have_last = 0;                  /* the next text is news again */
    return 0;
}
