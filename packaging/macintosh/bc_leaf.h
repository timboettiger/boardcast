/*
 * bc_leaf.h - Boardcast for classic Mac OS: the leaf side of the protocol
 * (ANSI C, C89)
 *
 * Speaks wire frame v3 of main.c. It knows nothing of sockets or the scrap:
 * the caller hands in received bytes and the local clipboard, and the leaf
 * answers through the callbacks. So the same code runs on the Mac (MacTCP)
 * and in the host test against a real hub.
 */
#ifndef BC_LEAF_H
#define BC_LEAF_H

#define BC_OS_MAC_CLASSIC 5      /* OS code of the frame header */
#define BC_MAX_PAYLOAD    65535UL /* larger frames are skipped */

/* Return values of bc_leaf_feed */
#define BC_OK    0
#define BC_QUIT  1               /* the hub said goodbye */
#define BC_ERROR (-1)            /* out of memory or the connection failed */

typedef struct BcLeaf BcLeaf;

typedef struct {
    /** Sends n bytes to the hub; returns 0 on success. */
    int (*send)(void *ctx, const unsigned char *p, unsigned long n);
    /** Puts text in the local encoding on the clipboard; returns 0 on success. */
    int (*clip_set)(void *ctx, const char *p, unsigned long n);
    /** Returns the clipboard text (malloc'd, local encoding) or NULL; for UPDT. */
    char *(*clip_get)(void *ctx, unsigned long *n);
    /** Images (may all be NULL: images are then skipped). A buffer for an
        incoming PNG of n bytes, or NULL to skip it. */
    unsigned char *(*image_alloc)(void *ctx, unsigned long n);
    /** The PNG has fully arrived: put it on the clipboard. */
    void (*image_done)(void *ctx, unsigned char *png, unsigned long n);
    /** Frees a buffer from image_alloc (after image_done, or on a broken connection). */
    void (*image_free)(void *ctx, unsigned char *png);
    /** For UPDT when the clipboard holds no text: the clipboard as PNG (malloc'd) or NULL. */
    unsigned char *(*image_get)(void *ctx, unsigned long *n);
    /** Reports a short status line for the user (may be NULL). */
    void (*log)(void *ctx, const char *msg);
    void *ctx;
} BcLeafOps;

struct BcLeaf {
    BcLeafOps ops;
    int mac_text;                /* 1: local text is Mac Roman with CR line ends */
    unsigned short sid;          /* assigned by the hub's HELO, 0 before */
    unsigned char hdr[7];
    unsigned long hdr_got;
    unsigned long plen, pgot;    /* payload of the frame being read */
    unsigned char *pbuf;         /* NULL while skipping an oversized payload */
    int pbuf_image;              /* pbuf came from image_alloc */
    int in_payload, want_pad;
    char *last;                  /* clipboard text last sent or received (local encoding) */
    unsigned long last_len;
    int have_last;
};

/**
 * Prepares a leaf.
 * @param lf        the leaf
 * @param ops       callbacks (copied)
 * @param mac_text  1 if local text is Mac Roman with CR line ends, 0 for UTF-8
 */
void bc_leaf_init(BcLeaf *lf, const BcLeafOps *ops, int mac_text);

/** Frees what the leaf holds. */
void bc_leaf_free(BcLeaf *lf);

/**
 * Starts a fresh connection: forgets a half-read frame and the SID and sends
 * JOIN. The last clipboard text is kept, so a reconnect does not resend it.
 * @return 0, or BC_ERROR if sending failed
 */
int bc_leaf_start(BcLeaf *lf);

/**
 * Hands in bytes received from the hub; whole frames are handled at once.
 * @param lf  the leaf
 * @param p   received bytes
 * @param n   their count
 * @return    BC_OK, BC_QUIT or BC_ERROR
 */
int bc_leaf_feed(BcLeaf *lf, const unsigned char *p, unsigned long n);

/**
 * Hands in the local clipboard; sends it if it differs from the last text.
 * @param lf  the leaf
 * @param p   clipboard text in the local encoding
 * @param n   its length (0 = empty, never sent)
 * @return    1 if sent, 0 if unchanged, BC_ERROR on failure
 */
int bc_leaf_local(BcLeaf *lf, const char *p, unsigned long n);

/**
 * Takes the local clipboard as already known without sending it, as main.c's
 * leaf does when it starts: an old clipboard is not pushed to everyone.
 * @return 0, or BC_ERROR
 */
int bc_leaf_seed(BcLeaf *lf, const char *p, unsigned long n);

/**
 * Sends a PNG image (wire type MT_IMAGE). Afterwards the next clipboard text
 * counts as new, even if it equals the text before the image.
 * @return 0, or BC_ERROR
 */
int bc_leaf_send_image(BcLeaf *lf, const unsigned char *png, unsigned long n);

/** djb2 checksum of the frame payload, as main.c computes it (32 bits). */
unsigned long bc_checksum(const unsigned char *p, unsigned long n);

#endif
