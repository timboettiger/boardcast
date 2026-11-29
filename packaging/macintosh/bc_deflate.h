/*
 * bc_deflate.h - Boardcast: deflate compression (RFC 1951), ANSI C (C89)
 *
 * One block with the fixed Huffman codes and LZ77 matches found through a
 * small hash table: no frills, but small and quick enough for a 68000.
 */
#ifndef BC_DEFLATE_H
#define BC_DEFLATE_H

/**
 * Compresses a buffer into a raw deflate stream (no zlib header).
 * @param in     the data
 * @param n      its length
 * @param out_n  set to the length of the result
 * @return       the stream (free() it), or NULL if memory ran out
 */
unsigned char *bc_deflate(const unsigned char *in, unsigned long n, unsigned long *out_n);

/**
 * The same, leaving head free bytes before the stream and room for tail
 * bytes after it, so a caller can wrap it without copying.
 * @param out_n  set to the stream's length (without head and tail)
 * @return       the buffer: head bytes, then the stream (free() it)
 */
unsigned char *bc_deflate_into(const unsigned char *in, unsigned long n, unsigned long head,
                               unsigned long tail, unsigned long *out_n);

#endif
