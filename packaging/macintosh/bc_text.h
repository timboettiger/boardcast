/*
 * bc_text.h - Boardcast for classic Mac OS: text conversion (ANSI C, C89)
 *
 * The wire carries UTF-8 with LF line ends, the Mac's scrap holds Mac Roman
 * with CR line ends. Both directions are converted here, so the code is
 * portable and tested on the host (test/test_mac.c).
 */
#ifndef BC_TEXT_H
#define BC_TEXT_H

/**
 * Converts UTF-8 text (LF or CRLF line ends) to Mac Roman with CR line ends.
 * Characters Mac Roman lacks, and invalid UTF-8, become '?'.
 * @param in   UTF-8 text, not NUL-terminated
 * @param n    length of in in bytes
 * @param out  buffer of at least n bytes (the result is never longer)
 * @return     length of the result in bytes
 */
unsigned long bc_utf8_to_mac(const char *in, unsigned long n, char *out);

/**
 * Converts Mac Roman text with CR line ends to UTF-8 with LF line ends.
 * @param in   Mac Roman text, not NUL-terminated
 * @param n    length of in in bytes
 * @param out  buffer of at least 3 * n bytes
 * @return     length of the result in bytes
 */
unsigned long bc_mac_to_utf8(const char *in, unsigned long n, char *out);

#endif
