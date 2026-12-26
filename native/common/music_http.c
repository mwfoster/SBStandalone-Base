/* Pure HTTP policy for music streaming: single byte-range selection and
 * hex encoding of stream tokens. No sockets, files or allocation. */
#include "music_http.h"
#include <string.h>

/**
 * @brief Parses an unsigned decimal number and advances the input pointer.
 *
 * @param input Pointer to the parse position; advanced past the digits on
 *              success, left unchanged on failure.
 * @param out Receives the parsed value on success.
 * @return 1 on success, 0 when no digit is present or the value would
 *         overflow uint64_t.
 */
static int number(const char **input, uint64_t *out)
{
	const char *p = *input;
	uint64_t n = 0;
	if (*p < '0' || *p > '9')
		return 0;
	do {
		unsigned d = (unsigned)(*p++ - '0');
		if (n > (UINT64_MAX - d) / 10)
			return 0;
		n = n * 10 + d;
	} while (*p >= '0' && *p <= '9');
	*input = p;
	*out = n;
	return 1;
}

/**
 * @brief Selects the response status and byte span for a Range header.
 *
 * Accepts exactly one "bytes=first-last", "bytes=first-" or "bytes=-suffix"
 * range. Parsing is bounded to 63 bytes even for a caller that bypassed the
 * HTTP header bound; multipart ranges, whitespace and trailing garbage are
 * rejected. A last offset beyond the end is clamped and a suffix longer than
 * the resource selects the whole resource.
 *
 * @param size Total size of the resource in bytes.
 * @param range Value of the Range header, or NULL when absent.
 * @return {200, 0, size} without a range, {206, first, length} for a
 *         satisfiable range, and status 416 with length 0 for a malformed
 *         or unsatisfiable range (including any range on an empty
 *         resource).
 */
sb_music_http_range sb_music_http_select(uint64_t size, const char *range)
{
	sb_music_http_range r = {200, 0, size};
	if (!range)
		return r;
	r.status = 416;
	r.length = 0;
	/* Bound parsing work even for an unexpected caller bypassing the HTTP
	 * header bound. No multipart ranges, whitespace or trailing garbage. */
	size_t n = 0;
	while (n < 64 && range[n])
		n++;
	if (n == 64 || n < 7 || memcmp(range, "bytes=", 6) || !size)
		return r;
	const char *p = range + 6;
	uint64_t first, last;
	if (*p == '-') {
		p++;
		if (!number(&p, &last) || *p || !last)
			return r;
		r.length = last < size ? last : size;
		r.first = size - r.length;
	} else {
		if (!number(&p, &first) || *p++ != '-' || first >= size)
			return r;
		if (!*p)
			last = size - 1;
		else if (!number(&p, &last) || *p || last < first)
			return r;
		if (last >= size)
			last = size - 1;
		r.first = first;
		r.length = last - first + 1;
	}
	r.status = 206;
	return r;
}

/**
 * @brief Decodes a 64-character lowercase hex stream token.
 *
 * token is written only when the whole input is valid.
 *
 * @param s Hex text; need not be NUL-terminated.
 * @param n Length of s; must be exactly 64.
 * @param token Receives the SB_MUSIC_TOKEN_BYTES decoded bytes.
 * @return 1 on success, 0 for NULL arguments, a wrong length or any
 *         character outside [0-9a-f].
 */
int sb_music_token_decode(const char *s,
			  size_t n,
			  unsigned char token[SB_MUSIC_TOKEN_BYTES])
{
	unsigned char result[SB_MUSIC_TOKEN_BYTES];
	if (!s || !token || n != 64)
		return 0;
	for (unsigned i = 0; i < 64; i++) {
		unsigned char c = (unsigned char)s[i];
		unsigned value;
		if (c >= '0' && c <= '9')
			value = c - '0';
		else if (c >= 'a' && c <= 'f')
			value = c - 'a' + 10;
		else
			return 0;
		if (!(i & 1))
			result[i / 2] = (unsigned char)(value << 4);
		else
			result[i / 2] |= (unsigned char)value;
	}
	memcpy(token, result, sizeof result);
	return 1;
}

/**
 * @brief Encodes a stream token as 64 lowercase hex characters.
 *
 * @param token SB_MUSIC_TOKEN_BYTES bytes to encode.
 * @param hex Receives the NUL-terminated hex text (65 bytes).
 */
void sb_music_token_encode(const unsigned char token[SB_MUSIC_TOKEN_BYTES],
			   char hex[65])
{
	static const char digits[] = "0123456789abcdef";
	for (unsigned i = 0; i < SB_MUSIC_TOKEN_BYTES; i++) {
		hex[i * 2] = digits[token[i] >> 4];
		hex[i * 2 + 1] = digits[token[i] & 15];
	}
	hex[64] = 0;
}
