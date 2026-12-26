/* Strict, allocation-free JSON validator used to screen untrusted input
 * (requests, journals, stored files) before Mongoose parses it. */
#include "vpn.h"
#include <ctype.h>
#include <string.h>

typedef struct {
	const unsigned char *p, *end;
	unsigned tokens;
} cursor;

/**
 * @brief Advances the cursor past JSON whitespace (space, tab, CR, LF).
 *
 * Stops at the end of the input or at a NUL byte.
 *
 * @param c Parser cursor; c->p is moved forward in place.
 */
static void space(cursor *c)
{
	while (c->p < c->end && *c->p && strchr(" \t\r\n", *c->p))
		c->p++;
}

/**
 * @brief Converts one hexadecimal digit to its numeric value.
 *
 * @param c Character to convert; upper- and lower-case digits are accepted.
 * @return Value 0-15, or -1 when c is not a hexadecimal digit.
 */
static int hex(unsigned char c)
{
	return c >= '0' && c <= '9'   ? c - '0'
	       : c >= 'a' && c <= 'f' ? c - 'a' + 10
	       : c >= 'A' && c <= 'F' ? c - 'A' + 10
				      : -1;
}

/**
 * @brief Reads the four hexadecimal digits that follow a \u escape.
 *
 * @param c Parser cursor positioned just after "\u"; advanced past the
 *          digits that were consumed.
 * @return Code unit 0x0000-0xffff, or -1 when the input ends or a
 *         non-hexadecimal character is found.
 */
static int unicode(cursor *c)
{
	int n = 0;
	for (unsigned i = 0; i < 4; i++) {
		if (c->p == c->end || hex(*c->p) < 0)
			return -1;
		n = n * 16 + hex(*c->p++);
	}
	return n;
}

/**
 * @brief Validates one JSON string literal, including the quotes.
 *
 * Rejects control characters, unknown escapes, \u0000, unpaired UTF-16
 * surrogates and malformed or overlong UTF-8 sequences. Object keys are
 * restricted further: they must be plain ASCII without any escapes, since
 * protocol keys are literal.
 *
 * @param c   Parser cursor positioned on the opening quote; advanced past
 *            the closing quote on success.
 * @param key Non-zero when the string is an object key.
 * @return 1 when a valid string was consumed, 0 on any syntax error.
 */
static int string(cursor *c, int key)
{
	if (c->p == c->end || *c->p++ != '"')
		return 0;
	while (c->p < c->end) {
		unsigned ch = *c->p++;
		if (ch == '"')
			return 1;
		if (ch < 32)
			return 0;
		if (ch == '\\') {
			if (key || c->p == c->end)
				return 0; /* protocol keys are literal ASCII */
			ch = *c->p++;
			if (!ch)
				return 0;
			if (ch == 'u') {
				int u = unicode(c);
				if (u <= 0 || (u >= 0xdc00 && u <= 0xdfff))
					return 0;
				if (u >= 0xd800 && u <= 0xdbff) {
					if (c->end - c->p < 6 ||
					    c->p[0] != '\\' || c->p[1] != 'u')
						return 0;
					c->p += 2;
					u = unicode(c);
					if (u < 0xdc00 || u > 0xdfff)
						return 0;
				}
			} else if (!strchr("\"\\/bfnrt", ch))
				return 0;
		} else if (ch >= 128) {
			unsigned n = ch >= 0xc2 && ch <= 0xdf	? 1
				     : ch >= 0xe0 && ch <= 0xef ? 2
				     : ch >= 0xf0 && ch <= 0xf4 ? 3
								: 0;
			if (key || !n || (size_t)(c->end - c->p) < n)
				return 0;
			if ((ch == 0xe0 && c->p[0] < 0xa0) ||
			    (ch == 0xed && c->p[0] >= 0xa0) ||
			    (ch == 0xf0 && c->p[0] < 0x90) ||
			    (ch == 0xf4 && c->p[0] >= 0x90))
				return 0;
			for (unsigned i = 0; i < n; i++)
				if ((*c->p++ & 0xc0) != 0x80)
					return 0;
		}
	}
	return 0;
}

/**
 * @brief Recursively validates one JSON value of any type.
 *
 * Accepts strings, objects, arrays, true/false/null and numbers in strict
 * RFC 8259 syntax. Objects may hold at most 32 keys and duplicate keys are
 * rejected. Leading whitespace is skipped; trailing whitespace is not.
 *
 * @param c      Parser cursor; advanced past the value on success.
 * @param depth  Current nesting depth; values nested deeper than 16 fail.
 * @param budget Maximum total number of values (c->tokens) allowed in the
 *               whole document, bounding the work done on hostile input.
 * @return 1 when a valid value was consumed, 0 on any error.
 */
static int value(cursor *c, unsigned depth, unsigned budget)
{
	space(c);
	if (c->p == c->end || depth > 16 || ++c->tokens > budget)
		return 0;
	if (*c->p == '"')
		return string(c, 0);
	if (*c->p == '{' || *c->p == '[') {
		unsigned char open = *c->p++, close = open == '{' ? '}' : ']';
		const unsigned char *keys[32];
		size_t lengths[32];
		unsigned count = 0;
		space(c);
		if (c->p < c->end && *c->p == close) {
			c->p++;
			return 1;
		}
		for (;;) {
			if (open == '{') {
				const unsigned char *start = c->p;
				if (count == 32 || !string(c, 1))
					return 0;
				size_t n = (size_t)(c->p - start);
				for (unsigned i = 0; i < count; i++)
					if (n == lengths[i] &&
					    !memcmp(start, keys[i], n))
						return 0;
				keys[count] = start;
				lengths[count++] = n;
				space(c);
				if (c->p == c->end || *c->p++ != ':')
					return 0;
			}
			if (!value(c, depth + 1, budget))
				return 0;
			space(c);
			if (c->p == c->end)
				return 0;
			if (*c->p == close) {
				c->p++;
				return 1;
			}
			if (*c->p++ != ',')
				return 0;
			space(c);
		}
	}
	for (unsigned i = 0; i < 3; i++) {
		const char *literal = i == 0   ? "true"
				      : i == 1 ? "false"
					       : "null";
		size_t n = strlen(literal);
		if ((size_t)(c->end - c->p) >= n && !memcmp(c->p, literal, n)) {
			c->p += n;
			return 1;
		}
	}
	if (*c->p == '-')
		c->p++;
	if (c->p == c->end || !isdigit(*c->p))
		return 0;
	if (*c->p == '0')
		c->p++;
	else
		while (c->p < c->end && isdigit(*c->p))
			c->p++;
	if (c->p < c->end && *c->p == '.') {
		c->p++;
		if (c->p == c->end || !isdigit(*c->p))
			return 0;
		while (c->p < c->end && isdigit(*c->p))
			c->p++;
	}
	if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
		c->p++;
		if (c->p < c->end && (*c->p == '+' || *c->p == '-'))
			c->p++;
		if (c->p == c->end || !isdigit(*c->p))
			return 0;
		while (c->p < c->end && isdigit(*c->p))
			c->p++;
	}
	return 1;
}

/**
 * @brief Checks that a buffer holds exactly one well-formed JSON value.
 *
 * Uses a strict validator (depth 16, 32768 values, 32 unique keys per
 * object, ASCII-only keys) so that untrusted JSON is screened before it is
 * handed to the Mongoose JSON getters.
 *
 * @param json   Text to validate; NULL is rejected. Need not be
 *               NUL-terminated.
 * @param length Number of bytes in json; 0 or more than VPN_LIMIT fails.
 * @return 1 when the whole buffer is one valid JSON value optionally
 *         surrounded by whitespace, otherwise 0.
 */
int vpn_json_valid(const char *json, size_t length)
{
	if (!json || !length || length > VPN_LIMIT)
		return 0;
	cursor c = {(const unsigned char *)json,
		    (const unsigned char *)json + length,
		    0};
	if (!value(&c, 0, 32768))
		return 0;
	space(&c);
	return c.p == c.end;
}
