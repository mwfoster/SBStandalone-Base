/*
 * LMS discovery and SlimProto response encoding.
 *
 * Provides the bounded protocol helpers used by sbbase's main event loop so
 * the Jive applet can discover and connect to the local LMS-compatible service.
 */

#include "sbbase.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>

/**
 * @brief Looks up the configured value for a TLV discovery tag.
 *
 * @param tag Four-character tag, NUL-terminated (e.g. "NAME").
 * @param c   Service configuration supplying name, version and UUID.
 * @param ip  Local IP address string returned for the "IPAD" tag.
 * @return Value string for IPAD, NAME, VERS or UUID; NULL for any other tag.
 */
static const char *
value_for(const char tag[5], const sb_config *c, const char *ip)
{
	if (!memcmp(tag, "IPAD", 4))
		return ip;
	if (!memcmp(tag, "NAME", 4))
		return c->name;
	if (!memcmp(tag, "VERS", 4))
		return c->lms_version;
	if (!memcmp(tag, "UUID", 4))
		return c->uuid;
	return NULL;
}

/**
 * @brief Builds the TLV reply to an LMS UDP discovery request.
 *
 * The request must start with 'e' or 'E' followed by TLV entries (4-byte tag,
 * 1-byte length, value). Each requested IPAD, NAME, VERS, UUID or JSON tag is
 * answered with the local value; JSON carries the HTTP port. Unknown tags are
 * skipped. Encoding stops at the first truncated request entry or at the
 * first answer that would not fit in o.
 *
 * @param r   Received datagram; must not be NULL.
 * @param n   Length of r in bytes; 1 to SB_MAX_DISCOVERY.
 * @param o   Output buffer for the reply datagram.
 * @param cap Size of o in bytes.
 * @param c   Service configuration.
 * @param ip  Local IP address reported for IPAD; NULL is sent as "".
 * @return Reply length in bytes (at least 1 for the leading 'E'), or 0 when
 *         the arguments or request are invalid and nothing should be sent.
 */
size_t sb_discovery_response(const unsigned char *r,
			     size_t n,
			     unsigned char *o,
			     size_t cap,
			     const sb_config *c,
			     const char *ip)
{
	size_t p = 1, q = 1;
	if (!r || !o || !c || n < 1 || n > SB_MAX_DISCOVERY ||
	    (r[0] != 'e' && r[0] != 'E') || cap < 1)
		return 0;
	o[0] = 'E';
	while (p + 5 <= n) {
		char tag[5];
		const char *v;
		size_t len = r[p + 4];
		memcpy(tag, r + p, 4);
		tag[4] = 0;
		p += 5;
		if (p + len > n)
			break;
		p += len;
		if (!memcmp(tag, "JSON", 4)) {
			char port[12];
			snprintf(port, sizeof port, "%u", c->http_port);
			v = port;
			len = strlen(v);
			if (q + 5 + len > cap)
				break;
			memcpy(o + q, tag, 4);
			o[q + 4] = (unsigned char)len;
			memcpy(o + q + 5, v, len);
			q += 5 + len;
			continue;
		}
		v = value_for(tag, c, ip ? ip : "");
		if (!v)
			continue;
		len = strlen(v);
		if (len > 255 || q + 5 + len > cap)
			break;
		memcpy(o + q, tag, 4);
		o[q + 4] = (unsigned char)len;
		memcpy(o + q + 5, v, len);
		q += 5 + len;
	}
	return q;
}

/**
 * @brief Extracts one complete SlimProto client frame from a stream buffer.
 *
 * Client frames are a 4-byte opcode followed by a 32-bit big-endian payload
 * length and the payload. Output parameters are only written when a complete
 * frame is available.
 *
 * @param d       Buffered bytes received from the player.
 * @param n       Number of valid bytes in d.
 * @param op      Receives the NUL-terminated opcode.
 * @param payload Receives a pointer into d at the payload start.
 * @param len     Receives the payload length in bytes.
 * @param used    Receives the total frame size (8 + payload length) to
 *                consume from d.
 * @return 1 when a frame was extracted, 0 when more data is needed, or -1
 *         when the declared length exceeds SB_MAX_SLIM_FRAME.
 */
int sb_parse_client_frame(const unsigned char *d,
			  size_t n,
			  char op[5],
			  const unsigned char **payload,
			  uint32_t *len,
			  size_t *used)
{
	uint32_t l;
	if (n < 8)
		return 0;
	l = ((uint32_t)d[4] << 24) | ((uint32_t)d[5] << 16) |
	    ((uint32_t)d[6] << 8) | d[7];
	if (l > SB_MAX_SLIM_FRAME)
		return -1;
	if (n < 8u + l)
		return 0;
	memcpy(op, d, 4);
	op[4] = 0;
	*payload = d + 8;
	*len = l;
	*used = 8u + l;
	return 1;
}

/**
 * @brief Encodes a SlimProto server-to-player frame.
 *
 * The frame is a 16-bit big-endian length (opcode plus payload), the 4-byte
 * opcode and the payload.
 *
 * @param op  Four-byte opcode; not NUL-terminated.
 * @param p   Payload bytes; may be NULL when n is 0.
 * @param n   Payload length in bytes.
 * @param o   Output buffer for the encoded frame.
 * @param cap Size of o in bytes; must be at least n + 6.
 * @return Encoded frame length (n + 6), or 0 when the frame exceeds the
 *         16-bit length field or does not fit in o.
 */
size_t sb_server_frame(
	const char op[4], const void *p, size_t n, unsigned char *o, size_t cap)
{
	size_t total = n + 4;
	if (total > 65535 || cap < total + 2)
		return 0;
	o[0] = (unsigned char)(total >> 8);
	o[1] = (unsigned char)total;
	memcpy(o + 2, op, 4);
	if (n)
		memcpy(o + 6, p, n);
	return total + 2;
}

/**
 * @brief Performs a strict, bounded structural check of applet catalog JSON.
 *
 * Full signature verification is performed before this function by
 * catalog.c; this routine deliberately accepts no schema-less data. It
 * requires the "applets" and "version" keys, rejects control characters
 * other than CR, LF and tab, and checks that strings are closed and brackets
 * balance. It does not match bracket types.
 *
 * @param j JSON text; must be NUL-terminated because strstr() scans it.
 * @param n Length of j in bytes; 1 to SB_MAX_HTTP_BODY.
 * @return 1 when the catalog passes the check, 0 otherwise.
 */
int sb_catalog_valid(const char *j, size_t n)
{
	size_t i;
	int depth = 0, string = 0, esc = 0;
	if (!j || !n || n > SB_MAX_HTTP_BODY || !strstr(j, "\"applets\"") ||
	    !strstr(j, "\"version\""))
		return 0;
	for (i = 0; i < n; ++i) {
		unsigned char c = (unsigned char)j[i];
		if (c < 0x20 && c != '\r' && c != '\n' && c != '\t')
			return 0;
		if (string) {
			if (esc)
				esc = 0;
			else if (c == '\\')
				esc = 1;
			else if (c == '"')
				string = 0;
		} else if (c == '"')
			string = 1;
		else if (c == '{' || c == '[')
			++depth;
		else if ((c == '}' || c == ']') && --depth < 0)
			return 0;
	}
	return !string && depth == 0;
}
