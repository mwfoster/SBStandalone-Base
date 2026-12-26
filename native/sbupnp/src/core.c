/* sbupnp core: URL policy for LAN media servers, bounded XML parsing, device
 * description and DIDL-Lite decoding, search criteria and the server
 * registry. Pure helpers shared by the daemon and the host tests. */
#define _POSIX_C_SOURCE 200809L
#include "core.h"
#include <upnp.h>
#include <upnptools.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ifaddrs.h>
extern int __real_ixmlParseBufferEx(const char *, IXML_Document **);

/**
 * @brief Copies a string only if it fits completely.
 *
 * @param out Destination buffer; unchanged when the copy fails.
 * @param n Size of out in bytes, including the terminator.
 * @param s Source string; NULL fails.
 * @return 1 when copied, 0 when s is NULL or too long.
 */
static int copy(char *out, size_t n, const char *s)
{
	if (!s || strlen(s) >= n)
		return 0;
	memcpy(out, s, strlen(s) + 1);
	return 1;
}

/**
 * @brief Validates a UPnP fetch URL and extracts its numeric IPv4 host.
 *
 * Accepts only "http://" URLs shorter than SBUPNP_URL_MAX with printable
 * ASCII and no backslash, fragment or credentials, whose host is a literal
 * private or link-local IPv4 address (10/8, 172.16/12, 192.168/16,
 * 169.254/16). Device management and IPC ports (22, 23, 3483, 8765) are
 * refused, and ports 80, 443 and 9000 are refused when the address belongs
 * to this device (or when the interface list cannot be read).
 *
 * @param url URL to check; NULL fails.
 * @param host Receives the dotted-quad host; may be written even on failure.
 * @return 1 when the URL is acceptable, 0 otherwise.
 */
static int address(const char *url, char host[16])
{
	const char *p;
	size_t n;
	struct in_addr a;
	unsigned long port = 80;
	if (!url || strlen(url) >= SBUPNP_URL_MAX || strncmp(url, "http://", 7))
		return 0;
	for (p = url; *p; p++)
		if ((unsigned char)*p <= 32 || (unsigned char)*p >= 127 ||
		    *p == '\\' || *p == '#' || *p == '@')
			return 0;
	p = url + 7;
	n = strcspn(p, ":/");
	if (!n || n > 15)
		return 0;
	memcpy(host, p, n);
	host[n] = 0;
	if (inet_pton(AF_INET, host, &a) != 1)
		return 0;
	uint32_t ip = ntohl(a.s_addr);
	if (!((ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8 ||
	      (ip >> 16) == 0xa9fe))
		return 0;
	p += n;
	if (*p == ':') {
		char *end;
		p++;
		if (!isdigit((unsigned char)*p))
			return 0;
		errno = 0;
		port = strtoul(p, &end, 10);
		if (errno || end == p || port < 1 || port > 65535)
			return 0;
		p = end;
	}
	if (*p && *p != '/')
		return 0;
	/* Known device management/IPC ports are never UPnP fetch destinations.
	 */
	if (port == 22 || port == 23 || port == 3483 || port == 8765)
		return 0;
	if (port == 80 || port == 443 || port == 9000) {
		struct ifaddrs *interfaces = NULL;
		int own = 1;
		if (!getifaddrs(&interfaces)) {
			own = 0;
			for (struct ifaddrs *v = interfaces; v; v = v->ifa_next)
				if (v->ifa_addr &&
				    v->ifa_addr->sa_family == AF_INET &&
				    ((struct sockaddr_in *)v->ifa_addr)
						    ->sin_addr.s_addr ==
					    a.s_addr)
					own = 1;
			freeifaddrs(interfaces);
		}
		if (own)
			return 0;
	}
	return 1;
}

/**
 * @brief Checks a URL against the UPnP fetch policy and an optional origin.
 *
 * Numeric IPv4 HTTP only, as enforced by address(): no DNS, credentials,
 * fragments, loopback, public addresses or proxies.
 *
 * @param url URL to check.
 * @param origin URL whose host url must share, or NULL to skip that check.
 * @return 1 when url is acceptable (and on the origin's host), 0 otherwise.
 */
int sbupnp_url(const char *url, const char *origin)
{
	char a[16], b[16];
	return address(url, a) &&
	       (!origin || (address(origin, b) && !strcmp(a, b)));
}

/**
 * @brief Resolves a URL reference against a base and applies the URL policy.
 *
 * Uses libupnp's UpnpResolveURL2(); the result must pass sbupnp_url() with
 * base as origin, so references cannot point to another host.
 *
 * @param base Absolute base URL.
 * @param rel Reference to resolve (relative or absolute).
 * @param out Receives the resolved URL; may be written even on failure.
 * @param cap Size of out in bytes.
 * @return 1 on success, 0 when resolution fails, the result does not fit or
 *         it violates the policy.
 */
int sbupnp_resolve(const char *base, const char *rel, char *out, size_t cap)
{
	char *resolved = NULL;
	if (!base || !rel ||
	    UpnpResolveURL2(base, rel, &resolved) != UPNP_E_SUCCESS)
		return 0;
	int ok = copy(out, cap, resolved) && sbupnp_url(out, base);
	free(resolved);
	return ok;
}

/**
 * @brief Checks that a byte string is valid UTF-8 without control characters.
 *
 * Rejects overlong forms, surrogates, code points above U+10FFFF, U+FFFE and
 * U+FFFF, and C0 controls other than tab, LF and CR.
 *
 * @param s Bytes to check.
 * @param n Number of bytes in s.
 * @return 1 when valid, 0 otherwise.
 */
static int utf8(const unsigned char *s, size_t n)
{
	for (size_t i = 0; i < n;) {
		unsigned c = s[i++], v, need, min;
		if (c < 128) {
			if (c < 32 && c != 9 && c != 10 && c != 13)
				return 0;
			continue;
		}
		if (c >= 194 && c <= 223) {
			v = c & 31;
			need = 1;
			min = 128;
		} else if (c >= 224 && c <= 239) {
			v = c & 15;
			need = 2;
			min = 2048;
		} else if (c >= 240 && c <= 244) {
			v = c & 7;
			need = 3;
			min = 65536;
		} else
			return 0;
		if (i + need > n)
			return 0;
		while (need--) {
			c = s[i++];
			if ((c & 192) != 128)
				return 0;
			v = (v << 6) | (c & 63);
		}
		if (v < min || v > 0x10ffff || (v >= 0xd800 && v <= 0xdfff) ||
		    v == 0xfffe || v == 0xffff)
			return 0;
	}
	return 1;
}

/**
 * @brief Parses untrusted XML into an ixml document after bounded prechecks.
 *
 * Rejects input that is empty, larger than SBUPNP_XML_MAX, contains NUL or
 * is not valid UTF-8. Before entering the recursive DOM parser, it scans the
 * markup (skipping quoted attribute values, comments, CDATA and processing
 * instructions, so embedded markup cannot alter the depth) and rejects
 * declarations such as DOCTYPE, unbalanced tags, more than 8192 elements or
 * nesting deeper than 32. Parsing calls the real ixmlParseBufferEx, which
 * the build otherwise wraps (see sdk_guard.c).
 *
 * @param s XML text; need not be NUL-terminated.
 * @param n Number of bytes in s.
 * @return New document to free with ixmlDocument_free(), or NULL when the
 *         input is rejected or memory runs out.
 */
IXML_Document *sbupnp_xml(const char *s, size_t n)
{
	if (!s || !n || n > SBUPNP_XML_MAX || memchr(s, 0, n) ||
	    !utf8((const unsigned char *)s, n))
		return NULL;
	char *buf = malloc(n + 1);
	if (!buf)
		return NULL;
	memcpy(buf, s, n);
	buf[n] = 0;
	unsigned depth = 0, nodes = 0;
	int valid = 1;
	for (char *p = buf; *p && valid; p++) {
		if (*p != '<')
			continue;
		if (!strncmp(p, "<!--", 4)) {
			char *q = strstr(p + 4, "-->");
			if (!q) {
				valid = 0;
				break;
			}
			p = q + 2;
			continue;
		}
		if (!strncmp(p, "<![CDATA[", 9)) {
			char *q = strstr(p + 9, "]]>");
			if (!q) {
				valid = 0;
				break;
			}
			p = q + 2;
			continue;
		}
		if (p[1] == '!') {
			valid = 0;
			break;
		}
		if (p[1] == '?') {
			char *q = strstr(p + 2, "?>");
			if (!q) {
				valid = 0;
				break;
			}
			p = q + 1;
			continue;
		}
		char *q = p + 1;
		int quote = 0;
		for (; *q; q++) {
			if (quote) {
				if (*q == quote)
					quote = 0;
			} else if (*q == '\'' || *q == '"')
				quote = *q;
			else if (*q == '>')
				break;
		}
		if (!*q) {
			valid = 0;
			break;
		}
		if (p[1] == '/') {
			if (!depth) {
				valid = 0;
				break;
			}
			depth--;
		} else {
			if (++nodes > 8192) {
				valid = 0;
				break;
			}
			if (q[-1] != '/')
				depth++;
			if (depth > 32) {
				valid = 0;
				break;
			}
		}
		p = q;
	}
	IXML_Document *doc = NULL;
	if (valid && !depth &&
	    __real_ixmlParseBufferEx(buf, &doc) != IXML_SUCCESS)
		doc = NULL;
	free(buf);
	return doc;
}

/**
 * @brief Returns a node name without its namespace prefix.
 *
 * @param n XML node.
 * @return Pointer into the node's name after the last ':', or "" when the
 *         node has no name; never NULL.
 */
static const char *local(IXML_Node *n)
{
	const char *s = ixmlNode_getNodeName(n),
		   *p = s ? strrchr(s, ':') : NULL;
	return p ? p + 1 : s ? s : "";
}

/**
 * @brief Finds the first child element with a given local name.
 *
 * Namespace prefixes are ignored.
 *
 * @param n Parent node (an element or a document).
 * @param name Local element name to match exactly.
 * @return The child element, or NULL when none matches.
 */
IXML_Node *sbupnp_child(IXML_Node *n, const char *name)
{
	for (IXML_Node *p = ixmlNode_getFirstChild(n); p;
	     p = ixmlNode_getNextSibling(p))
		if (ixmlNode_getNodeType(p) == eELEMENT_NODE &&
		    !strcmp(local(p), name))
			return p;
	return NULL;
}

/**
 * @brief Returns the text content of an element's first child.
 *
 * Only a text or CDATA first child is used; mixed content is not joined.
 *
 * @param n Element, or NULL.
 * @return Text owned by the document, or "" when n is NULL or has no text
 *         first child; never NULL.
 */
const char *sbupnp_text(IXML_Node *n)
{
	if (!n)
		return "";
	IXML_Node *p = ixmlNode_getFirstChild(n);
	if (!p)
		return "";
	unsigned t = ixmlNode_getNodeType(p);
	return (t == eTEXT_NODE || t == eCDATA_SECTION_NODE)
		       ? ixmlNode_getNodeValue(p)
		       : "";
}

/**
 * @brief Returns the text of a named child element.
 *
 * @param n Parent element.
 * @param s Local name of the child.
 * @return Text owned by the document, or "" when absent; never NULL.
 */
static const char *field(IXML_Node *n, const char *s)
{
	return sbupnp_text(sbupnp_child(n, s));
}

/**
 * @brief Returns an attribute value of an element.
 *
 * @param n Element node.
 * @param s Attribute name.
 * @return Value owned by the document, or "" when absent; never NULL.
 */
static const char *attr(IXML_Node *n, const char *s)
{
	const char *v = ixmlElement_getAttribute((IXML_Element *)n, s);
	return v ? v : "";
}

/**
 * @brief Checks that a URN is prefix followed by a version number 1-100.
 *
 * @param s URN to check.
 * @param prefix Expected prefix, e.g. a device or service type ending in ':'.
 * @return 1 when s matches with a decimal version 1-100 without leading
 *         zero, 0 otherwise.
 */
static int version(const char *s, const char *prefix)
{
	size_t n = strlen(prefix);
	if (strncmp(s, prefix, n))
		return 0;
	s += n;
	if (!*s || *s == '0')
		return 0;
	unsigned v = 0;
	for (; *s; s++) {
		if (*s < '0' || *s > '9' || v > 100)
			return 0;
		v = v * 10 + (unsigned)(*s - '0');
	}
	return v > 0 && v <= 100;
}

/**
 * @brief Searches a description tree depth-first for the device with a UDN.
 *
 * Embedded devices are found too.
 *
 * @param n Node to start at.
 * @param udn Unique device name to look for.
 * @return The matching device element, or NULL.
 */
static IXML_Node *device(IXML_Node *n, const char *udn)
{
	if (!strcmp(local(n), "device") && !strcmp(field(n, "UDN"), udn))
		return n;
	for (IXML_Node *p = ixmlNode_getFirstChild(n); p;
	     p = ixmlNode_getNextSibling(p)) {
		IXML_Node *r = device(p, udn);
		if (r)
			return r;
	}
	return NULL;
}

/**
 * @brief Extracts a MediaServer's ContentDirectory service from a description.
 *
 * The device with the given UDN must be a MediaServer (version 1-100) and
 * offer a ContentDirectory service with a control URL. URLBase, when given,
 * must be on the same host as location. The control and event URLs are
 * resolved and checked against the URL policy.
 *
 * @param xml Description document text.
 * @param len Number of bytes in xml.
 * @param location URL the description was fetched from.
 * @param udn UDN announced by SSDP; must be non-empty.
 * @param out Receives the server entry on success; expires and generation
 *            are zero.
 * @return 1 on success, 0 when the description is invalid or unsuitable.
 */
int sbupnp_description(const char *xml,
		       size_t len,
		       const char *location,
		       const char *udn,
		       sbupnp_server *out)
{
	if (!sbupnp_url(location, NULL) || !udn || !*udn)
		return 0;
	IXML_Document *doc = sbupnp_xml(xml, len);
	if (!doc)
		return 0;
	sbupnp_server s = {0};
	int ok = 0;
	IXML_Node *root = sbupnp_child((IXML_Node *)doc, "root"),
		  *d = device((IXML_Node *)doc, udn);
	if (!root || !d ||
	    !version(field(d, "deviceType"),
		     "urn:schemas-upnp-org:device:MediaServer:"))
		goto done;
	const char *base = field(root, "URLBase");
	if (!*base)
		base = location;
	if (!sbupnp_url(base, location))
		goto done;
	if (!copy(s.udn, sizeof s.udn, udn) ||
	    !copy(s.name, sizeof s.name, field(d, "friendlyName")) ||
	    !copy(s.type, sizeof s.type, field(d, "deviceType")) ||
	    !copy(s.location, sizeof s.location, location))
		goto done;
	IXML_Node *list = sbupnp_child(d, "serviceList");
	if (!list)
		goto done;
	for (IXML_Node *p = ixmlNode_getFirstChild(list); p;
	     p = ixmlNode_getNextSibling(p)) {
		if (strcmp(local(p), "service") ||
		    !version(field(p, "serviceType"),
			     "urn:schemas-upnp-org:service:ContentDirectory:"))
			continue;
		if (!copy(s.service,
			  sizeof s.service,
			  field(p, "serviceType")) ||
		    !*field(p, "controlURL") ||
		    !sbupnp_resolve(base,
				    field(p, "controlURL"),
				    s.control,
				    sizeof s.control))
			goto done;
		const char *event = field(p, "eventSubURL");
		if (*event &&
		    !sbupnp_resolve(base, event, s.event, sizeof s.event))
			goto done;
		ok = 1;
		*out = s;
		break;
	}
done:
	ixmlDocument_free(doc);
	return ok;
}

/**
 * @brief Parses an unsigned decimal string.
 *
 * @param s Text to parse, or NULL.
 * @return The value, or 0 for NULL, empty, non-digit or overflowing input.
 */
static uint64_t number(const char *s)
{
	uint64_t n = 0;
	if (!s || !*s)
		return 0;
	for (; *s; s++) {
		if (*s < '0' || *s > '9' ||
		    n > (UINT64_MAX - (unsigned)(*s - '0')) / 10)
			return 0;
		n = n * 10 + (unsigned)(*s - '0');
	}
	return n;
}

/**
 * @brief Parses a DIDL-Lite "H:MM:SS[.fff]" duration.
 *
 * Hours may have up to five digits (at most 10000); minutes and seconds must
 * be at most 59. Fractions beyond milliseconds are ignored.
 *
 * @param s Duration text.
 * @return Duration in milliseconds, or 0 when malformed.
 */
static uint64_t duration(const char *s)
{
	unsigned parts[3] = {0}, ms = 0;
	for (unsigned i = 0; i < 3; i++) {
		unsigned digits = 0;
		while (isdigit((unsigned char)*s)) {
			if (++digits > 5)
				return 0;
			parts[i] = parts[i] * 10 + (unsigned)(*s++ - '0');
		}
		if (!digits || (i == 0 ? parts[i] > 10000 : parts[i] > 59))
			return 0;
		if (i < 2 && *s++ != ':')
			return 0;
	}
	if (*s == '.') {
		s++;
		unsigned scale = 100;
		if (!isdigit((unsigned char)*s))
			return 0;
		while (isdigit((unsigned char)*s)) {
			if (scale) {
				ms += (unsigned)(*s - '0') * scale;
				scale /= 10;
			}
			s++;
		}
	}
	if (*s)
		return 0;
	return ((uint64_t)parts[0] * 3600 + parts[1] * 60 + parts[2]) * 1000 +
	       ms;
}

/**
 * @brief Decodes a DIDL-Lite Browse/Search result into item records.
 *
 * Each container and item needs an id and parent id. Text fields are copied
 * when they fit (creator is used when artist is absent) and artwork is
 * resolved against origin. An audio item becomes playable with the first
 * http-get MP3 resource (audio/mpeg or audio/mp3) whose URL passes the
 * policy; its duration, size, bitrate, sample rate and channels are kept.
 *
 * @param xml DIDL-Lite text.
 * @param len Number of bytes in xml.
 * @param origin Control URL of the server; resource URLs must share its host.
 * @param items Array that receives the entries.
 * @param cap Capacity of items, 1 to SBUPNP_PAGE_MAX.
 * @param count Receives the number of entries; 0 on failure.
 * @return 1 on success, 0 on invalid input, a missing id or more than cap
 *         entries.
 */
int sbupnp_didl(const char *xml,
		size_t len,
		const char *origin,
		sbupnp_item *items,
		unsigned cap,
		unsigned *count)
{
	if (!items || !count || !cap || cap > SBUPNP_PAGE_MAX ||
	    !sbupnp_url(origin, NULL))
		return 0;
	*count = 0;
	IXML_Document *doc = sbupnp_xml(xml, len);
	if (!doc)
		return 0;
	IXML_Node *root = sbupnp_child((IXML_Node *)doc, "DIDL-Lite");
	int ok = 0;
	if (!root)
		goto done;
	for (IXML_Node *p = ixmlNode_getFirstChild(root); p;
	     p = ixmlNode_getNextSibling(p)) {
		if (strcmp(local(p), "container") && strcmp(local(p), "item"))
			continue;
		if (*count >= cap)
			goto done;
		sbupnp_item *v = &items[(*count)++];
		memset(v, 0, sizeof *v);
		v->container = !strcmp(local(p), "container");
		v->searchable = !strcmp(attr(p, "searchable"), "1") ||
				!strcmp(attr(p, "searchable"), "true");
		if (!*attr(p, "id") ||
		    !copy(v->id, sizeof v->id, attr(p, "id")) ||
		    !copy(v->parent, sizeof v->parent, attr(p, "parentID")))
			goto done;
		copy(v->title, sizeof v->title, field(p, "title"));
		copy(v->artist, sizeof v->artist, field(p, "artist"));
		if (!*v->artist)
			copy(v->artist, sizeof v->artist, field(p, "creator"));
		copy(v->album, sizeof v->album, field(p, "album"));
		copy(v->genre, sizeof v->genre, field(p, "genre"));
		copy(v->class_name, sizeof v->class_name, field(p, "class"));
		v->track = (unsigned)number(field(p, "originalTrackNumber"));
		const char *art = field(p, "albumArtURI");
		if (*art)
			sbupnp_resolve(
				origin, art, v->artwork, sizeof v->artwork);
		if (v->container ||
		    strncmp(v->class_name, "object.item.audioItem", 21) ||
		    (v->class_name[21] && v->class_name[21] != '.'))
			continue;
		for (IXML_Node *r = ixmlNode_getFirstChild(p); r;
		     r = ixmlNode_getNextSibling(r)) {
			if (strcmp(local(r), "res"))
				continue;
			const char *proto = attr(r, "protocolInfo"), *mime;
			if (strncmp(proto, "http-get:", 9))
				continue;
			mime = strchr(proto + 9, ':');
			if (!mime)
				continue;
			mime++;
			if (strncmp(mime, "audio/mpeg:", 11) &&
			    strncmp(mime, "audio/mp3:", 10))
				continue;
			if (!sbupnp_resolve(origin,
					    sbupnp_text(r),
					    v->uri,
					    sizeof v->uri) ||
			    !copy(v->protocol, sizeof v->protocol, proto))
				continue;
			v->duration_ms = duration(attr(r, "duration"));
			v->size = number(attr(r, "size"));
			v->bitrate = (unsigned)number(attr(r, "bitrate"));
			v->rate = (unsigned)number(attr(r, "sampleFrequency"));
			v->channels =
				(unsigned)number(attr(r, "nrAudioChannels"));
			v->playable = 1;
			break;
		}
	}
	ok = 1;
done:
	ixmlDocument_free(doc);
	if (!ok)
		*count = 0;
	return ok;
}

/**
 * @brief Tells whether a SearchCapabilities list allows a property.
 *
 * @param caps Comma-separated capability list; "*" allows everything.
 * @param field_name Property name, e.g. "dc:title".
 * @return 1 when allowed, 0 otherwise or when an argument is NULL or empty.
 */
int sbupnp_capability(const char *caps, const char *field_name)
{
	if (!caps || !field_name || !*field_name)
		return 0;
	for (const char *p = caps; *p;) {
		const char *e = strchr(p, ',');
		if (!e)
			e = p + strlen(p);
		while (p < e && isspace((unsigned char)*p))
			p++;
		const char *end = e;
		while (end > p && isspace((unsigned char)end[-1]))
			end--;
		if ((end - p == 1 && *p == '*') ||
		    ((size_t)(end - p) == strlen(field_name) &&
		     !strncmp(p, field_name, (size_t)(end - p))))
			return 1;
		p = *e ? e + 1 : e;
	}
	return 0;
}

/**
 * @brief Builds a ContentDirectory "contains" search criterion.
 *
 * Only dc:title, upnp:artist, upnp:album and upnp:genre are allowed, and only
 * when the server's capabilities list them. The text must be 1-256 bytes of
 * valid UTF-8; quotes and backslashes are escaped.
 *
 * @param caps Server SearchCapabilities.
 * @param f Property to search.
 * @param text Search text.
 * @param out Receives the NUL-terminated criterion.
 * @param cap Size of out in bytes.
 * @return 1 on success, 0 when the search is not allowed or does not fit.
 */
int sbupnp_search(const char *caps,
		  const char *f,
		  const char *text,
		  char *out,
		  size_t cap)
{
	static const char *allowed[] = {
		"dc:title", "upnp:artist", "upnp:album", "upnp:genre"};
	int found = 0;
	if (!f || !text || !*text || strlen(text) > 256 ||
	    !utf8((const unsigned char *)text, strlen(text)))
		return 0;
	for (unsigned i = 0; i < 4; i++)
		if (!strcmp(f, allowed[i]))
			found = 1;
	if (!found || !sbupnp_capability(caps, f))
		return 0;
	int n = snprintf(out, cap, "%s contains \"", f);
	if (n < 0 || (size_t)n >= cap)
		return 0;
	size_t used = (size_t)n;
	for (const char *p = text; *p; p++) {
		if ((unsigned char)*p < 32)
			return 0;
		if (*p == '"' || *p == '\\') {
			if (used + 1 >= cap)
				return 0;
			out[used++] = '\\';
		}
		if (used + 1 >= cap)
			return 0;
		out[used++] = *p;
	}
	if (used + 2 > cap)
		return 0;
	out[used++] = '"';
	out[used] = 0;
	return 1;
}

/**
 * @brief Removes registry entries whose lifetime has ended.
 *
 * Each removal increments the registry revision.
 *
 * @param r Registry to update.
 * @param now Current time in milliseconds.
 */
void sbupnp_registry_expire(sbupnp_registry *r, uint64_t now)
{
	for (unsigned i = 0; i < SBUPNP_SERVERS_MAX; i++)
		if (*r->servers[i].udn && r->servers[i].expires <= now) {
			memset(&r->servers[i], 0, sizeof r->servers[i]);
			r->revision++;
		}
}

/**
 * @brief Removes the registry entry with a given UDN, if present.
 *
 * Each removal increments the registry revision; an empty UDN is ignored.
 *
 * @param r Registry to update.
 * @param udn UDN of the server to remove.
 */
void sbupnp_registry_remove(sbupnp_registry *r, const char *udn)
{
	for (unsigned i = 0; i < SBUPNP_SERVERS_MAX; i++)
		if (!strcmp(r->servers[i].udn, udn) && *udn) {
			memset(&r->servers[i], 0, sizeof r->servers[i]);
			r->revision++;
		}
}

/**
 * @brief Adds or refreshes a server in the registry.
 *
 * Expired entries are removed first. An existing entry with the same UDN is
 * replaced; otherwise a free slot is used. The entry gets a new generation
 * (the incremented registry revision) when it is new or its control URL,
 * location or name changed; a plain refresh keeps the generation.
 *
 * @param r Registry to update.
 * @param s Server to store; its UDN must be non-empty.
 * @param now Current time in milliseconds.
 * @param ttl Lifetime in seconds, 1 to 86400.
 * @return 1 when stored, 0 on invalid arguments or when the registry is full.
 */
int sbupnp_registry_put(sbupnp_registry *r,
			const sbupnp_server *s,
			uint64_t now,
			unsigned ttl)
{
	if (!*s->udn || !ttl || ttl > 86400 ||
	    UINT64_MAX - now < (uint64_t)ttl * 1000)
		return 0;
	sbupnp_registry_expire(r, now);
	unsigned slot = SBUPNP_SERVERS_MAX;
	for (unsigned i = 0; i < SBUPNP_SERVERS_MAX; i++)
		if (!strcmp(r->servers[i].udn, s->udn)) {
			slot = i;
			break;
		}
	if (slot == SBUPNP_SERVERS_MAX)
		for (unsigned i = 0; i < SBUPNP_SERVERS_MAX; i++)
			if (!*r->servers[i].udn) {
				slot = i;
				break;
			}
	if (slot == SBUPNP_SERVERS_MAX)
		return 0;
	sbupnp_server *old = &r->servers[slot];
	uint64_t gen = old->generation;
	if (!*old->udn || strcmp(old->control, s->control) ||
	    strcmp(old->location, s->location) || strcmp(old->name, s->name))
		gen = ++r->revision;
	*old = *s;
	old->generation = gen;
	old->expires = now + (uint64_t)ttl * 1000;
	return 1;
}
