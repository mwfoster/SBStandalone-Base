/*
 * Generic SVG artwork endpoint for Jive applets and paired browsers.
 * A bounded short-lived worker uses Mongoose for HTTP, the running sbproxy for
 * HTTPS, and the separate svgpngrenderer executable for local-file conversion.
 * The management server event loop only accepts jobs and delivers their
 * results.
 */
#define _POSIX_C_SOURCE 200809L
#include "image_render.h"
#include "settings.h"
#include "../../common/http_trace.h"
#include "auth.h"
#include "remote.h"
#include "../../common/public_address.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SVG_LIMIT (1024u * 1024u)
#define IMAGE_LIMIT (8u * 1024u * 1024u)
#define PNG_LIMIT (2u * 1024u * 1024u)
#define URL_LIMIT 4096
#define WAITER_LIMIT 2

typedef struct {
	char normalized[URL_LIMIT], host[254], path[URL_LIMIT];
	unsigned port;
	int https;
} ImageUrl;

/* Set only in a forked firmware preparer, never in the web event loop. */
static int firmware_fetch;

typedef struct {
	unsigned status, size, fallback_failed;
} Result;

static struct {
	char key[65];
	uint64_t until;
} fallback_backoff[16];

static unsigned fallback_backoff_next;

static struct {
	pid_t pid;
	int pipe;
	unsigned long clients[WAITER_LIMIT];
	unsigned clients_count;
	int head[WAITER_LIMIT];
	char key[65], directory[128];
	char trace_parent[80];
	unsigned char *data;
	size_t received;
	uint64_t deadline;
	size_t input_limit;
	int fallback_suppressed;
} job;

/**
 * @brief Compares a Mongoose string with a C string for exact, case-sensitive
 * equality.
 *
 * @param s Length-delimited string; need not be NUL-terminated.
 * @param text NUL-terminated string to compare against.
 * @return 1 when both have the same length and bytes, otherwise 0.
 */
static int equal(struct mg_str s, const char *text)
{
	return s.len == strlen(text) && !memcmp(s.buf, text, s.len);
}

/**
 * @brief Parses a decimal Content-Length style header value.
 *
 * Accepts digits only (no sign, spaces or suffix) and stops before the value
 * can grow far beyond IMAGE_LIMIT, so overflow is impossible.
 *
 * @param value Raw header value.
 * @return The parsed size, or (size_t)-1 when the value is empty, contains a
 *         non-digit or exceeds roughly IMAGE_LIMIT.
 */
static size_t header_size(struct mg_str value)
{
	size_t result = 0;
	if (!value.len)
		return (size_t)-1;
	for (size_t i = 0; i < value.len; i++) {
		if (value.buf[i] < '0' || value.buf[i] > '9' ||
		    result > IMAGE_LIMIT)
			return (size_t)-1;
		result = result * 10 + (size_t)(value.buf[i] - '0');
	}
	return result;
}

/**
 * @brief Sends a generic JSON error reply for an image request and drains the
 * connection.
 *
 * The message depends only on the status code and never contains URLs,
 * credentials, input data or local paths.
 *
 * @param c Connection that receives the reply.
 * @param code HTTP status code; unknown codes use the "download failed" text.
 */
static void image_error(struct mg_connection *c, unsigned code)
{
	const char *message =
		code == 400   ? "Invalid image request"
		: code == 401 ? "Browser pairing required"
		: code == 403 ? "Image access or destination rejected"
		: code == 405 ? "Method not allowed"
		: code == 413 ? "Image exceeds input limit"
		: code == 415 ? "Malformed or unsupported image"
		: code == 503 ? "Image resource limit or renderer unavailable"
		: code == 504 ? "Image operation timed out"
			      : "Image download failed";
	mg_http_reply(
		c,
		(int)code,
		"Content-Type: application/json\r\nCache-Control: no-store\r\n"
		"X-Content-Type-Options: nosniff\r\nReferrer-Policy: "
		"no-referrer\r\nConnection: close\r\n",
		"{\"error\":\"%s\"}",
		message);
	c->is_draining = 1;
}

/**
 * @brief Parses and normalizes a strict, credential-free HTTP(S) URL.
 *
 * Rejects control characters, spaces, non-ASCII, backslashes and fragments; the
 * host may contain only letters, digits, '-' and '.', is lowercased, and cannot
 * start or end with a dot. User info is impossible because '@' is not a host
 * character. An explicit port is allowed only when it is the scheme's default.
 * An empty path becomes "/" and a bare query gets a "/" prefix.
 *
 * @param text NUL-terminated URL; may be NULL.
 * @param u Receives the scheme, host, port, path and normalized URL; zeroed
 *          first.
 * @return 1 when the URL is acceptable, otherwise 0.
 */
static int parse_url(const char *text, ImageUrl *u)
{
	const char *p, *end, *tail, *colon;
	size_t n;
	memset(u, 0, sizeof *u);
	if (!text || strlen(text) >= URL_LIMIT)
		return 0;
	for (p = text; *p; p++)
		if ((unsigned char)*p <= 32 || (unsigned char)*p >= 127 ||
		    *p == '\\' || *p == '#')
			return 0;
	if (!strncasecmp(text, "https://", 8)) {
		u->https = 1;
		p = text + 8;
	} else if (!strncasecmp(text, "http://", 7))
		p = text + 7;
	else
		return 0;
	end = p + strcspn(p, "/?");
	colon = memchr(p, ':', (size_t)(end - p));
	n = (size_t)((colon ? colon : end) - p);
	if (!n || n >= sizeof u->host)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)p[i];
		if (!isalnum(c) && c != '-' && c != '.')
			return 0;
		u->host[i] = (char)tolower(c);
	}
	if (u->host[0] == '.' || u->host[n - 1] == '.')
		return 0;
	u->port = u->https ? 443 : 80;
	if (colon &&
	    ((size_t)(end - colon - 1) != (u->https ? 3u : 2u) ||
	     memcmp(colon + 1, u->https ? "443" : "80", u->https ? 3 : 2)))
		return 0;
	tail = *end ? end : "/";
	if (snprintf(u->path,
		     sizeof u->path,
		     "%s%s",
		     *tail == '?' ? "/" : "",
		     tail) >= (int)sizeof u->path)
		return 0;
	if (snprintf(u->normalized,
		     sizeof u->normalized,
		     "%s://%s%s",
		     u->https ? "https" : "http",
		     u->host,
		     u->path) >= (int)sizeof u->normalized)
		return 0;
	return 1;
}

/**
 * @brief Resolves a URL host to a public IPv4 address for connection pinning.
 *
 * Fails when any resolved address is not public, so a host cannot mix public
 * and private records. Blocks during DNS, so it must only run in a worker. Test
 * builds map image.test and fallback.test to SB_IMAGE_TEST_IP.
 *
 * @param u Parsed URL whose host is resolved.
 * @param ip Receives the first public address in dotted-quad form.
 * @return 1 when every address is public and one was formatted, otherwise 0.
 */
static int resolve_public(const ImageUrl *u, char ip[INET_ADDRSTRLEN])
{
	struct addrinfo hints = {0}, *addresses = NULL;
	int ok = 0;
#ifdef SB_IMAGE_TESTING
	/* Test-only origin mapping is absent from release binaries. */
	if ((!strcmp(u->host, "image.test") ||
	     !strcmp(u->host, "fallback.test")) &&
	    getenv("SB_IMAGE_TEST_IP")) {
		snprintf(ip, INET_ADDRSTRLEN, "%s", getenv("SB_IMAGE_TEST_IP"));
		return 1;
	}
#endif
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_STREAM;
	if (getaddrinfo(u->host, NULL, &hints, &addresses))
		return 0;
	for (struct addrinfo *a = addresses; a; a = a->ai_next) {
		struct in_addr address =
			((struct sockaddr_in *)a->ai_addr)->sin_addr;
		if (!sb_public_ipv4((unsigned char *)&address)) {
			ok = 0;
			break;
		}
		if (!ok && inet_ntop(AF_INET, &address, ip, INET_ADDRSTRLEN))
			ok = 1;
	}
	freeaddrinfo(addresses);
	return ok;
}

typedef struct {
	char *body;
	size_t size;
	unsigned status;
	int upstream_status;
	int done, capability;
	char location[URL_LIMIT];
	FILE *stream;
	size_t remaining, chunk_remaining;
	int detached, chunked, chunk_end;
	size_t limit;
	mg_sha1_ctx firmware_sha1;
	mg_sha256_ctx firmware_sha256;
	unsigned char digest1[20], digest256[32];
	sb_http_trace trace;
} Fetch;

/**
 * @brief Writes the received HTTP entity body to the job file as it arrives.
 *
 * Supports Content-Length, chunked and connection-close framing and keeps only
 * the network window in memory. Enforces f->limit on the total size, updates
 * the firmware SHA-1/SHA-256 contexts when firmware_fetch is set, and closes
 * the connection when the body is complete. Sets f->status to 413 when the body
 * is too large, 502 for malformed chunk framing and 503 when the file write
 * fails.
 *
 * @param c Detached client connection whose receive buffer is consumed.
 * @param f Fetch state holding the output stream and framing counters.
 */
static void stream_body(struct mg_connection *c, Fetch *f)
{
	while (c->recv.len && !f->done) {
		if (f->chunked && !f->chunk_remaining) {
			if (f->chunk_end) {
				if (c->recv.len < 2)
					return;
				if (memcmp(c->recv.buf, "\r\n", 2))
					goto invalid;
				mg_iobuf_del(&c->recv, 0, 2);
				f->chunk_end = 0;
			}
			size_t i = 0, value = 0, digits = 0;
			while (i + 1 < c->recv.len &&
			       !(c->recv.buf[i] == '\r' &&
				 c->recv.buf[i + 1] == '\n'))
				i++;
			if (i + 1 >= c->recv.len) {
				if (c->recv.len > 128)
					goto invalid;
				return;
			}
			if (i > 128)
				goto invalid;
			for (size_t j = 0; j < i && c->recv.buf[j] != ';';
			     j++) {
				unsigned char ch = c->recv.buf[j];
				unsigned d =
					ch >= '0' && ch <= '9'	 ? ch - '0'
					: ch >= 'a' && ch <= 'f' ? ch - 'a' + 10
					: ch >= 'A' && ch <= 'F' ? ch - 'A' + 10
								 : 16;
				if (d > 15)
					goto invalid;
				if (value > f->limit / 16)
					goto too_large;
				value = value * 16 + d;
				digits++;
			}
			if (!digits)
				goto invalid;
			mg_iobuf_del(&c->recv, 0, i + 2);
			if (!value) {
				f->done = 1;
				c->is_closing = 1;
				return;
			}
			if (value > f->limit - f->size)
				goto too_large;
			f->chunk_remaining = value;
		}
		size_t count = c->recv.len;
		if (f->chunked && count > f->chunk_remaining)
			count = f->chunk_remaining;
		if (!f->chunked && count > f->remaining)
			count = f->remaining;
		if (count > f->limit - f->size)
			goto too_large;
		if (count &&
		    fwrite(c->recv.buf, 1, count, f->stream) != count) {
			f->status = 503;
			goto stop;
		}
		if (firmware_fetch) {
			mg_sha1_update(&f->firmware_sha1, c->recv.buf, count);
			mg_sha256_update(
				&f->firmware_sha256, c->recv.buf, count);
		}
		f->size += count;
		mg_iobuf_del(&c->recv, 0, count);
		if (f->chunked) {
			f->chunk_remaining -= count;
			if (!f->chunk_remaining)
				f->chunk_end = 1;
		} else if (f->remaining != (size_t)-1) {
			f->remaining -= count;
			if (!f->remaining) {
				f->done = 1;
				c->is_closing = 1;
				return;
			}
		}
	}
	return;
too_large:
	f->status = 413;
	goto stop;
invalid:
	f->status = 502;
stop:
	f->done = 1;
	c->is_closing = 1;
}

/**
 * @brief Mongoose event handler for one bounded outgoing HTTP request.
 *
 * Buffered mode (no output file, or a non-200 response) keeps up to SVG_LIMIT
 * bytes of body in memory and records the status, the Location header and
 * whether the X-SB-Public-Fetch: 1 capability header was present. Streaming
 * mode switches to stream_body() after a 200 response's headers. Oversized
 * Content-Length values or receive buffers give 413, unsupported
 * Transfer-Encoding gives 502, and errors or premature closes give 502.
 * Response headers are added to the trace.
 *
 * @param c Client connection; c->fn_data points to the Fetch state.
 * @param event Mongoose event code (MG_EV_*).
 * @param data Event payload; a struct mg_http_message for HTTP events.
 */
static void fetch_event(struct mg_connection *c, int event, void *data)
{
	Fetch *f = c->fn_data;
	if (f->detached) {
		if (event == MG_EV_READ && !f->done)
			stream_body(c, f);
		if ((event == MG_EV_ERROR || event == MG_EV_CLOSE) &&
		    !f->done) {
			if (event == MG_EV_ERROR || f->chunked ||
			    f->remaining != (size_t)-1)
				f->status = 502;
			f->done = 1;
		}
		return;
	}
	if (event == MG_EV_READ &&
	    c->recv.len >
		    (f->stream && f->limit < SVG_LIMIT ? f->limit : SVG_LIMIT) +
			    16384u) {
		f->status = 413;
		f->done = 1;
		c->is_closing = 1;
	} else if (event == MG_EV_HTTP_HDRS) {
		struct mg_http_message *m = data;
		f->upstream_status = mg_http_status(m);
		sb_trace_header(&f->trace, mg_http_status(m), "", 0);
		const char *names[] = {
			"Content-Type", "Content-Length", "Location"};
		for (unsigned i = 0; i < 3; i++) {
			struct mg_str *v = mg_http_get_header(m, names[i]);
			if (v) {
				char line[600];
				int n = snprintf(
					line,
					sizeof line,
					"%s: %.*s",
					names[i],
					(int)(v->len > 512 ? 512 : v->len),
					v->buf);
				sb_trace_header(&f->trace, 0, line, (size_t)n);
			}
		}
		struct mg_str *length = mg_http_get_header(m, "Content-Length");
		if (length &&
		    header_size(*length) > (f->stream ? f->limit : SVG_LIMIT)) {
			f->status = 413;
			f->done = 1;
			c->is_closing = 1;
		}
		if (f->stream && !f->done && mg_http_status(m) == 200) {
			struct mg_str *encoding =
				mg_http_get_header(m, "Transfer-Encoding");
			if (encoding && !equal(*encoding, "chunked")) {
				f->status = 502;
				f->done = 1;
				c->is_closing = 1;
				return;
			}
			f->status = 200;
			f->remaining =
				length ? header_size(*length) : (size_t)-1;
			f->chunked = encoding != NULL;
			f->detached = 1;
			mg_iobuf_del(&c->recv,
				     0,
				     (size_t)(m->body.buf - m->message.buf));
			stream_body(c, f);
			if (!f->chunked && !f->remaining) {
				f->done = 1;
				c->is_closing = 1;
			}
		}
	} else if (event == MG_EV_HTTP_MSG && !f->done) {
		struct mg_http_message *m = data;
		struct mg_str *location = mg_http_get_header(m, "Location");
		struct mg_str *capability =
			mg_http_get_header(m, "X-SB-Public-Fetch");
		f->status = (unsigned)mg_http_status(m);
		f->capability = capability && equal(*capability, "1");
		if (location && location->len < sizeof f->location)
			snprintf(f->location,
				 sizeof f->location,
				 "%.*s",
				 (int)location->len,
				 location->buf);
		if (m->body.len > SVG_LIMIT)
			f->status = 413;
		else if (f->status == 200) {
			f->body = malloc(m->body.len + 1);
			if (!f->body)
				f->status = 503;
			else {
				memcpy(f->body, m->body.buf, m->body.len);
				f->body[m->body.len] = 0;
				f->size = m->body.len;
			}
		}
		f->done = 1;
		c->is_closing = 1;
	} else if (event == MG_EV_ERROR || event == MG_EV_CLOSE) {
		if (!f->done) {
			f->status = 502;
			f->done = 1;
		}
	}
}

/**
 * @brief Performs one plain HTTP GET with a private Mongoose manager and waits
 * for it.
 *
 * TLS is never done here: HTTPS goes through the local proxy. Blocks the
 * calling process until completion or the deadline, so it only runs in a
 * worker. When file is given the body is streamed to it (created with mode
 * 0600, O_NOFOLLOW) up to job.input_limit; otherwise it is kept in f.body.
 * Firmware fetches also compute SHA-1 and SHA-256 of the body.
 *
 * @param address Connection URL, such as "http://203.0.113.1:80" or the proxy.
 * @param host Value sent in the Host header.
 * @param path Request target, including any query.
 * @param public_only Nonzero to send X-SB-Public-Fetch (and, for firmware,
 *                    X-SB-Firmware-Fetch) so the proxy applies its
 *                    public-destination guard.
 * @param deadline Absolute mg_millis() time after which the request is
 *                 abandoned.
 * @param file Output file path, or NULL to buffer the body in memory.
 * @param parent Trace ID of the parent operation; may be NULL.
 * @return The Fetch result. status is the HTTP status, 413 or 502 for response
 *         problems, 503 for local file or connection failures and 504 on
 *         timeout. The caller must free() result.body.
 */
static Fetch fetch_once(const char *address,
			const char *host,
			const char *path,
			int public_only,
			uint64_t deadline,
			const char *file,
			const char *parent)
{
	struct mg_mgr mgr;
	Fetch f = {0};
	if (firmware_fetch) {
		mg_sha1_init(&f.firmware_sha1);
		mg_sha256_init(&f.firmware_sha256);
	}
	if (file) {
		f.limit = job.input_limit;
		int fd = open(
			file, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
		if (fd < 0) {
			f.status = 503;
			return f;
		}
		f.stream = fdopen(fd, "wb");
		if (!f.stream) {
			close(fd);
			f.status = 503;
			return f;
		}
	}
	char trace_url[URL_LIMIT + 300];
	snprintf(trace_url, sizeof trace_url, "http://%s%s", host, path);
	sb_trace_begin(&f.trace, "image-fetch", "GET", trace_url, parent);
	mg_mgr_init(&mgr);
	struct mg_connection *c =
		mg_http_connect(&mgr, address, fetch_event, &f);
	if (!c) {
		f.status = 503;
		f.done = 1;
	} else
		mg_printf(
			c,
			"GET %s HTTP/1.1\r\nHost: %s\r\nAccept: "
			"image/png,image/jpeg,image/svg+xml\r\n"
			"User-Agent: StandaloneBaseSVG/1.0 "
			"(+https://github.com/ssbrandsma/SBStandaloneBase)\r\n"
			"Accept-Encoding: identity\r\n%sConnection: "
			"close\r\nX-SB-Trace-Id: %s\r\n\r\n",
			path,
			host,
			public_only
				? (firmware_fetch
					   ? "X-SB-Public-Fetch: "
					     "1\r\nX-SB-Firmware-Fetch: 1\r\n"
					   : "X-SB-Public-Fetch: 1\r\n")
				: "",
			f.trace.id);
	while (!f.done && mg_millis() < deadline)
		mg_mgr_poll(&mgr, 20);
	if (!f.done) {
		f.status = 504;
		f.done = 1;
	}
	mg_mgr_free(&mgr);
	if (f.stream && fclose(f.stream))
		f.status = 503;
	if (firmware_fetch) {
		mg_sha1_final(f.digest1, &f.firmware_sha1);
		mg_sha256_final(f.digest256, &f.firmware_sha256);
	}
	f.stream = NULL;
	sb_trace_end(&f.trace,
		     (int)f.status,
		     (unsigned long long)f.size,
		     f.status >= 400 ? "image HTTP fetch failed" : NULL);
	return f;
}

/**
 * @brief Downloads a URL with per-hop destination checks and one overall
 * deadline.
 *
 * Follows up to three redirects. Every hop re-resolves the host and requires
 * public addresses. HTTP hops connect to the pinned IP; HTTPS hops go through
 * the local proxy (SB_IMAGE_PROXY_URL or 127.0.0.1:8765) after its /health
 * reply confirms the public-fetch guard. Relative Location values must start
 * with a single "/"; other redirect targets must pass parse_url().
 *
 * @param u Parsed source URL (passed by value; updated locally on redirect).
 * @param file Output file path for streaming, or NULL to buffer in memory.
 * @param parent Trace ID of the parent operation.
 * @param timeout_ms Overall time budget for all hops in milliseconds.
 * @return The final Fetch result: 200 on success, 403 when DNS fails or a
 *         destination or redirect is rejected, 503 when the proxy lacks the
 *         guard, 400 when the proxy path is too long, 502 for too many or empty
 *         redirects, or a status from fetch_once(). The caller must free()
 *         result.body.
 */
static Fetch download_bounded(ImageUrl u,
			      const char *file,
			      const char *parent,
			      unsigned timeout_ms)
{
	uint64_t deadline = mg_millis() + timeout_ms;
	Fetch f = {0};
	for (unsigned hop = 0; hop <= 3; hop++) {
		char ip[INET_ADDRSTRLEN], address[128], path[URL_LIMIT + 16];
		if (!resolve_public(&u, ip)) {
			sb_trace_log(
				"event=dns id=%s host=%s error=\"resolution "
				"failed or destination rejected\"",
				parent,
				u.host);
			f.status = 403;
			return f;
		}
		if (u.https) {
			const char *proxy = getenv("SB_IMAGE_PROXY_URL");
			if (!proxy)
				proxy = "http://127.0.0.1:8765";
			/* Require the opt-in SSRF guard before sending a source
			 * URL. */
			f = fetch_once(proxy,
				       "127.0.0.1",
				       "/health",
				       0,
				       deadline,
				       NULL,
				       parent);
			free(f.body);
			f.body = NULL;
			if (f.status != 200 || !f.capability) {
				f.status = 503;
				return f;
			}
			if (snprintf(path,
				     sizeof path,
				     "/https/%s%s",
				     u.host,
				     u.path) >= (int)sizeof path) {
				f.status = 400;
				return f;
			}
			f = fetch_once(proxy,
				       "127.0.0.1",
				       path,
				       1,
				       deadline,
				       file,
				       parent);
			goto redirect_handling;
		}
		unsigned port = 80;
#ifdef SB_IMAGE_TESTING
		if (!strcmp(u.host, "image.test") &&
		    getenv("SB_IMAGE_TEST_PORT"))
			port = (unsigned)atoi(getenv("SB_IMAGE_TEST_PORT"));
#endif
		snprintf(address, sizeof address, "http://%s:%u", ip, port);
		f = fetch_once(
			address, u.host, u.path, 0, deadline, file, parent);
	redirect_handling:
		if (f.status < 300 || f.status >= 400)
			return f;
		if (hop == 3 || !f.location[0]) {
			f.status = 502;
			return f;
		}
		char next[URL_LIMIT];
		int length;
		if (f.location[0] == '/' && f.location[1] != '/')
			length = snprintf(next,
					  sizeof next,
					  "%s://%s%s",
					  u.https ? "https" : "http",
					  u.host,
					  f.location);
		else
			length = snprintf(next, sizeof next, "%s", f.location);
		if (length < 0 || length >= (int)sizeof next) {
			f.status = 403;
			return f;
		}
		if (!parse_url(next, &u)) {
			f.status = 403;
			return f;
		}
	}
	f.status = 502;
	return f;
}

/**
 * @brief Checks whether a firmware source URL passes the strict HTTP(S) URL
 * parser.
 *
 * Does not resolve DNS; destination checks happen when downloading.
 *
 * @param url NUL-terminated URL; may be NULL.
 * @return 1 when the URL is acceptable, otherwise 0.
 */
int sb_fetch_public_url_valid(const char *url)
{
	ImageUrl parsed;
	return parse_url(url, &parsed);
}

/**
 * @brief Downloads a public firmware image to a private file using the image
 * transport.
 *
 * Intended for the forked firmware worker only: it blocks for up to five
 * minutes, sets the process-wide firmware_fetch flag and raises the input limit
 * to 24 MiB. The caller validates the digest and container afterwards.
 *
 * @param url Source URL; must pass parse_url().
 * @param path Private temporary file that receives the body.
 * @param received Receives the number of body bytes written.
 * @param sha1 Receives the lowercase hex SHA-1 of the streamed body.
 * @param sha256 Receives the lowercase hex SHA-256 of the streamed body.
 * @return 200 on success, 400 for an invalid URL, otherwise the failure status
 *         from download_bounded().
 */
int sb_fetch_firmware_file(const char *url,
			   const char *path,
			   unsigned *received,
			   char sha1[41],
			   char sha256[65])
{
	ImageUrl parsed;
	if (!parse_url(url, &parsed))
		return 400;
	firmware_fetch = 1;
	job.input_limit = 24u * 1024u * 1024u;
	Fetch result = download_bounded(parsed, path, "firmware", 300000);
	*received = result.size;
	for (unsigned i = 0; i < 20; i++)
		snprintf(sha1 + i * 2, 3, "%02x", result.digest1[i]);
	for (unsigned i = 0; i < 32; i++)
		snprintf(sha256 + i * 2, 3, "%02x", result.digest256[i]);
	free(result.body);
	return (int)result.status;
}

/**
 * @brief Reads a rendered PNG file into a newly allocated buffer.
 *
 * Opens without following symlinks and accepts only a regular file of 33 bytes
 * to PNG_LIMIT that starts with the PNG signature.
 *
 * @param path File to read.
 * @param size Receives the number of bytes read; 0 on early failure.
 * @return malloc()ed buffer owned by the caller, or NULL on any failure.
 */
static unsigned char *read_png(const char *path, size_t *size)
{
	struct stat st;
	int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	unsigned char *data = NULL;
	*size = 0;
	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 33 ||
	    st.st_size > PNG_LIMIT)
		goto done;
	data = malloc((size_t)st.st_size);
	if (!data)
		goto done;
	while (*size < (size_t)st.st_size) {
		ssize_t n = read(fd, data + *size, (size_t)st.st_size - *size);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		*size += (size_t)n;
	}
	if (*size != (size_t)st.st_size ||
	    memcmp(data, "\211PNG\r\n\032\n", 8)) {
		free(data);
		data = NULL;
	}
done:
	close(fd);
	return data;
}

/**
 * @brief Writes a whole buffer to a descriptor, retrying on EINTR and short
 * writes.
 *
 * @param fd Destination file or pipe descriptor.
 * @param data Bytes to write.
 * @param size Number of bytes to write.
 * @return 1 when every byte was written, 0 on error or a zero-length write.
 */
static int write_all(int fd, const void *data, size_t size)
{
	const unsigned char *p = data;
	while (size) {
		ssize_t n = write(fd, p, size);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return 0;
		p += n;
		size -= (size_t)n;
	}
	return 1;
}

/**
 * @brief Runs the svgpngrenderer helper to convert a local image file to PNG.
 *
 * Uses SB_IMAGE_RENDERER or the svgpngrenderer next to /proc/self/exe and
 * executes it directly with execl() (no shell), passing the trace ID in
 * SB_IMAGE_TRACE_ID. Waits for the child without a timeout of its own: the
 * renderer inherits the job's process group, which image_render_tick() kills
 * when the job deadline expires. Logs a category for nonzero exit codes.
 *
 * @param input Source image file.
 * @param output PNG file to create.
 * @param width Target width in pixels.
 * @param height Target height in pixels.
 * @param trace_id Trace ID for log correlation.
 * @param exit_code Receives the renderer exit status when it exited normally;
 *                  untouched otherwise.
 * @return 200 on success, 415 for exit codes 65, 69 and 74 (invalid,
 *         unsupported or undecodable image), 503 for any other failure.
 */
static unsigned convert_file(const char *input,
			     const char *output,
			     int width,
			     int height,
			     const char *trace_id,
			     int *exit_code)
{
	char executable[1024], w[16], h[16];
	const char *override = getenv("SB_IMAGE_RENDERER");
	if (override)
		snprintf(executable, sizeof executable, "%s", override);
	else {
		ssize_t n = readlink(
			"/proc/self/exe", executable, sizeof executable - 1);
		if (n <= 0)
			return 503;
		executable[n] = 0;
		char *slash = strrchr(executable, '/');
		if (!slash ||
		    (size_t)(slash - executable) + sizeof "/svgpngrenderer" >=
			    sizeof executable)
			return 503;
		strcpy(slash + 1, "svgpngrenderer");
	}
	snprintf(w, sizeof w, "%d", width);
	snprintf(h, sizeof h, "%d", height);
	pid_t pid = fork();
	if (pid < 0)
		return 503;
	if (!pid) {
		setenv("SB_IMAGE_TRACE_ID", trace_id, 1);
		execl(executable,
		      executable,
		      "--input",
		      input,
		      "--output",
		      output,
		      "--width",
		      w,
		      "--height",
		      h,
		      (char *)NULL);
		_exit(127);
	}
	int status;
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return 503;
	if (!WIFEXITED(status))
		return 503;
	int code = WEXITSTATUS(status);
	*exit_code = code;
	if (code)
		sb_trace_log("event=image_renderer id=%s category=%s exit=%d",
			     trace_id,
			     code == 69	  ? "unsupported_format"
			     : code == 65 ? "invalid_image"
			     : code == 74 ? "decoder_failure"
			     : code == 73 ? "encoding_failure"
			     : code == 75 ? "resource_limit"
					  : "renderer_unavailable",
			     code);
	return WEXITSTATUS(status) == 0 ? 200
	       : (WEXITSTATUS(status) == 65 || WEXITSTATUS(status) == 69 ||
		  WEXITSTATUS(status) == 74)
		       ? 415
		       : 503;
}

/**
 * @brief Decides whether an artwork URL may be shared with the external
 * fallback service.
 *
 * Rejects the fallback service's own host and api.lms-community.org, hosts that
 * do not resolve to public addresses, and any query that, after
 * percent-decoding and lowercasing, contains credential-like words or keys
 * other than common image sizing and version parameters (w, h, width, height,
 * size, format, quality, fit, crop, auto, v, lang). Decoding first prevents
 * encoded credential names from bypassing the check.
 *
 * @param source Parsed artwork URL.
 * @param service Parsed fallback service base URL.
 * @return 1 when the URL is safe to share, otherwise 0.
 */
static int fallback_source_safe(const ImageUrl *source, const ImageUrl *service)
{
	char ip[INET_ADDRSTRLEN];
	if (!strcmp(source->host, "api.lms-community.org") ||
	    !strcmp(source->host, service->host))
		return 0;
	if (!resolve_public(source, ip))
		return 0;
	const char *query = strchr(source->path, '?');
	if (query) {
		char decoded[URL_LIMIT];
		int n = mg_url_decode(query + 1,
				      strlen(query + 1),
				      decoded,
				      sizeof decoded,
				      1);
		if (n < 0 || (size_t)n != strlen(decoded))
			return 0;
		for (int i = 0; i < n; i++)
			decoded[i] = (char)tolower((unsigned char)decoded[i]);
		const char *secret[] = {"token",
					"auth",
					"signature",
					"credential",
					"secret",
					"password",
					"api_key",
					"apikey",
					"session",
					"cookie",
					"jwt",
					"sig=",
					"key=",
					"code="};
		for (unsigned i = 0; i < sizeof secret / sizeof *secret; i++)
			if (strstr(decoded, secret[i]))
				return 0;
		/* Unknown query keys may carry opaque credentials. Only
		 * ordinary image sizing/version parameters are eligible for
		 * sharing externally. */
		char *cursor = decoded;
		while (*cursor) {
			char *end = strchr(cursor, '&');
			if (end)
				*end = 0;
			char *value = strchr(cursor, '=');
			if (!value)
				return 0;
			*value = 0;
			const char *allowed[] = {"w",
						 "h",
						 "width",
						 "height",
						 "size",
						 "format",
						 "quality",
						 "fit",
						 "crop",
						 "auto",
						 "v",
						 "lang"};
			int known = 0;
			for (unsigned i = 0;
			     i < sizeof allowed / sizeof *allowed;
			     i++)
				if (!strcmp(cursor, allowed[i]))
					known = 1;
			if (!known)
				return 0;
			if (!end)
				break;
			cursor = end + 1;
		}
	}
	return 1;
}

/**
 * @brief Builds the external fallback service URL for an artwork source.
 *
 * The configured base must be an HTTPS URL without a query and must end in "/".
 * The source URL is percent-encoded and appended, followed by ?w= with the
 * smaller of the requested dimensions capped at 240.
 *
 * @param source Parsed original artwork URL.
 * @param settings Settings holding the fallback base URL.
 * @param width Requested width in pixels.
 * @param height Requested height in pixels.
 * @param out Receives the parsed fallback URL.
 * @return 1 when a fallback URL was built, 0 when the base is invalid, the
 *         source is not safe to share or the result is too long.
 */
static int fallback_url(const ImageUrl *source,
			const Settings *settings,
			int width,
			int height,
			ImageUrl *out)
{
	ImageUrl service;
	const char *base = settings->artwork_external_fallback_base_url;
	if (!parse_url(base, &service) || !service.https || strchr(base, '?') ||
	    base[strlen(base) - 1] != '/')
		return 0;
	if (!fallback_source_safe(source, &service))
		return 0;
	char text[URL_LIMIT];
	size_t used = strlen(base);
	memcpy(text, base, used);
	const unsigned char *p = (const unsigned char *)source->normalized;
	for (; *p; p++) {
		int plain = isalnum(*p) || *p == '-' || *p == '_' ||
			    *p == '.' || *p == '~';
		if (used + (plain ? 1u : 3u) + 16 >= sizeof text)
			return 0;
		if (plain)
			text[used++] = (char)*p;
		else {
			snprintf(text + used, 4, "%%%02X", *p);
			used += 3;
		}
	}
	/* Width is never greater than the display's smaller bound: portrait and
	 * square results stay bounded before the final local aspect-fit pass.
	 */
	unsigned bound = (unsigned)(width < height ? width : height);
	if (bound > 240)
		bound = 240;
	snprintf(text + used, sizeof text - used, "?w=%u", bound);
	return parse_url(text, out);
}

/**
 * @brief Checks whether a file that failed to render looks like XML or SVG.
 *
 * Used to keep SVG documents rejected by the renderer's security policy from
 * being retried through the external raster converter. Skips a UTF-8 BOM and
 * leading whitespace in the first 512 bytes. Only classifies; does not parse.
 *
 * @param file Path of the downloaded input file.
 * @return 1 when the file cannot be opened, is empty or whitespace only, or
 *         starts with '<'; otherwise 0.
 */
static int rejected_xml(const char *file)
{
	unsigned char bytes[512];
	FILE *f = fopen(file, "rb");
	if (!f)
		return 1;
	size_t n = fread(bytes, 1, sizeof bytes, f);
	fclose(f);
	size_t i = n >= 3 && !memcmp(bytes, "\357\273\277", 3) ? 3 : 0;
	while (i < n && isspace(bytes[i]))
		i++;
	return i == n || bytes[i] == '<';
}

/**
 * @brief Identifies a PNG or JPEG file from its first eight bytes.
 *
 * @param file Path of the file to inspect.
 * @return 1 for PNG, 2 for JPEG, 0 when unreadable, shorter than 8 bytes or
 *         neither format.
 */
static int raster_signature(const char *file)
{
	unsigned char bytes[8];
	FILE *f = fopen(file, "rb");
	if (!f)
		return 0;
	size_t n = fread(bytes, 1, sizeof bytes, f);
	fclose(f);
	return n != 8					? 0
	       : !memcmp(bytes, "\211PNG\r\n\032\n", 8) ? 1
	       : (bytes[0] == 255 && bytes[1] == 216)	? 2
							: 0;
}

/**
 * @brief Performs one image job in the forked worker and writes the result to
 * the pipe.
 *
 * Downloads the source (8 s budget) or writes the uploaded SVG to input.svg in
 * the job directory, then converts it with convert_file(). When local
 * conversion or download fails in an eligible way (input too large or renderer
 * codes 65, 69, 74 or 75, but not rejected XML), the external fallback is
 * enabled and not in backoff, it fetches a bounded raster from the fallback
 * service and converts that instead. Writes a Result header followed, on
 * success, by the PNG bytes; result.fallback_failed asks the parent to back off
 * this key.
 *
 * @param pipe_fd Write end of the result pipe.
 * @param source Parsed source URL; unused when body is given.
 * @param body Uploaded SVG bytes, or NULL to download source.
 * @param body_size Length of body in bytes.
 * @param width Target width in pixels (16-512).
 * @param height Target height in pixels (16-512).
 */
static void worker(int pipe_fd,
		   ImageUrl *source,
		   const char *body,
		   size_t body_size,
		   int width,
		   int height)
{
	Result result = {200, 0, 0};
	Settings settings;
	settings_load(&settings);
	int renderer_exit = -1, eligible = 0, external = 0;
	unsigned local_status = 200;
	const char *local_reason = "success";
	char input[180], output[180];
	unsigned char *png = NULL;
	size_t png_size = 0;
	Fetch fetched = {0};
	sb_http_trace trace;
	char trace_url[URL_LIMIT + 300];
	if (body)
		snprintf(trace_url, sizeof trace_url, "local-upload");
	else
		snprintf(trace_url,
			 sizeof trace_url,
			 "%s://%s%s",
			 source->https ? "https" : "http",
			 source->host,
			 source->path);
	sb_trace_begin(
		&trace, "image-render", "RENDER", trace_url, job.trace_parent);
	snprintf(input, sizeof input, "%s/input.svg", job.directory);
	snprintf(output, sizeof output, "%s/output.png", job.directory);
	fprintf(stderr,
		"[image] rendering; %s host=%s requested=%dx%d "
		"input_limit=%u\n",
		body ? "local" : "remote",
		body ? "upload" : source->host,
		width,
		height,
		(unsigned)job.input_limit);
	if (!body) {
		fprintf(stderr, "[svg-image] download start\n");
		fetched = download_bounded(*source, input, trace.id, 8000);
		if (fetched.status != 200 || !fetched.size) {
			result.status = fetched.status == 403 ||
							fetched.status == 413 ||
							fetched.status == 503 ||
							fetched.status == 504
						? fetched.status
						: 502;
			eligible = fetched.status == 413 &&
				   (fetched.upstream_status == 200 ||
				    fetched.upstream_status == 413);
			local_reason = eligible ? "payload_too_large"
						: "fetch_failure";
			goto local_done;
		}
		body_size = fetched.size;
		fprintf(stderr,
			"[svg-image] download complete %zu bytes\n",
			body_size);
	}
	if (body) {
		int fd = open(
			input, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
		if (fd < 0) {
			result.status = 503;
			goto send;
		}
		int ok = write_all(fd, body, body_size);
		if (close(fd) || !ok) {
			result.status = 503;
			goto send;
		}
	}
	result.status = convert_file(
		input, output, width, height, trace.id, &renderer_exit);
	eligible = renderer_exit == 65 || renderer_exit == 69 ||
		   renderer_exit == 74 || renderer_exit == 75;
	local_reason = renderer_exit == 75   ? "decoder_resource_limit"
		       : renderer_exit == 69 ? "unsupported_format"
					     : "conversion_failure";
local_done:
	local_status = result.status;
	if (renderer_exit == 65 && rejected_xml(input))
		eligible = 0;
	if (result.status != 200 && !body && eligible &&
	    settings.artwork_external_fallback_enabled &&
	    job.fallback_suppressed)
		sb_trace_log("event=artwork_fallback id=%s state=skipped "
			     "reason=backoff",
			     trace.id);
	if (result.status != 200 && !body && eligible &&
	    settings.artwork_external_fallback_enabled &&
	    !job.fallback_suppressed) {
		ImageUrl fallback;
		if (fallback_url(source, &settings, width, height, &fallback)) {
			unsigned original_status = result.status;
			sb_trace_log(
				"event=artwork_local id=%s status=%u reason=%s",
				trace.id,
				result.status,
				local_reason);
			sb_trace_log("event=artwork_fallback id=%s "
				     "state=attempted provider=lms-community",
				     trace.id);
			/* Release original storage before fetching the bounded
			 * replacement. */
			unlink(input);
			unlink(output);
			free(fetched.body);
			fetched.body = NULL;
			size_t original_limit = job.input_limit;
			job.input_limit =
				settings.artwork_external_fallback_max_bytes;
			if (job.input_limit > original_limit)
				job.input_limit = original_limit;
			Fetch replacement = download_bounded(
				fallback,
				input,
				trace.id,
				(unsigned)settings
						.artwork_external_fallback_timeout *
					1000);
			job.input_limit = original_limit;
			int replacement_exit = -1;
			unsigned converted = 415;
			int format =
				replacement.status == 200 && replacement.size
					? raster_signature(input)
					: 0;
			int valid = format != 0;
			if (valid)
				converted = convert_file(input,
							 output,
							 width,
							 height,
							 trace.id,
							 &replacement_exit);
			sb_trace_log(
				"event=artwork_fallback_result id=%s status=%u "
				"bytes=%zu format=%s conversion=%u",
				trace.id,
				replacement.status,
				replacement.size,
				format == 1   ? "image/png"
				: format == 2 ? "image/jpeg"
					      : "invalid",
				converted);
			free(replacement.body);
			if (valid && converted == 200) {
				result.status = 200;
				external = 1;
			} else {
				result.status = original_status;
				result.fallback_failed = 1;
			}
		} else
			sb_trace_log(
				"event=artwork_fallback id=%s state=skipped "
				"reason=privacy_or_url_policy",
				trace.id);
	}
	if (result.status != 200)
		goto send;
	png = read_png(output, &png_size);
	if (!png) {
		result.status = external ? local_status : 503;
		result.fallback_failed = external;
		goto send;
	}
send:
	result.size = png ? (unsigned)png_size : 0;
	sb_trace_log("event=image_result id=%s status=%u input_bytes=%zu "
		     "output_bytes=%u source=%s",
		     trace.id,
		     result.status,
		     body_size,
		     result.size,
		     external ? "external_fallback" : "local");
	sb_trace_end(&trace,
		     (int)result.status,
		     result.size,
		     result.status >= 400 ? "image fetch or decode failed"
					  : NULL);
	if (write_all(pipe_fd, &result, sizeof result) && png)
		write_all(pipe_fd, png, png_size);
	if (result.status != 200 || getenv("SB_IMAGE_DIAGNOSTICS"))
		fprintf(stderr,
			"[svg-image] result=%u bytes=%u\n",
			result.status,
			result.size);
	free(fetched.body);
	free(png);
}

/**
 * @brief Checks whether an unpaired request comes from a local non-browser
 * client.
 *
 * Requires an IPv4 loopback peer, no Origin or Sec-Fetch-Site header, and a
 * Host of exactly 127.0.0.1, localhost or 127.0.0.1:<digits>.
 *
 * @param c Requesting connection.
 * @param m Parsed HTTP request.
 * @return 1 when the request qualifies, otherwise 0.
 */
static int local_artwork(struct mg_connection *c, struct mg_http_message *m)
{
	struct mg_str *host = mg_http_get_header(m, "Host");
	if (c->rem.is_ip6 || memcmp(c->rem.ip, "\177\0\0\1", 4) || !host ||
	    mg_http_get_header(m, "Origin") ||
	    mg_http_get_header(m, "Sec-Fetch-Site"))
		return 0;
	if (equal(*host, "127.0.0.1") || equal(*host, "localhost"))
		return 1;
	if (host->len <= 10 || host->len > 15 ||
	    memcmp(host->buf, "127.0.0.1:", 10))
		return 0;
	for (size_t i = 10; i < host->len; i++)
		if (!isdigit((unsigned char)host->buf[i]))
			return 0;
	return 1;
}

/**
 * @brief Rejects image render uploads with bad framing before the body is
 * buffered.
 *
 * Called at MG_EV_HTTP_HDRS for /api/image/render: POST requires a
 * Content-Length, any Content-Length must not exceed SVG_LIMIT, and
 * Transfer-Encoding is refused.
 *
 * @param c Connection that raised the event.
 * @param m Parsed request headers.
 * @return 1 when an error reply was sent, 0 when processing may continue.
 */
int image_render_headers(struct mg_connection *c, struct mg_http_message *m)
{
	if (!equal(m->uri, "/api/image/render"))
		return 0;
	struct mg_str *length = mg_http_get_header(m, "Content-Length");
	if ((equal(m->method, "POST") && !length) ||
	    (length && header_size(*length) > SVG_LIMIT)) {
		image_error(c, length ? 413 : 400);
		return 1;
	}
	if (mg_http_get_header(m, "Transfer-Encoding")) {
		image_error(c, 400);
		return 1;
	}
	return 0;
}

/**
 * @brief Validates an image render request and starts or joins a worker job.
 *
 * Handles GET, HEAD and POST on /api/image/render. Requires a paired session,
 * or else an internal capability (POST) or local_artwork() (GET/HEAD), plus an
 * acceptable Origin. width and height default to 320 and must be 16-512. GET
 * takes a url parameter; POST takes an image/svg+xml body. The job key is a
 * SHA-256 over the render version, source and size. A request with the same key
 * joins the running job (up to two waiters); a different key while a job runs
 * gets 503. A new job gets a RAM-backed /tmp directory, a 2 MiB result buffer
 * and a forked worker in its own process group with a 40 MiB address space
 * limit and a 20 s deadline. The reply is sent later by image_render_tick().
 *
 * @param c Requesting connection; marked is_resp while waiting.
 * @param m Parsed HTTP request.
 * @return 1 when the URI is /api/image/render (handled or replied with an
 *         error), 0 otherwise.
 */
int image_render_handle(struct mg_connection *c, struct mg_http_message *m)
{
	ImageUrl source;
	char url[URL_LIMIT], w[16], h[16], key[65];
	unsigned char digest[32];
	int post = equal(m->method, "POST"), head = equal(m->method, "HEAD");
	if (!equal(m->uri, "/api/image/render"))
		return 0;
	if (!equal(m->method, "GET") && !head && !post) {
		image_error(c, 405);
		return 1;
	}
	int session = auth_session_ok(c, m, NULL);
	if (!session &&
	    !(post ? remote_internal_authorized(c, m) : local_artwork(c, m))) {
		image_error(c, 401);
		return 1;
	}
	if (!auth_origin_ok(c, m)) {
		image_error(c, 403);
		return 1;
	}
	if (m->body.len > SVG_LIMIT) {
		image_error(c, 413);
		return 1;
	}
	int wr = mg_http_get_var(&m->query, "width", w, sizeof w);
	int hr = mg_http_get_var(&m->query, "height", h, sizeof h);
	if (wr == -1 || wr == -4)
		strcpy(w, "320");
	if (hr == -1 || hr == -4)
		strcpy(h, "320");
	if (wr == -3 || hr == -3 || (wr >= 0 && (size_t)wr != strlen(w)) ||
	    (hr >= 0 && (size_t)hr != strlen(h)) || !*w || !*h ||
	    strspn(w, "0123456789") != strlen(w) ||
	    strspn(h, "0123456789") != strlen(h)) {
		image_error(c, 400);
		return 1;
	}
	long width = strtol(w, NULL, 10), height = strtol(h, NULL, 10);
	if (width < 16 || width > 512 || height < 16 || height > 512) {
		image_error(c, 400);
		return 1;
	}
	if (post) {
		struct mg_str *type = mg_http_get_header(m, "Content-Type");
		if (!type || !equal(*type, "image/svg+xml") || !m->body.len) {
			image_error(c, 400);
			return 1;
		}
		memset(&source, 0, sizeof source);
	} else {
		int length = mg_http_get_var(&m->query, "url", url, sizeof url);
		if (length <= 0 || (size_t)length != strlen(url) ||
		    !parse_url(url, &source)) {
			image_error(c, 400);
			return 1;
		}
	}
	mg_sha256_ctx hash;
	mg_sha256_init(&hash);
	const char *version = "image-v2:area-fit-no-upscale:";
	mg_sha256_update(
		&hash, (const unsigned char *)version, strlen(version));
	mg_sha256_update(&hash,
			 (const unsigned char *)(post ? "content:" : "url:"),
			 post ? 8 : 4);
	if (post)
		mg_sha256_update(
			&hash, (const unsigned char *)m->body.buf, m->body.len);
	else
		mg_sha256_update(&hash,
				 (const unsigned char *)source.normalized,
				 strlen(source.normalized));
	char dimensions[32];
	int n = snprintf(
		dimensions, sizeof dimensions, ":%ld:%ld", width, height);
	mg_sha256_update(&hash, (unsigned char *)dimensions, (size_t)n);
	mg_sha256_final(digest, &hash);
	for (unsigned i = 0; i < 32; i++)
		snprintf(key + i * 2, 3, "%02x", digest[i]);
	if (job.pid) {
		if (strcmp(key, job.key) || job.clients_count == WAITER_LIMIT) {
			image_error(c, 503);
			return 1;
		}
	} else {
		job.fallback_suppressed = 0;
		for (unsigned i = 0; i < 16; i++)
			if (fallback_backoff[i].until > mg_millis() &&
			    !strcmp(fallback_backoff[i].key, key))
				job.fallback_suppressed = 1;
		int pipes[2];
		job.data = malloc(PNG_LIMIT + sizeof(Result));
		if (!job.data) {
			image_error(c, 503);
			return 1;
		}
		/* Temporary conversion files stay in RAM, never persistent
		 * storage. */
		job.input_limit = 512u * 1024u;
		strcpy(job.directory, "/tmp/sb-svg.XXXXXX");
		if (!mkdtemp(job.directory)) {
			free(job.data);
			job.data = NULL;
			image_error(c, 503);
			return 1;
		}
		strcpy(job.key, key);
		if (pipe(pipes)) {
			rmdir(job.directory);
			free(job.data);
			job.data = NULL;
			image_error(c, 503);
			return 1;
		}
		struct mg_str *trace_parent =
			mg_http_get_header(m, "X-SB-Trace-Id");
		job.trace_parent[0] = 0;
		if (trace_parent &&
		    trace_parent->len < sizeof job.trace_parent) {
			size_t n = 0;
			while (n < trace_parent->len &&
			       (isalnum((unsigned char)trace_parent->buf[n]) ||
				trace_parent->buf[n] == '-' ||
				trace_parent->buf[n] == '_'))
				n++;
			if (n == trace_parent->len) {
				memcpy(job.trace_parent, trace_parent->buf, n);
				job.trace_parent[n] = 0;
			}
		}
		job.pid = fork();
		if (!job.pid) {
			setpgid(0, 0);
			close(pipes[0]);
			/* Close inherited listeners/clients; only the private
			 * result pipe survives exec. */
			for (struct mg_connection *p = c->mgr->conns; p;
			     p = p->next)
				if (p->fd && (int)(intptr_t)p->fd != pipes[1])
					close((int)(intptr_t)p->fd);
			fcntl(pipes[1], F_SETFD, FD_CLOEXEC);
			struct rlimit limit = {40u * 1024u * 1024u,
					       40u * 1024u * 1024u},
				      core = {0, 0};
			if (setrlimit(RLIMIT_AS, &limit) ||
			    setrlimit(RLIMIT_CORE, &core))
				_exit(75);
			mg_log_set(0);
			worker(pipes[1],
			       &source,
			       post ? m->body.buf : NULL,
			       m->body.len,
			       (int)width,
			       (int)height);
			close(pipes[1]);
			_exit(0);
		}
		close(pipes[1]);
		if (job.pid < 0) {
			close(pipes[0]);
			job.pid = 0;
			free(job.data);
			job.data = NULL;
			rmdir(job.directory);
			image_error(c, 503);
			return 1;
		}
		setpgid(job.pid, job.pid);
		job.pipe = pipes[0];
		fcntl(job.pipe, F_SETFL, O_NONBLOCK);
		job.deadline = mg_millis() + 20000;
	}
	job.clients[job.clients_count] = c->id;
	job.head[job.clients_count++] = head;
	c->is_resp = 1;
	return 1;
}

/**
 * @brief Collects worker output and delivers rendered PNGs; called each loop.
 *
 * Kills the job's process group when no waiting client is still open or the
 * deadline passes, reads up to 16 chunks of 16 KiB from the pipe without
 * blocking, and once the worker has exited and been reaped replies to every
 * live waiter with the PNG (headers only for HEAD) or a JSON error. A fallback
 * failure or timeout puts the job key into a one minute fallback backoff.
 * Finally removes the job directory, closes the pipe and frees the buffer.
 *
 * @param mgr Mongoose manager whose connections are matched against waiters.
 */
void image_render_tick(struct mg_mgr *mgr)
{
	if (!job.pid)
		return;
	unsigned live = 0;
	for (unsigned i = 0; i < job.clients_count; i++)
		for (struct mg_connection *c = mgr->conns; c; c = c->next)
			if (c->id == job.clients[i] && !c->is_closing)
				live++;
	int ended = 0, timed_out = mg_millis() >= job.deadline;
	if (!live) {
		kill(-job.pid, SIGKILL);
		ended = 1;
	}
	for (unsigned i = 0;
	     i < 16 && job.received < PNG_LIMIT + sizeof(Result);
	     i++) {
		ssize_t n = read(
			job.pipe,
			job.data + job.received,
			PNG_LIMIT + sizeof(Result) - job.received > 16384
				? 16384
				: PNG_LIMIT + sizeof(Result) - job.received);
		if (n > 0)
			job.received += (size_t)n;
		else {
			if (!n || (errno != EAGAIN && errno != EINTR))
				ended = 1;
			break;
		}
	}
	if (timed_out) {
		fprintf(stderr, "[svg-image] worker deadline exceeded\n");
		kill(-job.pid, SIGKILL);
		ended = 1;
	}
	if (!ended)
		return;
	int status;
	if (waitpid(job.pid, &status, WNOHANG) == 0)
		return;
	Result result = {timed_out ? 504u : 503u, 0, 0};
	if (!timed_out && job.received >= sizeof result) {
		memcpy(&result, job.data, sizeof result);
		if (result.size > PNG_LIMIT ||
		    job.received != sizeof result + result.size)
			result.status = 503;
	}
	if (result.fallback_failed || timed_out) {
		unsigned i = fallback_backoff_next++ % 16;
		snprintf(fallback_backoff[i].key,
			 sizeof fallback_backoff[i].key,
			 "%s",
			 job.key);
		fallback_backoff[i].until = mg_millis() + 60000;
	}
	if (result.status != 200 && !timed_out)
		fprintf(stderr,
			"[svg-image] job failed status=%u\n",
			result.status);
	for (unsigned i = 0; i < job.clients_count; i++) {
		for (struct mg_connection *c = mgr->conns; c; c = c->next) {
			if (c->id != job.clients[i] || c->is_closing)
				continue;
			if (result.status != 200)
				image_error(c, result.status);
			else {
				mg_printf(c,
					  "HTTP/1.1 200 OK\r\nContent-Type: "
					  "image/png\r\nContent-Length: %u\r\n"
					  "Cache-Control: private, "
					  "max-age=86400\r\n"
					  "X-SB-Image-Cache: "
					  "%s\r\nX-Content-Type-Options: "
					  "nosniff\r\n"
					  "Referrer-Policy: "
					  "no-referrer\r\nConnection: "
					  "close\r\n\r\n",
					  result.size,
					  "disabled");
				if (!job.head[i])
					mg_send(c,
						job.data + sizeof result,
						result.size);
				c->is_resp = 0;
				c->is_draining = 1;
			}
		}
	}
	DIR *dir = opendir(job.directory);
	struct dirent *entry;
	if (dir) {
		while ((entry = readdir(dir))) {
			char path[512];
			if (!strcmp(entry->d_name, ".") ||
			    !strcmp(entry->d_name, ".."))
				continue;
			snprintf(path,
				 sizeof path,
				 "%s/%s",
				 job.directory,
				 entry->d_name);
			unlink(path);
		}
		closedir(dir);
	}
	rmdir(job.directory);
	close(job.pipe);
	free(job.data);
	memset(&job, 0, sizeof job);
}
