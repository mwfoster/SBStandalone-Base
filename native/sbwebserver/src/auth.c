/*
 * Browser pairing, session authentication and trusted internal access.
 *
 * Maintains temporary PINs, bounded browser sessions and pairing attempt
 * limits for http_server.c. Separates browser authorization from the trusted
 * Jive channel used by the Web Access screen and Virtual Radio bridge.
 */

#define _POSIX_C_SOURCE 200809L
#include "auth.h"
#include "portal.h"
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SESSION_MAX 8
#define SESSION_LIFE 86400
#define REMEMBER_COOKIE_LIFE 31536000
#define PIN_LIFE 120
#define CLIENT_LIMIT 4

typedef struct {
	unsigned char hash[32];
	time_t expires;
	unsigned long serial;
	int remembered;
	int secure;
} Session;

typedef struct {
	unsigned char ip[16];
	int ip6;
	unsigned failures;
	time_t window, cooldown;
} ClientLimit;

static struct {
	Session sessions[SESSION_MAX];
	ClientLimit clients[CLIENT_LIMIT];
	char pin[7];
	time_t pin_expires;
	unsigned pin_attempts;
	int pin_secure;
	time_t global_window, global_cooldown;
	unsigned global_failures;
	unsigned long serial;
} A;

/**
 * @brief Compares a Mongoose string with a C string for exact equality.
 *
 * @param a Length-delimited string to test; need not be NUL-terminated.
 * @param b NUL-terminated string to compare against; must not be NULL.
 * @return 1 when both have the same length and bytes, 0 otherwise.
 */
static int eq(struct mg_str a, const char *b)
{
	return a.len == strlen(b) && !memcmp(a.buf, b, a.len);
}

/**
 * @brief Formats the common JSON response headers for auth replies.
 *
 * Emits Content-Type, Cache-Control: no-store, X-Content-Type-Options and
 * Referrer-Policy lines, followed by @p extra. Output is truncated silently
 * when @p n is too small.
 *
 * @param out Buffer that receives the CRLF-terminated header lines.
 * @param n Size of @p out in bytes, including the terminating NUL.
 * @param extra Additional CRLF-terminated header lines to append, or NULL.
 */
static void headers(char *out, size_t n, const char *extra)
{
	snprintf(out,
		 n,
		 "Content-Type: application/json\r\nCache-Control: "
		 "no-store\r\nX-Content-Type-Options: "
		 "nosniff\r\nReferrer-Policy: no-referrer\r\n%s",
		 extra ? extra : "");
}

/**
 * @brief Sends a JSON reply with the common auth headers.
 *
 * @param c Connection to reply on.
 * @param code HTTP status code.
 * @param b JSON body, sent verbatim.
 * @param extra Additional CRLF-terminated header lines (for example a
 *              Set-Cookie line), or NULL.
 */
static void
json(struct mg_connection *c, int code, const char *b, const char *extra)
{
	char h[500];
	headers(h, sizeof h, extra);
	mg_http_reply(c, code, h, "%s", b);
}

/**
 * @brief Sends a JSON error reply of the form {"error":"m"}.
 *
 * The message is not JSON-escaped, so callers pass only fixed literals.
 *
 * @param c Connection to reply on.
 * @param code HTTP status code.
 * @param m Error message; must not contain quotes or backslashes.
 */
static void failure(struct mg_connection *c, int code, const char *m)
{
	char b[300];
	snprintf(b, sizeof b, "{\"error\":\"%s\"}", m);
	json(c, code, b, NULL);
}

/**
 * @brief Fills a buffer with bytes read from /dev/urandom.
 *
 * @param out Buffer that receives the random bytes.
 * @param n Number of bytes to read.
 * @return 0 when all @p n bytes were read, -1 when the device could not be
 *         opened or returned a short read.
 */
static int secure_random(void *out, size_t n)
{
	FILE *f = fopen("/dev/urandom", "rb");
	int ok = f && fread(out, 1, n, f) == n;
	if (f)
		fclose(f);
	return ok ? 0 : -1;
}

/**
 * @brief Compares two byte arrays in time independent of their contents.
 *
 * @param a First array of at least @p n bytes.
 * @param b Second array of at least @p n bytes.
 * @param n Number of bytes to compare.
 * @return 1 when the arrays are equal, 0 otherwise.
 */
static int constant_eq(const unsigned char *a, const unsigned char *b, size_t n)
{
	unsigned x = 0;
	for (size_t i = 0; i < n; i++)
		x |= a[i] ^ b[i];
	return x == 0;
}

/**
 * @brief Computes the SHA-256 hash of a 32-byte session token.
 *
 * Only these hashes are kept in memory and on disk, never the raw token.
 *
 * @param t Raw 32-byte session token.
 * @param h Receives the 32-byte digest.
 */
static void hash_token(const unsigned char *t, unsigned char h[32])
{
	mg_sha256(h, (uint8_t *)t, 32);
}

/**
 * @brief Converts one hexadecimal digit to its value.
 *
 * @param c Character to convert; upper- and lower-case letters are accepted.
 * @return Value 0-15, or -1 when @p c is not a hex digit.
 */
static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

#include "auth_store.inc"

/**
 * @brief Formats the Set-Cookie header that delivers a session token.
 *
 * Uses the __Host-sb_secure cookie with the Secure attribute on TLS
 * connections and sb_session on plain HTTP. The cookie is HttpOnly and
 * SameSite=Strict; Max-Age is one year for remembered browsers and one day
 * otherwise.
 *
 * @param c Connection the cookie is for; only c->is_tls is read.
 * @param out Buffer that receives the CRLF-terminated header line.
 * @param size Size of @p out in bytes.
 * @param token Hex-encoded 64-character session token.
 * @param remembered Nonzero to use the long remembered-browser lifetime.
 */
static void session_cookie(struct mg_connection *c,
			   char *out,
			   size_t size,
			   const char *token,
			   int remembered)
{
	snprintf(out,
		 size,
		 "Set-Cookie: %s=%s; Max-Age=%d; Path=/; HttpOnly; "
		 "SameSite=Strict%s\r\n",
		 c->is_tls ? "__Host-sb_secure" : "sb_session",
		 token,
		 remembered ? REMEMBER_COOKIE_LIFE : SESSION_LIFE,
		 c->is_tls ? "; Secure" : "");
}

/**
 * @brief Extracts and decodes the session token from the Cookie header.
 *
 * Looks only for the cookie name that matches the transport
 * (__Host-sb_secure on TLS, sb_session on HTTP). The value must be exactly 64
 * hex digits followed by the end of the header, ';' or ' '.
 *
 * @param c Connection the request arrived on; selects the cookie name.
 * @param m Parsed HTTP request.
 * @param out Receives the 32 decoded token bytes; may be partly written when
 *            decoding fails.
 * @return 1 when a well-formed token was decoded, 0 otherwise.
 */
static int cookie_token(struct mg_connection *c,
			struct mg_http_message *m,
			unsigned char out[32])
{
	struct mg_str *h = mg_http_get_header(m, "Cookie");
	if (!h)
		return 0;
	const char *p = h->buf, *end = h->buf + h->len;
	while (p < end) {
		while (p < end && (*p == ' ' || *p == ';'))
			p++;
		const char *k = p;
		while (p < end && *p != '=' && *p != ';')
			p++;
		if (p < end && *p == '=' &&
		    (size_t)(p - k) == (c->is_tls ? 16u : 10u) &&
		    !memcmp(k,
			    c->is_tls ? "__Host-sb_secure" : "sb_session",
			    c->is_tls ? 16 : 10)) {
			p++;
			if (end - p < 64)
				return 0;
			for (int i = 0; i < 32; i++) {
				int a = hexval(p[i * 2]),
				    b = hexval(p[i * 2 + 1]);
				if (a < 0 || b < 0)
					return 0;
				out[i] = (unsigned char)(a * 16 + b);
			}
			return p + 64 == end || p[64] == ';' || p[64] == ' ';
		}
		while (p < end && *p != ';')
			p++;
	}
	return 0;
}

/**
 * @brief Checks whether the request carries a valid browser session cookie.
 *
 * A session matches when its token hash equals the cookie's hash, it was
 * issued over the same transport (TLS or plain HTTP), and it is either
 * remembered or not yet expired. Token copies on the stack are wiped.
 *
 * @param c Connection the request arrived on.
 * @param m Parsed HTTP request.
 * @param expires Receives the session expiry time (0 for remembered
 *                sessions) on success; may be NULL.
 * @return 1 when the session is valid, 0 otherwise.
 */
int auth_session_ok(struct mg_connection *c,
		    struct mg_http_message *m,
		    time_t *expires)
{
	unsigned char raw[32], hash[32];
	time_t now = time(NULL);
	if (!cookie_token(c, m, raw))
		return 0;
	hash_token(raw, hash);
	for (int i = 0; i < SESSION_MAX; i++)
		if ((A.sessions[i].remembered || A.sessions[i].expires > now) &&
		    A.sessions[i].secure == !!c->is_tls &&
		    constant_eq(hash, A.sessions[i].hash, 32)) {
			if (expires)
				*expires = A.sessions[i].expires;
			memset(raw, 0, sizeof raw);
			memset(hash, 0, sizeof hash);
			return 1;
		}
	memset(raw, 0, sizeof raw);
	memset(hash, 0, sizeof hash);
	return 0;
}

/**
 * @brief Removes the session identified by the request's cookie (logout).
 *
 * When a remembered session is removed the on-disk store is rewritten; if
 * that save fails, the in-memory sessions are restored so memory and disk
 * stay consistent.
 *
 * @param c Connection the request arrived on.
 * @param m Parsed HTTP request.
 * @return 1 on success or when the request has no valid cookie, 0 when the
 *         remembered-session store could not be saved.
 */
static int clear_current(struct mg_connection *c, struct mg_http_message *m)
{
	unsigned char raw[32], hash[32];
	if (!cookie_token(c, m, raw))
		return 1;
	hash_token(raw, hash);
	Session before[SESSION_MAX];
	memcpy(before, A.sessions, sizeof before);
	int persistent = 0;
	for (int i = 0; i < SESSION_MAX; i++)
		if (A.sessions[i].secure == !!c->is_tls &&
		    constant_eq(hash, A.sessions[i].hash, 32)) {
			persistent |= A.sessions[i].remembered;
			memset(&A.sessions[i], 0, sizeof A.sessions[i]);
		}
	int ok = !persistent || save_sessions();
	if (!ok)
		memcpy(A.sessions, before, sizeof before);
	memset(before, 0, sizeof before);
	memset(raw, 0, sizeof raw);
	memset(hash, 0, sizeof hash);
	return ok;
}

/**
 * @brief Revokes every browser session and cancels any pending PIN.
 *
 * The remembered-session store is rewritten as empty when any remembered
 * session existed or a store file was present, even if that store was
 * unreadable or corrupt. On save failure nothing is changed.
 *
 * @return 1 on success, 0 when the empty store could not be saved (sessions
 *         and PIN are left untouched).
 */
int auth_revoke_all(void)
{
	Session before[SESSION_MAX];
	memcpy(before, A.sessions, sizeof before);
	memset(A.sessions, 0, sizeof A.sessions);
	/* Persist an empty set even after an unreadable/corrupt previous store.
	 */
	int persistent = 0;
	for (int i = 0; i < SESSION_MAX; i++)
		persistent |= before[i].remembered;
	if ((persistent || remembered_store_present) && !save_sessions()) {
		memcpy(A.sessions, before, sizeof before);
		memset(before, 0, sizeof before);
		return 0;
	}
	memset(before, 0, sizeof before);
	A.pin[0] = 0;
	A.pin_expires = 0;
	A.pin_attempts = 0;
	return 1;
}

/**
 * @brief Resets all auth state and loads remembered sessions from disk.
 */
void auth_init(void)
{
	memset(&A, 0, sizeof A);
	load_sessions();
}

/**
 * @brief Wipes all auth state, including session hashes and the PIN.
 */
void auth_free(void)
{
	memset(&A, 0, sizeof A);
}

/**
 * @brief Reports whether a pairing PIN is currently active.
 *
 * Clears the PIN as a side effect when it has expired.
 *
 * @return 1 when an unexpired PIN exists, 0 otherwise.
 */
int auth_pairing_protected(void)
{
	if (A.pin[0] && A.pin_expires > time(NULL))
		return 1;
	if (A.pin[0]) {
		memset(A.pin, 0, sizeof A.pin);
		A.pin_expires = 0;
	}
	return 0;
}

/**
 * @brief Checks that a request's Origin header matches its own Host.
 *
 * Requests without an Origin header are accepted. Otherwise the origin
 * scheme must match the connection transport (https on TLS, http
 * otherwise) and the origin host[:port] must equal the Host header exactly.
 *
 * @param c Connection the request arrived on.
 * @param m Parsed HTTP request.
 * @return 1 when the request is same-origin or has no Origin, 0 otherwise.
 */
int auth_origin_ok(struct mg_connection *c, struct mg_http_message *m)
{
	struct mg_str *o = mg_http_get_header(m, "Origin"),
		      *h = mg_http_get_header(m, "Host");
	const char *p;
	if (!o)
		return 1;
	if (!h || o->len > 300 || h->len > 200)
		return 0;
	p = memmem(o->buf, o->len, "://", 3);
	return p && (size_t)(p - o->buf) == (c->is_tls ? 5u : 4u) &&
	       !memcmp(o->buf,
		       c->is_tls ? "https" : "http",
		       c->is_tls ? 5 : 4) &&
	       (size_t)(o->buf + o->len - (p + 3)) == h->len &&
	       !memcmp(p + 3, h->buf, h->len);
}

/**
 * @brief Reports whether a URI belongs to the auth module.
 *
 * @param u Request URI.
 * @return 1 for URIs starting with /api/auth or /api/internal/web-access,
 *         0 otherwise.
 */
int auth_is_endpoint(struct mg_str u)
{
	return (u.len >= 9 && !memcmp(u.buf, "/api/auth", 9)) ||
	       (u.len >= 24 && !memcmp(u.buf, "/api/internal/web-access", 24));
}

/**
 * @brief Finds or allocates the rate-limit record for the remote address.
 *
 * When the address has no record, an empty slot is used, or the slot with
 * the oldest window is reset and reused.
 *
 * @param c Connection whose remote IP identifies the client.
 * @return Pointer into the static client table; never NULL.
 */
static ClientLimit *client_limit(struct mg_connection *c)
{
	time_t now = time(NULL);
	ClientLimit *empty = NULL, *oldest = &A.clients[0];
	size_t z = c->rem.is_ip6 ? 16 : 4;
	for (int i = 0; i < CLIENT_LIMIT; i++) {
		ClientLimit *x = &A.clients[i];
		if (!x->window && !empty)
			empty = x;
		if (x->window < oldest->window)
			oldest = x;
		if (x->window && x->ip6 == c->rem.is_ip6 &&
		    !memcmp(x->ip, c->rem.ip, z))
			return x;
	}
	ClientLimit *x = empty ? empty : oldest;
	memset(x, 0, sizeof *x);
	x->ip6 = c->rem.is_ip6;
	memcpy(x->ip, c->rem.ip, z);
	x->window = now;
	return x;
}

/**
 * @brief Reports whether pairing attempts are currently rate limited.
 *
 * Resets the global and per-client failure counters when their 60-second
 * window has elapsed. Limits are 10 failures per minute globally and 5 per
 * client, plus any active 30-second cooldown.
 *
 * @param c Connection whose remote IP identifies the client.
 * @return 1 when the request must be rejected, 0 otherwise.
 */
static int limited(struct mg_connection *c)
{
	time_t now = time(NULL);
	ClientLimit *x = client_limit(c);
	if (A.global_cooldown > now || x->cooldown > now)
		return 1;
	if (now - A.global_window >= 60) {
		A.global_window = now;
		A.global_failures = 0;
	}
	if (now - x->window >= 60) {
		x->window = now;
		x->failures = 0;
	}
	return A.global_failures >= 10 || x->failures >= 5;
}

/**
 * @brief Records a failed pairing attempt for rate limiting.
 *
 * Starts a 30-second cooldown after 10 global or 5 per-client failures in a
 * window, and invalidates the active PIN after 5 failed attempts.
 *
 * @param c Connection whose remote IP identifies the client.
 */
static void record_failure(struct mg_connection *c)
{
	time_t now = time(NULL);
	ClientLimit *x = client_limit(c);
	if (now - A.global_window >= 60) {
		A.global_window = now;
		A.global_failures = 0;
	}
	if (now - x->window >= 60) {
		x->window = now;
		x->failures = 0;
	}
	if (++A.global_failures >= 10)
		A.global_cooldown = now + 30;
	if (++x->failures >= 5)
		x->cooldown = now + 30;
	if (++A.pin_attempts >= 5) {
		memset(A.pin, 0, sizeof A.pin);
		A.pin_expires = 0;
	}
}

/**
 * @brief Generates a new six-digit pairing PIN and makes it active.
 *
 * Uses rejection sampling on /dev/urandom so all PINs are equally likely.
 * The PIN is valid for PIN_LIFE seconds and resets the attempt counter.
 *
 * @param out Receives the NUL-terminated six-digit PIN.
 * @param secure Nonzero when the PIN may only be redeemed over HTTPS, zero
 *               when only over plain HTTP.
 * @return 0 on success, -1 when no random data was available.
 */
static int issue_pin(char out[7], int secure)
{
	uint32_t v, limit = UINT32_MAX - (UINT32_MAX % 1000000u);
	do {
		if (secure_random(&v, sizeof v))
			return -1;
	} while (v >= limit);
	A.pin_secure = secure;
	snprintf(A.pin, sizeof A.pin, "%06u", v % 1000000u);
	A.pin_expires = time(NULL) + PIN_LIFE;
	A.pin_attempts = 0;
	snprintf(out, 7, "%s", A.pin);
	return 0;
}

/**
 * @brief Handles the trusted /api/internal/web-access endpoints.
 *
 * Supports POST start and secure-start (issue a PIN and report its lifetime
 * and the HTTPS port), cancel (drop the PIN) and revoke-all. Replies 403 when
 * the caller is not trusted and 404 for unknown endpoints.
 *
 * @param c Connection to reply on.
 * @param m Parsed HTTP request.
 * @param allowed Nonzero when the caller passed internal authentication.
 */
static void
internal(struct mg_connection *c, struct mg_http_message *m, int allowed)
{
	char pin[7], b[160];
	if (!allowed) {
		failure(c, 403, "Internal authentication failed");
		return;
	}
	if ((eq(m->uri, "/api/internal/web-access/start") ||
	     eq(m->uri, "/api/internal/web-access/secure-start")) &&
	    eq(m->method, "POST")) {
		if (eq(m->uri, "/api/internal/web-access/secure-start") &&
		    !portal_https_port()) {
			failure(c, 503, "Secure portal is unavailable");
			return;
		}
		if (issue_pin(pin,
			      eq(m->uri,
				 "/api/internal/web-access/secure-start"))) {
			failure(c, 503, "Secure random source unavailable");
			return;
		}
		snprintf(b,
			 sizeof b,
			 "{\"pin\":\"%s\",\"expiresIn\":%d,\"https_port\":%d}",
			 pin,
			 PIN_LIFE,
			 portal_https_port());
		json(c, 200, b, NULL);
		memset(pin, 0, sizeof pin);
		return;
	}
	if (eq(m->uri, "/api/internal/web-access/cancel") &&
	    eq(m->method, "POST")) {
		memset(A.pin, 0, sizeof A.pin);
		A.pin_expires = 0;
		json(c, 200, "{\"ok\":true}", NULL);
		return;
	}
	if (eq(m->uri, "/api/internal/web-access/revoke-all") &&
	    eq(m->method, "POST")) {
		if (!auth_revoke_all()) {
			failure(c,
				503,
				"Could not revoke remembered browsers; try "
				"again");
			return;
		}
		json(c, 200, "{\"ok\":true}", NULL);
		return;
	}
	failure(c, 404, "Internal endpoint not found");
}

/**
 * @brief Handles POST /api/auth/pair: redeems a PIN for a session cookie.
 *
 * Validates method, body size, origin and rate limits, then compares the
 * PIN in constant time; the PIN must have been issued for the same transport.
 * On success the PIN is consumed, a new random token is stored as a hash in
 * a free or oldest slot, and the token is returned in a Set-Cookie header.
 * HTTPS sessions are never remembered on disk. If saving the remembered store
 * fails, the slot is restored and 503 is returned.
 *
 * @param c Connection to reply on.
 * @param m Parsed HTTP request; body is JSON {"pin":"...","remember":bool}.
 */
static void pair(struct mg_connection *c, struct mg_http_message *m)
{
	char *pin;
	unsigned char raw[32], hash[32];
	char hex[65], cookie[300], body[100];
	time_t now = time(NULL);
	bool remember = false;
	mg_json_get_bool(m->body, "$.remember", &remember);
	/* HTTPS sessions are currently memory-only; never persist them in the
	 * legacy HTTP token store. */
	if (c->is_tls)
		remember = false;
	if (!eq(m->method, "POST")) {
		failure(c, 405, "Method not allowed");
		return;
	}
	if (m->body.len > 128) {
		failure(c, 413, "Pairing request is too large");
		return;
	}
	if (!auth_origin_ok(c, m)) {
		failure(c, 403, "Cross-origin request rejected");
		return;
	}
	if (limited(c)) {
		failure(c, 429, "Pairing temporarily unavailable");
		return;
	}
	pin = mg_json_get_str(m->body, "$.pin");
	int valid = pin && strlen(pin) == 6;
	for (int i = 0; valid && i < 6; i++)
		valid = isdigit((unsigned char)pin[i]);
	if (!valid || A.pin_secure != !!c->is_tls ||
	    !auth_pairing_protected() ||
	    !constant_eq((unsigned char *)pin, (unsigned char *)A.pin, 6)) {
		free(pin);
		record_failure(c);
		failure(c, 401, "Pairing failed");
		return;
	}
	free(pin);
	memset(A.pin, 0, sizeof A.pin);
	A.pin_expires = 0;
	A.pin_attempts = 0;
	if (secure_random(raw, sizeof raw)) {
		failure(c, 503, "Secure random source unavailable");
		return;
	}
	hash_token(raw, hash);
	int slot = -1;
	time_t oldest = 0;
	for (int i = 0; i < SESSION_MAX; i++) {
		if (!A.sessions[i].remembered && A.sessions[i].expires <= now) {
			slot = i;
			break;
		}
		if (slot < 0 || A.sessions[i].serial < (unsigned long)oldest) {
			slot = i;
			oldest = (time_t)A.sessions[i].serial;
		}
	}
	Session before = A.sessions[slot];
	memcpy(A.sessions[slot].hash, hash, 32);
	A.sessions[slot].remembered = remember;
	A.sessions[slot].secure = !!c->is_tls;
	A.sessions[slot].expires = remember ? 0 : now + SESSION_LIFE;
#ifdef SB_TERMINAL_TESTING
	const char *test_life = getenv("SB_TERMINAL_TEST_SESSION_LIFE");
	if (test_life && atoi(test_life) >= 1 && atoi(test_life) <= 10)
		A.sessions[slot].expires = now + atoi(test_life);
#endif
	A.sessions[slot].serial = ++A.serial;
	if ((remember || before.remembered) && !save_sessions()) {
		A.sessions[slot] = before;
		memset(&before, 0, sizeof before);
		memset(raw, 0, sizeof raw);
		memset(hash, 0, sizeof hash);
		failure(c,
			503,
			"Could not save browser pairing; generate a new code "
			"and try again");
		return;
	}
	memset(&before, 0, sizeof before);
	for (int i = 0; i < 32; i++)
		sprintf(hex + i * 2, "%02x", raw[i]);
	session_cookie(c, cookie, sizeof cookie, hex, remember);
	snprintf(body,
		 sizeof body,
		 "{\"authenticated\":true,\"expiresAt\":%ld,\"remembered\":%s}",
		 (long)A.sessions[slot].expires,
		 remember ? "true" : "false");
	json(c, 200, body, cookie);
	memset(raw, 0, sizeof raw);
	memset(hash, 0, sizeof hash);
	memset(hex, 0, sizeof hex);
}

/**
 * @brief Dispatches a request for an auth endpoint and sends the reply.
 *
 * Handles the /api/internal/web-access endpoints, /api/auth/status
 * (refreshing the cookie of a remembered session), /api/auth/pair,
 * /api/auth/logout and /api/auth/revoke-all; anything else gets 404.
 *
 * @param c Connection to reply on.
 * @param m Parsed HTTP request whose URI satisfied auth_is_endpoint().
 * @param internal_ok Nonzero when the caller is authorized for the internal
 *                    web-access endpoints.
 * @return Always 1 (the request was answered).
 */
int auth_handle(struct mg_connection *c,
		struct mg_http_message *m,
		int internal_ok)
{
	time_t expires = 0;
	char b[120];
	if (m->uri.len >= 24 &&
	    !memcmp(m->uri.buf, "/api/internal/web-access", 24)) {
		internal(c, m, internal_ok);
		return 1;
	}
	if (eq(m->uri, "/api/auth/status")) {
		int ok = auth_session_ok(c, m, &expires);
		snprintf(b,
			 sizeof b,
			 "{\"authenticated\":%s%s%ld%s}",
			 ok ? "true,\"expiresAt\":" : "false",
			 ok ? "" : "",
			 ok ? (long)expires : 0L,
			 ok ? "" : "");
		if (!ok)
			strcpy(b, "{\"authenticated\":false}");
		char cookie[300] = {0};
		if (ok && !expires) {
			unsigned char raw[32];
			if (cookie_token(c, m, raw)) {
				char hex[65];
				for (int i = 0; i < 32; i++)
					sprintf(hex + 2 * i, "%02x", raw[i]);
				session_cookie(
					c, cookie, sizeof cookie, hex, 1);
				memset(raw, 0, sizeof raw);
				memset(hex, 0, sizeof hex);
				snprintf(
					b,
					sizeof b,
					"{\"authenticated\":true,\"expiresAt\":"
					"0,\"remembered\":true}");
			}
		}
		json(c, 200, b, cookie[0] ? cookie : NULL);
		return 1;
	}
	if (eq(m->uri, "/api/auth/pair")) {
		pair(c, m);
		return 1;
	}
	if (eq(m->uri, "/api/auth/logout")) {
		if (!eq(m->method, "POST") || !auth_origin_ok(c, m)) {
			failure(c, 403, "Request rejected");
			return 1;
		}
		if (!clear_current(c, m)) {
			failure(c,
				503,
				"Could not forget this browser; try again");
			return 1;
		}
		json(c,
		     200,
		     "{\"ok\":true}",
		     c->is_tls ? "Set-Cookie: __Host-sb_secure=; Max-Age=0; "
				 "Path=/; HttpOnly; SameSite=Strict; Secure\r\n"
			       : "Set-Cookie: sb_session=; Max-Age=0; Path=/; "
				 "HttpOnly; SameSite=Strict\r\n");
		return 1;
	}
	if (eq(m->uri, "/api/auth/revoke-all")) {
		if (!auth_session_ok(c, m, NULL) || !eq(m->method, "POST") ||
		    !auth_origin_ok(c, m)) {
			failure(c, 403, "Request rejected");
			return 1;
		}
		if (!auth_revoke_all()) {
			failure(c,
				503,
				"Could not revoke remembered browsers; try "
				"again");
			return 1;
		}
		json(c,
		     200,
		     "{\"ok\":true}",
		     c->is_tls ? "Set-Cookie: __Host-sb_secure=; Max-Age=0; "
				 "Path=/; HttpOnly; SameSite=Strict; Secure\r\n"
			       : "Set-Cookie: sb_session=; Max-Age=0; Path=/; "
				 "HttpOnly; SameSite=Strict\r\n");
		return 1;
	}
	failure(c, 404, "Authentication endpoint not found");
	return 1;
}

/**
 * @brief Checks that a request is authenticated and on an encrypted or local
 * transport.
 *
 * Encryption is never inferred from forwarding headers; only real TLS or an
 * IPv4 loopback peer qualifies. Native capability policy is separate.
 *
 * @param c Connection the request arrived on.
 * @param m Parsed HTTP request.
 * @return 1 when the session is valid and the transport is TLS or loopback,
 *         0 otherwise.
 */
int auth_sensitive_transport(struct mg_connection *c, struct mg_http_message *m)
{
	return auth_session_ok(c, m, NULL) &&
	       (c->is_tls || (!c->rem.is_ip6 && c->rem.ip[0] == 127));
}

/**
 * @brief Returns the serial number of the request's HTTPS session.
 *
 * Lets long-lived WSS connections remember their pairing identity without
 * retaining the raw cookie.
 *
 * @param c Connection the request arrived on; must be TLS.
 * @param m Parsed HTTP request.
 * @return Session serial, or 0 when the connection is not TLS or has no
 *         valid secure session.
 */
unsigned long auth_secure_serial(struct mg_connection *c,
				 struct mg_http_message *m)
{
	unsigned char raw[32], hash[32];
	unsigned long serial = 0;
	if (!c->is_tls || !auth_session_ok(c, m, NULL) ||
	    !cookie_token(c, m, raw))
		return 0;
	hash_token(raw, hash);
	for (int i = 0; i < SESSION_MAX; i++)
		if (A.sessions[i].secure &&
		    constant_eq(hash, A.sessions[i].hash, 32))
			serial = A.sessions[i].serial;
	memset(raw, 0, sizeof raw);
	memset(hash, 0, sizeof hash);
	return serial;
}

/**
 * @brief Checks whether the HTTPS session with a given serial is still valid.
 *
 * @param serial Serial obtained from auth_secure_serial().
 * @return 1 when a secure session with that serial exists and is remembered
 *         or unexpired, 0 otherwise (including for serial 0).
 */
int auth_secure_serial_ok(unsigned long serial)
{
	if (!serial)
		return 0;
	for (int i = 0; i < SESSION_MAX; i++)
		if (A.sessions[i].secure && A.sessions[i].serial == serial &&
		    (A.sessions[i].remembered ||
		     A.sessions[i].expires > time(NULL)))
			return 1;
	return 0;
}
