#ifndef SB_HTTP_TRACE_H
#define SB_HTTP_TRACE_H
/* Fixed-size request metadata. No body copies, secrets or per-chunk logging. */
#include <ctype.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

typedef struct {
	char id[80];
	unsigned long long started;
} sb_http_trace;

/**
 * @brief Reports whether verbose HTTP tracing is enabled.
 *
 * Per-header and per-hop events are opt-in (SB_HTTP_TRACE set to a value
 * not starting with "0") because service logs live in RAM-backed /tmp
 * (SB-003). Request and completion lines are always logged. The environment
 * is read once and cached for the life of the process.
 *
 * @return 1 when SB_HTTP_TRACE enables verbose tracing, 0 otherwise.
 */
static inline int sb_trace_verbose(void)
{
	static int cached = -1;
	if (cached < 0) {
		const char *v = getenv("SB_HTTP_TRACE");
		cached = v && *v && *v != '0';
	}
	return cached;
}

/**
 * @brief Returns the CLOCK_MONOTONIC time in milliseconds.
 *
 * @return Monotonic milliseconds since an unspecified start point.
 */
static inline unsigned long long sb_trace_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000 +
	       (unsigned)ts.tv_nsec / 1000000;
}

/**
 * @brief Copies text into a log-safe, optionally URL-redacted form.
 *
 * NULL or empty text becomes "-". Control characters, DEL, double quotes
 * and backslashes become "_" so the value can sit inside a quoted log
 * field. When url is set, userinfo is replaced by "[redacted]@", path
 * segments longer than 24 bytes (typically signed CDN tokens, SB-047) by
 * "/[redacted]", and any query or fragment by "?[redacted]", after which
 * copying stops.
 *
 * @param out Receives the NUL-terminated result; truncated to fit.
 * @param cap Size of out in bytes; must be at least 1.
 * @param text Text to clean; may be NULL.
 * @param url Non-zero to apply URL redaction.
 */
static inline void
sb_trace_clean(char *out, size_t cap, const char *text, int url)
{
	size_t n = 0;
	if (!text || !*text)
		text = "-";
	const char *start = strstr(text, "://");
	const char *authority = start ? start + 3 : text;
	const char *end = authority + strcspn(authority, "/?#");
	const char *at = memchr(authority, '@', (size_t)(end - authority));
	for (const char *p = text; *p && n + 1 < cap; p++) {
		if (url && p == authority && at) {
			const char *redacted = "[redacted]@";
			while (*redacted && n + 1 < cap)
				out[n++] = *redacted++;
			p = at;
			continue;
		}
		/* Long path segments are typically signed CDN tokens (SB-047).
		 */
		if (url && *p == '/' && p >= end) {
			size_t segment = strcspn(p + 1, "/?#");
			if (segment > 24) {
				const char *redacted = "/[redacted]";
				while (*redacted && n + 1 < cap)
					out[n++] = *redacted++;
				p += segment;
				continue;
			}
		}
		if (url && (*p == '?' || *p == '#')) {
			const char *redacted = "?[redacted]";
			while (*redacted && n + 1 < cap)
				out[n++] = *redacted++;
			break;
		}
		unsigned char c = (unsigned char)*p;
		out[n++] = (c < 32 || c == 127 || c == '"' || c == '\\')
				   ? '_'
				   : (char)c;
	}
	out[n] = 0;
}

/**
 * @brief Writes one "HTTPTRACE" line to syslog and to stderr.
 *
 * The formatted message is truncated to 1535 bytes.
 *
 * @param format printf-style format string.
 * @param ... Arguments for format.
 */
static inline void sb_trace_log(const char *format, ...)
{
	char line[1536];
	va_list args;
	va_start(args, format);
	vsnprintf(line, sizeof line, format, args);
	va_end(args);
	syslog(LOG_INFO, "HTTPTRACE %s", line);
	fprintf(stderr, "HTTPTRACE %s\n", line);
}

/**
 * @brief Starts a request trace and logs its "event=request" line.
 *
 * Assigns t a process-unique id "<pid>-<source>-<seq>" (the sequence is
 * protected by a mutex, so this is thread safe) and records the start time.
 * The URL is logged redacted.
 *
 * @param t Trace record to initialise.
 * @param source Short name of the component issuing the request.
 * @param method HTTP method, logged verbatim.
 * @param url Request URL; may be NULL.
 * @param parent Trace id of the request that caused this one, or NULL.
 */
static inline void sb_trace_begin(sb_http_trace *t,
				  const char *source,
				  const char *method,
				  const char *url,
				  const char *parent)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	static unsigned long seq;
	pthread_mutex_lock(&lock);
	unsigned long next = ++seq;
	pthread_mutex_unlock(&lock);
	t->started = sb_trace_ms();
	snprintf(t->id,
		 sizeof t->id,
		 "%ld-%s-%lu",
		 (long)getpid(),
		 source,
		 next);
	char safe[513], link[81];
	sb_trace_clean(safe, sizeof safe, url, 1);
	sb_trace_clean(link, sizeof link, parent, 0);
	sb_trace_log(
		"event=request id=%s parent=%s source=%s method=%s url=\"%s\"",
		t->id,
		link,
		source,
		method,
		safe);
}

/**
 * @brief Logs selected response headers when verbose tracing is enabled.
 *
 * Does nothing unless sb_trace_verbose() is true. A non-zero status logs an
 * "event=response" line with the elapsed time. Content-Type,
 * Content-Length and Location headers are then logged as "type", "length"
 * and "location" (the latter URL-redacted); other headers are ignored.
 *
 * @param t Trace started by sb_trace_begin().
 * @param status HTTP status to log, or 0 to log only the header.
 * @param data One raw header line ("Name: value"), not NUL-terminated.
 * @param length Length of data in bytes.
 */
static inline void
sb_trace_header(sb_http_trace *t, int status, const char *data, size_t length)
{
	if (!sb_trace_verbose())
		return;
	if (status)
		sb_trace_log("event=response id=%s status=%d duration_ms=%llu",
			     t->id,
			     status,
			     sb_trace_ms() - t->started);
	const char *name = NULL;
	int is_url = 0;
	if (length > 13 && !strncasecmp(data, "Content-Type:", 13))
		name = "type";
	else if (length > 15 && !strncasecmp(data, "Content-Length:", 15))
		name = "length";
	else if (length > 9 && !strncasecmp(data, "Location:", 9)) {
		name = "location";
		is_url = 1;
	}
	if (name) {
		const char *value = (const char *)memchr(data, ':', length) + 1;
		while ((size_t)(value - data) < length &&
		       (*value == ' ' || *value == '\t'))
			value++;
		size_t n = length - (size_t)(value - data);
		char raw[513], safe[513];
		if (n >= sizeof raw)
			n = sizeof raw - 1;
		while (n && (value[n - 1] == '\r' || value[n - 1] == '\n'))
			n--;
		memcpy(raw, value, n);
		raw[n] = 0;
		sb_trace_clean(safe, sizeof safe, raw, is_url);
		sb_trace_log("event=header id=%s %s=\"%s\"", t->id, name, safe);
	}
}

/**
 * @brief Logs the "event=complete" line for a traced request.
 *
 * @param t Trace started by sb_trace_begin().
 * @param status Final HTTP status, or 0 when no response was received.
 * @param bytes Number of body bytes transferred.
 * @param err Error text (URL-redacted before logging), or NULL for "-".
 */
static inline void sb_trace_end(sb_http_trace *t,
				int status,
				unsigned long long bytes,
				const char *err)
{
	char safe[257];
	sb_trace_clean(safe, sizeof safe, err, 1);
	sb_trace_log("event=complete id=%s status=%d bytes=%llu "
		     "duration_ms=%llu error=\"%s\"",
		     t->id,
		     status,
		     bytes,
		     sb_trace_ms() - t->started,
		     safe);
}

/**
 * @brief Extracts the X-SB-Trace-Id header value from raw request headers.
 *
 * Only alphanumerics, "-" and "_" are copied; copying stops at the first
 * other character.
 *
 * @param request Raw request header text with "\n"-separated lines; may be
 *                NULL.
 * @param out Receives the NUL-terminated trace id, or "" when absent.
 * @param size Size of out in bytes; must be at least 1.
 */
static inline void sb_trace_parent(const char *request, char *out, size_t size)
{
	out[0] = 0;
	for (const char *p = request; p && *p; p = strchr(p, '\n')) {
		if (*p == '\n')
			p++;
		if (!strncasecmp(p, "X-SB-Trace-Id:", 14)) {
			p += 14;
			while (*p == ' ' || *p == '\t')
				p++;
			size_t n = 0;
			while (*p && n + 1 < size &&
			       (isalnum((unsigned char)*p) || *p == '-' ||
				*p == '_'))
				out[n++] = *p++;
			out[n] = 0;
			return;
		}
	}
}
#endif
