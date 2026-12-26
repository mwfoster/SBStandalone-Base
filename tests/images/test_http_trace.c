/* Host tests for http_trace.h; syslog is redirected into a local buffer. */
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
static char records[16384];

/**
 * @brief Appends a formatted syslog record to the records buffer.
 *
 * Replaces syslog() for http_trace.h via a macro. Output is truncated
 * silently when records is full.
 *
 * @param priority Syslog priority; ignored.
 * @param format printf-style format string followed by its arguments.
 */
static void capture_syslog(int priority, const char *format, ...)
{
	(void)priority;
	size_t n = strlen(records);
	va_list args;
	va_start(args, format);
	vsnprintf(records + n, sizeof records - n, format, args);
	va_end(args);
}

#define syslog capture_syslog
#include "../../native/common/http_trace.h"

/**
 * @brief Verifies HTTP trace IDs, redaction and parent-ID extraction.
 *
 * Checks that two traces get distinct IDs, that URL credentials, query
 * tokens, redirect Location queries and token-like path segments are
 * redacted, that status, byte count and a sanitised end reason are logged,
 * and that x-sb-trace-id is extracted from request headers.
 *
 * @return 0 when every assertion holds; aborts otherwise.
 */
int main(void)
{
	sb_http_trace trace, second;
	setenv("SB_HTTP_TRACE", "1", 1);
	sb_trace_begin(&trace,
		       "test",
		       "GET",
		       "https://user:SECRET@example.com/logo?token=TOKEN",
		       "jive-1");
	sb_trace_header(&trace, 302, "", 0);
	const char location[] =
		"Location: https://example.com/new?secret=TOKEN\r\n";
	sb_trace_header(&trace, 0, location, sizeof location - 1);
	sb_trace_end(&trace, 302, 123, "cancelled\nunsafe");
	sb_trace_begin(
		&second, "test", "GET", "https://example.com/logo", NULL);
	assert(strcmp(trace.id, second.id));
	assert(!strstr(records, "SECRET") && !strstr(records, "TOKEN"));
	assert(strstr(records, "event=response") &&
	       strstr(records, "status=302"));
	assert(strstr(records, "bytes=123") &&
	       strstr(records, "cancelled_unsafe"));
	char parent[80];
	sb_trace_parent("GET / HTTP/1.1\r\nx-sb-trace-id: jive-123-7\r\n\r\n",
			parent,
			sizeof parent);
	assert(!strcmp(parent, "jive-123-7"));
	records[0] = 0;
	sb_trace_begin(
		&second,
		"hls",
		"GET",
		"https://cdn.example/tok_ABCDEF0123456789abcdef01/x.m3u8",
		NULL);
	assert(strstr(records, "cdn.example/[redacted]/x.m3u8") &&
	       !strstr(records, "tok_ABCDEF"));
	puts("Native HTTP trace metadata, IDs, redaction and parent header "
	     "tests passed");
	return 0;
}
