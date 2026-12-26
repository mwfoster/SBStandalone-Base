/* curl glue for sbproxy HTTP hop tracing: turns CURLOPT_VERBOSE debug events
 * into redacted one-line trace records instead of raw stderr dumps. */
#ifndef SB_HTTP_TRACE_CURL_H
#define SB_HTTP_TRACE_CURL_H
#include "../common/http_trace.h"

/**
 * @brief Logs one redacted "send" trace line for each outgoing request hop.
 *
 * Installed as CURLOPT_DEBUGFUNCTION. CURLOPT_VERBOSE is consumed here, so
 * curl's headers, credentials and payload dumps never reach stderr. Only
 * CURLINFO_HEADER_OUT events are logged, using the effective URL after
 * sb_trace_clean() redaction; all other events are ignored.
 *
 * @param curl Easy handle that produced the event.
 * @param kind curl debug event type.
 * @param data Event payload; unused.
 * @param size Number of bytes in data; unused.
 * @param opaque The sb_http_trace registered as CURLOPT_DEBUGDATA.
 * @return Always 0, as curl requires.
 */
static int sb_trace_curl_debug(
	CURL *curl, curl_infotype kind, char *data, size_t size, void *opaque)
{
	(void)data;
	(void)size;
	if (kind == CURLINFO_HEADER_OUT) {
		sb_http_trace *t = opaque;
		char *url = NULL;
		char safe[513];
		curl_easy_getinfo(curl, CURLINFO_EFFECTIVE_URL, &url);
		sb_trace_clean(safe, sizeof safe, url, 1);
		sb_trace_log("event=send id=%s url=\"%s\"", t->id, safe);
	}
	return 0;
}

/**
 * @brief Enables redacted hop tracing on a curl handle when tracing is on.
 *
 * Does nothing unless sb_trace_verbose() reports verbose tracing. Otherwise
 * turns on CURLOPT_VERBOSE and routes the events to sb_trace_curl_debug().
 *
 * @param curl Easy handle to configure.
 * @param t Trace context; must outlive the transfer because curl keeps a
 *          pointer to it.
 */
static void sb_trace_curl(CURL *curl, sb_http_trace *t)
{
	if (!sb_trace_verbose())
		return;
	curl_easy_setopt(curl, CURLOPT_VERBOSE, 1L);
	curl_easy_setopt(curl, CURLOPT_DEBUGFUNCTION, sb_trace_curl_debug);
	curl_easy_setopt(curl, CURLOPT_DEBUGDATA, t);
}
#endif
