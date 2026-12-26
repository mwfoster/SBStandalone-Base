/*
 * GitHub release-catalog refresh through the existing local HTTPS proxy.
 *
 * Uses the webserver's asynchronous Mongoose client, with no TLS dependency,
 * background daemon or idle polling thread. repository.c validates and merges
 * release metadata under the shared catalog lock, then signals sbbase to reload
 * the local Applet Installer response. HTTP management routes expose status and
 * an authenticated manual refresh; local settings never come from GitHub.
 */
#include "catalog_sync.h"
#include "repository.h"
#include "settings.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../../common/http_trace.h"

#define CATALOG_PATH                                                           \
	"/https/raw.githubusercontent.com/ssbrandsma/SBStandaloneBase/master/" \
	"config.json"
#define CATALOG_LIMIT 16384u
#define REFRESH_MS (6u * 60u * 60u * 1000u)

static struct {
	struct mg_connection *connection;
	uint64_t next_due, deadline;
	time_t last_success;
	int initialized, pending, health, done, ready_to_fetch, failures,
		changed;
	const char *state, *message;
	sb_http_trace trace;
	int trace_status;
	size_t trace_bytes;
} sync_state;

/**
 * @brief Checks whether a Content-Length header value is malformed or too
 * large.
 *
 * Parses the decimal digits incrementally and stops as soon as the running
 * value exceeds CATALOG_LIMIT, so no integer overflow can occur.
 *
 * @param value Raw header value; not required to be NUL-terminated.
 * @return 1 when the value is empty, contains a non-digit or exceeds
 *         CATALOG_LIMIT; 0 when it is an acceptable length.
 */
static int oversized_length(struct mg_str value)
{
	unsigned length = 0;
	if (!value.len)
		return 1;
	for (size_t i = 0; i < value.len; i++) {
		if (value.buf[i] < '0' || value.buf[i] > '9')
			return 1;
		length = length * 10 + (unsigned)(value.buf[i] - '0');
		if (length > CATALOG_LIMIT)
			return 1;
	}
	return 0;
}

/**
 * @brief Records a refresh failure and schedules a capped retry.
 *
 * Ends the request trace, sets the state to "error", marks the request done,
 * closes the active connection (if any) and logs to stderr. Retries back off
 * through 1, 5, 15 and 60 minutes measured on the monotonic mg_millis() clock.
 * The local catalog is left unchanged.
 *
 * @param message Static failure text stored for the status API; must outlive
 *                the module state (string literals only).
 */
static void sync_failed(const char *message)
{
	sb_trace_end(&sync_state.trace,
		     sync_state.trace_status,
		     (unsigned long long)sync_state.trace_bytes,
		     message);
	static const unsigned retry_ms[] = {60000, 300000, 900000, 3600000};
	unsigned index = (unsigned)sync_state.failures;
	if (index > 3)
		index = 3;
	if (sync_state.failures < 4)
		sync_state.failures++;
	sync_state.next_due = mg_millis() + retry_ms[index];
	sync_state.state = "error";
	sync_state.message = message;
	sync_state.ready_to_fetch = 0;
	sync_state.done = 1;
	if (sync_state.connection)
		sync_state.connection->is_closing = 1;
	fprintf(stderr,
		"Catalog refresh: %s; keeping local configuration\n",
		message);
}

/**
 * @brief Handles Mongoose events for the proxy health check and catalog fetch.
 *
 * On connect it sends either GET /health or the GitHub catalog path through the
 * local HTTPS proxy. Responses larger than CATALOG_LIMIT plus header slack or
 * with an oversized Content-Length fail early. A successful health check must
 * echo X-SB-Public-Fetch: 1, which arms the catalog fetch on the next tick. A
 * successful catalog response is merged with repo_merge_catalog() unless the
 * settings became read-only, and schedules the next refresh in six hours.
 * Errors and premature closes go through sync_failed(); MG_EV_CLOSE always
 * clears the stored connection.
 *
 * @param connection Client connection owned by Mongoose.
 * @param event Mongoose event code (MG_EV_*).
 * @param data Event payload; a struct mg_http_message for HTTP events.
 */
static void sync_event(struct mg_connection *connection, int event, void *data)
{
	if (event == MG_EV_CONNECT) {
		mg_printf(connection,
			  "GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\n"
			  "Accept: application/json\r\nAccept-Encoding: "
			  "identity\r\n"
			  "User-Agent: StandaloneBaseCatalog/1.0\r\n"
			  "Cache-Control: no-cache\r\nX-SB-Public-Fetch: 1\r\n"
			  "Connection: close\r\nX-SB-Trace-Id: %s\r\n\r\n",
			  sync_state.health ? "/health" : CATALOG_PATH,
			  sync_state.trace.id);
	} else if (event == MG_EV_READ && !sync_state.done &&
		   connection->recv.len > CATALOG_LIMIT + 8192u) {
		sync_failed("Response exceeds size limit");
	} else if (event == MG_EV_HTTP_HDRS && !sync_state.done) {
		struct mg_http_message *message = data;
		struct mg_str *length =
			mg_http_get_header(message, "Content-Length");
		sync_state.trace_status = mg_http_status(message);
		sb_trace_header(
			&sync_state.trace, sync_state.trace_status, "", 0);
		if (length && oversized_length(*length))
			sync_failed("Response exceeds size limit");
	} else if (event == MG_EV_HTTP_MSG && !sync_state.done) {
		struct mg_http_message *message = data;
		sync_state.trace_bytes = message->body.len;
		if (mg_http_status(message) != 200 ||
		    message->body.len > CATALOG_LIMIT) {
			sync_failed("Upstream catalog is unavailable");
			return;
		}
		if (sync_state.health) {
			struct mg_str *guard = mg_http_get_header(
				message, "X-SB-Public-Fetch");
			if (!guard || guard->len != 1 || guard->buf[0] != '1') {
				sync_failed("HTTPS proxy lacks public-fetch "
					    "protection");
				return;
			}
			sync_state.ready_to_fetch = 1;
		} else {
			char error[128];
			int changed = 0;
			Settings settings;
			settings_load(&settings);
			if (settings.readonly) {
				sync_failed("Catalog became read-only");
				return;
			}
			if (repo_merge_catalog(message->body.buf,
					       message->body.len,
					       &changed,
					       error,
					       sizeof error)) {
				sync_failed("Remote catalog failed validation "
					    "or merge");
				return;
			}
			sync_state.changed = changed;
			sync_state.last_success = time(NULL);
			sync_state.state = "ok";
			sync_state.message = changed ? "New releases merged"
						     : "Catalog is up to date";
			sync_state.failures = 0;
			sync_state.next_due = mg_millis() + REFRESH_MS;
			fprintf(stderr,
				"Catalog refresh: %d added or upgraded "
				"entries\n",
				changed);
		}
		sb_trace_end(&sync_state.trace,
			     sync_state.trace_status,
			     (unsigned long long)sync_state.trace_bytes,
			     NULL);
		sync_state.done = 1;
		connection->is_closing = 1;
	} else if (event == MG_EV_ERROR && !sync_state.done) {
		sync_failed("HTTPS proxy connection failed");
	} else if (event == MG_EV_CLOSE) {
		if (!sync_state.done)
			sync_failed("Incomplete proxy response");
		sync_state.connection = NULL;
	}
}

/**
 * @brief Starts one asynchronous request to the loopback HTTPS proxy.
 *
 * Begins a trace, sets the state to "fetching" with a 10 second deadline and
 * opens a connection to 127.0.0.1:8765. Test builds (SB_CATALOG_TESTING) may
 * override the proxy URL and deadline through environment variables. Calls
 * sync_failed() when the connection cannot be created.
 *
 * @param mgr Mongoose manager that owns the new connection.
 * @param health Nonzero to request the proxy /health endpoint, zero to fetch
 *               the release catalog.
 */
static void sync_connect(struct mg_mgr *mgr, int health)
{
	const char *proxy = "http://127.0.0.1:8765";
#ifdef SB_CATALOG_TESTING
	if (getenv("SB_CATALOG_TEST_PROXY"))
		proxy = getenv("SB_CATALOG_TEST_PROXY");
#endif
	sync_state.health = health;
	sync_state.trace_status = 0;
	sync_state.trace_bytes = 0;
	sb_trace_begin(&sync_state.trace,
		       "catalog",
		       "GET",
		       health ? "http://127.0.0.1:8765/health"
			      : "https://raw.githubusercontent.com/ssbrandsma/"
				"SBStandaloneBase/master/config.json",
		       NULL);
	sync_state.done = 0;
	sync_state.state = "fetching";
	sync_state.message = "Checking GitHub releases";
	sync_state.deadline = mg_millis() + 10000;
#ifdef SB_CATALOG_TESTING
	if (getenv("SB_CATALOG_TEST_TIMEOUT_MS"))
		sync_state.deadline =
			mg_millis() +
			strtoul(getenv("SB_CATALOG_TEST_TIMEOUT_MS"), NULL, 10);
#endif
	sync_state.connection = mg_http_connect(mgr, proxy, sync_event, NULL);
	if (!sync_state.connection)
		sync_failed("Cannot start proxy request");
}

/**
 * @brief Queues a manual catalog refresh for the next tick.
 *
 * The HTTP caller must already have enforced the session and CSRF checks.
 *
 * @return 1 when the refresh was queued, 0 when a request is already in flight
 *         or queued.
 */
int catalog_sync_request(void)
{
	if (sync_state.connection || sync_state.pending ||
	    sync_state.ready_to_fetch)
		return 0;
	sync_state.pending = 1;
	sync_state.state = "pending";
	sync_state.message = "Catalog refresh queued";
	return 1;
}

/**
 * @brief Advances the catalog refresh state machine; called from the event
 * loop.
 *
 * On the first call it schedules the startup check 10 seconds out. While a
 * request is active it only enforces the deadline. Otherwise, when a manual
 * request is queued, a fetch is armed or the periodic refresh is due, it
 * reloads the settings and either marks the sync disabled (read-only, not opted
 * in, or SB_CATALOG_SYNC_DISABLED set) or starts the next request: a proxy
 * health check first, then the catalog fetch. Does no network work while idle.
 *
 * @param mgr Mongoose manager used for outgoing connections.
 */
void catalog_sync_tick(struct mg_mgr *mgr)
{
	uint64_t now = mg_millis();
	if (!sync_state.initialized) {
		sync_state.initialized = 1;
		sync_state.next_due = now + 10000;
#ifdef SB_CATALOG_TESTING
		if (getenv("SB_CATALOG_TEST_START_DELAY_MS"))
			sync_state.next_due =
				now + strtoul(getenv("SB_CATALOG_TEST_START_"
						     "DELAY_MS"),
					      NULL,
					      10);
#endif
		if (!sync_state.state) {
			sync_state.state = "pending";
			sync_state.message = "Startup release check scheduled";
		}
	}
	if (sync_state.connection) {
		if (!sync_state.done && now >= sync_state.deadline)
			sync_failed("Catalog request timed out");
		return;
	}
	if (!sync_state.pending && !sync_state.ready_to_fetch &&
	    now < sync_state.next_due)
		return;
	Settings settings;
	settings_load(&settings);
	if (settings.readonly || !settings.catalog_sync_enabled ||
	    getenv("SB_CATALOG_SYNC_DISABLED")) {
		sync_state.state = "disabled";
		sync_state.message =
			settings.readonly
				? "Catalog refresh disabled or read-only"
				: "Catalog refresh is disabled (enable it in "
				  "Settings)";
		sync_state.pending = sync_state.ready_to_fetch = 0;
		sync_state.next_due = now + REFRESH_MS;
		return;
	}
	int health = !sync_state.ready_to_fetch;
	sync_state.pending = sync_state.ready_to_fetch = 0;
	sync_connect(mgr, health);
}

/**
 * @brief Writes the refresh state as a JSON object for the management UI.
 *
 * Fields are state, message, busy, changed and last_success (Unix time, 0 if
 * never). Contains no credentials. Messages are static literals without
 * characters that need JSON escaping. Output is truncated to fit.
 *
 * @param out Buffer that receives the NUL-terminated JSON text.
 * @param capacity Size of out in bytes.
 */
void catalog_sync_status(char *out, size_t capacity)
{
	snprintf(out,
		 capacity,
		 "{\"state\":\"%s\",\"message\":\"%s\",\"busy\":%s,"
		 "\"changed\":%d,\"last_success\":%lld}",
		 sync_state.state ? sync_state.state : "pending",
		 sync_state.message ? sync_state.message
				    : "Startup release check scheduled",
		 sync_state.connection || sync_state.pending ||
				 sync_state.ready_to_fetch
			 ? "true"
			 : "false",
		 sync_state.changed,
		 (long long)sync_state.last_success);
}
