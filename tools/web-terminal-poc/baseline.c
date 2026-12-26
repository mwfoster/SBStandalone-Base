/* Non-operational Mongoose HTTP size baseline; no shell/terminal capability. */
#include "mongoose.h"

/**
 * @brief Answers every HTTP request with a 200 response and body "{}".
 *
 * @param c Mongoose connection that raised the event.
 * @param ev Mongoose event code; only MG_EV_HTTP_MSG is handled.
 * @param data Event data; unused.
 */
static void event(struct mg_connection *c, int ev, void *data)
{
	(void)data;
	if (ev == MG_EV_HTTP_MSG)
		mg_http_reply(c, 200, "", "{}");
}

/**
 * @brief Starts a loopback HTTP listener, polls once and tears it down.
 *
 * Exists only so the linker pulls in Mongoose's HTTP server code for size
 * comparison; it is never called by main().
 *
 * @return 0 on success; 1 when the listener on 127.0.0.1 cannot be created.
 */
int sb_baseline(void)
{
	struct mg_mgr mgr;
	mg_mgr_init(&mgr);
	if (!mg_http_listen(&mgr, "http://127.0.0.1:0", event, NULL))
		return 1;
	mg_mgr_poll(&mgr, 5);
	mg_mgr_free(&mgr);
	return 0;
}

/**
 * @brief Exits immediately; the binary exists only to be measured.
 *
 * @return Always 77, the conventional "skipped" test exit code.
 */
int main(void)
{
	return 77;
}
