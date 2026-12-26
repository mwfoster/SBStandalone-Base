/*
 * Virtual Radio sessions, remote input queues and capture coordination.
 *
 * Handles browser remote-control requests and the trusted Jive bridge that
 * delivers controls to the real interface. Uses remote_framebuffer.c for LCD
 * capture and auth.c to protect access and suppress protected PIN screens.
 */

#include "auth.h"
#include "../../common/run_dir.h"

#define _POSIX_C_SOURCE 200809L
#include "remote.h"
#include "remote_framebuffer.h"
#include "auth.h"
#include "firmware.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#if defined(SB_TARGET_RG35XXH)
#define REMOTE_PLATFORM "rg35xxh"
#elif defined(SB_TARGET_FAB4)
#define REMOTE_PLATFORM "fab4"
#else
#define REMOTE_PLATFORM "baby"
#endif

#define REMOTE_CLIENTS 4
#define REMOTE_QUEUE 32
#define LEASE_SECONDS 15

typedef struct {
	char id[49], source[12];
	time_t expires;
	unsigned long last_sequence;
	unsigned rate_count;
	time_t rate_second;
} Lease;

typedef struct {
	char control[20], phase[12];
	unsigned long sequence;
} Action;

static struct {
	Lease leases[REMOTE_CLIENTS];
	Action queue[REMOTE_QUEUE];
	unsigned qread, qwrite;
	RemoteFramebuffer fb;
	char capability[65], marker[256], bmp[256];
	uint64_t bmp_sequence;
	off_t bmp_size;
	time_t bmp_mtime, auto_fallback_until;
	char last_error[192];
} R;

/**
 * @brief Compares a Mongoose string with a C string for exact equality.
 *
 * @param a Length-delimited string to test.
 * @param b NUL-terminated string to compare against.
 * @return 1 when equal, 0 otherwise.
 */
static int eq(struct mg_str a, const char *b)
{
	return a.len == strlen(b) && !memcmp(a.buf, b, a.len);
}

/**
 * @brief Sends a JSON reply with no-store and Connection: close headers.
 *
 * @param c Connection to reply on.
 * @param code HTTP status code.
 * @param b JSON body, sent verbatim.
 */
static void json_reply(struct mg_connection *c, int code, const char *b)
{
	mg_http_reply(c,
		      code,
		      "Content-Type: application/json\r\nCache-Control: "
		      "no-store\r\nX-Content-Type-Options: "
		      "nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: "
		      "close\r\n",
		      "%s",
		      b);
}

/**
 * @brief Sends a JSON error reply {"error":"m"}.
 *
 * Escapes quotes and backslashes, drops control characters and truncates
 * the message to fit a 500-byte body.
 *
 * @param c Connection to reply on.
 * @param code HTTP status code.
 * @param m Error message.
 */
static void json_error(struct mg_connection *c, int code, const char *m)
{
	char b[500];
	size_t u = snprintf(b, sizeof b, "{\"error\":\"");
	for (; *m && u + 3 < sizeof b; m++) {
		if (*m == '\"' || *m == '\\')
			b[u++] = '\\';
		if ((unsigned char)*m >= 32)
			b[u++] = *m;
	}
	snprintf(b + u, sizeof b - u, "\"}");
	json_reply(c, code, b);
}

/**
 * @brief Copies a top-level string member of a JSON body into a buffer.
 *
 * @param b JSON document.
 * @param k Member name without the "$." prefix.
 * @param out Receives the value, truncated to fit, or an empty string when
 *            the member is missing or not a string.
 * @param n Size of @p out in bytes.
 */
static void field(struct mg_str b, const char *k, char *out, size_t n)
{
	char p[64], *v;
	snprintf(p, sizeof p, "$.%s", k);
	v = mg_json_get_str(b, p);
	if (v) {
		snprintf(out, n, "%s", v);
		free(v);
	} else
		out[0] = 0;
}

/**
 * @brief Checks that the request is same-origin; wraps auth_origin_ok().
 *
 * @param c Connection the request arrived on.
 * @param m Parsed HTTP request.
 * @return 1 when same-origin or without Origin, 0 otherwise.
 */
static int origin_ok(struct mg_connection *c, struct mg_http_message *m)
{
	return auth_origin_ok(c, m);
}

/**
 * @brief Reports whether the peer is exactly 127.0.0.1 or ::1.
 *
 * @param c Connection to inspect.
 * @return 1 for a loopback peer, 0 otherwise.
 */
static int loopback(struct mg_connection *c)
{
	static const unsigned char v4[4] = {127, 0, 0, 1};
	static const unsigned char v6[16] = {
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
	return c->rem.is_ip6 ? !memcmp(c->rem.ip, v6, 16)
			     : !memcmp(c->rem.ip, v4, 4);
}

/**
 * @brief Checks the X-Remote-Capability header against the stored secret.
 *
 * @param m Parsed HTTP request.
 * @return 1 when the header equals the capability, 0 otherwise.
 */
static int capability_ok(struct mg_http_message *m)
{
	struct mg_str *h = mg_http_get_header(m, "X-Remote-Capability");
	return h && h->len == strlen(R.capability) &&
	       !memcmp(h->buf, R.capability, h->len);
}

/**
 * @brief Reports whether a request comes from the trusted Jive applet.
 *
 * The caller must connect over loopback and present the capability token
 * from remote.capability.
 *
 * @param c Connection the request arrived on.
 * @param m Parsed HTTP request.
 * @return 1 when trusted, 0 otherwise.
 */
int remote_internal_authorized(struct mg_connection *c,
			       struct mg_http_message *m)
{
	return loopback(c) && capability_ok(m);
}

/**
 * @brief Checks a Virtual Radio client identifier.
 *
 * @param s Identifier to check.
 * @return 1 when it is 8-48 characters of [A-Za-z0-9_-], 0 otherwise.
 */
static int valid_id(const char *s)
{
	size_t n = strlen(s);
	if (n < 8 || n > 48)
		return 0;
	for (; *s; s++)
		if (!isalnum((unsigned char)*s) && *s != '-' && *s != '_')
			return 0;
	return 1;
}

/**
 * @brief Finds, or optionally creates, the lease for a client identifier.
 *
 * Expired leases are cleared while scanning.
 *
 * @param id Client identifier.
 * @param create Nonzero to claim a free slot when no lease exists.
 * @return Pointer into the static lease table, or NULL when not found and
 *         either @p create is zero or all REMOTE_CLIENTS slots are in use.
 */
static Lease *lease(const char *id, int create)
{
	Lease *empty = NULL;
	time_t now = time(NULL);
	for (int i = 0; i < REMOTE_CLIENTS; i++) {
		if (R.leases[i].expires <= now) {
			memset(&R.leases[i], 0, sizeof R.leases[i]);
			if (!empty)
				empty = &R.leases[i];
		}
		if (R.leases[i].id[0] && !strcmp(R.leases[i].id, id))
			return &R.leases[i];
		if (!R.leases[i].id[0] && !empty)
			empty = &R.leases[i];
	}
	if (create && empty) {
		snprintf(empty->id, sizeof empty->id, "%s", id);
		return empty;
	}
	return NULL;
}

/**
 * @brief Counts unexpired Virtual Radio leases.
 *
 * @return Number of active leases (0 to REMOTE_CLIENTS).
 */
static unsigned active_leases(void)
{
	unsigned n = 0;
	time_t now = time(NULL);
	for (int i = 0; i < REMOTE_CLIENTS; i++)
		if (R.leases[i].id[0] && R.leases[i].expires > now)
			n++;
	return n;
}

/**
 * @brief Reports whether any active client needs the BMP fallback frame.
 *
 * @return 1 when a client uses the "bmp" source, or "auto" during a
 *         framebuffer fallback window, 0 otherwise.
 */
static int bmp_requested(void)
{
	time_t now = time(NULL);
	for (int i = 0; i < REMOTE_CLIENTS; i++)
		if (R.leases[i].expires > now &&
		    (!strcmp(R.leases[i].source, "bmp") ||
		     (!strcmp(R.leases[i].source, "auto") &&
		      R.auto_fallback_until > now)))
			return 1;
	return 0;
}

/**
 * @brief Updates the run-directory files that tell Jive to serve the remote.
 *
 * Creates the remote-active marker while leases exist. Removes it and the
 * BMP fallback file when no lease is active or a pairing PIN is on screen, so
 * protected screens are never exported.
 */
static void marker(void)
{
	FILE *f;
	if (auth_pairing_protected()) {
		unlink(R.marker);
		unlink(R.bmp);
		R.bmp_mtime = 0;
		R.bmp_size = 0;
		return;
	}
	if (active_leases()) {
		if (access(R.marker, F_OK)) {
			f = fopen(R.marker, "w");
			if (f) {
				fputs("active\n", f);
				fclose(f);
			}
		}
	} else {
		unlink(R.marker);
		unlink(R.bmp);
		R.bmp_mtime = 0;
		R.bmp_size = 0;
	}
}

/**
 * @brief Generates a 64-character hex capability token from /dev/urandom.
 *
 * Falls back to "unavailable-<time>" when /dev/urandom cannot be read.
 *
 * @param out Receives the NUL-terminated token.
 */
static void random_token(char out[65])
{
	unsigned char b[32];
	FILE *f = fopen("/dev/urandom", "rb");
	if (!f || fread(b, 1, sizeof b, f) != sizeof b) {
		if (f)
			fclose(f);
		snprintf(out, 65, "unavailable-%lu", (unsigned long)time(NULL));
		return;
	}
	fclose(f);
	for (int i = 0; i < 32; i++)
		sprintf(out + i * 2, "%02x", b[i]);
}

/**
 * @brief Initializes Virtual Radio state and loads or creates the capability.
 *
 * Reads remote.capability from @p dir; when it is missing or shorter than 32
 * characters, a new token is generated and written with mode 0600. Stale
 * marker and BMP files are removed.
 *
 * @param dir Configuration directory, or NULL/empty for
 *            /mnt/storage/standalonebase.
 */
void remote_init(const char *dir)
{
	char path[300];
	FILE *f;
	memset(&R, 0, sizeof R);
	remote_fb_init(&R.fb);
	snprintf(R.marker, sizeof R.marker, "%s/remote-active", sb_run_dir());
	snprintf(R.bmp, sizeof R.bmp, "%s/remote-screen.bmp", sb_run_dir());
	snprintf(path,
		 sizeof path,
		 "%s/remote.capability",
		 dir && *dir ? dir : "/mnt/storage/standalonebase");
	f = fopen(path, "r");
	if (!f || fscanf(f, "%64s", R.capability) != 1 ||
	    strlen(R.capability) < 32) {
		if (f)
			fclose(f);
		random_token(R.capability);
		f = fopen(path, "w");
		if (f) {
			fprintf(f, "%s\n", R.capability);
			fclose(f);
			chmod(path, 0600);
		}
	} else
		fclose(f);
	unlink(R.marker);
	unlink(R.bmp);
}

/**
 * @brief Frees capture buffers and removes the marker and BMP files.
 */
void remote_free(void)
{
	remote_fb_free(&R.fb);
	unlink(R.marker);
	unlink(R.bmp);
}

/**
 * @brief Periodic hook that refreshes the remote-active marker.
 */
void remote_tick(void)
{
	marker();
}

/**
 * @brief Reads the client identifier from the JSON body or query string.
 *
 * The body member "client" is preferred; the "client" query variable is the
 * fallback.
 *
 * @param m Parsed HTTP request.
 * @param out Receives the identifier (possibly truncated).
 * @return 1 when the identifier is valid per valid_id(), 0 otherwise.
 */
static int session_id(struct mg_http_message *m, char out[49])
{
	field(m->body, "client", out, 49);
	if (!out[0]) {
		char q[49];
		if (mg_http_get_var(&m->query, "client", q, sizeof q) > 0) {
			memcpy(out, q, sizeof q);
			out[48] = 0;
		}
	}
	return valid_id(out);
}

/**
 * @brief Handles POST /api/remote/session: creates or renews a lease.
 *
 * The lease lasts LEASE_SECONDS and records the requested capture source
 * ("auto", "fb0", "fb1" or "bmp"; anything else becomes "auto").
 *
 * @param c Connection to reply on.
 * @param m Parsed HTTP request.
 * @param readonly Nonzero when management is read-only; reported to the
 *                 client only.
 */
static void
handle_session(struct mg_connection *c, struct mg_http_message *m, int readonly)
{
	char id[49], source[12];
	Lease *l;
	if (!origin_ok(c, m)) {
		json_error(c, 403, "Cross-origin request rejected");
		return;
	}
	if (!session_id(m, id)) {
		json_error(c, 400, "Invalid client identifier");
		return;
	}
	field(m->body, "source", source, sizeof source);
	if (strcmp(source, "auto") && strcmp(source, "fb0") &&
	    strcmp(source, "fb1") && strcmp(source, "bmp"))
		snprintf(source, sizeof source, "auto");
	l = lease(id, 1);
	if (!l) {
		json_error(c, 429, "Too many Virtual Radio clients");
		return;
	}
	l->expires = time(NULL) + LEASE_SECONDS;
	snprintf(l->source, sizeof l->source, "%s", source);
	marker();
	char b[180];
	snprintf(b,
		 sizeof b,
		 "{\"ok\":true,\"lease_seconds\":%d,\"readonly\":%s}",
		 LEASE_SECONDS,
		 readonly ? "true" : "false");
	json_reply(c, 200, b);
}

/**
 * @brief Checks that a control name and press phase form an allowed event.
 *
 * Buttons accept "short", volume keys also "repeat", and all but the encoder
 * rotations accept "long". Fab4 builds also accept touch_X_Y within 480x272
 * with phase down, drag, up, tap or hold.
 *
 * @param c Control name.
 * @param p Phase name.
 * @return 1 when allowed, 0 otherwise.
 */
static int valid_control(const char *c, const char *p)
{
#ifdef SB_TARGET_FAB4
	unsigned x, y;
	int end = 0;
	if (sscanf(c, "touch_%u_%u%n", &x, &y, &end) == 2 && end > 0 &&
	    !c[end]) {
		if (x >= 480 || y >= 272)
			return 0;
		return !strcmp(p, "down") || !strcmp(p, "drag") ||
		       !strcmp(p, "up") || !strcmp(p, "tap") ||
		       !strcmp(p, "hold");
	}
#endif
	static const char *controls[] = {"home",
					 "back",
					 "encoder_cw",
					 "encoder_ccw",
					 "encoder_press",
					 "play",
					 "pause",
					 "volume_up",
					 "volume_down",
					 "power",
					 "preset_1",
					 "preset_2",
					 "preset_3",
					 "preset_4",
					 "preset_5",
					 "preset_6"};
	int found = 0;
	for (size_t i = 0; i < sizeof controls / sizeof controls[0]; i++)
		if (!strcmp(c, controls[i]))
			found = 1;
	if (!found)
		return 0;
	if (!strcmp(p, "short"))
		return 1;
	if (!strcmp(p, "repeat"))
		return !strcmp(c, "volume_up") || !strcmp(c, "volume_down");
	if (strcmp(p, "long"))
		return 0;
	return strcmp(c, "encoder_cw") && strcmp(c, "encoder_ccw");
}

/**
 * @brief Checks a capture source name from the frame query string.
 *
 * @param s Source name.
 * @return 1 for auto, fb0, fb1, fb0p0, fb0p1, fb1p0, fb1p1 or bmp,
 *         0 otherwise.
 */
static int valid_source(const char *s)
{
	return !strcmp(s, "auto") || !strcmp(s, "fb0") || !strcmp(s, "fb1") ||
	       !strcmp(s, "fb0p0") || !strcmp(s, "fb0p1") ||
	       !strcmp(s, "fb1p0") || !strcmp(s, "fb1p1") || !strcmp(s, "bmp");
}

/**
 * @brief Handles POST /api/remote/input: queues one remote-control event.
 *
 * Rejects the event while firmware authorization locks remote controls
 * (also flushing the queue), in read-only mode, for cross-origin requests and
 * without an active lease. Sequence numbers at or below the last accepted one
 * are acknowledged as duplicates. Limited to 30 events per second per client
 * and REMOTE_QUEUE - 1 queued events.
 *
 * @param c Connection to reply on.
 * @param m Parsed request with JSON {client, control, phase, sequence}.
 * @param readonly Nonzero when management is read-only.
 */
static void
handle_input(struct mg_connection *c, struct mg_http_message *m, int readonly)
{
	if (firmware_remote_locked()) {
		R.qread = R.qwrite;
		json_error(c,
			   423,
			   "Remote controls are locked for physical firmware "
			   "authorization");
		return;
	}
	char id[49], control[20], phase[12];
	double seqd = 0;
	Lease *l;
	unsigned next;
	if (readonly) {
		json_error(c, 403, "Web management is read-only");
		return;
	}
	if (!origin_ok(c, m)) {
		json_error(c, 403, "Cross-origin request rejected");
		return;
	}
	if (!session_id(m, id) || (l = lease(id, 0)) == NULL) {
		json_error(c, 409, "Virtual Radio session is not active");
		return;
	}
	field(m->body, "control", control, sizeof control);
	field(m->body, "phase", phase, sizeof phase);
	if (!mg_json_get_num(m->body, "$.sequence", &seqd) || seqd < 1 ||
	    seqd > 4294967295.0 || !valid_control(control, phase)) {
		json_error(c, 400, "Invalid remote-control event");
		return;
	}
	unsigned long seq = (unsigned long)seqd;
	if (seq <= l->last_sequence) {
		json_reply(c, 200, "{\"ok\":true,\"duplicate\":true}");
		return;
	}
	time_t now = time(NULL);
	if (l->rate_second != now) {
		l->rate_second = now;
		l->rate_count = 0;
	}
	if (++l->rate_count > 30) {
		json_error(c, 429, "Remote-control rate limit exceeded");
		return;
	}
	next = (R.qwrite + 1U) % REMOTE_QUEUE;
	if (next == R.qread) {
		json_error(c, 503, "Remote-control queue is full");
		return;
	}
	snprintf(R.queue[R.qwrite].control,
		 sizeof R.queue[R.qwrite].control,
		 "%s",
		 control);
	snprintf(R.queue[R.qwrite].phase,
		 sizeof R.queue[R.qwrite].phase,
		 "%s",
		 phase);
	R.queue[R.qwrite].sequence = seq;
	R.qwrite = next;
	l->last_sequence = seq;
	json_reply(c, 202, "{\"ok\":true}");
}

/**
 * @brief Sends a captured frame as raw pixels with describing headers.
 *
 * Headers carry size, format (RGB565 or BGRX8888), orientation, sequence,
 * timestamp and capture time. The connection is closed after sending.
 *
 * @param c Connection to reply on.
 * @param f Captured frame; f->pixels must hold f->length bytes.
 */
static void raw_frame(struct mg_connection *c, RemoteFrame *f)
{
	mg_printf(
		c,
		"HTTP/1.1 200 OK\r\nContent-Type: "
		"%s\r\nContent-Length: %lu\r\nCache-Control: "
		"no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Width: "
		"%u\r\nX-Frame-Height: %u\r\nX-Frame-Stride: "
		"%u\r\nX-Frame-Format: %s\r\nX-Frame-Byte-Order: "
		"little-endian\r\nX-Frame-Orientation: "
		"%s\r\nX-Frame-Sequence: "
		"%llu\r\nX-Frame-Timestamp: %llu\r\nX-Capture-Us: "
		"%llu\r\nX-Framebuffer: %s\r\nX-Framebuffer-Page: "
		"%u\r\nConnection: close\r\n\r\n",
		f->bpp == 32 ? "application/x-bgrx8888"
			     : "application/x-rgb565",
		(unsigned long)f->length,
		f->width,
		f->height,
		f->stride,
		f->bpp == 32 ? "BGRX8888" : "RGB565",
		f->bpp == 32 ? "logical-landscape" : "physical-portrait",
		(unsigned long long)f->sequence,
		(unsigned long long)f->captured_ms,
		(unsigned long long)f->capture_us,
		f->device,
		f->page);
	mg_send(c, f->pixels, f->length);
	c->is_draining = 1;
}

/**
 * @brief Serves the Jive-written BMP fallback screenshot.
 *
 * The sequence number advances whenever the file's mtime or size changes.
 * Replies 204 when the client already has the current sequence.
 *
 * @param c Connection to reply on.
 * @param m Parsed HTTP request.
 * @param after Sequence number the client already displays.
 * @return 0 when a reply was sent, -1 when no usable BMP exists (the reason is
 *         stored in R.last_error and nothing is sent).
 */
static int serve_bmp(struct mg_connection *c,
		     struct mg_http_message *m,
		     unsigned long after)
{
	struct stat st;
	if (stat(R.bmp, &st) || !S_ISREG(st.st_mode) || st.st_size < 54 ||
	    st.st_size > 2 * 1024 * 1024) {
		snprintf(R.last_error,
			 sizeof R.last_error,
			 "BMP fallback frame is not available");
		return -1;
	}
	if (st.st_mtime != R.bmp_mtime || st.st_size != R.bmp_size) {
		R.bmp_mtime = st.st_mtime;
		R.bmp_size = st.st_size;
		R.bmp_sequence++;
	}
	if (after == R.bmp_sequence) {
		mg_http_reply(
			c,
			204,
			"Cache-Control: no-store\r\nConnection: close\r\n",
			"");
		return 0;
	}
	char extra[200];
	snprintf(extra,
		 sizeof extra,
		 "Content-Type: image/bmp\r\nCache-Control: "
		 "no-store\r\nX-Frame-Sequence: %llu\r\nX-Capture-Backend: "
		 "bmp\r\n",
		 (unsigned long long)R.bmp_sequence);
	struct mg_http_serve_opts o = {0};
	o.extra_headers = extra;
	mg_http_serve_file(c, m, R.bmp, &o);
	return 0;
}

/**
 * @brief Handles GET /api/remote/frame: returns the current LCD frame.
 *
 * Requires an active lease and refuses (423) while a pairing PIN is shown.
 * For source "auto", a failed framebuffer capture falls back to the BMP file
 * and keeps preferring it for 5 seconds. Replies 204 when the frame sequence
 * equals the client's "after" value.
 *
 * @param c Connection to reply on.
 * @param m Parsed request with client, source and after query variables.
 */
static void handle_frame(struct mg_connection *c, struct mg_http_message *m)
{
	char id[49], source[12], a[32];
	unsigned long after = 0;
	RemoteFrame f;
	if (auth_pairing_protected()) {
		json_error(c, 423, "Protected screen");
		return;
	}
	if (!session_id(m, id) || !lease(id, 0)) {
		json_error(c, 409, "Virtual Radio session is not active");
		return;
	}
	if (mg_http_get_var(&m->query, "source", source, sizeof source) <= 0)
		snprintf(source, sizeof source, "auto");
	if (!valid_source(source)) {
		json_error(c, 400, "Invalid capture source");
		return;
	}
	if (mg_http_get_var(&m->query, "after", a, sizeof a) > 0)
		after = strtoul(a, NULL, 10);
	if (!strcmp(source, "bmp")) {
		if (serve_bmp(c, m, after))
			json_error(c, 503, R.last_error);
		return;
	}
	if (remote_fb_capture(&R.fb, source, &f)) {
		snprintf(R.last_error,
			 sizeof R.last_error,
			 "%s",
			 remote_fb_error(&R.fb));
		if (!strcmp(source, "auto")) {
			R.auto_fallback_until = time(NULL) + 5;
			if (!serve_bmp(c, m, after))
				return;
		}
		json_error(c, 503, R.last_error);
		return;
	}
	if (!strcmp(source, "auto"))
		R.auto_fallback_until = 0;
	R.last_error[0] = 0;
	if (after == f.sequence) {
		mg_http_reply(
			c,
			204,
			"Cache-Control: no-store\r\nConnection: close\r\n",
			" ");
		return;
	}
	raw_frame(c, &f);
}

/**
 * @brief Sends the Virtual Radio status JSON.
 *
 * Reports platform, active clients, BMP demand, whether the Jive bridge
 * heartbeat is younger than 4 seconds, frame sequence, queue depth and the
 * last capture error.
 *
 * @param c Connection to reply on.
 */
static void status(struct mg_connection *c)
{
	char b[700], heartbeat[300];
	struct stat st;
	int bridge;
	snprintf(heartbeat,
		 sizeof heartbeat,
		 "%s/remote-bridge-heartbeat",
		 sb_run_dir());
	bridge = !stat(heartbeat, &st) && time(NULL) - st.st_mtime < 4;
	snprintf(b,
		 sizeof b,
		 "{\"platform\":\"" REMOTE_PLATFORM
		 "\",\"clients\":%u,\"capture_active\":%s,\"bmp_requested\":%s,"
		 "\"jive_bridge\":%s,\"frame_sequence\":%llu,\"queue_depth\":%"
		 "u,\"last_error\":\"%s\"}",
		 active_leases(),
		 active_leases() ? "true" : "false",
		 bmp_requested() ? "true" : "false",
		 bridge ? "true" : "false",
		 (unsigned long long)R.fb.sequence,
		 (R.qwrite + REMOTE_QUEUE - R.qread) % REMOTE_QUEUE,
		 R.last_error);
	json_reply(c, 200, b);
}

/**
 * @brief Drains queued remote-control events for the Jive bridge.
 *
 * Replies text/plain with "@bmp" and "@protected" status lines followed by
 * one "control<TAB>phase<TAB>sequence" line per event, as many as fit in
 * 4 KiB. The queue is flushed first while firmware authorization locks remote
 * controls.
 *
 * @param c Connection to reply on.
 */
static void actions(struct mg_connection *c)
{
	if (firmware_remote_locked())
		R.qread = R.qwrite;
	char b[4096];
	int protected = auth_pairing_protected();
	size_t n = (size_t)snprintf(b,
				    sizeof b,
				    "@bmp\t%d\n@protected\t%d\n",
				    protected ? 0 : (bmp_requested() ? 1 : 0),
				    protected ? 1 : 0);
	while (R.qread != R.qwrite && n + 80 < sizeof b) {
		Action *a = &R.queue[R.qread];
		n += (size_t)snprintf(b + n,
				      sizeof b - n,
				      "%s\t%s\t%lu\n",
				      a->control,
				      a->phase,
				      a->sequence);
		R.qread = (R.qread + 1U) % REMOTE_QUEUE;
	}
	mg_http_reply(c,
		      200,
		      "Content-Type: text/plain\r\nCache-Control: "
		      "no-store\r\nConnection: close\r\n",
		      "%.*s",
		      (int)n,
		      b);
}

/**
 * @brief Dispatches a Virtual Radio API request and sends the reply.
 *
 * /api/remote/actions is reserved for the trusted Jive bridge. Other
 * /api/remote/ endpoints are session (POST), input (POST), frame (GET) and
 * status (GET); bodies over 512 bytes are rejected with 413.
 *
 * @param c Connection to reply on.
 * @param m Parsed HTTP request.
 * @param readonly Nonzero when management is read-only.
 * @return 1 when the URI is a remote endpoint and was answered, 0 otherwise.
 */
int remote_handle(struct mg_connection *c,
		  struct mg_http_message *m,
		  int readonly)
{
	if (eq(m->uri, "/api/remote/actions")) {
		if (!loopback(c) || !capability_ok(m)) {
			json_error(c, 403, "Jive bridge authentication failed");
			return 1;
		}
		actions(c);
		return 1;
	}
	if (strncmp(m->uri.buf, "/api/remote/", 12) || m->uri.len < 12)
		return 0;
	if (m->body.len > 512) {
		json_error(c, 413, "Remote request body is too large");
		return 1;
	}
	if (eq(m->uri, "/api/remote/session") && eq(m->method, "POST")) {
		handle_session(c, m, readonly);
		return 1;
	}
	if (eq(m->uri, "/api/remote/input") && eq(m->method, "POST")) {
		handle_input(c, m, readonly);
		return 1;
	}
	if (eq(m->uri, "/api/remote/frame") && eq(m->method, "GET")) {
		handle_frame(c, m);
		return 1;
	}
	if (eq(m->uri, "/api/remote/status") && eq(m->method, "GET")) {
		status(c);
		return 1;
	}
	json_error(c, 404, "Remote endpoint not found");
	return 1;
}
