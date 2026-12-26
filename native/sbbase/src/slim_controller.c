/* SlimProto frame parsing and building, plus the transport and physical
 * playback ownership state machines used by sbbase. Pure logic: no I/O,
 * allocation or threads. */
#include "slim_controller.h"
#include "sbbase.h"
#include <stdio.h>
#include <string.h>

/**
 * @brief Reads a big-endian 16-bit value.
 *
 * @param p Two readable bytes, most significant first; not NULL.
 * @return The decoded value.
 */
static uint16_t be16(const unsigned char *p)
{
	return (uint16_t)((p[0] << 8) | p[1]);
}

/**
 * @brief Reads a big-endian 32-bit value.
 *
 * @param p Four readable bytes, most significant first; not NULL.
 * @return The decoded value.
 */
static uint32_t be32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

/**
 * @brief Writes a 32-bit value in big-endian byte order.
 *
 * @param p Four writable bytes that receive the value; not NULL.
 * @param n Value to store.
 */
static void put32(unsigned char *p, uint32_t n)
{
	p[0] = (unsigned char)(n >> 24);
	p[1] = (unsigned char)(n >> 16);
	p[2] = (unsigned char)(n >> 8);
	p[3] = (unsigned char)n;
}

/**
 * @brief Copies one HELO capability value into a fixed string field.
 *
 * A capability may appear more than once only with an identical value: if
 * out already holds a string, the new value must match it exactly.
 *
 * @param out NUL-terminated destination; empty on first use. Overwritten
 *            only on success.
 * @param cap Size of out in bytes, including the terminator.
 * @param p Value bytes (not NUL-terminated).
 * @param n Length of the value in bytes.
 * @return 1 when stored, 0 when the value is empty, does not fit, or
 *         conflicts with an earlier value.
 */
static int field(char *out, size_t cap, const char *p, size_t n)
{
	if (!n || n >= cap ||
	    (out[0] && (strlen(out) != n || memcmp(out, p, n))))
		return 0;
	memcpy(out, p, n);
	out[n] = 0;
	return 1;
}

/**
 * @brief Parses and validates a SlimProto HELO payload.
 *
 * Accepts the 20-byte legacy header or the 36-byte header with a UUID,
 * followed by an optional comma-separated printable capability list. The
 * device ID must be non-zero, the MAC must be a non-zero unicast address and
 * the locale two uppercase letters. mp3, flc and ogg set codec bits; Model=
 * and Firmware= fill their string fields. h must be zeroed by the caller.
 *
 * @param p Payload bytes; not NULL.
 * @param n Payload length in bytes.
 * @param h Output hello record; partially written even when parsing fails.
 * @return 1 when the payload is valid, 0 otherwise.
 */
static int hello(const unsigned char *p, size_t n, sb_slim_hello *h)
{
	size_t fixed = n == 20 ? 20 : 36, offset = fixed == 20 ? 8 : 24;
	unsigned any = 0;
	if (n < fixed || n - fixed > SB_SLIM_CAPS_MAX || !p[0] || (p[2] & 1))
		return 0;
	for (size_t i = 2; i < 8; i++)
		any |= p[i];
	if (!any)
		return 0;
	h->device = p[0];
	h->revision = p[1];
	memcpy(h->mac, p + 2, 6);
	if (fixed == 36) {
		memcpy(h->uuid, p + 8, 16);
		h->has_uuid = 1;
	}
	h->flags = be16(p + offset);
	h->reconnect = !!(h->flags & 0x4000);
	h->bytes_received =
		((uint64_t)be32(p + offset + 2) << 32) | be32(p + offset + 6);
	for (size_t i = 0; i < 2; i++) {
		unsigned c = p[offset + 10 + i];
		if (c < 'A' || c > 'Z')
			return 0;
		h->locale[i] = (char)c;
	}
	for (size_t i = fixed; i < n; i++)
		if (p[i] < 32 || p[i] > 126)
			return 0;
	memcpy(h->capabilities, p + fixed, n - fixed);
	const char *t = h->capabilities;
	while (*t) {
		const char *end = strchr(t, ',');
		size_t len = end ? (size_t)(end - t) : strlen(t);
		if (!len)
			return 0;
		if (len == 3 && !memcmp(t, "mp3", 3))
			h->codecs |= SB_SLIM_CODEC_MP3;
		if (len == 3 && !memcmp(t, "flc", 3))
			h->codecs |= SB_SLIM_CODEC_FLAC;
		if (len == 3 && !memcmp(t, "ogg", 3))
			h->codecs |= SB_SLIM_CODEC_VORBIS;
		if (len >= 6 && !memcmp(t, "Model=", 6) &&
		    !field(h->model, sizeof h->model, t + 6, len - 6))
			return 0;
		if (len >= 9 && !memcmp(t, "Firmware=", 9) &&
		    !field(h->firmware, sizeof h->firmware, t + 9, len - 9))
			return 0;
		if (!end)
			break;
		t = end + 1;
		if (!*t)
			return 0;
	}
	return 1;
}

/**
 * @brief Decodes one client-to-server SlimProto frame into an event.
 *
 * Handles HELO, STAT (51, 53 or 57 bytes, fullness must not exceed size),
 * RESP (a single strict HTTP/1.x status line plus headers ending in one
 * CRLF CRLF) and DSCO (reason 0..4). out is written only on success.
 *
 * @param op Four-byte opcode, not NUL-terminated; not NULL.
 * @param p Payload bytes; may be NULL only when n is 0.
 * @param n Payload length in bytes.
 * @param out Receives the decoded event on success; not NULL.
 * @return 1 for a valid frame, 0 for an unsupported opcode, -1 for invalid
 *         arguments or a malformed payload.
 */
int sb_slim_parse(const char op[4],
		  const unsigned char *p,
		  size_t n,
		  sb_slim_event *out)
{
	sb_slim_event e;
	if (!op || !out || (!p && n))
		return -1;
	memset(&e, 0, sizeof e);
	if (!memcmp(op, "HELO", 4)) {
		e.kind = SB_SLIM_HELO;
		if (!p || !hello(p, n, &e.hello))
			return -1;
	} else if (!memcmp(op, "STAT", 4)) {
		if (!p || (n != 51 && n != 53 && n != 57))
			return -1;
		e.kind = SB_SLIM_STAT;
		for (size_t i = 0; i < 4; i++)
			if (p[i] < 32 || p[i] > 126)
				return -1;
		memcpy(e.code, p, 4);
		e.decode_size = be32(p + 7);
		e.decode_full = be32(p + 11);
		e.bytes_received =
			((uint64_t)be32(p + 15) << 32) | be32(p + 19);
		e.signal = be16(p + 23);
		e.jiffies = be32(p + 25);
		e.output_size = be32(p + 29);
		e.output_full = be32(p + 33);
		e.voltage = be16(p + 41);
		e.elapsed_ms = be32(p + 43);
		e.server_timestamp = be32(p + 47);
		if (n >= 53)
			e.error_code = be16(p + 51);
		if (e.decode_full > e.decode_size ||
		    e.output_full > e.output_size)
			return -1;
	} else if (!memcmp(op, "RESP", 4)) {
		if (!p || n < 16 || n > SB_SLIM_HTTP_MAX ||
		    memcmp(p, "HTTP/1.", 7) || (p[7] != '0' && p[7] != '1') ||
		    p[8] != ' ' || p[9] < '1' || p[9] > '5' || p[10] < '0' ||
		    p[10] > '9' || p[11] < '0' || p[11] > '9' || p[12] != ' ' ||
		    memcmp(p + n - 4, "\r\n\r\n", 4))
			return -1;
		for (size_t i = 0; i < n; i++) {
			if (!p[i] ||
			    (p[i] < 32 && p[i] != '\r' && p[i] != '\n' &&
			     p[i] != '\t') ||
			    p[i] == 127)
				return -1;
			if ((p[i] == '\r' &&
			     (i + 1 == n || p[i + 1] != '\n')) ||
			    (p[i] == '\n' && (!i || p[i - 1] != '\r')))
				return -1;
			if (i + 4 < n && !memcmp(p + i, "\r\n\r\n", 4))
				return -1;
		}
		e.kind = SB_SLIM_RESP;
		e.http_status = (uint16_t)((p[9] - '0') * 100 +
					   (p[10] - '0') * 10 + p[11] - '0');
	} else if (!memcmp(op, "DSCO", 4)) {
		if (!p || n != 1 || p[0] > 4)
			return -1;
		e.kind = SB_SLIM_DSCO;
		e.reason = p[0];
	} else
		return 0;
	*out = e;
	return 1;
}

/**
 * @brief Builds a server-to-client strm frame.
 *
 * For 's' (start) the frame always points the player at
 * GET /music/stream/<token> on 127.0.0.1:port; the token must be exactly 64
 * lowercase hex digits and no caller-supplied host or header is accepted.
 * Other commands take no start record and carry arg in the replay-gain /
 * interval field; 'q' and 'f' require arg to be 0.
 *
 * @param cmd Command: one of s, p, u, q, f or t.
 * @param arg Interval or timestamp for p, u and t; must be 0 for q and f.
 * @param s Start parameters for 's' (codec m, f or o; port 1..65535;
 *          thresholds 0..255); must be NULL for every other command.
 * @param out Buffer that receives the framed message; not NULL.
 * @param cap Size of out in bytes.
 * @return Frame length in bytes, or 0 when an argument is invalid or out
 *         is too small.
 */
size_t sb_slim_strm(char cmd,
		    uint32_t arg,
		    const sb_slim_start *s,
		    unsigned char *out,
		    size_t cap)
{
	unsigned char p[256] = {0};
	size_t n = 24;
	if (!strchr("spuqft", cmd) || !cmd || !out)
		return 0;
	p[0] = (unsigned char)cmd;
	p[1] = '0';
	p[2] = 'm';
	memset(p + 3, '?', 4);
	p[10] = '0';
	if (cmd == 's') {
		if (!s || !strchr("mfo", s->codec) || !s->codec || !s->port ||
		    s->port > 65535 || s->threshold_kib > 255 ||
		    s->output_threshold > 255 || s->token[64] != 0)
			return 0;
		for (size_t i = 0; i < 64; i++)
			if (!((s->token[i] >= '0' && s->token[i] <= '9') ||
			      (s->token[i] >= 'a' && s->token[i] <= 'f')))
				return 0;
		p[1] = '1';
		p[2] = (unsigned char)s->codec;
		p[7] = (unsigned char)s->threshold_kib;
		p[12] = (unsigned char)s->output_threshold;
		p[18] = (unsigned char)(s->port >> 8);
		p[19] = (unsigned char)s->port;
		p[20] = 127;
		p[23] = 1; /* explicit loopback, not arbitrary caller address */
		int written = snprintf((char *)p + 24,
				       sizeof p - 24,
				       "GET /music/stream/%s HTTP/1.0\r\nHost: "
				       "127.0.0.1\r\nConnection: close\r\n\r\n",
				       s->token);
		if (written < 0 || (size_t)written >= sizeof p - 24)
			return 0;
		n += (size_t)written;
	} else {
		if (s || ((cmd == 'q' || cmd == 'f') && arg))
			return 0;
		put32(p + 14, arg);
	}
	return sb_server_frame("strm", p, n, out, cap);
}

/**
 * @brief Builds a server-to-client audg (volume gain) frame.
 *
 * Writes the legacy 8.8 gains (value >> 9) followed by the 16.16 gains and
 * a sequence number; the digital-volume and preamp bytes stay zero.
 *
 * @param l Left channel gain in 16.16 fixed point, 0..65536.
 * @param r Right channel gain in 16.16 fixed point, 0..65536.
 * @param seq Sequence number echoed by the player.
 * @param out Buffer that receives the framed message; not NULL.
 * @param cap Size of out in bytes.
 * @return Frame length in bytes, or 0 when a gain is out of range, out is
 *         NULL or out is too small.
 */
size_t sb_slim_audg(
	uint32_t l, uint32_t r, uint32_t seq, unsigned char *out, size_t cap)
{
	unsigned char p[22] = {0};
	if (l > 65536 || r > 65536 || !out)
		return 0;
	put32(p, l >> 9);
	put32(p + 4, r >> 9); /* old 8.8 + precise 16.16 */
	put32(p + 10, l);
	put32(p + 14, r);
	put32(p + 18, seq);
	return sb_server_frame("audg", p, sizeof p, out, cap);
}

/**
 * @brief Builds a server-to-client aude frame enabling or disabling outputs.
 *
 * Both the S/PDIF and DAC enable bytes are set to the same value.
 *
 * @param enabled 1 to enable audio outputs, 0 to disable them.
 * @param out Buffer that receives the framed message; not NULL.
 * @param cap Size of out in bytes.
 * @return Frame length in bytes, or 0 when enabled is not 0 or 1, out is
 *         NULL or out is too small.
 */
size_t sb_slim_aude(unsigned enabled, unsigned char *out, size_t cap)
{
	unsigned char p[2];
	if (enabled > 1 || !out)
		return 0;
	p[0] = p[1] = (unsigned char)enabled;
	return sb_server_frame("aude", p, 2, out, cap);
}

/**
 * @brief Builds a server-to-client cont frame with an all-zero payload.
 *
 * No ICY metadata interval, loop flag or GUID is ever sent.
 *
 * @param out Buffer that receives the framed message; may be NULL.
 * @param cap Size of out in bytes.
 * @return Frame length in bytes, or 0 when out is NULL or too small.
 */
size_t sb_slim_cont(unsigned char *out, size_t cap)
{
	const unsigned char p[7] = {0};
	return out ? sb_server_frame("cont", p, 7, out, cap) : 0;
}

/**
 * @brief Compares two stream identities for exact equality.
 *
 * @param a First identity; may be NULL.
 * @param b Second identity; may be NULL.
 * @return Nonzero when both are non-NULL, a has a non-zero epoch and every
 *         generation and the track match; otherwise 0.
 */
static int id_equal(const sb_music_stream_id *a, const sb_music_stream_id *b)
{
	return a && b && a->epoch && a->epoch == b->epoch &&
	       a->owner_generation == b->owner_generation &&
	       a->connection_generation == b->connection_generation &&
	       a->media_generation == b->media_generation &&
	       sb_music_track_equal(&a->track, &b->track);
}

/**
 * @brief Moves the transport into a terminal state for its current stream.
 *
 * Records event on the stream guard (counting a terminal notification when
 * it is accepted), sets SB_T_ERROR for a non-zero error or SB_T_STOPPED
 * otherwise, clears any pending command and deadline and bumps the revision.
 *
 * @param t Transport to update; not NULL.
 * @param error Terminal error, or SB_T_OK for a clean stop or drain.
 * @param event Terminal music event recorded on the stream guard.
 */
static void
terminal(sb_transport *t, sb_transport_error error, sb_music_event event)
{
	if (sb_music_stream_event(&t->stream, &t->stream.id, event))
		t->terminal_notifications++;
	t->error = error;
	t->state = error ? SB_T_ERROR : SB_T_STOPPED;
	t->pending = 0;
	t->deadline_ms = 0;
	t->revision++;
}

/**
 * @brief Initialises a SlimProto transport state machine.
 *
 * @param t Transport to clear and initialise; may be NULL.
 * @param enabled Nonzero to enable the transport; when 0 nothing is done.
 * @return 1 when initialised, 0 when t is NULL or enabled is 0.
 */
int sb_transport_init(sb_transport *t, int enabled)
{
	if (!t || !enabled)
		return 0;
	memset(t, 0, sizeof *t);
	t->enabled = 1;
	t->revision = 1;
	return 1;
}

/**
 * @brief Attaches a newly connected player to the transport.
 *
 * Copies the HELO record, resets all per-connection and per-stream state and
 * enters SB_T_CONNECTED. Connection IDs must strictly increase.
 *
 * @param t Enabled, detached transport.
 * @param c Connection generation; non-zero and greater than any earlier one.
 * @param h Parsed HELO from the player; copied.
 * @return 1 when attached, 0 when refused.
 */
int sb_transport_attach(sb_transport *t, uint64_t c, const sb_slim_hello *h)
{
	if (!t || !t->enabled || !h || !c || c <= t->last_connection ||
	    t->attached)
		return 0;
	t->hello = *h;
	t->connection = t->last_connection = c;
	t->attached = 1;
	t->state = SB_T_CONNECTED;
	t->quiescent = t->used_connection = t->have_jiffies = 0;
	t->seen_progress = 0;
	memset(t->last_status, 0, sizeof t->last_status);
	memset(&t->stream, 0, sizeof t->stream);
	t->error = SB_T_OK;
	t->deadline_ms = 0;
	t->pending = 0;
	t->revision++;
	return 1;
}

/**
 * @brief Detaches the player connection from the transport.
 *
 * An active stream without a terminal event is failed with
 * SB_T_CONNECTION_LOST first. Ignored when c is not the attached connection.
 *
 * @param t Transport; may be NULL.
 * @param c Connection generation being torn down.
 */
void sb_transport_detach(sb_transport *t, uint64_t c)
{
	if (!t || !t->enabled || !t->attached || c != t->connection)
		return;
	if (t->stream.id.epoch && !t->stream.terminal_seen)
		terminal(t, SB_T_CONNECTION_LOST, SB_EVENT_FAILED);
	t->attached = t->quiescent = 0;
	t->state = SB_T_DISCONNECTED;
	t->deadline_ms = 0;
	t->revision++;
}

/**
 * @brief Records that the attached player is confirmed idle for an owner.
 *
 * Binds the connection to owner and enters SB_T_IDLE, which is required
 * before a stream can be prepared. Refused once the connection has carried a
 * stream until sb_transport_release_stream() frees it.
 *
 * @param t Attached transport.
 * @param c Connection generation; must match the attached connection.
 * @param owner Non-zero owner generation that will issue the stream.
 * @return 1 when recorded, 0 when refused.
 */
int sb_transport_quiescent(sb_transport *t, uint64_t c, uint64_t owner)
{
	if (!t || !t->enabled || !t->attached || c != t->connection || !owner ||
	    t->used_connection)
		return 0;
	t->owner_generation = owner;
	t->quiescent = 1;
	t->state = SB_T_IDLE;
	t->revision++;
	return 1;
}

/**
 * @brief Starts a new stream on a quiescent connection.
 *
 * The identity must name the attached connection and owner, carry a fresh
 * epoch and a valid track, and the codec must be advertised in the player's
 * HELO. On success the stream guard is reset, the connection is marked used,
 * the state becomes SB_T_PREPARING and a 10 s deadline is armed.
 *
 * @param t Attached, quiescent transport.
 * @param id Identity of the new stream; copied.
 * @param codec SlimProto codec: 'm' (MP3), 'f' (FLAC) or 'o' (Vorbis).
 * @param now Current monotonic time in milliseconds.
 * @return 1 when the stream is prepared, 0 when refused.
 */
int sb_transport_prepare(sb_transport *t,
			 const sb_music_stream_id *id,
			 char codec,
			 uint64_t now)
{
	unsigned bit = codec == 'm'   ? 1
		       : codec == 'f' ? 2
		       : codec == 'o' ? 4
				      : 0;
	if (!t || !t->enabled || !id || !t->attached || !t->quiescent ||
	    t->used_connection || id->connection_generation != t->connection ||
	    id->owner_generation != t->owner_generation || !id->epoch ||
	    id->epoch <= t->last_epoch || !id->media_generation ||
	    !sb_music_track_valid(&id->track) ||
	    !sb_music_source_equal(&id->track.source, &id->track.source) ||
	    now > UINT64_MAX - 10000)
		return 0;
	if (!(bit & t->hello.codecs))
		return 0;
	memset(&t->stream, 0, sizeof t->stream);
	t->stream.id = *id;
	t->last_epoch = id->epoch;
	t->used_connection = 1;
	t->state = SB_T_PREPARING;
	t->deadline_ms = now + 10000;
	t->elapsed_ms = 0;
	t->http_status = t->input_reason = 0;
	t->have_jiffies = 0;
	t->revision++;
	return 1;
}

/**
 * @brief Records a strm command sent for the current stream.
 *
 * 's' moves PREPARING to CONNECTING_STREAM; 'p' and 'u' set a pending pause
 * or resume from PLAYING or PAUSED; 'q' and 'f' enter STOPPING. Each accepted
 * command arms a 10 s confirmation deadline.
 *
 * @param t Attached transport.
 * @param id Identity of the current stream; must match exactly.
 * @param cmd strm command character.
 * @param now Current monotonic time in milliseconds.
 * @return 1 when the command is valid in the current state, 0 otherwise.
 */
int sb_transport_command(sb_transport *t,
			 const sb_music_stream_id *id,
			 char cmd,
			 uint64_t now)
{
	if (!t || !t->enabled || !t->attached || !id_equal(id, &t->stream.id) ||
	    t->stream.terminal_seen || now > UINT64_MAX - 10000)
		return 0;
	if (cmd == 's' && t->state == SB_T_PREPARING)
		t->state = SB_T_CONNECTING_STREAM;
	else if (cmd == 'p' && t->state == SB_T_PLAYING && !t->pending)
		t->pending = 'p';
	else if (cmd == 'u' && t->state == SB_T_PAUSED && !t->pending)
		t->pending = 'u';
	else if ((cmd == 'q' || cmd == 'f') && t->state != SB_T_STOPPING) {
		t->state = SB_T_STOPPING;
		t->pending = cmd;
	} else
		return 0;
	t->deadline_ms = now + 10000;
	t->revision++;
	return 1;
}

/**
 * @brief Applies a player STAT, RESP or DSCO event to the current stream.
 *
 * Runs sb_transport_tick() first, so an expired deadline wins over the event.
 * STAT events must carry a known STMx code and advancing jiffies; duplicate
 * input-progress codes (c, e, h, l) are ignored. The handler drives the
 * buffering, playing, paused, draining and terminal transitions, including
 * bounded rebuffer windows after a mid-play flush and a sliding drain window
 * while the decoder keeps reporting time. A non-200 RESP, a non-zero DSCO
 * reason, STMn and invalid flushes end the stream with an error.
 *
 * @param t Attached transport.
 * @param c Connection generation the event arrived on.
 * @param id Identity of the current stream; must match exactly.
 * @param e Parsed event; not NULL.
 * @param now Current monotonic time in milliseconds.
 * @return 1 when the event changed transport state (revision bumped), 0 when
 *         it was stale, duplicate, out of order or rejected.
 */
int sb_transport_event(sb_transport *t,
		       uint64_t c,
		       const sb_music_stream_id *id,
		       const sb_slim_event *e,
		       uint64_t now)
{
	if (!t || !e || !t->enabled || !t->attached || c != t->connection ||
	    !id_equal(id, &t->stream.id) || t->stream.terminal_seen ||
	    t->state == SB_T_PREPARING)
		return 0;
	if (sb_transport_tick(t, now))
		return 0;
	if (e->kind == SB_SLIM_STAT) {
		if (t->have_jiffies && e->jiffies == t->last_jiffies &&
		    !memcmp(e->code, t->last_status, 4))
			return 0;
		if (t->have_jiffies &&
		    (uint32_t)(e->jiffies - t->last_jiffies) > 0x7fffffffU)
			return 0;
		/* Unknown status cannot advance ordering or transport. */
		if (memcmp(e->code, "STM", 3) ||
		    !strchr("cehlrpsdufnto", e->code[3]) || !e->code[3])
			return 0;
		t->last_jiffies = e->jiffies;
		t->have_jiffies = 1;
		memcpy(t->last_status, e->code, 4);
		if (t->state == SB_T_STOPPING) {
			/* STMf means input flush, not decoder/output stopped. A
			 * trusted quiescence acknowledgement is required below,
			 * not this packet. */
			if (e->code[3] == 'f') {
				t->revision++;
				return 1;
			}
			return 0;
		}
		/* Finite input progress events are idempotent for this one
		 * stream. */
		static const char progress_codes[] = "cehl";
		const char *progress = strchr(progress_codes, e->code[3]);
		if (progress) {
			unsigned bit = 1u
				       << (unsigned)(progress - progress_codes);
			if (t->seen_progress & bit)
				return 0;
			t->seen_progress |= (uint16_t)bit;
		}
		switch (e->code[3]) {
		case 'c':
		case 'e':
			sb_music_stream_event(
				&t->stream, id, SB_EVENT_CONNECTED);
			if (t->state == SB_T_CONNECTING_STREAM)
				t->state = SB_T_BUFFERING;
			break;
		case 'h':
		case 'l':
			if (t->state == SB_T_CONNECTING_STREAM)
				t->state = SB_T_BUFFERING;
			break;
		case 's':
			if (t->http_status != 200 || t->state == SB_T_PAUSED)
				return 0;
			if (!sb_music_stream_event(
				    &t->stream, id, SB_EVENT_AUDIBLE)) {
				/* WP4a.6 F2: rebuffer recovery. AUDIBLE is
				 * one-shot per stream, so a repeat STMs
				 * after a flush/underrun cannot re-fire it;
				 * accept it as transport recovery out of
				 * BUFFERING only. Duplicates in PLAYING
				 * keep rejecting below. */
				if (t->state != SB_T_BUFFERING ||
				    !(t->stream.seen_events &
				      (1u << SB_EVENT_AUDIBLE)))
					return 0;
			}
			t->state = SB_T_PLAYING;
			t->deadline_ms = 0;
			break;
		case 'p':
			if (t->pending != 'p')
				return 0;
			t->state = SB_T_PAUSED;
			t->pending = 0;
			t->deadline_ms = 0;
			break;
		case 'r':
			if (t->pending != 'u')
				return 0;
			t->state = SB_T_PLAYING;
			t->pending = 0;
			t->deadline_ms = 0;
			break;
		case 'd':
			if (!sb_music_stream_event(
				    &t->stream, id, SB_EVENT_DECODER_READY))
				return 0;
			if (now > UINT64_MAX - 30000) {
				terminal(t, SB_T_TIMEOUT, SB_EVENT_FAILED);
				return 1;
			}
			t->state = SB_T_DRAINING;
			/* Fab4 drains a full output buffer in ~10 s after
			 * STMd; allow 30 s base plus sliding proof-of-life
			 * below so a talking decoder never races the clock. */
			t->deadline_ms = now + 30000;
			break;
		case 'u':
			if (!(t->stream.seen_events &
			      (1u << SB_EVENT_DECODER_READY)))
				return 0;
			if (!(t->stream.seen_events & (1u << SB_EVENT_AUDIBLE)))
				terminal(t,
					 SB_T_PROTOCOL_ERROR,
					 SB_EVENT_FAILED);
			else
				terminal(t, SB_T_OK, SB_EVENT_DRAINED);
			return 1;
		case 'n':
			terminal(t, SB_T_CODEC_ERROR, SB_EVENT_FAILED);
			return 1;
		case 'f': /* flush handling depends on stream phase */
			/* strm-s itself flushes old input before connecting. */
			if (t->state == SB_T_CONNECTING_STREAM &&
			    !t->http_status && !t->stream.seen_events)
				break;
			/* WP4a.6 F2: input starvation while paused is
			 * benign. The decoder holds its output; resume
			 * re-buffers. Killing the stream here would strand
			 * a resumable pause. */
			if (t->state == SB_T_PAUSED)
				break;
			/* WP4a.6 F2: a mid-play flush is a bounded rebuffer
			 * window, not an instant protocol error. STMs
			 * recovers to PLAYING (clearing the window); STMd
			 * moves to DRAINING with its own window; silence
			 * times out via the tick. Drain-phase and
			 * pre-stream flushes still fail closed below. */
			if (t->state == SB_T_PLAYING ||
			    t->state == SB_T_BUFFERING) {
				if (now > UINT64_MAX - 15000) {
					terminal(t,
						 SB_T_TIMEOUT,
						 SB_EVENT_FAILED);
					return 1;
				}
				t->state = SB_T_BUFFERING;
				t->deadline_ms = now + 15000;
				break;
			}
			terminal(t, SB_T_PROTOCOL_ERROR, SB_EVENT_FAILED);
			return 1;
		case 'o': /* recoverable underrun, no automatic resume */
			t->state = SB_T_BUFFERING;
			break;
		case 't':
			/* Proof-of-life while draining: a decoder that keeps
			 * reporting time is still emptying its buffer, so
			 * slide the drain window. Silent elsewhere: PLAYING
			 * and PAUSED carry no deadline, and an already
			 * expired window must still time out via the tick. */
			if (t->state == SB_T_DRAINING && t->deadline_ms &&
			    now < t->deadline_ms && now <= UINT64_MAX - 10000)
				t->deadline_ms = now + 10000;
			break;
		default:
			return 0;
		}
		if ((t->stream.seen_events & (1u << SB_EVENT_AUDIBLE)) &&
		    e->elapsed_ms >= t->elapsed_ms)
			t->elapsed_ms = e->elapsed_ms;
	} else if (e->kind == SB_SLIM_RESP) {
		if (t->http_status || t->state == SB_T_STOPPING)
			return 0;
		t->http_status = e->http_status;
		if (e->http_status != 200) {
			terminal(t, SB_T_HTTP_ERROR, SB_EVENT_FAILED);
			return 1;
		}
		if (t->state == SB_T_CONNECTING_STREAM)
			t->state = SB_T_BUFFERING;
	} else if (e->kind == SB_SLIM_DSCO) {
		if (t->state == SB_T_STOPPING)
			return 0;
		t->input_reason = e->reason;
		if (e->reason) {
			terminal(t, SB_T_INPUT_ERROR, SB_EVENT_FAILED);
			return 1;
		}
		if (!sb_music_stream_event(&t->stream, id, SB_EVENT_INPUT_EOF))
			return 0;
	} else
		return 0;
	t->revision++;
	return 1;
}

/**
 * @brief Completes a stop once the decoder is confirmed quiescent.
 *
 * @param t Transport in SB_T_STOPPING.
 * @param id Identity of the current stream; must match exactly.
 * @param confirmed Nonzero when quiescence has been independently confirmed.
 * @return 1 when the stream ended with SB_EVENT_STOPPED, 0 when refused.
 */
int sb_transport_stopped(sb_transport *t,
			 const sb_music_stream_id *id,
			 int confirmed)
{
	if (!t || !t->enabled || !t->attached || t->state != SB_T_STOPPING ||
	    !confirmed || !id_equal(id, &t->stream.id) ||
	    t->stream.terminal_seen)
		return 0;
	terminal(t, SB_T_OK, SB_EVENT_STOPPED);
	return 1;
}

/**
 * @brief Frees the SlimProto connection after a stream has ended.
 *
 * A terminal stream frees its connection for a later stream. The next
 * stream re-proves quiescence, mints a fresh epoch and re-activates its own
 * resource; nothing here starts audio. The terminal guard (id, state,
 * terminal_seen) is preserved verbatim: late firmware events must keep
 * rejecting against the retired stream, and the playback owner-change fence
 * keys clean releases off it. Only the connection pin, quiescence, owner
 * binding and per-stream progress bits are retired. Jiffy ordering survives:
 * firmware jiffies are uptime-monotonic, so a new stream never legitimately
 * rewinds them.
 *
 * @param t Attached transport whose stream is STOPPED or ERROR.
 * @return 1 when the connection was released, 0 when refused.
 */
int sb_transport_release_stream(sb_transport *t)
{
	if (!t || !t->enabled || !t->attached || !t->used_connection ||
	    !t->stream.terminal_seen ||
	    (t->state != SB_T_STOPPED && t->state != SB_T_ERROR))
		return 0;
	t->used_connection = 0;
	t->quiescent = 0;
	t->owner_generation = 0;
	t->seen_progress = 0;
	t->revision++;
	return 1;
}

/**
 * @brief Fails the current stream when its deadline has passed.
 *
 * @param t Transport; may be NULL.
 * @param now Current monotonic time in milliseconds.
 * @return 1 when the stream timed out (SB_T_TIMEOUT), 0 otherwise.
 */
int sb_transport_tick(sb_transport *t, uint64_t now)
{
	if (!t || !t->enabled || !t->attached || !t->deadline_ms ||
	    now < t->deadline_ms || t->stream.terminal_seen)
		return 0;
	terminal(t, SB_T_TIMEOUT, SB_EVENT_FAILED);
	return 1;
}

/**
 * @brief Checks that an owner value names a real playback owner.
 *
 * @param o Owner value to test.
 * @return Nonzero for owners in (SB_OWNER_NONE, SB_OWNER_MUSIC], else 0.
 */
static int owner_valid(sb_music_owner o)
{
	return o > SB_OWNER_NONE && o <= SB_OWNER_MUSIC;
}

/**
 * @brief Increments the ownership generation and the revision.
 *
 * @param o Ownership state; not NULL.
 * @return 1 on success, 0 when the generation is exhausted (nothing
 *         changes).
 */
static int advance(sb_physical_owner *o)
{
	if (o->value.generation == UINT64_MAX)
		return 0;
	o->value.generation++;
	o->revision++;
	return 1;
}

/**
 * @brief Initialises the physical playback ownership arbiter.
 *
 * @param o Arbiter to clear and initialise; may be NULL.
 * @param enabled Nonzero to enable arbitration; when 0 nothing is done.
 * @return 1 when initialised, 0 when o is NULL or enabled is 0.
 */
int sb_owner_init(sb_physical_owner *o, int enabled)
{
	if (!o || !enabled)
		return 0;
	memset(o, 0, sizeof *o);
	o->enabled = 1;
	o->value.generation = 1;
	o->revision = 1;
	return 1;
}

/**
 * @brief Registers an adapter incarnation for an owner.
 *
 * Refused while the owner already has a registration, or while it is the
 * current owner and its yield has not been revoked.
 *
 * @param o Enabled arbiter.
 * @param who Owner to register.
 * @param adapter Non-zero adapter incarnation ID.
 * @return 1 when registered, 0 when refused.
 */
int sb_owner_register(sb_physical_owner *o,
		      sb_music_owner who,
		      uint64_t adapter)
{
	if (!o || !o->enabled || !owner_valid(who) || !adapter ||
	    o->registrations[who] ||
	    (o->value.current == who && o->value.yield != SB_YIELD_REVOKED))
		return 0;
	o->registrations[who] = adapter;
	o->revision++;
	return 1;
}

/**
 * @brief Records a new player connection in the arbiter.
 *
 * Advances the generation, clears any requested owner, revokes the yield
 * and remembers whether the player started confirmed idle with no owner.
 *
 * @param o Enabled, disconnected arbiter.
 * @param c Connection generation; greater than any earlier one.
 * @param idle Nonzero when the player is confirmed idle.
 * @return 1 when recorded, 0 when refused or the generation is exhausted.
 */
int sb_owner_connect(sb_physical_owner *o, uint64_t c, int idle)
{
	if (!o || !o->enabled || !c || c <= o->value.connection_generation ||
	    o->connected || !advance(o))
		return 0;
	o->connected = 1;
	o->value.connection_generation = c;
	o->value.requested = SB_OWNER_NONE;
	o->value.yield = SB_YIELD_REVOKED;
	o->value.physical_release_confirmed = 0;
	o->baseline_idle = !!idle && o->value.current == SB_OWNER_NONE;
	return 1;
}

/**
 * @brief Records loss of the player connection in the arbiter.
 *
 * Clears the idle baseline and requested owner, revokes the yield and
 * advances the generation. Ignored when c is not the current connection.
 *
 * @param o Arbiter; may be NULL.
 * @param c Connection generation being torn down.
 */
void sb_owner_disconnect(sb_physical_owner *o, uint64_t c)
{
	if (!o || !o->enabled || !o->connected ||
	    c != o->value.connection_generation)
		return;
	o->connected = o->baseline_idle = 0;
	o->value.requested = SB_OWNER_NONE;
	o->value.yield = SB_YIELD_REVOKED;
	o->value.physical_release_confirmed = 0;
	(void)advance(o);
}

/**
 * @brief Asks for physical playback ownership to move to who.
 *
 * With no current owner the change commits immediately, but only from a
 * confirmed-idle baseline. Otherwise a yield is requested from the current
 * owner's adapter and must be acknowledged with sb_owner_ack() before
 * timeout expires. Request IDs must strictly increase.
 *
 * @param o Connected, unsuspended arbiter.
 * @param who Registered owner that wants playback.
 * @param req Non-zero request ID, greater than any earlier one.
 * @param now Current monotonic time in milliseconds.
 * @param timeout Yield deadline in milliseconds, 1..10000.
 * @return 1 when committed, 2 when a yield is pending, 0 when refused,
 *         stale or busy.
 */
int sb_owner_request(sb_physical_owner *o,
		     sb_music_owner who,
		     uint64_t req,
		     uint64_t now,
		     unsigned timeout)
{
	if (!o || !o->enabled || !o->connected || o->suspended ||
	    !owner_valid(who) || !o->registrations[who] || !req ||
	    req <= o->last_request || !timeout || timeout > 10000 ||
	    now > UINT64_MAX - timeout ||
	    o->value.yield == SB_YIELD_REQUESTED ||
	    o->value.generation == UINT64_MAX || who == o->value.current)
		return 0;
	o->last_request = req;
	if (o->value.current == SB_OWNER_NONE) {
		if (!o->baseline_idle)
			return 0;
		o->value.current = who;
		o->value.requested = SB_OWNER_NONE;
		o->value.yield = SB_YIELD_IDLE;
		o->baseline_idle = 0;
		return advance(o);
	}
	if (!o->registrations[o->value.current] ||
	    o->value.yield == SB_YIELD_REVOKED)
		return 0;
	o->value.requested = who;
	o->value.request_id = req;
	o->value.deadline_ms = now + timeout;
	o->value.yield = SB_YIELD_REQUESTED;
	o->value.physical_release_confirmed = 0;
	o->revision++;
	return 2;
}

/**
 * @brief Applies the current owner's answer to a pending yield request.
 *
 * The yield counts as accepted only when the adapter accepted it and also
 * reports the producer stopped, hooks released and decoder quiescent. An
 * accepted yield commits the requested owner and advances the generation; a
 * refusal clears the request. An expired request is timed out first.
 *
 * @param o Connected arbiter.
 * @param prev Current owner answering the request.
 * @param adapter Adapter incarnation registered for prev.
 * @param req Request ID being answered.
 * @param gen Ownership generation the answer refers to.
 * @param conn Connection generation the answer refers to.
 * @param now Current monotonic time in milliseconds.
 * @param accepted Nonzero when the adapter agrees to yield.
 * @param producer Nonzero when the audio producer has stopped.
 * @param hooks Nonzero when the adapter released its hooks.
 * @param decoder Nonzero when the decoder is quiescent.
 * @return 1 when the answer was applied, 0 when stale, timed out or not
 *         committable.
 */
int sb_owner_ack(sb_physical_owner *o,
		 sb_music_owner prev,
		 uint64_t adapter,
		 uint64_t req,
		 uint64_t gen,
		 uint64_t conn,
		 uint64_t now,
		 int accepted,
		 int producer,
		 int hooks,
		 int decoder)
{
	if (!o || !o->enabled || !o->connected || !owner_valid(prev) ||
	    o->value.current != prev || !adapter ||
	    o->registrations[prev] != adapter ||
	    o->value.generation == UINT64_MAX)
		return 0;
	if (sb_owner_tick(o, now))
		return 0;
	accepted = accepted && producer && hooks && decoder;
	if (!sb_music_yield_ack(&o->value, req, gen, conn, now, accepted))
		return 0;
	o->revision++;
	if (!accepted) {
		o->value.requested = SB_OWNER_NONE;
		return 1;
	}
	if (!sb_music_can_commit_owner(&o->value, now))
		return 0;
	o->value.current = o->value.requested;
	o->value.requested = SB_OWNER_NONE;
	o->value.yield = SB_YIELD_IDLE;
	o->value.physical_release_confirmed = 0;
	return advance(o);
}

/**
 * @brief Voluntarily releases playback ownership.
 *
 * Requires the producer stopped, hooks released and decoder quiescent.
 * Leaves no owner and an idle baseline so the next request can commit
 * directly, and advances the generation.
 *
 * @param o Connected arbiter.
 * @param who Current owner releasing playback.
 * @param adapter Adapter incarnation registered for who.
 * @param gen Current ownership generation.
 * @param conn Current connection generation.
 * @param producer Nonzero when the audio producer has stopped.
 * @param hooks Nonzero when the adapter released its hooks.
 * @param decoder Nonzero when the decoder is quiescent.
 * @return 1 when released, 0 when refused.
 */
int sb_owner_release(sb_physical_owner *o,
		     sb_music_owner who,
		     uint64_t adapter,
		     uint64_t gen,
		     uint64_t conn,
		     int producer,
		     int hooks,
		     int decoder)
{
	if (!o || !o->enabled || !o->connected || !owner_valid(who) ||
	    o->value.current != who || !adapter ||
	    o->registrations[who] != adapter || gen != o->value.generation ||
	    conn != o->value.connection_generation || !producer || !hooks ||
	    !decoder || !advance(o))
		return 0;
	o->value.current = o->value.requested = SB_OWNER_NONE;
	o->value.yield = SB_YIELD_IDLE;
	o->value.physical_release_confirmed = 0;
	o->baseline_idle = 1;
	return 1;
}

/**
 * @brief Removes the registration of an adapter that has died.
 *
 * If the adapter was the current owner its yield is revoked and the
 * generation advances, so nothing can start until the player is proven idle
 * again; if it was the requested owner the pending yield is refused.
 *
 * @param o Enabled arbiter.
 * @param who Owner whose adapter crashed.
 * @param adapter Adapter incarnation that crashed; must match the
 *                registration.
 * @return 1 when the registration was removed, 0 when it did not match.
 */
int sb_owner_crashed(sb_physical_owner *o, sb_music_owner who, uint64_t adapter)
{
	if (!o || !o->enabled || !owner_valid(who) || !adapter ||
	    o->registrations[who] != adapter)
		return 0;
	o->registrations[who] = 0;
	if (o->value.current == who) {
		o->value.requested = SB_OWNER_NONE;
		o->value.yield = SB_YIELD_REVOKED;
		o->baseline_idle = 0;
		o->value.physical_release_confirmed = 0;
		(void)advance(o);
	} else if (o->value.requested == who) {
		o->value.requested = SB_OWNER_NONE;
		o->value.yield = SB_YIELD_REFUSED;
	}
	o->revision++;
	return 1;
}

/**
 * @brief Times out a pending yield request whose deadline has passed.
 *
 * @param o Arbiter; may be NULL.
 * @param now Current monotonic time in milliseconds.
 * @return 1 when a request timed out, 0 otherwise.
 */
int sb_owner_tick(sb_physical_owner *o, uint64_t now)
{
	if (!o || !o->enabled || o->value.yield != SB_YIELD_REQUESTED ||
	    now < o->value.deadline_ms)
		return 0;
	o->value.yield = SB_YIELD_TIMEOUT;
	o->value.requested = SB_OWNER_NONE;
	o->value.physical_release_confirmed = 0;
	o->revision++;
	return 1;
}

/**
 * @brief Sets or clears the alarm/sleep admission hold.
 *
 * While held, new requests are refused and a pending yield is refused. The
 * service loop re-applies the hold every tick, so the revision advances only
 * on an actual state change.
 *
 * @param o Arbiter; may be NULL.
 * @param hold Nonzero to hold admission, 0 to release it.
 */
void sb_owner_suspend(sb_physical_owner *o, int hold)
{
	if (!o || !o->enabled)
		return;
	/* The service loop re-applies the alarm hold every tick; only an
	 * actual state transition may advance the revision. */
	hold = !!hold;
	int changed = o->suspended != hold;
	o->suspended = hold;
	if (hold && o->value.yield == SB_YIELD_REQUESTED) {
		o->value.yield = SB_YIELD_REFUSED;
		o->value.requested = SB_OWNER_NONE;
		changed = 1;
	}
	if (changed)
		o->revision++;
}

/**
 * @brief Checks whether who currently owns playback at gen and conn.
 *
 * @param o Arbiter; may be NULL.
 * @param who Owner to test.
 * @param gen Expected ownership generation.
 * @param conn Expected connection generation.
 * @return Nonzero when who is the registered, settled current owner at
 *         exactly that generation and connection; otherwise 0.
 */
int sb_owner_controls(const sb_physical_owner *o,
		      sb_music_owner who,
		      uint64_t gen,
		      uint64_t conn)
{
	return o && o->enabled && o->connected && owner_valid(who) &&
	       o->registrations[who] && o->value.current == who &&
	       o->value.generation == gen &&
	       o->value.connection_generation == conn &&
	       o->value.yield == SB_YIELD_IDLE;
}

/**
 * @brief Prepares a stream only when Music owns playback for its identity.
 *
 * Music entry point; does not bypass arbitration. Connection quiescence must
 * still be confirmed separately with sb_transport_quiescent().
 *
 * @param t Transport.
 * @param o Ownership arbiter.
 * @param id Stream identity; its owner and connection generations are
 *           checked against o.
 * @param codec SlimProto codec: 'm', 'f' or 'o'.
 * @param now Current monotonic time in milliseconds.
 * @return Result of sb_transport_prepare(), or 0 when Music does not own
 *         playback.
 */
int sb_transport_owned_prepare(sb_transport *t,
			       const sb_physical_owner *o,
			       const sb_music_stream_id *id,
			       char codec,
			       uint64_t now)
{
	if (!id || !sb_owner_controls(o,
				      SB_OWNER_MUSIC,
				      id->owner_generation,
				      id->connection_generation))
		return 0;
	return sb_transport_prepare(t, id, codec, now);
}

/**
 * @brief Records a strm command only when Music is allowed to issue it.
 *
 * Music must own playback for the stream identity. During a pending yield
 * away from Music, 'q' and 'f' are still allowed so yield cleanup can stop
 * the previous Music decoder, but nothing can start it.
 *
 * @param t Transport.
 * @param o Ownership arbiter; may be NULL.
 * @param id Stream identity; may be NULL.
 * @param cmd strm command character.
 * @param now Current monotonic time in milliseconds.
 * @return Result of sb_transport_command(), or 0 when not permitted.
 */
int sb_transport_owned_command(sb_transport *t,
			       const sb_physical_owner *o,
			       const sb_music_stream_id *id,
			       char cmd,
			       uint64_t now)
{
	if (!id)
		return 0;
	int owns = sb_owner_controls(o,
				     SB_OWNER_MUSIC,
				     id->owner_generation,
				     id->connection_generation);
	/* Yield cleanup may stop the previous Music decoder, but cannot start
	 * it. */
	if (!owns && (cmd == 'q' || cmd == 'f') && o && o->enabled &&
	    o->connected && o->value.current == SB_OWNER_MUSIC &&
	    o->registrations[SB_OWNER_MUSIC] &&
	    o->value.generation == id->owner_generation &&
	    o->value.connection_generation == id->connection_generation &&
	    o->value.yield == SB_YIELD_REQUESTED)
		owns = 1;
	return owns ? sb_transport_command(t, id, cmd, now) : 0;
}
