/*
 * Shared Now Playing state, ownership leases and playback command queues.
 *
 * Handles the internal playback API used by audio integrations and consumed
 * through sbbase's HTTP/CometD service. Keeps playback state independent of
 * browser management sessions and does not perform audio decoding itself.
 */

#define _POSIX_C_SOURCE 200809L
#include "nowplaying.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define JTOKENS 160

typedef enum { J_UNDEF, J_OBJECT, J_ARRAY, J_STRING, J_PRIMITIVE } jtype;

typedef struct {
	jtype type;
	int start, end, size, parent;
} jtok;

typedef struct {
	unsigned pos, next;
	int super;
} jparser;

struct np_manager {
	np_status s;
	unsigned lease_seconds, command_limit, q_head, q_count;
	uint64_t generation_counter, command_counter;
	np_command queue[NP_COMMANDS_MAX];
	int power, volume;
	uint32_t sequence;
};

/**
 * @brief Publishes or withdraws the native "My Music" player as the current
 *        Now Playing source.
 *
 * Trusted native projection only: the caller must already hold confirmed
 * physical Music ownership, and this function cannot acquire or release a
 * decoder. When owned is set, the whole status is copied from status, the
 * source is forced to "standalone_music", the session id is cleared (no
 * external lease) and the position clock is zeroed so positions are STAT
 * observations rather than extrapolated. A fresh activation takes a new
 * generation and discards queued commands; metadata and playback revisions
 * are bumped only when the respective data changed. When owned is zero, an
 * active "standalone_music" source is marked inactive and stopped.
 *
 * @param m      Now Playing manager; may be NULL (returns 0).
 * @param status New snapshot to publish when owned is nonzero; ignored and
 *               may be NULL when owned is zero. Not modified.
 * @param owned  Nonzero when the native player currently owns playback.
 * @return 1 when the state was published or withdrawn; 0 when m is NULL,
 *         status is NULL while owned, the generation counter is exhausted,
 *         or (when withdrawing) native music was not the active source.
 */
int np_native_music(np_manager *m, const np_status *status, int owned)
{
	if (!m)
		return 0;
	if (!owned) {
		if (strcmp(m->s.source, "standalone_music") || !m->s.active)
			return 0;
		m->s.active = 0;
		m->s.state = NP_STOPPED;
		m->s.position_clock_ms = 0;
		m->s.playback_revision++;
		return 1;
	}
	if (!status)
		return 0;
	int fresh =
		strcmp(m->s.source, "standalone_music") != 0 || !m->s.active;
	if (fresh && m->generation_counter == UINT64_MAX)
		return 0;
	uint64_t generation = fresh ? ++m->generation_counter : m->s.generation;
	uint64_t metadata =
		m->s.metadata_revision +
		(fresh ||
		 memcmp(&m->s.track, &status->track, sizeof status->track));
	uint64_t playback =
		m->s.playback_revision +
		(fresh || m->s.state != status->state ||
		 m->s.position_ms != status->position_ms ||
		 m->s.playlist_revision != status->playlist_revision);
	if (fresh)
		m->q_head = m->q_count = 0;
	m->s = *status;
	m->s.active = 1;
	m->s.generation = generation;
	m->s.metadata_revision = metadata;
	m->s.playback_revision = playback;
	m->s.last_update_ms = np_monotonic_ms();
	m->s.position_clock_ms =
		0; /* STAT observations, never wall-time seeking */
	strcpy(m->s.source, "standalone_music");
	strcpy(m->s.source_name, "My Music");
	m->s.session_id[0] = 0; /* not an externally writable lease */
	return 1;
}

static int
public_metadata_json(const np_status *s, char *out, size_t cap, int length);

/**
 * @brief Returns the CLOCK_MONOTONIC time in milliseconds.
 * @return Milliseconds since an arbitrary fixed point, or 0 when
 *         clock_gettime() fails.
 */
uint64_t np_monotonic_ms(void)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t))
		return 0;
	return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}

/**
 * @brief Clears the current status to an inactive, stopped snapshot.
 *
 * Preserves the last generation number so later claims stay monotonic, and
 * empties the command queue.
 *
 * @param m Now Playing manager; must not be NULL.
 */
static void reset_status(np_manager *m)
{
	uint64_t generation = m->s.generation;
	memset(&m->s, 0, sizeof m->s);
	m->s.generation = generation;
	m->s.state = NP_STOPPED;
	m->q_head = m->q_count = 0;
}

/**
 * @brief Allocates a Now Playing manager with default player settings.
 *
 * The player starts powered on at volume 50 with no active source.
 *
 * @param lease_seconds Seconds an external owner may go without an update or
 *                      heartbeat before np_expire() drops it; 0 selects 120.
 * @param command_limit Maximum number of queued commands; 0 or values above
 *                      NP_COMMANDS_MAX select NP_COMMANDS_MAX.
 * @return Newly allocated manager to be freed with np_destroy(), or NULL
 *         when allocation fails.
 */
np_manager *np_create(unsigned lease_seconds, unsigned command_limit)
{
	np_manager *m = calloc(1, sizeof *m);
	if (!m)
		return NULL;
	m->lease_seconds = lease_seconds ? lease_seconds : 120;
	m->power = 1;
	m->volume = 50;
	m->command_limit = command_limit && command_limit <= NP_COMMANDS_MAX
				   ? command_limit
				   : NP_COMMANDS_MAX;
	return m;
}

/**
 * @brief Returns the emulated player's power state.
 * @param m Now Playing manager; must not be NULL.
 * @return 1 when powered on, 0 when off.
 */
int np_player_power(np_manager *m)
{
	return m->power;
}

/**
 * @brief Returns the emulated player's mixer volume.
 * @param m Now Playing manager; must not be NULL.
 * @return Volume in the range -100..100 (negative values mean muted).
 */
int np_player_volume(np_manager *m)
{
	return m->volume;
}

/**
 * @brief Returns the last accepted player-control sequence number.
 * @param m Now Playing manager; must not be NULL.
 * @return Sequence number reported to clients as seq_no; 0 if none seen.
 */
uint32_t np_player_sequence(np_manager *m)
{
	return m->sequence;
}

/**
 * @brief Sets the emulated player's power state.
 *
 * Requests carrying a sequence number older than the last accepted one are
 * rejected so out-of-order client updates cannot roll the state back.
 *
 * @param m        Now Playing manager; must not be NULL.
 * @param on       New power state; only 0 or 1 is accepted.
 * @param sequence Client sequence number, or 0 to apply without ordering.
 * @return 1 when applied; 0 when on is not 0/1 or sequence is stale.
 */
int np_set_player_power(np_manager *m, int on, uint32_t sequence)
{
	if ((on != 0 && on != 1) || (sequence && sequence < m->sequence))
		return 0;
	m->power = on;
	if (sequence)
		m->sequence = sequence;
	return 1;
}

/**
 * @brief Sets the emulated player's mixer volume.
 *
 * Requests carrying a sequence number older than the last accepted one are
 * rejected so out-of-order client updates cannot roll the state back.
 *
 * @param m        Now Playing manager; must not be NULL.
 * @param volume   New volume, -100..100 (negative means muted).
 * @param sequence Client sequence number, or 0 to apply without ordering.
 * @return 1 when applied; 0 when volume is out of range or sequence is stale.
 */
int np_set_player_volume(np_manager *m, int volume, uint32_t sequence)
{
	if (volume < -100 || volume > 100 ||
	    (sequence && sequence < m->sequence))
		return 0;
	m->volume = volume;
	if (sequence)
		m->sequence = sequence;
	return 1;
}

/**
 * @brief Frees a manager created by np_create().
 * @param m Manager to free; NULL is allowed.
 */
void np_destroy(np_manager *m)
{
	free(m);
}

/**
 * @brief Returns the manager's current status snapshot.
 * @param m Now Playing manager; may be NULL.
 * @return Pointer into the manager, valid until the next mutating call or
 *         np_destroy(); NULL when m is NULL.
 */
const np_status *np_current(np_manager *m)
{
	return m ? &m->s : NULL;
}

/**
 * @brief Returns the current playback position, extrapolated while playing.
 *
 * While playing with a running position clock, the time elapsed since the
 * last reported position is added. The result is clamped to the duration
 * when the duration is known.
 *
 * @param m Now Playing manager; may be NULL.
 * @return Position in milliseconds; 0 when m is NULL.
 */
uint64_t np_position(np_manager *m)
{
	uint64_t p;
	if (!m)
		return 0;
	p = m->s.position_ms;
	if (m->s.state == NP_PLAYING && m->s.position_clock_ms)
		p += np_monotonic_ms() - m->s.position_clock_ms;
	if (m->s.duration_known && p > m->s.duration_ms)
		p = m->s.duration_ms;
	return p;
}

/**
 * @brief Drops the active source when its lease has run out.
 *
 * A source expires when no update or heartbeat arrived for longer than the
 * lease configured in np_create(). The status is then reset.
 *
 * @param m Now Playing manager; may be NULL.
 * @return 1 when the source was expired and reset; 0 otherwise (NULL
 *         manager, no active source, or lease still valid).
 */
int np_expire(np_manager *m)
{
	if (!m || !m->s.active || !m->lease_seconds)
		return 0;
	if (np_monotonic_ms() - m->s.last_update_ms <=
	    (uint64_t)m->lease_seconds * 1000u)
		return 0;
	reset_status(m);
	return 1;
}

/**
 * @brief Generates a random session token from /dev/urandom.
 *
 * Writes 48 lowercase hex characters plus a NUL terminator. The descriptor
 * is closed on every path.
 *
 * @param out Buffer of NP_TOKEN_MAX bytes (must hold at least 49) that
 *            receives the token; contents are undefined on failure.
 * @return 1 on success; 0 when /dev/urandom cannot be opened or read.
 */
static int alloc_token(char out[NP_TOKEN_MAX])
{
	unsigned char b[24];
	size_t i;
	int fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0 || read(fd, b, sizeof b) != (ssize_t)sizeof b) {
		if (fd >= 0)
			close(fd);
		return 0;
	}
	close(fd);
	for (i = 0; i < sizeof b; i++)
		snprintf(out + i * 2, 3, "%02x", b[i]);
	return 1;
}

/**
 * @brief Tokenizes a JSON document into a flat, jsmn-style token array.
 *
 * A minimal, non-validating tokenizer: ':' and ',' are skipped, primitives
 * are not checked for validity, and string escapes are only skipped (decode
 * them with string_value()). Each token records its byte range in js and
 * the index of its parent container. Raw control characters in strings,
 * mismatched brackets and unterminated containers are rejected.
 *
 * @param js  JSON text; need not be NUL-terminated.
 * @param len Number of bytes of js to scan.
 * @param t   Token array filled by the parser.
 * @param cap Number of entries available in t.
 * @return Number of tokens produced when the top-level value is an object;
 *         -1 on malformed input, token exhaustion, or a non-object root.
 */
static int parse_json(const char *js, size_t len, jtok *t, unsigned cap)
{
	jparser p = {0, 0, -1};
	unsigned i;
	for (; p.pos < len; p.pos++) {
		char c = js[p.pos];
		int n;
		if (isspace((unsigned char)c) || c == ':' || c == ',')
			continue;
		if (c == '{' || c == '[') {
			if (p.next >= cap)
				return -1;
			n = (int)p.next++;
			t[n] = (jtok){c == '{' ? J_OBJECT : J_ARRAY,
				      (int)p.pos,
				      -1,
				      0,
				      p.super};
			if (p.super >= 0)
				t[p.super].size++;
			p.super = n;
			continue;
		}
		if (c == '}' || c == ']') {
			jtype type = c == '}' ? J_OBJECT : J_ARRAY;
			for (n = (int)p.next - 1; n >= 0; n--)
				if (t[n].start >= 0 && t[n].end < 0) {
					if (t[n].type != type)
						return -1;
					t[n].end = (int)p.pos + 1;
					p.super = t[n].parent;
					break;
				}
			if (n < 0)
				return -1;
			continue;
		}
		if (c == '"') {
			unsigned start = ++p.pos;
			for (; p.pos < len; p.pos++) {
				c = js[p.pos];
				if (c == '"')
					break;
				if (c == '\\') {
					p.pos++;
					if (p.pos >= len)
						return -1;
				}
				if ((unsigned char)c < 32)
					return -1;
			}
			if (p.pos >= len || p.next >= cap)
				return -1;
			n = (int)p.next++;
			t[n] = (jtok){
				J_STRING, (int)start, (int)p.pos, 0, p.super};
			if (p.super >= 0)
				t[p.super].size++;
			continue;
		}
		{
			unsigned start = p.pos;
			while (p.pos < len &&
			       !isspace((unsigned char)js[p.pos]) &&
			       strchr(",}]", js[p.pos]) == NULL)
				p.pos++;
			if (start == p.pos || p.next >= cap)
				return -1;
			n = (int)p.next++;
			t[n] = (jtok){J_PRIMITIVE,
				      (int)start,
				      (int)p.pos,
				      0,
				      p.super};
			if (p.super >= 0)
				t[p.super].size++;
			p.pos--;
		}
	}
	for (i = 0; i < p.next; i++)
		if (t[i].end < 0)
			return -1;
	return p.next && t[0].type == J_OBJECT ? (int)p.next : -1;
}

/**
 * @brief Tests whether a string token equals a C string byte for byte.
 *
 * Compares the raw (undecoded) token bytes, so escaped keys never match.
 *
 * @param j JSON text the token refers to.
 * @param t Token to compare.
 * @param s NUL-terminated string to compare against.
 * @return Nonzero when t is a string token with exactly the bytes of s;
 *         0 otherwise.
 */
static int eq(const char *j, const jtok *t, const char *s)
{
	size_t n = strlen(s);
	return t->type == J_STRING && (size_t)(t->end - t->start) == n &&
	       !memcmp(j + t->start, s, n);
}

/**
 * @brief Returns the index of the first token after a token's subtree.
 * @param t Token array from parse_json().
 * @param n Number of valid tokens in t.
 * @param i Index of the token whose subtree is skipped.
 * @return Index of the next sibling-or-later token; n when the subtree runs
 *         to the end of the array.
 */
static int subtree(jtok *t, int n, int i)
{
	int end = t[i].end;
	i++;
	while (i < n && t[i].start < end)
		i++;
	return i;
}

/**
 * @brief Looks up the value token of a key in a JSON object.
 *
 * Only direct members are searched; nested objects are skipped. Keys are
 * compared with eq(), i.e. on raw bytes.
 *
 * @param j   JSON text the tokens refer to.
 * @param t   Token array from parse_json().
 * @param n   Number of valid tokens in t.
 * @param obj Index of the object token; negative values are allowed.
 * @param key NUL-terminated key to find.
 * @return Index of the value token; -1 when obj is negative or not an
 *         object, or the key is absent.
 */
static int member(const char *j, jtok *t, int n, int obj, const char *key)
{
	int i;
	if (obj < 0 || t[obj].type != J_OBJECT)
		return -1;
	for (i = obj + 1; i < n && t[i].start < t[obj].end;) {
		int v = i + 1;
		if (eq(j, &t[i], key) && v < n)
			return v;
		if (v >= n)
			return -1;
		i = subtree(t, n, v);
	}
	return -1;
}

/**
 * @brief Parses exactly four hexadecimal digits.
 * @param s Pointer to at least four readable characters.
 * @return Value 0..0xffff; -1 when any of the four characters is not a hex
 *         digit.
 */
static int hex4(const char *s)
{
	int v = 0, i;
	for (i = 0; i < 4; i++) {
		int c = (unsigned char)s[i];
		if (c >= '0' && c <= '9')
			c -= '0';
		else if (c >= 'a' && c <= 'f')
			c = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			c = c - 'A' + 10;
		else
			return -1;
		v = v * 16 + c;
	}
	return v;
}

/**
 * @brief Appends a Unicode code point to a buffer as UTF-8.
 *
 * Surrogate code points (U+D800..U+DFFF) and values above U+10FFFF are
 * dropped. If the encoded sequence plus a terminator byte does not fit, the
 * code point is silently dropped. No NUL terminator is written.
 *
 * @param o   Output buffer.
 * @param cap Total size of o in bytes.
 * @param n   Current write offset in o.
 * @param v   Code point to encode.
 * @return New write offset (unchanged when nothing was written).
 */
static size_t put_utf8(char *o, size_t cap, size_t n, unsigned v)
{
	if (v < 0x80) {
		if (n + 1 < cap)
			o[n++] = (char)v;
	} else if (v < 0x800) {
		if (n + 2 < cap) {
			o[n++] = (char)(0xc0 | (v >> 6));
			o[n++] = (char)(0x80 | (v & 63));
		}
	} else if (v >= 0x10000 && v <= 0x10ffff) {
		if (n + 4 < cap) {
			o[n++] = (char)(0xf0 | (v >> 18));
			o[n++] = (char)(0x80 | ((v >> 12) & 63));
			o[n++] = (char)(0x80 | ((v >> 6) & 63));
			o[n++] = (char)(0x80 | (v & 63));
		}
	} else if (v < 0xd800 || v > 0xdfff) {
		if (n + 3 < cap) {
			o[n++] = (char)(0xe0 | (v >> 12));
			o[n++] = (char)(0x80 | ((v >> 6) & 63));
			o[n++] = (char)(0x80 | (v & 63));
		}
	}
	return n;
}

/**
 * @brief Decodes a JSON string token into a NUL-terminated UTF-8 buffer.
 *
 * Handles the standard escapes including \u sequences and surrogate pairs.
 * Embedded NULs (\u0000 or raw), lone surrogates, unknown escapes and
 * truncated escapes are rejected rather than passed through.
 *
 * @param j   JSON text the token refers to.
 * @param t   Token to decode; NULL or a non-string token fails.
 * @param o   Output buffer; contents are undefined on failure.
 * @param cap Size of o in bytes, including the terminator.
 * @return 1 on success; 0 when the token is not a valid string or the
 *         decoded value does not fit in cap bytes.
 */
static int string_value(const char *j, const jtok *t, char *o, size_t cap)
{
	int i;
	size_t n = 0;
	if (!t || t->type != J_STRING || !cap)
		return 0;
	for (i = t->start; i < t->end; i++) {
		unsigned char c = (unsigned char)j[i];
		if (c == '\\') {
			if (++i >= t->end)
				return 0;
			c = (unsigned char)j[i];
			if (c == 'u') {
				int v;
				if (i + 4 >= t->end ||
				    (v = hex4(j + i + 1)) < 0)
					return 0;
				if (v >= 0xd800 && v <= 0xdbff) {
					int low;
					if (i + 10 >= t->end ||
					    j[i + 5] != '\\' ||
					    j[i + 6] != 'u' ||
					    (low = hex4(j + i + 7)) < 0xdc00 ||
					    low > 0xdfff)
						return 0;
					v = 0x10000 + ((v - 0xd800) << 10) +
					    low - 0xdc00;
					i += 6;
				}
				if (!v || (v >= 0xd800 && v <= 0xdfff) ||
				    n + (v < 0x80      ? 1u
					 : v < 0x800   ? 2u
					 : v < 0x10000 ? 3u
						       : 4u) >=
					    cap)
					return 0;
				n = put_utf8(o, cap, n, (unsigned)v);
				i += 4;
				continue;
			}
			if (c == 'n')
				c = '\n';
			else if (c == 'r')
				c = '\r';
			else if (c == 't')
				c = '\t';
			else if (c == 'b')
				c = '\b';
			else if (c == 'f')
				c = '\f';
			else if (c != '"' && c != '\\' && c != '/')
				return 0;
		}
		if (!c || n + 1 >= cap)
			return 0;
		o[n++] = (char)c;
	}
	o[n] = 0;
	return 1;
}

/**
 * @brief Extracts a field from the first object of a JSON "items" array.
 *
 * Equivalent to np_json_item_field() with index 0.
 *
 * @param json     JSON text; need not be NUL-terminated.
 * @param len      Length of json in bytes.
 * @param key      Field name to read from items[0].
 * @param out      Buffer receiving the decoded string or raw primitive text.
 * @param capacity Size of out in bytes.
 * @return 1 when the field was found and copied; 0 otherwise.
 */
int np_json_first_item_field(const char *json,
			     size_t len,
			     const char *key,
			     char *out,
			     size_t capacity)
{
	return np_json_item_field(json, len, 0, key, out, capacity);
}

/**
 * @brief Extracts one scalar field from a provider metadata projection.
 *
 * Parses json with up to 2048 tokens (a large stack array). String values
 * are decoded; primitives (numbers, true/false/null) are copied verbatim.
 * Objects and arrays are not returned.
 *
 * @param json     JSON text; need not be NUL-terminated.
 * @param len      Length of json in bytes.
 * @param index    Zero-based position in the "items" array; ignored when
 *                 root is set.
 * @param root     Nonzero to read key from the top-level object instead of
 *                 from items[index].
 * @param key      Field name to read.
 * @param out      Buffer receiving the NUL-terminated value.
 * @param capacity Size of out in bytes.
 * @return 1 when the field was found and fits; 0 when parsing fails, the
 *         item or field is missing, the value is a container, or it is too
 *         long.
 */
static int projection_field(const char *json,
			    size_t len,
			    unsigned index,
			    int root,
			    const char *key,
			    char *out,
			    size_t capacity)
{
	jtok tokens[2048];
	int count = parse_json(json, len, tokens, 2048);
	if (count <= 0)
		return 0;
	int object = 0;
	if (!root) {
		int items = member(json, tokens, count, 0, "items");
		if (items < 0 || tokens[items].type != J_ARRAY)
			return 0;
		object = items + 1;
		while (index-- && object < count)
			object = subtree(tokens, count, object);
		if (object >= count || tokens[object].type != J_OBJECT ||
		    tokens[object].parent != items)
			return 0;
	}
	int value = member(json, tokens, count, object, key);
	if (value < 0)
		return 0;
	if (tokens[value].type == J_STRING)
		return string_value(json, &tokens[value], out, capacity);
	size_t n = (size_t)(tokens[value].end - tokens[value].start);
	if (tokens[value].type != J_PRIMITIVE || n >= capacity)
		return 0;
	memcpy(out, json + tokens[value].start, n);
	out[n] = 0;
	return 1;
}

/**
 * @brief Extracts a field from the object at a given "items" array index.
 * @param json     JSON text; need not be NUL-terminated.
 * @param len      Length of json in bytes.
 * @param index    Zero-based position in the top-level "items" array.
 * @param key      Field name to read from that item.
 * @param out      Buffer receiving the decoded string or raw primitive text.
 * @param capacity Size of out in bytes.
 * @return 1 when the field was found and copied; 0 otherwise.
 */
int np_json_item_field(const char *json,
		       size_t len,
		       unsigned index,
		       const char *key,
		       char *out,
		       size_t capacity)
{
	return projection_field(json, len, index, 0, key, out, capacity);
}

/**
 * @brief Extracts a field from the top-level JSON object.
 * @param json     JSON text; need not be NUL-terminated.
 * @param len      Length of json in bytes.
 * @param key      Top-level field name.
 * @param out      Buffer receiving the decoded string or raw primitive text.
 * @param capacity Size of out in bytes.
 * @return 1 when the field was found and copied; 0 otherwise.
 */
int np_json_root_field(const char *json,
		       size_t len,
		       const char *key,
		       char *out,
		       size_t capacity)
{
	return projection_field(json, len, 0, 1, key, out, capacity);
}

/**
 * @brief Reads a JSON true/false primitive.
 * @param j JSON text the token refers to.
 * @param t Token to read.
 * @param d Receives 1 for true or 0 for false; untouched on failure.
 * @return 1 on success; 0 when the token is not exactly true or false.
 */
static int boolean(const char *j, const jtok *t, int *d)
{
	int n = t->end - t->start;
	if (t->type != J_PRIMITIVE)
		return 0;
	if (n == 4 && !memcmp(j + t->start, "true", 4)) {
		*d = 1;
		return 1;
	}
	if (n == 5 && !memcmp(j + t->start, "false", 5)) {
		*d = 0;
		return 1;
	}
	return 0;
}

/**
 * @brief Reads a non-negative decimal integer primitive.
 *
 * Uses strtoull(), so a leading '-' wraps rather than failing; fractions
 * and exponents are rejected.
 *
 * @param j JSON text the token refers to.
 * @param t Token to read.
 * @param d Receives the value; untouched on failure.
 * @return 1 on success; 0 when the token is not a primitive, is 32 or more
 *         characters long, overflows, or has trailing non-digit characters.
 */
static int number(const char *j, const jtok *t, uint64_t *d)
{
	char b[32], *e;
	unsigned long long v;
	int n = t->end - t->start;
	if (t->type != J_PRIMITIVE || n <= 0 || n >= (int)sizeof b)
		return 0;
	memcpy(b, j + t->start, n);
	b[n] = 0;
	errno = 0;
	v = strtoull(b, &e, 10);
	if (errno || *e)
		return 0;
	*d = (uint64_t)v;
	return 1;
}

/**
 * @brief Checks that a string has well-formed UTF-8 lead/continuation bytes.
 *
 * Only the byte structure is validated; overlong encodings and surrogate
 * code points are not rejected.
 *
 * @param s NUL-terminated string.
 * @return 1 when every multi-byte sequence is complete; 0 otherwise.
 */
static int valid_utf8(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	while (*p) {
		unsigned n;
		if (*p < 0x80) {
			p++;
			continue;
		}
		if ((*p & 0xe0) == 0xc0)
			n = 1;
		else if ((*p & 0xf0) == 0xe0)
			n = 2;
		else if ((*p & 0xf8) == 0xf0)
			n = 3;
		else
			return 0;
		p++;
		while (n--)
			if ((*p++ & 0xc0) != 0x80)
				return 0;
	}
	return 1;
}

/**
 * @brief Escapes a string for embedding inside a JSON string literal.
 *
 * Escapes '"', '\\', newline, carriage return and tab; other control
 * characters are dropped. Output is truncated to fit and always
 * NUL-terminated when cap is nonzero.
 *
 * @param o   Output buffer.
 * @param cap Size of o in bytes.
 * @param s   NUL-terminated input string.
 * @return Number of bytes written, excluding the terminator.
 */
static size_t esc(char *o, size_t cap, const char *s)
{
	size_t n = 0;
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;
		const char *x = NULL;
		if (c == '"')
			x = "\\\"";
		else if (c == '\\')
			x = "\\\\";
		else if (c == '\n')
			x = "\\n";
		else if (c == '\r')
			x = "\\r";
		else if (c == '\t')
			x = "\\t";
		if (x) {
			while (*x && n + 1 < cap)
				o[n++] = *x++;
		} else if (c >= 32 && n + 1 < cap)
			o[n++] = (char)c;
	}
	if (cap)
		o[n < cap ? n : cap - 1] = 0;
	return n;
}

/**
 * @brief Maps a playback state to its Now Playing API name.
 * @param s Playback state.
 * @return Static string "playing", "paused", "buffering", "error" or
 *         "stopped" (the fallback); never NULL.
 */
static const char *state_name(np_state s)
{
	return s == NP_PLAYING	   ? "playing"
	       : s == NP_PAUSED	   ? "paused"
	       : s == NP_BUFFERING ? "buffering"
	       : s == NP_ERROR	   ? "error"
				   : "stopped";
}

/**
 * @brief Maps a playback state to the LMS status "mode" value.
 * @param s Playback state.
 * @return Static string "play", "pause" or "stop" (for every other state);
 *         never NULL.
 */
static const char *lms_mode(np_state s)
{
	return s == NP_PLAYING ? "play" : s == NP_PAUSED ? "pause" : "stop";
}

/**
 * @brief Serializes the public /api/nowplaying status document.
 *
 * Contains source, generation, state, position and track/station metadata
 * but never the session token.
 *
 * @param m   Now Playing manager; must not be NULL.
 * @param out Buffer receiving the JSON document.
 * @param cap Size of out in bytes.
 * @return Length of the JSON written; -1 when it does not fit, in which
 *         case out holds a small error object.
 */
int np_public_json(np_manager *m, char *out, size_t cap)
{
	char so[192], sn[384], id[384], ti[512], ar[512], al[512], st[512],
		aw[768];
	const np_status *s = &m->s;
	int length;
	esc(so, sizeof so, s->source);
	esc(sn, sizeof sn, s->source_name);
	esc(id, sizeof id, s->track.id);
	esc(ti, sizeof ti, s->track.title);
	esc(ar, sizeof ar, s->track.artist);
	esc(al, sizeof al, s->track.album);
	esc(st, sizeof st, s->track.station);
	esc(aw, sizeof aw, s->track.artwork);
	length = snprintf(
		out,
		cap,
		"{\"api_version\":1,\"active\":%s,\"source\":\"%s\",\"name\":"
		"\"%s\",\"generation\":%llu,\"state\":\"%s\",\"live\":%s,"
		"\"position_ms\":%llu,\"duration_ms\":%llu,\"duration_known\":%"
		"s,\"track\":{\"id\":\"%s\",\"title\":\"%s\",\"artist\":\"%s\","
		"\"album\":\"%s\",\"station\":\"%s\",\"artwork\":\"%s\"}}",
		s->active ? "true" : "false",
		so,
		sn,
		(unsigned long long)s->generation,
		state_name(s->state),
		s->live ? "true" : "false",
		(unsigned long long)np_position(m),
		(unsigned long long)s->duration_ms,
		s->duration_known ? "true" : "false",
		id,
		ti,
		ar,
		al,
		st,
		aw);
	return public_metadata_json(s, out, cap, length);
}

/**
 * @brief Serializes the current source as an LMS "status" response.
 *
 * Produces the single-item playlist JSON that Jive/SqueezePlay expects,
 * including remoteMeta buttons and playlist capabilities. When nothing is
 * active or the state is stopped, a minimal stopped response is returned.
 *
 * @param m   Now Playing manager; must not be NULL.
 * @param out Buffer receiving the JSON document.
 * @param cap Size of out in bytes.
 * @return Length of the JSON written (for the stopped response, the
 *         snprintf() result, which may exceed cap); -1 when the full
 *         response does not fit, in which case out holds an error object.
 */
int np_playerstatus_json(np_manager *m, char *out, size_t cap)
{
	const np_status *s = &m->s;
	char ti[512], ar[512], al[512], st[512], aw[768], text[1600],
		identity[NP_ID_MAX * 6];
	const char *display_album;
	uint64_t pos = np_position(m);
	int length;
	if (!s->active || s->state == NP_STOPPED)
		return snprintf(out,
				cap,
				"{\"player_name\":\"Standalone\",\"player_"
				"connected\":1,\"power\":%d,\"mode\":\"stop\","
				"\"time\":0,\"duration\":0,\"playlist_tracks\":"
				"0,\"count\":0,\"offset\":0,\"playlist_cur_"
				"index\":0,\"playlist repeat\":0,\"playlist "
				"shuffle\":0,\"mixer "
				"volume\":%d,\"digital_volume_control\":1,"
				"\"player_needs_upgrade\":0,\"player_is_"
				"upgrading\":0,\"seq_no\":%u}",
				m->power,
				m->volume,
				m->sequence);
	esc(ti, sizeof ti, s->track.title);
	esc(identity,
	    sizeof identity,
	    s->track.id[0]     ? s->track.id
	    : s->station.id[0] ? s->station.id
			       : s->source);
	esc(ar, sizeof ar, s->track.artist);
	esc(al, sizeof al, s->track.album);
	esc(st,
	    sizeof st,
	    s->station.name[0] ? s->station.name : s->track.station);
	esc(aw,
	    sizeof aw,
	    s->track.artwork[0] ? s->track.artwork : s->station.logo);
	display_album = s->live && !al[0] ? st : al;
	snprintf(text,
		 sizeof text,
		 "%s\\n%s%s%s",
		 ti,
		 ar,
		 ar[0] && display_album[0] ? " - " : "",
		 display_album);
	length = snprintf(
		out,
		cap,
		"{\"player_name\":\"Standalone\",\"player_connected\":1,"
		"\"power\":%d,\"mode\":\"%s\",\"rate\":%d,\"time\":%.3f,"
		"\"duration\":%.3f,\"playlist_tracks\":1,\"count\":1,"
		"\"offset\":0,\"playlist_cur_"
		"index\":0,\"playlist_timestamp\":%llu,\"playlist "
		"repeat\":0,\"playlist "
		"shuffle\":0,\"remote\":%d,\"current_title\":\"%s\",\"mixer "
		"volume\":%d,\"digital_volume_control\":1,\"use_volume_"
		"control\":1,\"player_needs_upgrade\":0,\"player_is_"
		"upgrading\":0,\"seq_no\":%u,\"item_loop\":[{\"text\":\"%s\","
		"\"id\":\"%s\",\"track\":\"%s\",\"artist\":\"%s\",\"album\":\"%"
		"s\","
		"\"duration\":%.3f,\"icon\":\"%s\",\"params\":{\"track_id\":-1,"
		"\"playlist_index\":0}}],\"base\":{\"actions\":{\"more\":{"
		"\"cmd\":[\"contextmenu\"],\"itemsParams\":\"params\","
		"\"params\":{"
		"\"menu\":\"track\",\"context\":\"playlist\"},\"window\":{"
		"\"isContextMenu\":1}}}}}",
		m->power,
		lms_mode(s->state),
		s->state == NP_PLAYING ? 1 : 0,
		(double)pos / 1000.0,
		s->duration_known ? (double)s->duration_ms / 1000.0 : 0.0,
		(unsigned long long)s->playlist_revision,
		strcmp(s->source, "demo") ? 1 : 0,
		s->live && st[0] ? st : ti,
		m->volume,
		m->sequence,
		text,
		identity,
		ti,
		ar,
		display_album,
		s->duration_known ? (double)s->duration_ms / 1000.0 : 0.0,
		aw);
	if (length >= 0 && (size_t)length < cap) {
		char provider[NP_SOURCE_MAX * 6];
		esc(provider, sizeof provider, s->source);
		int extra = snprintf(
			out + length - 1,
			cap - (size_t)length + 1,
			",\"playlist_provider\":\"%s\",\"provider_generation\":"
			"\"%llu\",\"remoteMeta\":{\"shuffle\":true,\"repeat\":"
			"true,\"buttons\":{\"fwd\":%d,\"rew\":%d,\"shuffle\":{"
			"\"jiveStyle\":\"shuffleDisabled\",\"command\":["
			"\"jiveblankcommand\"]},\"repeat\":{\"jiveStyle\":"
			"\"repeatDisabled\",\"command\":[\"jiveblankcommand\"]}"
			"}},\"playlist_capabilities\":{\"select\":false,"
			"\"remove\":false,\"move\":false,\"clear\":false,"
			"\"next\":%s,\"previous\":%s}}",
			provider,
			(unsigned long long)s->generation,
			s->capabilities.next ? 1 : 0,
			s->capabilities.previous ? 1 : 0,
			s->capabilities.next ? "true" : "false",
			s->capabilities.previous ? "true" : "false");
		if (extra < 0 || (size_t)extra >= cap - (size_t)length + 1)
			length = -1;
		else
			length += extra - 1;
	}
	if (length < 0 || (size_t)length >= cap) {
		snprintf(out,
			 cap,
			 "{\"count\":0,\"offset\":0,\"item_loop\":[],\"error\":"
			 "\"status_too_large\"}");
		return -1;
	}
	return length;
}

/**
 * @brief Reads an optional or required string member of an object.
 * @param j        JSON text the tokens refer to.
 * @param t        Token array from parse_json().
 * @param n        Number of valid tokens in t.
 * @param obj      Index of the object token.
 * @param k        Member name.
 * @param o        Buffer receiving the decoded string; left unchanged when
 *                 the member is absent.
 * @param cap      Size of o in bytes.
 * @param required Nonzero when an absent member is an error.
 * @return 1 when the member was decoded as valid UTF-8, or is absent and
 *         not required; 0 otherwise.
 */
static int getstr(const char *j,
		  jtok *t,
		  int n,
		  int obj,
		  const char *k,
		  char *o,
		  size_t cap,
		  int required)
{
	int x = member(j, t, n, obj, k);
	if (x < 0)
		return !required;
	if (!string_value(j, &t[x], o, cap) || !valid_utf8(o))
		return 0;
	return 1;
}

/**
 * @brief Reads an optional boolean member of an object.
 * @param j   JSON text the tokens refer to.
 * @param t   Token array from parse_json().
 * @param n   Number of valid tokens in t.
 * @param obj Index of the object token.
 * @param k   Member name.
 * @param d   Receives 1/0; left unchanged when the member is absent.
 * @return 1 when the member is absent or a valid boolean; 0 otherwise.
 */
static int
getbool(const char *j, jtok *t, int n, int obj, const char *k, int *d)
{
	int x = member(j, t, n, obj, k);
	return x < 0 ? 1 : boolean(j, &t[x], d);
}

/**
 * @brief Reads an optional unsigned integer member of an object.
 * @param j   JSON text the tokens refer to.
 * @param t   Token array from parse_json().
 * @param n   Number of valid tokens in t.
 * @param obj Index of the object token.
 * @param k   Member name.
 * @param d   Receives the value; left unchanged when the member is absent.
 * @return 1 when the member is absent or a valid number; 0 otherwise.
 */
static int
getnum(const char *j, jtok *t, int n, int obj, const char *k, uint64_t *d)
{
	int x = member(j, t, n, obj, k);
	return x < 0 ? 1 : number(j, &t[x], d);
}

/**
 * @brief Tests whether an object has a direct member with the given key.
 * @param j   JSON text the tokens refer to.
 * @param t   Token array from parse_json().
 * @param n   Number of valid tokens in t.
 * @param obj Index of the object token.
 * @param k   Member name.
 * @return Nonzero when the member exists; 0 otherwise.
 */
static int has_member(const char *j, jtok *t, int n, int obj, const char *k)
{
	return member(j, t, n, obj, k) >= 0;
}

/**
 * @brief Reads a bounded optional unsigned metadata value.
 *
 * Zero means unknown. An absent member leaves *out unchanged.
 *
 * @param j       JSON text the tokens refer to.
 * @param t       Token array from parse_json().
 * @param n       Number of valid tokens in t.
 * @param obj     Index of the object token.
 * @param key     Member name.
 * @param out     Receives the value when present.
 * @param maximum Largest accepted value.
 * @return 1 when absent or valid and within range; 0 otherwise.
 */
static int metadata_uint(const char *j,
			 jtok *t,
			 int n,
			 int obj,
			 const char *key,
			 unsigned *out,
			 unsigned maximum)
{
	uint64_t value = *out;
	if (!getnum(j, t, n, obj, key, &value) || value > maximum)
		return 0;
	*out = (unsigned)value;
	return 1;
}

/**
 * @brief Parses an optional audio-quality object as an atomic snapshot.
 *
 * A supplied object replaces *audio entirely rather than merging, and an
 * explicit null clears it. bitrate_mode must be "CBR", "VBR" or empty;
 * lossless is stored as 2 (true) or 1 (false); replaygain_db must be within
 * +/-100 dB and is stored in millidecibels.
 *
 * @param j      JSON text the tokens refer to.
 * @param t      Token array from parse_json().
 * @param n      Number of valid tokens in t.
 * @param parent Index of the object containing the audio member.
 * @param key    Member name ("audio" or "transport").
 * @param audio  Receives the parsed values; untouched when the member is
 *               absent, possibly partly filled on failure.
 * @return 1 when absent, null, or valid; 0 on any invalid field.
 */
static int audio_read(const char *j,
		      jtok *t,
		      int n,
		      int parent,
		      const char *key,
		      np_audio *audio)
{
	int obj = member(j, t, n, parent, key), x, value;
	char gain[48], *end;
	double db;
	if (obj < 0)
		return 1;
	/* A supplied audio object is a quality snapshot, not a partial merge.
	 */
	memset(audio, 0, sizeof *audio);
	if (t[obj].type == J_PRIMITIVE && t[obj].end - t[obj].start == 4 &&
	    !memcmp(j + t[obj].start, "null", 4)) {
		memset(audio, 0, sizeof *audio);
		return 1;
	}
	if (t[obj].type != J_OBJECT ||
	    !getstr(j,
		    t,
		    n,
		    obj,
		    "codec",
		    audio->codec,
		    sizeof audio->codec,
		    0) ||
	    !getstr(j,
		    t,
		    n,
		    obj,
		    "bitrate_mode",
		    audio->bitrate_mode,
		    sizeof audio->bitrate_mode,
		    0) ||
	    !metadata_uint(j,
			   t,
			   n,
			   obj,
			   "bitrate_kbps",
			   &audio->bitrate_kbps,
			   100000) ||
	    !metadata_uint(j,
			   t,
			   n,
			   obj,
			   "sample_rate_hz",
			   &audio->sample_rate_hz,
			   768000) ||
	    !metadata_uint(j, t, n, obj, "bit_depth", &audio->bit_depth, 64) ||
	    !metadata_uint(j, t, n, obj, "channels", &audio->channels, 32))
		return 0;
	if (audio->bitrate_mode[0] && strcmp(audio->bitrate_mode, "CBR") &&
	    strcmp(audio->bitrate_mode, "VBR"))
		return 0;
	x = member(j, t, n, obj, "lossless");
	if (x >= 0) {
		if (!boolean(j, &t[x], &value))
			return 0;
		audio->lossless = value ? 2 : 1;
	}
	x = member(j, t, n, obj, "replaygain_db");
	if (x >= 0) {
		int length = t[x].end - t[x].start;
		if (t[x].type != J_PRIMITIVE || length <= 0 ||
		    (size_t)length >= sizeof gain)
			return 0;
		memcpy(gain, j + t[x].start, (size_t)length);
		gain[length] = 0;
		db = strtod(gain, &end);
		if (*end || !isfinite(db) || db < -100 || db > 100)
			return 0;
		audio->replaygain_known = 1;
		audio->replaygain_millidb = (int)(db * 1000);
	}
	return 1;
}

/**
 * @brief Parses the optional top-level "station" object as a snapshot.
 *
 * Station attributes are read separately from track attributes. A supplied
 * object replaces *station entirely; an explicit null clears it.
 *
 * @param j       JSON text the tokens refer to.
 * @param t       Token array from parse_json().
 * @param n       Number of valid tokens in t.
 * @param station Receives the station fields; untouched when the member is
 *                absent, possibly partly filled on failure.
 * @return 1 when absent, null, or valid; 0 on any invalid field.
 */
static int station_read(const char *j, jtok *t, int n, np_station *station)
{
	int obj = member(j, t, n, 0, "station");
	if (obj < 0)
		return 1;
	memset(station, 0, sizeof *station);
	if (t[obj].type == J_PRIMITIVE && t[obj].end - t[obj].start == 4 &&
	    !memcmp(j + t[obj].start, "null", 4))
		return 1;
	if (t[obj].type != J_OBJECT)
		return 0;
#define STATION_STRING(key, field)                                             \
	if (!getstr(j,                                                         \
		    t,                                                         \
		    n,                                                         \
		    obj,                                                       \
		    key,                                                       \
		    station->field,                                            \
		    sizeof station->field,                                     \
		    0))                                                        \
	return 0
	STATION_STRING("id", id);
	STATION_STRING("name", name);
	STATION_STRING("description", description);
	STATION_STRING("homepage", homepage);
	STATION_STRING("stream_url", stream_url);
	STATION_STRING("logo", logo);
	STATION_STRING("country", country);
	STATION_STRING("language", language);
	STATION_STRING("genre", genre);
#undef STATION_STRING
	return audio_read(j, t, n, obj, "audio", &station->audio);
}

/**
 * @brief Compares two track records byte for byte.
 * @param a First track.
 * @param b Second track.
 * @return Nonzero when the records are identical; 0 otherwise.
 */
static int track_equal(const np_track *a, const np_track *b)
{
	return !memcmp(a, b, sizeof *a);
}

/**
 * @brief Increments a revision counter, skipping 0 on wrap-around.
 * @param value Current revision.
 * @return value + 1, or 1 when that would wrap to 0.
 */
static uint64_t next_revision(uint64_t value)
{
	value++;
	return value ? value : 1;
}

/**
 * @brief Checks the request's session_id against the active owner's token.
 * @param m Now Playing manager.
 * @param j JSON request body.
 * @param t Token array from parse_json().
 * @param n Number of valid tokens in t.
 * @return Nonzero when a source is active and session_id is present and
 *         matches; 0 otherwise.
 */
static int session_ok(np_manager *m, const char *j, jtok *t, int n)
{
	char token[NP_TOKEN_MAX];
	return getstr(j, t, n, 0, "session_id", token, sizeof token, 1) &&
	       m->s.active && !strcmp(token, m->s.session_id);
}

/**
 * @brief Writes a {"success":false,"error":code} response.
 * @param out  Buffer receiving the JSON; truncated to fit.
 * @param cap  Size of out in bytes.
 * @param code Error code string; inserted without JSON escaping.
 * @return Always 0.
 */
static int error_json(char *out, size_t cap, const char *code)
{
	snprintf(out, cap, "{\"success\":false,\"error\":\"%s\"}", code);
	return 0;
}

/**
 * @brief Queues a control command for the active external source.
 *
 * Each command gets a new id and is tagged with the current generation.
 * The owner fetches commands with GET /api/nowplaying/commands and removes
 * them with /commands/ack.
 *
 * @param m       Now Playing manager; may be NULL.
 * @param command Command name (e.g. "pause"); truncated to fit and not
 *                escaped when serialized, so it must be a trusted literal.
 * @param value   Numeric argument for the command (e.g. seek position).
 * @return 1 when queued; 0 when m is NULL, no source is active, or the
 *         queue is full.
 */
int np_queue_command(np_manager *m, const char *command, int64_t value)
{
	unsigned tail;
	if (!m || !m->s.active || m->q_count >= m->command_limit)
		return 0;
	tail = (m->q_head + m->q_count) % NP_COMMANDS_MAX;
	m->queue[tail].id = ++m->command_counter;
	m->queue[tail].generation = m->s.generation;
	snprintf(m->queue[tail].command,
		 sizeof m->queue[tail].command,
		 "%s",
		 command);
	m->queue[tail].value = value;
	m->q_count++;
	return 1;
}

/**
 * @brief Serializes the pending command queue as a JSON response.
 * @param m   Now Playing manager.
 * @param out Buffer receiving the JSON; may be truncated when too small.
 * @param cap Size of out in bytes.
 * @return Always 200 (HTTP status).
 */
static int commands_json(np_manager *m, char *out, size_t cap)
{
	size_t u = 0;
	unsigned i;
	u += (size_t)snprintf(
		out + u, cap - u, "{\"success\":true,\"commands\":[");
	for (i = 0; i < m->q_count && u < cap; i++) {
		np_command *q = &m->queue[(m->q_head + i) % NP_COMMANDS_MAX];
		u += (size_t)snprintf(
			out + u,
			cap - u,
			"%s{\"id\":%llu,\"command\":\"%s\",\"value\":%lld}",
			i ? "," : "",
			(unsigned long long)q->id,
			q->command,
			(long long)q->value);
	}
	snprintf(out + u, u < cap ? cap - u : 0, "]}");
	return 200;
}

/**
 * @brief Handles one request to the Now Playing HTTP API.
 *
 * Routes: GET /api/nowplaying (public status), POST .../claim (take
 * ownership, returns a session token), .../update (state and metadata),
 * .../heartbeat (renew lease), .../release, GET .../commands?session_id=
 * and POST .../commands/ack. Updates are validated into a candidate
 * snapshot and only applied when every field is valid; revision counters
 * are bumped per change category.
 *
 * @param m       Now Playing manager; must not be NULL.
 * @param method  HTTP method, e.g. "GET" or "POST".
 * @param path    Request path including any query string.
 * @param body    Request body (JSON); need not be NUL-terminated.
 * @param len     Length of body in bytes; more than 16384 is rejected.
 * @param out     Buffer receiving the JSON response body.
 * @param cap     Size of out in bytes.
 * @param changed Optional; receives a mask of NP_CHANGE_* flags describing
 *                what changed (0 when nothing changed). May be NULL.
 * @return HTTP status code: 200, 201 (claim), 400, 404, 405, 409 (bad
 *         session), 413 (body too large) or 503 (no entropy for a token).
 */
int np_api(np_manager *m,
	   const char *method,
	   const char *path,
	   const char *body,
	   size_t len,
	   char *out,
	   size_t cap,
	   int *changed)
{
	jtok t[JTOKENS];
	int n = -1;
	uint64_t now = np_monotonic_ms();
	if (changed)
		*changed = 0;
	if (!strcmp(method, "GET") && !strcmp(path, "/api/nowplaying")) {
		np_public_json(m, out, cap);
		return 200;
	}
	if (len > 16384) {
		error_json(out, cap, "payload_too_large");
		return 413;
	}
	if (strcmp(method, "POST") &&
	    strncmp(path, "/api/nowplaying/commands", 24)) {
		error_json(out, cap, "method_not_allowed");
		return 405;
	}
	if (len)
		n = parse_json(body, len, t, JTOKENS);
	if (len && n < 0) {
		error_json(out, cap, "invalid_json");
		return 400;
	}
	if (!strcmp(path, "/api/nowplaying/claim")) {
		int co;
		char source[NP_SOURCE_MAX], name[NP_NAME_MAX];
		if (strcmp(method, "POST") || n < 0 ||
		    !getstr(body,
			    t,
			    n,
			    0,
			    "source",
			    source,
			    sizeof source,
			    1) ||
		    !getstr(body, t, n, 0, "name", name, sizeof name, 1)) {
			error_json(out, cap, "invalid_claim");
			return 400;
		}
		reset_status(m);
		m->s.active = 1;
		m->s.generation = ++m->generation_counter;
		m->s.activated_ms = m->s.last_update_ms = now;
		snprintf(m->s.source, sizeof m->s.source, "%s", source);
		snprintf(m->s.source_name, sizeof m->s.source_name, "%s", name);
		if (!alloc_token(m->s.session_id)) {
			reset_status(m);
			error_json(out, cap, "entropy_unavailable");
			return 503;
		}
		co = member(body, t, n, 0, "capabilities");
		if (co >= 0 && t[co].type != J_OBJECT) {
			reset_status(m);
			error_json(out, cap, "invalid_capabilities");
			return 400;
		}
		if (co >= 0) {
			if (!getbool(body,
				     t,
				     n,
				     co,
				     "play",
				     &m->s.capabilities.play) ||
			    !getbool(body,
				     t,
				     n,
				     co,
				     "pause",
				     &m->s.capabilities.pause) ||
			    !getbool(body,
				     t,
				     n,
				     co,
				     "stop",
				     &m->s.capabilities.stop) ||
			    !getbool(body,
				     t,
				     n,
				     co,
				     "next",
				     &m->s.capabilities.next) ||
			    !getbool(body,
				     t,
				     n,
				     co,
				     "previous",
				     &m->s.capabilities.previous) ||
			    !getbool(body,
				     t,
				     n,
				     co,
				     "seek",
				     &m->s.capabilities.seek) ||
			    !getbool(body,
				     t,
				     n,
				     co,
				     "volume",
				     &m->s.capabilities.volume)) {
				reset_status(m);
				error_json(out, cap, "invalid_capabilities");
				return 400;
			}
		}
		snprintf(out,
			 cap,
			 "{\"success\":true,\"session_id\":\"%s\","
			 "\"generation\":%llu,\"active\":true}",
			 m->s.session_id,
			 (unsigned long long)m->s.generation);
		if (changed)
			*changed = NP_CHANGE_OWNER;
		return 201;
	}
	if (!strcmp(path, "/api/nowplaying/update")) {
		char state[20] = {0}, incoming_id[NP_ID_MAX] = {0};
		np_status candidate = m->s;
		int tr, flags = 0, live = candidate.live;
		uint64_t pos = candidate.position_ms,
			 dur = candidate.duration_ms;
		if (n < 0 || !session_ok(m, body, t, n)) {
			error_json(out, cap, "invalid_session");
			return 409;
		}
		if (!getstr(body, t, n, 0, "state", state, sizeof state, 0) ||
		    !getbool(body, t, n, 0, "live", &live) ||
		    !getnum(body, t, n, 0, "position_ms", &pos)) {
			error_json(out, cap, "invalid_update");
			return 400;
		}
		if (state[0]) {
			if (!strcmp(state, "playing"))
				candidate.state = NP_PLAYING;
			else if (!strcmp(state, "paused"))
				candidate.state = NP_PAUSED;
			else if (!strcmp(state, "stopped"))
				candidate.state = NP_STOPPED;
			else if (!strcmp(state, "buffering"))
				candidate.state = NP_BUFFERING;
			else if (!strcmp(state, "error"))
				candidate.state = NP_ERROR;
			else {
				error_json(out, cap, "invalid_state");
				return 400;
			}
		}
		if (!station_read(body, t, n, &candidate.station)) {
			error_json(out, cap, "invalid_station");
			return 400;
		}
		if ((m->s.station.id[0] && candidate.station.id[0] &&
		     strcmp(m->s.station.id, candidate.station.id)) ||
		    (!m->s.station.id[0] && m->s.station.name[0] &&
		     candidate.station.name[0] &&
		     strcmp(m->s.station.name, candidate.station.name))) {
			memset(&candidate.track, 0, sizeof candidate.track);
			dur = pos = 0;
			flags |= NP_CHANGE_IDENTITY;
		}
		tr = member(body, t, n, 0, "track");
		if (tr >= 0) {
			if (t[tr].type != J_OBJECT) {
				error_json(out, cap, "invalid_track");
				return 400;
			}
			if (has_member(body, t, n, tr, "id")) {
				if (!getstr(body,
					    t,
					    n,
					    tr,
					    "id",
					    incoming_id,
					    sizeof incoming_id,
					    1)) {
					error_json(out, cap, "invalid_track");
					return 400;
				}
				if (strcmp(incoming_id, candidate.track.id)) {
					memset(&candidate.track,
					       0,
					       sizeof candidate.track);
					memset(&candidate.station,
					       0,
					       sizeof candidate.station);
					dur = 0;
				}
				snprintf(candidate.track.id,
					 sizeof candidate.track.id,
					 "%s",
					 incoming_id);
			}
			if (!getstr(body,
				    t,
				    n,
				    tr,
				    "title",
				    candidate.track.title,
				    sizeof candidate.track.title,
				    0) ||
			    !getstr(body,
				    t,
				    n,
				    tr,
				    "artist",
				    candidate.track.artist,
				    sizeof candidate.track.artist,
				    0) ||
			    !getstr(body,
				    t,
				    n,
				    tr,
				    "album",
				    candidate.track.album,
				    sizeof candidate.track.album,
				    0) ||
			    !getstr(body,
				    t,
				    n,
				    tr,
				    "album_artist",
				    candidate.track.album_artist,
				    sizeof candidate.track.album_artist,
				    0) ||
			    !getstr(body,
				    t,
				    n,
				    tr,
				    "station",
				    candidate.track.station,
				    sizeof candidate.track.station,
				    0) ||
			    !getstr(body,
				    t,
				    n,
				    tr,
				    "content_type",
				    candidate.track.content_type,
				    sizeof candidate.track.content_type,
				    0) ||
			    !getstr(body,
				    t,
				    n,
				    tr,
				    "artwork_url",
				    candidate.track.artwork,
				    sizeof candidate.track.artwork,
				    0) ||
			    !getnum(body, t, n, tr, "duration_ms", &dur)) {
				error_json(out, cap, "invalid_track");
				return 400;
			}
			if (!audio_read(body,
					t,
					n,
					tr,
					"audio",
					&candidate.track.audio) ||
			    !audio_read(body,
					t,
					n,
					tr,
					"transport",
					&candidate.track.transport) ||
			    !metadata_uint(body,
					   t,
					   n,
					   tr,
					   "year",
					   &candidate.track.year,
					   9999) ||
			    !metadata_uint(body,
					   t,
					   n,
					   tr,
					   "track_number",
					   &candidate.track.track_number,
					   100000) ||
			    !metadata_uint(body,
					   t,
					   n,
					   tr,
					   "disc_number",
					   &candidate.track.disc_number,
					   10000)) {
				error_json(out, cap, "invalid_audio");
				return 400;
			}
#define TRACK_STRING(key, field)                                               \
	if (!getstr(body,                                                      \
		    t,                                                         \
		    n,                                                         \
		    tr,                                                        \
		    key,                                                       \
		    candidate.track.field,                                     \
		    sizeof candidate.track.field,                              \
		    0)) {                                                      \
		error_json(out, cap, "invalid_track");                         \
		return 400;                                                    \
	}
			TRACK_STRING("genre", genre);
			TRACK_STRING("comment", comment);
			TRACK_STRING("subtitle", subtitle);
			TRACK_STRING("url", url);
			TRACK_STRING("info_link", info_link);
#undef TRACK_STRING
		}
		if (!station_read(body, t, n, &candidate.station)) {
			error_json(out, cap, "invalid_station");
			return 400;
		}
		if (candidate.state == NP_STOPPED) {
			memset(&candidate.track, 0, sizeof candidate.track);
			memset(&candidate.station, 0, sizeof candidate.station);
			dur = pos = 0;
		}
		candidate.live = live;
		candidate.position_ms = pos;
		candidate.duration_ms = dur;
		candidate.duration_known = !live && dur > 0;
		candidate.last_update_ms = now;
		if (candidate.state != m->s.state ||
		    candidate.live != m->s.live ||
		    candidate.position_ms != m->s.position_ms ||
		    candidate.duration_ms != m->s.duration_ms ||
		    candidate.duration_known != m->s.duration_known)
			flags |= NP_CHANGE_PLAYBACK;
		if (!track_equal(&candidate.track, &m->s.track) ||
		    memcmp(&candidate.station,
			   &m->s.station,
			   sizeof candidate.station))
			flags |= NP_CHANGE_METADATA;
		if (strcmp(candidate.track.id, m->s.track.id))
			flags |= NP_CHANGE_IDENTITY;
		if (strcmp(candidate.track.artwork, m->s.track.artwork))
			flags |= NP_CHANGE_ARTWORK;
		if (flags & NP_CHANGE_METADATA)
			candidate.metadata_revision =
				next_revision(m->s.metadata_revision);
		if (flags & NP_CHANGE_PLAYBACK)
			candidate.playback_revision =
				next_revision(m->s.playback_revision);
		if (flags & NP_CHANGE_IDENTITY)
			candidate.playlist_revision =
				next_revision(m->s.playlist_revision);
		if (flags & NP_CHANGE_ARTWORK)
			candidate.artwork_revision =
				next_revision(m->s.artwork_revision);
		candidate.position_clock_ms = (flags & NP_CHANGE_PLAYBACK)
						      ? now
						      : m->s.position_clock_ms;
		m->s = candidate;
		snprintf(out,
			 cap,
			 "{\"success\":true,\"generation\":%llu}",
			 (unsigned long long)m->s.generation);
		if (changed)
			*changed = flags;
		return 200;
	}
	if (!strcmp(path, "/api/nowplaying/heartbeat")) {
		if (n < 0 || !session_ok(m, body, t, n)) {
			error_json(out, cap, "invalid_session");
			return 409;
		}
		m->s.last_update_ms = now;
		snprintf(out,
			 cap,
			 "{\"success\":true,\"generation\":%llu}",
			 (unsigned long long)m->s.generation);
		return 200;
	}
	if (!strcmp(path, "/api/nowplaying/release")) {
		if (n < 0 || !session_ok(m, body, t, n)) {
			error_json(out, cap, "invalid_session");
			return 409;
		}
		reset_status(m);
		snprintf(out, cap, "{\"success\":true}");
		if (changed)
			*changed = NP_CHANGE_OWNER;
		return 200;
	}
	if (!strncmp(path, "/api/nowplaying/commands?", 25)) {
		const char *q = strstr(path, "session_id=");
		if (strcmp(method, "GET") || !q || !m->s.active ||
		    strcmp(q + 11, m->s.session_id)) {
			error_json(out, cap, "invalid_session");
			return 409;
		}
		return commands_json(m, out, cap);
	}
	if (!strcmp(path, "/api/nowplaying/commands/ack")) {
		uint64_t id = 0;
		if (n < 0 || !session_ok(m, body, t, n) ||
		    !getnum(body, t, n, 0, "id", &id)) {
			error_json(out, cap, "invalid_ack");
			return 400;
		}
		while (m->q_count && m->queue[m->q_head].id <= id) {
			m->q_head = (m->q_head + 1) % NP_COMMANDS_MAX;
			m->q_count--;
		}
		snprintf(out, cap, "{\"success\":true}");
		return 200;
	}
	error_json(out, cap, "not_found");
	return 404;
}

/**
 * @brief Activates the built-in demo source playing a fixed track.
 *
 * Replaces any current source with a new generation, source "demo" and the
 * internal session id "internal-demo".
 *
 * @param m Now Playing manager; must not be NULL.
 * @return Always 1.
 */
int np_demo(np_manager *m)
{
	reset_status(m);
	m->s.active = 1;
	m->s.generation = ++m->generation_counter;
	m->s.activated_ms = m->s.last_update_ms = np_monotonic_ms();
	m->s.state = NP_PLAYING;
	m->s.capabilities.next = 1;
	snprintf(m->s.source, sizeof m->s.source, "demo");
	snprintf(m->s.source_name, sizeof m->s.source_name, "Now Playing Demo");
	snprintf(m->s.session_id, sizeof m->s.session_id, "internal-demo");
	snprintf(m->s.track.id, sizeof m->s.track.id, "900001");
	snprintf(m->s.track.title, sizeof m->s.track.title, "Sultans of Swing");
	snprintf(m->s.track.artist, sizeof m->s.track.artist, "Dire Straits");
	snprintf(m->s.track.album, sizeof m->s.track.album, "Dire Straits");
	m->s.duration_ms = 348000;
	m->s.duration_known = 1;
	m->s.position_clock_ms = np_monotonic_ms();
	m->s.playlist_revision = 1;
	return 1;
}

/**
 * @brief Advances the demo source to its next track.
 *
 * Alternates between the two demo tracks and restarts the position.
 *
 * @param m Now Playing manager; may be NULL.
 * @return 1 when advanced; 0 when m is NULL or the demo is not the source.
 */
int np_demo_next(np_manager *m)
{
	if (!m || strcmp(m->s.source, "demo"))
		return 0;
	if (!strcmp(m->s.track.id, "900001")) {
		snprintf(m->s.track.id, sizeof m->s.track.id, "900002");
		snprintf(m->s.track.title,
			 sizeof m->s.track.title,
			 "Money for Nothing");
		snprintf(m->s.track.album,
			 sizeof m->s.track.album,
			 "Brothers in Arms");
		m->s.duration_ms = 506000;
	} else
		np_demo(m);
	m->s.position_ms = 0;
	m->s.position_clock_ms = np_monotonic_ms();
	m->s.playlist_revision++;
	return 1;
}

/* LMS serializers share one bounded writer. A short buffer produces an error
 * object, never a truncated JSON document or an out-of-bounds append. */
typedef struct {
	char *out;
	size_t cap, used;
	int failed;
} np_writer;

typedef struct {
	const char *key, *label, *value;
	char number[48];
	int numeric;
} np_field;

/**
 * @brief Appends printf-formatted text to a bounded writer.
 *
 * Once an append does not fit, the writer is marked failed and all further
 * writes are ignored.
 *
 * @param w      Writer to append to.
 * @param format printf-style format followed by its arguments.
 */
static void write_json(np_writer *w, const char *format, ...)
{
	va_list args;
	int length;
	if (w->failed)
		return;
	va_start(args, format);
	length = vsnprintf(w->out + w->used, w->cap - w->used, format, args);
	va_end(args);
	if (length < 0 || (size_t)length >= w->cap - w->used)
		w->failed = 1;
	else
		w->used += (size_t)length;
}

/**
 * @brief Appends a span of already safe bytes to a bounded writer.
 *
 * Leaves room for, and writes, a terminating NUL. Marks the writer failed
 * when the span does not fit.
 *
 * @param w      Writer to append to.
 * @param bytes  Bytes to copy.
 * @param length Number of bytes in bytes.
 */
static void write_bytes(np_writer *w, const unsigned char *bytes, size_t length)
{
	if (w->failed)
		return;
	if (length >= w->cap - w->used) {
		w->failed = 1;
		return;
	}
	memcpy(w->out + w->used, bytes, length);
	w->used += length;
	w->out[w->used] = 0;
}

/**
 * @brief Appends a string's JSON-escaped contents without quotes.
 *
 * Copies safe runs in spans, avoiding a printf call for every byte; '"' and
 * '\\' are backslash-escaped and control characters become \u00XX.
 *
 * @param w     Writer to append to.
 * @param value NUL-terminated UTF-8 string.
 */
static void write_string_content(np_writer *w, const char *value)
{
	const unsigned char *p = (const unsigned char *)value;
	while (*p && !w->failed) {
		const unsigned char *start = p;
		while (*p >= 32 && *p != '"' && *p != '\\')
			p++;
		write_bytes(w, start, (size_t)(p - start));
		if (!*p || w->failed)
			break;
		if (*p == '"' || *p == '\\')
			write_json(w, "\\%c", *p);
		else
			write_json(w, "\\u%04x", *p);
		p++;
	}
}

/**
 * @brief Appends one JSON string literal, including its quotes.
 * @param w     Writer to append to.
 * @param value NUL-terminated UTF-8 string.
 */
static void write_string(np_writer *w, const char *value)
{
	write_json(w, "\"");
	write_string_content(w, value);
	write_json(w, "\"");
}

/**
 * @brief Adds a string metadata field, skipping empty or unknown values.
 *
 * The field stores the pointers, so key, label and value must outlive f.
 * The caller guarantees room in f.
 *
 * @param f     Field array to append to.
 * @param count Number of fields in f; incremented when a field is added.
 * @param key   JSON key for the field.
 * @param label Human-readable label for info menus, or NULL to hide the
 *              field from text menus.
 * @param value Field value; NULL or empty skips the field.
 */
static void field_string(np_field *f,
			 int *count,
			 const char *key,
			 const char *label,
			 const char *value)
{
	if (!value || !value[0])
		return;
	f[*count].key = key;
	f[*count].label = label;
	f[*count].value = value;
	f[*count].numeric = 0;
	(*count)++;
}

/**
 * @brief Adds a numeric metadata field formatted with fixed decimals.
 *
 * The value is rendered into the field's own buffer; the caller selects
 * the precision and guarantees room in f.
 *
 * @param f        Field array to append to.
 * @param count    Number of fields in f; always incremented.
 * @param key      JSON key for the field.
 * @param label    Human-readable label for info menus, or NULL to hide it.
 * @param value    Numeric value.
 * @param decimals Digits after the decimal point.
 */
static void field_number(np_field *f,
			 int *count,
			 const char *key,
			 const char *label,
			 double value,
			 int decimals)
{
	np_field *field = &f[*count];
	field->key = key;
	field->label = label;
	snprintf(field->number, sizeof field->number, "%.*f", decimals, value);
	field->value = field->number;
	field->numeric = 1;
	(*count)++;
}

/**
 * @brief Selects track metadata fields for an LMS tag string.
 *
 * Uses the standard Queries.pm track tag map. Always emits "id" (-1) and
 * "title" first; repeated tags are ignored, unknown tags and empty values
 * are skipped, and station values fill in when track values are missing.
 *
 * @param s    Status snapshot to read.
 * @param tags LMS tag letters, e.g. "gald".
 * @param f    Field array receiving the fields; must have room for every
 *             supported tag (callers pass 40 entries).
 * @return Number of fields written to f.
 */
static int collect_fields(const np_status *s, const char *tags, np_field *f)
{
	const np_track *t = &s->track;
	const np_audio *a = &t->audio;
	const char *station = s->station.name[0] ? s->station.name : t->station;
	int count = 0;
	const char *p;
	field_number(f, &count, "id", NULL, -1, 0);
	field_string(f, &count, "title", "Title", t->title);
	for (p = tags; *p; p++) {
		if (memchr(tags, *p, (size_t)(p - tags)))
			continue;
		switch (*p) {
#define STRING_TAG(tag, key, label, value)                                     \
	case tag:                                                              \
		field_string(f, &count, key, label, value);                    \
		break
#define NUMBER_TAG(tag, key, label, value)                                     \
	case tag:                                                              \
		if (value)                                                     \
			field_number(f, &count, key, label, value, 0);         \
		break
			STRING_TAG('a', "artist", "Artist", t->artist);
		case 'A':
			if (!strchr(tags, 'a'))
				field_string(f,
					     &count,
					     "artist",
					     "Artist",
					     t->artist);
			break;
			STRING_TAG('l', "album", "Album", t->album);
			STRING_TAG('g',
				   "genre",
				   "Genre",
				   t->genre[0] ? t->genre : s->station.genre);
			STRING_TAG('k', "comment", "Comment", t->comment);
			STRING_TAG('z', "subtitle", "Subtitle", t->subtitle);
			STRING_TAG('o',
				   "type",
				   "Type",
				   a->codec[0] ? a->codec : t->content_type);
			STRING_TAG('u',
				   "url",
				   "URL",
				   t->url[0] ? t->url : s->station.stream_url);
			STRING_TAG('K',
				   "artwork_url",
				   NULL,
				   t->artwork[0] ? t->artwork
						 : s->station.logo);
			STRING_TAG('N', "remote_title", "Station", station);
			STRING_TAG('L',
				   "info_link",
				   "Information",
				   t->info_link[0] ? t->info_link
						   : s->station.homepage);
			NUMBER_TAG('y', "year", "Year", t->year);
			NUMBER_TAG('t', "tracknum", "Track", t->track_number);
			NUMBER_TAG('i', "disc", "Disc", t->disc_number);
			NUMBER_TAG('T',
				   "samplerate",
				   "Sample rate (Hz)",
				   a->sample_rate_hz);
			NUMBER_TAG('I',
				   "samplesize",
				   "Sample size (bits)",
				   a->bit_depth);
			NUMBER_TAG('H', "channels", "Channels", a->channels);
		case 'r':
			if (a->bitrate_kbps) {
				np_field *field = &f[count];
				snprintf(field->number,
					 sizeof field->number,
					 "%ukbps%s%s",
					 a->bitrate_kbps,
					 a->bitrate_mode[0] ? " " : "",
					 a->bitrate_mode);
				field_string(f,
					     &count,
					     "bitrate",
					     "Bitrate",
					     field->number);
			}
			break;
		case 'Q':
			if (a->lossless)
				field_number(f,
					     &count,
					     "lossless",
					     "Lossless",
					     a->lossless == 2,
					     0);
			break;
		case 'Y':
			if (a->replaygain_known)
				field_number(f,
					     &count,
					     "replay_gain",
					     "ReplayGain (dB)",
					     a->replaygain_millidb / 1000.0,
					     3);
			break;
		case 'x':
			field_number(f, &count, "remote", NULL, 1, 0);
			break;
		case 'd':
			if (s->duration_known)
				field_number(f,
					     &count,
					     "duration",
					     "Duration (seconds)",
					     s->duration_ms / 1000.0,
					     3);
			break;
#undef STRING_TAG
#undef NUMBER_TAG
		default:
			break;
		}
	}
	return count;
}

/**
 * @brief Writes one metadata field as a "key":value pair.
 *
 * Numeric fields are written unquoted so JSON value types are preserved.
 *
 * @param w     Writer to append to.
 * @param field Field to write.
 */
static void write_field(np_writer *w, const np_field *field)
{
	write_string(w, field->key);
	write_json(w, ":");
	if (field->numeric)
		write_json(w, "%s", field->value);
	else
		write_string(w, field->value);
}

/**
 * @brief Appends an optional ,"key":{...} audio-quality object.
 *
 * Nothing is written when every audio attribute is unknown.
 *
 * @param w   Writer to append to.
 * @param key JSON key for the object (e.g. "audio" or "transport").
 * @param a   Audio attributes to serialize.
 */
static void write_audio(np_writer *w, const char *key, const np_audio *a)
{
	int separator = 0;
	if (!a->codec[0] && !a->bitrate_kbps && !a->sample_rate_hz &&
	    !a->bit_depth && !a->channels && !a->lossless &&
	    !a->replaygain_known)
		return;
	write_json(w, ",\"%s\":{", key);
#define AUDIO_STRING(name, value)                                              \
	if (value[0]) {                                                        \
		write_json(w, "%s\"%s\":", separator++ ? "," : "", name);      \
		write_string(w, value);                                        \
	}
#define AUDIO_NUMBER(name, value)                                              \
	if (value)                                                             \
	write_json(w, "%s\"%s\":%u", separator++ ? "," : "", name, value)
	AUDIO_STRING("codec", a->codec);
	AUDIO_STRING("bitrate_mode", a->bitrate_mode);
	AUDIO_NUMBER("bitrate_kbps", a->bitrate_kbps);
	AUDIO_NUMBER("sample_rate_hz", a->sample_rate_hz);
	AUDIO_NUMBER("bit_depth", a->bit_depth);
	AUDIO_NUMBER("channels", a->channels);
#undef AUDIO_STRING
#undef AUDIO_NUMBER
	if (a->lossless)
		write_json(w,
			   "%s\"lossless\":%s",
			   separator++ ? "," : "",
			   a->lossless == 2 ? "true" : "false");
	if (a->replaygain_known)
		write_json(w,
			   "%s\"replaygain_db\":%.3f",
			   separator ? "," : "",
			   a->replaygain_millidb / 1000.0);
	write_json(w, "}");
}

/**
 * @brief Extends the public status JSON with extended track and station data.
 *
 * Reopens the document produced by np_public_json() by overwriting its
 * final "}}" and appends audio, extended track fields and a station object.
 * Owner credentials are never included.
 *
 * @param s      Current status snapshot.
 * @param out    Buffer holding the base document; receives the result.
 * @param cap    Size of out in bytes.
 * @param length Length of the base document (snprintf result, may be
 *               larger than cap when it was truncated).
 * @return Completed length; -1 when it does not fit, in which case out
 *         holds a JSON error object.
 */
static int
public_metadata_json(const np_status *s, char *out, size_t cap, int length)
{
	np_writer w = {out, cap, 0, 0};
	if (length < 2 || (size_t)length >= cap)
		goto overflow;
	w.used = (size_t)length - 2;
	write_audio(&w, "audio", &s->track.audio);
	write_audio(&w, "transport", &s->track.transport);
#define PUBLIC_TRACK(key, field)                                               \
	if (s->track.field[0]) {                                               \
		write_json(&w, ",\"%s\":", key);                               \
		write_string(&w, s->track.field);                              \
	}
	PUBLIC_TRACK("genre", genre);
	PUBLIC_TRACK("comment", comment);
	PUBLIC_TRACK("subtitle", subtitle);
	PUBLIC_TRACK("url", url);
	PUBLIC_TRACK("info_link", info_link);
#undef PUBLIC_TRACK
	if (s->track.year)
		write_json(&w, ",\"year\":%u", s->track.year);
	if (s->track.track_number)
		write_json(&w, ",\"track_number\":%u", s->track.track_number);
	if (s->track.disc_number)
		write_json(&w, ",\"disc_number\":%u", s->track.disc_number);
	write_json(&w, "},\"station\":{\"name\":");
	write_string(&w, s->station.name);
#define PUBLIC_STATION(key, field)                                             \
	if (s->station.field[0]) {                                             \
		write_json(&w, ",\"%s\":", key);                               \
		write_string(&w, s->station.field);                            \
	}
	PUBLIC_STATION("id", id);
	PUBLIC_STATION("description", description);
	PUBLIC_STATION("homepage", homepage);
	PUBLIC_STATION("country", country);
	PUBLIC_STATION("language", language);
	PUBLIC_STATION("genre", genre);
	PUBLIC_STATION("logo", logo);
	PUBLIC_STATION("stream_url", stream_url);
#undef PUBLIC_STATION
	write_audio(&w, "audio", &s->station.audio);
	write_json(&w, "}}");
	if (!w.failed)
		return (int)w.used;
overflow:
	snprintf(out, cap, "{\"error\":\"metadata_response_too_large\"}");
	return -1;
}

/**
 * @brief Decodes the command array of one bounded LMS Comet request.
 *
 * Expects data.request to be [player, [args...]]. String arguments are
 * decoded, numeric primitives are copied verbatim, and true/false is
 * accepted only as the third argument of a "power" command.
 *
 * @param json      One Comet message; need not be NUL-terminated.
 * @param len       Length of json; more than 16384 bytes is rejected.
 * @param player    Buffer receiving the player id.
 * @param capacity  Size of player in bytes.
 * @param arguments Array receiving the decoded command tokens.
 * @param maximum   Number of entries in arguments; must be at least 1.
 * @return Number of arguments decoded; -1 for malformed input, nested or
 *         unsupported argument types, or capacity exhaustion.
 */
int np_lms_arguments(const char *json,
		     size_t len,
		     char *player,
		     size_t capacity,
		     char arguments[][512],
		     int maximum)
{
	jtok tokens[JTOKENS];
	int n, data, request, args, i, count = 0;
	if (len > 16384 || maximum < 1)
		return -1;
	n = parse_json(json, len, tokens, JTOKENS);
	if (n < 0)
		return -1;
	data = member(json, tokens, n, 0, "data");
	request = member(json, tokens, n, data, "request");
	if (request < 0 || tokens[request].type != J_ARRAY ||
	    tokens[request].size != 2)
		return -1;
	i = request + 1;
	if (i >= n || !string_value(json, &tokens[i], player, capacity))
		return -1;
	args = subtree(tokens, n, i);
	if (args >= n || tokens[args].type != J_ARRAY ||
	    tokens[args].parent != request)
		return -1;
	for (i = args + 1; i < n && tokens[i].start < tokens[args].end; i++) {
		if (count == maximum)
			return -1;
		if (tokens[i].type == J_STRING) {
			if (!string_value(
				    json, &tokens[i], arguments[count], 512))
				return -1;
		} else if (tokens[i].type == J_PRIMITIVE && count == 2 &&
			   !strcmp(arguments[0], "power") &&
			   ((tokens[i].end - tokens[i].start == 5 &&
			     !memcmp(json + tokens[i].start, "false", 5)) ||
			    (tokens[i].end - tokens[i].start == 4 &&
			     !memcmp(json + tokens[i].start, "true", 4)))) {
			size_t length =
				(size_t)(tokens[i].end - tokens[i].start);
			memcpy(arguments[count],
			       json + tokens[i].start,
			       length);
			arguments[count][length] = 0;
		} else if (tokens[i].type == J_PRIMITIVE &&
			   tokens[i].end - tokens[i].start < 512 &&
			   (json[tokens[i].start] == '-' ||
			    isdigit((unsigned char)json[tokens[i].start]))) {
			size_t length =
				(size_t)(tokens[i].end - tokens[i].start);
			memcpy(arguments[count],
			       json + tokens[i].start,
			       length);
			arguments[count][length] = 0;
		} else
			return -1;
		count++;
	}
	return count;
}

/**
 * @brief Answers LMS status, songinfo, trackinfo and contextmenu queries.
 *
 * Serves the current Now Playing track as a single-item LMS playlist.
 * Recognizes tags:, menu:, track_id:, url: and playlist_index: parameters
 * plus positional start/quantity. A "status" query with menu: is answered
 * via np_playerstatus_json(); songinfo requires a track_id: or url:
 * selector.
 *
 * @param m    Now Playing manager owning the snapshot; must not be NULL.
 * @param json One Comet message; need not be NUL-terminated.
 * @param len  Length of json; more than 16384 bytes is not handled.
 * @param out  Buffer receiving the JSON response.
 * @param cap  Size of out in bytes; 0 is not handled.
 * @return 0 when the message is not one of these queries (out untouched);
 *         1 when handled, with out holding either the response or an
 *         "invalid_or_oversized_metadata_query" error object.
 */
int np_lms_query_json(
	np_manager *m, const char *json, size_t len, char *out, size_t cap)
{
	jtok tokens[JTOKENS];
	np_field fields[40];
	np_writer w = {out, cap, 0, 0};
	char command[32] = "", tags[96] = "", arg[NP_ART_MAX];
	const np_status *s = &m->s;
	int n, data, request, args, i, ordinal = 0, menu = 0, selected = 1;
	int index = 0, quantity = 100, count, last, songinfo, info;
	int has_tags = 0, selector_seen = 0;
	if (len > 16384 || !cap)
		return 0;
	n = parse_json(json, len, tokens, JTOKENS);
	if (n < 0)
		return 0;
	data = member(json, tokens, n, 0, "data");
	request = member(json, tokens, n, data, "request");
	if (request < 0 || tokens[request].type != J_ARRAY)
		return 0;
	i = request + 1;
	if (i >= n)
		return 0;
	args = subtree(tokens, n, i);
	if (args >= n || tokens[args].type != J_ARRAY || args + 1 >= n ||
	    !string_value(json, &tokens[args + 1], command, sizeof command))
		return 0;
	songinfo = !strcmp(command, "songinfo");
	info = !strcmp(command, "contextmenu") || !strcmp(command, "trackinfo");
	if (strcmp(command, "status") && !songinfo && !info)
		return 0;
	for (i = args + 2; i < n && tokens[i].start < tokens[args].end; i++) {
		if (tokens[i].type == J_STRING) {
			if (!string_value(json, &tokens[i], arg, sizeof arg))
				goto invalid;
		} else if (tokens[i].type == J_PRIMITIVE &&
			   tokens[i].end - tokens[i].start < (int)sizeof arg) {
			memcpy(arg,
			       json + tokens[i].start,
			       (size_t)(tokens[i].end - tokens[i].start));
			arg[tokens[i].end - tokens[i].start] = 0;
		} else
			goto invalid;
		if (!strncmp(arg, "tags:", 5)) {
			if (strlen(arg + 5) >= sizeof tags)
				goto invalid;
			strcpy(tags, arg + 5);
			has_tags = 1;
		} else if (!strncmp(arg, "menu:", 5))
			menu = 1;
		else if (!strncmp(arg, "track_id:", 9)) {
			selector_seen = 1;
			selected = !strcmp(arg + 9, "-1") ||
				   !strcmp(arg + 9, s->track.id);
		} else if (!strncmp(arg, "url:", 4)) {
			selector_seen = 1;
			selected = !strcmp(arg + 4, s->track.url) ||
				   !strcmp(arg + 4, s->station.stream_url);
		} else if (!strncmp(arg, "playlist_index:", 15))
			selected = !strcmp(arg + 15, "0");
		else if (!strchr(arg, ':') && strcmp(arg, "items")) {
			char *end;
			long value =
				!strcmp(arg, "-") ? 0 : strtol(arg, &end, 10);
			if (strcmp(arg, "-") &&
			    (*end || value < 0 || value > 1000000))
				goto invalid;
			if (!ordinal++)
				index = (int)value;
			else
				quantity = (int)value;
		}
	}
	if (menu && !info && !songinfo) {
		if (np_playerstatus_json(m, out, cap) < 0)
			goto invalid;
		return 1;
	}
	if (!has_tags)
		strcpy(tags,
		       info	  ? "aAlgrytiodrTIHQYxuKNLzk"
		       : songinfo ? "abcdefghijJklmnopqrstvwxyzBCDEFHIJKLMNOQRT"
				    "UVWXY"
				  : "gald");
	if (songinfo && !selector_seen)
		goto invalid;
	count = s->active && s->state != NP_STOPPED && selected
			? collect_fields(s, tags, fields)
			: 0;
	if (info) {
		int total = 0, item = 0;
		/* These are standard XMLBrowser text rows, not invented track
		 * tags. */
		if (count) {
			field_string(fields,
				     &count,
				     "description",
				     "Station description",
				     s->station.description);
			field_string(fields,
				     &count,
				     "country",
				     "Country",
				     s->station.country);
			field_string(fields,
				     &count,
				     "language",
				     "Language",
				     s->station.language);
			field_string(fields,
				     &count,
				     "station_codec",
				     "Station format (declared)",
				     s->station.audio.codec);
			if (s->station.audio.bitrate_kbps)
				field_number(fields,
					     &count,
					     "station_bitrate",
					     "Station bitrate (declared, kbps)",
					     s->station.audio.bitrate_kbps,
					     0);
		}
		for (i = 0; i < count; i++)
			if (fields[i].label)
				total++;
		write_json(&w,
			   "{\"count\":%d,\"offset\":%d,\"window\":{\"text\":"
			   "\"More Info\"},\"item_loop\":[",
			   total,
			   index < total ? index : total);
		for (i = 0; i < count; i++) {
			if (!fields[i].label)
				continue;
			if (item >= index && item - index < quantity) {
				if (item > index)
					write_json(&w, ",");
				write_json(&w,
					   "{\"type\":\"text\",\"style\":"
					   "\"itemNoAction\",\"action\":"
					   "\"none\",\"text\":");
				write_json(&w, "\"");
				write_string_content(&w, fields[i].label);
				write_json(&w, ": ");
				write_string_content(&w, fields[i].value);
				write_json(&w, "\"}");
			}
			item++;
		}
		write_json(&w, "]}");
	} else if (songinfo) {
		if (index > count)
			index = count;
		last = quantity > count - index ? count : index + quantity;
		write_json(&w, "{\"songinfo_loop\":[");
		for (i = index; i < last; i++) {
			write_json(&w, "%s{", i > index ? "," : "");
			write_field(&w, &fields[i]);
			write_json(&w, "}");
		}
		write_json(&w, "]}");
	} else {
		write_json(&w,
			   "{\"player_name\":\"Standalone\",\"player_"
			   "connected\":1,\"power\":%d,"
			   "\"mode\":\"%s\",\"time\":%.3f,\"duration\":%.3f,"
			   "\"playlist_tracks\":%d,"
			   "\"playlist_cur_index\":0,\"count\":%d,\"offset\":0,"
			   "\"remote\":1,\"mixer "
			   "volume\":%d,\"seq_no\":%u,\"current_title\":",
			   m->power,
			   lms_mode(s->state),
			   np_position(m) / 1000.0,
			   s->duration_known ? s->duration_ms / 1000.0 : 0,
			   count ? 1 : 0,
			   count ? 1 : 0,
			   m->volume,
			   m->sequence);
		write_string(&w,
			     s->station.name[0]		      ? s->station.name
			     : s->live && s->track.station[0] ? s->track.station
							      : s->track.title);
		{
			const np_audio *a = &s->track.transport;
			if (strchr(tags, 'o') && a->codec[0]) {
				write_json(&w, ",\"type\":");
				write_string(&w, a->codec);
			}
			if (strchr(tags, 'b') && a->bitrate_kbps)
				write_json(&w,
					   ",\"bitrate\":\"%ukbps\"",
					   a->bitrate_kbps);
			if (strchr(tags, 'T') && a->sample_rate_hz)
				write_json(&w,
					   ",\"samplerate\":%u",
					   a->sample_rate_hz);
			if (strchr(tags, 'I') && a->bit_depth)
				write_json(
					&w, ",\"samplesize\":%u", a->bit_depth);
		}
		write_json(&w, ",\"playlist_loop\":[");
		if (count && index == 0 && quantity) {
			write_json(&w, "{\"playlist index\":0");
			for (i = 0; i < count; i++) {
				write_json(&w, ",");
				write_field(&w, &fields[i]);
			}
			write_json(&w, "}");
		}
		write_json(&w, "]}");
	}
	if (!w.failed)
		return 1;
invalid:
	snprintf(out,
		 cap,
		 "{\"error\":\"invalid_or_oversized_metadata_query\"}");
	return 1;
}

/**
 * @brief Escapes text for a JSON string literal (public wrapper for esc()).
 * @param out      Output buffer; always NUL-terminated when capacity > 0.
 * @param capacity Size of out in bytes.
 * @param text     NUL-terminated input string.
 * @return Number of bytes written, excluding the terminator.
 */
size_t np_json_escape(char *out, size_t capacity, const char *text)
{
	return esc(out, capacity, text);
}

/**
 * @brief Extracts the Bayeux envelope fields from one Comet message.
 *
 * Reads channel (required), clientId, id, data.response and
 * data.unsubscribe. The id is stored as raw JSON (string ids keep their
 * quotes) so it can be echoed back verbatim.
 *
 * @param json   One Comet message object; need not be NUL-terminated.
 * @param length Length of json; more than 16384 bytes is rejected.
 * @param out    Receives the envelope; written only on success.
 * @return 1 on success; 0 on NULL arguments, parse failure, missing
 *         channel, or any field that is invalid or too long.
 */
int np_lms_envelope_read(const char *json, size_t length, np_lms_envelope *out)
{
	if (!json || !out || length > 16384)
		return 0;
	jtok tokens[JTOKENS];
	int n = parse_json(json, length, tokens, JTOKENS);
	if (n < 0)
		return 0;
	np_lms_envelope e = {0};
	int c = member(json, tokens, n, 0, "channel"),
	    client = member(json, tokens, n, 0, "clientId"),
	    id = member(json, tokens, n, 0, "id");
	if (c < 0 ||
	    !string_value(json, &tokens[c], e.channel, sizeof e.channel))
		return 0;
	if (client >= 0 &&
	    !string_value(json, &tokens[client], e.client, sizeof e.client))
		return 0;
	if (id >= 0) {
		int start = tokens[id].start, end = tokens[id].end;
		if (tokens[id].type == J_STRING) {
			start--;
			end++;
		} else if (tokens[id].type != J_PRIMITIVE)
			return 0;
		if (end - start <= 0 || (size_t)(end - start) >= sizeof e.id)
			return 0;
		memcpy(e.id, json + start, (size_t)(end - start));
		e.id[end - start] = 0;
	}
	int data = member(json, tokens, n, 0, "data");
	if (data >= 0) {
		int r = member(json, tokens, n, data, "response"),
		    u = member(json, tokens, n, data, "unsubscribe");
		if (r >= 0 &&
		    !string_value(
			    json, &tokens[r], e.response, sizeof e.response))
			return 0;
		if (u >= 0 && !string_value(json,
					    &tokens[u],
					    e.unsubscribe,
					    sizeof e.unsubscribe))
			return 0;
	}
	*out = e;
	return 1;
}
