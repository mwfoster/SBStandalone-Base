/* Strict, allocation-free JSON validator and LMS/Comet command parser for
 * sbbase. Classifies commands as supported, not yet supported or unknown. */
#include "lms_command.h"
#include "nowplaying.h"
#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>

typedef struct {
	const unsigned char *p, *end;
	unsigned tokens;
} cursor;

/**
 * @brief Advances the cursor past JSON whitespace (space, tab, CR, LF).
 *
 * Stops at the end of the input or at a NUL byte.
 *
 * @param c Parse cursor; c->p is advanced in place.
 */
static void space(cursor *c)
{
	while (c->p < c->end && *c->p && strchr(" \t\r\n", *c->p))
		c->p++;
}

/**
 * @brief Converts one ASCII hexadecimal digit to its numeric value.
 *
 * @param c Character to convert; upper- and lower-case letters are accepted.
 * @return Value 0-15, or -1 when c is not a hexadecimal digit.
 */
static int hex(unsigned char c)
{
	return c >= '0' && c <= '9'   ? c - '0'
	       : c >= 'a' && c <= 'f' ? c - 'a' + 10
	       : c >= 'A' && c <= 'F' ? c - 'A' + 10
				      : -1;
}

/**
 * @brief Reads the four hex digits that follow a JSON "\u" escape.
 *
 * @param c Parse cursor positioned on the first digit; advanced past every
 *          digit consumed, including on failure.
 * @return Code unit 0x0000-0xFFFF, or -1 when the input ends early or a
 *         character is not a hex digit.
 */
static int unicode(cursor *c)
{
	int n = 0;
	for (unsigned i = 0; i < 4; i++) {
		if (c->p == c->end || hex(*c->p) < 0)
			return -1;
		n = n * 16 + hex(*c->p++);
	}
	return n;
}

/**
 * @brief Validates one JSON string literal and moves the cursor past it.
 *
 * Rejects control characters, unknown escapes, "\u0000", unpaired
 * surrogates and malformed, overlong or out-of-range UTF-8. Object keys are
 * held to a stricter rule: no escapes and no non-ASCII bytes at all.
 *
 * @param c   Parse cursor positioned on the opening quote; advanced in place.
 * @param key Non-zero when the string is an object key.
 * @return 1 when a well-formed string was consumed, 0 otherwise.
 */
static int string(cursor *c, int key)
{
	if (c->p == c->end || *c->p++ != '"')
		return 0;
	while (c->p < c->end) {
		unsigned ch = *c->p++;
		if (ch == '"')
			return 1;
		if (ch < 32)
			return 0;
		if (ch == '\\') {
			if (key || c->p == c->end)
				return 0; /* protocol keys are literal ASCII */
			ch = *c->p++;
			if (!ch)
				return 0;
			if (ch == 'u') {
				int u = unicode(c);
				if (u <= 0 || (u >= 0xdc00 && u <= 0xdfff))
					return 0;
				if (u >= 0xd800 && u <= 0xdbff) {
					if (c->end - c->p < 6 ||
					    c->p[0] != '\\' || c->p[1] != 'u')
						return 0;
					c->p += 2;
					u = unicode(c);
					if (u < 0xdc00 || u > 0xdfff)
						return 0;
				}
			} else if (!strchr("\"\\/bfnrt", ch))
				return 0;
		} else if (ch >= 128) {
			unsigned n = ch >= 0xc2 && ch <= 0xdf	? 1
				     : ch >= 0xe0 && ch <= 0xef ? 2
				     : ch >= 0xf0 && ch <= 0xf4 ? 3
								: 0;
			if (key || !n || (size_t)(c->end - c->p) < n)
				return 0;
			if ((ch == 0xe0 && c->p[0] < 0xa0) ||
			    (ch == 0xed && c->p[0] >= 0xa0) ||
			    (ch == 0xf0 && c->p[0] < 0x90) ||
			    (ch == 0xf4 && c->p[0] >= 0x90))
				return 0;
			for (unsigned i = 0; i < n; i++)
				if ((*c->p++ & 0xc0) != 0x80)
					return 0;
		}
	}
	return 0;
}

/**
 * @brief Recursively validates one JSON value and moves the cursor past it.
 *
 * Enforces a nesting limit of 16, at most 32 keys per object, no duplicate
 * keys (compared byte-for-byte), and a total value count of budget, tracked
 * in c->tokens across the whole document.
 *
 * @param c      Parse cursor; advanced in place and c->tokens incremented.
 * @param depth  Current nesting depth; 0 for the top-level value.
 * @param budget Maximum number of values allowed in the whole document.
 * @return 1 when a valid value was consumed, 0 on any syntax or limit error.
 */
static int value(cursor *c, unsigned depth, unsigned budget)
{
	space(c);
	if (c->p == c->end || depth > 16 || ++c->tokens > budget)
		return 0;
	if (*c->p == '"')
		return string(c, 0);
	if (*c->p == '{' || *c->p == '[') {
		unsigned char open = *c->p++, close = open == '{' ? '}' : ']';
		const unsigned char *keys[32];
		size_t lengths[32];
		unsigned count = 0;
		space(c);
		if (c->p < c->end && *c->p == close) {
			c->p++;
			return 1;
		}
		for (;;) {
			if (open == '{') {
				const unsigned char *start = c->p;
				if (count == 32 || !string(c, 1))
					return 0;
				size_t n = (size_t)(c->p - start);
				for (unsigned i = 0; i < count; i++)
					if (n == lengths[i] &&
					    !memcmp(start, keys[i], n))
						return 0;
				keys[count] = start;
				lengths[count++] = n;
				space(c);
				if (c->p == c->end || *c->p++ != ':')
					return 0;
			}
			if (!value(c, depth + 1, budget))
				return 0;
			space(c);
			if (c->p == c->end)
				return 0;
			if (*c->p == close) {
				c->p++;
				return 1;
			}
			if (*c->p++ != ',')
				return 0;
			space(c);
		}
	}
	for (unsigned i = 0; i < 3; i++) {
		const char *literal = i == 0   ? "true"
				      : i == 1 ? "false"
					       : "null";
		size_t n = strlen(literal);
		if ((size_t)(c->end - c->p) >= n && !memcmp(c->p, literal, n)) {
			c->p += n;
			return 1;
		}
	}
	if (*c->p == '-')
		c->p++;
	if (c->p == c->end || !isdigit(*c->p))
		return 0;
	if (*c->p == '0')
		c->p++;
	else
		while (c->p < c->end && isdigit(*c->p))
			c->p++;
	if (c->p < c->end && *c->p == '.') {
		c->p++;
		if (c->p == c->end || !isdigit(*c->p))
			return 0;
		while (c->p < c->end && isdigit(*c->p))
			c->p++;
	}
	if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
		c->p++;
		if (c->p < c->end && (*c->p == '+' || *c->p == '-'))
			c->p++;
		if (c->p == c->end || !isdigit(*c->p))
			return 0;
		while (c->p < c->end && isdigit(*c->p))
			c->p++;
	}
	return 1;
}

/**
 * @brief Validates a complete JSON document with a caller-chosen value budget.
 *
 * Used by main.c for larger request bodies that need more values than
 * sb_lms_json_valid() allows. Trailing whitespace is permitted; any other
 * trailing data fails validation.
 *
 * @param json   JSON text; need not be NUL-terminated. May be NULL.
 * @param length Length of json in bytes; must be 1-131072.
 * @param budget Maximum number of JSON values in the document.
 * @return 1 when json is exactly one valid JSON value, 0 otherwise.
 */
int sb_lms_json_valid_budget(const char *json, size_t length, unsigned budget)
{
	if (!json || !length || length > 131072u)
		return 0;
	cursor c = {(const unsigned char *)json,
		    (const unsigned char *)json + length,
		    0};
	if (!value(&c, 0, budget))
		return 0;
	space(&c);
	return c.p == c.end;
}

/**
 * @brief Validates persisted catalog JSON with larger limits than commands.
 *
 * Persisted repository state has a larger bound than network commands:
 * up to 512 KiB and 32768 values.
 *
 * @param json   JSON text; need not be NUL-terminated. May be NULL.
 * @param length Length of json in bytes; must be 1-524288.
 * @return 1 when json is exactly one valid JSON value, 0 otherwise.
 */
int sb_lms_json_valid_catalog(const char *json, size_t length)
{
	if (!json || !length || length > 512u * 1024u)
		return 0;
	cursor c = {(const unsigned char *)json,
		    (const unsigned char *)json + length,
		    0};
	if (!value(&c, 0, 32768))
		return 0;
	space(&c);
	return c.p == c.end;
}

/**
 * @brief Validates one Comet message object with the default limits.
 *
 * Allows up to 128 KiB and 4096 JSON values. Performs no allocations.
 *
 * @param json   JSON text; need not be NUL-terminated. May be NULL.
 * @param length Length of json in bytes; must be 1-131072.
 * @return 1 when json is exactly one valid JSON value, 0 otherwise.
 */
int sb_lms_json_valid(const char *json, size_t length)
{
	if (!json || !length || length > 131072u)
		return 0;
	cursor c = {(const unsigned char *)json,
		    (const unsigned char *)json + length,
		    0};
	if (!value(&c, 0, 4096))
		return 0;
	space(&c);
	return c.p == c.end;
}

/**
 * @brief Finds the value of a "key:value" tagged argument in a command.
 *
 * Argument 0 (the command name) is skipped; the first match wins.
 *
 * @param cmd Parsed command to search; must not be NULL.
 * @param key Tag name without the colon; must not be NULL.
 * @return Pointer into cmd->arguments just after the colon (possibly an
 *         empty string), or NULL when no argument carries the tag.
 */
const char *sb_lms_tag(const sb_lms_command *cmd, const char *key)
{
	size_t n = strlen(key);
	for (unsigned i = 1; i < cmd->count; i++)
		if (!strncmp(cmd->arguments[i], key, n) &&
		    cmd->arguments[i][n] == ':')
			return cmd->arguments[i] + n + 1;
	return NULL;
}

/**
 * @brief Validates and tokenizes one LMS command request into cmd.
 *
 * The JSON must pass sb_lms_json_valid(); the player ID and argument list are
 * extracted with np_lms_arguments(). The command name must be lower case
 * (underscores allowed), tag names must be unique and use only
 * alphanumerics and "_.-", and "power", "mixer volume", "seq_no" and
 * "playlist index" arguments are range-checked. cmd is zeroed first, so it is
 * cleared even on failure.
 *
 * @param json   Request JSON; need not be NUL-terminated.
 * @param length Length of json in bytes.
 * @param cmd    Receives the player ID, arguments and count; may be NULL,
 *               which yields SB_COMMAND_MALFORMED.
 * @return SB_COMMAND_OK for a supported command, SB_COMMAND_UNSUPPORTED for
 *         a recognised but not implemented command or variant,
 *         SB_COMMAND_UNKNOWN for any other name, SB_COMMAND_TOO_LARGE when
 *         length exceeds SB_LMS_MESSAGE_MAX, or SB_COMMAND_MALFORMED.
 */
sb_command_result
sb_lms_command_parse(const char *json, size_t length, sb_lms_command *cmd)
{
	static const char *supported[] = {"power",
					  "mixer",
					  "connect",
					  "sleep",
					  "sleepsettings",
					  "alarm",
					  "alarms",
					  "alarmsettings",
					  "jiveupdatealarm",
					  "jiveupdatealarmdays",
					  "jivealarmvolume",
					  "jivealarm",
					  "status",
					  "songinfo",
					  "contextmenu",
					  "trackinfo",
					  "serverstatus",
					  "firmwareupgrade",
					  "date",
					  "jiveapplets",
					  "menustatus",
					  "menu",
					  "pause",
					  "play",
					  "stop",
					  "playlist",
					  "jiveblankcommand"};
	static const char *future[] = {"browselibrary",
				       "artists",
				       "albums",
				       "titles",
				       "tracks",
				       "genres",
				       "musicfolder",
				       "search",
				       "playlists",
				       "playlistcontrol",
				       "rescan",
				       "time",
				       "mixer",
				       "info"};
	if (!cmd)
		return SB_COMMAND_MALFORMED;
	memset(cmd, 0, sizeof *cmd);
	if (length > SB_LMS_MESSAGE_MAX)
		return SB_COMMAND_TOO_LARGE;
	if (!sb_lms_json_valid(json, length))
		return SB_COMMAND_MALFORMED;
	int count = np_lms_arguments(json,
				     length,
				     cmd->player,
				     sizeof cmd->player,
				     cmd->arguments,
				     SB_LMS_ARGUMENTS_MAX);
	if (count < 1 || !cmd->arguments[0][0])
		return SB_COMMAND_MALFORMED;
	cmd->count = (unsigned)count;
	if (!strcmp(cmd->arguments[0], "power") ||
	    !strcmp(cmd->arguments[0], "mixer")) {
		int power = !strcmp(cmd->arguments[0], "power");
		if (power && count > 1 && strcmp(cmd->arguments[1], "0") &&
		    strcmp(cmd->arguments[1], "1") &&
		    strcmp(cmd->arguments[1], "?"))
			return SB_COMMAND_MALFORMED;
		if (!power &&
		    (count < 2 || strcmp(cmd->arguments[1], "volume")))
			return SB_COMMAND_UNSUPPORTED;
		if (!power && count > 2 && strcmp(cmd->arguments[2], "?")) {
			char *end;
			errno = 0;
			long volume = strtol(cmd->arguments[2], &end, 10);
			if (errno || !cmd->arguments[2][0] || *end ||
			    volume < -100 || volume > 100)
				return SB_COMMAND_MALFORMED;
		}
		const char *seq = sb_lms_tag(cmd, "seq_no");
		if (seq) {
			char *end;
			errno = 0;
			unsigned long long value = strtoull(seq, &end, 10);
			if (errno || !isdigit((unsigned char)*seq) || *end ||
			    value > UINT32_MAX)
				return SB_COMMAND_MALFORMED;
		}
	}
	for (const char *p = cmd->arguments[0]; *p; p++)
		if (!islower((unsigned char)*p) && *p != '_')
			return SB_COMMAND_MALFORMED;
	for (unsigned i = 1; i < cmd->count; i++) {
		const char *colon = strchr(cmd->arguments[i], ':');
		if (!colon)
			continue;
		if (colon == cmd->arguments[i])
			return SB_COMMAND_MALFORMED;
		for (const char *p = cmd->arguments[i]; p < colon; p++)
			if (!isalnum((unsigned char)*p) && !strchr("_.-", *p))
				return SB_COMMAND_MALFORMED;
		for (unsigned j = 1; j < i; j++)
			if (!strncmp(cmd->arguments[j],
				     cmd->arguments[i],
				     (size_t)(colon - cmd->arguments[i]) + 1))
				return SB_COMMAND_MALFORMED;
	}
	if (!strcmp(cmd->arguments[0], "playlist") &&
	    (count != 3 || strcmp(cmd->arguments[1], "index") ||
	     (strcmp(cmd->arguments[2], "-1") &&
	      strcmp(cmd->arguments[2], "+1") &&
	      strcmp(cmd->arguments[2], "1"))))
		return SB_COMMAND_UNSUPPORTED;
	for (size_t i = 0; i < sizeof supported / sizeof *supported; i++)
		if (!strcmp(cmd->arguments[0], supported[i]))
			return SB_COMMAND_OK;
	for (size_t i = 0; i < sizeof future / sizeof *future; i++)
		if (!strcmp(cmd->arguments[0], future[i]))
			return SB_COMMAND_UNSUPPORTED;
	return SB_COMMAND_UNKNOWN;
}

/**
 * @brief Maps a parse result to the error code string sent to clients.
 *
 * @param r Result returned by sb_lms_command_parse().
 * @return Static string such as "malformed_command"; an empty string for
 *         SB_COMMAND_OK. Never NULL.
 */
const char *sb_lms_command_error(sb_command_result r)
{
	return r == SB_COMMAND_TOO_LARGE     ? "command_too_large"
	       : r == SB_COMMAND_MALFORMED   ? "malformed_command"
	       : r == SB_COMMAND_UNSUPPORTED ? "unsupported_command"
	       : r == SB_COMMAND_UNKNOWN     ? "unknown_command"
					     : "";
}
