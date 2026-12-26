/* Host regression tests for the typed LMS JSON-RPC command parser. */
#include "lms_command.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/**
 * @brief Wraps a request array in a JSON-RPC envelope and parses it.
 *
 * Produces {"data":{"request":["",ARGS]}} and passes it to
 * sb_lms_command_parse(). Asserts that the envelope fits in 16 KiB.
 *
 * @param args JSON text placed after the empty player ID in the request.
 * @param c Receives the parsed command.
 * @return The parser result code.
 */
static sb_command_result parse(const char *args, sb_lms_command *c)
{
	char json[16384];
	int n = snprintf(
		json, sizeof json, "{\"data\":{\"request\":[\"\",%s]}}", args);
	assert(n > 0 && (size_t)n < sizeof json);
	return sb_lms_command_parse(json, (size_t)n, c);
}

/**
 * @brief Verifies command classification and strict JSON rejection.
 *
 * With one argument, parses it as a raw message and prints the error name.
 * Otherwise checks known, unknown and unsupported commands, tag lookup,
 * duplicate tags, malformed values (objects, booleans, leading zeros,
 * missing and trailing commas), NUL and lone-surrogate escapes, valid
 * surrogate pairs, duplicate JSON keys, embedded NUL bytes and the size
 * limit.
 *
 * @param argc Argument count.
 * @param argv argv[1], if present, is a raw JSON message to classify.
 * @return 0 when every assertion holds; aborts otherwise.
 */
int main(int argc, char **argv)
{
	sb_lms_command c;
	if (argc == 2) {
		printf("%s\n",
		       sb_lms_command_error(sb_lms_command_parse(
			       argv[1], strlen(argv[1]), &c)));
		return 0;
	}
	assert(parse("[\"date\",\"?\"]", &c) == SB_COMMAND_OK);
	assert(parse("[\"jiveapplets\",0,50,\"target:fab4\"]", &c) ==
	       SB_COMMAND_OK);
	assert(!strcmp(sb_lms_tag(&c, "target"), "fab4"));
	assert(parse("[\"notplay\",\"stop\",\"status\"]", &c) ==
	       SB_COMMAND_UNKNOWN);
	assert(parse("[\"browselibrary\",\"items\"]", &c) ==
	       SB_COMMAND_UNSUPPORTED);
	assert(parse("[\"playlist\",\"index\",-1]", &c) == SB_COMMAND_OK);
	assert(parse("[\"playlist\",\"index\",0]", &c) ==
	       SB_COMMAND_UNSUPPORTED);
	assert(parse("[\"date\",\"target:x\",\"target:y\"]", &c) ==
	       SB_COMMAND_MALFORMED);
	assert(parse("[\"date\",\":x\"]", &c) == SB_COMMAND_MALFORMED);
	assert(parse("[\"date\",{}]", &c) == SB_COMMAND_MALFORMED);
	assert(parse("[\"date\",true]", &c) == SB_COMMAND_MALFORMED);
	assert(parse("[\"date\" \"?\"]", &c) == SB_COMMAND_MALFORMED);
	assert(parse("[\"date\",]", &c) == SB_COMMAND_MALFORMED);
	assert(parse("[\"date\",01]", &c) == SB_COMMAND_MALFORMED);
	assert(parse("[\"date\",\"\\u0000stop\"]", &c) == SB_COMMAND_MALFORMED);
	assert(parse("[\"date\",\"\\ud800\"]", &c) == SB_COMMAND_MALFORMED);
	assert(parse("[\"date\",\"\\ud83c\\udfb5\"]", &c) == SB_COMMAND_OK);
	assert(!sb_lms_json_valid("{\"data\":1,\"data\":2}", 19));
	assert(!sb_lms_json_valid("{}\0", 3));
	assert(sb_lms_command_parse("", SB_LMS_MESSAGE_MAX + 1, &c) ==
	       SB_COMMAND_TOO_LARGE);
	puts("typed command parsing: passed");
	return 0;
}
