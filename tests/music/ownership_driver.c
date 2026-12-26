/* Line-driven host driver for the physical-ownership bridge protocol. */
#define _POSIX_C_SOURCE 200809L
#include "ownership_bridge.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static sb_physical_owner owner;
static int resources_ready = 0;

/**
 * @brief Reports whether the simulated music resources are ready.
 *
 * @param context Callback context; unused.
 * @return The current resources_ready flag (set by the "!ready" command).
 */
static int music_ready(void *context)
{
	(void)context;
	return resources_ready;
}

/**
 * @brief Simulates sbmusic proving it has released the physical device.
 *
 * Fails while resources are not ready. With no owner it succeeds at once;
 * when a yield is pending it acknowledges that request, otherwise it
 * releases music ownership, always reporting every resource released.
 *
 * @param ctx Callback context; unused.
 * @param adapter Adapter identifier passed to the owner calls.
 * @param connection Connection identifier of the requester.
 * @param generation Ownership generation being proven.
 * @param now Current time in milliseconds.
 * @return Nonzero when the proof or release was accepted; 0 otherwise.
 */
static int music_proof(void *ctx,
		       uint64_t adapter,
		       uint64_t connection,
		       uint64_t generation,
		       uint64_t now)
{
	(void)ctx;
	if (!resources_ready)
		return 0;
	if (owner.value.current == SB_OWNER_NONE)
		return 1;
	if (owner.value.yield == SB_YIELD_REQUESTED)
		return sb_owner_ack(&owner,
				    SB_OWNER_MUSIC,
				    adapter,
				    owner.value.request_id,
				    generation,
				    connection,
				    now,
				    1,
				    1,
				    1,
				    1);
	return sb_owner_release(&owner,
				SB_OWNER_MUSIC,
				adapter,
				generation,
				connection,
				1,
				1,
				1);
}

/**
 * @brief Runs bridge commands read from stdin and prints JSON results.
 *
 * Creates a token file in a temporary directory (pre-seeding a stale token
 * when SB_OB_TEST_STALE_TOKEN is set, which must not block startup), checks
 * token authentication, then handles one command per line. Lines starting
 * with "!" drive the test harness (native-request, idle-policy, time,
 * connect, ready, hold); all others go to sb_ob_command(). On EOF it closes
 * the bridge and asserts the token file was removed.
 *
 * @return 0 on clean shutdown; aborts when an assertion fails.
 */
int main(void)
{
	char dir[] = "/tmp/sb-owner-protocol-XXXXXX", path[256], line[512],
	     reply[SB_OB_REPLY];
	assert(mkdtemp(dir));
	snprintf(path, sizeof path, "%s/token", dir);
	if (getenv("SB_OB_TEST_STALE_TOKEN")) {
		/* A token left by a crashed instance must not block startup. */
		int stale = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
		assert(stale >= 0 && write(stale, "stale", 5) == 5);
		close(stale);
	}
	sb_ownership_bridge bridge;
	assert(sb_owner_init(&owner, 1));
	assert(sb_ob_open(&bridge, &owner, path));
	assert(sb_ob_auth(&bridge, bridge.token, 64));
	assert(!sb_ob_auth(&bridge, "invalid", 7));
	sb_ob_bind_music(&bridge, music_proof, NULL, NULL, NULL);
	sb_ob_connection(&bridge, 1, 1);
	uint64_t now = 1;
	while (fgets(line, sizeof line, stdin)) {
		line[strcspn(line, "\n")] = 0;
		unsigned long long value;
		if (sscanf(line, "!native-request %llu", &value) == 1) {
			int ok = value == 4 &&
				 sb_owner_request(&owner,
						  SB_OWNER_MUSIC,
						  owner.last_request + 1,
						  now,
						  1000);
			printf("{\"status\":%d}\n", ok ? 200 : 409);
		} else if (sscanf(line, "!idle-policy %llu", &value) == 1) {
			bridge.idle_only = 1;
			bridge.unavailable_mask = 14;
			bridge.startup_native_absent_mask = (unsigned)value;
			bridge.music_ready = music_ready;
			puts("{\"status\":200}");
		} else if (sscanf(line, "!time %llu", &value) == 1) {
			now = (uint64_t)value;
			sb_ob_tick(&bridge, now);
			puts("{\"status\":200}");
		} else if (sscanf(line, "!connect %llu", &value) == 1) {
			sb_ob_connection(&bridge, (uint64_t)value, 1);
			puts("{\"status\":200}");
		} else if (sscanf(line, "!ready %llu", &value) == 1) {
			resources_ready = !!value;
			puts("{\"status\":200}");
		} else if (sscanf(line, "!hold %llu", &value) == 1) {
			sb_owner_suspend(&owner, !!value);
			puts("{\"status\":200}");
		} else {
			int status = sb_ob_command(&bridge,
						   line,
						   strlen(line),
						   now,
						   reply,
						   sizeof reply);
			if (status == 200 || status == 202)
				printf("{\"status\":%d,\"reply\":%s}\n",
				       status,
				       reply);
			else
				printf("{\"status\":%d}\n", status);
		}
		fflush(stdout);
	}
	sb_ob_close(&bridge);
	assert(access(path, F_OK));
	char lock[300];
	snprintf(lock, sizeof lock, "%s.lock", path);
	unlink(lock);
	assert(!rmdir(dir));
	return 0;
}
