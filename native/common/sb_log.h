/* Opt-in debug logging shared by the daemons (SB_DEBUG, see SB-003). */
#ifndef SB_LOG_H
#define SB_LOG_H
#include <stdio.h>
#include <stdlib.h>

/**
 * @brief Reports whether debug tracing to stderr is enabled.
 *
 * Service stderr is appended to RAM-backed /tmp logs, so per-frame and
 * per-request traces are opt-in: set SB_DEBUG=1 (SB-003). Any non-empty
 * value not starting with "0" enables them. The environment is read once and
 * cached.
 *
 * @return 1 when SB_DEBUG enables debug output, 0 otherwise.
 */
static inline int sb_debug_enabled(void)
{
	static int cached = -1;
	if (cached < 0) {
		const char *value = getenv("SB_DEBUG");
		cached = value && *value && *value != '0';
	}
	return cached;
}

#define SB_DEBUG_LOG(...)                                                      \
	do {                                                                   \
		if (sb_debug_enabled())                                        \
			fprintf(stderr, __VA_ARGS__);                          \
	} while (0)

#endif
