#ifndef SB_LOG_H
#define SB_LOG_H
#include <stdio.h>
#include <stdlib.h>

/* Service stderr is appended to RAM-backed /tmp logs, so per-frame and
 * per-request traces are opt-in: set SB_DEBUG=1 (SB-003). */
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
