/* Shared runtime-directory resolution. Daemons keep pidfiles, sockets,
 * transient state and rendezvous markers under one directory: the
 * SB_RUN_DIR environment override when set, otherwise the historical
 * /tmp/standalonebase. Per-purpose overrides (SBBASE_PID_FILE and the
 * SB_*_TEST_* fixtures) keep precedence at their own call sites.
 */
#ifndef SB_RUN_DIR_H
#define SB_RUN_DIR_H
#include <stdlib.h>

/**
 * @brief Returns the shared runtime directory.
 *
 * @return $SB_RUN_DIR when set and non-empty, otherwise
 *         "/tmp/standalonebase". The pointer refers to the environment or
 *         a string literal and must not be freed.
 */
static inline const char *sb_run_dir(void)
{
	const char *run = getenv("SB_RUN_DIR");
	return (run && *run) ? run : "/tmp/standalonebase";
}
#endif
