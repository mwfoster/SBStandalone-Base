/* Child-process helpers safe to use between fork() and exec() in a
 * multithreaded parent: descriptor limit query and descriptor cleanup. */
#ifndef SB_PROCESS_SPAWN_H
#define SB_PROCESS_SPAWN_H
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <limits.h>

/**
 * @brief Reads the RLIMIT_NOFILE hard limit before forking.
 *
 * Call this before fork(): the child cleanup in sb_process_close_fds() then
 * uses only close()/syscall(), never allocation or /proc directory
 * iteration, which are unsafe after a multithreaded fork. Unlimited or very
 * large limits are refused because the fallback close loop would be too
 * slow.
 *
 * @param limit Receives the hard limit on success.
 * @return 1 when the limit is known, at most 1048576 and at least 3;
 *         0 otherwise (limit is then unchanged or below 3).
 */
static inline int sb_process_fd_limit(unsigned *limit)
{
	struct rlimit bound;
	if (getrlimit(RLIMIT_NOFILE, &bound))
		return 0;
	if (bound.rlim_max == RLIM_INFINITY || bound.rlim_max > 1048576)
		return 0;
	*limit = (unsigned)bound.rlim_max;
	return *limit >= 3;
}

/**
 * @brief Closes every descriptor from 3 upwards except one.
 *
 * Uses close_range() where the kernel supports it and otherwise closes each
 * descriptor below limit individually (original Fab4 kernels lack
 * close_range; their descriptor limit is small). Safe to call in a child
 * after fork().
 *
 * @param limit Descriptor limit from sb_process_fd_limit().
 * @param preserve Descriptor to keep open, or a value below 3 to keep none
 *                 beyond stdin, stdout and stderr.
 */
static inline void sb_process_close_fds(unsigned limit, int preserve)
{
#ifdef SYS_close_range
	if (preserve < 3) {
		if (!syscall(SYS_close_range, 3u, UINT_MAX, 0u))
			return;
	} else {
		int first = preserve == 3 ? 0
					  : (int)syscall(SYS_close_range,
							 3u,
							 (unsigned)preserve - 1,
							 0u);
		int second = (int)syscall(
			SYS_close_range, (unsigned)preserve + 1, UINT_MAX, 0u);
		if (!first && !second)
			return;
	}
#endif
	/* Original Fab4 kernels lack close_range; their descriptor limit is
	 * small. */
	for (unsigned fd = 3; fd < limit; fd++)
		if ((int)fd != preserve)
			close((int)fd);
}
#endif
