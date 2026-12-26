/* Helpers for locating system tools and running them with a bounded timeout
 * and captured output, for the sbvpn manager. */
#include "vpn.h"
#include "../common/process_spawn.h"
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/**
 * @brief Finds an executable in the fixed system directories.
 *
 * Searches /usr/sbin, /sbin, /usr/bin and /bin in that order; PATH is not
 * consulted.
 *
 * @param name Program file name without a directory.
 * @return Pointer to a static buffer holding the full path, overwritten by
 *         the next call (not thread-safe), or NULL if not found.
 */
const char *vpn_program(const char *name)
{
	static char path[512];
	const char *dirs[] = {"/usr/sbin", "/sbin", "/usr/bin", "/bin"};
	for (unsigned i = 0; i < 4; i++) {
		snprintf(path, sizeof path, "%s/%s", dirs[i], name);
		if (!access(path, X_OK))
			return path;
	}
	return NULL;
}

/**
 * @brief Runs a program without a shell and captures its combined output.
 *
 * Only callers constructing fixed argument vectors may use this function.
 * The child gets stdout and stderr on a pipe, stdin from /dev/null, and all
 * other descriptors closed. Blocks until the child exits or timeout expires,
 * in which case the child is killed with SIGKILL and reaped. Fails up front
 * when the descriptor hard limit is unlimited or unreadable.
 *
 * @param path    Absolute path of the program; NULL fails.
 * @param argv    NULL-terminated argument vector passed to execv().
 * @param out     Receives up to cap - 1 bytes of output, NUL-terminated
 *                when cap > 0; excess output is discarded; may be NULL.
 * @param cap     Size of out in bytes.
 * @param timeout Maximum run time in milliseconds.
 * @return 0 if the child exited normally with status 0 before the timeout,
 *         -1 otherwise (setup failure, timeout, signal or nonzero exit).
 */
int vpn_exec(const char *path,
	     char *const argv[],
	     char *out,
	     size_t cap,
	     unsigned timeout)
{
	unsigned limit;
	if (!sb_process_fd_limit(&limit))
		return -1;
	int pipes[2];
	if (!path || pipe(pipes))
		return -1;
	pid_t pid = fork();
	if (pid < 0) {
		close(pipes[0]);
		close(pipes[1]);
		return -1;
	}
	if (!pid) {
		dup2(pipes[1], STDOUT_FILENO);
		dup2(pipes[1], STDERR_FILENO);
		int null = open("/dev/null", O_RDONLY);
		dup2(null, STDIN_FILENO);
		close(pipes[0]);
		close(pipes[1]);
		sb_process_close_fds(limit, -1);
		execv(path, argv);
		_exit(127);
	}
	close(pipes[1]);
	fcntl(pipes[0], F_SETFL, O_NONBLOCK);
	size_t n = 0;
	uint64_t end = mg_millis() + timeout;
	int status = 0, done = 0;
	while (mg_millis() < end) {
		char buf[1024];
		ssize_t r = read(pipes[0], buf, sizeof buf);
		if (r > 0 && out && n + 1 < cap) {
			size_t add = (size_t)r;
			if (add > cap - 1 - n)
				add = cap - 1 - n;
			memcpy(out + n, buf, add);
			n += add;
		}
		if (waitpid(pid, &status, WNOHANG) == pid) {
			done = 1;
			break;
		}
		struct pollfd p = {pipes[0], POLLIN, 0};
		poll(&p, 1, 10);
	}
	if (!done) {
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
	} /* Drain the bounded tail after child exit. */
	for (;;) {
		char buf[1024];
		ssize_t r = read(pipes[0], buf, sizeof buf);
		if (r <= 0)
			break;
		if (out && n + 1 < cap) {
			size_t add = (size_t)r;
			if (add > cap - 1 - n)
				add = cap - 1 - n;
			memcpy(out + n, buf, add);
			n += add;
		}
	}
	if (out && cap)
		out[n] = 0;
	close(pipes[0]);
	return done && WIFEXITED(status) && !WEXITSTATUS(status) ? 0 : -1;
}
