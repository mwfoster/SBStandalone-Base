/* Non-operational link probe; keep this function with -Wl,-u,sb_api_check. */
#define _GNU_SOURCE 1
#include <pty.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <poll.h>
#include <fcntl.h>

/**
 * @brief References every PTY and process API the web terminal needs.
 *
 * Never meant to run: it exists so that linking with -Wl,-u,sb_api_check
 * proves the target libc provides posix_openpt, openpty, forkpty, setsid,
 * the TTY ioctls, waitpid, poll, select and execve.
 *
 * @return Sum of the API results; meaningless and never inspected.
 */
int sb_api_check(void)
{
	int m = -1, s = -1, status = 0;
	struct winsize ws = {24, 80, 0, 0};
	m = posix_openpt(O_RDWR | O_NOCTTY);
	status += grantpt(m) + unlockpt(m);
	status += ptsname(m) != NULL;
	status += openpty(&m, &s, NULL, NULL, &ws);
	status += forkpty(&m, NULL, NULL, &ws) < 0;
	status += setsid() < 0;
	status += ioctl(s, TIOCSCTTY, 0) + ioctl(s, TIOCSWINSZ, &ws);
	status += fork() < 0;
	status += waitpid(-1, NULL, WNOHANG) < 0;
	status += poll(NULL, 0, 0) + select(0, NULL, NULL, NULL, NULL);
	char *argv[] = {"/bin/false", NULL};
	char *env[] = {NULL};
	status += execve(argv[0], argv, env);
	return status;
}

/**
 * @brief Exits immediately; the binary is only a link probe.
 *
 * @return Always 77, the conventional "skipped" test exit code.
 */
int main(void)
{
	return 77;
}
