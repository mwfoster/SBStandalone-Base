/* sb-terminal-helper: short-lived privileged helper started by sbwebserver
 * for one web terminal session. It authenticates the user, starts a login
 * shell on a PTY and relays SBT2 packets over the inherited IPC fd 3. */
#include "account.h"
static int sbt_report_fd = -1;
#include "protocol.h"
#include "lifecycle.h"
#include <pty.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <signal.h>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <sys/stat.h>

static volatile sig_atomic_t stopping;
static sbt_failure failure = {SBT_E_UNKNOWN, 0};

/**
 * @brief Records a failure in the global failure record and passes a result.
 *
 * @param reason Failure reason.
 * @param error errno value or 0.
 * @param result Value to return.
 * @return result, unchanged.
 */
static int fail_result(sbt_reason reason, unsigned error, int result)
{
	sbt_fail(&failure, reason, error);
	return result;
}

/**
 * @brief Sends an SBT_DENIED packet carrying the global failure record.
 *
 * The payload is the reason and error as two big-endian 32-bit values.
 * Sending is best effort and never blocks.
 *
 * @param fd IPC socket.
 */
static void send_denied(int fd)
{
	unsigned char packet[16], detail[8];
	sbt_u32(detail, (uint32_t)failure.reason);
	sbt_u32(detail + 4, failure.error);
	size_t n = sbt_packet(packet, SBT_DENIED, detail, sizeof detail);
	(void)send(fd, packet, n, MSG_DONTWAIT | MSG_NOSIGNAL);
}

/**
 * @brief Signal handler for SIGTERM, SIGINT and SIGHUP; requests shutdown.
 *
 * @param sig Signal number (unused).
 */
static void stop(int sig)
{
	(void)sig;
	stopping = 1;
}

/**
 * @brief Returns the CLOCK_MONOTONIC time in milliseconds.
 *
 * @return Monotonic milliseconds since an unspecified start point.
 */
static uint64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/**
 * @brief Signals a process group unless it is init's or the helper's own.
 *
 * @param pg Process group ID; values of 1 or less are ignored.
 * @param sig Signal to send.
 */
static void group_signal(pid_t pg, int sig)
{
	if (pg > 1 && pg != getpgrp())
		kill(-pg, sig);
}

/**
 * @brief Reports a pre-exec failure from the shell child and exits.
 *
 * Writes the reason and error (big-endian 32-bit each) to the proof pipe so
 * the parent can tell a failed setup from a successful exec, which closes
 * the close-on-exec pipe without data.
 *
 * @param fd Write end of the proof pipe.
 * @param reason Failure reason.
 * @param error errno value or 0.
 * @param code Exit status for _exit().
 */
static void child_fail(int fd, sbt_reason reason, unsigned error, int code)
{
	unsigned char detail[8];
	sbt_u32(detail, (uint32_t)reason);
	sbt_u32(detail + 4, error);
	(void)write(fd, detail, sizeof detail);
	_exit(code);
}

/**
 * @brief Runs one complete terminal session over the IPC socket.
 *
 * Requires root and an AF_UNIX SOCK_SEQPACKET socket, scrubs inherited
 * descriptors, disables core dumps, ties its life to the parent with
 * PR_SET_PDEATHSIG, then authenticates the user. It opens a PTY owned by
 * the user (root also needs a /etc/securetty entry when that file exists),
 * forks the shell child and waits up to 5 s for proof that exec succeeded.
 * It then sends SBT_READY with the shell PID, reports the PID through
 * sbt_report_fd, and relays SBT_INPUT/RESIZE/CLOSE from the client and
 * SBT_OUTPUT/GROUP to it until either side closes. Finally it sends
 * SBT_EXIT when the shell status is known, signals only the session's
 * process groups (HUP, TERM, then KILL) and reaps children.
 *
 * @param fd IPC socket (fd 3); closed only when the session reached the
 *           relay loop.
 * @return 0 for a normal session end; 40 authentication failed; 41
 *         cancelled; 77-80 environment errors; 81-82 PTY setup errors; 85
 *         shell start failed; 86-94 relay errors. The global failure record
 *         describes early failures.
 */
int sbt_session_run(int fd)
{
	if (getuid() != 0 || geteuid() != 0)
		return fail_result(SBT_E_ENV_PRIVILEGE, 0, 77);
	int kind = 0;
	socklen_t kn = sizeof kind;
	struct sockaddr_storage addr;
	socklen_t an = sizeof addr;
	if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &kn) ||
	    kind != SOCK_SEQPACKET ||
	    getsockname(fd, (struct sockaddr *)&addr, &an) ||
	    addr.ss_family != AF_UNIX)
		return fail_result(SBT_E_ENV_IPC, (unsigned)errno, 78);
	if (!sbt_close_fds2(fd, sbt_report_fd))
		return fail_result(SBT_E_ENV_FDS, (unsigned)errno, 79);
	struct rlimit core = {0, 0};
	if (setrlimit(RLIMIT_CORE, &core))
		return fail_result(SBT_E_ENV_CORE, (unsigned)errno, 79);
	signal(SIGTERM, stop);
	signal(SIGINT, stop);
	signal(SIGHUP, stop);
	signal(SIGPIPE, SIG_IGN);
	pid_t owner = getppid();
	if (prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != owner)
		return fail_result(SBT_E_ENV_PARENT, (unsigned)errno, 80);
#ifdef PR_SET_CHILD_SUBREAPER
	/* Host enhancement only; absence on a legacy kernel is not fatal. */
	(void)prctl(PR_SET_CHILD_SUBREAPER, 1);
#endif
	sbt_account account;
	if (!sbt_authenticate(fd, &account, &failure))
		return 40;
	if (stopping)
		return fail_result(SBT_E_AUTH_CANCELLED, 0, 41);
	int master = -1, slave = -1;
	struct winsize ws = {24, 80, 0, 0};
	if (openpty(&master, &slave, NULL, NULL, &ws))
		return fail_result(SBT_E_PTY_OPEN, (unsigned)errno, 81);
	if (!sbt_nonblock(fd) || !sbt_nonblock(master))
		return fail_result(SBT_E_PTY_NONBLOCK, (unsigned)errno, 81);
	if (fchown(slave, account.uid, account.gid) || fchmod(slave, 0600)) {
		unsigned error = (unsigned)errno;
		close(master);
		close(slave);
		return fail_result(SBT_E_PTY_OWNER, error, 82);
	}
	if (account.uid == 0 && access("/etc/securetty", F_OK) == 0) {
		FILE *f = fopen("/etc/securetty", "r");
		char *tty = ttyname(slave), line[128];
		int ok = 0;
		if (f && tty) {
			while (fgets(line, sizeof line, f)) {
				line[strcspn(line, "\r\n")] = 0;
				if (!strcmp(line, tty + 5))
					ok = 1;
			}
		}
		if (f)
			fclose(f);
		if (!ok) {
			close(master);
			close(slave);
			return fail_result(SBT_E_PTY_SECURETTY, 0, 82);
		}
	}
	/* PTY kernel defaults supply canonical input, echo, ISIG and OPOST. */
	int proof[2];
	if (sbt_pipe(proof, 0)) {
		unsigned error = (unsigned)errno;
		close(master);
		close(slave);
		return fail_result(SBT_E_PTY_PROOF_PIPE, error, 82);
	}
	pid_t child = fork();
	if (child < 0) {
		unsigned error = (unsigned)errno;
		close(master);
		close(slave);
		return fail_result(SBT_E_PTY_FORK, error, 82);
	}
	if (!child) {
		close(proof[0]);
		close(master);
		close(fd);
		signal(SIGTERM, SIG_DFL);
		signal(SIGINT, SIG_DFL);
		signal(SIGHUP, SIG_DFL);
		signal(SIGPIPE, SIG_DFL);
		if (setsid() < 0)
			child_fail(proof[1],
				   SBT_E_PTY_SESSION,
				   (unsigned)errno,
				   83);
		if (ioctl(slave, TIOCSCTTY, 0) < 0)
			child_fail(proof[1],
				   SBT_E_PTY_CONTROL,
				   (unsigned)errno,
				   83);
		for (int i = 0; i < 3; i++)
			if (dup2(slave, i) < 0)
				child_fail(proof[1],
					   SBT_E_PTY_STDIO,
					   (unsigned)errno,
					   84);
		if (slave > 2)
			close(slave);
		if (!sbt_close_fds(proof[1]))
			child_fail(
				proof[1], SBT_E_PTY_FDS, (unsigned)errno, 84);
		sbt_enter_account(&account, &failure);
		child_fail(proof[1], failure.reason, failure.error, 85);
	}
	close(proof[1]);
	close(slave);
	struct pollfd pf = {proof[0], POLLIN | POLLHUP, 0};
	int confirmed = poll(&pf, 1, 5000);
	unsigned char detail[8];
	ssize_t evidence =
		confirmed > 0 ? read(proof[0], detail, sizeof detail) : -1;
	unsigned proof_error = confirmed == 0 ? 0
			       : evidence < 0 ? (unsigned)errno
					      : 0;
	close(proof[0]);
	if (evidence != 0) {
		if (evidence == 8)
			sbt_fail(&failure,
				 (sbt_reason)sbt_get32(detail),
				 sbt_get32(detail + 4));
		else
			sbt_fail(&failure,
				 confirmed == 0 ? SBT_E_SHELL_PROOF_TIMEOUT
						: SBT_E_SHELL_PROOF_DATA,
				 proof_error);
		kill(child, SIGKILL);
		waitpid(child, NULL, 0);
		close(master);
		return 85;
	}
	siginfo_t early;
	memset(&early, 0, sizeof early);
	if (waitid(P_PID, (id_t)child, &early, WEXITED | WNOHANG | WNOWAIT) ==
		    0 &&
	    early.si_pid == child && early.si_code != CLD_EXITED) {
		waitpid(child, NULL, 0);
		close(master);
		return fail_result(SBT_E_SHELL_PREEXEC_SIGNAL, 0, 85);
	}
	if (sbt_report_fd >= 0) {
		unsigned char id[4];
		sbt_u32(id, (uint32_t)child);
		(void)write(sbt_report_fd, id, 4);
	}
	unsigned char input[SBT_QUEUE], pending[SBT_DATA + 8],
		packet[SBT_DATA + 8], info[8];
	size_t inlen = 0, outlen = 0;
	pid_t lastgroup = 0;
	int result = 0, exit_status = -1;
	sbt_u32(info, (uint32_t)child);
	outlen = sbt_packet(pending, SBT_READY, info, 4);
	while (!stopping) {
		if (exit_status < 0) {
			siginfo_t evidence;
			memset(&evidence, 0, sizeof evidence);
			if (waitid(P_PID,
				   (id_t)child,
				   &evidence,
				   WEXITED | WNOHANG | WNOWAIT) < 0) {
				result = 86;
				break;
			}
			if (evidence.si_pid == child)
				exit_status =
					evidence.si_code == CLD_EXITED
						? evidence.si_status
						: 128 + evidence.si_status;
		}
		pid_t fg = tcgetpgrp(master);
		if (!outlen && fg > 0 && fg != lastgroup) {
			sbt_u32(info, (uint32_t)fg);
			outlen = sbt_packet(pending, SBT_GROUP, info, 4);
			lastgroup = fg;
		}
		struct pollfd f[2] = {
			{fd,
			 (short)((inlen <= SBT_QUEUE - SBT_DATA ? POLLIN : 0) |
				 (outlen ? POLLOUT : 0)),
			 0},
			{master,
			 (short)((!outlen ? POLLIN : 0) |
				 (inlen ? POLLOUT : 0)),
			 0}};
		int n = poll(f, 2, 20);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			result = 87;
			break;
		}
		if (f[0].revents & (POLLHUP | POLLERR | POLLNVAL))
			break;
		if (f[0].revents & POLLOUT) {
			ssize_t sent = send(fd,
					    pending,
					    outlen,
					    MSG_DONTWAIT | MSG_NOSIGNAL);
			if (sent == (ssize_t)outlen)
				outlen = 0;
			else if (sent >= 0 ||
				 (errno != EAGAIN && errno != EWOULDBLOCK &&
				  errno != EINTR)) {
				result = 88;
				break;
			}
		}
		if (f[0].revents & POLLIN) {
			ssize_t got = sbt_recv(fd, packet, sizeof packet);
			unsigned type;
			size_t length;
			if (!got)
				break;
			if (got < 0) {
				if (got == -2 ||
				    (errno != EAGAIN && errno != EINTR)) {
					result = 89;
					break;
				}
			} else if (!sbt_parse(packet,
					      (size_t)got,
					      &type,
					      &length)) {
				result = 90;
				break;
			} else if (type == SBT_INPUT && length &&
				   length <= SBT_QUEUE - inlen) {
				memcpy(input + inlen, packet + 8, length);
				inlen += length;
			} else if (type == SBT_RESIZE && length == 4) {
				ws.ws_row =
					(unsigned short)(((unsigned)packet[8]
							  << 8) |
							 packet[9]);
				ws.ws_col =
					(unsigned short)(((unsigned)packet[10]
							  << 8) |
							 packet[11]);
				if (ws.ws_row < 2 || ws.ws_col < 2 ||
				    ws.ws_row > 300 || ws.ws_col > 500 ||
				    ioctl(master, TIOCSWINSZ, &ws)) {
					result = 91;
					break;
				}
			} else if (type == SBT_CLOSE && !length)
				break;
			else {
				result = 92;
				break;
			}
		}
		if (inlen && (f[1].revents & POLLOUT)) {
			ssize_t wrote = write(master, input, inlen);
			if (wrote > 0) {
				memmove(input,
					input + wrote,
					inlen - (size_t)wrote);
				inlen -= (size_t)wrote;
			} else if (wrote < 0 && errno != EAGAIN &&
				   errno != EINTR) {
				result = 93;
				break;
			}
		}
		if (!outlen && (f[1].revents & (POLLIN | POLLHUP))) {
			unsigned char data[SBT_DATA];
			ssize_t got = read(master, data, sizeof data);
			if (got > 0)
				outlen = sbt_packet(
					pending, SBT_OUTPUT, data, (size_t)got);
			else if (!got || (got < 0 && errno == EIO))
				break;
			else if (errno != EAGAIN && errno != EINTR) {
				result = 94;
				break;
			}
		}
	}
	if (exit_status < 0 && !stopping) {
		uint64_t until = now_ms() + 100;
		while (now_ms() < until) {
			siginfo_t end;
			memset(&end, 0, sizeof end);
			if (waitid(P_PID,
				   (id_t)child,
				   &end,
				   WEXITED | WNOHANG | WNOWAIT) < 0)
				break;
			if (end.si_pid == child) {
				exit_status = end.si_code == CLD_EXITED
						      ? end.si_status
						      : 128 + end.si_status;
				break;
			}
			poll(NULL, 0, 5);
		}
	}

	if (exit_status >= 0) {
		unsigned char status_bytes[4], exit_packet[12];
		sbt_u32(status_bytes, (uint32_t)exit_status);
		size_t n = sbt_packet(exit_packet, SBT_EXIT, status_bytes, 4);
		(void)send(fd, exit_packet, n, MSG_DONTWAIT | MSG_NOSIGNAL);
	}
	/* Own only these terminal process groups; never kill arbitrary PIDs. */
	pid_t fg = tcgetpgrp(master);
	group_signal(fg, SIGHUP);
	group_signal(child, SIGHUP);
	sbt_signal_session(child, SIGTERM);
	group_signal(fg, SIGTERM);
	group_signal(child, SIGTERM);
	close(master);
	close(fd);
	uint64_t deadline = now_ms() + 250;
	int status;
	while (now_ms() < deadline) {
		poll(NULL, 0, 10);
	}
	group_signal(fg, SIGKILL);
	group_signal(child, SIGKILL);
	sbt_signal_session(child, SIGKILL);
	deadline = now_ms() + 1000;
	while (now_ms() < deadline) {
		pid_t p = waitpid(-1, &status, WNOHANG);
		if (p < 0 && errno == ECHILD)
			break;
		if (!p)
			poll(NULL, 0, 10);
	}
	memset(input, 0, sizeof input);
	return result;
}

/**
 * @brief Entry point of the terminal helper: forks a worker and guards it.
 *
 * Must be invoked as "--ipc-fd 3" by root. A per-session guardian owns only
 * this helper tree; it never reaps webserver firmware/image/music workers.
 * The worker runs sbt_session_run() and sends SBT_DENIED on failure. The
 * guardian learns the shell PID through a pipe, forwards stop requests to
 * the worker, and if the worker dies abnormally kills the shell session.
 * Legacy kernels may lack subreaping; normal children remain explicitly
 * waited and orphan fallback belongs to system init. In
 * SB_TERMINAL_TESTING builds it chroots into $SB_TERMINAL_TEST_ROOT.
 *
 * @param argc Argument count; must be 3.
 * @param argv Must be {prog, "--ipc-fd", "3"}.
 * @return The worker's exit status (128 + signal when killed); 77 for bad
 *         arguments or privileges; 78 when descriptors cannot be scrubbed;
 *         79 when the parent-death signal fails; 80 when the pipe or fork
 *         fails.
 */
int main(int argc, char **argv)
{
	if (argc != 3 || strcmp(argv[1], "--ipc-fd") || strcmp(argv[2], "3") ||
	    getuid() != 0 || geteuid() != 0)
		return 77;
	struct rlimit core = {0, 0};
	if (setrlimit(RLIMIT_CORE, &core))
		return 77;
	if (!sbt_close_fds(3))
		return 78;
#ifdef SB_TERMINAL_TESTING
	const char *test_root = getenv("SB_TERMINAL_TEST_ROOT");
	if (!test_root || chroot(test_root) || chdir("/"))
		return 78;
#endif
	signal(SIGTERM, stop);
	signal(SIGINT, stop);
	signal(SIGHUP, stop);
	signal(SIGPIPE, SIG_IGN);
	pid_t parent = getppid();
	if (prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent)
		return 79;
#ifdef PR_SET_CHILD_SUBREAPER
	(void)prctl(PR_SET_CHILD_SUBREAPER, 1);
#endif
	int report[2];
	if (sbt_pipe(report, 1)) {
		fail_result(SBT_E_ENV_PIPE, (unsigned)errno, 80);
		send_denied(3);
		return 80;
	}
	pid_t worker = fork();
	if (worker < 0) {
		fail_result(SBT_E_ENV_FORK, (unsigned)errno, 80);
		send_denied(3);
		return 80;
	}
	if (!worker) {
		close(report[0]);
		sbt_report_fd = report[1];
		int result = sbt_session_run(3);
		if (result) {
			send_denied(3);
		}
		return result;
	}
	close(3);
	close(report[1]);
	pid_t session = 0;
	int status = 0;
	for (;;) {
		unsigned char info[4];
		ssize_t n = read(report[0], info, 4);
		if (n == 4)
			session = (pid_t)sbt_get32(info);
		pid_t done = waitpid(worker, &status, WNOHANG);
		if (done == worker)
			break;
		if (done < 0 && errno != EINTR)
			break;
		if (stopping) {
			kill(worker, SIGTERM);
			uint64_t until = now_ms() + 500;
			while (now_ms() < until &&
			       waitpid(worker, &status, WNOHANG) == 0)
				poll(NULL, 0, 10);
			if (waitpid(worker, &status, WNOHANG) == 0) {
				kill(worker, SIGKILL);
				waitpid(worker, &status, 0);
			}
			break;
		}
		poll(NULL, 0, 20);
	}
	close(report[0]);
	if (!WIFEXITED(status)) {
		sbt_signal_session(session, SIGTERM);
		poll(NULL, 0, 100);
		sbt_signal_session(session, SIGKILL);
	}
	uint64_t until = now_ms() + 1000;
	while (now_ms() < until) {
		pid_t p = waitpid(-1, NULL, WNOHANG);
		if (p < 0 && errno == ECHILD)
			break;
		if (!p)
			poll(NULL, 0, 10);
	}
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
