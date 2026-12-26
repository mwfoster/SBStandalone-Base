/* /proc based process identity: name, state, parent, start time, executable
 * and command line, used to recognise a recorded child process again
 * without trusting a bare PID. Header-only. */
#ifndef SB_PROCESS_IDENTITY_H
#define SB_PROCESS_IDENTITY_H
#include <sys/types.h>
#include <sys/stat.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>

typedef struct {
	pid_t pid, parent;
	uint64_t start;
	char state, name[64], exe[512], args[1024];
} identity;

/**
 * @brief Reads a whole small file into a NUL-terminated buffer.
 *
 * The file is opened with O_NOFOLLOW. A file that does not fit in cap - 1
 * bytes is rejected rather than truncated.
 *
 * @param path File to read.
 * @param out Receives the contents, NUL-terminated on success.
 * @param cap Size of out in bytes; must be at least 1.
 * @return Number of bytes read, or 0 on open/read failure, when the file is
 *         too large, or when it is empty.
 */
static inline int read_file(const char *path, char *out, size_t cap)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return 0;
	ssize_t n = read(fd, out, cap - 1);
	int extra = 0;
	if (n >= 0 && (size_t)n == cap - 1) {
		char c;
		extra = read(fd, &c, 1) != 0;
	}
	close(fd);
	if (n < 0 || extra)
		return 0;
	out[n] = 0;
	return (int)n;
}

/**
 * @brief Parses a whole string as an unsigned decimal number.
 *
 * @param s Text to parse; NULL or empty fails.
 * @param n Receives the value on success.
 * @return 1 when s consists only of digits and fits in uint64_t, else 0.
 */
static inline int number(const char *s, uint64_t *n)
{
	if (!s || !*s)
		return 0;
	uint64_t v = 0;
	for (; *s; s++) {
		unsigned d = (unsigned)(*s - '0');
		if (d > 9 || v > (UINT64_MAX - d) / 10)
			return 0;
		v = v * 10 + d;
	}
	*n = v;
	return 1;
}

/**
 * @brief Parses /proc/<pid>/stat into an identity record.
 *
 * out is zeroed first and its pid set. The command name is taken between
 * the first "(" and the last ")" (so names containing ")" parse correctly)
 * and truncated to 63 bytes; then the state, parent PID and start time
 * (field 22, in clock ticks since boot) are read.
 *
 * @param pid Process to inspect.
 * @param out Receives pid, name, state, parent and start.
 * @return 1 when the stat line parsed and the start time is non-zero,
 *         0 otherwise.
 */
static inline int process_stat(pid_t pid, identity *out)
{
	char path[128], buffer[4096];
	memset(out, 0, sizeof *out);
	out->pid = pid;
	snprintf(path, sizeof path, "/proc/%ld/stat", (long)pid);
	if (!read_file(path, buffer, sizeof buffer))
		return 0;
	char *p = strrchr(buffer, ')'), *begin = strchr(buffer, '(');
	if (!p || !begin || p <= begin || p[1] != ' ')
		return 0;
	size_t length = (size_t)(p - begin - 1);
	if (length >= sizeof out->name)
		length = sizeof out->name - 1;
	memcpy(out->name, begin + 1, length);
	out->name[length] = 0;
	p += 2;
	unsigned field = 3;
	char *save = NULL;
	for (char *v = strtok_r(p, " ", &save); v;
	     v = strtok_r(NULL, " ", &save), field++) {
		if (field == 3)
			out->state = v[0];
		if (field == 4) {
			uint64_t parent;
			if (!number(v, &parent) || parent > INT_MAX)
				return 0;
			out->parent = (pid_t)parent;
		}
		if (field == 22) {
			if (!number(v, &out->start))
				return 0;
			break;
		}
	}
	return out->start != 0;
}

/**
 * @brief Collects the full identity of a live process owned by this user.
 *
 * In addition to process_stat(), reads the /proc/<pid>/exe link and the
 * NUL-separated /proc/<pid>/cmdline.
 *
 * @param pid Process to inspect.
 * @param out Receives the identity; contents are partial on failure.
 * @return 1 when the process exists, is not a zombie or dead, its exe and
 *         cmdline fit the buffers, and /proc/<pid> is owned by the
 *         effective user; 0 otherwise.
 */
static inline int identify(pid_t pid, identity *out)
{
	char path[128];
	if (!process_stat(pid, out) || out->state == 'Z' || out->state == 'X')
		return 0;
	snprintf(path, sizeof path, "/proc/%ld/exe", (long)pid);
	ssize_t n = readlink(path, out->exe, sizeof out->exe - 1);
	if (n < 0 || n >= (ssize_t)sizeof out->exe - 1)
		return 0;
	out->exe[n] = 0;
	snprintf(path, sizeof path, "/proc/%ld/cmdline", (long)pid);
	if (!read_file(path, out->args, sizeof out->args))
		return 0;
	struct stat st;
	snprintf(path, sizeof path, "/proc/%ld", (long)pid);
	return !stat(path, &st) && st.st_uid == geteuid();
}

/**
 * @brief Checks that a PID still refers to the same process instance.
 *
 * Comparing the start time detects PID reuse after the original process
 * exited.
 *
 * @param pid Recorded process ID.
 * @param start Start time recorded for it (field 22 of /proc/<pid>/stat).
 * @return 1 when identify() succeeds and the start time matches, else 0.
 */
static inline int same(pid_t pid, uint64_t start)
{
	identity i;
	return identify(pid, &i) && i.start == start;
}

#endif
