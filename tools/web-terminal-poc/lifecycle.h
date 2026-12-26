/* WP1 web-terminal PoC: session-scoped job signalling through /proc. */
#ifndef SB_WP1_LIFECYCLE_H
#define SB_WP1_LIFECYCLE_H
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

/**
 * @brief Signals every process group in the given session except our own.
 *
 * Scans /proc/<pid>/stat and sends sig to each process group whose session
 * ID equals owner, skipping groups 0 and 1 and the caller's own group.
 * Kernel session IDs cover ordinary foreground and background jobs;
 * descendants that deliberately setsid() away are outside this ownership
 * scope. Uses only /proc/<pid>/stat, which exists on legacy kernels, with no
 * pidfd or cgroup dependency. A group may be signalled more than once.
 *
 * @param owner Session leader PID (the shell); values <= 1 do nothing.
 * @param sig Signal number to deliver.
 */
static inline void wp1_signal_session(pid_t owner, int sig)
{
	if (owner <= 1)
		return;
	DIR *proc = opendir("/proc");
	if (!proc)
		return;
	struct dirent *entry;
	while ((entry = readdir(proc))) {
		size_t n = strlen(entry->d_name);
		if (!n || n > 10 || strspn(entry->d_name, "0123456789") != n)
			continue;
		char path[64], line[512];
		snprintf(path, sizeof path, "/proc/%.10s/stat", entry->d_name);
		FILE *f = fopen(path, "r");
		if (!f)
			continue;
		char *got = fgets(line, sizeof line, f);
		fclose(f);
		if (!got)
			continue;
		char *end = strrchr(line, ')');
		char state;
		long parent, group, session;
		if (end &&
		    sscanf(end + 2,
			   "%c %ld %ld %ld",
			   &state,
			   &parent,
			   &group,
			   &session) == 4 &&
		    session == (long)owner && group > 1 &&
		    group != (long)getpgrp())
			kill(-(pid_t)group, sig);
	}
	closedir(proc);
}
#endif
