/* Session-scoped process cleanup for the sbterminal helper. */
#ifndef SB_SBT_LIFECYCLE_H
#define SB_SBT_LIFECYCLE_H
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

/**
 * @brief Signals every process group belonging to a session.
 *
 * Kernel session IDs identify ordinary foreground AND background jobs, so
 * every process in /proc whose session is owner has its process group
 * signalled (groups 0/1 and the caller's own group are skipped).
 * Deliberately setsid-detached descendants are outside this ownership
 * scope. Uses /proc/<pid>/stat, which exists on legacy Linux; no pidfd or
 * cgroup dependency.
 *
 * @param owner Session ID (the shell's PID); values of 1 or less are
 *              ignored.
 * @param sig Signal to send.
 */
static inline void sbt_signal_session(pid_t owner, int sig)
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
