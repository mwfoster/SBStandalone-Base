/*
 * Offline storage migration planner and simulated recovery-state machine.
 *
 * Calculates UBI allocation budgets and validates ordered migration states
 * for storage tooling and host tests. Complements sb-storage-helper and the
 * setup scripts; physical migration execution is deliberately disabled here.
 */

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LEB_SIZE 129024LL
#define FIXED_LEBS 258LL

static const char *states[] = {"idle",
			       "backup_written",
			       "backup_verified",
			       "updater_armed",
			       "destructive_started",
			       "production_removed",
			       "production_created",
			       "image_written",
			       "restore_started",
			       "restore_verified",
			       "complete"};

/**
 * @brief Looks up the position of a migration state name.
 *
 * @param state State name to find.
 * @return Index into states[] (0 for "idle" up to 10 for "complete"), or
 *         -1 for an unknown name.
 */
static int state_index(const char *state)
{
	size_t i;
	for (i = 0; i < sizeof(states) / sizeof(states[0]); i++)
		if (!strcmp(state, states[i]))
			return (int)i;
	return -1;
}

/**
 * @brief Reads and validates a migration state file.
 *
 * The file holds "key=value" lines; "schema=1" and a "state=" line naming a
 * known state are required. When several state lines exist the last wins.
 *
 * @param path State file to read.
 * @param state Receives the state name (truncated to size).
 * @param size Size of state in bytes.
 * @return 0 when the file is valid, -1 when it cannot be opened, has the
 *         wrong schema or lacks a known state.
 */
static int read_state(const char *path, char *state, size_t size)
{
	FILE *f = fopen(path, "r");
	char line[256];
	int schema = 0, found = 0;
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		char *nl = strpbrk(line, "\r\n");
		if (nl)
			*nl = 0;
		if (!strncmp(line, "schema=", 7))
			schema = atoi(line + 7);
		if (!strncmp(line, "state=", 6)) {
			snprintf(state, size, "%s", line + 6);
			found = 1;
		}
	}
	fclose(f);
	return schema == 1 && found && state_index(state) >= 0 ? 0 : -1;
}

/**
 * @brief Atomically replaces a migration state file.
 *
 * Writes "schema=1" and the state to "<path>.tmp", fsyncs it and renames it
 * over path. The temporary is removed on failure. The directory is not
 * fsynced.
 *
 * @param path State file to replace.
 * @param state State name to record.
 * @return 0 on success, -1 on failure (errno set by the failing call).
 */
static int write_state(const char *path, const char *state)
{
	char tmp[512];
	FILE *f;
	if (snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp))
		return -1;
	f = fopen(tmp, "w");
	if (!f)
		return -1;
	if (fprintf(f, "schema=1\nstate=%s\n", state) < 0 || fflush(f) ||
	    fsync(fileno(f))) {
		fclose(f);
		unlink(tmp);
		return -1;
	}
	if (fclose(f) || rename(tmp, path)) {
		unlink(tmp);
		return -1;
	}
	return 0;
}

/**
 * @brief Implements "plan": prints an offline UBI allocation budget.
 *
 * The maximum target size is the LEBs that would be freed by removing the
 * production and current backup volumes plus the available LEBs, minus the
 * new backup and the reserve. The result is printed as "key=value" lines in
 * LEBs and bytes; nothing on the device is changed.
 *
 * @param argc Argument count; must be 8.
 * @param argv argv[2..7]: TOTAL AVAILABLE PRODUCTION CURRENT_BACKUP
 *             TARGET_BACKUP RESERVE, all in LEBs.
 * @return 0 when a positive target fits within TOTAL, 2 when it does not,
 *         64 for a wrong argument count, 65 for out-of-range values.
 */
static int plan(int argc, char **argv)
{
	long long total, available, production, current_backup, backup, reserve,
		user_budget, target;
	if (argc != 8)
		return 64;
	total = atoll(argv[2]);
	available = atoll(argv[3]);
	production = atoll(argv[4]);
	current_backup = atoll(argv[5]);
	backup = atoll(argv[6]);
	reserve = atoll(argv[7]);
	if (total <= 0 || available < 0 || production <= 0 ||
	    current_backup < 0 || backup <= 0 || reserve < 0)
		return 65;
	user_budget = FIXED_LEBS + available + production + current_backup;
	target = user_budget - FIXED_LEBS - backup - reserve;
	printf("schema=1\nmode=offline_plan\ntotal_lebs=%lld\nfixed_lebs=%lld\n"
	       "user_budget_lebs=%lld\navailable_lebs=%lld\nproduction_lebs=%"
	       "lld\n"
	       "current_backup_lebs=%lld\nbackup_lebs=%lld\n"
	       "reserve_lebs=%lld\nmax_target_lebs=%lld\nmax_target_bytes=%"
	       "lld\n"
	       "destructive_execution_enabled=false\nearly_boot_environment_"
	       "required=true\n",
	       total,
	       FIXED_LEBS,
	       user_budget,
	       available,
	       production,
	       current_backup,
	       backup,
	       reserve,
	       target,
	       target > 0 ? target * LEB_SIZE : 0);
	return target > 0 && FIXED_LEBS + backup + reserve + target <= total
		       ? 0
		       : 2;
}

/**
 * @brief Entry point of sb-storage-updater.
 *
 * Commands: "plan" (see plan()), "status FILE" (prints the validated
 * state), "advance FILE EXPECTED NEXT" (moves exactly one state forward,
 * only when SB_STORAGE_SIMULATION is set) and "execute"/"install", which
 * are permanently refused because physical migration is disabled pending an
 * approved early-boot environment.
 *
 * @param argc Argument count.
 * @param argv Argument vector.
 * @return 0 on success; 2 for an invalid state file or plan that does not
 *         fit; 3 when the current state differs from EXPECTED; 4 when NEXT
 *         is not the following state; 64 for usage errors; 65 for bad plan
 *         values; 74 when the state cannot be written; 78 when the
 *         operation is disabled.
 */
int main(int argc, char **argv)
{
	char state[64];
	int current, next;
	if (argc >= 2 && !strcmp(argv[1], "plan"))
		return plan(argc, argv);
	if (argc == 3 && !strcmp(argv[1], "status")) {
		if (read_state(argv[2], state, sizeof(state))) {
			printf("schema=1\nvalid=false\nreason=invalid_or_"
			       "missing_state\n");
			return 2;
		}
		printf("schema=1\nvalid=true\nstate=%s\ndestructive_execution_"
		       "enabled=false\n",
		       state);
		return 0;
	}
	if (argc == 5 && !strcmp(argv[1], "advance")) {
		if (!getenv("SB_STORAGE_SIMULATION")) {
			fprintf(stderr,
				"state transitions are enabled only in offline "
				"simulation\n");
			return 78;
		}
		if (read_state(argv[2], state, sizeof(state)) ||
		    strcmp(state, argv[3]))
			return 3;
		current = state_index(argv[3]);
		next = state_index(argv[4]);
		if (current < 0 || next != current + 1)
			return 4;
		if (write_state(argv[2], argv[4])) {
			perror("state update");
			return 74;
		}
		printf("schema=1\ntransitioned=true\nstate=%s\n", argv[4]);
		return 0;
	}
	if (argc == 2 &&
	    (!strcmp(argv[1], "execute") || !strcmp(argv[1], "install"))) {
		fprintf(stderr,
			"physical migration is disabled pending an approved "
			"early-boot environment\n");
		return 78;
	}
	fprintf(stderr,
		"usage: sb-storage-updater plan TOTAL AVAILABLE PRODUCTION "
		"CURRENT_BACKUP TARGET_BACKUP RESERVE | status FILE | advance "
		"FILE EXPECTED NEXT | execute\n");
	return 64;
}
