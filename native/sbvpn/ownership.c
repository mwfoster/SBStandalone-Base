/* Crash recovery never signals a PID unless start ticks and executable match.
 */
#include "vpn.h"
#include "../common/process_identity.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/**
 * @brief Returns the start time of a live process from /proc/PID/stat.
 *
 * @param pid Process to inspect.
 * @return Start time in clock ticks since boot, or 0 if the process does not
 *         exist, cannot be read, or is a zombie or dead.
 */
static unsigned long long start_ticks(pid_t pid)
{
	identity process;
	if (!process_stat(pid, &process) || process.state == 'Z' ||
	    process.state == 'X')
		return 0;
	return process.start;
}

/**
 * @brief Records the identity of a spawned OpenVPN child for crash recovery.
 *
 * Writes process.json containing the PID, its start ticks, and the device
 * and inode of the executable so vpn_process_recover() can later prove the
 * PID still refers to the same program before signalling it.
 *
 * @param dir        Directory descriptor of the private runtime store.
 * @param pid        Child process ID.
 * @param executable Path of the executable the child was started from.
 * @return 0 on success, -1 if the process is gone, the executable cannot be
 *         stat()ed, allocation fails or the store write fails.
 */
int vpn_process_record(int dir, pid_t pid, const char *executable)
{
	struct stat st;
	unsigned long long ticks = start_ticks(pid);
	if (!ticks || stat(executable, &st))
		return -1;
	char *json = mg_mprintf("{\"schema\":1,\"pid\":%ld,\"start\":%llu,"
				"\"device\":%llu,\"inode\":%llu}",
				(long)pid,
				ticks,
				(unsigned long long)st.st_dev,
				(unsigned long long)st.st_ino);
	int r = json ? vpn_store_write(dir, "process.json", json) : -1;
	free(json);
	return r;
}

/**
 * @brief Terminates an OpenVPN child left behind by a previous manager run.
 *
 * Reads process.json and, only if the PID's start ticks and /proc/PID/exe
 * device and inode still match the record, sends SIGTERM, waits up to 8
 * seconds (blocking, polling every 20 ms) and then sends SIGKILL. The record
 * is deleted once the process is confirmed gone or was never the recorded
 * one.
 *
 * @param dir Directory descriptor of the private runtime store.
 * @return 0 if there was no record or the record was cleared, -1 if the
 *         record is malformed, the identity cannot be confirmed, signalling
 *         fails or the record cannot be deleted.
 */
int vpn_process_recover(int dir)
{
	char *json = vpn_store_read(dir, "process.json", 1024);
	if (!json)
		return 0;
	struct mg_str j = mg_str(json);
	if (!vpn_json_valid(json, strlen(json)) ||
	    mg_json_get_long(j, "$.schema", 0) != 1) {
		free(json);
		return -1;
	}
	long value = mg_json_get_long(j, "$.pid", 0);
	unsigned long long ticks = (unsigned long long)mg_json_get_num(
				   j, "$.start", 0),
			   device = (unsigned long long)mg_json_get_num(
				   j, "$.device", 0),
			   inode = (unsigned long long)mg_json_get_num(
				   j, "$.inode", 0);
	free(json);
	if (value < 2 || value > 2147483647 || !ticks)
		return -1;
	pid_t pid = (pid_t)value;
	if (start_ticks(pid) != ticks)
		return vpn_store_delete(dir, "process.json");
	char path[64];
	snprintf(path, sizeof path, "/proc/%ld/exe", value);
	struct stat st;
	if (stat(path, &st) || device != (unsigned long long)st.st_dev ||
	    inode != (unsigned long long)st.st_ino)
		return -1;
	if (kill(pid, SIGTERM))
		return -1;
	uint64_t end = mg_millis() + 8000;
	while (mg_millis() < end) {
		if (start_ticks(pid) != ticks)
			return vpn_store_delete(dir, "process.json");
		usleep(20000);
	}
	if (start_ticks(pid) == ticks) {
		if (stat(path, &st) ||
		    device != (unsigned long long)st.st_dev ||
		    inode != (unsigned long long)st.st_ino)
			return -1;
		kill(pid, SIGKILL);
	}
	return vpn_store_delete(dir, "process.json");
}
