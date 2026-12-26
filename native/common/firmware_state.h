/* Private, bounded firmware descriptor shared by sbwebserver and sbbase.
 * This is advertisement state only: no install command or flashing authority.
 */
#ifndef SB_FIRMWARE_STATE_H
#define SB_FIRMWARE_STATE_H
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "run_dir.h"

/**
 * @brief Reads the advertised custom firmware descriptor if it is valid.
 *
 * The descriptor file is $SB_FIRMWARE_STATE or <run dir>/firmware.state and
 * holds three lines: expiry in monotonic milliseconds, the download URL and
 * the installed version. It is trusted only when it is a regular file owned
 * by the effective user, not group/world writable, at most 511 bytes, not
 * expired and expiring within 50 s, and when the URL is a loopback
 * http://127.0.0.1: URL under /firmware/ naming custom.baby.bin with no
 * spaces, control characters, quotes or backslashes. The clock selection
 * (CLOCK_MONOTONIC_RAW, then CLOCK_MONOTONIC) matches Mongoose.
 *
 * @param url Receives the NUL-terminated download URL (cleared first; may
 *            hold rejected data when 0 is returned).
 * @param installed Receives the NUL-terminated installed version (cleared
 *                  first; may hold rejected data when 0 is returned).
 * @return 1 when the descriptor is present and trusted, 0 otherwise.
 */
static int sb_firmware_state(char url[256], char installed[64])
{
	const char *path = getenv("SB_FIRMWARE_STATE");
	char fallback[512];
	if (!path) {
		snprintf(fallback,
			 sizeof fallback,
			 "%s/firmware.state",
			 sb_run_dir());
		path = fallback;
	}
	url[0] = installed[0] = 0;
	int flags = O_RDONLY;
#ifdef O_NOFOLLOW
	flags |= O_NOFOLLOW;
#endif
	int fd = open(path, flags);
	if (fd < 0)
		return 0;
	struct stat st;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (st.st_mode & 0022) ||
	    st.st_uid != geteuid() || st.st_size > 511) {
		close(fd);
		return 0;
	}
	FILE *file = fdopen(fd, "r");
	if (!file) {
		close(fd);
		return 0;
	}
	unsigned long long expiry;
	int ok = fscanf(file,
			"%llu\n%255[^\n]\n%63[^\n]",
			&expiry,
			url,
			installed) == 3;
	fclose(file);
	struct timespec ts;
	int clock_ok = -1;
#ifdef CLOCK_MONOTONIC_RAW
	clock_ok = clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
#endif
#ifdef CLOCK_MONOTONIC
	if (clock_ok)
		clock_ok = clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
	if (clock_ok)
		return 0;
	uint64_t now = (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
	if (!ok || expiry <= now || expiry - now > 50000 ||
	    strncmp(url, "http://127.0.0.1:", 17) ||
	    !strstr(url, "/firmware/") || !strstr(url, "/custom.baby.bin"))
		return 0;
	for (const char *p = url; *p; p++)
		if ((unsigned char)*p <= 32 || *p == '"' || *p == '\\')
			return 0;
	return 1;
}
#endif
