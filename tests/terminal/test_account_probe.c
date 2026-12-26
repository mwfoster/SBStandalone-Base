/* Test executable only, never packaged. Credentials enter inherited IPC only;
 * output contains result/identity/reason metadata, never credentials or hashes.
 */
#include "account.h"
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>

/**
 * @brief Authenticates via inherited fd 3 inside a chrooted synthetic fixture.
 *
 * Refuses to run unless it is root, can chroot into argv[1], and finds the
 * /SB_TERMINAL_SYNTHETIC_ACCOUNT_FIXTURE marker there, so it can never probe
 * a real account database. It prints a single JSON line with the result,
 * reason, stage, errno and the authenticated uid/gid.
 *
 * @param argc Argument count; must be 2.
 * @param argv argv[1] is the fixture root directory to chroot into.
 * @return 0 after printing the result; 77 when the preconditions are not met;
 *         78 when the fixture marker file is missing.
 */
int main(int argc, char **argv)
{
	if (argc != 2 || getuid() != 0 || chroot(argv[1]) || chdir("/"))
		return 77;
	int marker = open("/SB_TERMINAL_SYNTHETIC_ACCOUNT_FIXTURE", O_RDONLY);
	if (marker < 0)
		return 78;
	close(marker);
	sbt_account account;
	sbt_failure failure = {SBT_E_UNKNOWN, 0};
	int ok = sbt_authenticate(3, &account, &failure);
	printf("{\"ok\":%s,\"reason\":\"%s\",\"stage\":\"%s\",\"errno\":%u,"
	       "\"uid\":%lu,\"gid\":%lu}\n",
	       ok ? "true" : "false",
	       ok ? "OK" : sbt_reason_name(failure.reason),
	       ok ? "authenticated" : sbt_reason_stage(failure.reason),
	       failure.error,
	       ok ? (unsigned long)account.uid : 0,
	       ok ? (unsigned long)account.gid : 0);
	return 0;
}
