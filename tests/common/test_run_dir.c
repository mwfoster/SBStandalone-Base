/* Validate the shared runtime-directory resolution (SB_RUN_DIR override). */
#include "../../native/common/run_dir.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief Verifies sb_run_dir() defaults and the SB_RUN_DIR override.
 *
 * Checks that an unset or empty SB_RUN_DIR yields /tmp/standalonebase and that
 * a non-empty value (such as /dev/shm/standalonebase) is returned verbatim.
 *
 * @return 0 when every assertion holds; aborts otherwise.
 */
int main(void)
{
	unsetenv("SB_RUN_DIR");
	assert(!strcmp(sb_run_dir(), "/tmp/standalonebase"));
	setenv("SB_RUN_DIR", "", 1);
	assert(!strcmp(sb_run_dir(), "/tmp/standalonebase"));
	setenv("SB_RUN_DIR", "/dev/shm/standalonebase", 1);
	assert(!strcmp(sb_run_dir(), "/dev/shm/standalonebase"));
	setenv("SB_RUN_DIR", "/tmp/custom-run", 1);
	assert(!strcmp(sb_run_dir(), "/tmp/custom-run"));
	puts("run dir resolution passed");
	return 0;
}
