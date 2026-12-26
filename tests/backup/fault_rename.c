/* Host-only fault injection: fail a late restore commit, not its rollback. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief Wraps rename(2) to fail the restore commit of StandaloneRadio.lua
 * once.
 *
 * When SB_BACKUP_TEST_RENAME_FAILURE is set, the first rename from a
 * ".restore-new" path onto a StandaloneRadio.lua path fails with EIO. Later
 * calls, including the rollback renames, go to the real rename found with
 * dlsym(RTLD_NEXT).
 *
 * @param source Path being renamed.
 * @param destination Target path.
 * @return 0 on success; -1 with errno set (EIO for the injected failure).
 */
int rename(const char *source, const char *destination)
{
	static int failed;
	int (*original)(const char *, const char *) =
		dlsym(RTLD_NEXT, "rename");
	if (getenv("SB_BACKUP_TEST_RENAME_FAILURE") && !failed &&
	    strstr(source, ".restore-new") &&
	    strstr(destination, "StandaloneRadio.lua")) {
		failed = 1;
		errno = EIO;
		return -1;
	}
	return original(source, destination);
}
