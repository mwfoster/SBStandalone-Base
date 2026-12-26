/* Remembered-browser session persistence; included by auth.c. */
/* Only hashes of explicitly remembered browser credentials reach disk. */
static int remembered_store_present;
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

/**
 * @brief Opens the directory that holds the remembered-browser store.
 *
 * Uses $SBWEBSERVER_CONFIG_DIR or /mnt/storage/sbwebserver. The configured
 * path is trusted launcher input and may be the firmware's managed
 * /mnt/storage/standalonebase -> /etc alias, so it is resolved once with
 * realpath() and the real directory is then opened with O_NOFOLLOW and
 * validated. Credential files below it still never follow symlinks.
 *
 * @param create Nonzero to create the directory (mode 0700) if missing.
 * @return Directory descriptor owned by the caller, or -1 when it cannot be
 *         created, resolved or opened, or is not owned by the effective user
 *         or is group/world writable.
 */
static int session_directory(int create)
{
	const char *dir = getenv("SBWEBSERVER_CONFIG_DIR");
	if (!dir || !*dir)
		dir = "/mnt/storage/sbwebserver";
	if (create && mkdir(dir, 0700) && errno != EEXIST)
		return -1;
	/* The configured directory is trusted launcher input and can be the
	 * firmware's managed /mnt/storage/standalonebase -> /etc alias. Resolve
	 * it once, then validate/pin the real directory. Credential files below
	 * it still never follow symlinks. */
	char resolved[PATH_MAX];
	if (!realpath(dir, resolved))
		return -1;
	int fd =
		open(resolved, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	struct stat st;
	if (fd >= 0 &&
	    (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 0022))) {
		close(fd);
		fd = -1;
	}
	return fd;
}

/**
 * @brief Atomically writes the hashes of remembered sessions to disk.
 *
 * Writes "SBREMEMBER1" plus one hex hash per line to a random temporary
 * file, fsyncs it, renames it to remembered-browsers.conf and fsyncs the
 * directory. The temporary file is removed on failure.
 *
 * @return 1 on success, 0 on any failure.
 */
static int save_sessions(void)
{
	int dir = session_directory(1);
	if (dir < 0)
		return 0;
	unsigned char random[8];
	char temporary[64];
	if (secure_random(random, sizeof random)) {
		close(dir);
		return 0;
	}
	snprintf(temporary,
		 sizeof temporary,
		 ".remembered-%02x%02x%02x%02x%02x%02x%02x%02x.tmp",
		 random[0],
		 random[1],
		 random[2],
		 random[3],
		 random[4],
		 random[5],
		 random[6],
		 random[7]);
	int fd = openat(dir,
			temporary,
			O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
			0600);
	if (fd < 0) {
		close(dir);
		return 0;
	}
	char data[16 + SESSION_MAX * 65];
	size_t used = 0;
	memcpy(data, "SBREMEMBER1\n", 12);
	used = 12;
	for (int i = 0; i < SESSION_MAX; i++)
		if (A.sessions[i].remembered) {
			for (int j = 0; j < 32; j++) {
				snprintf(data + used,
					 3,
					 "%02x",
					 A.sessions[i].hash[j]);
				used += 2;
			}
			data[used++] = '\n';
		}
	int ok = 1;
	size_t at = 0;
	while (at < used) {
		ssize_t n = write(fd, data + at, used - at);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			ok = 0;
			break;
		}
		at += (size_t)n;
	}
	if (ok)
		ok = !fsync(fd);
	if (close(fd))
		ok = 0;
	if (ok)
		ok = !renameat(dir, temporary, dir, "remembered-browsers.conf");
	if (ok) {
		remembered_store_present = 1;
		ok = !fsync(dir);
	}
	if (!ok)
		unlinkat(dir, temporary, 0);
	close(dir);
	memset(data, 0, sizeof data);
	return ok;
}

/**
 * @brief Loads remembered session hashes from remembered-browsers.conf.
 *
 * Sets remembered_store_present when the file exists even if it is later
 * rejected. The file must be a regular, single-link file owned by the
 * effective user with no group/other permissions and a valid format;
 * otherwise nothing is loaded. Loaded sessions get serials 1..count.
 */
static void load_sessions(void)
{
	remembered_store_present = 0;
	int dir = session_directory(0);
	if (dir < 0)
		return;
	struct stat entry;
	if (!fstatat(dir,
		     "remembered-browsers.conf",
		     &entry,
		     AT_SYMLINK_NOFOLLOW))
		remembered_store_present = 1;
	int fd = openat(dir,
			"remembered-browsers.conf",
			O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	close(dir);
	if (fd < 0)
		return;
	struct stat st;
	char data[16 + SESSION_MAX * 65];
	size_t got = 0;
	int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) &&
		 st.st_uid == geteuid() && !(st.st_mode & 0077) &&
		 st.st_nlink == 1 && st.st_size >= 12 &&
		 st.st_size <= 12 + SESSION_MAX * 65;
	while (ok && got < (size_t)st.st_size) {
		ssize_t n = read(fd, data + got, (size_t)st.st_size - got);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			ok = 0;
			break;
		}
		got += (size_t)n;
	}
	close(fd);
	if (!ok || got < 12 || memcmp(data, "SBREMEMBER1\n", 12) ||
	    (got - 12) % 65) {
		memset(data, 0, sizeof data);
		return;
	}
	Session loaded[SESSION_MAX] = {0};
	unsigned count = (unsigned)(got - 12) / 65;
	for (unsigned i = 0; i < count && ok; i++) {
		const char *line = data + 12 + i * 65;
		if (line[64] != '\n') {
			ok = 0;
			break;
		}
		for (int j = 0; j < 32; j++) {
			int a = hexval(line[2 * j]),
			    b = hexval(line[2 * j + 1]);
			if (a < 0 || b < 0) {
				ok = 0;
				break;
			}
			loaded[i].hash[j] = (unsigned char)(a * 16 + b);
		}
		loaded[i].remembered = 1;
		loaded[i].serial = i + 1;
	}
	if (ok) {
		memcpy(A.sessions, loaded, sizeof loaded);
		A.serial = count;
	}
	memset(loaded, 0, sizeof loaded);
	memset(data, 0, sizeof data);
}
#else
/**
 * @brief Stub for platforms without session persistence.
 *
 * @return Always 0 (not saved).
 */
static int save_sessions(void)
{
	return 0;
}

/**
 * @brief Stub for platforms without session persistence; does nothing.
 */
static void load_sessions(void)
{
}
#endif
