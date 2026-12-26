/* Rendezvous pairing path shim (test-only): redirects the hardcoded
 * production music paths, the mount table and the disk-alias tree into a
 * disposable directory so the production bootstrap runs unprivileged.
 * Controlled by SB_RV_ROOT; without it every call passes through untouched. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <dirent.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

/**
 * @brief Returns the redirection root from SB_RV_ROOT.
 *
 * @return The SB_RV_ROOT value, or NULL when it is unset or empty
 *         (redirection disabled).
 */
static const char *root(void)
{
	const char *r = getenv("SB_RV_ROOT");
	return r && *r ? r : NULL;
}

/**
 * @brief Maps a redirected absolute path into the disposable test tree.
 *
 * /dev/standalone-music-test, /media and /dev/disk paths become
 * <root>/root<path>; /proc/self/mountinfo and /proc/mounts become
 * <root>/mountinfo.
 *
 * @param path Path requested by the code under test; may be NULL.
 * @param out Receives the mapped path.
 * @param cap Size of out in bytes.
 * @return 1 when path was mapped into out; 0 when it should pass through
 *         (redirection disabled, no prefix match, or out too small).
 */
static int redirect(const char *path, char *out, size_t cap)
{
	const char *r = root();
	if (!r || !path || path[0] != '/')
		return 0;
	static const char *prefixes[] = {
		"/dev/standalone-music-test",
		"/media/",
		"/media",
		"/dev/disk",
	};
	for (unsigned i = 0; i < 4; i++) {
		size_t n = strlen(prefixes[i]);
		if (!strncmp(path, prefixes[i], n) &&
		    (path[n] == 0 || path[n] == '/')) {
			if ((size_t)snprintf(out, cap, "%s/root%s", r, path) >=
			    cap)
				return 0;
			return 1;
		}
	}
	if (!strcmp(path, "/proc/self/mountinfo") ||
	    !strcmp(path, "/proc/mounts")) {
		if ((size_t)snprintf(out, cap, "%s/mountinfo", r) >= cap)
			return 0;
		return 1;
	}
	return 0;
}

/**
 * @brief Maps a read-only directory open of "/" to <root>/root.
 *
 * The production descriptor walk starts by opening the filesystem root
 * read-only with O_DIRECTORY; only that exact open is redirected.
 *
 * @param path Path being opened.
 * @param flags open(2) flags of the call.
 * @param out Receives the mapped path.
 * @param cap Size of out in bytes.
 * @return 1 when the open was mapped into out; 0 otherwise.
 */
static int redirect_root(const char *path, int flags, char *out, size_t cap)
{
	/* The descriptor walk opens the filesystem root read-only. */
	if (strcmp(path, "/") || (flags & O_ACCMODE) != O_RDONLY ||
	    !(flags & O_DIRECTORY))
		return 0;
	const char *r = root();
	if (!r)
		return 0;
	if ((size_t)snprintf(out, cap, "%s/root", r) >= cap)
		return 0;
	return 1;
}

/**
 * @brief Forwards an open or openat to libc after applying redirection.
 *
 * Only absolute opens are mapped; relative opens inside a redirected walk
 * already resolve through the redirected parent descriptor.
 *
 * @param path Path to open.
 * @param flags open(2) flags.
 * @param mode Creation mode, used with O_CREAT.
 * @param at Nonzero to call openat() with dirfd, zero to call open().
 * @param dirfd Directory descriptor for openat(); ignored when at is 0.
 * @return The new descriptor, or -1 with errno set.
 */
static int
open_common(const char *path, int flags, mode_t mode, int at, int dirfd)
{
	static int (*real_open)(const char *, int, ...) = NULL;
	static int (*real_openat)(int, const char *, int, ...) = NULL;
	if (!real_open) {
		real_open = dlsym(RTLD_NEXT, "open");
		real_openat = dlsym(RTLD_NEXT, "openat");
	}
	char mapped[512];
	/* Relative opens inside a redirected walk resolve through the already
	 * redirected parent descriptor; absolute paths map explicitly. */
	if (!at && (redirect(path, mapped, sizeof mapped) ||
		    redirect_root(path, flags, mapped, sizeof mapped)))
		path = mapped;
	if (at)
		return real_openat(dirfd, path, flags, mode);
	return real_open(path, flags, mode);
}

/**
 * @brief Interposed open(2) that applies the test path redirection.
 *
 * @param path Path to open.
 * @param flags open(2) flags, optionally followed by a mode_t mode.
 * @return The new descriptor, or -1 with errno set.
 */
int open(const char *path, int flags, ...)
{
	va_list ap;
	va_start(ap, flags);
	mode_t mode = va_arg(ap, mode_t);
	va_end(ap);
	return open_common(path, flags, mode, 0, 0);
}

/**
 * @brief Interposed open64() that applies the test path redirection.
 *
 * @param path Path to open.
 * @param flags open(2) flags, optionally followed by a mode_t mode.
 * @return The new descriptor, or -1 with errno set.
 */
int open64(const char *path, int flags, ...)
{
	va_list ap;
	va_start(ap, flags);
	mode_t mode = va_arg(ap, mode_t);
	va_end(ap);
	return open_common(path, flags, mode, 0, 0);
}

/**
 * @brief Interposed openat(2); absolute paths are redirected like open().
 *
 * @param dirfd Directory descriptor for relative paths.
 * @param path Path to open.
 * @param flags open(2) flags, optionally followed by a mode_t mode.
 * @return The new descriptor, or -1 with errno set.
 */
int openat(int dirfd, const char *path, int flags, ...)
{
	va_list ap;
	va_start(ap, flags);
	mode_t mode = va_arg(ap, mode_t);
	va_end(ap);
	if (path && path[0] == '/')
		return open_common(path, flags, mode, 0, 0);
	return open_common(path, flags, mode, 1, dirfd);
}

/**
 * @brief Interposed openat64(); absolute paths are redirected like open().
 *
 * @param dirfd Directory descriptor for relative paths.
 * @param path Path to open.
 * @param flags open(2) flags, optionally followed by a mode_t mode.
 * @return The new descriptor, or -1 with errno set.
 */
int openat64(int dirfd, const char *path, int flags, ...)
{
	va_list ap;
	va_start(ap, flags);
	mode_t mode = va_arg(ap, mode_t);
	va_end(ap);
	if (path && path[0] == '/')
		return open_common(path, flags, mode, 0, 0);
	return open_common(path, flags, mode, 1, dirfd);
}

/**
 * @brief Forwards stat or lstat to libc after applying redirection.
 *
 * Needed because ownership and permission checks use stat, not open.
 *
 * @param path Path to examine.
 * @param st Receives the file status.
 * @param lstat_call Nonzero to call lstat(), zero to call stat().
 * @return 0 on success, or -1 with errno set.
 */
static int stat_common(const char *path, struct stat *st, int lstat_call)
{
	static int (*real_stat)(const char *, struct stat *) = NULL;
	static int (*real_lstat)(const char *, struct stat *) = NULL;
	if (!real_stat) {
		real_stat = dlsym(RTLD_NEXT, "stat");
		real_lstat = dlsym(RTLD_NEXT, "lstat");
	}
	char mapped[512];
	if (redirect(path, mapped, sizeof mapped))
		path = mapped;
	return lstat_call ? real_lstat(path, st) : real_stat(path, st);
}

/**
 * @brief Interposed stat(2) that applies the test path redirection.
 *
 * @param path Path to examine.
 * @param st Receives the file status.
 * @return 0 on success, or -1 with errno set.
 */
int stat(const char *path, struct stat *st)
{
	return stat_common(path, st, 0);
}

/**
 * @brief Interposed stat64() that applies the test path redirection.
 *
 * @param path Path to examine.
 * @param st Receives the file status (cast to struct stat for libc).
 * @return 0 on success, or -1 with errno set.
 */
int stat64(const char *path, struct stat64 *st)
{
	return stat_common(path, (struct stat *)st, 0);
}

/**
 * @brief Interposed lstat(2) that applies the test path redirection.
 *
 * @param path Path to examine without following a final symlink.
 * @param st Receives the file status.
 * @return 0 on success, or -1 with errno set.
 */
int lstat(const char *path, struct stat *st)
{
	return stat_common(path, st, 1);
}

/**
 * @brief Interposed lstat64() that applies the test path redirection.
 *
 * @param path Path to examine without following a final symlink.
 * @param st Receives the file status (cast to struct stat for libc).
 * @return 0 on success, or -1 with errno set.
 */
int lstat64(const char *path, struct stat64 *st)
{
	return stat_common(path, (struct stat *)st, 1);
}

/**
 * @brief Interposed opendir(3) that applies the test path redirection.
 *
 * glibc opendir() opens the directory internally, bypassing any open or
 * openat interposition, so the directory path itself is mapped here.
 *
 * @param path Directory to open.
 * @return Directory stream, or NULL with errno set.
 */
DIR *opendir(const char *path)
{
	static DIR *(*real_opendir)(const char *) = NULL;
	if (!real_opendir)
		real_opendir = dlsym(RTLD_NEXT, "opendir");
	char mapped[512];
	if (redirect(path, mapped, sizeof mapped))
		path = mapped;
	return real_opendir(path);
}

/**
 * @brief Forwards fopen to libc after applying redirection.
 *
 * glibc stdio may open files without calling the public open(), so paths
 * are mapped here too.
 *
 * @param path File to open.
 * @param mode fopen(3) mode string.
 * @return Stream, or NULL with errno set.
 */
static FILE *fopen_common(const char *path, const char *mode)
{
	static FILE *(*real_fopen)(const char *, const char *) = NULL;
	if (!real_fopen)
		real_fopen = dlsym(RTLD_NEXT, "fopen");
	char mapped[512];
	if (redirect(path, mapped, sizeof mapped))
		path = mapped;
	return real_fopen(path, mode);
}

/**
 * @brief Interposed fopen(3) that applies the test path redirection.
 *
 * @param path File to open.
 * @param mode fopen(3) mode string.
 * @return Stream, or NULL with errno set.
 */
FILE *fopen(const char *path, const char *mode)
{
	return fopen_common(path, mode);
}

/**
 * @brief Interposed fopen64() that applies the test path redirection.
 *
 * @param path File to open.
 * @param mode fopen(3) mode string.
 * @return Stream, or NULL with errno set.
 */
FILE *fopen64(const char *path, const char *mode)
{
	return fopen_common(path, mode);
}
