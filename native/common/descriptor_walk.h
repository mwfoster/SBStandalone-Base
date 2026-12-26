/* Descriptor-relative path walk that refuses symlinks, enforces the expected
 * filesystem and checks the final file type. Header-only. */
#ifndef SB_DESCRIPTOR_WALK_H
#define SB_DESCRIPTOR_WALK_H
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>

/**
 * @brief Opens a relative path one component at a time below a directory fd.
 *
 * This is the WP6a descriptor walk, shared with the internal-file
 * maintenance installer. Every component is opened with O_NOFOLLOW and
 * O_NONBLOCK (and O_NOATIME when requested), intermediate components must
 * be directories, and each opened descriptor is set close-on-exec. The
 * caller must already have validated canonical relative syntax (no "..",
 * no empty or absolute components). fd is consumed on every path, including
 * failures.
 *
 * @param fd Directory descriptor to start from; always closed.
 * @param relative Relative path to open; NULL or 1024 bytes or more fails
 *                 with ENAMETOOLONG.
 * @param directory Non-zero if the final component must be a directory,
 *                  zero if it must be a regular file.
 * @param expected Device number every component must live on when enforce
 *                 is set.
 * @param enforce Non-zero to reject components on a device other than
 *                expected.
 * @param noatime Non-zero to open components with O_NOATIME.
 * @return Descriptor of the final component, owned by the caller, or -1
 *         with errno set (EPERM for a type, device or fcntl failure).
 */
static inline int sb_descriptor_walk(int fd,
				     const char *relative,
				     int directory,
				     dev_t expected,
				     int enforce,
				     int noatime)
{
	char path[1024];
	if (!relative || strlen(relative) >= sizeof path) {
		close(fd);
		errno = ENAMETOOLONG;
		return -1;
	}
	snprintf(path, sizeof path, "%s", relative);
	char *save = NULL, *p = strtok_r(path, "/", &save);
	while (p) {
		char *next = strtok_r(NULL, "/", &save);
		int flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK |
			    (noatime ? O_NOATIME : 0);
		if (next || directory)
			flags |= O_DIRECTORY;
		int child = openat(fd, p, flags);
		int error = errno;
		close(fd);
		errno = error;
		if (child < 0)
			return -1;
		struct stat st;
		if (fcntl(child, F_SETFD, FD_CLOEXEC) < 0 ||
		    fstat(child, &st) || (enforce && st.st_dev != expected) ||
		    (!next && !directory && !S_ISREG(st.st_mode))) {
			close(child);
			errno = EPERM;
			return -1;
		}
		fd = child;
		p = next;
	}
	return fd;
}
#endif
