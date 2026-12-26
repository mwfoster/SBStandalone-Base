/* Crash-report archive. Root's crash reports are small NAND-backed files,
 * never core dumps. Copy in bounded buffers and remove a source only after
 * durable byte verification. The archive is private, outside the firmware's
 * nonrecursive /root scan. */
#define _POSIX_C_SOURCE 200809L
#include "crash_archive.h"
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <errno.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/**
 * @brief Checks that a file name is an acceptable crash report name.
 *
 * Used both for source reports in /root and for archived copies.
 *
 * @param name File name (not a path); may be NULL.
 * @return 1 when name is 10 to 180 bytes, starts with "crashlog.", has no
 *         ".." and otherwise contains only alphanumerics, "_", "-" and ".";
 *         0 otherwise.
 */
int sb_crash_archive_name(const char *name)
{
	size_t n = name ? strlen(name) : 0;
	if (n < 10 || n > 180 || strncmp(name, "crashlog.", 9) ||
	    strstr(name, ".."))
		return 0;
	for (size_t i = 9; i < n; i++)
		if (!isalnum((unsigned char)name[i]) && name[i] != '_' &&
		    name[i] != '-' && name[i] != '.')
			return 0;
	return 1;
}

/**
 * @brief Opens (optionally creating) a private directory by absolute path.
 *
 * The path is walked from "/" one component at a time with O_NOFOLLOW, so
 * no symlink is followed; "." and ".." components are rejected. Missing
 * components are created with mode 0700 and their parent fsynced when
 * create is set. The final directory must be owned by the effective user;
 * a mode other than 0700 is fixed with fchmod() only when create is set.
 *
 * @param path Absolute directory path, shorter than 512 bytes.
 * @param create Non-zero to create missing components and repair the mode.
 * @return Close-on-exec directory descriptor owned by the caller, or -1
 *         with errno set (EINVAL for a bad path, EPERM for wrong owner,
 *         type or mode).
 */
static int private_directory(const char *path, int create)
{
	char copy[512];
	struct stat st;
	if (!path || path[0] != '/' || strlen(path) >= sizeof copy) {
		errno = EINVAL;
		return -1;
	}
	strcpy(copy, path);
	int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	char *save = NULL, *part = strtok_r(copy, "/", &save);
	if (!part) {
		close(fd);
		errno = EINVAL;
		return -1;
	}
	while (part) {
		if (!strcmp(part, ".") || !strcmp(part, "..")) {
			close(fd);
			errno = EINVAL;
			return -1;
		}
		int next =
			openat(fd,
			       part,
			       O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (next < 0 && errno == ENOENT && create) {
			if (!mkdirat(fd, part, 0700)) {
				if (fsync(fd)) {
					close(fd);
					return -1;
				}
			} else if (errno != EEXIST) {
				close(fd);
				return -1;
			}
			next = openat(fd,
				      part,
				      O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
					      O_CLOEXEC);
		}
		close(fd);
		if (next < 0)
			return -1;
		fd = next;
		part = strtok_r(NULL, "/", &save);
	}
	if (fstat(fd, &st) || st.st_uid != geteuid() || !S_ISDIR(st.st_mode))
		goto fail;
	if ((st.st_mode & 0777) != 0700) {
		if (!create || fchmod(fd, 0700))
			goto fail;
	}
	return fd;
fail:
	close(fd);
	errno = EPERM;
	return -1;
}

/* Retention (SB-029): a reboot loop must not fill flash. The production
 * fallback shares UBIFS with settings and /etc, so it is bounded tighter. */
#define ARCHIVE_MAX_FILES 20
#define ARCHIVE_PRODUCTION_BYTES (2 * 1024 * 1024)
#define ARCHIVE_SBDATA_BYTES (8 * 1024 * 1024)
/* No single report may exceed what its location may hold in total; larger
 * reports stay in /root rather than break the cap. */
#define REPORT_PRODUCTION_BYTES (1024 * 1024)
static int archive_on_production;

/**
 * @brief Opens the crash archive directory.
 *
 * $SB_CRASH_ARCHIVE_DIR overrides the location. Otherwise the archive is
 * /mnt/sbdata/crashlogs when the sbdata UBI volume is mounted (per
 * /proc/mounts), else /etc/standalonebase-crashlogs on the production
 * filesystem. Sets archive_on_production, which selects the tighter size
 * limits used by copy_report() and prune_archive().
 *
 * @param create Non-zero to create the directory if it is missing.
 * @return Directory descriptor owned by the caller, or -1 with errno set.
 */
int sb_crash_archive_open(int create)
{
	const char *override = getenv("SB_CRASH_ARCHIVE_DIR");
	archive_on_production = 0;
	if (override && *override)
		return private_directory(override, create);
	FILE *mounts = fopen("/proc/mounts", "r");
	char device[256], path[256], kind[64], rest[512];
	int extended = 0;
	while (mounts && fscanf(mounts,
				"%255s %255s %63s %511[^\n]\n",
				device,
				path,
				kind,
				rest) == 4)
		if (!strcmp(path, "/mnt/sbdata") &&
		    (!strcmp(device, "ubi0:sbdata") ||
		     !strcmp(device, "/dev/ubi0_5")) &&
		    (!strcmp(kind, "ubifs") || !strcmp(kind, "sbubifs")))
			extended = 1;
	if (mounts)
		fclose(mounts);
	archive_on_production = !extended;
	return private_directory(extended ? "/mnt/sbdata/crashlogs"
					  : "/etc/standalonebase-crashlogs",
				 create);
}

/**
 * @brief Checks that two stat results describe the same unchanged file.
 *
 * @param a First stat result.
 * @param b Second stat result.
 * @return 1 when device, inode, size and nanosecond mtime all match,
 *         else 0.
 */
static int same_source(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
	       a->st_size == b->st_size &&
	       a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
	       a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
}

/**
 * @brief Moves one crash report into the archive with verification.
 *
 * The report must be a regular, singly linked file owned by the effective
 * user and no larger than the per-location limit (larger reports stay in
 * the source rather than break the cap). It is copied to a ".pending-"
 * temporary, fsynced, re-read and compared byte for byte, checked to be
 * unchanged at the source, given the source timestamps, renamed to
 * "<name>.<time>-<pid>-<sequence>.txt" and only then unlinked from the
 * source. A failed unlink leaves a complete archive copy and the original
 * report. The temporary is removed on failure.
 *
 * @param source Descriptor of the source directory.
 * @param archive Descriptor of the archive directory.
 * @param name File name of the report in source.
 * @param sequence Per-run counter that keeps archive names unique.
 * @return 1 when archived and removed, 0 when skipped (missing, not a
 *         regular file, wrong owner or hard-linked), -1 on failure with
 *         errno set where available (EFBIG for an oversized report).
 */
static int
copy_report(int source, int archive, const char *name, unsigned sequence)
{
	int input = -1, output = -1, ok = 0;
	struct stat before, after, current;
	char temporary[96], destination[256];
	unsigned char a[16384], b[16384];
	time_t now = time(NULL);
	input = openat(
		source, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (input < 0)
		return 0;
	if (fstat(input, &before) || !S_ISREG(before.st_mode) ||
	    before.st_uid != geteuid() || before.st_nlink != 1) {
		close(input);
		return 0;
	}
	if (before.st_size < 0 ||
	    before.st_size > (archive_on_production ? REPORT_PRODUCTION_BYTES
						    : ARCHIVE_SBDATA_BYTES)) {
		close(input);
		errno = EFBIG;
		return -1;
	}
	snprintf(temporary,
		 sizeof temporary,
		 ".pending-%lld-%ld-%u",
		 (long long)now,
		 (long)getpid(),
		 sequence);
	snprintf(destination,
		 sizeof destination,
		 "%s.%lld-%ld-%u.txt",
		 name,
		 (long long)now,
		 (long)getpid(),
		 sequence);
	if (!sb_crash_archive_name(destination)) {
		close(input);
		errno = EINVAL;
		return -1;
	}
	if (!fstatat(archive, destination, &current, AT_SYMLINK_NOFOLLOW) ||
	    errno != ENOENT) {
		close(input);
		return -1;
	}
	output = openat(archive,
			temporary,
			O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
			0600);
	if (output < 0) {
		close(input);
		return -1;
	}
	for (;;) {
		ssize_t n = read(input, a, sizeof a);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			goto done;
		if (!n)
			break;
		ssize_t offset = 0;
		while (offset < n) {
			ssize_t w =
				write(output, a + offset, (size_t)(n - offset));
			if (w < 0 && errno == EINTR)
				continue;
			if (w <= 0)
				goto done;
			offset += w;
		}
	}
	if (fsync(output) || fstat(input, &after) ||
	    !same_source(&before, &after) || lseek(input, 0, SEEK_SET) < 0 ||
	    lseek(output, 0, SEEK_SET) < 0)
		goto done;
	for (off_t offset = 0; offset < before.st_size;) {
		size_t count = (size_t)(before.st_size - offset);
		if (count > sizeof a)
			count = sizeof a;
		ssize_t n = pread(input, a, count, offset),
			m = pread(output, b, count, offset);
		if (n != (ssize_t)count || m != n || memcmp(a, b, count))
			goto done;
		offset += n;
	}
	if (fstat(input, &after) || !same_source(&before, &after) ||
	    fstatat(source, name, &current, AT_SYMLINK_NOFOLLOW) ||
	    !same_source(&before, &current))
		goto done;
	struct timespec times[2] = {before.st_atim, before.st_mtim};
	if (futimens(output, times) || fsync(output))
		goto done;
	if (renameat(archive, temporary, archive, destination) ||
	    fsync(archive))
		goto done;
	/* Failure to unlink leaves a complete archive and the original report.
	 */
	if (unlinkat(source, name, 0) || fsync(source))
		goto done;
	ok = 1;
done:
	close(input);
	close(output);
	if (!ok)
		unlinkat(archive, temporary, 0);
	return ok ? 1 : -1;
}

/**
 * @brief Deletes the oldest archived reports until retention limits hold.
 *
 * Retention (SB-029): a reboot loop must not fill flash. At most
 * ARCHIVE_MAX_FILES reports are kept, and their total size is bounded by
 * ARCHIVE_PRODUCTION_BYTES on the production fallback (which shares UBIFS
 * with settings and /etc) or ARCHIVE_SBDATA_BYTES on sbdata. Every
 * archived "crashlog.*.txt" is considered, so archives from older releases
 * that exceed the limits are pruned completely. Oldest means lowest mtime,
 * then lowest name. Errors stop pruning silently.
 *
 * @param archive Descriptor of the archive directory; not closed.
 */
static void prune_archive(int archive)
{
	/* Every archived report is considered: existing archives larger than
	 * the limits (from older releases) are pruned completely. Names are at
	 * most 180 bytes (sb_crash_archive_name). */
	struct item {
		char name[184];
		time_t mtime;
		off_t size;
	} *items = NULL, *grown;

	size_t count = 0, capacity = 0;
	off_t total = 0, limit = archive_on_production
					 ? ARCHIVE_PRODUCTION_BYTES
					 : ARCHIVE_SBDATA_BYTES;
	int fd = dup(archive);
	DIR *dir = fd >= 0 ? fdopendir(fd) : NULL;
	struct dirent *entry;
	struct stat st;
	if (!dir) {
		if (fd >= 0)
			close(fd);
		return;
	}
	while ((entry = readdir(dir))) {
		size_t n = strlen(entry->d_name);
		if (!sb_crash_archive_name(entry->d_name) || n < 4 ||
		    strcmp(entry->d_name + n - 4, ".txt") ||
		    n >= sizeof items[0].name)
			continue;
		if (fstatat(archive, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) ||
		    !S_ISREG(st.st_mode))
			continue;
		if (count == capacity) {
			capacity = capacity ? capacity * 2 : 64;
			if (!(grown = realloc(items,
					      capacity * sizeof *items))) {
				free(items);
				closedir(dir);
				return;
			}
			items = grown;
		}
		strcpy(items[count].name, entry->d_name);
		items[count].mtime = st.st_mtime;
		items[count].size = st.st_size;
		total += st.st_size;
		count++;
	}
	closedir(dir);
	while (count > ARCHIVE_MAX_FILES || (count > 0 && total > limit)) {
		size_t oldest = 0;
		for (size_t i = 1; i < count; i++)
			if (items[i].mtime < items[oldest].mtime ||
			    (items[i].mtime == items[oldest].mtime &&
			     strcmp(items[i].name, items[oldest].name) < 0))
				oldest = i;
		if (unlinkat(archive, items[oldest].name, 0))
			break;
		total -= items[oldest].size;
		items[oldest] = items[--count];
	}
	free(items);
	fsync(archive);
}

/**
 * @brief Archives all crash reports from the source directory.
 *
 * The source is $SB_CRASH_SOURCE_DIR or /root. The archive is created only
 * when a report is found; without reports an existing archive is still
 * pruned so archives from older releases are brought within the limits.
 * Prints a JSON summary {"archived":N,"failed":N,"skipped":N} to stdout.
 *
 * @return 0 when no report failed, 1 when the source cannot be opened, the
 *         archive cannot be opened or equals the source, or any copy
 *         failed.
 */
int sb_crash_archive_run(void)
{
	const char *source_path = getenv("SB_CRASH_SOURCE_DIR");
	if (!source_path || !*source_path)
		source_path = "/root";
	int source = open(source_path,
			  O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (source < 0) {
		perror("crash archive source");
		return 1;
	}
	DIR *entries = fdopendir(source);
	if (!entries) {
		close(source);
		return 1;
	}
	int archive = -1, archived = 0, failed = 0, skipped = 0;
	unsigned sequence = 0;
	struct dirent *entry;
	while ((entry = readdir(entries))) {
		if (!sb_crash_archive_name(entry->d_name))
			continue;
		if (archive < 0) {
			archive = sb_crash_archive_open(1);
			if (archive < 0) {
				perror("crash archive destination");
				failed++;
				break;
			}
			struct stat a, b;
			if (fstat(source, &a) || fstat(archive, &b) ||
			    (a.st_dev == b.st_dev && a.st_ino == b.st_ino)) {
				fputs("crash archive source and destination "
				      "must differ\n",
				      stderr);
				failed++;
				close(archive);
				archive = -1;
				break;
			}
		}
		int result =
			copy_report(source, archive, entry->d_name, ++sequence);
		if (result > 0)
			archived++;
		else if (result < 0)
			failed++;
		else
			skipped++;
	}
	/* Prune even without new reports so archives from older releases are
	 * brought within the limits; never create the directory just for that.
	 */
	if (archive < 0 && !failed)
		archive = sb_crash_archive_open(0);
	if (archive >= 0) {
		/* Never prune the source directory (a misconfigured archive
		 * path). */
		struct stat a, b;
		if (!fstat(source, &a) && !fstat(archive, &b) &&
		    (a.st_dev != b.st_dev || a.st_ino != b.st_ino))
			prune_archive(archive);
		close(archive);
	}
	closedir(entries);
	printf("{\"archived\":%d,\"failed\":%d,\"skipped\":%d}\n",
	       archived,
	       failed,
	       skipped);
	return failed ? 1 : 0;
}
