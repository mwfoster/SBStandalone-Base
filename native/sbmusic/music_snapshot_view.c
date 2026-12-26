/*
 * Snapshot-backed refresh provider for the music library worker: restores a
 * verified snapshot generation from the configured volume into an inactive
 * private-RAM database file.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "music_snapshot_view.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/**
 * @brief Returns the monotonic clock in milliseconds.
 *
 * @return Milliseconds since an arbitrary fixed point (CLOCK_MONOTONIC).
 */
static uint64_t view_clock(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/**
 * @brief Refreshes the library from the volume's snapshot store when a newer
 *        or different generation is available (sb_ml_refresh_fn).
 *
 * Runs on the database worker. It first settles the previous candidate: if
 * the worker adopted it (it is now @p active) the view records its sequence
 * and generation, otherwise the generation is marked corrupt for 60 s. It
 * then re-reads the mount table, checks that the mount still has the
 * configured source identity, revalidates the root (and relative child),
 * opens the snapshot directory read-only and compares the header hint with
 * the adopted state. A newer generation is restored into whichever of
 * <work>/library.db and <work>/library.next is not active. The active file
 * is never written. Any failure other than BUSY, LIMIT or CANCELLED marks
 * the view offline, which forces a new media generation on the next success.
 *
 * @param context The sb_music_snapshot_view; updated in place.
 * @param active Path of the database file the worker currently uses; must be
 *               one of the two work files.
 * @param out Zeroed, then receives the media identity and, when a new
 *            candidate was restored, its path and changed=1.
 * @return SB_ML_OK when current or a candidate was restored; SB_ML_INVALID
 *         for bad arguments or an unknown active path; SB_ML_OFFLINE when
 *         the volume is missing, changed or invalid; SB_ML_BUSY when the
 *         snapshot directory is locked; SB_ML_CORRUPT for an unusable or
 *         recently rejected generation; SB_ML_LIMIT on memory, space or
 *         path-length limits; SB_ML_IO when the candidate cannot be created.
 */
sb_ml_status
sb_music_snapshot_refresh(void *context, const char *active, sb_ml_refresh *out)
{
	sb_music_snapshot_view *v = context;
	if (!v || !out || !active)
		return SB_ML_INVALID;
	memset(out, 0, sizeof *out);
	if (v->pending_path[0]) {
		if (!strcmp(active, v->pending_path)) {
			v->sequence = v->pending_sequence;
			v->generation = v->pending_generation;
			v->offline = 0;
		} else {
			if (v->corrupt_hint != v->pending_sequence)
				fputs("music store: database validation "
				      "rejected snapshot; previous catalogue "
				      "retained\n",
				      stderr);
			v->corrupt_hint = v->pending_sequence;
			v->retry_after = view_clock() + 60000;
			v->offline = 1;
		}
		v->pending_path[0] = 0;
	}
	sb_storage_mount_reader reader =
		v->mounts ? v->mounts : sb_storage_read_mounts;
	sb_storage_mounts *mounts = calloc(1, sizeof *mounts);
	sb_storage_root root = {.fd = -1};
	sb_music_snapshot snapshot = {.directory = -1};
	int fd = -1;
	sb_ml_status status = SB_ML_OFFLINE;
	char candidate[256] = {0};
	if (!mounts)
		return SB_ML_LIMIT;
	sb_storage_mount mount = {0};
	if (reader(v->mount_context, mounts) != SB_STORAGE_OK)
		goto done;
	for (unsigned i = 0; i < mounts->count; i++)
		if (!strcmp(mounts->rows[i].path, v->initial_root.mount.path))
			mount = mounts->rows[i];
	if (!mount.mount_id)
		goto done;
	sb_storage_evidence evidence;
	sb_music_source_id source;
	sb_storage_status identity =
		v->identity
			? v->identity(v->identity_context, &mount, &evidence)
			: sb_storage_identity_linux(&mount, &evidence);
	if (identity != SB_STORAGE_OK ||
	    !sb_music_snapshot_source(&evidence, &source) ||
	    !sb_music_source_equal(&source, &v->initial_root.media.source))
		goto done;
	uint64_t generation = mount.mount_id;
	if (generation < v->generation)
		generation = v->generation;
	if (v->offline && generation <= v->generation) {
		if (generation >= INT64_MAX - 1) {
			status = SB_ML_LIMIT;
			goto done;
		}
		generation++;
	}
	sb_music_media media = {source, generation, 1};
	const char *parent = !strcmp(mount.fs, "tmpfs") ? "/dev" : "/media";
	if (sb_storage_validate(
		    parent, &mount, &media, reader, v->mount_context, &root) !=
	    SB_STORAGE_OK)
		goto done;
	if (v->initial_root.relative[0]) {
		sb_storage_root child = {.fd = -1};
		if (sb_storage_root_child(&root,
					  &media,
					  v->initial_root.relative,
					  reader,
					  v->mount_context,
					  &child) != SB_STORAGE_OK)
			goto done;
		sb_storage_root_close(&root);
		root = child;
	}
	if (sb_storage_root_noatime(&root) != SB_STORAGE_OK)
		goto done;
	errno = 0;
	if (!sb_music_snapshot_open(&snapshot,
				    &root,
				    v->directory,
				    0,
				    v->maximum_bytes,
				    reader,
				    v->mount_context)) {
		if (errno == EWOULDBLOCK || errno == EAGAIN)
			status = SB_ML_BUSY;
		goto done;
	}
	uint64_t hint = sb_music_snapshot_hint(&snapshot);
	if (!hint) {
		status = SB_ML_CORRUPT;
		goto done;
	}
	uint64_t milliseconds = view_clock();
	if (hint == v->corrupt_hint && milliseconds < v->retry_after) {
		status = SB_ML_CORRUPT;
		goto done;
	}
	out->media = media;
	if (hint == v->sequence && generation == v->generation && !v->offline) {
		status = SB_ML_OK;
		goto done;
	}
	char first[256], second[256];
	if (snprintf(first, sizeof first, "%s/library.db", v->work) >=
		    (int)sizeof first ||
	    snprintf(second, sizeof second, "%s/library.next", v->work) >=
		    (int)sizeof second) {
		status = SB_ML_LIMIT;
		goto done;
	}
	if (strcmp(active, first) && strcmp(active, second)) {
		status = SB_ML_INVALID;
		goto done;
	}
	snprintf(candidate,
		 sizeof candidate,
		 "%s",
		 !strcmp(active, first) ? second : first);
	if (unlink(candidate) && errno != ENOENT) {
		status = SB_ML_IO;
		goto done;
	}
	fd = open(candidate,
		  O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
		  0600);
	if (fd < 0) {
		status = SB_ML_IO;
		goto done;
	}
	snapshot.quiet = 1;
	errno = 0;
	if (sb_music_snapshot_load(&snapshot, fd) != 1 || snapshot.damaged) {
		if (errno == ENOSPC || errno == EDQUOT || errno == ENOMEM) {
			status = SB_ML_LIMIT;
			goto done;
		}
		if (v->corrupt_hint != hint)
			fputs("music store: corrupt generation retained; "
			      "explicit recovery required\n",
			      stderr);
		v->corrupt_hint = hint;
		v->retry_after = milliseconds + 60000;
		status = SB_ML_CORRUPT;
		goto done;
	}
	v->corrupt_hint = v->retry_after = 0;
	snprintf(out->path, sizeof out->path, "%s", candidate);
	out->changed = 1;
	snprintf(v->pending_path, sizeof v->pending_path, "%s", candidate);
	v->pending_sequence = snapshot.sequence;
	v->pending_generation = generation;
	status = SB_ML_OK;
done:
	if (fd >= 0)
		close(fd);
	sb_music_snapshot_close(&snapshot);
	sb_storage_root_close(&root);
	free(mounts);
	if (status != SB_ML_OK && status != SB_ML_BUSY &&
	    status != SB_ML_LIMIT && status != SB_ML_CANCELLED)
		v->offline = 1;
	return status;
}
