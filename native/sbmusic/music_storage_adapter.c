/* Fab4 storage adapter: drives the storage discovery worker from hotplug hints
 * and a bounded schedule, and folds discovered mounts into the storage model.
 * Owned by a single controller thread; all entry points are nonblocking.
 */
#include "music_storage_adapter.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

struct sb_storage_adapter {
	sb_storage_worker *worker;
	sb_storage_model model;
	sb_storage_discovery discovery;
	uint64_t ingress, event, request, deadline, mount_until;
	int dirty, inflight, stopping;
	unsigned blocked[SB_STORAGE_MAX];
};

/**
 * @brief Creates an adapter and starts its discovery worker.
 *
 * Explicit opt-in only: returns NULL without allocating, opening descriptors
 * or starting a thread when storage is disabled or the device is not a Fab4.
 * The first pump submits a discovery request.
 *
 * @param o Worker options; enabled and fab4 must both be nonzero.
 * @param incarnation Nonzero random per-process value for source IDs.
 * @return New adapter owned by the caller (release with
 *         sb_storage_adapter_stop() then sb_storage_adapter_destroy()), or
 *         NULL when disabled, on bad arguments or on allocation/worker failure.
 */
sb_storage_adapter *sb_storage_adapter_start(const sb_storage_worker_options *o,
					     uint64_t incarnation)
{
	if (!o || !o->enabled || !o->fab4 || !incarnation)
		return NULL;
	sb_storage_adapter *a = calloc(1, sizeof *a);
	if (!a)
		return NULL;
	a->worker = sb_storage_worker_start(o);
	if (!a->worker) {
		free(a);
		return NULL;
	}
	sb_storage_init(&a->model, 1, 1, incarnation);
	a->dirty = 1;
	return a;
}

/**
 * @brief Applies a non-insert storage event for one slot of the model.
 *
 * Uses the next adapter event sequence and the slot's current generation, and
 * ignores the result, so events for stale or empty slots are dropped.
 *
 * @param a Adapter whose model is updated.
 * @param slot Slot index; must be below SB_STORAGE_MAX.
 * @param kind Event kind to apply (not SB_STORAGE_INSERT).
 * @param error Error recorded for SB_STORAGE_FAILURE events.
 * @param now Current time in milliseconds, stored on validation.
 */
static void transition(sb_storage_adapter *a,
		       unsigned slot,
		       sb_storage_event_kind kind,
		       sb_storage_status error,
		       uint64_t now)
{
	sb_storage_event e;
	sb_storage_change change;
	memset(&e, 0, sizeof e);
	e.slot = slot;
	e.sequence = ++a->event;
	e.kind = kind;
	e.error = error;
	e.now_ms = now;
	e.expected_generation = a->model.media[slot].media.generation;
	(void)sb_storage_apply(&a->model, &e, &change);
}

/**
 * @brief Tests whether a device basename belongs to a hinted block device.
 *
 * Matches the exact name, or the name followed by a partition number with an
 * optional "p" separator (e.g. "sda1" or "mmcblk0p1" for "sda"/"mmcblk0").
 *
 * @param base Basename of the mounted device node.
 * @param dev Device basename from the hotplug hint.
 * @return 1 when base is dev or one of its partitions, 0 otherwise (including
 *         an empty dev).
 */
static int device_matches(const char *base, const char *dev)
{
	if (!strcmp(base, dev))
		return 1;
	size_t n = strlen(dev);
	if (!n || strncmp(base, dev, n))
		return 0;
	const char *tail = base + n;
	if (*tail == 'p')
		tail++;
	if (!*tail)
		return 0;
	for (; *tail; tail++)
		if (*tail < '0' || *tail > '9')
			return 0;
	return 1;
}

/**
 * @brief Requests a safe eject of a current medium.
 *
 * Revokes admission by moving the slot to QUIESCING and blocks rediscovery of
 * the same mount. It never unmounts or reports safe-to-remove completion.
 * Repeating the request for a slot already quiescing succeeds.
 *
 * @param a Adapter; may be NULL.
 * @param slot Slot index of the medium.
 * @param media Snapshot the caller wants ejected.
 * @return SB_STORAGE_OK when the eject was requested or already in progress;
 *         SB_STORAGE_DISABLED when a is NULL; SB_STORAGE_STALE when stopping,
 *         when media is NULL, or when the slot no longer holds that snapshot.
 */
sb_storage_status sb_storage_adapter_eject(sb_storage_adapter *a,
					   unsigned slot,
					   const sb_music_media *media)
{
	if (!a)
		return SB_STORAGE_DISABLED;
	if (a->stopping || !media || slot >= a->model.count)
		return SB_STORAGE_STALE;
	sb_storage_medium *s = &a->model.media[slot];
	if (!sb_music_source_equal(&s->media.source, &media->source) ||
	    s->media.generation != media->generation)
		return SB_STORAGE_STALE;
	if (s->state == SB_STORAGE_QUIESCING)
		return SB_STORAGE_OK;
	if (!sb_storage_current(&a->model, slot, media))
		return SB_STORAGE_STALE;
	transition(a, slot, SB_STORAGE_EJECT_REQUEST, SB_STORAGE_OK, 0);
	a->blocked[slot] = 1;
	return SB_STORAGE_OK;
}

/**
 * @brief Processes a hotplug notification for a block device.
 *
 * Hints are not authority for mounts or identity; any valid hint (even a
 * stale one) marks the adapter dirty so the next pump rediscovers. A
 * "remove" hint revokes matching slots synchronously and blocks them until
 * the mount changes; an "add" hint unblocks matching slots and starts a
 * 60 second fast-polling window anchored at the next pump.
 *
 * @param a Adapter; may be NULL.
 * @param sequence Hint sequence number, scoped to the ingress connection;
 *                 must increase.
 * @param action One of "add", "remove", "change" or "reconcile".
 * @param dev Device basename (at most 255 bytes, no '/' or '\').
 * @return SB_STORAGE_OK when applied; SB_STORAGE_DISABLED when a is NULL;
 *         SB_STORAGE_STALE when stopping or when sequence is not newer;
 *         SB_STORAGE_INVALID for a zero sequence, NULL or malformed strings or
 *         an unknown action.
 */
sb_storage_status sb_storage_adapter_hint(sb_storage_adapter *a,
					  uint64_t sequence,
					  const char *action,
					  const char *dev)
{
	if (!a)
		return SB_STORAGE_DISABLED;
	if (a->stopping)
		return SB_STORAGE_STALE;
	if (!sequence || !action || !dev || strlen(dev) > 255 ||
	    strchr(dev, '/') || strchr(dev, '\\') ||
	    (strcmp(action, "add") && strcmp(action, "remove") &&
	     strcmp(action, "change") && strcmp(action, "reconcile")))
		return SB_STORAGE_INVALID;
	a->dirty = 1;
	if (sequence <= a->ingress)
		return SB_STORAGE_STALE;
	a->ingress = sequence;
	if (!strcmp(action, "remove"))
		for (unsigned i = 0; i < a->model.count; i++) {
			const char *base =
				strrchr(a->model.media[i].mount.device, '/');
			if (base && device_matches(base + 1, dev)) {
				transition(a,
					   i,
					   SB_STORAGE_REMOVE,
					   SB_STORAGE_OK,
					   0);
				a->blocked[i] = 1;
			}
		}
	if (!strcmp(action, "add")) {
		a->mount_until = UINT64_MAX; /* anchored at next pump */
		for (unsigned i = 0; i < a->model.count; i++) {
			const char *base =
				strrchr(a->model.media[i].mount.device, '/');
			if (base && device_matches(base + 1, dev))
				a->blocked[i] = 0;
		}
	}
	return SB_STORAGE_OK;
}

/**
 * @brief Compares every field of two mount descriptions.
 *
 * @param a First mount; must not be NULL.
 * @param b Second mount; must not be NULL.
 * @return Nonzero when all mount fields are identical, 0 otherwise.
 */
static int equivalent(const sb_storage_mount *a, const sb_storage_mount *b)
{
	return a->mount_id == b->mount_id && a->major == b->major &&
	       a->minor == b->minor && a->read_only == b->read_only &&
	       !strcmp(a->device, b->device) && !strcmp(a->path, b->path) &&
	       !strcmp(a->fs, b->fs) && !strcmp(a->root, b->root);
}

/**
 * @brief Folds the latest discovery result into the storage model.
 *
 * A failed discovery marks every slot as failed. Otherwise each discovered
 * mount is matched to a slot by path: new or changed mounts (or changed
 * evidence) are inserted as a new generation, then marked validated or failed
 * according to the worker's validation result. Slots blocked by a removal or
 * eject stay untouched while their mount is unchanged. Online or mounted slots
 * whose mount disappeared are marked unmounted.
 *
 * @param a Adapter whose discovery result and model are used.
 * @param now Current time in milliseconds.
 */
static void reconcile(sb_storage_adapter *a, uint64_t now)
{
	unsigned seen[SB_STORAGE_MAX] = {0};
	sb_storage_discovery *d = &a->discovery;
	if (d->status != SB_STORAGE_OK) {
		for (unsigned i = 0; i < a->model.count; i++)
			transition(a, i, SB_STORAGE_FAILURE, d->status, now);
		return;
	}
	for (unsigned row = 0; row < d->mounts.count; row++) {
		const sb_storage_mount *m = &d->mounts.rows[row];
		unsigned slot;
		for (slot = 0; slot < a->model.count; slot++)
			if (!seen[slot] &&
			    !strcmp(a->model.media[slot].mount.path, m->path))
				break;
		if (slot == SB_STORAGE_MAX)
			continue;
		seen[slot] = 1;
		sb_storage_medium *s = &a->model.media[slot];
		if (a->blocked[slot] && equivalent(&s->mount, m))
			continue;
		a->blocked[slot] = 0;
		if (slot == a->model.count || !s->media.online ||
		    !equivalent(&s->mount, m) ||
		    strcmp(s->evidence.uuid, d->evidence[row].uuid) ||
		    strcmp(s->evidence.hardware_partition,
			   d->evidence[row].hardware_partition)) {
			sb_storage_event e;
			sb_storage_change change;
			memset(&e, 0, sizeof e);
			e.kind = SB_STORAGE_INSERT;
			e.slot = slot;
			e.sequence = ++a->event;
			e.mount = *m;
			e.evidence = d->evidence[row];
			const char *base = strrchr(m->device, '/');
			base = base ? base + 1 : m->device;
			e.type = !strncmp(base, "mmc", 3)  ? SB_STORAGE_SD
				 : !strncmp(base, "sd", 2) ? SB_STORAGE_USB
							   : SB_STORAGE_UNKNOWN;
			if (sb_storage_apply(&a->model, &e, &change) !=
			    SB_STORAGE_OK)
				continue;
		}
		if (d->validation[row] == SB_STORAGE_OK) {
			sb_storage_event e;
			sb_storage_change change;
			memset(&e, 0, sizeof e);
			e.kind = SB_STORAGE_VALIDATED;
			e.slot = slot;
			e.sequence = ++a->event;
			e.expected_generation = s->media.generation;
			e.mount = *m;
			e.now_ms = now;
			(void)sb_storage_apply(&a->model, &e, &change);
		} else
			transition(a,
				   slot,
				   SB_STORAGE_FAILURE,
				   d->validation[row],
				   now);
	}
	for (unsigned i = 0; i < a->model.count; i++)
		if (!seen[i] && (a->model.media[i].media.online ||
				 a->model.media[i].mounted))
			transition(a,
				   i,
				   SB_STORAGE_UNMOUNT_OBSERVED,
				   SB_STORAGE_OK,
				   now);
}

/**
 * @brief Advances the adapter: collects worker results and schedules discovery.
 *
 * Call when the adapter descriptor is readable or the deadline has passed. A
 * result is discarded if a hint arrived while it was in flight. The next
 * deadline is 1 s while inside the mount window, 30 s while any medium is
 * online, and none otherwise.
 *
 * @param a Adapter; may be NULL.
 * @param now Current time in milliseconds.
 * @return SB_STORAGE_OK on success; SB_STORAGE_DISABLED when a is NULL;
 *         SB_STORAGE_STALE when stopping; otherwise the error returned by
 *         sb_storage_worker_submit().
 */
sb_storage_status sb_storage_adapter_pump(sb_storage_adapter *a, uint64_t now)
{
	if (!a)
		return SB_STORAGE_DISABLED;
	if (a->stopping)
		return SB_STORAGE_STALE;
	if (a->mount_until == UINT64_MAX)
		a->mount_until = now + 60000;
	if (a->inflight && sb_storage_worker_receive(
				   a->worker, &a->discovery) == SB_STORAGE_OK) {
		a->inflight = 0;
		/* A notification during discovery makes that result
		 * inadmissible. In particular, late validation cannot undo
		 * synchronous removal revocation. */
		if (!a->dirty)
			reconcile(a, now);
		int online = 0;
		for (unsigned i = 0; i < a->model.count; i++)
			online |= a->model.media[i].media.online;
		a->deadline = now < a->mount_until ? now + 1000
			      : online		   ? now + 30000
						   : 0;
	}
	if (a->deadline && now >= a->deadline) {
		a->dirty = 1;
		a->deadline = 0;
	}
	if (a->dirty && !a->inflight) {
		sb_storage_status rc =
			sb_storage_worker_submit(a->worker, ++a->request);
		if (rc != SB_STORAGE_OK)
			return rc;
		a->inflight = 1;
		a->dirty = 0;
	}
	return SB_STORAGE_OK;
}

/**
 * @brief Returns the time at which the adapter next needs a pump.
 *
 * @param a Adapter; may be NULL.
 * @return Deadline in milliseconds, or 0 when none is scheduled or a is NULL.
 */
uint64_t sb_storage_adapter_deadline(const sb_storage_adapter *a)
{
	return a ? a->deadline : 0;
}

/**
 * @brief Returns the descriptor that becomes readable when discovery completes.
 *
 * @param a Adapter; may be NULL.
 * @return Worker notification descriptor (owned by the adapter), or -1 when a
 *         is NULL.
 */
int sb_storage_adapter_fd(const sb_storage_adapter *a)
{
	return a ? sb_storage_worker_fd(a->worker) : -1;
}

/**
 * @brief Returns the adapter's storage model for read-only inspection.
 *
 * @param a Adapter; may be NULL.
 * @return Pointer into the adapter, valid until it is destroyed, or NULL when
 *         a is NULL.
 */
const sb_storage_model *sb_storage_adapter_state(const sb_storage_adapter *a)
{
	return a ? &a->model : NULL;
}

/**
 * @brief Asks the worker to stop and revokes every slot.
 *
 * After success the adapter rejects new hints, ejects and pumps; destroy it
 * once the worker has exited.
 *
 * @param a Adapter; may be NULL.
 * @return SB_STORAGE_OK on success, SB_STORAGE_DISABLED when a is NULL, or the
 *         error returned by sb_storage_worker_stop() (the adapter then keeps
 *         running).
 */
sb_storage_status sb_storage_adapter_stop(sb_storage_adapter *a)
{
	if (!a)
		return SB_STORAGE_DISABLED;
	sb_storage_status rc = sb_storage_worker_stop(a->worker);
	if (rc != SB_STORAGE_OK)
		return rc;
	a->stopping = 1;
	for (unsigned i = 0; i < a->model.count; i++)
		transition(a, i, SB_STORAGE_REMOVE, SB_STORAGE_OK, 0);
	return SB_STORAGE_OK;
}

/**
 * @brief Frees a stopped adapter once its worker has exited.
 *
 * @param a Adapter; may be NULL.
 * @return SB_STORAGE_OK when freed; SB_STORAGE_DISABLED when a is NULL;
 *         SB_STORAGE_BUSY when not stopped yet; otherwise the error from
 *         sb_storage_worker_destroy(), in which case a is not freed.
 */
sb_storage_status sb_storage_adapter_destroy(sb_storage_adapter *a)
{
	if (!a)
		return SB_STORAGE_DISABLED;
	if (!a->stopping)
		return SB_STORAGE_BUSY;
	sb_storage_status rc = sb_storage_worker_destroy(a->worker);
	if (rc == SB_STORAGE_OK)
		free(a);
	return rc;
}
