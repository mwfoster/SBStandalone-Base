/* Removable-storage state model for sbmusic: tracks USB/SD media slots,
 * assigns per-insertion generations and source identities, and decides when
 * previously published media snapshots must be revoked. Pure logic, no I/O.
 */
#include "music_storage.h"
#include <string.h>
#include <limits.h>

/**
 * @brief Tests whether a fixed-size field holds a NUL-terminated string.
 *
 * @param s Field to inspect; must be readable for n bytes.
 * @param n Size of the field in bytes.
 * @return Nonzero when a NUL byte occurs within the first n bytes, 0 otherwise.
 */
static int text(const char *s, size_t n)
{
	return memchr(s, 0, n) != NULL;
}

/**
 * @brief Compares two identity evidence records for exact equality.
 *
 * @param a First evidence record; must not be NULL.
 * @param b Second evidence record; must not be NULL.
 * @return Nonzero when both the UUID and hardware+partition strings match,
 *         0 otherwise.
 */
static int same_evidence(const sb_storage_evidence *a,
			 const sb_storage_evidence *b)
{
	return !strcmp(a->uuid, b->uuid) &&
	       !strcmp(a->hardware_partition, b->hardware_partition);
}

/**
 * @brief Tests whether evidence is strong enough for persistent association.
 *
 * @param e Evidence record to test; must not be NULL.
 * @return Nonzero when both the UUID and hardware+partition identity are
 *         non-empty, 0 otherwise.
 */
static int reliable(const sb_storage_evidence *e)
{
	return e->uuid[0] && e->hardware_partition[0];
}

/**
 * @brief Compares every field of two mount descriptions.
 *
 * @param a First mount; must not be NULL.
 * @param b Second mount; must not be NULL.
 * @return Nonzero when mount ID, device numbers, path, root, device, file
 *         system type and read-only flag all match, 0 otherwise.
 */
static int mount_equal(const sb_storage_mount *a, const sb_storage_mount *b)
{
	return a->mount_id == b->mount_id && a->major == b->major &&
	       a->minor == b->minor && !strcmp(a->path, b->path) &&
	       !strcmp(a->root, b->root) && !strcmp(a->device, b->device) &&
	       !strcmp(a->fs, b->fs) && a->read_only == b->read_only;
}

/**
 * @brief Resets a storage model to an empty state.
 *
 * Clears all slots and the identity registry. The model performs no work
 * unless both enabled and fab4 are nonzero.
 *
 * @param m Model to initialize; must not be NULL.
 * @param enabled Nonzero to enable the storage feature.
 * @param fab4 Nonzero when the device has removable storage (Touch/Fab4).
 * @param incarnation Random per-process value embedded in generated source
 *                    IDs; 0 makes every later source allocation fail.
 */
void sb_storage_init(sb_storage_model *m,
		     int enabled,
		     int fab4,
		     uint64_t incarnation)
{
	memset(m, 0, sizeof *m);
	m->enabled = !!enabled;
	m->has_storage = !!fab4;
	m->incarnation = incarnation;
}

/**
 * @brief Allocates a fresh, collision-free source ID for a medium.
 *
 * The ID combines the model incarnation (first 8 bytes) with an incrementing
 * counter (last 8 bytes). Retries up to 2 * SB_STORAGE_MAX + 1 times when the
 * candidate collides with a registered identity or an existing slot.
 *
 * @param m Model that owns the identity counter; next_identity is advanced.
 * @param id Receives the new source ID; may be partly written on failure.
 * @return 1 on success, 0 when the incarnation is zero, the counter is
 *         exhausted or every attempt collided.
 */
static int new_source(sb_storage_model *m, sb_music_source_id *id)
{
	for (unsigned attempt = 0; attempt < SB_STORAGE_MAX * 2 + 1;
	     attempt++) {
		if (!m->incarnation || m->next_identity == UINT64_MAX)
			return 0;
		uint64_t n = ++m->next_identity;
		for (unsigned i = 0; i < 8; i++) {
			id->bytes[i] =
				(unsigned char)(m->incarnation >> (i * 8));
			id->bytes[i + 8] = (unsigned char)(n >> (i * 8));
		}
		int collision = 0;
		for (unsigned i = 0; i < m->identity_count; i++)
			collision |= sb_music_source_equal(
				id, &m->identities[i].source);
		for (unsigned i = 0; i < m->count; i++)
			collision |= sb_music_source_equal(
				id, &m->media[i].media.source);
		if (!collision)
			return 1;
	}
	return 0;
}

/**
 * @brief Registers a persisted medium identity supplied by a trusted caller.
 *
 * @param m Model to add the identity to.
 * @param id Identity to copy in; its evidence must be reliable and its source
 *           ID nonzero.
 * @return SB_STORAGE_OK on success; SB_STORAGE_DISABLED when m or id is NULL
 *         or storage is disabled; SB_STORAGE_INVALID for unterminated or
 *         incomplete evidence or a zero source; SB_STORAGE_AMBIGUOUS when the
 *         evidence or source is already registered; SB_STORAGE_LIMIT when the
 *         registry is full.
 */
sb_storage_status sb_storage_import_identity(sb_storage_model *m,
					     const sb_storage_identity *id)
{
	if (!m || !id || !m->enabled || !m->has_storage)
		return SB_STORAGE_DISABLED;
	if (!text(id->evidence.uuid, sizeof id->evidence.uuid) ||
	    !text(id->evidence.hardware_partition,
		  sizeof id->evidence.hardware_partition) ||
	    !reliable(&id->evidence) ||
	    !sb_music_source_equal(&id->source, &id->source))
		return SB_STORAGE_INVALID;
	for (unsigned i = 0; i < m->identity_count; i++)
		if (same_evidence(&m->identities[i].evidence, &id->evidence) ||
		    sb_music_source_equal(&m->identities[i].source,
					  &id->source))
			return SB_STORAGE_AMBIGUOUS;
	if (m->identity_count == SB_STORAGE_MAX)
		return SB_STORAGE_LIMIT;
	m->identities[m->identity_count++] = *id;
	return SB_STORAGE_OK;
}

/**
 * @brief Tests whether a media snapshot still matches an available slot.
 *
 * @param m Model to query; may be NULL.
 * @param slot Slot index to check.
 * @param media Snapshot previously published for the slot; may be NULL.
 * @return Nonzero when storage is enabled, the slot exists and is AVAILABLE,
 *         and its media has the same source and generation and is online;
 *         0 otherwise.
 */
int sb_storage_current(const sb_storage_model *m,
		       unsigned slot,
		       const sb_music_media *media)
{
	return m && m->enabled && m->has_storage && slot < m->count &&
	       m->media[slot].state == SB_STORAGE_AVAILABLE &&
	       sb_music_media_current(&m->media[slot].media, media);
}

/**
 * @brief Records the library ID for a current medium and its identity.
 *
 * Updates the slot and every registered identity with the same source, so the
 * association survives later reinsertions of the medium.
 *
 * @param m Model to update.
 * @param slot Slot index holding the medium.
 * @param media Snapshot the caller believes is current.
 * @param library_id Library ID to associate.
 * @return SB_STORAGE_OK on success, SB_STORAGE_STALE when the snapshot is no
 *         longer current for the slot.
 */
sb_storage_status sb_storage_associate_library(sb_storage_model *m,
					       unsigned slot,
					       const sb_music_media *media,
					       uint64_t library_id)
{
	if (!sb_storage_current(m, slot, media))
		return SB_STORAGE_STALE;
	m->media[slot].library_id = library_id;
	for (unsigned i = 0; i < m->identity_count; i++)
		if (sb_music_source_equal(&m->identities[i].source,
					  &media->source))
			m->identities[i].library_id = library_id;
	return SB_STORAGE_OK;
}

/**
 * @brief Assigns a source ID to a newly inserted medium from its evidence.
 *
 * With reliable evidence, reuses the registered source and library ID of a
 * matching untainted identity, or registers a new identity. A tainted match
 * (a detected clone) gets a fresh non-persistent source. Unreliable evidence
 * always gets a fresh non-persistent source.
 *
 * @param m Model holding the identity registry; may gain a new identity.
 * @param s Slot record to fill; evidence, source, library_id and
 *          persistent_identity are written.
 * @param e Evidence reported for the inserted medium.
 * @return SB_STORAGE_OK on success, SB_STORAGE_LIMIT when the registry is
 *         full or no source ID could be allocated.
 */
static sb_storage_status identity(sb_storage_model *m,
				  sb_storage_medium *s,
				  const sb_storage_evidence *e)
{
	s->evidence = *e;
	s->persistent_identity = 0;
	if (reliable(e)) {
		for (unsigned i = 0; i < m->identity_count; i++)
			if (same_evidence(e, &m->identities[i].evidence)) {
				if (!m->identities[i].tainted) {
					s->media.source =
						m->identities[i].source;
					s->library_id =
						m->identities[i].library_id;
					s->persistent_identity = 1;
					return SB_STORAGE_OK;
				}
				return new_source(m, &s->media.source)
					       ? SB_STORAGE_OK
					       : SB_STORAGE_LIMIT;
			}
		if (m->identity_count == SB_STORAGE_MAX)
			return SB_STORAGE_LIMIT;
		if (!new_source(m, &s->media.source))
			return SB_STORAGE_LIMIT;
		sb_storage_identity *r = &m->identities[m->identity_count++];
		r->source = s->media.source;
		r->evidence = *e;
		r->tainted = 0;
		s->persistent_identity = 1;
		return SB_STORAGE_OK;
	}
	return new_source(m, &s->media.source) ? SB_STORAGE_OK
					       : SB_STORAGE_LIMIT;
}

/**
 * @brief Applies one storage event to the model and reports the change.
 *
 * Events are ordered per slot by sequence; an INSERT creates a new
 * generation (or only refreshes the sequence when the same mount and evidence
 * are already pending/available), other events must name the current
 * generation. When an insert's persistent identity is already online in
 * another slot, that slot is forced offline with SB_STORAGE_AMBIGUOUS, the
 * identity is tainted and the new medium gets a fresh source; the caller must
 * then reconcile all slots to publish revocations.
 *
 * @param m Model to update.
 * @param e Event to apply; all strings must be NUL-terminated within their
 *          fields and slot may be at most the current count.
 * @param change Always cleared first; on success receives the previous and
 *               current snapshot, changed=1 and whether the previous snapshot
 *               is revoked. Left cleared when an INSERT matches existing state.
 * @return SB_STORAGE_OK on success; SB_STORAGE_INVALID for NULL arguments or a
 *         malformed event; SB_STORAGE_DISABLED when storage is off;
 *         SB_STORAGE_STALE for an old sequence, wrong generation, unknown slot
 *         or a validation that does not match the pending mount;
 *         SB_STORAGE_LIMIT when generations or source IDs run out.
 */
sb_storage_status sb_storage_apply(sb_storage_model *m,
				   const sb_storage_event *e,
				   sb_storage_change *change)
{
	if (change)
		memset(change, 0, sizeof *change);
	if (!m || !e || !change)
		return SB_STORAGE_INVALID;
	if (!m->enabled || !m->has_storage)
		return SB_STORAGE_DISABLED;
	if (e->slot >= SB_STORAGE_MAX || e->slot > m->count || !e->sequence ||
	    e->kind < SB_STORAGE_INSERT || e->kind > SB_STORAGE_FAILURE ||
	    e->type < SB_STORAGE_UNKNOWN || e->type > SB_STORAGE_SD ||
	    !text(e->mount.path, sizeof e->mount.path) ||
	    !text(e->mount.root, sizeof e->mount.root) ||
	    !text(e->mount.device, sizeof e->mount.device) ||
	    !text(e->mount.fs, sizeof e->mount.fs) ||
	    !text(e->evidence.uuid, sizeof e->evidence.uuid) ||
	    !text(e->evidence.hardware_partition,
		  sizeof e->evidence.hardware_partition))
		return SB_STORAGE_INVALID;
	sb_storage_medium *s = &m->media[e->slot];
	if (e->kind == SB_STORAGE_VALIDATED && !e->mount.mount_id)
		return SB_STORAGE_INVALID;
	if (e->sequence <= s->event_sequence)
		return SB_STORAGE_STALE;
	if (e->kind != SB_STORAGE_INSERT &&
	    (!s->media.generation ||
	     e->expected_generation != s->media.generation))
		return SB_STORAGE_STALE;
	if (e->slot == m->count && e->kind != SB_STORAGE_INSERT)
		return SB_STORAGE_STALE;
	change->previous = s->media;
	if (e->kind == SB_STORAGE_INSERT) {
		if (s->state == SB_STORAGE_MOUNT_PENDING ||
		    s->state == SB_STORAGE_AVAILABLE) {
			if (mount_equal(&s->mount, &e->mount) &&
			    same_evidence(&s->evidence, &e->evidence)) {
				s->event_sequence = e->sequence;
				return SB_STORAGE_OK;
			}
		}
		if (m->next_generation >= INT64_MAX)
			return SB_STORAGE_LIMIT;
		sb_storage_medium replacement;
		memset(&replacement, 0, sizeof replacement);
		sb_storage_status rc = identity(m, &replacement, &e->evidence);
		if (rc != SB_STORAGE_OK)
			return rc;
		/* A composite identity already in use is a clone/collision.
		 * Fail closed; keep the original medium offline until an
		 * explicit new insertion. */
		for (unsigned i = 0; i < m->count; i++)
			if (i != e->slot && m->media[i].media.online &&
			    replacement.persistent_identity &&
			    same_evidence(&m->media[i].evidence,
					  &e->evidence)) {
				for (unsigned j = 0; j < m->identity_count; j++)
					if (same_evidence(
						    &m->identities[j].evidence,
						    &e->evidence))
						m->identities[j].tainted = 1;
				/* Caller must reconcile ALL model snapshots
				 * after any event, including this collision, to
				 * publish revocations for affected other slots.
				 */
				m->media[i].media.online = 0;
				m->media[i].state = SB_STORAGE_ERROR;
				m->media[i].error = SB_STORAGE_AMBIGUOUS;
				replacement.persistent_identity = 0;
				if (!new_source(m, &replacement.media.source))
					return SB_STORAGE_LIMIT;
			}
		replacement.media.generation = ++m->next_generation;
		replacement.mount = e->mount;
		replacement.type = e->type;
		replacement.mounted = e->mount.mount_id != 0;
		replacement.state = SB_STORAGE_MOUNT_PENDING;
		replacement.event_sequence = e->sequence;
		*s = replacement;
		if (e->slot == m->count)
			m->count++;
	} else {
		s->event_sequence = e->sequence;
		switch (e->kind) {
		case SB_STORAGE_VALIDATED:
			if (s->state != SB_STORAGE_MOUNT_PENDING &&
			    s->state != SB_STORAGE_AVAILABLE)
				return SB_STORAGE_STALE;
			if (!mount_equal(&s->mount, &e->mount)) {
				if (s->mount.mount_id ||
				    strcmp(s->mount.path, e->mount.path) ||
				    strcmp(s->mount.device, e->mount.device))
					return SB_STORAGE_STALE;
				s->mount = e->mount;
			}
			s->media.online = 1;
			s->mounted = 1;
			s->writable = !e->mount.read_only;
			s->state = SB_STORAGE_AVAILABLE;
			s->error = SB_STORAGE_OK;
			s->validated_ms = e->now_ms;
			break;
		case SB_STORAGE_REMOVE:
			s->media.online = 0;
			s->mounted = 0;
			s->writable = 0;
			s->state = SB_STORAGE_OFFLINE;
			break;
		case SB_STORAGE_EJECT_REQUEST:
			s->media.online = 0;
			s->writable = 0;
			s->state = SB_STORAGE_QUIESCING;
			break;
		case SB_STORAGE_UNMOUNT_OBSERVED:
			s->media.online = 0;
			s->mounted = 0;
			s->writable = 0;
			s->state = SB_STORAGE_UNMOUNTED;
			break;
		case SB_STORAGE_FAILURE:
			s->media.online = 0;
			s->writable = 0;
			s->state = SB_STORAGE_UNAVAILABLE;
			s->error = e->error;
			break;
		default:
			return SB_STORAGE_INVALID;
		}
	}
	change->current = s->media;
	change->changed = 1;
	change->revoked =
		change->previous.online &&
		!sb_music_media_current(&change->previous, &change->current);
	return SB_STORAGE_OK;
}
