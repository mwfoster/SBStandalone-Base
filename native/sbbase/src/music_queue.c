/* Music play queue: a fixed 256-entry list with revisioned, context-fenced
 * edits, staged multi-page loads, and stream-epoch bookkeeping that tracks the
 * intended and the confirmed audible entry. Single control thread, no I/O. */

#include "music_queue.h"
#include <stdlib.h>
#include <string.h>

struct sb_music_queue {
	sb_queue_status status;
	sb_queue_item items[SB_QUEUE_LIMIT], pending[SB_QUEUE_LIMIT];
	uint64_t next_entry, last_operation, operation, expected_revision,
		edit_context;
	uint64_t terminal_epoch;
	uint64_t stream_entry;
	unsigned staged;
	sb_queue_edit edit;
	int edit_failed;
};

/**
 * @brief Reports the heap size of one queue object.
 *
 * @return sizeof(sb_music_queue), the bytes sb_queue_create() allocates.
 */
size_t sb_queue_allocation_bytes(void)
{
	return sizeof(sb_music_queue);
}

/**
 * @brief Allocates an empty queue at revision 1 with no intended or audible
 *        entry.
 *
 * @param enabled Zero creates nothing.
 * @return New queue to free with sb_queue_destroy(), or NULL when disabled or
 *         allocation fails.
 */
sb_music_queue *sb_queue_create(int enabled)
{
	if (!enabled)
		return NULL;
	sb_music_queue *q = calloc(1, sizeof *q);
	if (q) {
		q->status.revision = 1;
		q->status.intended = q->status.audible = SB_QUEUE_NONE;
	}
	return q;
}

/**
 * @brief Frees a queue.
 *
 * @param q Queue to free; NULL is accepted.
 */
void sb_queue_destroy(sb_music_queue *q)
{
	free(q);
}

/**
 * @brief Returns a copy of the queue status.
 *
 * @param q Queue, or NULL.
 * @return Current status, or an empty status with no intended or audible entry
 *         when q is NULL.
 */
sb_queue_status sb_queue_snapshot(const sb_music_queue *q)
{
	sb_queue_status empty = {0};
	empty.intended = empty.audible = SB_QUEUE_NONE;
	return q ? q->status : empty;
}

/**
 * @brief Returns the committed item at an index.
 *
 * @param q Queue, or NULL.
 * @param i Zero-based index.
 * @return Pointer into the queue, valid until the next edit, or NULL when q is
 *         NULL or i is out of range.
 */
const sb_queue_item *sb_queue_at(const sb_music_queue *q, uint32_t i)
{
	return q && i < q->status.count ? &q->items[i] : NULL;
}

/**
 * @brief Enters a newer owner/connection context, fencing pending work.
 *
 * Any pending edit is dropped and playback state is reset to stopped with
 * nothing audible. This only records admission context; it never acquires
 * physical ownership. Older or equal contexts are ignored.
 *
 * @param q Queue; NULL is ignored.
 * @param context New context; must be greater than the current one.
 * @param owner Physical-owner generation recorded with the context.
 */
void sb_queue_context(sb_music_queue *q, uint64_t context, uint64_t owner)
{
	if (!q || context <= q->status.context)
		return;
	q->operation = 0;
	q->status.context = context;
	q->status.owner_generation = owner;
	q->status.mode = SB_Q_STOPPED;
	q->status.audible = SB_QUEUE_NONE;
	q->status.elapsed_ms = 0;
}

/**
 * @brief Checks preconditions shared by all direct queue edits.
 *
 * @param q Queue.
 * @param rev Revision the caller based the edit on.
 * @param context Context the caller based the edit on; must be nonzero.
 * @return SB_Q_OK when the edit may proceed, SB_Q_INVALID for a NULL queue or
 *         zero context, SB_Q_STALE when context or revision differ, SB_Q_BUSY
 *         while a staged operation is open, SB_Q_FULL when the revision cannot
 *         advance.
 */
static sb_queue_result guard(sb_music_queue *q, uint64_t rev, uint64_t context)
{
	if (!q || !context)
		return SB_Q_INVALID;
	if (q->status.context != context || q->status.revision != rev)
		return SB_Q_STALE;
	if (q->operation)
		return SB_Q_BUSY;
	if (rev == UINT64_MAX)
		return SB_Q_FULL;
	return SB_Q_OK;
}

/**
 * @brief Records a newly acknowledged owner generation within a context.
 *
 * Unlike sb_queue_context(), this does not invalidate a staged edit.
 *
 * @param q Queue.
 * @param context Context that must still be current.
 * @param owner New owner generation; nonzero and not older than the current.
 * @return 1 when bound, 0 when rejected.
 */
int sb_queue_bind_owner(sb_music_queue *q, uint64_t context, uint64_t owner)
{
	if (!q || !owner || q->status.context != context ||
	    owner < q->status.owner_generation)
		return 0;
	q->status.owner_generation = owner;
	return 1;
}

/**
 * @brief Opens one staged edit operation.
 *
 * The caller then fetches bounded pages asynchronously, validates them and
 * passes them to sb_queue_stage() before sb_queue_commit() or
 * sb_queue_abort().
 *
 * @param q Queue.
 * @param edit SB_Q_LOAD (replace), SB_Q_ADD (append) or SB_Q_INSERT (after the
 *             intended entry).
 * @param op Operation identifier; must exceed every previous one.
 * @param rev Expected queue revision.
 * @param context Expected queue context.
 * @return SB_Q_OK when opened, SB_Q_INVALID for a bad op or edit, or the
 *         guard() result.
 */
sb_queue_result sb_queue_begin(sb_music_queue *q,
			       sb_queue_edit edit,
			       uint64_t op,
			       uint64_t rev,
			       uint64_t context)
{
	sb_queue_result s = guard(q, rev, context);
	if (s != SB_Q_OK)
		return s;
	if (!op || op <= q->last_operation || edit < SB_Q_LOAD ||
	    edit > SB_Q_INSERT)
		return SB_Q_INVALID;
	q->last_operation = q->operation = op;
	q->expected_revision = rev;
	q->edit_context = context;
	q->edit = edit;
	q->staged = 0;
	q->edit_failed = 0;
	return SB_Q_OK;
}

/**
 * @brief Validates an item before it may be staged.
 *
 * Requires a valid track identity with a media generation, complete network
 * fields for network tracks, availability, eligibility, an MP3 or FLAC codec
 * and NUL-terminated text fields.
 *
 * @param i Item to check.
 * @return Nonzero when the item may be queued, 0 otherwise.
 */
static int valid(const sb_queue_item *i)
{
	return sb_music_source_equal(&i->identity.track.source,
				     &i->identity.track.source) &&
	       sb_music_track_valid(&i->identity.track) &&
	       i->identity.media_generation &&
	       (i->identity.track.kind == SB_TRACK_LOCAL ||
		(memchr(i->network.server, 0, sizeof i->network.server) &&
		 i->network.server[0] &&
		 memchr(i->network.object, 0, sizeof i->network.object) &&
		 i->network.object[0] &&
		 memchr(i->network.uri, 0, sizeof i->network.uri) &&
		 i->network.uri[0] && i->network.generation)) &&
	       i->available && i->eligible &&
	       (i->codec == 'm' || i->codec == 'f') &&
	       memchr(i->title, 0, sizeof i->title) &&
	       memchr(i->artist, 0, sizeof i->artist) &&
	       memchr(i->album, 0, sizeof i->album) &&
	       memchr(i->artwork, 0, sizeof i->artwork) &&
	       memchr(i->genre, 0, sizeof i->genre);
}

/**
 * @brief Appends validated items to the open operation's pending list.
 *
 * Any failure poisons the operation so that commit is refused.
 *
 * @param q Queue.
 * @param op Open operation identifier.
 * @param items Items to copy; may be NULL only when count is 0.
 * @param count Number of items; at most SB_MUSIC_PAGE_MAX per call.
 * @return SB_Q_OK when staged, SB_Q_STALE when op is not open, SB_Q_INVALID
 *         when already failed or items is NULL, SB_Q_FULL when the queue
 *         limit would be exceeded, SB_Q_UNAVAILABLE when an item is invalid.
 */
sb_queue_result sb_queue_stage(sb_music_queue *q,
			       uint64_t op,
			       const sb_queue_item *items,
			       unsigned count)
{
	if (!q || !op || q->operation != op)
		return SB_Q_STALE;
	if (q->edit_failed)
		return SB_Q_INVALID;
	unsigned existing = q->edit == SB_Q_LOAD ? 0 : q->status.count;
	if (count > SB_MUSIC_PAGE_MAX ||
	    count > SB_QUEUE_LIMIT - existing - q->staged) {
		q->edit_failed = 1;
		return SB_Q_FULL;
	}
	if (count && !items) {
		q->edit_failed = 1;
		return SB_Q_INVALID;
	}
	for (unsigned n = 0; n < count; n++)
		if (!valid(&items[n])) {
			q->edit_failed = 1;
			return SB_Q_UNAVAILABLE;
		}
	if (count)
		memcpy(q->pending + q->staged, items, count * sizeof *items);
	q->staged += count;
	return SB_Q_OK;
}

/**
 * @brief Applies the staged items to the queue and bumps the revision.
 *
 * Assigns fresh entry IDs. A LOAD replaces the queue and stops playback; ADD
 * appends; INSERT places items after the intended entry, shifting the audible
 * index when needed. An empty queue gains an intended entry at index 0.
 *
 * @param q Queue.
 * @param op Open operation identifier.
 * @return SB_Q_OK when committed, SB_Q_STALE when op is not open or the
 *         context or revision changed since begin, SB_Q_INVALID when nothing
 *         valid was staged, SB_Q_FULL when entry IDs would overflow.
 */
sb_queue_result sb_queue_commit(sb_music_queue *q, uint64_t op)
{
	if (!q || !op || q->operation != op)
		return SB_Q_STALE;
	if (q->status.context != q->edit_context ||
	    q->status.revision != q->expected_revision)
		return SB_Q_STALE;
	if (q->edit_failed || !q->staged)
		return SB_Q_INVALID;
	if (q->next_entry > UINT64_MAX - q->staged)
		return SB_Q_FULL;
	unsigned index = q->status.count;
	if (q->edit == SB_Q_LOAD)
		index = 0;
	else if (q->edit == SB_Q_INSERT && q->status.intended != SB_QUEUE_NONE)
		index = q->status.intended + 1;
	for (unsigned n = 0; n < q->staged; n++) {
		q->pending[n].identity.entry_id = ++q->next_entry;
		q->pending[n].queue_revision = q->status.revision + 1;
	}
	if (q->edit != SB_Q_LOAD) {
		memmove(q->items + index + q->staged,
			q->items + index,
			(q->status.count - index) * sizeof *q->items);
		if (q->status.audible != SB_QUEUE_NONE &&
		    q->status.audible >= index)
			q->status.audible += q->staged;
	} else {
		q->status.count = 0;
		q->status.intended = q->status.audible = SB_QUEUE_NONE;
		q->status.mode = SB_Q_STOPPED;
		q->status.elapsed_ms = 0;
	}
	memcpy(q->items + index, q->pending, q->staged * sizeof *q->items);
	q->status.count += q->staged;
	if (q->status.intended == SB_QUEUE_NONE)
		q->status.intended = 0;
	q->status.revision++;
	q->operation = 0;
	return SB_Q_OK;
}

/**
 * @brief Discards the open operation if it matches op.
 *
 * @param q Queue; NULL is ignored.
 * @param op Operation identifier to abort.
 */
void sb_queue_abort(sb_music_queue *q, uint64_t op)
{
	if (q && q->operation == op)
		q->operation = 0;
}

/**
 * @brief Removes every entry and stops playback.
 *
 * The current stream epoch is marked terminal so late events for it are
 * ignored.
 *
 * @param q Queue.
 * @param rev Expected queue revision.
 * @param context Expected queue context.
 * @return SB_Q_OK on success, otherwise the guard() result.
 */
sb_queue_result
sb_queue_clear(sb_music_queue *q, uint64_t rev, uint64_t context)
{
	sb_queue_result s = guard(q, rev, context);
	if (s != SB_Q_OK)
		return s;
	q->status.count = 0;
	q->terminal_epoch = q->status.stream_epoch;
	q->status.intended = q->status.audible = SB_QUEUE_NONE;
	q->status.mode = SB_Q_STOPPED;
	q->status.elapsed_ms = 0;
	q->status.revision++;
	return SB_Q_OK;
}

/**
 * @brief Removes one entry, keeping intended and audible indices consistent.
 *
 * Removing the audible entry stops playback and marks the stream epoch
 * terminal.
 *
 * @param q Queue.
 * @param index Zero-based index to remove.
 * @param rev Expected queue revision.
 * @param context Expected queue context.
 * @return SB_Q_OK on success, SB_Q_INVALID when index is out of range,
 *         otherwise the guard() result.
 */
sb_queue_result sb_queue_remove(sb_music_queue *q,
				uint32_t index,
				uint64_t rev,
				uint64_t context)
{
	sb_queue_result s = guard(q, rev, context);
	if (s != SB_Q_OK)
		return s;
	if (index >= q->status.count)
		return SB_Q_INVALID;
	memmove(q->items + index,
		q->items + index + 1,
		(q->status.count - index - 1) * sizeof *q->items);
	q->status.count--;
	if (q->status.audible == index) {
		q->terminal_epoch = q->status.stream_epoch;
		q->status.audible = SB_QUEUE_NONE;
		q->status.mode = SB_Q_STOPPED;
		q->status.elapsed_ms = 0;
	} else if (q->status.audible != SB_QUEUE_NONE &&
		   q->status.audible > index)
		q->status.audible--;
	if (!q->status.count)
		q->status.intended = SB_QUEUE_NONE;
	else if (q->status.intended > index &&
		 q->status.intended != SB_QUEUE_NONE)
		q->status.intended--;
	else if (q->status.intended >= q->status.count)
		q->status.intended = q->status.count - 1;
	q->status.revision++;
	return SB_Q_OK;
}

/**
 * @brief Moves one entry to a new position.
 *
 * The intended and audible indices follow their entries by entry ID.
 *
 * @param q Queue.
 * @param from Current index of the entry.
 * @param to Destination index.
 * @param rev Expected queue revision.
 * @param context Expected queue context.
 * @return SB_Q_OK on success (without a revision change when from equals
 *         to), SB_Q_INVALID when an index is out of range, otherwise the
 *         guard() result.
 */
sb_queue_result sb_queue_move(sb_music_queue *q,
			      uint32_t from,
			      uint32_t to,
			      uint64_t rev,
			      uint64_t context)
{
	sb_queue_result result = guard(q, rev, context);
	if (result != SB_Q_OK)
		return result;
	if (from >= q->status.count || to >= q->status.count)
		return SB_Q_INVALID;
	if (from == to)
		return SB_Q_OK;
	uint64_t audible =
		q->status.audible < q->status.count
			? q->items[q->status.audible].identity.entry_id
			: 0;
	uint64_t intended =
		q->status.intended < q->status.count
			? q->items[q->status.intended].identity.entry_id
			: 0;
	sb_queue_item moving = q->items[from];
	if (from < to)
		memmove(q->items + from,
			q->items + from + 1,
			(to - from) * sizeof moving);
	else
		memmove(q->items + to + 1,
			q->items + to,
			(from - to) * sizeof moving);
	q->items[to] = moving;
	for (uint32_t i = 0; i < q->status.count; i++) {
		if (audible && q->items[i].identity.entry_id == audible)
			q->status.audible = i;
		if (intended && q->items[i].identity.entry_id == intended)
			q->status.intended = i;
	}
	q->status.revision++;
	return SB_Q_OK;
}

/**
 * @brief Makes an entry the intended next track.
 *
 * Does not start playback.
 *
 * @param q Queue.
 * @param index Zero-based index to select.
 * @param rev Expected queue revision.
 * @param context Expected queue context.
 * @return SB_Q_OK on success, SB_Q_INVALID when index is out of range,
 *         SB_Q_UNAVAILABLE when the entry is unavailable or ineligible,
 *         otherwise the guard() result.
 */
sb_queue_result sb_queue_select(sb_music_queue *q,
				uint32_t index,
				uint64_t rev,
				uint64_t context)
{
	sb_queue_result s = guard(q, rev, context);
	if (s != SB_Q_OK)
		return s;
	if (index >= q->status.count)
		return SB_Q_INVALID;
	if (!q->items[index].available || !q->items[index].eligible)
		return SB_Q_UNAVAILABLE;
	q->status.intended = index;
	q->status.revision++;
	return SB_Q_OK;
}

/**
 * @brief Selects the entry before or after the intended one.
 *
 * @param q Queue.
 * @param direction 1 for next, -1 for previous.
 * @param context Expected queue context.
 * @return Result of sb_queue_select(), or SB_Q_INVALID for a bad direction,
 *         no intended entry, or no entry in that direction.
 */
sb_queue_result
sb_queue_step(sb_music_queue *q, int direction, uint64_t context)
{
	if (!q || (direction != 1 && direction != -1))
		return SB_Q_INVALID;
	uint32_t i = q->status.intended;
	if (i == SB_QUEUE_NONE || (!i && direction == -1) ||
	    (direction == 1 && i + 1 >= q->status.count))
		return SB_Q_INVALID;
	return sb_queue_select(
		q, direction == 1 ? i + 1 : i - 1, q->status.revision, context);
}

/**
 * @brief Records that a stream for the intended entry is being started.
 *
 * Call only after owner, resource and transport validation. The mode becomes
 * BUFFERING with nothing audible until sb_queue_confirm() reports PLAYING for
 * this epoch.
 *
 * @param q Queue.
 * @param context Current queue context.
 * @param owner Current owner generation.
 * @param epoch New stream epoch; must exceed the previous one.
 * @return SB_Q_OK on success, SB_Q_STALE on context, owner or epoch mismatch,
 *         SB_Q_UNAVAILABLE when the intended entry is missing or not playable.
 */
sb_queue_result sb_queue_prepared(sb_music_queue *q,
				  uint64_t context,
				  uint64_t owner,
				  uint64_t epoch)
{
	if (!q || !owner || !epoch || q->status.context != context ||
	    q->status.owner_generation != owner ||
	    epoch <= q->status.stream_epoch)
		return SB_Q_STALE;
	const sb_queue_item *i = sb_queue_at(q, q->status.intended);
	if (!i || !i->available || !i->eligible)
		return SB_Q_UNAVAILABLE;
	q->status.stream_epoch = epoch;
	q->stream_entry = i->identity.entry_id;
	q->status.mode = SB_Q_BUFFERING;
	q->status.audible = SB_QUEUE_NONE;
	q->status.elapsed_ms = 0;
	return SB_Q_OK;
}

/**
 * @brief Checks that an event belongs to the live, non-terminal stream.
 *
 * @param q Queue, or NULL.
 * @param context Event context.
 * @param owner Event owner generation.
 * @param epoch Event stream epoch; nonzero.
 * @return Nonzero when all values match the current stream and the epoch has
 *         not already ended, 0 otherwise.
 */
static int stream(const sb_music_queue *q,
		  uint64_t context,
		  uint64_t owner,
		  uint64_t epoch)
{
	return q && epoch && context == q->status.context &&
	       owner == q->status.owner_generation &&
	       epoch == q->status.stream_epoch && q->terminal_epoch != epoch;
}

/**
 * @brief Applies a controller-confirmed playback state for the live stream.
 *
 * PLAYING makes the stream's entry audible; STOPPED and ERROR mark the epoch
 * terminal.
 *
 * @param q Queue.
 * @param context Event context.
 * @param owner Event owner generation.
 * @param epoch Event stream epoch.
 * @param mode Reported mode.
 * @param elapsed Reported elapsed time in milliseconds.
 * @return SB_Q_OK when applied, SB_Q_STALE for another stream or when the
 *         stream's entry is gone or unavailable, SB_Q_INVALID for a bad mode
 *         or PAUSED with nothing audible.
 */
sb_queue_result sb_queue_confirm(sb_music_queue *q,
				 uint64_t context,
				 uint64_t owner,
				 uint64_t epoch,
				 sb_queue_mode mode,
				 uint64_t elapsed)
{
	if (!stream(q, context, owner, epoch))
		return SB_Q_STALE;
	if (mode != SB_Q_PLAYING && mode != SB_Q_PAUSED &&
	    mode != SB_Q_BUFFERING && mode != SB_Q_STOPPED &&
	    mode != SB_Q_ERROR)
		return SB_Q_INVALID;
	if (mode == SB_Q_PAUSED && q->status.audible == SB_QUEUE_NONE)
		return SB_Q_INVALID;
	if (mode == SB_Q_PLAYING) {
		unsigned n;
		for (n = 0; n < q->status.count; n++)
			if (q->items[n].identity.entry_id == q->stream_entry)
				break;
		if (n == q->status.count || !q->items[n].available)
			return SB_Q_STALE;
		q->status.audible = n;
	}
	q->status.mode = mode;
	q->status.elapsed_ms = elapsed;
	if (mode == SB_Q_STOPPED || mode == SB_Q_ERROR)
		q->terminal_epoch = epoch;
	return SB_Q_OK;
}

/**
 * @brief Ends the live stream and advances the intended entry after a drain.
 *
 * A failed or non-audible end sets ERROR. After a successful drain the next
 * entry becomes intended (unless the user already chose another) and the mode
 * becomes WAIT_CONNECTION: a new connection is required before preparing it.
 * At the end of the queue the mode stays STOPPED.
 *
 * @param q Queue.
 * @param context Event context.
 * @param owner Event owner generation.
 * @param epoch Event stream epoch.
 * @param drained Nonzero when the track played to completion.
 * @return 1 once for a successful drain, 0 for duplicates, stale events,
 *         failures or revision exhaustion.
 */
int sb_queue_terminal(sb_music_queue *q,
		      uint64_t context,
		      uint64_t owner,
		      uint64_t epoch,
		      int drained)
{
	if (!stream(q, context, owner, epoch))
		return 0;
	q->terminal_epoch = epoch;
	q->status.elapsed_ms = 0;
	if (!drained || q->status.audible == SB_QUEUE_NONE) {
		q->status.mode = SB_Q_ERROR;
		return 0;
	}
	q->status.mode = SB_Q_STOPPED;
	if (q->status.revision == UINT64_MAX) {
		q->status.mode = SB_Q_ERROR;
		return 0;
	}
	if (q->status.intended != q->status.audible) {
		q->status.mode = SB_Q_WAIT_CONNECTION;
		return 1;
	}
	if (q->status.intended + 1 >= q->status.count)
		return 1;
	q->status.intended++;
	q->status.revision++;
	q->status.mode = SB_Q_WAIT_CONNECTION;
	return 1;
}

/**
 * @brief Marks every entry from a removed media generation unavailable.
 *
 * Entries that were intended or audible put the queue in ERROR and end the
 * stream. Any open operation is dropped as well.
 *
 * @param q Queue; NULL is ignored.
 * @param source Media source that disappeared.
 * @param generation Media generation that disappeared.
 */
void sb_queue_revoke(sb_music_queue *q,
		     const sb_music_source_id *source,
		     uint64_t generation)
{
	if (!q || !source)
		return;
	int changed = 0;
	for (unsigned n = 0; n < q->status.count; n++) {
		sb_queue_item *i = &q->items[n];
		if (i->identity.media_generation != generation ||
		    !sb_music_source_equal(&i->identity.track.source, source))
			continue;
		if (i->available)
			changed = 1;
		i->available = i->eligible = 0;
		i->queue_revision = q->status.revision == UINT64_MAX
					    ? UINT64_MAX
					    : q->status.revision + 1;
		if (q->status.audible == n || q->status.intended == n) {
			q->status.mode = SB_Q_ERROR;
			q->status.elapsed_ms = 0;
			q->terminal_epoch = q->status.stream_epoch;
		}
	}
	/* Pending pages must never survive a removal, including additions that
	 * are not present in the committed queue yet. Caller may start afresh.
	 */
	q->operation = 0;
	if (changed && q->status.revision != UINT64_MAX)
		q->status.revision++;
}
