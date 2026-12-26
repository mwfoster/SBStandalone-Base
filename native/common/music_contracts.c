/* Pure validation and state-transition rules for the music ABI declared in
 * music_contracts.h (identities, ownership yield, stream events, queue,
 * queries and resources). No I/O or allocation. */
#include "music_contracts.h"
#include <string.h>

/**
 * @brief Checks that a track identity is well formed.
 *
 * @param t Track identity; may be NULL.
 * @return 1 when t has a non-zero source and is either a local track (non-
 *         zero track_id, zero network_id) or a network track (zero
 *         track_id, non-zero network_id); 0 otherwise.
 */
int sb_music_track_valid(const sb_music_track_id *t)
{
	return t && sb_music_source_equal(&t->source, &t->source) &&
	       ((t->kind == SB_TRACK_LOCAL && t->track_id && !t->network_id) ||
		(t->kind == SB_TRACK_NETWORK && !t->track_id && t->network_id));
}

/**
 * @brief Compares two track identities.
 *
 * @param a First track identity; may be NULL.
 * @param b Second track identity; may be NULL.
 * @return 1 when both are valid (see sb_music_track_valid()) and identical
 *         in kind, IDs and source; 0 otherwise.
 */
int sb_music_track_equal(const sb_music_track_id *a, const sb_music_track_id *b)
{
	return sb_music_track_valid(a) && sb_music_track_valid(b) &&
	       a->kind == b->kind && a->track_id == b->track_id &&
	       a->network_id == b->network_id &&
	       sb_music_source_equal(&a->source, &b->source);
}

/**
 * @brief Compares two media source identities.
 *
 * An all-zero source is invalid and never equal to anything, so
 * sb_music_source_equal(x, x) doubles as a validity check.
 *
 * @param a First source; may be NULL.
 * @param b Second source; may be NULL.
 * @return 1 when both are non-NULL, a is not all zero and the 16 bytes
 *         match; 0 otherwise.
 */
int sb_music_source_equal(const sb_music_source_id *a,
			  const sb_music_source_id *b)
{
	static const sb_music_source_id zero = {{0}};
	return a && b && memcmp(a, &zero, sizeof *a) &&
	       !memcmp(a, b, sizeof *a);
}

/**
 * @brief Checks that two media descriptors refer to the same online media.
 *
 * @param a Media descriptor held by the caller; may be NULL.
 * @param b Current media descriptor; may be NULL.
 * @return 1 when both are online, share a non-zero generation and have the
 *         same valid source; 0 otherwise.
 */
int sb_music_media_current(const sb_music_media *a, const sb_music_media *b)
{
	return a && b && a->online && b->online && a->generation &&
	       a->generation == b->generation &&
	       sb_music_source_equal(&a->source, &b->source);
}

/**
 * @brief Applies a yield acknowledgement to an ownership request.
 *
 * The acknowledgement must match the outstanding request, ownership
 * generation and connection generation of a request still in
 * SB_YIELD_REQUESTED; mismatches are ignored. An acknowledgement at or after
 * the deadline moves the request to SB_YIELD_TIMEOUT instead.
 *
 * @param o Ownership state; updated on a matching acknowledgement.
 * @param request Request ID being acknowledged; zero is invalid.
 * @param generation Ownership generation of the request; zero is invalid.
 * @param connection Connection generation of the request; zero is invalid.
 * @param now Current monotonic time in milliseconds.
 * @param accepted Non-zero if the current owner released playback.
 * @return 1 when the acknowledgement was recorded (as ACKNOWLEDGED with
 *         physical release confirmed, or REFUSED); 0 when it was ignored or
 *         arrived too late.
 */
int sb_music_yield_ack(sb_music_ownership *o,
		       uint64_t request,
		       uint64_t generation,
		       uint64_t connection,
		       uint64_t now,
		       int accepted)
{
	if (!o || !request || !generation || !connection ||
	    o->yield != SB_YIELD_REQUESTED || o->request_id != request ||
	    o->generation != generation ||
	    o->connection_generation != connection)
		return 0;
	if (now >= o->deadline_ms) {
		o->yield = SB_YIELD_TIMEOUT;
		o->physical_release_confirmed = 0;
		return 0;
	}
	o->yield = accepted ? SB_YIELD_ACKNOWLEDGED : SB_YIELD_REFUSED;
	o->physical_release_confirmed = !!accepted;
	return 1;
}

/**
 * @brief Checks whether a requested ownership change may be committed.
 *
 * @param o Ownership state; may be NULL.
 * @param now Current monotonic time in milliseconds.
 * @return 1 when the request has non-zero generation, request and
 *         connection IDs, names a real owner, was acknowledged with the
 *         physical release confirmed and the deadline has not passed;
 *         0 otherwise.
 */
int sb_music_can_commit_owner(const sb_music_ownership *o, uint64_t now)
{
	return o && o->generation && o->request_id &&
	       o->connection_generation && o->requested > SB_OWNER_NONE &&
	       o->requested <= SB_OWNER_MUSIC &&
	       o->yield == SB_YIELD_ACKNOWLEDGED &&
	       o->physical_release_confirmed && now < o->deadline_ms;
}

/**
 * @brief Compares two stream identities.
 *
 * @param a Stream identity held by the guard; must be fully populated
 *          (non-zero generations and a valid track) to compare equal.
 * @param b Stream identity carried by the event.
 * @return 1 when every generation and the track match, else 0.
 */
static int stream_equal(const sb_music_stream_id *a,
			const sb_music_stream_id *b)
{
	return a->epoch && a->owner_generation && a->media_generation &&
	       a->connection_generation && sb_music_track_valid(&a->track) &&
	       a->epoch == b->epoch &&
	       a->owner_generation == b->owner_generation &&
	       a->media_generation == b->media_generation &&
	       a->connection_generation == b->connection_generation &&
	       sb_music_track_equal(&a->track, &b->track);
}

/**
 * @brief Applies a playback event to a stream guard.
 *
 * Each event is accepted at most once per stream and only for the guarded
 * stream identity; nothing is accepted after a terminal event (DRAINED,
 * STOPPED or FAILED). Input progress (CONNECTED, DECODER_READY, INPUT_EOF)
 * does not replace the AUDIBLE state once reached; seen_events still
 * records it.
 *
 * @param s Stream guard; state, seen_events and terminal_seen are updated.
 * @param id Identity of the stream that produced the event.
 * @param event Event to apply.
 * @return 1 when the event was accepted, 0 when it was stale, duplicate,
 *         out of range or after a terminal event.
 */
int sb_music_stream_event(sb_music_stream_guard *s,
			  const sb_music_stream_id *id,
			  sb_music_event event)
{
	static const sb_music_stream_state states[] = {SB_STREAM_CONNECTED,
						       SB_STREAM_DECODER_READY,
						       SB_STREAM_AUDIBLE,
						       SB_STREAM_INPUT_EOF,
						       SB_STREAM_DRAINED,
						       SB_STREAM_STOPPED,
						       SB_STREAM_FAILED};
	if (!s || !id || (unsigned)event > SB_EVENT_FAILED ||
	    s->terminal_seen || !stream_equal(&s->id, id) ||
	    (s->seen_events & (1u << event)))
		return 0;
	s->seen_events |= 1u << event;
	/* Input progress must not replace the audible state. Flags retain both.
	 */
	if (event >= SB_EVENT_DRAINED ||
	    !(s->seen_events & (1u << SB_EVENT_AUDIBLE)))
		s->state = states[event];
	if (event == SB_EVENT_AUDIBLE)
		s->state = SB_STREAM_AUDIBLE;
	s->terminal_seen = event >= SB_EVENT_DRAINED;
	return 1;
}

/**
 * @brief Checks that a queue update applies to the current queue snapshot.
 *
 * @param s Current queue snapshot; may be NULL.
 * @param u Proposed update; may be NULL.
 * @return 1 when the snapshot revision is valid (non-zero, not UINT64_MAX
 *         so it can still be incremented), the update's expected revision
 *         and owner/media generations match, and the result has at most
 *         SB_MUSIC_QUEUE_MAX entries; 0 otherwise.
 */
int sb_music_queue_update_valid(const sb_music_queue_snapshot *s,
				const sb_music_queue_update *u)
{
	return s && u && s->revision && s->revision != UINT64_MAX &&
	       s->owner_generation && s->media_generation &&
	       s->revision == u->expected_revision &&
	       s->owner_generation == u->owner_generation &&
	       s->media_generation == u->media_generation &&
	       u->result_count <= SB_MUSIC_QUEUE_MAX;
}

/**
 * @brief Validates a library query before it is submitted.
 *
 * @param q Query; may be NULL.
 * @return 1 when kind, sort and search field are in range, the media is
 *         online with a non-zero generation and valid source, limit is
 *         1..SB_MUSIC_PAGE_MAX, offset + limit does not overflow uint32_t
 *         and the search text is NUL-terminated; 0 otherwise.
 */
int sb_music_query_valid(const sb_music_query *q)
{
	return q && (unsigned)q->kind <= SB_QUERY_PLAYLISTS &&
	       (unsigned)q->sort <= SB_SORT_RECENT &&
	       (unsigned)q->search_field <= SB_SEARCH_ALBUM &&
	       q->media.online && q->media.generation &&
	       sb_music_source_equal(&q->media.source, &q->media.source) &&
	       q->limit && q->limit <= SB_MUSIC_PAGE_MAX &&
	       q->offset <= UINT32_MAX - q->limit &&
	       memchr(q->search, 0, sizeof q->search);
}

/**
 * @brief Checks that a resource token may serve a request now.
 *
 * Artwork only needs current media; audio additionally requires the
 * current owner generation and stream epoch.
 *
 * @param r Resource entry; may be NULL.
 * @param m Current media descriptor.
 * @param owner Current ownership generation; zero never matches audio.
 * @param epoch Current stream epoch; zero never matches audio.
 * @param now Current monotonic time in milliseconds.
 * @param method Requested method: SB_RESOURCE_GET or SB_RESOURCE_HEAD.
 * @return 1 when the token is non-zero, not revoked or expired, allows the
 *         method and matches the media (and for audio the owner and
 *         epoch); 0 otherwise.
 */
int sb_music_resource_current(const sb_music_resource *r,
			      const sb_music_media *m,
			      uint64_t owner,
			      uint64_t epoch,
			      uint64_t now,
			      unsigned method)
{
	unsigned char any = 0;
	if (!r)
		return 0;
	for (size_t i = 0; i < sizeof r->token; i++)
		any |= r->token[i];
	return any && !r->revoked && now < r->expires_ms &&
	       (method == SB_RESOURCE_GET || method == SB_RESOURCE_HEAD) &&
	       (r->methods & method) && sb_music_media_current(&r->media, m) &&
	       (r->kind == SB_RESOURCE_ARTWORK ||
		(r->kind == SB_RESOURCE_AUDIO && owner && epoch &&
		 owner == r->owner_generation && epoch == r->stream_epoch));
}

/**
 * @brief Checks that a byte range lies within a resource.
 *
 * @param size Resource size in bytes.
 * @param r Byte range; may be NULL.
 * @return 1 when the range is non-empty and entirely inside [0, size),
 *         else 0.
 */
int sb_music_range_valid(uint64_t size, const sb_music_byte_range *r)
{
	return r && r->length && r->first < size &&
	       r->length <= size - r->first;
}
