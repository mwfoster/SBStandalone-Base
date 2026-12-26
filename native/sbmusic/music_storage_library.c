/* Bridge between the storage model and the music library: publishes media
 * snapshots to an already opened library and filters stale results.
 */
#include "music_storage_library.h"
#include <string.h>

/**
 * @brief Submits a media snapshot to the library as an SB_ML_SOURCE request.
 *
 * When the medium has gone offline and a request is still pending, that
 * request is cancelled first so the library stops working on it. The caller
 * keeps the snapshot and retries on SB_ML_BUSY.
 *
 * @param library Open library to submit to; must not be NULL.
 * @param media Snapshot to publish; needs a nonzero generation and source.
 * @param id Request ID for the new SB_ML_SOURCE request.
 * @param pending ID of an outstanding request to cancel when the medium is
 *                offline, or 0 for none.
 * @return SB_ML_INVALID for missing arguments, a zero generation or zero
 *         source; SB_ML_BUSY when cancelling the pending request is refused;
 *         otherwise the result of sb_music_library_submit().
 */
sb_ml_status sb_storage_library_publish(sb_music_library *library,
					const sb_music_media *media,
					uint64_t id,
					uint64_t pending)
{
	if (!library || !media || !media->generation ||
	    !sb_music_source_equal(&media->source, &media->source))
		return SB_ML_INVALID;
	if (!media->online && pending) {
		sb_ml_status rc = sb_music_library_cancel(library, pending);
		if (rc == SB_ML_BUSY)
			return rc;
	}
	sb_ml_request request;
	memset(&request, 0, sizeof request);
	request.request_id = id;
	request.operation = SB_ML_SOURCE;
	request.data.media = *media;
	return sb_music_library_submit(library, &request);
}

/**
 * @brief Tests whether a library result still applies to the current medium.
 *
 * @param model Storage model used to check the slot is still current.
 * @param slot Slot the request was issued for.
 * @param submitted Snapshot that was submitted with the request.
 * @param result Completed library result; may be NULL.
 * @return Nonzero when the result succeeded, the snapshot is still current
 *         and, for SB_ML_QUERY and SB_ML_DETAIL, the result carries the same
 *         generation (and online state or source); 0 otherwise.
 */
int sb_storage_library_result_current(const sb_storage_model *model,
				      unsigned slot,
				      const sb_music_media *submitted,
				      const sb_ml_result *result)
{
	if (!result || result->status != SB_ML_OK ||
	    !sb_storage_current(model, slot, submitted))
		return 0;
	if (result->operation == SB_ML_QUERY)
		return result->data.query.page.media_generation ==
			       submitted->generation &&
		       result->data.query.page.media_online;
	if (result->operation == SB_ML_DETAIL)
		return result->data.track.media_generation ==
			       submitted->generation &&
		       sb_music_source_equal(
			       &result->data.track.identity.source,
			       &submitted->source);
	return 1;
}

/**
 * @brief Notifies the resource provider that a media snapshot was revoked.
 *
 * Synchronous notification only: no draining or safe-eject acknowledgement.
 * Call for each formerly online snapshot that is no longer current, including
 * other slots affected by identity collisions. Does nothing when previous was
 * offline or is still current.
 *
 * @param provider Provider whose revoke_media callback is invoked; may be NULL.
 * @param previous Snapshot that was published before; may be NULL.
 * @param current Snapshot now in effect, or NULL when the slot is gone.
 */
void sb_storage_revoke_resources(const sb_music_resource_provider *provider,
				 const sb_music_media *previous,
				 const sb_music_media *current)
{
	if (provider && provider->revoke_media && previous &&
	    previous->online &&
	    (!current || !sb_music_media_current(previous, current)))
		provider->revoke_media(&previous->source, previous->generation);
}
