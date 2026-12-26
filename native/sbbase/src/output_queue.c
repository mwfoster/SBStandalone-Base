/* Per-connection non-blocking output queue: sends immediately when possible and
 * buffers the rest in order, bounded in size, per-call budget and age. */
#define _POSIX_C_SOURCE 200809L
#include "output_queue.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/**
 * @brief Frees any buffered bytes and resets the queue, including its scope.
 *
 * @param q Queue to reset; NULL is ignored.
 */
void sb_output_clear(sb_output *q)
{
	if (q) {
		free(q->data);
		memset(q, 0, sizeof *q);
	}
}

/**
 * @brief Reports whether queued bytes have waited past SB_OUTPUT_TIMEOUT_MS.
 *
 * @param q Queue to inspect; NULL counts as not expired.
 * @param now Current monotonic time in milliseconds.
 * @return Nonzero when bytes are pending and the oldest has been queued for at
 *         least SB_OUTPUT_TIMEOUT_MS; 0 otherwise (also when now precedes the
 *         enqueue time).
 */
int sb_output_expired(const sb_output *q, uint64_t now)
{
	return q && q->length && now >= q->since_ms &&
	       now - q->since_ms >= SB_OUTPUT_TIMEOUT_MS;
}

/**
 * @brief Sends pending bytes without blocking, bounded per call.
 *
 * Performs at most four send() calls and at most SB_OUTPUT_BUDGET bytes per
 * invocation so one slow peer cannot starve the event loop. The buffer is
 * freed once fully drained.
 *
 * @param q Queue holding the pending bytes.
 * @param fd Non-blocking socket to write to.
 * @param now Current monotonic time in milliseconds, used for expiry.
 * @return 1 when the queue is drained, 0 when bytes remain (socket would block
 *         or budget used), -1 when the caller must close the connection (NULL
 *         queue, invalid fd, expired queue or a fatal send error).
 */
int sb_output_flush(sb_output *q, int fd, uint64_t now)
{
	size_t budget = SB_OUTPUT_BUDGET;
	if (!q || fd < 0 || sb_output_expired(q, now))
		return -1;
	for (unsigned calls = 0; q->length && budget && calls < 4; calls++) {
		size_t n = q->length < budget ? q->length : budget;
		ssize_t sent = send(fd,
				    q->data + q->offset,
				    n,
				    MSG_NOSIGNAL | MSG_DONTWAIT);
		if (sent > 0) {
			q->offset += (size_t)sent;
			q->length -= (size_t)sent;
			budget -= (size_t)sent;
		} else if (sent < 0 && errno == EINTR)
			continue;
		else if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
			return 0;
		else
			return -1;
	}
	if (!q->length) {
		free(q->data);
		q->data = NULL;
		q->offset = 0;
		q->since_ms = 0;
		return 1;
	}
	return 0;
}

/**
 * @brief Writes bytes in order, buffering whatever cannot be sent immediately.
 *
 * With an empty queue, up to SB_OUTPUT_BUDGET bytes are sent directly and the
 * 64 KiB buffer is only allocated for the remainder. With bytes already
 * pending, the data is appended behind them to preserve ordering. Success means
 * accepted, not delivered.
 *
 * @param q Queue for the connection.
 * @param fd Non-blocking socket to write to.
 * @param data Bytes to send; may be NULL only when n is 0.
 * @param n Number of bytes in data.
 * @param now Current monotonic time in milliseconds; starts the expiry clock
 *            when bytes are first left pending.
 * @return 1 when all bytes were sent or queued; 0 on invalid arguments, when
 *         the bytes would exceed SB_OUTPUT_CAPACITY, when the queue has
 *         expired, on a fatal send error, or when allocation fails.
 */
int sb_output_enqueue(
	sb_output *q, int fd, const void *data, size_t n, uint64_t now)
{
	const unsigned char *p = data;
	if (!q || fd < 0 || (!data && n) ||
	    n > SB_OUTPUT_CAPACITY - q->length || sb_output_expired(q, now))
		return 0;
	if (!n)
		return 1;
	if (!q->length) {
		size_t limit = n < SB_OUTPUT_BUDGET ? n : SB_OUTPUT_BUDGET;
		ssize_t sent = send(fd, p, limit, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (sent > 0) {
			p += sent;
			n -= (size_t)sent;
		} else if (sent == 0 || (errno != EINTR && errno != EAGAIN &&
					 errno != EWOULDBLOCK))
			return 0;
		if (!n)
			return 1;
		q->since_ms = now;
	}
	if (!q->data) {
		q->data = malloc(SB_OUTPUT_CAPACITY);
		if (!q->data)
			return 0;
	}
	if (q->offset + q->length + n > SB_OUTPUT_CAPACITY) {
		memmove(q->data, q->data + q->offset, q->length);
		q->offset = 0;
	}
	memcpy(q->data + q->offset + q->length, p, n);
	q->length += n;
	return 1;
}

/**
 * @brief Binds an empty queue to a controller connection, owner and stream.
 *
 * Revoking pending bytes requires closing the socket, so the scope can only be
 * changed while nothing is queued.
 *
 * @param q Queue to scope.
 * @param c Controller connection identifier; must be nonzero.
 * @param o Physical-owner generation; must be nonzero.
 * @param e Stream epoch; must be nonzero.
 * @return 1 when the scope was set; 0 when an argument is NULL or zero or bytes
 *         are still pending.
 */
int sb_output_scope(sb_output *q, uint64_t c, uint64_t o, uint64_t e)
{
	if (!q || !c || !o || !e || q->length)
		return 0;
	q->connection = c;
	q->owner_generation = o;
	q->stream_epoch = e;
	return 1;
}

/**
 * @brief Enqueues bytes only if the queue is still scoped to the given owner.
 *
 * @param q Queue previously scoped with sb_output_scope().
 * @param fd Non-blocking socket to write to.
 * @param c Expected controller connection identifier.
 * @param o Expected physical-owner generation.
 * @param e Expected stream epoch.
 * @param p Bytes to send; may be NULL only when n is 0.
 * @param n Number of bytes in p.
 * @param now Current monotonic time in milliseconds.
 * @return 0 when any scope value is zero or does not match; otherwise the
 *         result of sb_output_enqueue().
 */
int sb_output_scoped(sb_output *q,
		     int fd,
		     uint64_t c,
		     uint64_t o,
		     uint64_t e,
		     const void *p,
		     size_t n,
		     uint64_t now)
{
	if (!q || !c || !o || !e || q->connection != c ||
	    q->owner_generation != o || q->stream_epoch != e)
		return 0;
	return sb_output_enqueue(q, fd, p, n, now);
}
