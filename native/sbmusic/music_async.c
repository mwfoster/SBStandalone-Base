/* Bounded asynchronous browse queue: one worker thread runs up to
 * SB_ASYNC_SLOTS read-only library requests and wakes the owner's event loop
 * through a non-blocking self-pipe. Public calls never block on the lock. */
#define _POSIX_C_SOURCE 200809L
#include "music_async.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { FREE, WAITING, RUNNING, READY };

typedef struct {
	int state, cancelled;
	uint64_t id, deadline;
	sb_ml_request request;
	sb_ml_result result;
	unsigned attempts;
} job;

struct sb_music_async {
	sb_music_library *library;
	pthread_t thread;
	pthread_mutex_t lock;
	pthread_cond_t wake;
	int pipe[2], stop, exited;
	uint64_t counter;
	unsigned cursor, peak;
	job jobs[SB_ASYNC_SLOTS];
};

/**
 * @brief Returns the monotonic clock in milliseconds.
 *
 * @return Milliseconds since an arbitrary CLOCK_MONOTONIC origin.
 */
static uint64_t now_ms(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/**
 * @brief Consumes one readiness byte from the notification pipe.
 *
 * Called whenever a READY job is retired so the pipe holds one byte per
 * unretired result. The pipe is non-blocking, so an empty pipe is ignored.
 *
 * @param a Async queue; caller holds a->lock.
 */
static void drain(sb_music_async *a)
{
	unsigned char byte;
	ssize_t n = read(a->pipe[0], &byte, 1);
	(void)n;
}

/**
 * @brief Writes one readiness byte to the notification pipe.
 *
 * A full non-blocking pipe silently drops the byte.
 *
 * @param a Async queue whose pipe[1] is written.
 */
static void notify(sb_music_async *a)
{
	unsigned char byte = 1;
	ssize_t n = write(a->pipe[1], &byte, 1);
	(void)n;
}

/**
 * @brief Runs queued jobs round-robin until the queue is stopped.
 *
 * Executes each WAITING job outside the lock via
 * sb_music_library_exchange_browse(), using the job id as browse_token so it
 * can be cancelled. Jobs that hit BUSY or CONFLICT are requeued until the
 * deadline or 500 attempts; expired jobs complete as SB_ML_CANCELLED without
 * calling the library. Cancelled jobs are freed silently, others become
 * READY and notify the pipe. Sleeps 2 ms after every job to leave a gap
 * between broker calls. Sets a->exited and notifies once on exit.
 *
 * @param opaque The sb_music_async queue.
 * @return Always NULL.
 */
static void *worker(void *opaque)
{
	sb_music_async *a = opaque;
	pthread_mutex_lock(&a->lock);
	for (;;) {
		job *j = NULL;
		for (unsigned n = 0; n < SB_ASYNC_SLOTS; n++) {
			unsigned index = (a->cursor + n) % SB_ASYNC_SLOTS;
			if (a->jobs[index].state == WAITING) {
				j = &a->jobs[index];
				a->cursor = (index + 1) % SB_ASYNC_SLOTS;
				break;
			}
		}
		if (a->stop)
			break;
		if (!j) {
			pthread_cond_wait(&a->wake, &a->lock);
			continue;
		}
		j->state = RUNNING;
		sb_ml_request request = j->request;
		request.browse_token = j->id;
		uint64_t deadline = j->deadline;
		pthread_mutex_unlock(&a->lock);
		sb_ml_result result = {0};
		sb_ml_status status =
			now_ms() >= deadline
				? SB_ML_CANCELLED
				: sb_music_library_exchange_browse(
					  a->library, &request, &result);
		pthread_mutex_lock(&a->lock);
		if (j->cancelled)
			j->state = FREE;
		else if ((status == SB_ML_BUSY || status == SB_ML_CONFLICT) &&
			 now_ms() < deadline && ++j->attempts < 500)
			j->state = WAITING;
		else {
			j->result = result;
			j->result.request_id = j->id;
			j->result.operation = j->request.operation;
			j->result.status = status;
			j->state = READY;
			notify(a);
		}
		/* Guaranteed gap between browse broker calls, also after
		 * success. */
		pthread_mutex_unlock(&a->lock);
		struct timespec rest = {0, 2000000};
		nanosleep(&rest, NULL);
		pthread_mutex_lock(&a->lock);
	}
	a->exited = 1;
	notify(a);
	pthread_mutex_unlock(&a->lock);
	return NULL;
}

/**
 * @brief Creates the async queue and starts its worker thread.
 *
 * Attaches a browse connection to an already-open broker-mode library,
 * creates a non-blocking close-on-exec pipe and a worker with a 256 KiB
 * stack. Every failure path detaches the browse connection and frees all
 * resources. Disabled mode allocates nothing.
 *
 * @param library Open library; must outlive the queue.
 * @param enabled Zero to disable async browsing entirely.
 * @return New queue owned by the caller (release with sb_music_async_stop()
 *         and sb_music_async_destroy()), or NULL when disabled, when the
 *         library is NULL or refuses the attach, or on allocation failure.
 */
sb_music_async *sb_music_async_start(sb_music_library *library, int enabled)
{
	if (!enabled || !library || !sb_music_library_browse_attach(library))
		return NULL;
	sb_music_async *a = calloc(1, sizeof *a);
	if (!a) {
		sb_music_library_browse_detach(library);
		return NULL;
	}
	a->library = library;
	if (pthread_mutex_init(&a->lock, NULL)) {
		free(a);
		sb_music_library_browse_detach(library);
		return NULL;
	}
	if (pthread_cond_init(&a->wake, NULL)) {
		pthread_mutex_destroy(&a->lock);
		free(a);
		sb_music_library_browse_detach(library);
		return NULL;
	}
	if (pipe(a->pipe))
		goto fail;
	for (unsigned i = 0; i < 2; i++)
		if (fcntl(a->pipe[i], F_SETFL, O_NONBLOCK) < 0 ||
		    fcntl(a->pipe[i], F_SETFD, FD_CLOEXEC) < 0)
			goto fail_pipe;
	pthread_attr_t attr;
	if (pthread_attr_init(&attr))
		goto fail_pipe;
	int rc = pthread_attr_setstacksize(&attr, 256 * 1024);
	if (!rc)
		rc = pthread_create(&a->thread, &attr, worker, a);
	pthread_attr_destroy(&attr);
	if (rc)
		goto fail_pipe;
	return a;
fail_pipe:
	close(a->pipe[0]);
	close(a->pipe[1]);
fail:
	pthread_cond_destroy(&a->wake);
	pthread_mutex_destroy(&a->lock);
	free(a);
	sb_music_library_browse_detach(library);
	return NULL;
}

/**
 * @brief Returns the descriptor that becomes readable when a result is ready.
 *
 * The descriptor stays owned by the queue; callers only poll it and then
 * call sb_music_async_poll(), which consumes the readiness byte.
 *
 * @param a Async queue, or NULL.
 * @return Read end of the notification pipe, or -1 when a is NULL.
 */
int sb_music_async_fd(const sb_music_async *a)
{
	return a ? a->pipe[0] : -1;
}

/**
 * @brief Queues a read-only library request in a free slot.
 *
 * Only BROWSE, DETAIL, BROWSE_SUMMARY, REFRESH and SOURCE operations are
 * accepted. The request is copied. Never blocks: a contended lock reports
 * SB_ML_BUSY.
 *
 * @param a Async queue.
 * @param request Request to copy into the slot.
 * @param deadline Absolute monotonic deadline in milliseconds; must be in
 *                 the future and at most 5000 ms away.
 * @param id Receives the new non-zero job id on success.
 * @return SB_ML_OK when queued, SB_ML_INVALID for bad arguments, an
 *         unsupported operation or deadline, SB_ML_BUSY when the lock is
 *         contended, every slot is in use, or the queue is stopping.
 */
sb_ml_status sb_music_async_submit(sb_music_async *a,
				   const sb_ml_request *request,
				   uint64_t deadline,
				   uint64_t *id)
{
	uint64_t now = now_ms();
	if (!a || !request || !id || deadline <= now || deadline - now > 5000 ||
	    (request->operation != SB_ML_BROWSE &&
	     request->operation != SB_ML_DETAIL &&
	     request->operation != SB_ML_BROWSE_SUMMARY &&
	     request->operation != SB_ML_REFRESH &&
	     request->operation != SB_ML_SOURCE))
		return SB_ML_INVALID;
	if (pthread_mutex_trylock(&a->lock))
		return SB_ML_BUSY;
	sb_ml_status s = SB_ML_BUSY;
	unsigned count = 0;
	for (unsigned i = 0; i < SB_ASYNC_SLOTS; i++)
		if (a->jobs[i].state)
			count++;
	if (!a->stop && a->counter < UINT64_MAX)
		for (unsigned i = 0; i < SB_ASYNC_SLOTS; i++)
			if (!a->jobs[i].state) {
				job *j = &a->jobs[i];
				memset(j, 0, sizeof *j);
				j->request = *request;
				j->id = ++a->counter;
				j->deadline = deadline;
				j->state = WAITING;
				*id = j->id;
				s = SB_ML_OK;
				if (count + 1 > a->peak)
					a->peak = count + 1;
				pthread_cond_signal(&a->wake);
				break;
			}
	pthread_mutex_unlock(&a->lock);
	return s;
}

/**
 * @brief Collects the result of a job if it is finished or expired.
 *
 * A READY job before its deadline is copied out and its slot freed. Past the
 * deadline a synthetic SB_ML_CANCELLED result is returned; a still-running
 * job is marked cancelled and the library browse is interrupted outside the
 * lock. Never blocks on the lock.
 *
 * @param a Async queue.
 * @param id Job id from sb_music_async_submit().
 * @param out Receives the result when SB_ML_OK is returned.
 * @return SB_ML_OK when out holds a final result (possibly CANCELLED),
 *         SB_ML_BUSY while the job is pending or the lock is contended,
 *         SB_ML_STALE for an unknown or already-cancelled id, SB_ML_INVALID
 *         for bad arguments.
 */
sb_ml_status
sb_music_async_poll(sb_music_async *a, uint64_t id, sb_ml_result *out)
{
	if (!a || !id || !out)
		return SB_ML_INVALID;
	if (pthread_mutex_trylock(&a->lock))
		return SB_ML_BUSY;
	sb_ml_status s = SB_ML_STALE;
	uint64_t cancel = 0;
	for (unsigned i = 0; i < SB_ASYNC_SLOTS; i++)
		if (a->jobs[i].state && a->jobs[i].id == id) {
			job *j = &a->jobs[i];
			s = SB_ML_BUSY;
			if (j->cancelled) {
				s = SB_ML_STALE;
				break;
			}
			if (j->state == READY && now_ms() < j->deadline) {
				*out = j->result;
				j->state = FREE;
				drain(a);
				s = SB_ML_OK;
			} else if (now_ms() >= j->deadline) {
				if (j->state == READY)
					drain(a);
				memset(out, 0, sizeof *out);
				out->request_id = id;
				out->status = SB_ML_CANCELLED;
				out->operation = j->request.operation;
				if (j->state == RUNNING) {
					j->cancelled = 1;
					cancel = id;
				} else
					j->state = FREE;
				s = SB_ML_OK;
			}
			break;
		}
	pthread_mutex_unlock(&a->lock);
	if (cancel)
		(void)sb_music_library_cancel_browse(a->library, cancel);
	return s;
}

/**
 * @brief Abandons a job so its result is never delivered.
 *
 * Queued or ready jobs are freed immediately. A running job is flagged so
 * the worker frees it, and its library browse is interrupted outside the
 * lock.
 *
 * @param a Async queue.
 * @param id Job id to cancel.
 * @return SB_ML_OK when the job was found, SB_ML_STALE when it was not,
 *         SB_ML_BUSY when the lock is contended, SB_ML_INVALID for bad
 *         arguments.
 */
sb_ml_status sb_music_async_cancel(sb_music_async *a, uint64_t id)
{
	if (!a || !id)
		return SB_ML_INVALID;
	if (pthread_mutex_trylock(&a->lock))
		return SB_ML_BUSY;
	sb_ml_status s = SB_ML_STALE;
	int active = 0;
	for (unsigned i = 0; i < SB_ASYNC_SLOTS; i++)
		if (a->jobs[i].state && a->jobs[i].id == id) {
			job *j = &a->jobs[i];
			active = j->state == RUNNING;
			if (active)
				j->cancelled = 1;
			else {
				if (j->state == READY)
					drain(a);
				j->state = FREE;
			}
			s = SB_ML_OK;
			break;
		}
	pthread_mutex_unlock(&a->lock);
	if (active)
		(void)sb_music_library_cancel_browse(a->library, id);
	return s;
}

/**
 * @brief Asks the worker to exit and drops all pending jobs.
 *
 * Non-running slots are freed, the running job (if any) is cancelled in the
 * library, and the worker is woken. The worker exits after its current job;
 * poll sb_music_async_fd() and retry sb_music_async_destroy() until it
 * succeeds.
 *
 * @param a Async queue.
 * @return SB_ML_OK once stop is requested, SB_ML_BUSY when the lock is
 *         contended (retry), SB_ML_INVALID when a is NULL.
 */
sb_ml_status sb_music_async_stop(sb_music_async *a)
{
	if (!a)
		return SB_ML_INVALID;
	if (pthread_mutex_trylock(&a->lock))
		return SB_ML_BUSY;
	a->stop = 1;
	uint64_t cancel = 0;
	for (unsigned i = 0; i < SB_ASYNC_SLOTS; i++) {
		job *j = &a->jobs[i];
		if (j->state == RUNNING) {
			j->cancelled = 1;
			cancel = j->id;
		} else
			j->state = FREE;
	}
	pthread_cond_signal(&a->wake);
	pthread_mutex_unlock(&a->lock);
	if (cancel)
		(void)sb_music_library_cancel_browse(a->library, cancel);
	return SB_ML_OK;
}

/**
 * @brief Joins the exited worker and frees the queue.
 *
 * Closes both pipe ends and detaches the browse connection from the library.
 * Must follow sb_music_async_stop(); a is freed only on SB_ML_OK.
 *
 * @param a Async queue.
 * @return SB_ML_OK when freed, SB_ML_BUSY while the worker has not exited
 *         or the lock is contended, SB_ML_INVALID when a is NULL.
 */
sb_ml_status sb_music_async_destroy(sb_music_async *a)
{
	if (!a)
		return SB_ML_INVALID;
	if (pthread_mutex_trylock(&a->lock))
		return SB_ML_BUSY;
	int safe = a->exited;
	pthread_mutex_unlock(&a->lock);
	if (!safe)
		return SB_ML_BUSY;
	pthread_join(a->thread, NULL);
	close(a->pipe[0]);
	close(a->pipe[1]);
	pthread_cond_destroy(&a->wake);
	pthread_mutex_destroy(&a->lock);
	sb_music_library_browse_detach(a->library);
	free(a);
	return SB_ML_OK;
}

/**
 * @brief Returns the highest number of simultaneously occupied slots.
 *
 * @param a Async queue, or NULL.
 * @return Peak slot usage since start, or 0 when a is NULL or the lock is
 *         contended.
 */
unsigned sb_music_async_peak(sb_music_async *a)
{
	if (!a || pthread_mutex_trylock(&a->lock))
		return 0;
	unsigned n = a->peak;
	pthread_mutex_unlock(&a->lock);
	return n;
}
