/* Regression coverage for old-kernel clock rejection in Mongoose timers.
 * Linker wrappers exercise the actual vendored mg_millis implementation.
 */
#include "mongoose.h"
#include <assert.h>
#include <errno.h>

static int mode, raw_calls, mono_calls, wall_calls, fired;
static uint64_t mono_ms = 123450, raw_ms = 987650, wall_ms = 5000000;

/**
 * @brief Linker wrapper simulating new, old or no monotonic clock support.
 *
 * mode 0 (new kernel): both clocks work. mode 1 (old kernel):
 * CLOCK_MONOTONIC_RAW fails with EINVAL. mode 2: both monotonic clocks fail.
 * Other clock IDs always fail. Calls are counted per clock.
 *
 * @param id Requested kernel clock.
 * @param ts Receives the selected test time.
 * @return 0 on success; -1 with errno EINVAL for an unsupported clock.
 */
int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
	uint64_t ms;
	if (id == CLOCK_MONOTONIC_RAW) {
		raw_calls++;
		if (mode != 0) {
			errno = EINVAL;
			return -1;
		}
		ms = raw_ms;
	} else if (id == CLOCK_MONOTONIC) {
		mono_calls++;
		if (mode == 2) {
			errno = EINVAL;
			return -1;
		}
		ms = mono_ms;
	} else {
		errno = EINVAL;
		return -1;
	}
	ts->tv_sec = (time_t)(ms / 1000);
	ts->tv_nsec = (long)(ms % 1000) * 1000000;
	return 0;
}

/**
 * @brief Linker wrapper supplying the test wall clock.
 *
 * Mongoose should reach this only when both monotonic clocks are
 * unavailable; calls are counted so the test can assert that.
 *
 * @param tv Receives wall_ms as a timeval.
 * @param zone Time zone argument; ignored.
 * @return Always 0.
 */
int __wrap_gettimeofday(struct timeval *tv, void *zone)
{
	(void)zone;
	wall_calls++;
	tv->tv_sec = (time_t)(wall_ms / 1000);
	tv->tv_usec = (long)(wall_ms % 1000) * 1000;
	return 0;
}

/**
 * @brief Counts real Mongoose timer callbacks.
 *
 * @param arg Timer argument; unused.
 */
static void timer_fired(void *arg)
{
	(void)arg;
	fired++;
}

/**
 * @brief Verifies mg_millis() clock selection and timer deadlines.
 *
 * On an old kernel the fallback to CLOCK_MONOTONIC advances, meets a 10 s
 * deadline exactly and ignores wall clock corrections; a 100 ms timer fires
 * on time. On a new kernel CLOCK_MONOTONIC_RAW is used; with no monotonic
 * clock gettimeofday() is used.
 *
 * @return 0 when every assertion holds; aborts otherwise.
 */
int main(void)
{
	struct mg_timer timer, *head = NULL;
	uint64_t deadline;

	mode = 1; /* Linux 2.6.26: RAW returns EINVAL, MONOTONIC works. */
	assert(mg_millis() == mono_ms);
	assert(raw_calls == 1 && mono_calls == 1 && wall_calls == 0);
	deadline = mg_millis() + 10000;
	mono_ms += 9999;
	assert(mg_millis() < deadline);
	mono_ms++;
	assert(mg_millis() == deadline);
	wall_ms =
		1; /* A clock correction must not reset a monotonic deadline. */
	assert(mg_millis() == deadline && wall_calls == 0);

	mg_timer_init(&head, &timer, 100, 0, timer_fired, NULL);
	mg_timer_poll(&head, mg_millis());
	mono_ms += 99;
	mg_timer_poll(&head, mg_millis());
	assert(fired == 0);
	mono_ms++;
	mg_timer_poll(&head, mg_millis());
	assert(fired == 1);
	mg_timer_free(&head, &timer);

	mode = 0;
	mono_calls = 0;
	assert(mg_millis() == raw_ms && mono_calls == 0);
	mode = 2;
	wall_ms = 1234567;
	assert(mg_millis() == wall_ms && wall_calls == 1);
	puts("mongoose-clock-tests-ok");
	return 0;
}
