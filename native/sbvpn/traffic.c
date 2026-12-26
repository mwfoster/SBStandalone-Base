/* Native, memory-only accounting for the owned TUN interface. */
#include "traffic.h"
#include "mongoose.h"
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

/**
 * @brief Adds two counters, saturating at UINT64_MAX instead of wrapping.
 *
 * @param a First addend.
 * @param b Second addend.
 * @return a + b, or UINT64_MAX on overflow.
 */
static uint64_t add(uint64_t a, uint64_t b)
{
	return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}

/**
 * @brief Parses one unsigned decimal counter as found in sysfs or procfs.
 *
 * Leading blanks and trailing whitespace (including a newline) are allowed;
 * signs and any other trailing text are rejected.
 *
 * @param s     Text to parse; NULL is rejected.
 * @param value Receives the counter; untouched on failure.
 * @return 0 on success, -1 on malformed input or overflow.
 */
int vpn_traffic_counter(const char *s, uint64_t *value)
{
	if (!s || !value)
		return -1;
	while (*s == ' ' || *s == '\t')
		s++;
	if (!isdigit((unsigned char)*s))
		return -1;
	errno = 0;
	char *end;
	unsigned long long v = strtoull(s, &end, 10);
	if (errno == ERANGE)
		return -1;
	while (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n')
		end++;
	if (*end)
		return -1;
	*value = (uint64_t)v;
	return 0;
}

/**
 * @brief Checks that an interface name is safe to use in a sysfs path.
 *
 * @param name Interface name; NULL is rejected.
 * @return 1 when name is 1-15 characters of [A-Za-z0-9_.-] and not "." or
 *         "..", otherwise 0.
 */
static int valid_interface(const char *name)
{
	return name && *name && strlen(name) < 16 &&
	       strspn(name,
		      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123"
		      "456789_.-") == strlen(name) &&
	       strcmp(name, ".") && strcmp(name, "..");
}

/**
 * @brief Extracts one interface's counters from /proc/net/dev text.
 *
 * The matching line must contain exactly 16 numeric fields; receive bytes
 * and packets are fields 0 and 1, transmit bytes and packets fields 8 and 9.
 *
 * @param text NUL-terminated contents of /proc/net/dev.
 * @param name Interface to look up; must pass valid_interface().
 * @param out  Receives the counters with source set to 2 (procfs); the
 *             index field is zeroed. Untouched on failure.
 * @return 0 when the interface line was found and parsed, -1 otherwise.
 */
int vpn_traffic_proc(const char *text, const char *name, VpnTrafficSample *out)
{
	if (!text || !out || !valid_interface(name))
		return -1;
	for (const char *line = text; *line;) {
		const char *end = strchr(line, '\n');
		if (!end)
			end = line + strlen(line);
		const char *p = line;
		while (p < end && isspace((unsigned char)*p))
			p++;
		const char *colon = memchr(p, ':', (size_t)(end - p));
		if (colon && (size_t)(colon - p) == strlen(name) &&
		    !memcmp(p, name, strlen(name))) {
			uint64_t fields[16];
			p = colon + 1;
			for (unsigned i = 0; i < 16; i++) {
				while (p < end && isspace((unsigned char)*p))
					p++;
				const char *start = p;
				while (p < end && isdigit((unsigned char)*p))
					p++;
				size_t n = (size_t)(p - start);
				if (!n || n > 20 ||
				    (p < end && !isspace((unsigned char)*p)))
					return -1;
				char number[21];
				memcpy(number, start, n);
				number[n] = 0;
				if (vpn_traffic_counter(number, &fields[i]))
					return -1;
			}
			while (p < end && isspace((unsigned char)*p))
				p++;
			if (p != end)
				return -1;
			memset(out, 0, sizeof *out);
			out->rx = fields[0];
			out->rx_packets = fields[1];
			out->tx = fields[8];
			out->tx_packets = fields[9];
			out->source = 2;
			return 0;
		}
		line = *end ? end + 1 : end;
	}
	return -1;
}

/**
 * @brief Reads one counter from /sys/class/net/NAME/statistics/FIELD.
 *
 * @param name  Interface name, already validated.
 * @param field Statistics file name, such as "rx_bytes".
 * @param out   Receives the counter value.
 * @return 0 on success, -1 when the file cannot be read completely or does
 *         not hold a valid counter.
 */
static int read_counter(const char *name, const char *field, uint64_t *out)
{
	char path[128], buffer[64];
	snprintf(path,
		 sizeof path,
		 "/sys/class/net/%s/statistics/%s",
		 name,
		 field);
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	size_t n = fread(buffer, 1, sizeof buffer - 1, f);
	int failed = ferror(f) || !feof(f);
	fclose(f);
	buffer[n] = 0;
	return failed ? -1 : vpn_traffic_counter(buffer, out);
}

/**
 * @brief Samples the byte and packet counters of a network interface.
 *
 * Tries sysfs first and falls back to /proc/net/dev unless a source is
 * pinned. The interface index is read before and after sampling, and the
 * sample is discarded if the interface disappeared or was recreated in
 * between.
 *
 * @param name   Interface name; must pass valid_interface().
 * @param source 1 to use only sysfs, 2 to use only procfs, any other value
 *               to try sysfs and then procfs.
 * @param out    Receives the sample, including the interface index and the
 *               source used. Untouched on failure.
 * @return 0 on success, -1 on failure.
 */
int vpn_traffic_read(const char *name, int source, VpnTrafficSample *out)
{
	if (!valid_interface(name))
		return -1;
	unsigned before = if_nametoindex(name);
	if (!before)
		return -1;
	VpnTrafficSample sample;
	memset(&sample, 0, sizeof sample);
	int ok = -1;
	if (source != 2 && !read_counter(name, "rx_bytes", &sample.rx) &&
	    !read_counter(name, "tx_bytes", &sample.tx) &&
	    !read_counter(name, "rx_packets", &sample.rx_packets) &&
	    !read_counter(name, "tx_packets", &sample.tx_packets)) {
		sample.source = 1;
		ok = 0;
	}
	if (ok && source != 1) {
		FILE *f = fopen("/proc/net/dev", "r");
		if (!f)
			return -1;
		char text[16384];
		size_t n = fread(text, 1, sizeof text - 1, f);
		int failed = ferror(f) || !feof(f);
		fclose(f);
		text[n] = 0;
		if (!failed)
			ok = vpn_traffic_proc(text, name, &sample);
	}
	unsigned after = if_nametoindex(name);
	if (ok || before != after)
		return -1;
	sample.index = after;
	*out = sample;
	return 0;
}

/**
 * @brief Reports the width of the kernel's interface counters.
 *
 * The measured 2.6.26 kernel exports net_device_stats unsigned longs, so
 * its counters wrap at the native word size. Modern Linux's sysfs/proc
 * implementation exports 64-bit link stats.
 *
 * @return 32 on a 32-bit 2.6.26 kernel (the bit width of unsigned long),
 *         otherwise 64.
 */
int vpn_traffic_bits(void)
{
	struct utsname u;
	/* The measured 2.6.26 kernel exports net_device_stats unsigned longs.
	 * Modern Linux's sysfs/proc implementation exports 64-bit link stats.
	 */
	if (!uname(&u) && !strncmp(u.release, "2.6.26", sizeof "2.6.26" - 1))
		return (int)(sizeof(unsigned long) * CHAR_BIT);
	return 64;
}

/**
 * @brief Starts a new accounting session, discarding all previous totals.
 *
 * The session number is incremented and every other field is reset; the
 * session is not running until vpn_traffic_attach() is called.
 *
 * @param t       Accounting state to reset.
 * @param profile Profile identifier, truncated to 32 characters.
 * @param reason  Why the interval started, truncated to 23 characters.
 * @param now     Monotonic start time in milliseconds.
 * @param wall    Wall-clock start time in seconds since the epoch.
 */
void vpn_traffic_begin(VpnTraffic *t,
		       const char *profile,
		       const char *reason,
		       uint64_t now,
		       int64_t wall)
{
	unsigned session = t->session + 1;
	memset(t, 0, sizeof *t);
	t->session = session;
	t->started_ms = now;
	t->started_at = wall;
	snprintf(t->profile, sizeof t->profile, "%s", profile);
	snprintf(t->reason, sizeof t->reason, "%s", reason);
}

/**
 * @brief Binds the running session to a newly created tunnel interface.
 *
 * Totals are kept; the previous sample, pinned counter source and rate
 * state are cleared so the next sample starts a fresh baseline.
 *
 * @param t    Accounting state to update.
 * @param name Tunnel interface name, truncated to 15 characters.
 * @param bits Counter width from vpn_traffic_bits(), used to detect wraps.
 */
void vpn_traffic_attach(VpnTraffic *t, const char *name, int bits)
{
	snprintf(t->interface, sizeof t->interface, "%s", name);
	t->counter_bits = bits;
	t->running = 1;
	t->completed = 0;
	t->source = 0;
	t->have_previous = 0;
	t->rx_rate = t->tx_rate = 0;
	t->rate_ms = 0;
	t->rate_ready = 0;
}

/**
 * @brief Stops collecting samples while keeping the session totals.
 *
 * @param t         Accounting state to update.
 * @param completed Non-zero when the session ended normally and its totals
 *                  are final.
 */
void vpn_traffic_pause(VpnTraffic *t, int completed)
{
	t->running = 0;
	t->completed = completed;
	t->have_previous = 0;
	t->rate_ms = 0;
	t->rate_ready = 0;
	t->rx_rate = t->tx_rate = 0;
}

/**
 * @brief Records that the latest counter sample could not be taken.
 *
 * Marks the data unavailable and clears the current rates and the rate
 * baseline; totals are kept.
 *
 * @param t Accounting state to update.
 */
void vpn_traffic_missing(VpnTraffic *t)
{
	t->sample_failed = 1;
	t->rx_rate = t->tx_rate = 0;
	t->rate_ms = 0;
	t->rate_ready = 0;
}

/**
 * @brief Computes the increase of a counter between two samples.
 *
 * A small boundary crossing is a wrap; other decreases are resets. A
 * decrease counts as a wrap only when the old value was within 64 MiB of
 * the counter's maximum (for the given width) and the new value is below
 * 64 MiB.
 *
 * @param current Counter value in the new sample.
 * @param old     Counter value in the previous sample.
 * @param bits    Counter width in bits (32 or 64).
 * @param reset   Set to 1 when the decrease is treated as a counter reset;
 *                otherwise left unchanged.
 * @param wrap    Set to 1 when the decrease is treated as a wrap; otherwise
 *                left unchanged.
 * @return Increase since the previous sample; after a reset, current
 *         itself.
 */
static uint64_t
delta(uint64_t current, uint64_t old, int bits, int *reset, int *wrap)
{
	if (current >= old)
		return current - old;
	/* A small boundary crossing is a wrap; other decreases are resets. */
	if (bits == 32 && old >= UINT32_MAX - 67108864u && old <= UINT32_MAX &&
	    current < 67108864u) {
		*wrap = 1;
		return (uint64_t)UINT32_MAX - old + 1 + current;
	}
	if (bits == 64 && old >= UINT64_MAX - 67108864u &&
	    current < 67108864u) {
		*wrap = 1;
		return UINT64_MAX - old + 1 + current;
	}
	*reset = 1;
	return current;
}

/**
 * @brief Converts a byte count over an interval into bytes per second.
 *
 * Splits the division to avoid overflowing the intermediate product.
 *
 * @param bytes   Bytes transferred in the interval.
 * @param elapsed Interval length in milliseconds.
 * @return Bytes per second, 0 when elapsed is 0 or too large, or
 *         UINT64_MAX when the result would overflow.
 */
static uint64_t rate(uint64_t bytes, uint64_t elapsed)
{
	if (!elapsed || elapsed > UINT64_MAX / 1000)
		return 0;
	if (bytes / elapsed > UINT64_MAX / 1000)
		return UINT64_MAX;
	return bytes / elapsed * 1000 + (bytes % elapsed) * 1000 / elapsed;
}

/**
 * @brief Folds a new counter sample into the session totals and rates.
 *
 * Ignored while the session is not running. A sample from a different
 * source than the pinned one is treated as missing. The first sample after
 * attach, or one from a recreated interface (different index), is added in
 * full and counts as a reset when a previous sample existed. Counter
 * decreases are classified as wraps or resets by delta(). Rates are
 * recomputed at most every 500 ms and are zeroed when either direction
 * exceeds 1 GiB/s, which indicates an anomalous reset rather than traffic.
 *
 * @param t    Accounting state to update.
 * @param s    New sample from vpn_traffic_read().
 * @param now  Monotonic sample time in milliseconds.
 * @param wall Wall-clock sample time in seconds since the epoch.
 */
void vpn_traffic_update(VpnTraffic *t,
			const VpnTrafficSample *s,
			uint64_t now,
			int64_t wall)
{
	if (!t->running)
		return;
	if (t->source && s->source != t->source) {
		vpn_traffic_missing(t);
		return;
	}
	int fresh = !t->have_previous || s->index != t->previous.index,
	    reset = 0, wrap = 0;
	uint64_t dr = fresh ? s->rx
			    : delta(s->rx,
				    t->previous.rx,
				    t->counter_bits,
				    &reset,
				    &wrap);
	uint64_t dt = fresh ? s->tx
			    : delta(s->tx,
				    t->previous.tx,
				    t->counter_bits,
				    &reset,
				    &wrap);
	uint64_t dp = fresh ? s->rx_packets
			    : delta(s->rx_packets,
				    t->previous.rx_packets,
				    t->counter_bits,
				    &reset,
				    &wrap);
	uint64_t dq = fresh ? s->tx_packets
			    : delta(s->tx_packets,
				    t->previous.tx_packets,
				    t->counter_bits,
				    &reset,
				    &wrap);
	if (t->have_previous && fresh)
		t->resets++;
	if (reset)
		t->resets++;
	if (wrap)
		t->wraps++;
	t->rx = add(t->rx, dr);
	t->tx = add(t->tx, dt);
	t->rx_packets = add(t->rx_packets, dp);
	t->tx_packets = add(t->tx_packets, dq);
	if (fresh || reset || now < t->sampled_ms) {
		t->rx_rate = t->tx_rate = 0;
		t->rate_ms = now;
		t->rate_ready = 1;
		t->rate_rx = t->rx;
		t->rate_tx = t->tx;
	} else if (t->rate_ready && now > t->rate_ms &&
		   now - t->rate_ms >= 500) {
		t->rx_rate = rate(t->rx - t->rate_rx, now - t->rate_ms);
		t->tx_rate = rate(t->tx - t->rate_tx, now - t->rate_ms);
		/* Reject rate spikes after anomalous resets without fabricating
		 * bandwidth. */
		if (t->rx_rate > 1073741824u || t->tx_rate > 1073741824u)
			t->rx_rate = t->tx_rate = 0;
		t->rate_ms = now;
		t->rate_ready = 1;
		t->rate_rx = t->rx;
		t->rate_tx = t->tx;
	} else if (!t->rate_ready) {
		t->rate_ms = now;
		t->rate_ready = 1;
		t->rate_rx = t->rx;
		t->rate_tx = t->tx;
	}
	t->sample_failed = 0;
	t->source = s->source;
	t->previous = *s;
	t->sampled_ms = now;
	t->sampled_at = wall;
	t->has_sample = t->have_previous = 1;
}

/**
 * @brief Formats the accounting state as a JSON object for the API.
 *
 * Data is reported as available when a successful sample exists and, for a
 * running session, is at most 6 seconds old. Rates are reported as 0 unless
 * the data is available and the session is running.
 *
 * @param t   Accounting state to report.
 * @param now Current monotonic time in milliseconds, used for the sample
 *            age.
 * @return JSON text allocated by mg_mprintf() that the caller must free(),
 *         or NULL on allocation failure.
 */
char *vpn_traffic_json(const VpnTraffic *t, uint64_t now)
{
	uint64_t age = t->has_sample && now >= t->sampled_ms
			       ? (now - t->sampled_ms) / 1000
			       : 0;
	int available =
		t->has_sample && !t->sample_failed && (!t->running || age <= 6);
	return mg_mprintf(
		"{\"available\":%s,\"collecting\":%s,\"completed\":%s,"
		"\"session_id\":%u,\"profile_id\":%m,\"interface\":%m,"
		"\"source\":%m,\"counter_bits\":%d,\"rx_bytes\":%llu,\"tx_"
		"bytes\":%llu,\"total_bytes\":%llu,\"rx_bytes_per_second\":%"
		"llu,\"tx_bytes_per_second\":%llu,\"rx_packets\":%llu,\"tx_"
		"packets\":%llu,\"sampled_at\":%lld,\"sample_age_seconds\":%"
		"llu,\"session_started_at\":%lld,\"interval_reason\":%m,"
		"\"counter_resets\":%u,\"counter_wraps\":%u,\"accounting\":"
		"\"memory_only; new interval after manager restart\"}",
		available ? "true" : "false",
		t->running ? "true" : "false",
		t->completed ? "true" : "false",
		t->session,
		MG_ESC(t->profile),
		MG_ESC(t->interface),
		MG_ESC(t->source == 1	? "sysfs"
		       : t->source == 2 ? "proc_net_dev"
					: "unavailable"),
		t->counter_bits,
		(unsigned long long)t->rx,
		(unsigned long long)t->tx,
		(unsigned long long)add(t->rx, t->tx),
		(unsigned long long)(available && t->running ? t->rx_rate : 0),
		(unsigned long long)(available && t->running ? t->tx_rate : 0),
		(unsigned long long)t->rx_packets,
		(unsigned long long)t->tx_packets,
		(long long)t->sampled_at,
		(unsigned long long)age,
		(long long)t->started_at,
		MG_ESC(t->reason),
		t->resets,
		t->wraps);
}
