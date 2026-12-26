/* Applet compatibility helpers shared by the applet installer paths: version
 * comparison, device/firmware range matching and the applet source snapshot
 * path and change stamp. Header-only. */
#ifndef SB_APPLET_COMPAT_H
#define SB_APPLET_COMPAT_H
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

/**
 * @brief Compares two version strings component by component.
 *
 * Separator characters (".", "_", "-", "+") are skipped. Runs of digits are
 * compared by magnitude after stripping leading zeros (length first, then
 * memcmp), never by converting to a machine integer, so arbitrarily long
 * numbers cannot overflow. Other characters compare as unsigned bytes.
 *
 * @param a First version string; must not be NULL.
 * @param b Second version string; must not be NULL.
 * @return 1 when a is newer, -1 when b is newer, 0 when they are equal.
 */
static inline int sb_applet_version_compare(const char *a, const char *b)
{
	while (*a || *b) {
		while (*a && strchr("._-+", *a))
			a++;
		while (*b && strchr("._-+", *b))
			b++;
		if (isdigit((unsigned char)*a) && isdigit((unsigned char)*b)) {
			const char *ae = a, *be = b;
			while (isdigit((unsigned char)*ae))
				ae++;
			while (isdigit((unsigned char)*be))
				be++;
			while (a < ae && *a == '0')
				a++;
			while (b < be && *b == '0')
				b++;
			if (ae - a != be - b)
				return ae - a > be - b ? 1 : -1;
			int n = memcmp(a, b, (size_t)(ae - a));
			if (n)
				return n > 0 ? 1 : -1;
			a = ae;
			b = be;
		} else {
			if (!*a || !*b)
				return *a ? 1 : *b ? -1 : 0;
			if (*a != *b)
				return (unsigned char)*a > (unsigned char)*b
					       ? 1
					       : -1;
			a++;
			b++;
		}
	}
	return 0;
}

/**
 * @brief Checks a firmware version against one end of a version range.
 *
 * An empty bound or "*" always matches. A bound containing "*" (for example
 * "7.7.*") is treated as a prefix: the text before the "*" (minus a trailing
 * ".") is compared with the same number of leading components of v, so any
 * 7.7.x satisfies both an upper and a lower bound of "7.7.*". Prefixes of 64
 * bytes or more never match.
 *
 * @param v Firmware version to test.
 * @param bound Minimum or maximum version, optionally with a "*" wildcard.
 * @param upper Non-zero to treat bound as a maximum (v <= bound), zero to
 *              treat it as a minimum (v >= bound).
 * @return 1 when v satisfies the bound, 0 otherwise.
 */
static inline int sb_applet_bound(const char *v, const char *bound, int upper)
{
	if (!*bound || !strcmp(bound, "*"))
		return 1;
	const char *wild = strchr(bound, '*');
	if (wild) {
		size_t n = (size_t)(wild - bound);
		if (n && bound[n - 1] == '.')
			n--;
		char prefix[64], vp[64];
		if (n >= sizeof prefix)
			return 0;
		memcpy(prefix, bound, n);
		prefix[n] = 0;
		size_t j = 0;
		unsigned dots = 0, need = 0;
		for (size_t i = 0; i < n; i++)
			if (bound[i] == '.')
				need++;
		while (v[j] && j + 1 < sizeof vp) {
			if (v[j] == '.' && dots++ == need)
				break;
			vp[j] = v[j];
			j++;
		}
		vp[j] = 0;
		int c = sb_applet_version_compare(vp, prefix);
		return upper ? c <= 0 : c >= 0;
	}
	int c = sb_applet_version_compare(v, bound);
	return upper ? c <= 0 : c >= 0;
}

/**
 * @brief Decides whether an applet may be installed on this device.
 *
 * @param target "|"-separated list of device names the applet supports; an
 *               empty string or "*" matches every device.
 * @param device Name of the running device, compared exactly.
 * @param min Minimum firmware version (see sb_applet_bound()).
 * @param max Maximum firmware version (see sb_applet_bound()).
 * @param fw Running firmware version; an empty string skips the range check.
 * @return 1 when the device matches and fw lies within [min, max], else 0.
 */
static inline int sb_applet_compatible(const char *target,
				       const char *device,
				       const char *min,
				       const char *max,
				       const char *fw)
{
	int ok = !*target || !strcmp(target, "*");
	const char *p = target;
	while (*p) {
		const char *e = strchr(p, '|');
		size_t n = e ? (size_t)(e - p) : strlen(p);
		if (n == strlen(device) && !memcmp(p, device, n))
			ok = 1;
		if (!e)
			break;
		p = e + 1;
	}
	return ok && (!*fw || (sb_applet_bound(fw, min, 0) &&
			       sb_applet_bound(fw, max, 1)));
}

/**
 * @brief Builds the path of applet-sources.json next to a config file.
 *
 * The result is the directory part of config followed by
 * "applet-sources.json", or just "applet-sources.json" when config has no
 * "/". Output longer than cap is truncated by snprintf.
 *
 * @param config Path of the applet configuration file.
 * @param out Receives the NUL-terminated snapshot path.
 * @param cap Size of out in bytes.
 */
static inline void
sb_applet_snapshot_path(const char *config, char *out, size_t cap)
{
	const char *s = strrchr(config, '/');
	snprintf(out,
		 cap,
		 "%.*s%sapplet-sources.json",
		 s ? (int)(s - config) : 0,
		 config,
		 s ? "/" : "");
}

/**
 * @brief Formats a change stamp for a file from its stat metadata.
 *
 * The stamp is "inode:size:mtime:ctime" and changes whenever the file is
 * replaced or rewritten, so callers can detect a modified configuration.
 *
 * @param path File to stat (symlinks are followed).
 * @param out Receives the NUL-terminated stamp; truncated if cap is small.
 * @param cap Size of out in bytes.
 * @return 0 on success, -1 when stat() fails (errno set, out untouched).
 */
static inline int
sb_applet_config_stamp(const char *path, char *out, size_t cap)
{
	struct stat s;
	if (stat(path, &s))
		return -1;
	snprintf(out,
		 cap,
		 "%llu:%llu:%llu:%llu",
		 (unsigned long long)s.st_ino,
		 (unsigned long long)s.st_size,
		 (unsigned long long)s.st_mtime,
		 (unsigned long long)s.st_ctime);
	return 0;
}
#endif
