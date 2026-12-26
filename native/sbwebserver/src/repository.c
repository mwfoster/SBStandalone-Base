/*
 * Installable applet catalog and local ZIP package management.
 *
 * Validates catalog edits and uploads, selects storage and publishes package
 * downloads through http_server.c. The resulting catalog is also read by
 * sbbase to supply Jive's LMS-compatible Applet Installer responses.
 * catalog_sync.c uses its transactional merge to import newer GitHub release
 * entries without replacing device settings, custom applets or local ZIPs.
 */

#define _POSIX_C_SOURCE 200809L
#include "repository.h"
#include "../../common/run_dir.h"
#include "mongoose.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifndef _WIN32
#include <sys/file.h>
#include <sys/statvfs.h>
#include <signal.h>
#endif

#define CONFIG_LIMIT (256u * 1024u)
#define LOCAL_PREFIX "http://127.0.0.1:80/applets/packages/"
#define INTERNAL_RESERVE (1024u * 1024u)

/**
 * @brief Copies an error message into an optional caller buffer.
 *
 * @param out Error buffer; may be NULL.
 * @param cap Size of out in bytes; nothing is written when 0.
 * @param s Message to copy; truncated to fit.
 */
static void err(char *out, size_t cap, const char *s)
{
	if (out && cap)
		snprintf(out, cap, "%s", s);
}

/**
 * @brief Returns the directory that holds config.json and the catalog lock.
 *
 * @return SBWEBSERVER_CONFIG_DIR when set and non-empty, otherwise
 *         "/mnt/storage/standalonebase"; never NULL.
 */
static const char *config_dir(void)
{
	const char *p = getenv("SBWEBSERVER_CONFIG_DIR");
	return p && *p ? p : "/mnt/storage/standalonebase";
}

/**
 * @brief Returns the path of the applet catalog file (config.json).
 *
 * @return SB_CATALOG_CONFIG when set and non-empty, otherwise a pointer to a
 *         static buffer holding <config_dir>/config.json that is overwritten by
 *         the next call; never NULL.
 */
const char *repo_config_path(void)
{
	static char p[512];
	const char *e = getenv("SB_CATALOG_CONFIG");
	if (e && *e)
		return e;
	snprintf(p, sizeof p, "%s/config.json", config_dir());
	return p;
}

static int mounted_sbdata(void);

/**
 * @brief Checks whether a path names an existing directory (following
 * symlinks).
 *
 * @param p Path to check.
 * @return 1 when p is a directory, otherwise 0.
 */
static int is_dir(const char *p)
{
	struct stat s;
	return !stat(p, &s) && S_ISDIR(s.st_mode);
}

/**
 * @brief Returns the directory that holds uploaded packages and temporary
 * files.
 *
 * Uses SB_REPOSITORY_ROOT or SB_REPOSITORY_INTERNAL_ROOT when set; otherwise
 * prefers an existing repository on Extended Storage, then one on internal
 * storage, then Extended Storage when it is mounted, else internal storage. The
 * directory may not exist yet.
 *
 * @return Pointer to an environment value or string literal; never NULL.
 */
const char *repo_root(void)
{
	const char *e = getenv("SB_REPOSITORY_ROOT");
	if (e && *e)
		return e;
	e = getenv("SB_REPOSITORY_INTERNAL_ROOT");
	if (e && *e)
		return e;
	if (is_dir("/mnt/sbdata/applet-repository"))
		return "/mnt/sbdata/applet-repository";
	if (is_dir("/mnt/storage/standalonebase/applet-repository"))
		return "/mnt/storage/standalonebase/applet-repository";
	return mounted_sbdata()
		       ? "/mnt/sbdata/applet-repository"
		       : "/mnt/storage/standalonebase/applet-repository";
}

/**
 * @brief Creates one directory, treating an existing one as success.
 *
 * @param p Directory path.
 * @param m Permission bits for a new directory.
 * @return 0 on success or when it already exists, -1 on any other error.
 */
static int mkdir_one(const char *p, mode_t m)
{
	return mkdir(p, m) == 0 || errno == EEXIST ? 0 : -1;
}

/**
 * @brief Checks that a string is a valid applet name.
 *
 * @param s Candidate name; may be NULL.
 * @return 1 when s starts with a letter and has at most 63 letters, digits, '_'
 *         or '-'; otherwise 0.
 */
static int safe_name(const char *s)
{
	size_t n = 0;
	if (!s || !isalpha((unsigned char)*s))
		return 0;
	for (; *s; s++, n++)
		if (!(isalnum((unsigned char)*s) || *s == '_' || *s == '-') ||
		    n >= 63)
			return 0;
	return n > 0;
}

/**
 * @brief Checks that a string is a valid applet version.
 *
 * @param s Candidate version; may be NULL.
 * @return 1 when s has 1 to 31 letters, digits, '.', '_', '+' or '-'; otherwise
 *         0.
 */
static int safe_version(const char *s)
{
	size_t n = 0;
	if (!s || !*s)
		return 0;
	for (; *s; s++, n++)
		if (!(isalnum((unsigned char)*s) || strchr("._+-", *s)) ||
		    n >= 31)
			return 0;
	return 1;
}

/**
 * @brief Checks that a string is a 40-character hexadecimal SHA-1 (any letter
 * case).
 *
 * @param s Candidate digest; may be NULL.
 * @return 1 when valid, otherwise 0.
 */
static int sha_valid(const char *s)
{
	int i;
	if (!s || strlen(s) != 40)
		return 0;
	for (i = 0; i < 40; i++)
		if (!isxdigit((unsigned char)s[i]))
			return 0;
	return 1;
}

/**
 * @brief Checks whether a catalog URL points at a locally hosted package.
 *
 * @param u Package URL; may be NULL.
 * @return 1 when u starts with the local package prefix
 *         http://127.0.0.1:80/applets/packages/, otherwise 0.
 */
int repo_is_local_url(const char *u)
{
	return u && strncmp(u, LOCAL_PREFIX, strlen(LOCAL_PREFIX)) == 0;
}

/**
 * @brief Reports whether Extended Storage is mounted at /mnt/sbdata.
 *
 * Looks in /proc/mounts for a UBIFS mount of ubi0:sbdata or /dev/ubi0_5. Always
 * reports true when SB_REPOSITORY_ROOT is set.
 *
 * @return 1 when mounted or overridden, otherwise 0.
 */
static int mounted_sbdata(void)
{
	const char *override = getenv("SB_REPOSITORY_ROOT");
	FILE *f;
	char dev[128], mnt[256], type[32], line[512];
	if (override && *override)
		return 1;
	f = fopen("/proc/mounts", "r");
	if (!f)
		return 0;
	while (fgets(line, sizeof line, f))
		if (sscanf(line, "%127s %255s %31s", dev, mnt, type) == 3 &&
		    !strcmp(mnt, "/mnt/sbdata") &&
		    (!strcmp(type, "sbubifs") || !strcmp(type, "ubifs")) &&
		    (!strcmp(dev, "ubi0:sbdata") ||
		     !strcmp(dev, "/dev/ubi0_5"))) {
			fclose(f);
			return 1;
		}
	fclose(f);
	return 0;
}

/**
 * @brief Computes the largest package upload the repository storage can accept.
 *
 * Uses the free space of the repository root (or of its storage volume when the
 * root does not exist yet), keeps a 1 MiB reserve and caps the result at
 * REPO_MAX_UPLOAD. Always REPO_MAX_UPLOAD on Windows builds.
 *
 * @return Upload limit in bytes, or 0 when storage is unavailable or full.
 */
size_t repo_upload_limit(void)
{
#ifndef _WIN32
	struct statvfs v;
	uint64_t free_bytes;
	const char *p = repo_root();
	if (statvfs(p, &v)) {
		p = mounted_sbdata() ? "/mnt/sbdata" : config_dir();
		if (statvfs(p, &v))
			return 0;
	}
	free_bytes = (uint64_t)v.f_bavail * v.f_frsize;
	if (free_bytes <= INTERNAL_RESERVE)
		return 0;
	free_bytes -= INTERNAL_RESERVE;
	return free_bytes > REPO_MAX_UPLOAD ? REPO_MAX_UPLOAD
					    : (size_t)free_bytes;
#else
	return REPO_MAX_UPLOAD;
#endif
}

/**
 * @brief Creates the repository directories and checks that storage has room.
 *
 * Creates the repository root with its packages and tmp subdirectories (mode
 * 0700), and the internal storage parent when needed.
 *
 * @param reason Buffer that receives the failure reason; may be NULL.
 * @param n Size of reason in bytes.
 * @return 1 when the repository can accept uploads, 0 with reason set
 *         otherwise.
 */
int repo_storage_ready(char *reason, size_t n)
{
	char p[600];
	if (!mounted_sbdata() && !getenv("SB_REPOSITORY_ROOT") &&
	    !getenv("SB_REPOSITORY_INTERNAL_ROOT") &&
	    mkdir_one("/mnt/storage/standalonebase", 0700)) {
		err(reason, n, "Internal storage is unavailable");
		return 0;
	}
	if (mkdir_one(repo_root(), 0700)) {
		err(reason, n, "Cannot create repository directory");
		return 0;
	}
	snprintf(p, sizeof p, "%s/packages", repo_root());
	if (mkdir_one(p, 0700)) {
		err(reason, n, "Cannot create package directory");
		return 0;
	}
	snprintf(p, sizeof p, "%s/tmp", repo_root());
	if (mkdir_one(p, 0700)) {
		err(reason, n, "Cannot create temporary directory");
		return 0;
	}
#ifndef _WIN32
	if (!repo_upload_limit()) {
		err(reason, n, "Insufficient repository storage");
		return 0;
	}
#endif
	return 1;
}

/**
 * @brief Reads a catalog file into a NUL-terminated heap buffer.
 *
 * @param p File path.
 * @param len Receives the file length on success.
 * @return malloc()ed contents owned by the caller, or NULL when the file is
 *         missing, shorter than 2 bytes, larger than 256 KiB or unreadable.
 */
static char *read_file(const char *p, size_t *len)
{
	FILE *f = fopen(p, "rb");
	long z;
	char *b;
	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) || (z = ftell(f)) < 2 ||
	    (size_t)z > CONFIG_LIMIT || fseek(f, 0, SEEK_SET)) {
		fclose(f);
		return NULL;
	}
	b = malloc((size_t)z + 1);
	if (!b) {
		fclose(f);
		return NULL;
	}
	if (fread(b, 1, (size_t)z, f) != (size_t)z) {
		free(b);
		fclose(f);
		return NULL;
	}
	fclose(f);
	b[z] = 0;
	*len = (size_t)z;
	return b;
}

/**
 * @brief Finds the array that follows the first "applets" key in catalog text.
 *
 * A simple scan that matches brackets while skipping strings; it does not
 * validate the rest of the document.
 *
 * @param json NUL-terminated catalog text.
 * @param end Receives a pointer to the matching ']'.
 * @return Pointer to the opening '[', or NULL when not found or unbalanced.
 */
static const char *array_bounds(char *json, char **end)
{
	char *p = strstr(json, "\"applets\"");
	int depth = 0, str = 0, esc = 0;
	if (!p || (p = strchr(p, '[')) == NULL)
		return NULL;
	for (char *q = p; *q; q++) {
		char c = *q;
		if (str) {
			if (esc)
				esc = 0;
			else if (c == '\\')
				esc = 1;
			else if (c == '\"')
				str = 0;
		} else if (c == '\"')
			str = 1;
		else if (c == '[')
			depth++;
		else if (c == ']' && !--depth) {
			*end = q;
			return p;
		}
	}
	return NULL;
}

/**
 * @brief Copies a JSON string member into a fixed buffer, truncating silently.
 *
 * @param obj JSON object to read from.
 * @param key Member name without the "$." prefix.
 * @param out Buffer that receives the value; set to "" when the member is
 *            missing or not a string.
 * @param cap Size of out in bytes.
 */
static void copy_json(struct mg_str obj, const char *key, char *out, size_t cap)
{
	char path[80], *v;
	snprintf(path, sizeof path, "$.%s", key);
	v = mg_json_get_str(obj, path);
	if (v) {
		snprintf(out, cap, "%s", v);
		free(v);
	} else
		out[0] = 0;
}

/**
 * @brief Parses the applets array of a catalog into fixed-size records.
 *
 * Reads the release fields plus max_target_version and source_kind; other
 * members (such as repository_id and source_label) are not read. Every entry
 * needs a name.
 *
 * @param json NUL-terminated catalog text.
 * @param items Array of at least REPO_MAX_APPLETS records.
 * @param count Receives the number of parsed entries.
 * @return 0 on success, -1 when the array is missing or malformed, an entry
 *         lacks a name or there are more than REPO_MAX_APPLETS entries.
 */
static int parse_items(char *json, RepoApplet *items, int *count)
{
	char *end;
	const char *a = array_bounds(json, &end), *p;
	int c = 0;
	if (!a)
		return -1;
	p = a + 1;
	while (p < end) {
		const char *s, *q;
		int d = 0, str = 0, esc = 0;
		while (p < end && *p != '{')
			p++;
		if (p >= end)
			break;
		s = p;
		q = p;
		do {
			char x = *q++;
			if (str) {
				if (esc)
					esc = 0;
				else if (x == '\\')
					esc = 1;
				else if (x == '\"')
					str = 0;
			} else if (x == '\"')
				str = 1;
			else if (x == '{')
				d++;
			else if (x == '}')
				d--;
		} while (q <= end && d);
		if (d || c >= REPO_MAX_APPLETS)
			return -1;
		struct mg_str o = {(char *)s, (size_t)(q - s)};
		RepoApplet *i = &items[c];
		memset(i, 0, sizeof *i);
		copy_json(o, "name", i->name, sizeof i->name);
		copy_json(o, "title", i->title, sizeof i->title);
		copy_json(o, "version", i->version, sizeof i->version);
		copy_json(o, "target", i->target, sizeof i->target);
		copy_json(o,
			  "min_target_version",
			  i->min_target_version,
			  sizeof i->min_target_version);
		copy_json(o, "url", i->url, sizeof i->url);
		copy_json(o, "sha", i->sha, sizeof i->sha);
		copy_json(o, "desc", i->desc, sizeof i->desc);
		copy_json(o, "changes", i->changes, sizeof i->changes);
		copy_json(o, "creator", i->creator, sizeof i->creator);
		copy_json(o, "email", i->email, sizeof i->email);
		copy_json(o,
			  "max_target_version",
			  i->max_target_version,
			  sizeof i->max_target_version);
		copy_json(o,
			  "source_kind",
			  i->source_kind,
			  sizeof i->source_kind);
		if (!i->name[0])
			return -1;
		c++;
		p = q;
	}
	*count = c;
	return 0;
}

/**
 * @brief Writes a string to a stream as a quoted JSON string literal.
 *
 * Escapes quotes, backslashes, LF, CR and tab, and drops other control
 * characters.
 *
 * @param f Output stream.
 * @param s String to write; NULL writes "".
 */
static void js(FILE *f, const char *s)
{
	fputc('"', f);
	for (; s && *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (c == '"' || c == '\\') {
			fputc('\\', f);
			fputc(c, f);
		} else if (c == '\n')
			fputs("\\n", f);
		else if (c == '\r')
			fputs("\\r", f);
		else if (c == '\t')
			fputs("\\t", f);
		else if (c >= 32)
			fputc(c, f);
	}
	fputc('"', f);
}

/**
 * @brief Writes one catalog entry as a JSON object.
 *
 * Writes all fifteen string fields followed by the conflict and blocked flags.
 * No trailing comma or newline is written.
 *
 * @param f Output stream.
 * @param i Entry to write.
 */
static void write_item(FILE *f, const RepoApplet *i)
{
	const char *k[] = {"name",
			   "title",
			   "version",
			   "target",
			   "min_target_version",
			   "url",
			   "sha",
			   "desc",
			   "changes",
			   "creator",
			   "email",
			   "max_target_version",
			   "repository_id",
			   "source_label",
			   "source_kind"};
	const char *v[] = {i->name,
			   i->title,
			   i->version,
			   i->target,
			   i->min_target_version,
			   i->url,
			   i->sha,
			   i->desc,
			   i->changes,
			   i->creator,
			   i->email,
			   i->max_target_version,
			   i->repository_id,
			   i->source_label,
			   i->source_kind};
	fputs("    {\n", f);
	for (int x = 0; x < 15; x++) {
		fprintf(f, "      \"%s\": ", k[x]);
		js(f, v[x]);
		fprintf(f, "%s\n", x == 14 ? "" : ",");
	}
	fprintf(f,
		",\"conflict\":%s,\"blocked\":%s}",
		i->conflict ? "true" : "false",
		i->blocked ? "true" : "false");
}

/**
 * @brief Takes the exclusive catalog lock (<config_dir>/.catalog.lock).
 *
 * Blocks until the flock() is granted. Shared with catalog sync and repository
 * sources so catalog rewrites are serialized.
 *
 * @return Lock descriptor to pass to unlock_config(), or -1 on failure.
 */
static int lock_config(void)
{
	char p[600];
	int fd;
	snprintf(p, sizeof p, "%s/.catalog.lock", config_dir());
	fd = open(p, O_CREAT | O_RDWR, 0600);
	if (fd < 0)
		return -1;
#ifndef _WIN32
	if (flock(fd, LOCK_EX)) {
		close(fd);
		return -1;
	}
#endif
	return fd;
}

/**
 * @brief Releases the catalog lock and closes its descriptor.
 *
 * @param fd Descriptor returned by lock_config().
 */
static void unlock_config(int fd)
{
#ifndef _WIN32
	flock(fd, LOCK_UN);
#endif
	close(fd);
}

/* Remote release metadata is deliberately separate from runtime settings. */
typedef struct {
	struct mg_str object;
	char name[65], target[33], version[33], url[513];
	int pinned;
} CatalogEntry;

static const char *release_fields[] = {"name",
				       "title",
				       "version",
				       "target",
				       "min_target_version",
				       "url",
				       "sha",
				       "desc",
				       "changes",
				       "creator",
				       "email"};

/**
 * @brief Looks up a catalog member name among the fields owned by upstream
 * releases.
 *
 * @param name Member name.
 * @return Index into release_fields, or -1 for local-only fields.
 */
static int release_field(const char *name)
{
	for (unsigned i = 0; i < sizeof release_fields / sizeof *release_fields;
	     i++)
		if (!strcmp(name, release_fields[i]))
			return (int)i;
	return -1;
}

/**
 * @brief Checks whether a raw JSON string contains an escaped NUL character.
 *
 * Rejecting "\u0000" keeps decoded values from being silently cut short in
 * fixed C buffers.
 *
 * @param value Raw JSON string token, including quotes.
 * @return 1 when a \u0000 escape is present, otherwise 0.
 */
static int catalog_string_nul(struct mg_str value)
{
	for (size_t i = 0; i < value.len; i++) {
		if (value.buf[i] != '\\')
			continue;
		i++;
		if (i + 4 < value.len && value.buf[i] == 'u' &&
		    !memcmp(value.buf + i + 1, "0000", 4))
			return 1;
	}
	return 0;
}

/**
 * @brief Validates a catalog document and locates its top-level applets array.
 *
 * Requires a single JSON object with only whitespace after it, no NUL bytes, no
 * raw control characters in strings, no trailing commas (which Mongoose would
 * tolerate) and exactly one top-level "applets" member that is an array.
 *
 * @param json Catalog text; need not be NUL-terminated.
 * @param array Receives the raw array token.
 * @return 0 on success, -1 when the document is not acceptable.
 */
static int catalog_array(struct mg_str json, struct mg_str *array)
{
	int length = 0, offset = mg_json_get(json, "$", &length), found = 0;
	struct mg_str key, value;
	size_t position = 0;
	int string = 0, escape = 0;
	char previous = 0;

	/* Mongoose tolerates trailing commas; persisted catalogs must not. */
	for (size_t i = 0; i < json.len; i++) {
		unsigned char c = (unsigned char)json.buf[i];
		if (string) {
			if (c < 32)
				return -1;
			if (escape)
				escape = 0;
			else if (c == '\\')
				escape = 1;
			else if (c == '"')
				string = 0;
		} else {
			if ((c == '}' || c == ']') && previous == ',')
				return -1;
			if (c == '"')
				string = 1;
		}
		if (!isspace(c))
			previous = (char)c;
	}

	if (offset < 0 || length < 2 || json.buf[offset] != '{' ||
	    memchr(json.buf, 0, json.len))
		return -1;
	for (size_t i = (size_t)(offset + length); i < json.len; i++)
		if (!isspace((unsigned char)json.buf[i]))
			return -1;
	json = mg_str_n(json.buf + offset, (size_t)length);
	while ((position = mg_json_next(json, position, &key, &value))) {
		char *name = mg_json_get_str(key, "$");
		if (!name)
			return -1;
		if (!strcmp(name, "applets")) {
			if (found++ || !value.len || value.buf[0] != '[') {
				free(name);
				return -1;
			}
			*array = value;
		}
		free(name);
	}
	return found == 1 ? 0 : -1;
}

/**
 * @brief Parses and validates the entries of a catalog applets array.
 *
 * Release fields must be unique, untruncated strings without NUL escapes. Each
 * entry needs a safe name, a target and a safe version, and (name, target)
 * pairs must be unique. Remote entries may contain only release fields, must
 * pass external metadata validation, must not use a local package URL, and
 * their URL may contain no spaces, controls or user info. An entry is pinned
 * when it sets catalog_pin or uses a local package URL.
 *
 * @param array Raw applets array token.
 * @param entries Array of at least REPO_MAX_APPLETS entries to fill; each keeps
 *                a reference into the array text.
 * @param count Receives the number of entries.
 * @param remote Nonzero to apply the stricter rules for remote catalogs.
 * @return 0 on success, -1 on any invalid entry or more than REPO_MAX_APPLETS
 *         entries.
 */
static int catalog_entries(struct mg_str array,
			   CatalogEntry *entries,
			   int *count,
			   int remote)
{
	struct mg_str object, key, value;
	size_t position = 0;
	int total = 0;

	while ((position = mg_json_next(array, position, NULL, &object))) {
		RepoApplet item = {0};
		char *fields[] = {item.name,
				  item.title,
				  item.version,
				  item.target,
				  item.min_target_version,
				  item.url,
				  item.sha,
				  item.desc,
				  item.changes,
				  item.creator,
				  item.email};
		size_t sizes[] = {sizeof item.name,
				  sizeof item.title,
				  sizeof item.version,
				  sizeof item.target,
				  sizeof item.min_target_version,
				  sizeof item.url,
				  sizeof item.sha,
				  sizeof item.desc,
				  sizeof item.changes,
				  sizeof item.creator,
				  sizeof item.email};
		unsigned seen = 0;
		size_t field_position = 0;

		if (total == REPO_MAX_APPLETS || !object.len ||
		    object.buf[0] != '{')
			return -1;
		while ((field_position = mg_json_next(
				object, field_position, &key, &value))) {
			char *name = mg_json_get_str(key, "$");
			int field = name ? release_field(name) : -1;
			free(name);
			if (field < 0) {
				if (remote)
					return -1;
				continue;
			}
			char *text = mg_json_get_str(value, "$");
			if (!text || catalog_string_nul(value) ||
			    strlen(text) >= sizes[field] ||
			    (seen & (1u << field))) {
				free(text);
				return -1;
			}
			seen |= 1u << field;
			strcpy(fields[field], text);
			free(text);
		}
		if (!safe_name(item.name) || !item.target[0] ||
		    !safe_version(item.version) ||
		    (remote && (repo_validate_metadata(&item, 1, NULL, 0) ||
				repo_is_local_url(item.url))))
			return -1;
		if (remote) {
			for (const unsigned char *p = (unsigned char *)item.url;
			     *p;
			     p++)
				if (*p <= 32 || *p == 127)
					return -1;
			const char *authority = strstr(item.url, "://") + 3;
			if (!*authority || strchr("/?#", *authority))
				return -1;
			for (const char *p = authority;
			     *p && !strchr("/?#", *p);
			     p++)
				if (*p == '@')
					return -1;
		}
		for (int i = 0; i < total; i++)
			if (!strcmp(entries[i].name, item.name) &&
			    !strcmp(entries[i].target, item.target))
				return -1;
		CatalogEntry *entry = &entries[total++];
		entry->object = object;
		strcpy(entry->name, item.name);
		strcpy(entry->target, item.target);
		strcpy(entry->version, item.version);
		strcpy(entry->url, item.url);
		bool pin = false;
		mg_json_get_bool(object, "$.catalog_pin", &pin);
		entry->pinned = pin || repo_is_local_url(item.url);
	}
	*count = total;
	return 0;
}

/**
 * @brief Compares two dotted numeric release versions such as "1.10.2".
 *
 * Leading zeros are ignored and components are compared by length then digits,
 * so no integer overflow is possible. Missing components count as lower ("1.2"
 * < "1.2.0").
 *
 * @param a First version.
 * @param b Second version.
 * @return 1 when a is newer, -1 when older, 0 when equal, -2 when either
 *         version is not purely numeric (a custom build).
 */
static int release_compare(const char *a, const char *b)
{
	if (!isdigit((unsigned char)*a) || !isdigit((unsigned char)*b))
		return -2;
	for (const char *s = a; *s; s++)
		if ((!isdigit((unsigned char)*s) && *s != '.') ||
		    (*s == '.' && !isdigit((unsigned char)s[1])))
			return -2;
	for (const char *s = b; *s; s++)
		if ((!isdigit((unsigned char)*s) && *s != '.') ||
		    (*s == '.' && !isdigit((unsigned char)s[1])))
			return -2;
	while (*a || *b) {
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
		int order = memcmp(a, b, (size_t)(ae - a));
		if (order)
			return order > 0 ? 1 : -1;
		a = *ae ? ae + 1 : ae;
		b = *be ? be + 1 : be;
	}
	return 0;
}

/**
 * @brief Appends raw text to the 64 KiB catalog output buffer.
 *
 * @param out Output buffer of 65536 bytes; kept NUL-terminated.
 * @param used Current length; advanced on success.
 * @param text Text to append.
 * @return 0 on success, -1 when the result would exceed 65535 bytes.
 */
static int catalog_append(char *out, size_t *used, struct mg_str text)
{
	if (text.len > 65535u - *used)
		return -1;
	memcpy(out + *used, text.buf, text.len);
	*used += text.len;
	out[*used] = 0;
	return 0;
}

/**
 * @brief Writes an upstream entry merged with a local entry's local-only
 * fields.
 *
 * Emits the remote object without its closing brace, then every local member
 * that is not a release field (settings, pins, labels), then "}".
 *
 * @param out Output buffer of 65536 bytes.
 * @param used Current length; advanced on success.
 * @param local Local entry object.
 * @param remote Remote entry object.
 * @return 0 on success, -1 when the buffer is full.
 */
static int catalog_replace(char *out,
			   size_t *used,
			   struct mg_str local,
			   struct mg_str remote)
{
	struct mg_str key, value;
	size_t position = 0;
	if (catalog_append(out, used, mg_str_n(remote.buf, remote.len - 1)))
		return -1;
	while ((position = mg_json_next(local, position, &key, &value))) {
		char *name = mg_json_get_str(key, "$");
		int known = name ? release_field(name) : -1;
		free(name);
		if (known >= 0)
			continue;
		if (catalog_append(out, used, mg_str(",")) ||
		    catalog_append(out, used, key) ||
		    catalog_append(out, used, mg_str(":")) ||
		    catalog_append(out, used, value))
			return -1;
	}
	return catalog_append(out, used, mg_str("}"));
}

/**
 * @brief Atomically replaces config.json with new catalog text.
 *
 * Writes a mkstemp() file beside it with the old file's mode, fsyncs it,
 * renames it into place and fsyncs the directory. The temporary file is removed
 * and the descriptor closed on every failure path.
 *
 * @param data Catalog text.
 * @param length Length of data in bytes.
 * @return 0 on success, -1 on failure (the old catalog stays intact).
 */
static int catalog_commit(const char *data, size_t length)
{
	char path[600];
	struct stat st;
	snprintf(path, sizeof path, "%s.refresh.XXXXXX", repo_config_path());
	int fd = mkstemp(path), failed = 0;
	if (fd < 0)
		return -1;
	if (!stat(repo_config_path(), &st) && fchmod(fd, st.st_mode & 0777))
		failed = 1;
	FILE *stream = fdopen(fd, "wb");
	if (!stream) {
		close(fd);
		unlink(path);
		return -1;
	}
	if (fwrite(data, 1, length, stream) != length || fflush(stream) ||
	    fsync(fd))
		failed = 1;
	if (fclose(stream))
		failed = 1;
	if (failed || rename(path, repo_config_path())) {
		unlink(path);
		return -1;
	}
	fd = open(config_dir(), O_RDONLY);
	if (fd >= 0) {
		fsync(fd);
		close(fd);
	}
	return 0;
}

/**
 * @brief Merges a remote release catalog into the local catalog.
 *
 * Under the catalog lock, upgrades local entries that match a remote entry by
 * name and target when the remote version is numerically newer and the local
 * entry is not pinned, keeping its local-only fields; then appends remote
 * entries that are not present. Custom (non-numeric) or newer local versions
 * are kept. The applets array must stay within 15000 bytes for sbbase's 16 KiB
 * installer response and at most REPO_MAX_APPLETS entries. Rewrites the file
 * and signals sbbase only when something changed.
 *
 * @param json Remote UTF-8 catalog bytes; need not be NUL-terminated.
 * @param length Number of bytes in json (at most 16 KiB).
 * @param changed Receives the number of added or upgraded entries.
 * @param error Receives a generic error message on failure; may be NULL.
 * @param error_size Size of error in bytes.
 * @return 0 on success (including no change), -1 on failure with the catalog
 *         left intact.
 */
int repo_merge_catalog(const char *json,
		       size_t length,
		       int *changed,
		       char *error,
		       size_t error_size)
{
	struct mg_str remote_array, local_array;
	CatalogEntry *entries = calloc(REPO_MAX_APPLETS * 2, sizeof *entries);
	CatalogEntry *upstream = entries,
		     *local = entries ? entries + REPO_MAX_APPLETS : NULL;
	char *original = NULL, *out = NULL;
	size_t original_size, used = 0, array_start;
	int remote_count, local_count, changes = 0, lock = -1, rc = -1;
	unsigned consumed = 0;

	*changed = 0;
	if (!entries || !json || length > 16384 ||
	    catalog_array(mg_str_n(json, length), &remote_array) ||
	    catalog_entries(remote_array, upstream, &remote_count, 1) ||
	    !remote_count)
		goto done;
	lock = lock_config();
	if (lock < 0)
		goto done;
	original = read_file(repo_config_path(), &original_size);
	if (!original || original_size > 65535 ||
	    catalog_array(mg_str_n(original, original_size), &local_array) ||
	    catalog_entries(local_array, local, &local_count, 0) ||
	    !(out = malloc(65536)))
		goto done;
	if (catalog_append(
		    out,
		    &used,
		    mg_str_n(original, (size_t)(local_array.buf - original))) ||
	    catalog_append(out, &used, mg_str("[")))
		goto done;
	array_start = used;
	for (int i = 0; i < local_count; i++) {
		int match = -1;
		for (int j = 0; j < remote_count; j++)
			if (!strcmp(local[i].name, upstream[j].name) &&
			    !strcmp(local[i].target, upstream[j].target))
				match = j;
		if (i && catalog_append(out, &used, mg_str(",")))
			goto done;
		if (match >= 0)
			consumed |= 1u << match;
		if (match >= 0 && !local[i].pinned &&
		    release_compare(upstream[match].version,
				    local[i].version) == 1) {
			if (catalog_replace(out,
					    &used,
					    local[i].object,
					    upstream[match].object))
				goto done;
			changes++;
		} else if (catalog_append(out, &used, local[i].object))
			goto done;
	}
	for (int j = 0; j < remote_count; j++) {
		if (consumed & (1u << j))
			continue;
		if (local_count == REPO_MAX_APPLETS ||
		    (local_count && catalog_append(out, &used, mg_str(","))) ||
		    catalog_append(out, &used, upstream[j].object))
			goto done;
		local_count++;
		changes++;
	}
	/* sbbase's installer response is bounded at 16 KiB. */
	if (used - array_start > 15000 ||
	    catalog_append(out, &used, mg_str("]")) ||
	    catalog_append(out,
			   &used,
			   mg_str_n(local_array.buf + local_array.len,
				    original_size - (size_t)(local_array.buf +
							     local_array.len -
							     original))) ||
	    (changes && catalog_commit(out, used)))
		goto done;
	*changed = changes;
	rc = 0;
done:
	if (rc)
		err(error,
		    error_size,
		    "Catalog validation, capacity or storage failure");
	if (lock >= 0)
		unlock_config(lock);
	free(entries);
	free(original);
	free(out);
	if (!rc && changes)
		repo_notify_catalog();
	return rc;
}

/**
 * @brief Rewrites config.json with a new applets array, keeping the rest of the
 * file.
 *
 * Copies the text before and after the original applets array verbatim, writes
 * the entries with write_item(), fsyncs a temporary file, keeps the old file
 * mode, renames it into place and fsyncs the directory. Entry fields not read
 * by parse_items() are written empty. The caller must hold the catalog lock.
 *
 * @param original NUL-terminated current catalog text.
 * @param items Entries to write.
 * @param count Number of entries.
 * @return 0 on success, -1 when the array cannot be found or the write fails.
 */
static int save_all(char *original, RepoApplet *items, int count)
{
	char *ae;
	const char *as = array_bounds(original, &ae);
	char tmp[600];
	FILE *f;
	struct stat st;
	if (!as)
		return -1;
	snprintf(tmp,
		 sizeof tmp,
		 "%s.tmp.%ld",
		 repo_config_path(),
		 (long)getpid());
	f = fopen(tmp, "wb");
	if (!f)
		return -1;
	fwrite(original, 1, (size_t)(as - original), f);
	fputs("[\n", f);
	for (int i = 0; i < count; i++) {
		write_item(f, &items[i]);
		fputs(i + 1 < count ? ",\n" : "\n", f);
	}
	fputc(']', f);
	fputs(ae + 1, f);
	int bad = fflush(f)
#ifndef _WIN32
		  || fsync(fileno(f))
#endif
		;
	if (fclose(f) || bad) {
		unlink(tmp);
		return -1;
	}
	if (!stat(repo_config_path(), &st))
		chmod(tmp, st.st_mode & 0777);
	if (rename(tmp, repo_config_path())) {
		unlink(tmp);
		return -1;
	}
#ifndef _WIN32
	{
		int d = open(config_dir(), O_RDONLY);
		if (d >= 0) {
			fsync(d);
			close(d);
		}
	}
#endif
	return 0;
}

/**
 * @brief Writes the .catalog-local marker showing that the web UI manages the
 * catalog.
 *
 * Failures are ignored.
 */
static void mark_local_catalog(void)
{
	char p[600];
	FILE *f;
	snprintf(p, sizeof p, "%s/.catalog-local", config_dir());
	f = fopen(p, "w");
	if (f) {
		fputs("Managed by StandaloneBase web repository\n", f);
		fclose(f);
	}
}

/**
 * @brief Validates the metadata of a catalog entry before saving it.
 *
 * Requires a safe name and version and a non-empty title, target and minimum
 * target version. External entries also need an http(s) URL and a 40-digit hex
 * SHA-1.
 *
 * @param i Entry to validate.
 * @param external Nonzero for externally hosted packages.
 * @param e Buffer that receives the failure reason; may be NULL.
 * @param n Size of e in bytes.
 * @return 0 when valid, -1 with e set otherwise.
 */
int repo_validate_metadata(const RepoApplet *i, int external, char *e, size_t n)
{
	if (!safe_name(i->name)) {
		err(e, n, "Invalid applet name");
		return -1;
	}
	if (!safe_version(i->version)) {
		err(e, n, "Invalid version");
		return -1;
	}
	if (!i->title[0] || !i->target[0] || !i->min_target_version[0]) {
		err(e,
		    n,
		    "Title, target and minimum target version are required");
		return -1;
	}
	if (external && strncmp(i->url, "http://", 7) &&
	    strncmp(i->url, "https://", 8)) {
		err(e, n, "Invalid external URL");
		return -1;
	}
	if (external && !sha_valid(i->sha)) {
		err(e, n, "SHA-1 must contain 40 hexadecimal characters");
		return -1;
	}
	return 0;
}

/**
 * @brief Looks up a catalog entry by applet name.
 *
 * @param name Applet name.
 * @param out Receives a copy of the entry when found.
 * @return 0 when found, 1 when no entry has that name, -1 when the catalog
 *         cannot be read or parsed.
 */
int repo_get(const char *name, RepoApplet *out)
{
	size_t z;
	char *b = read_file(repo_config_path(), &z);
	RepoApplet a[REPO_MAX_APPLETS];
	int c;
	if (!b || parse_items(b, a, &c)) {
		free(b);
		return -1;
	}
	for (int i = 0; i < c; i++)
		if (!strcmp(a[i].name, name)) {
			*out = a[i];
			free(b);
			return 0;
		}
	free(b);
	return 1;
}

/**
 * @brief Appends JSON-escaped text to a bounded buffer.
 *
 * Escapes quotes, backslashes and LF; drops other control characters.
 *
 * @param out Output buffer; kept NUL-terminated.
 * @param cap Size of out in bytes.
 * @param u Current length; advanced as text is written.
 * @param s Text to append.
 * @return 0 on success, -1 when the buffer is nearly full (out is still
 *         terminated).
 */
static int out_text(char *out, size_t cap, size_t *u, const char *s)
{
	while (*s) {
		unsigned char c = (unsigned char)*s++;
		if (*u + 7 >= cap)
			return -1;
		if (c == '\"' || c == '\\') {
			out[(*u)++] = '\\';
			out[(*u)++] = (char)c;
		} else if (c == '\n') {
			out[(*u)++] = '\\';
			out[(*u)++] = 'n';
		} else if (c >= 32)
			out[(*u)++] = (char)c;
	}
	out[*u] = 0;
	return 0;
}

/**
 * @brief Appends a "key":"value" JSON member to a bounded buffer.
 *
 * @param out Output buffer; kept NUL-terminated.
 * @param cap Size of out in bytes.
 * @param u Current length; advanced as text is written.
 * @param k Member name; written without escaping.
 * @param v Member value; JSON-escaped.
 * @param comma Nonzero to write a leading comma.
 * @return 0 on success, -1 when the buffer is too small.
 */
static int out_key(char *out,
		   size_t cap,
		   size_t *u,
		   const char *k,
		   const char *v,
		   int comma)
{
	int z = snprintf(
		out + *u, cap - *u, "%s\"%s\":\"", comma ? "," : "", k);
	if (z < 0 || (size_t)z >= cap - *u)
		return -1;
	*u += (size_t)z;
	if (out_text(out, cap, u, v))
		return -1;
	if (*u + 2 >= cap)
		return -1;
	out[(*u)++] = '\"';
	out[*u] = 0;
	return 0;
}

/**
 * @brief Writes the catalog for the management UI as JSON.
 *
 * Produces {"applets":[...],"upload_limit":N,"storage_active":bool} with each
 * entry's release fields and a source of "local" or "external".
 *
 * @param out Buffer that receives the NUL-terminated JSON.
 * @param cap Size of out in bytes; must be nonzero.
 * @return 0 on success, -1 when the catalog cannot be read or out is too small
 *         (out then holds a truncated, terminated prefix).
 */
int repo_list_json(char *out, size_t cap)
{
	size_t z, u = 0, limit = repo_upload_limit();
	char *b = read_file(repo_config_path(), &z);
	RepoApplet a[REPO_MAX_APPLETS];
	int c;
	if (!b || parse_items(b, a, &c)) {
		free(b);
		return -1;
	}
	u += (size_t)snprintf(out + u, cap - u, "{\"applets\":[");
	for (int i = 0; i < c; i++) {
		RepoApplet *x = &a[i];
		if (u + 2 >= cap)
			goto overflow;
		if (i)
			out[u++] = ',';
		out[u++] = '{';
		out[u] = 0;
		if (out_key(out, cap, &u, "name", x->name, 0) ||
		    out_key(out, cap, &u, "title", x->title, 1) ||
		    out_key(out, cap, &u, "version", x->version, 1) ||
		    out_key(out, cap, &u, "target", x->target, 1) ||
		    out_key(out,
			    cap,
			    &u,
			    "min_target_version",
			    x->min_target_version,
			    1) ||
		    out_key(out, cap, &u, "url", x->url, 1) ||
		    out_key(out, cap, &u, "sha", x->sha, 1) ||
		    out_key(out, cap, &u, "desc", x->desc, 1) ||
		    out_key(out, cap, &u, "changes", x->changes, 1) ||
		    out_key(out, cap, &u, "creator", x->creator, 1) ||
		    out_key(out, cap, &u, "email", x->email, 1) ||
		    out_key(out,
			    cap,
			    &u,
			    "source",
			    repo_is_local_url(x->url) ? "local" : "external",
			    1))
			goto overflow;
		if (u + 2 >= cap)
			goto overflow;
		out[u++] = '}';
		out[u] = 0;
	}
	if (snprintf(out + u,
		     cap - u,
		     "],\"upload_limit\":%lu,\"storage_active\":%s}",
		     (unsigned long)limit,
		     limit ? "true" : "false") < 0)
		goto overflow;
	free(b);
	return 0;
overflow:
	free(b);
	if (cap)
		out[cap - 1] = 0;
	return -1;
}

/**
 * @brief Adds or replaces a catalog entry under the catalog lock.
 *
 * When updating an entry that uses a local package, its URL and SHA-1 are kept
 * because they are derived from the immutable ZIP bytes. Marks the catalog as
 * locally managed and signals sbbase after a successful save.
 *
 * @param i Entry to store, matched by name.
 * @param existing Nonzero to require that an entry with this name exists.
 * @param e Buffer that receives the failure reason; may be NULL.
 * @param n Size of e in bytes.
 * @return 0 on success, -1 with e set on failure.
 */
int repo_save_applet(const RepoApplet *i, int existing, char *e, size_t n)
{
	int lock = lock_config(), c, found = -1, rc = -1;
	size_t z;
	char *b;
	RepoApplet next = *i, a[REPO_MAX_APPLETS];
	if (lock < 0) {
		err(e, n, "Catalog is busy or read-only");
		return -1;
	}
	b = read_file(repo_config_path(), &z);
	if (!b || parse_items(b, a, &c)) {
		err(e, n, "Invalid catalog configuration");
		goto done;
	}
	for (int x = 0; x < c; x++)
		if (!strcmp(a[x].name, i->name))
			found = x;
	if (existing && found < 0) {
		err(e, n, "Applet does not exist");
		goto done;
	}
	/* URL and digest of a local package are derived from immutable ZIP
	 * bytes. */
	if (existing && found >= 0 && repo_is_local_url(a[found].url)) {
		snprintf(next.url, sizeof next.url, "%s", a[found].url);
		snprintf(next.sha, sizeof next.sha, "%s", a[found].sha);
	}
	if (found < 0) {
		if (c >= REPO_MAX_APPLETS) {
			err(e, n, "Catalog is full");
			goto done;
		}
		found = c++;
	}
	a[found] = next;
	if (save_all(b, a, c)) {
		err(e, n, "Atomic catalog update failed");
		goto done;
	}
	mark_local_catalog();
	rc = 0;
done:
	free(b);
	unlock_config(lock);
	if (!rc)
		repo_notify_catalog();
	return rc;
}

/**
 * @brief Extracts the package file name from a local package URL.
 *
 * @param u Package URL; may be NULL.
 * @return Pointer into u just after the local prefix, or NULL when u is not a
 *         local package URL.
 */
static const char *local_id(const char *u)
{
	return repo_is_local_url(u) ? u + strlen(LOCAL_PREFIX) : NULL;
}

/**
 * @brief Builds the path of a stored package file after validating its name.
 *
 * The name must be 5 to 120 characters from letters, digits, '.', '_', '+' and
 * '-', end in ".zip" and contain no ".." or path separators.
 *
 * @param id Package file name, such as "MyApplet-1.0.zip".
 * @param p Buffer that receives <repo_root>/packages/<id>.
 * @param n Size of p in bytes.
 * @return 0 on success, -1 when the name is not acceptable.
 */
int repo_package_path(const char *id, char *p, size_t n)
{
	if (!id || strstr(id, "..") || strchr(id, '/') || strchr(id, '\\') ||
	    strlen(id) > 120 || strlen(id) < 5 ||
	    strcmp(id + strlen(id) - 4, ".zip"))
		return -1;
	for (const char *q = id; *q; q++)
		if (!(isalnum((unsigned char)*q) || strchr("._+-", *q)))
			return -1;
	snprintf(p, n, "%s/packages/%s", repo_root(), id);
	return 0;
}

/**
 * @brief Removes a catalog entry and optionally deletes its local package file.
 *
 * Runs under the catalog lock and signals sbbase on success. The package file
 * is deleted only after the catalog was saved.
 *
 * @param name Applet name.
 * @param cleanup Nonzero to delete the entry's local ZIP package.
 * @param e Buffer that receives the failure reason; may be NULL.
 * @param n Size of e in bytes.
 * @return 0 on success, -1 with e set on failure.
 */
int repo_remove_applet(const char *name, int cleanup, char *e, size_t n)
{
	int lock = lock_config(), c, at = -1, rc = -1;
	size_t z;
	char *b, id[160] = {0}, path[700];
	RepoApplet a[REPO_MAX_APPLETS];
	if (lock < 0) {
		err(e, n, "Catalog is busy or read-only");
		return -1;
	}
	b = read_file(repo_config_path(), &z);
	if (!b || parse_items(b, a, &c)) {
		err(e, n, "Invalid catalog configuration");
		goto done;
	}
	for (int i = 0; i < c; i++)
		if (!strcmp(a[i].name, name))
			at = i;
	if (at < 0) {
		err(e, n, "Applet does not exist");
		goto done;
	}
	if (cleanup && local_id(a[at].url))
		snprintf(id, sizeof id, "%s", local_id(a[at].url));
	memmove(&a[at], &a[at + 1], (size_t)(c - at - 1) * sizeof *a);
	c--;
	if (save_all(b, a, c)) {
		err(e, n, "Atomic catalog update failed");
		goto done;
	}
	rc = 0;
	if (id[0] && repo_package_path(id, path, sizeof path) == 0)
		unlink(path);
done:
	free(b);
	unlock_config(lock);
	if (!rc)
		repo_notify_catalog();
	return rc;
}

/* Small SHA-1 implementation: protocol compatibility, not package trust. */
typedef struct {
	uint32_t h[5];
	uint64_t bits;
	unsigned char b[64];
	size_t n;
} RepositorySHA1;

/**
 * @brief Rotates a 32-bit value left.
 *
 * @param x Value to rotate.
 * @param n Rotation count; must be 1-31.
 * @return The rotated value.
 */
static uint32_t rol(uint32_t x, unsigned n)
{
	return (x << n) | (x >> (32 - n));
}

/**
 * @brief Processes one 64-byte block with the SHA-1 compression function.
 *
 * @param s Hash state; updated in place.
 * @param b 64-byte message block.
 */
static void shablock(RepositorySHA1 *s, const unsigned char *b)
{
	uint32_t w[80], a, c, d, e, f, k, t, bb;
	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)b[i * 4] << 24 | (uint32_t)b[i * 4 + 1] << 16 |
		       (uint32_t)b[i * 4 + 2] << 8 | b[i * 4 + 3];
	for (int i = 16; i < 80; i++)
		w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	a = s->h[0];
	bb = s->h[1];
	c = s->h[2];
	d = s->h[3];
	e = s->h[4];
	for (int i = 0; i < 80; i++) {
		if (i < 20) {
			f = (bb & c) | ((~bb) & d);
			k = 0x5a827999;
		} else if (i < 40) {
			f = bb ^ c ^ d;
			k = 0x6ed9eba1;
		} else if (i < 60) {
			f = (bb & c) | (bb & d) | (c & d);
			k = 0x8f1bbcdc;
		} else {
			f = bb ^ c ^ d;
			k = 0xca62c1d6;
		}
		t = rol(a, 5) + f + e + k + w[i];
		e = d;
		d = c;
		c = rol(bb, 30);
		bb = a;
		a = t;
	}
	s->h[0] += a;
	s->h[1] += bb;
	s->h[2] += c;
	s->h[3] += d;
	s->h[4] += e;
}

/**
 * @brief Initializes a SHA-1 state with the standard initial hash values.
 *
 * @param s State to initialize.
 */
static void shainit(RepositorySHA1 *s)
{
	memset(s, 0, sizeof *s);
	s->h[0] = 0x67452301;
	s->h[1] = 0xefcdab89;
	s->h[2] = 0x98badcfe;
	s->h[3] = 0x10325476;
	s->h[4] = 0xc3d2e1f0;
}

/**
 * @brief Feeds data into a SHA-1 state.
 *
 * @param s Hash state.
 * @param p Data to hash.
 * @param n Number of bytes in p.
 */
static void shaup(RepositorySHA1 *s, const void *p, size_t n)
{
	const unsigned char *b = p;
	s->bits += (uint64_t)n * 8;
	while (n) {
		size_t x = 64 - s->n;
		if (x > n)
			x = n;
		memcpy(s->b + s->n, b, x);
		s->n += x;
		b += x;
		n -= x;
		if (s->n == 64) {
			shablock(s, s->b);
			s->n = 0;
		}
	}
}

/**
 * @brief Pads the message and produces the final SHA-1 digest.
 *
 * The state must not be used afterwards without shainit().
 *
 * @param s Hash state.
 * @param d Receives the 20-byte digest.
 */
static void shafinal(RepositorySHA1 *s, unsigned char d[20])
{
	uint64_t bits = s->bits;
	unsigned char one = 0x80, zero = 0;
	shaup(s, &one, 1);
	while (s->n != 56)
		shaup(s, &zero, 1);
	unsigned char z[8];
	for (int i = 0; i < 8; i++)
		z[7 - i] = (unsigned char)(bits >> (i * 8));
	shaup(s, z, 8);
	for (int i = 0; i < 5; i++) {
		d[i * 4] = s->h[i] >> 24;
		d[i * 4 + 1] = s->h[i] >> 16;
		d[i * 4 + 2] = s->h[i] >> 8;
		d[i * 4 + 3] = s->h[i];
	}
}

/**
 * @brief Computes the SHA-1 of a file as lowercase hex.
 *
 * Used for catalog compatibility with Jive's installer, not as a trust anchor.
 *
 * @param p File path.
 * @param hex Receives 40 hex digits and a NUL.
 * @return 0 on success, -1 when the file cannot be opened or read.
 */
int repo_sha1_file(const char *p, char hex[41])
{
	FILE *f = fopen(p, "rb");
	RepositorySHA1 s;
	unsigned char b[32768], d[20];
	size_t n;
	if (!f)
		return -1;
	shainit(&s);
	while ((n = fread(b, 1, sizeof b, f)))
		shaup(&s, b, n);
	if (ferror(f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	shafinal(&s, d);
	for (int i = 0; i < 20; i++)
		sprintf(hex + i * 2, "%02x", d[i]);
	return 0;
}

/**
 * @brief Decodes an unsigned little-endian 16-bit ZIP field.
 *
 * @param p Pointer to at least two bytes.
 * @return The decoded value.
 */
static uint16_t le16(const unsigned char *p)
{
	return (uint16_t)(p[0] | p[1] << 8);
}

/**
 * @brief Decodes an unsigned little-endian 32-bit ZIP field.
 *
 * @param p Pointer to at least four bytes.
 * @return The decoded value.
 */
static uint32_t le32(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	       (uint32_t)p[3] << 24;
}

/**
 * @brief Checks that an uploaded file is a safe ZIP containing a Jive applet.
 *
 * Locates the end-of-central-directory record in the last 64 KiB, then checks
 * every central entry (at most REPO_MAX_ENTRIES): its local header must lie
 * inside the file; encryption and methods other than stored or deflate are
 * rejected, as are absolute or parent-relative paths, drive letters and special
 * files; total uncompressed size and per-entry compression ratio are limited.
 * The archive must contain a *Meta.lua and an *Applet.lua file. Does not
 * extract or decompress anything.
 *
 * @param p Path of the uploaded file.
 * @param det Receives the applet name derived from the Meta.lua file name, or
 *            "" when none is found; may be NULL.
 * @param dc Size of det in bytes.
 * @param e Buffer that receives the failure reason; may be NULL.
 * @param n Size of e in bytes.
 * @return 0 when the archive is acceptable, -1 with e set otherwise.
 */
int repo_validate_zip(const char *p, char *det, size_t dc, char *e, size_t n)
{
	FILE *f = fopen(p, "rb");
	long size, start;
	unsigned char tail[65557], h[46];
	size_t got;
	long eocd = -1;
	uint16_t entries;
	uint32_t cdsize, cdoff;
	int meta = 0, applet = 0;
	if (det && dc)
		det[0] = 0;
	if (!f) {
		err(e, n, "Cannot open uploaded package");
		return -1;
	}
	if (fseek(f, 0, SEEK_END) || (size = ftell(f)) < 22) {
		err(e, n, "Truncated ZIP archive");
		goto bad;
	}
	start = size > (long)sizeof tail ? size - (long)sizeof tail : 0;
	fseek(f, start, SEEK_SET);
	got = fread(tail, 1, (size_t)(size - start), f);
	for (long i = (long)got - 22; i >= 0; i--)
		if (le32(tail + i) == 0x06054b50) {
			eocd = i;
			break;
		}
	if (eocd < 0) {
		err(e, n, "ZIP central directory is missing");
		goto bad;
	}
	entries = le16(tail + eocd + 10);
	cdsize = le32(tail + eocd + 12);
	cdoff = le32(tail + eocd + 16);
	if (!entries || entries > REPO_MAX_ENTRIES ||
	    (uint64_t)cdoff + cdsize > (uint64_t)size) {
		err(e, n, "Invalid ZIP central directory");
		goto bad;
	}
	fseek(f, cdoff, SEEK_SET);
	uint64_t total = 0;
	for (unsigned x = 0; x < entries; x++) {
		if (fread(h, 1, 46, f) != 46 || le32(h) != 0x02014b50) {
			err(e, n, "Invalid ZIP entry");
			goto bad;
		}
		uint16_t flags = le16(h + 8), method = le16(h + 10),
			 nl = le16(h + 28), xl = le16(h + 30),
			 cl = le16(h + 32);
		uint32_t cs = le32(h + 20), us = le32(h + 24),
			 attr = le32(h + 38), loff = le32(h + 42);
		char name[513];
		if (!nl || nl >= sizeof name || fread(name, 1, nl, f) != nl) {
			err(e, n, "Invalid ZIP filename");
			goto bad;
		}
		name[nl] = 0;
		if (fseek(f, (long)xl + cl, SEEK_CUR)) {
			err(e, n, "Truncated ZIP entry");
			goto bad;
		}
		long next = ftell(f);
		unsigned char lh[30];
		if ((uint64_t)loff + 30 >= (uint64_t)size ||
		    fseek(f, loff, SEEK_SET) || fread(lh, 1, 30, f) != 30 ||
		    le32(lh) != 0x04034b50 ||
		    (uint64_t)loff + 30 + le16(lh + 26) + le16(lh + 28) + cs >
			    (uint64_t)size ||
		    fseek(f, next, SEEK_SET)) {
			err(e, n, "ZIP entry points outside the archive");
			goto bad;
		}
		if ((flags & 1) || (method != 0 && method != 8)) {
			err(e, n, "Encrypted or unsupported ZIP entry");
			goto bad;
		}
		if (name[0] == '/' || name[0] == '\\' || strstr(name, "../") ||
		    strstr(name, "..\\") || strchr(name, ':')) {
			err(e, n, "Unsafe ZIP path");
			goto bad;
		}
		if ((attr >> 16 & 0170000) &&
		    ((attr >> 16 & 0170000) != 0100000) &&
		    name[nl - 1] != '/') {
			err(e, n, "Unsupported ZIP special file");
			goto bad;
		}
		total += us;
		if (total > REPO_MAX_UNCOMPRESSED || (cs && us / cs > 200)) {
			err(e, n, "ZIP expansion limit exceeded");
			goto bad;
		}
		const char *base = strrchr(name, '/');
		base = base ? base + 1 : name;
		size_t bl = strlen(base);
		if (bl > 8 && !strcmp(base + bl - 8, "Meta.lua")) {
			meta = 1;
			if (det && dc) {
				size_t z = bl - 8;
				if (z >= dc)
					z = dc - 1;
				memcpy(det, base, z);
				det[z] = 0;
			}
		}
		if (bl > 10 && !strcmp(base + bl - 10, "Applet.lua"))
			applet = 1;
	}
	fclose(f);
	if (!meta || !applet) {
		err(e,
		    n,
		    "ZIP does not contain a Jive applet Meta.lua and "
		    "Applet.lua");
		return -1;
	}
	return 0;
bad:
	fclose(f);
	return -1;
}

/**
 * @brief Validates an uploaded package and publishes it with a catalog entry.
 *
 * A missing or invalid name is replaced by the name derived from Meta.lua,
 * because that is safer than using display text as a file identifier; an
 * explicit valid name must match it. The file is moved to
 * packages/<name>-<version>.zip (an existing version is refused), its SHA-1 and
 * local URL are recorded and the entry is saved. The package is deleted again
 * when the catalog cannot be saved.
 *
 * @param tmp Path of the uploaded temporary file; moved on success.
 * @param i Entry metadata; name, sha and url are updated.
 * @param e Buffer that receives the failure reason; must not be NULL.
 * @param n Size of e in bytes.
 * @return 0 on success, -1 with e set on failure.
 */
int repo_commit_upload(const char *tmp, RepoApplet *i, char *e, size_t n)
{
	char detected[65], sha[41], dir[700], dest[800], id[160];
	if (repo_validate_zip(tmp, detected, sizeof detected, e, n)) {
		return -1;
	} /* A valid Meta.lua filename is safer than accepting a display title
or other user text as a filesystem/catalog identifier. Preserve a valid explicit
name, but recover empty or syntactically invalid form values from the package.
*/
	if (!safe_name(i->name) && safe_name(detected))
		snprintf(i->name, sizeof i->name, "%s", detected);
	if (repo_validate_metadata(i, 0, e, n) || repo_sha1_file(tmp, sha)) {
		if (!e[0])
			err(e, n, "Package validation failed");
		return -1;
	}
	if (detected[0] && strcmp(detected, i->name)) {
		err(e, n, "Applet name does not match package metadata");
		return -1;
	}
	snprintf(id, sizeof id, "%s-%s.zip", i->name, i->version);
	snprintf(dir, sizeof dir, "%s/packages", repo_root());
	if (mkdir_one(dir, 0700)) {
		err(e, n, "Cannot create package directory");
		return -1;
	}
	if (repo_package_path(id, dest, sizeof dest)) {
		err(e, n, "Invalid package filename");
		return -1;
	}
	if (access(dest, F_OK) == 0) {
		err(e, n, "This applet version already exists");
		return -1;
	}
	if (rename(tmp, dest)) {
		err(e, n, "Cannot commit uploaded package");
		return -1;
	}
	snprintf(i->sha, sizeof i->sha, "%s", sha);
	snprintf(i->url, sizeof i->url, LOCAL_PREFIX "%s", id);
	if (repo_save_applet(i, 0, e, n)) {
		unlink(dest);
		return -1;
	}
	chmod(dest, 0600);
	return 0;
}

/**
 * @brief Sends SIGHUP to sbbase so it reloads the applet catalog.
 *
 * With SBBASE_PID_FILE set, signals the PID in that file. Otherwise reads
 * sbbase.pid and sbbase-network.pid from the run directory and signals each
 * process only when /proc/<pid>/cmdline shows the expected program name, so a
 * stale PID file cannot hit an unrelated process. Errors are ignored.
 */
void repo_notify_catalog(void)
{
	const char *e = getenv("SBBASE_PID_FILE");
	const char *names[] = {"sbbase", "sbbase-network"};
	int explicit_path = e && *e;
	for (size_t i = 0; i < (explicit_path ? 1u : 2u); i++) {
		char path[512], extra;
		long pid;
		if (explicit_path)
			snprintf(path, sizeof path, "%s", e);
		else
			snprintf(path,
				 sizeof path,
				 "%s/%s.pid",
				 sb_run_dir(),
				 names[i]);
		FILE *f = fopen(path, "r");
		if (!f)
			continue;
		int parsed = fscanf(f, "%ld %c", &pid, &extra);
		fclose(f);
		if (parsed != 1 || pid <= 1 || pid > INT_MAX)
			continue;
#ifndef _WIN32
		if (!explicit_path) {
			/* PID files can survive a backend exit. Check the first
			 * argv entry before signalling, rather than trusting a
			 * reused PID. The explicit override retains its
			 * caller-selected semantics. */
			char command[1024];
			snprintf(path, sizeof path, "/proc/%ld/cmdline", pid);
			f = fopen(path, "rb");
			if (!f)
				continue;
			size_t length =
				fread(command, 1, sizeof command - 1, f);
			fclose(f);
			command[length] = '\0';
			const char *name = strrchr(command, '/');
			name = name ? name + 1 : command;
			if (strcmp(name, names[i]))
				continue;
		}
		kill((pid_t)pid, SIGHUP);
#else
		(void)pid;
#endif
	}
}

/**
 * @brief Reads and parses the catalog entries for other modules.
 *
 * @param items Array of at least REPO_MAX_APPLETS records.
 * @param count Receives the number of entries.
 * @return 0 on success, -1 when the catalog cannot be read or parsed.
 */
int repo_read_applets(RepoApplet *items, int *count)
{
	size_t length;
	char *text = read_file(repo_config_path(), &length);
	if (!text)
		return -1;
	int result = parse_items(text, items, count);
	free(text);
	return result;
}

/**
 * @brief Writes one catalog entry as a JSON object for other modules.
 *
 * @param file Output stream.
 * @param item Entry to write.
 */
void repo_write_applet(FILE *file, const RepoApplet *item)
{
	write_item(file, item);
}

/**
 * @brief Takes the exclusive catalog lock for other modules; blocks until
 * granted.
 *
 * @return Lock descriptor for repo_catalog_unlock(), or -1 on failure.
 */
int repo_catalog_lock(void)
{
	return lock_config();
}

/**
 * @brief Releases the catalog lock taken with repo_catalog_lock().
 *
 * @param fd Descriptor returned by repo_catalog_lock().
 */
void repo_catalog_unlock(int fd)
{
	unlock_config(fd);
}
