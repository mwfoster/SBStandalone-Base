/* WP1 private SOCK_SEQPACKET protocol. Never a production authentication API.
 */
#ifndef SB_WP1_PROTOCOL_H
#define SB_WP1_PROTOCOL_H
#include <stdint.h>
#include <stddef.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <grp.h>
#include <dirent.h>
#include <stdlib.h>
#include <limits.h>
#define WP1_DATA 4096u
#define WP1_QUEUE 32768u
#define WP1_HEADER 8u

enum {
	WP1_INPUT = 1,
	WP1_RESIZE = 2,
	WP1_CLOSE = 3,
	WP1_OUTPUT = 4,
	WP1_READY = 5,
	WP1_GROUP = 6,
	WP1_START = 7
};

/**
 * @brief Stores a 32-bit value in big-endian byte order.
 *
 * @param p Destination; must have room for 4 bytes.
 * @param n Value to store.
 */
static inline void wp1_u32(unsigned char *p, uint32_t n)
{
	p[0] = (unsigned char)(n >> 24);
	p[1] = (unsigned char)(n >> 16);
	p[2] = (unsigned char)(n >> 8);
	p[3] = (unsigned char)n;
}

/**
 * @brief Loads a big-endian 32-bit value.
 *
 * @param p Source; must hold at least 4 bytes.
 * @return The decoded value.
 */
static inline uint32_t wp1_get32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

/**
 * @brief Builds a WP1 packet: "SBT1", type, zero byte, 16-bit length, data.
 *
 * Does not check n against WP1_DATA; callers must keep it within bounds.
 *
 * @param p Output buffer; must hold WP1_HEADER + n bytes.
 * @param type Packet type (WP1_INPUT ... WP1_START).
 * @param data Payload; may be NULL when n is 0.
 * @param n Payload length in bytes, at most WP1_DATA.
 * @return Total packet length (n + 8).
 */
static inline size_t
wp1_packet(unsigned char *p, unsigned type, const void *data, size_t n)
{
	memcpy(p, "SBT1", 4);
	p[4] = (unsigned char)type;
	p[5] = 0;
	p[6] = (unsigned char)(n >> 8);
	p[7] = (unsigned char)n;
	if (n)
		memcpy(p + 8, data, n);
	return n + 8;
}

/**
 * @brief Validates a WP1 packet header and extracts its type and length.
 *
 * Rejects a short packet, a wrong magic, a nonzero reserved byte, a payload
 * over WP1_DATA, or a declared length that does not match n exactly.
 *
 * @param p Packet bytes.
 * @param n Number of bytes received.
 * @param type Receives the packet type when the magic and reserved byte
 *             are valid.
 * @param length Receives the declared payload length in the same case.
 * @return 1 when the packet is valid; 0 otherwise.
 */
static inline int
wp1_parse(const unsigned char *p, size_t n, unsigned *type, size_t *length)
{
	if (n < 8 || memcmp(p, "SBT1", 4) || p[5])
		return 0;
	*type = p[4];
	*length = ((size_t)p[6] << 8) | p[7];
	return *length <= WP1_DATA && *length + 8 == n;
}

/**
 * @brief Sets O_NONBLOCK on a descriptor.
 *
 * @param fd Descriptor to modify.
 * @return 1 on success; 0 when fcntl() fails.
 */
static inline int wp1_nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL);
	return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0;
}

/**
 * @brief Reports whether the process holds no root identity at all.
 *
 * Checks real and effective UID and GID and every supplementary group.
 *
 * @return 1 when none of them is 0; 0 otherwise or when getgroups() fails
 *         (including more than 256 groups).
 */
static inline int wp1_unprivileged(void)
{
	gid_t groups[256];
	int n = getgroups(256, groups);
	if (!getuid() || !geteuid() || !getgid() || !getegid() || n < 0)
		return 0;
	for (int i = 0; i < n; i++)
		if (!groups[i])
			return 0;
	return 1;
}

/**
 * @brief Closes every descriptor above 2 except keep.
 *
 * For single-threaded startup only. Walks /proc/self/fd so that inherited
 * descriptors above a newly lowered RLIMIT_NOFILE are also scrubbed, and
 * does not depend on close_range(), which old kernels lack.
 *
 * @param keep Descriptor to leave open; pass -1 to keep none.
 * @return 1 on success; 0 when /proc/self/fd cannot be opened (nothing is
 *         closed).
 */
static inline int wp1_close_fds(int keep)
{
	DIR *dir = opendir("/proc/self/fd");
	if (!dir)
		return 0;
	struct dirent *entry;
	int own = dirfd(dir);
	while ((entry = readdir(dir))) {
		char *end;
		long fd = strtol(entry->d_name, &end, 10);
		if (!*end && fd > 2 && fd <= INT_MAX && fd != keep && fd != own)
			close((int)fd);
	}
	closedir(dir);
	return 1;
}

/**
 * @brief Receives one datagram without blocking and rejects truncation.
 *
 * Datagrams are never silently truncated, even from a malicious private
 * peer: an oversized one is reported as an error.
 *
 * @param fd SOCK_SEQPACKET socket.
 * @param buf Receive buffer.
 * @param cap Size of buf in bytes.
 * @return Bytes received (0 on EOF); -1 with errno set on failure (EAGAIN
 *         when nothing is queued); -2 with errno EPROTO when truncated.
 */
static inline ssize_t wp1_recv(int fd, void *buf, size_t cap)
{
	struct iovec iov = {buf, cap};
	struct msghdr m = {0};
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	ssize_t n = recvmsg(fd, &m, MSG_DONTWAIT);
	if (n >= 0 && (m.msg_flags & MSG_TRUNC)) {
		errno = EPROTO;
		return -2;
	}
	return n;
}
#endif
