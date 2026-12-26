/* Version 2 private, inherited-only terminal IPC; derived from WP1. */
#ifndef SB_SBT_PROTOCOL_H
#define SB_SBT_PROTOCOL_H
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
#define SBT_DATA 4096u
#define SBT_QUEUE 32768u
#define SBT_HEADER 8u

enum {
	SBT_INPUT = 1,
	SBT_RESIZE = 2,
	SBT_CLOSE = 3,
	SBT_OUTPUT = 4,
	SBT_READY = 5,
	SBT_GROUP = 6,
	SBT_AUTH = 7,
	SBT_DENIED = 8,
	SBT_EXIT = 9
};

/**
 * @brief Creates a close-on-exec pipe.
 *
 * @param p Receives the read and write ends.
 * @param nonblock Non-zero to make both ends non-blocking.
 * @return 0 on success, -1 on failure (no descriptor left open).
 */
static inline int sbt_pipe(int p[2], int nonblock)
{
	if (pipe(p))
		return -1;
	for (int i = 0; i < 2; i++)
		if (fcntl(p[i], F_SETFD, FD_CLOEXEC) < 0 ||
		    (nonblock && fcntl(p[i], F_SETFL, O_NONBLOCK) < 0)) {
			close(p[0]);
			close(p[1]);
			return -1;
		}
	return 0;
}

/**
 * @brief Creates a close-on-exec AF_UNIX SOCK_SEQPACKET socket pair.
 *
 * Falls back to setting FD_CLOEXEC with fcntl() on kernels that reject
 * SOCK_CLOEXEC with EINVAL.
 *
 * @param p Receives the two connected sockets.
 * @return 0 on success, -1 on failure.
 */
static inline int sbt_socketpair(int p[2])
{
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, p)) {
		if (errno != EINVAL ||
		    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, p))
			return -1;
		if (fcntl(p[0], F_SETFD, FD_CLOEXEC) < 0 ||
		    fcntl(p[1], F_SETFD, FD_CLOEXEC) < 0) {
			close(p[0]);
			close(p[1]);
			return -1;
		}
	}
	return 0;
}

/**
 * @brief Stores a 32-bit value in big-endian byte order.
 *
 * @param p Destination; 4 bytes are written.
 * @param n Value to store.
 */
static inline void sbt_u32(unsigned char *p, uint32_t n)
{
	p[0] = (unsigned char)(n >> 24);
	p[1] = (unsigned char)(n >> 16);
	p[2] = (unsigned char)(n >> 8);
	p[3] = (unsigned char)n;
}

/**
 * @brief Loads a 32-bit big-endian value.
 *
 * @param p Source; 4 bytes are read.
 * @return The decoded value.
 */
static inline uint32_t sbt_get32(const unsigned char *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

/**
 * @brief Builds an SBT2 packet: "SBT2", type, 0, 16-bit length, payload.
 *
 * @param p Destination; must hold n + 8 bytes.
 * @param type Packet type (SBT_INPUT ... SBT_EXIT).
 * @param data Payload; may be NULL when n is 0.
 * @param n Payload length; must not exceed SBT_DATA.
 * @return Total packet length (n + 8).
 */
static inline size_t
sbt_packet(unsigned char *p, unsigned type, const void *data, size_t n)
{
	memcpy(p, "SBT2", 4);
	p[4] = (unsigned char)type;
	p[5] = 0;
	p[6] = (unsigned char)(n >> 8);
	p[7] = (unsigned char)n;
	if (n)
		memcpy(p + 8, data, n);
	return n + 8;
}

/**
 * @brief Validates an SBT2 packet header against the received length.
 *
 * @param p Received bytes.
 * @param n Number of bytes received.
 * @param type Receives the packet type.
 * @param length Receives the payload length.
 * @return 1 when the magic and reserved byte are valid, the payload is at
 *         most SBT_DATA bytes and exactly fills the datagram; 0 otherwise.
 */
static inline int
sbt_parse(const unsigned char *p, size_t n, unsigned *type, size_t *length)
{
	if (n < 8 || memcmp(p, "SBT2", 4) || p[5])
		return 0;
	*type = p[4];
	*length = ((size_t)p[6] << 8) | p[7];
	return *length <= SBT_DATA && *length + 8 == n;
}

/**
 * @brief Adds O_NONBLOCK to a descriptor's status flags.
 *
 * @param fd Descriptor to modify.
 * @return 1 on success, 0 on failure.
 */
static inline int sbt_nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL);
	return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0;
}

/**
 * @brief Closes every descriptor above 2 except two kept ones.
 *
 * Single-threaded startup only. Enumerates /proc/self/fd so even inherited
 * descriptors above a newly lowered RLIMIT_NOFILE are scrubbed; does not
 * depend on close_range (absent on old kernels).
 *
 * @param keep Descriptor to keep open, or -1.
 * @param keep2 Second descriptor to keep open, or -1.
 * @return 1 on success, 0 when /proc/self/fd cannot be opened.
 */
static inline int sbt_close_fds2(int keep, int keep2)
{
	DIR *dir = opendir("/proc/self/fd");
	if (!dir)
		return 0;
	struct dirent *entry;
	int own = dirfd(dir);
	while ((entry = readdir(dir))) {
		char *end;
		long fd = strtol(entry->d_name, &end, 10);
		if (!*end && fd > 2 && fd <= INT_MAX && fd != keep &&
		    fd != keep2 && fd != own)
			close((int)fd);
	}
	closedir(dir);
	return 1;
}

/**
 * @brief Closes every descriptor above 2 except one.
 *
 * @param keep Descriptor to keep open, or -1.
 * @return 1 on success, 0 when /proc/self/fd cannot be opened.
 */
static inline int sbt_close_fds(int keep)
{
	return sbt_close_fds2(keep, -1);
}

/**
 * @brief Receives one datagram without blocking, rejecting truncation.
 *
 * No silent truncation of datagrams, even for malicious private peers.
 *
 * @param fd SOCK_SEQPACKET socket.
 * @param buf Receive buffer.
 * @param cap Size of buf in bytes.
 * @return Number of bytes received, 0 when the peer closed, -1 with errno
 *         set on error (EAGAIN when nothing is pending), or -2 with errno
 *         EPROTO when the datagram was larger than cap.
 */
static inline ssize_t sbt_recv(int fd, void *buf, size_t cap)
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
