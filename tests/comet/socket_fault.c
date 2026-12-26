/* Host-only deterministic socket pressure; never linked into a product. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>

/**
 * @brief Wraps accept(2) and shrinks each accepted socket's send buffer.
 *
 * Setting SO_SNDBUF to 1024 makes Comet writes hit back-pressure quickly.
 *
 * @param fd Listening socket.
 * @param address Receives the peer address; may be NULL.
 * @param length In/out size of address; may be NULL with address.
 * @return The accepted descriptor, or -1 with errno set.
 */
int accept(int fd, struct sockaddr *address, socklen_t *length)
{
	static int (*real_accept)(int, struct sockaddr *, socklen_t *);
	if (!real_accept)
		*(void **)(&real_accept) = dlsym(RTLD_NEXT, "accept");
	int result = real_accept(fd, address, length), size = 1024;
	if (result >= 0)
		setsockopt(result, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
	return result;
}

/**
 * @brief Wraps send(2) to inject short writes and EAGAIN.
 *
 * Only when SB_TEST_PARTIAL_SEND is set: every third call fails with EAGAIN
 * and other calls send at most 37 bytes.
 *
 * @param fd Connected socket.
 * @param buffer Data to send.
 * @param length Number of bytes requested.
 * @param flags send(2) flags, passed through.
 * @return Bytes sent, or -1 with errno set (EAGAIN when injected).
 */
ssize_t send(int fd, const void *buffer, size_t length, int flags)
{
	static ssize_t (*real_send)(int, const void *, size_t, int);
	static unsigned calls;
	if (!real_send)
		*(void **)(&real_send) = dlsym(RTLD_NEXT, "send");
	if (getenv("SB_TEST_PARTIAL_SEND")) {
		if (++calls % 3 == 0) {
			errno = EAGAIN;
			return -1;
		}
		if (length > 37)
			length = 37;
	}
	return real_send(fd, buffer, length, flags);
}
