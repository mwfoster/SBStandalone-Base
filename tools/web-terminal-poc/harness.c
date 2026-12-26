/* Deliberately isolated development fixture. No production authentication. */
#ifndef SB_TERMINAL_HOST_POC
#error "Host fixture is structurally excluded from production builds"
#endif
#include "protocol.h"
#include "lifecycle.h"
#include "mongoose.h"
#include <pthread.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <stdlib.h>
#include <stdio.h>
#include <limits.h>
#include <time.h>

#define WS_MESSAGE 8192u
#define WS_HIGH 65536u
#define WS_CONNECTIONS 8u

typedef struct {
	pthread_mutex_t lock;
	pthread_cond_t wake;
	pthread_t thread;
	int requested, finished, stop, published;
	pid_t pid, shell, fg;
	char executable[PATH_MAX];
	long maxfd;
} Launcher;

static Launcher worker = {.lock = PTHREAD_MUTEX_INITIALIZER,
			  .wake = PTHREAD_COND_INITIALIZER};

static struct {
	struct mg_connection *c;
	int active, fd, closing, started;
	unsigned char queued[WP1_QUEUE];
	size_t qlen;
	uint64_t since, last, blocked, input_blocked, ping, pong, closed_at;
	mg_event_handler_t ws_parser;
	unsigned sessions, rejected, failures;
	size_t send_peak, recv_peak, input_peak;
} S = {.fd = -1};

static char token[65], host[80], origin[100], webroot[PATH_MAX];
static volatile sig_atomic_t stopping;

/**
 * @brief SIGTERM/SIGINT handler that requests an orderly shutdown.
 *
 * @param sig Signal number; ignored.
 */
static void stop(int sig)
{
	(void)sig;
	stopping = 1;
}

/**
 * @brief Compares a Mongoose string with a C string for exact equality.
 *
 * @param s Length-delimited string to compare.
 * @param p NUL-terminated string to compare against.
 * @return 1 if both have the same length and bytes, 0 otherwise.
 */
static int eq(struct mg_str s, const char *p)
{
	return s.len == strlen(p) && !memcmp(s.buf, p, s.len);
}

/**
 * @brief Sends a signal to a process group unless it is invalid or our own.
 *
 * @param pg Process group id; ignored when <= 1 or equal to getpgrp().
 * @param sig Signal to send.
 */
static void signal_group(pid_t pg, int sig)
{
	if (pg > 1 && pg != getpgrp())
		kill(-pg, sig);
}

/**
 * @brief Launcher thread that spawns and reaps the terminal supervisor.
 *
 * This thread exclusively owns blocking spawn/wait/cleanup operations. For
 * each request it creates a SOCK_SEQPACKET pair, forks and execs the
 * supervisor with the child end as fd 3, publishes the parent end in
 * worker.published, and waits for the child. If the supervisor exits
 * abnormally it terminates the shell session and foreground group (TERM,
 * then KILL after 100 ms), reaps remaining children for up to about 1 s and
 * sets worker.finished. Exits when worker.stop is set.
 *
 * @param unused Ignored.
 * @return Always NULL.
 */
static void *launch_thread(void *unused)
{
	(void)unused;
	for (;;) {
		pthread_mutex_lock(&worker.lock);
		while (!worker.requested && !worker.stop)
			pthread_cond_wait(&worker.wake, &worker.lock);
		if (worker.stop) {
			pthread_mutex_unlock(&worker.lock);
			return NULL;
		}
		worker.requested = 0;
		worker.finished = 0;
		worker.shell = worker.fg = 0;
		pthread_mutex_unlock(&worker.lock);
		int pair[2] = {-1, -1};
		pid_t pid = -1;
		if (!socketpair(
			    AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) {
			int cap = 16384;
			setsockopt(pair[0],
				   SOL_SOCKET,
				   SO_SNDBUF,
				   &cap,
				   sizeof cap);
			setsockopt(pair[1],
				   SOL_SOCKET,
				   SO_SNDBUF,
				   &cap,
				   sizeof cap);
			wp1_nonblock(pair[0]);
			pid = fork();
			if (!pid) {
				/* No allocator, login or PTY operations after
				 * multithreaded fork. */
				if (dup2(pair[1], 3) < 0)
					_exit(100);
				if (fcntl(3, F_SETFD, 0) < 0)
					_exit(101);
				for (int fd = 4; fd < worker.maxfd; fd++)
					close(fd);
				char *args[] = {worker.executable,
						"--ipc-fd",
						"3",
						NULL};
				char *env[] = {"PATH=/usr/bin:/bin", NULL};
				execve(args[0], args, env);
				_exit(102);
			}
			close(pair[1]);
			pair[1] = -1;
		}
		pthread_mutex_lock(&worker.lock);
		worker.pid = pid;
		worker.published = pid > 0 ? pair[0] : -1;
		if (pid < 0 && pair[0] >= 0)
			close(pair[0]);
		pthread_mutex_unlock(&worker.lock);
		int status = 0;
		if (pid > 0) {
			while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
			}
		}
		/* A host subreaper recovers ordinary jobs if the supervisor is
		 * killed. */
		pthread_mutex_lock(&worker.lock);
		pid_t shell = worker.shell, fg = worker.fg;
		pthread_mutex_unlock(&worker.lock);
		if (pid > 0 && (!WIFEXITED(status) || WEXITSTATUS(status))) {
			wp1_signal_session(shell, SIGTERM);
			signal_group(fg, SIGTERM);
			signal_group(shell, SIGTERM);
			struct timespec pause = {0, 100000000};
			nanosleep(&pause, NULL);
			signal_group(fg, SIGKILL);
			signal_group(shell, SIGKILL);
			wp1_signal_session(shell, SIGKILL);
		}
		for (unsigned i = 0; i < 100; i++) {
			pid_t p = waitpid(-1, &status, WNOHANG);
			if (p < 0 && errno == ECHILD)
				break;
			if (!p) {
				struct timespec pause = {0, 10000000};
				nanosleep(&pause, NULL);
			}
		}
		pthread_mutex_lock(&worker.lock);
		worker.pid = 0;
		worker.shell = worker.fg = 0;
		worker.finished = 1;
		pthread_mutex_unlock(&worker.lock);
	}
}

/**
 * @brief Starts closing the active terminal session.
 *
 * Records the close time on first call, closes the supervisor IPC socket and
 * marks the WebSocket connection for closing. Does nothing when no session
 * is active. Runs on the Mongoose event-loop thread.
 */
static void begin_close(void)
{
	if (!S.active)
		return;
	if (!S.closing)
		S.closed_at = mg_millis();
	S.closing = 1;
	if (S.fd >= 0) {
		close(S.fd);
		S.fd = -1;
	}
	if (S.c)
		S.c->is_closing = 1;
}

/**
 * @brief Replies with a generic JSON error and drains the connection.
 *
 * Increments the rejected-request counter.
 *
 * @param c Connection to answer.
 * @param code HTTP status code to send.
 */
static void reject(struct mg_connection *c, int code)
{
	S.rejected++;
	mg_http_reply(c,
		      code,
		      "Cache-Control: no-store\r\n",
		      "{\"error\":\"Fixture request denied\"}");
	c->is_draining = 1;
}

/**
 * @brief Looks up a header that must occur exactly once.
 *
 * Duplicate security headers fail closed: a repeated header is treated as
 * absent.
 *
 * @param m Parsed HTTP request.
 * @param name Header name (case-insensitive).
 * @return Pointer to the value inside m, or NULL if the header is missing
 *         or repeated.
 */
static const struct mg_str *header(struct mg_http_message *m, const char *name)
{
	const struct mg_str *result = NULL;
	for (size_t i = 0; i < sizeof m->headers / sizeof m->headers[0]; i++) {
		if (!m->headers[i].name.len)
			break;
		if (!mg_strcasecmp(m->headers[i].name, mg_str(name))) {
			if (result)
				return NULL;
			result = &m->headers[i].value;
		}
	}
	return result;
}

/**
 * @brief Checks that a header occurs exactly once with an exact value.
 *
 * @param m Parsed HTTP request.
 * @param name Header name (case-insensitive).
 * @param value Required header value (case-sensitive, exact).
 * @return 1 if the header is unique and matches, 0 otherwise.
 */
static int
required(struct mg_http_message *m, const char *name, const char *value)
{
	const struct mg_str *p = header(m, name);
	return p && eq(*p, value);
}

/**
 * @brief Compares a candidate with the 64-character fixture token in
 *        constant time.
 *
 * Always inspects all 64 token bytes, independent of where a mismatch is.
 *
 * @param s Candidate secret.
 * @return 1 if s is exactly the token, 0 otherwise.
 */
static int secret_equal(struct mg_str s)
{
	unsigned diff = (unsigned)(s.len ^ 64u);
	for (unsigned i = 0; i < 64; i++)
		diff |= (unsigned char)(token[i] ^ (i < s.len ? s.buf[i] : 0));
	return !diff;
}

/**
 * @brief Checks that the request carries the single "wp1=<token>" cookie.
 *
 * The Cookie header must be unique and consist of exactly that pair.
 *
 * @param m Parsed HTTP request.
 * @return 1 if authenticated, 0 otherwise.
 */
static int authenticated(struct mg_http_message *m)
{
	const struct mg_str *h = header(m, "Cookie");
	if (!h || h->len != 68 || memcmp(h->buf, "wp1=", 4))
		return 0;
	return secret_equal(mg_str_n(h->buf + 4, 64));
}

/**
 * @brief Counts a WebSocket protocol violation and closes the connection.
 *
 * Also starts session shutdown when c is the active terminal connection.
 *
 * @param c Offending connection.
 */
static void protocol_failure(struct mg_connection *c)
{
	S.failures++;
	c->is_closing = 1;
	if (c == S.c)
		begin_close();
}

/**
 * @brief WebSocket handler that validates raw frames before Mongoose sees
 *        them.
 *
 * Guards the vendored decoder BEFORE it unmasks/reassembles any frame. WP1
 * deliberately rejects fragmentation/extensions and all unknown opcodes, and
 * also unmasked frames, 64-bit lengths, non-minimal 16-bit lengths,
 * payloads above WS_MESSAGE and oversize or one-byte control frames. Valid
 * traffic is passed to the original Mongoose WebSocket handler.
 *
 * @param c WebSocket connection.
 * @param ev Mongoose event code.
 * @param data Event-specific data passed through unchanged.
 */
static void guarded_ws(struct mg_connection *c, int ev, void *data)
{
	if (ev == MG_EV_READ) {
		size_t off = 0;
		while (c->recv.len - off >= 2) {
			unsigned char *p = c->recv.buf + off;
			size_t n = p[1] & 127u, h = 2;
			unsigned op = p[0] & 15u;
			if ((p[0] & 0xf0u) != 0x80u || !(p[1] & 128u) ||
			    !(op == 1 || op == 2 || op == 8 || op == 9 ||
			      op == 10)) {
				protocol_failure(c);
				return;
			}
			if (n == 127) {
				protocol_failure(c);
				return;
			}
			if (n == 126) {
				if (c->recv.len - off < 4)
					break;
				n = ((size_t)p[2] << 8) | p[3];
				h = 4;
				if (n < 126) {
					protocol_failure(c);
					return;
				}
			}
			if (n > WS_MESSAGE ||
			    (op >= 8 && (n > 125 || (n == 1 && op == 8)))) {
				protocol_failure(c);
				return;
			}
			h += 4;
			if (c->recv.len - off < h + n)
				break;
			off += h + n;
		}
	}
	if (!c->is_closing && S.ws_parser)
		S.ws_parser(c, ev, data);
}

/**
 * @brief Appends one WP1 packet to the bounded supervisor input queue.
 *
 * Updates the input high-water mark.
 *
 * @param type WP1 packet type (e.g. WP1_INPUT, WP1_RESIZE).
 * @param p Payload bytes.
 * @param n Payload length; at most WP1_DATA.
 * @return 1 if queued, 0 if the payload is too large or the queue is full.
 */
static int enqueue(unsigned type, const void *p, size_t n)
{
	if (n > WP1_DATA || S.qlen + 8 + n > sizeof S.queued)
		return 0;
	S.qlen += wp1_packet(S.queued + S.qlen, type, p, n);
	if (S.qlen > S.input_peak)
		S.input_peak = S.qlen;
	return 1;
}

/**
 * @brief Handles one WebSocket message from the active terminal client.
 *
 * Binary messages are split into WP1_INPUT packets; the text message
 * "close" closes the session; "Rnnnccc" (three-digit rows and columns,
 * 2-300 by 2-500) queues a WP1_RESIZE. Anything else is a protocol failure.
 * Stops reading from the socket once 8 KiB of input is queued.
 *
 * @param c Connection that sent the message; ignored unless it is active.
 * @param m Received message.
 */
static void ws_message(struct mg_connection *c, struct mg_ws_message *m)
{
	if (c != S.c || S.closing)
		return;
	S.last = mg_millis();
	if ((m->flags & 15) == 2) {
		if (!m->data.len || m->data.len > WS_MESSAGE) {
			protocol_failure(c);
			return;
		}
		for (size_t off = 0; off < m->data.len;) {
			size_t n = m->data.len - off;
			if (n > WP1_DATA)
				n = WP1_DATA;
			if (!enqueue(WP1_INPUT, m->data.buf + off, n)) {
				protocol_failure(c);
				return;
			}
			off += n;
		}
	} else if (eq(m->data, "close"))
		begin_close();
	else if (m->data.len == 7 && m->data.buf[0] == 'R') {
		const unsigned char *p = (const unsigned char *)m->data.buf;
		unsigned rows = 0, cols = 0;
		unsigned char resize[4];
		for (unsigned i = 1; i < 7; i++) {
			if (p[i] < '0' || p[i] > '9') {
				protocol_failure(c);
				return;
			}
			if (i < 4)
				rows = rows * 10 + p[i] - '0';
			else
				cols = cols * 10 + p[i] - '0';
		}
		resize[0] = (unsigned char)(rows >> 8);
		resize[1] = (unsigned char)rows;
		resize[2] = (unsigned char)(cols >> 8);
		resize[3] = (unsigned char)cols;
		if (rows < 2 || rows > 300 || cols < 2 || cols > 500 ||
		    !enqueue(WP1_RESIZE, resize, 4))
			protocol_failure(c);
	} else
		protocol_failure(c);
	if (S.qlen >= 8192)
		c->is_full = 1; /* Stop socket reads until IPC catches up. */
}

/**
 * @brief Replies with session, process and buffer statistics as JSON.
 *
 * @param c Connection to answer.
 */
static void stats(struct mg_connection *c)
{
	pthread_mutex_lock(&worker.lock);
	pid_t pid = worker.pid, shell = worker.shell, fg = worker.fg;
	pthread_mutex_unlock(&worker.lock);
	mg_http_reply(
		c,
		200,
		"Content-Type: application/json\r\nCache-Control: no-store\r\n",
		"{\"active\":%d,\"supervisor\":%ld,\"shell\":%ld,"
		"\"foreground\":%ld,\"sessions\":%u,\"rejected\":%u,\"protocol_"
		"failures\":%u,\"send_peak\":%lu,\"recv_peak\":%lu,\"input_"
		"peak\":%lu}",
		S.active,
		(long)pid,
		(long)shell,
		(long)fg,
		S.sessions,
		S.rejected,
		S.failures,
		(unsigned long)S.send_peak,
		(unsigned long)S.recv_peak,
		(unsigned long)S.input_peak);
}

/**
 * @brief Mongoose event handler for the fixture HTTP and WebSocket server.
 *
 * Accepts only loopback IPv4 clients up to WS_CONNECTIONS and closes
 * non-WebSocket connections after 5 s. Rejects duplicate headers, wrong Host,
 * query strings, bodies and chunked encoding. Routes POST /fixture (token
 * exchange for a cookie), GET /stats, the /terminal WebSocket upgrade (strict
 * header checks, one session at a time; starts the supervisor launch) and a
 * fixed set of static files with no-store and CSP headers.
 *
 * @param c Connection the event belongs to.
 * @param ev Mongoose event code.
 * @param data Event-specific data (an mg_http_message or mg_ws_message).
 */
static void handle(struct mg_connection *c, int ev, void *data)
{
	if (ev == MG_EV_ACCEPT) {
		int socket_cap = 16384;
		setsockopt((int)(uintptr_t)c->fd,
			   SOL_SOCKET,
			   SO_SNDBUF,
			   &socket_cap,
			   sizeof socket_cap);
		setsockopt((int)(uintptr_t)c->fd,
			   SOL_SOCKET,
			   SO_RCVBUF,
			   &socket_cap,
			   sizeof socket_cap);
		unsigned count = 0;
		for (struct mg_connection *p = c->mgr->conns; p; p = p->next)
			if (!p->is_listening)
				count++;
		if (count > WS_CONNECTIONS || c->rem.is_ip6 ||
		    memcmp(c->rem.ip, "\177\0\0\1", 4))
			c->is_closing = 1;
		c->data[0] = 0;
		c->data[1] = 0;
		uint64_t now = mg_millis();
		memcpy(c->data + 8, &now, sizeof now);
	}
	if (ev == MG_EV_POLL) {
		uint64_t accepted;
		memcpy(&accepted, c->data + 8, sizeof accepted);
		if (!c->is_listening && !c->is_websocket &&
		    mg_millis() - accepted > 5000)
			c->is_closing = 1;
		if (c->send.len > S.send_peak)
			S.send_peak = c->send.len;
		if (c->recv.len > S.recv_peak)
			S.recv_peak = c->recv.len;
	}
	if (ev == MG_EV_HTTP_HDRS) {
		struct mg_http_message *m = data;
		for (size_t i = 0;
		     i < sizeof m->headers / sizeof m->headers[0] &&
		     m->headers[i].name.len;
		     i++)
			for (size_t j = 0; j < i; j++)
				if (!mg_strcasecmp(m->headers[i].name,
						   m->headers[j].name)) {
					reject(c, 400);
					return;
				}
		if (!required(m, "Host", host) || m->body.len > 64 ||
		    m->head.len > 4096 || m->query.len) {
			reject(c, 400);
			return;
		}
		const struct mg_str *len = header(m, "Content-Length");
		if (header(m, "Transfer-Encoding") ||
		    (len && !(eq(*len, "0") || eq(*len, "64")))) {
			reject(c, 400);
			return;
		}
		if (eq(m->uri, "/terminal") && len && !eq(*len, "0")) {
			reject(c, 400);
			return;
		}
		c->data[0] = 1;
	}
	if (ev == MG_EV_HTTP_MSG) {
		struct mg_http_message *m = data;
		if (!c->data[0] || c->is_draining)
			return;
		c->data[0] = 0;
		if (eq(m->uri, "/fixture") && eq(m->method, "POST")) {
			if (!required(m, "Origin", origin) ||
			    !secret_equal(m->body)) {
				reject(c, 403);
				return;
			}
			char headers[200];
			snprintf(
				headers,
				sizeof headers,
				"Cache-Control: no-store\r\nSet-Cookie: "
				"wp1=%s; Path=/; HttpOnly; SameSite=Strict\r\n",
				token);
			mg_http_reply(c, 200, headers, "{}");
			return;
		}
		if (eq(m->uri, "/stats") && eq(m->method, "GET")) {
			if (!authenticated(m)) {
				reject(c, 401);
				return;
			}
			stats(c);
			return;
		}
		if (eq(m->uri, "/terminal")) {
			const struct mg_str *key =
				header(m, "Sec-WebSocket-Key");
			char decoded[20];
			const struct mg_str *extensions =
				header(m, "Sec-WebSocket-Extensions");
			if (!eq(m->method, "GET") ||
			    !eq(m->proto, "HTTP/1.1") || m->body.len ||
			    !required(m, "Origin", origin) ||
			    !required(m, "Upgrade", "websocket") ||
			    !required(m, "Connection", "Upgrade") ||
			    !required(m, "Sec-WebSocket-Version", "13") ||
			    !required(m, "Sec-WebSocket-Protocol", "sb-wp1") ||
			    (extensions && !eq(*extensions,
					       "permessage-deflate; "
					       "client_max_window_bits")) ||
			    !key || key->len != 24 || key->buf[22] != '=' ||
			    key->buf[23] != '=' ||
			    mg_base64_decode(key->buf,
					     key->len,
					     decoded,
					     sizeof decoded) != 16) {
				reject(c, 400);
				return;
			}
			if (!authenticated(m)) {
				reject(c, 401);
				return;
			}
			if (S.active) {
				reject(c, 409);
				return;
			}
			S.active = 1;
			S.closing = 0;
			S.started = 0;
			S.c = c;
			S.qlen = 0;
			S.fd = -1;
			S.since = S.last = S.pong = mg_millis();
			S.ping = 0;
			S.blocked = S.input_blocked = 0;
			S.sessions++;
			pthread_mutex_lock(&worker.lock);
			worker.finished = 0;
			worker.published = -1;
			worker.requested = 1;
			pthread_cond_signal(&worker.wake);
			pthread_mutex_unlock(&worker.lock);
			mg_ws_upgrade(c, m, "");
			S.ws_parser = c->pfn;
			c->pfn = guarded_ws;
			return;
		}
		if (!eq(m->method, "GET")) {
			reject(c, 404);
			return;
		}
		const char *name = NULL;
		if (eq(m->uri, "/"))
			name = "index.html";
		else if (eq(m->uri, "/terminal.js"))
			name = "terminal.js";
		else if (eq(m->uri, "/vendor/xterm.js"))
			name = "vendor/xterm.js";
		else if (eq(m->uri, "/vendor/xterm.css"))
			name = "vendor/xterm.css";
		else if (eq(m->uri, "/vendor/addon-fit.js"))
			name = "vendor/addon-fit.js";
		if (!name) {
			reject(c, 404);
			return;
		}
		char path[PATH_MAX + 40];
		snprintf(path, sizeof path, "%s/%s", webroot, name);
		struct mg_http_serve_opts opts = {0};
		opts.extra_headers =
			"Cache-Control: no-store\r\nX-Content-Type-Options: "
			"nosniff\r\nX-Frame-Options: "
			"DENY\r\nContent-Security-Policy: default-src 'self'; "
			"script-src 'self'; style-src 'self' 'unsafe-inline'; "
			"connect-src 'self'; frame-ancestors 'none'; "
			"object-src 'none'\r\n";
		mg_http_serve_file(c, m, path, &opts);
	}
	if (ev == MG_EV_WS_MSG)
		ws_message(c, data);
	if (ev == MG_EV_WS_CTL && c == S.c) {
		struct mg_ws_message *m = data;
		if ((m->flags & 15) == 10)
			S.pong = mg_millis();
	}
	if (ev == MG_EV_CLOSE && c == S.c) {
		S.c = NULL;
		begin_close();
	}
}

/**
 * @brief Advances the active session once per event-loop iteration.
 *
 * Adopts the IPC socket published by the launcher thread, kills the
 * supervisor 2 s after a close that has not finished, enforces idle (60 s),
 * lifetime (300 s) and pong (15 s) limits, sends pings every 5 s, sends
 * WP1_START, forwards queued input and supervisor output with small
 * budgets, applies back-pressure timeouts, and retires the session once the
 * supervisor has exited and the WebSocket is gone.
 */
static void tick(void)
{
	if (!S.active)
		return;
	uint64_t now = mg_millis();
	int finished;
	pthread_mutex_lock(&worker.lock);
	if (worker.published >= 0) {
		int fd = worker.published;
		worker.published = -1;
		if (S.closing)
			close(fd);
		else
			S.fd = fd;
	}
	finished = worker.finished;
	pthread_mutex_unlock(&worker.lock);
	if (S.closing && !finished && now - S.closed_at > 2000) {
		pthread_mutex_lock(&worker.lock);
		if (worker.pid > 0)
			kill(worker.pid, SIGKILL);
		pthread_mutex_unlock(&worker.lock);
	}
	if (!S.closing && (now - S.last > 60000 || now - S.since > 300000 ||
			   now - S.pong > 15000))
		begin_close();
	if (!S.closing && S.c && now - S.ping > 5000) {
		mg_ws_send(S.c, "", 0, WEBSOCKET_OP_PING);
		S.ping = now;
	}
	if (S.fd >= 0 && !S.closing) {
		if (!S.started) {
			unsigned char packet[8];
			wp1_packet(packet, WP1_START, NULL, 0);
			ssize_t n = send(
				S.fd, packet, 8, MSG_DONTWAIT | MSG_NOSIGNAL);
			if (n == 8)
				S.started = 1;
			else if (errno != EAGAIN && errno != EINTR)
				begin_close();
		}
		for (unsigned budget = 0; S.started && S.qlen && budget < 4;
		     budget++) {
			size_t n = 8 + ((size_t)S.queued[6] << 8) + S.queued[7];
			ssize_t sent = send(
				S.fd, S.queued, n, MSG_DONTWAIT | MSG_NOSIGNAL);
			if (sent == (ssize_t)n) {
				memmove(S.queued, S.queued + n, S.qlen - n);
				S.qlen -= n;
			} else {
				if (sent >= 0 ||
				    (errno != EAGAIN && errno != EINTR))
					begin_close();
				break;
			}
		}
		if (S.c) {
			if (S.qlen < 4096) {
				S.c->is_full = 0;
				S.input_blocked = 0;
			} else if (S.c->is_full) {
				if (!S.input_blocked)
					S.input_blocked = now;
				else if (now - S.input_blocked > 5000)
					begin_close();
			}
		}
		if (S.c && S.c->send.len > WS_HIGH - WP1_DATA - 16) {
			if (!S.blocked)
				S.blocked = now;
			else if (now - S.blocked > 2000)
				begin_close();
		} else {
			S.blocked = 0;
			for (unsigned budget = 0;
			     S.fd >= 0 && S.c && budget < 4;
			     budget++) {
				if (S.c->send.len > WS_HIGH - WP1_DATA - 16)
					break;
				unsigned char p[WP1_DATA + 8];
				ssize_t n = wp1_recv(S.fd, p, sizeof p);
				unsigned type;
				size_t len;
				if (n < 0) {
					if (n == -2 ||
					    (errno != EAGAIN && errno != EINTR))
						begin_close();
					break;
				}
				if (!n) {
					begin_close();
					break;
				}
				if (!wp1_parse(p, (size_t)n, &type, &len)) {
					begin_close();
					break;
				}
				if (type == WP1_OUTPUT)
					mg_ws_send(S.c,
						   p + 8,
						   len,
						   WEBSOCKET_OP_BINARY);
				else if ((type == WP1_READY ||
					  type == WP1_GROUP) &&
					 len == 4) {
					pthread_mutex_lock(&worker.lock);
					if (type == WP1_READY)
						worker.shell =
							(pid_t)wp1_get32(p + 8);
					else
						worker.fg =
							(pid_t)wp1_get32(p + 8);
					pthread_mutex_unlock(&worker.lock);
				} else {
					begin_close();
					break;
				}
				if (S.c && S.c->send.len > S.send_peak)
					S.send_peak = S.c->send.len;
			}
		}
	}
	if (finished) {
		begin_close();
		if (!S.c) {
			S.active = 0;
			S.qlen = 0;
			S.ws_parser = NULL;
		}
	}
}

/**
 * @brief Runs the isolated web-terminal development harness.
 *
 * Usage: --port N --web-root DIR --supervisor PATH --fixture-fd FD. Reads
 * the 64-hex-digit token from FD, drops privileges and limits, starts the
 * launcher thread and serves on 127.0.0.1:N until SIGTERM/SIGINT and the
 * session has ended. Clears the token before returning.
 *
 * @param argc Argument count; must be 9.
 * @param argv Argument vector as described above.
 * @return 0 on clean exit; 77 when run privileged or NO_NEW_PRIVS fails;
 *         64 on bad usage; 65 on a bad fixture fd or token; 66 if a path
 *         cannot be resolved; 67 on rlimit failure; 68 if the subreaper
 *         cannot be set; 69 if the launcher thread fails; 70 if listening
 *         fails.
 */
int sb_harness_run(int argc, char **argv)
{
	if (!wp1_unprivileged())
		return 77;
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
		return 77;
	if (argc != 9 || strcmp(argv[1], "--port") ||
	    strcmp(argv[3], "--web-root") || strcmp(argv[5], "--supervisor") ||
	    strcmp(argv[7], "--fixture-fd"))
		return 64;
	char *end;
	long port = strtol(argv[2], &end, 10);
	if (*end || port < 1024 || port > 65535)
		return 64;
	int fixture = atoi(argv[8]);
	if (fixture < 3)
		return 64;
	if (!wp1_close_fds(fixture))
		return 65;
	if (read(fixture, token, 64) != 64)
		return 65;
	close(fixture);
	for (int i = 0; i < 64; i++)
		if (!((token[i] >= '0' && token[i] <= '9') ||
		      (token[i] >= 'a' && token[i] <= 'f')))
			return 65;
	if (!realpath(argv[4], webroot) ||
	    !realpath(argv[6], worker.executable))
		return 66;
	snprintf(host, sizeof host, "127.0.0.1:%ld", port);
	snprintf(origin, sizeof origin, "http://%s", host);
	struct rlimit files = {256, 256};
	if (setrlimit(RLIMIT_NOFILE, &files))
		return 67;
	worker.maxfd = 256;
	worker.published = -1;
	struct rlimit core = {0, 0};
	if (setrlimit(RLIMIT_CORE, &core))
		return 67;
	signal(SIGTERM, stop);
	signal(SIGINT, stop);
	signal(SIGPIPE, SIG_IGN);
#ifdef PR_SET_CHILD_SUBREAPER
	if (prctl(PR_SET_CHILD_SUBREAPER, 1))
		return 68;
#endif
	if (pthread_create(&worker.thread, NULL, launch_thread, NULL))
		return 69;
	struct mg_mgr mgr;
	mg_mgr_init(&mgr);
	char url[120];
	snprintf(url, sizeof url, "http://%s", host);
	int listen_failed = !mg_http_listen(&mgr, url, handle, NULL);
	if (listen_failed)
		stopping = 1;
	uint64_t shutdown = 0;
	while (!stopping || S.active) {
		if (stopping) {
			begin_close();
			if (!shutdown)
				shutdown = mg_millis();
			if (mg_millis() - shutdown > 2000) {
				pthread_mutex_lock(&worker.lock);
				if (worker.pid > 0)
					kill(worker.pid, SIGKILL);
				pthread_mutex_unlock(&worker.lock);
			}
		}
		mg_mgr_poll(&mgr, 5);
		tick();
	}
	mg_mgr_free(&mgr);
	pthread_mutex_lock(&worker.lock);
	worker.stop = 1;
	pthread_cond_signal(&worker.wake);
	pthread_mutex_unlock(&worker.lock);
	pthread_join(worker.thread, NULL);
	memset(token, 0, sizeof token);
	return listen_failed ? 70 : 0;
}

/**
 * @brief Program entry point; runs the harness.
 *
 * In SB_TERMINAL_POC_LINK_CHECK builds it only proves the binary links.
 *
 * @param argc Argument count.
 * @param argv Argument vector.
 * @return Exit status of sb_harness_run(), or 77 in link-check builds.
 */
int main(int argc, char **argv)
{
#ifdef SB_TERMINAL_POC_LINK_CHECK
	(void)argc;
	(void)argv;
	return 77;
#else
	return sb_harness_run(argc, argv);
#endif
}
