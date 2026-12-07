/* -*- c-basic-offset: 8 -*- */
/*
 * dsosd service main loop
 *
 * The rpcgen generated main runs every request for every client on a
 * single thread from svc_run(). This replaces it with a listener
 * thread that accepts TCP connections and one thread per connection:
 *
 * - The listener polls the TCP rendezvous socket and the UDP socket.
 *   It accepts connections itself and services UDP requests inline.
 * - Each connection thread wraps its fd with svc_fd_create() and
 *   loops on poll() + svc_getreq_common() for that fd only, so
 *   requests on one connection stay ordered (which the client
 *   expects) while connections run in parallel.
 * - When the connection dies, libtirpc destroys the transport on the
 *   connection's own thread and calls the read-error handler first;
 *   the handler marks the connection dead so the thread stops using
 *   the fd before it is closed and its number can be reused.
 *
 * Environment:
 *   DSOSD_PORT  Listen on this TCP port instead of an ephemeral one.
 *               If the program is already registered with the
 *               portmapper (another dsosd on this host), keep running
 *               unregistered so clients can connect with host:port.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <rpc/rpc.h>
#include <rpc/pmap_clnt.h>
#include "sosapi.h"
#include "dsosd.h"

extern void sosdb_1(struct svc_req *rqstp, SVCXPRT *transp);
extern void sosdb_2(struct svc_req *rqstp, SVCXPRT *transp);

/*
 * SOSVERS2 lists only the procedures that changed (see sosapi.x).
 * Route those to the version 2 dispatcher and everything else,
 * including NULLPROC, to version 1.
 */
static void sosdb_2_dispatch(struct svc_req *rqstp, SVCXPRT *transp)
{
	switch (rqstp->rq_proc) {
	case QUERY_NEXT2:
	case OBJ_CREATE2:
	case QUERY_SELECT2:
		sosdb_2(rqstp, transp);
		break;
	default:
		sosdb_1(rqstp, transp);
		break;
	}
}

struct dsos_version {
	rpcvers_t vers;
	void (*dispatch)(struct svc_req *, SVCXPRT *);
} dsos_versions[] = {
	{ SOSVERS, sosdb_1 },
	{ SOSVERS2, sosdb_2_dispatch },
};
#define DSOS_VERSION_COUNT (sizeof(dsos_versions) / sizeof(dsos_versions[0]))

struct close_cb {
	dsosd_conn_close_fn fn;
	void *arg;
	struct close_cb *next;
};

struct dsosd_conn {
	int fd;
	SVCXPRT *xprt;
	volatile int dead;
	pthread_t thread;
	struct close_cb *close_list;
	/*
	 * The transport's ops with xp_destroy replaced by
	 * conn_xp_destroy, and the original destroy it chains to.
	 */
	struct xp_ops ops;
	void (*orig_destroy)(SVCXPRT *);
};

static __thread struct dsosd_conn *tls_conn;

struct dsosd_conn *dsosd_conn_current(void)
{
	return tls_conn;
}

int dsosd_conn_on_close(struct dsosd_conn *conn, dsosd_conn_close_fn fn, void *arg)
{
	struct close_cb *cb = malloc(sizeof *cb);
	if (!cb)
		return ENOMEM;
	cb->fn = fn;
	cb->arg = arg;
	/* Only the connection's own thread touches the list */
	cb->next = conn->close_list;
	conn->close_list = cb;
	return 0;
}

/*
 * Destroy hook. libtirpc destroys a transport whose read or write
 * failed from inside svc_getreq_common(), and that closes the fd. This
 * runs first, on the connection's own thread, so the loop below stops
 * using the fd before its number can be reused by a new connection.
 * It also runs when this thread destroys the transport itself.
 *
 * The SVCXPRT and struct xp_ops are public in <rpc/svc.h>, so this
 * works with any libtirpc and needs no library change.
 */
static void conn_xp_destroy(SVCXPRT *xprt)
{
	struct dsosd_conn *conn = tls_conn;
	conn->dead = 1;
	conn->orig_destroy(xprt);
}

static void conn_cleanup(struct dsosd_conn *conn)
{
	struct close_cb *cb;
	while ((cb = conn->close_list)) {
		conn->close_list = cb->next;
		cb->fn(cb->arg);
		free(cb);
	}
	free(conn);
}

static void *conn_proc(void *arg)
{
	struct dsosd_conn *conn = arg;
	struct pollfd pfd;
	int rc;

	tls_conn = conn;
	pthread_setname_np(pthread_self(), "dsosd:conn");
	conn->xprt = svc_fd_create(conn->fd, 0, 0);
	if (!conn->xprt) {
		syslog(LOG_ERR, "dsosd: svc_fd_create failed for fd %d\n", conn->fd);
		close(conn->fd);
		conn_cleanup(conn);
		return NULL;
	}
	conn->ops = *conn->xprt->xp_ops;
	conn->orig_destroy = conn->ops.xp_destroy;
	conn->ops.xp_destroy = conn_xp_destroy;
	conn->xprt->xp_ops = &conn->ops;

	while (!conn->dead) {
		pfd.fd = conn->fd;
		pfd.events = POLLIN | POLLRDHUP;
		pfd.revents = 0;
		rc = poll(&pfd, 1, -1);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			syslog(LOG_ERR, "dsosd: poll error %d on fd %d\n", errno, conn->fd);
			break;
		}
		svc_getreq_common(conn->fd);
	}
	if (!conn->dead)
		/* We left the loop on our own; this closes the fd */
		SVC_DESTROY(conn->xprt);
	syslog(LOG_INFO, "DSOS CONNECTION CLOSED: fd %d\n", conn->fd);
	conn_cleanup(conn);
	return NULL;
}

static int start_conn(int fd)
{
	pthread_attr_t attr;
	struct dsosd_conn *conn;
	int one = 1;
	int rc;

	(void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	conn = calloc(1, sizeof(*conn));
	if (!conn)
		return ENOMEM;
	conn->fd = fd;
	pthread_attr_init(&attr);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	rc = pthread_create(&conn->thread, &attr, conn_proc, conn);
	pthread_attr_destroy(&attr);
	if (rc) {
		free(conn);
		return rc;
	}
	return 0;
}

static int tcp_listen_socket(int port)
{
	struct sockaddr_in sin;
	int one = 1;
	int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	(void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_addr.s_addr = htonl(INADDR_ANY);
	sin.sin_port = htons(port);
	if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
		close(fd);
		return -1;
	}
	if (listen(fd, SOMAXCONN) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static volatile sig_atomic_t stop_requested;
static void stop_handler(int sig)
{
	stop_requested = 1;
}

int main(int argc, char **argv)
{
	struct sigaction sa;
	sigset_t stop_set, run_mask;
	SVCXPRT *udp, *tcp;
	struct pollfd pfd[2];
	const char *port_str = getenv("DSOSD_PORT");
	int port = port_str ? atoi(port_str) : 0;
	int tcp_fd = RPC_ANYSOCK;
	int rc, i;

	signal(SIGPIPE, SIG_IGN);

	/*
	 * SIGTERM and SIGINT stop dsosd with a normal exit, so atexit
	 * handlers (e.g. AddressSanitizer's leak check) run. They are
	 * blocked in every thread and only delivered to this one while
	 * it waits in ppoll(); threads created later inherit the mask.
	 */
	sigemptyset(&stop_set);
	sigaddset(&stop_set, SIGTERM);
	sigaddset(&stop_set, SIGINT);
	pthread_sigmask(SIG_BLOCK, &stop_set, &run_mask);
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = stop_handler;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);

	if (port) {
		tcp_fd = tcp_listen_socket(port);
		if (tcp_fd < 0) {
			fprintf(stderr, "dsosd: cannot listen on TCP port %d: %s\n",
				port, strerror(errno));
			exit(1);
		}
	} else {
		for (i = 0; i < DSOS_VERSION_COUNT; i++)
			pmap_unset(SOSDB, dsos_versions[i].vers);
	}

	udp = NULL;
	if (!port) {
		udp = svcudp_create(RPC_ANYSOCK);
		if (udp == NULL) {
			fprintf(stderr, "dsosd: cannot create udp service.\n");
			exit(1);
		}
		for (i = 0; i < DSOS_VERSION_COUNT; i++) {
			if (!svc_register(udp, SOSDB, dsos_versions[i].vers,
					  dsos_versions[i].dispatch, IPPROTO_UDP)) {
				fprintf(stderr, "dsosd: unable to register "
					"(SOSDB, %d, udp).\n", (int)dsos_versions[i].vers);
				exit(1);
			}
		}
	}

	tcp = svctcp_create(tcp_fd, 0, 0);
	if (tcp == NULL) {
		fprintf(stderr, "dsosd: cannot create tcp service.\n");
		exit(1);
	}
	for (i = 0; i < DSOS_VERSION_COUNT; i++) {
		if (svc_register(tcp, SOSDB, dsos_versions[i].vers,
				 dsos_versions[i].dispatch, IPPROTO_TCP))
			continue;
		if (!port) {
			fprintf(stderr, "dsosd: unable to register (SOSDB, %d, tcp).\n",
				(int)dsos_versions[i].vers);
			exit(1);
		}
		/*
		 * The dispatch table entry exists (svc_register adds it
		 * before talking to the portmapper); only the portmapper
		 * registration failed, e.g. another dsosd on this host.
		 */
		fprintf(stderr, "dsosd: portmapper registration of version %d "
			"failed, serving unregistered on port %d\n",
			(int)dsos_versions[i].vers, port);
	}

	for (;;) {
		int nfds = 0;
		pfd[nfds].fd = tcp->xp_fd;
		pfd[nfds].events = POLLIN;
		nfds++;
		if (udp) {
			pfd[nfds].fd = udp->xp_fd;
			pfd[nfds].events = POLLIN;
			nfds++;
		}
		rc = ppoll(pfd, nfds, NULL, &run_mask);
		if (stop_requested)
			exit(0);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			perror("dsosd: poll");
			break;
		}
		if (pfd[0].revents & POLLIN) {
			int fd = accept(tcp->xp_fd, NULL, NULL);
			if (fd >= 0) {
				rc = start_conn(fd);
				if (rc) {
					syslog(LOG_ERR, "dsosd: error %d starting "
					       "connection thread\n", rc);
					close(fd);
				}
			}
		}
		if (udp && (pfd[1].revents & POLLIN))
			svc_getreq_common(udp->xp_fd);
	}
	exit(1);
}
