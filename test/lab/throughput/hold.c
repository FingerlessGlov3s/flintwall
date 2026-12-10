// hold: many real, established TCP connections through the router, held open and checked, for the
// scaling runs' full conntrack table (each one an assured entry, which the kernel's early drop can't
// take) and for the commits under load (connections that must outlive every commit). Built on the
// client with gcc and copied to the server, as flood is:
//   gcc -O2 -static -o hold hold.c
//   hold serve <port>
//       accept on [::]:<port>, both families, and echo whatever comes; one status line every 5 s
//   hold dial <4|6> <src> <bits> <dst> <port> <count> <rate> <every> <seconds>
//       open <count> connections to <dst>:<port>, <rate> a second, each from <src> with its low <bits>
//       bits counted up (the many clients behind the client, local there), then every <every> seconds
//       send one byte on each and expect it back before the next round. One status line a round:
//         opened= connects started, up= established, pending= connects not done, failed= connects
//         refused or timed out (after 15 s), dead= established ones that ended or errored,
//         echo-ok= answered last round, echo-missing= established but silent last round
//       Ends after <seconds> (0: until SIGTERM), closing everything, and prints a last line.
// Each process raises its own file limit; with more than about 1,000,000 a run needs several.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef IP_BIND_ADDRESS_NO_PORT
#define IP_BIND_ADDRESS_NO_PORT 24
#endif
#ifndef IPV6_FREEBIND
#define IPV6_FREEBIND 78
#endif

static volatile sig_atomic_t stop;
static void onterm(int s) { (void)s; stop = 1; }

static double now(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static void rlimit(void) {
	struct rlimit r = {.rlim_cur = 1048576, .rlim_max = 1048576};
	if (setrlimit(RLIMIT_NOFILE, &r) < 0) perror("setrlimit");
}

static void nonblock(int fd) { fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK); }

static int serve(int port) {
	int ls = socket(AF_INET6, SOCK_STREAM, 0), one = 1, zero = 0;
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	setsockopt(ls, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
	struct sockaddr_in6 a = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = in6addr_any};
	if (bind(ls, (struct sockaddr *)&a, sizeof a) < 0 || listen(ls, 65535) < 0) { perror("listen"); return 1; }
	nonblock(ls);
	int ep = epoll_create1(0);
	struct epoll_event ev = {.events = EPOLLIN, .data.fd = ls};
	epoll_ctl(ep, EPOLL_CTL_ADD, ls, &ev);
	long open = 0, accepted = 0, closed = 0;
	double last = now();
	struct epoll_event evs[1024];
	char buf[4096];
	while (!stop) {
		int n = epoll_wait(ep, evs, 1024, 500);
		for (int i = 0; i < n; i++) {
			int fd = evs[i].data.fd;
			if (fd == ls) {
				for (;;) {
					int c = accept4(ls, NULL, NULL, SOCK_NONBLOCK);
					if (c < 0) break;
					struct epoll_event ce = {.events = EPOLLIN, .data.fd = c};
					epoll_ctl(ep, EPOLL_CTL_ADD, c, &ce);
					open++, accepted++;
				}
				continue;
			}
			ssize_t r = read(fd, buf, sizeof buf);
			if (r > 0) {
				if (write(fd, buf, r) < 0) { /* the next read sees the error */ }
			} else if (r == 0 || (errno != EAGAIN && errno != EINTR)) {
				close(fd);
				open--, closed++;
			}
		}
		if (now() - last >= 5) {
			last = now();
			printf("serve open=%ld accepted=%ld closed=%ld\n", open, accepted, closed);
			fflush(stdout);
		}
	}
	printf("serve done open=%ld accepted=%ld closed=%ld\n", open, accepted, closed);
	return 0;
}

enum { S_FREE, S_CONNECTING, S_UP, S_DEAD, S_FAILED };
struct conn { int fd; uint8_t st, waiting; double t0; };

static int dial(int argc, char **argv) {
	if (argc < 11) { fprintf(stderr, "hold dial <4|6> <src> <bits> <dst> <port> <count> <rate> <every> <seconds>\n"); return 2; }
	int fam = atoi(argv[2]), bits = atoi(argv[4]), port = atoi(argv[6]);
	long count = atol(argv[7]), rate = atol(argv[8]);
	double every = atof(argv[9]), secs = atof(argv[10]);
	struct in_addr s4, d4;
	struct in6_addr s6, d6;
	if (fam == 4 ? inet_pton(AF_INET, argv[3], &s4) != 1 || inet_pton(AF_INET, argv[5], &d4) != 1
		     : inet_pton(AF_INET6, argv[3], &s6) != 1 || inet_pton(AF_INET6, argv[5], &d6) != 1) {
		fprintf(stderr, "bad address\n");
		return 2;
	}
	struct conn *cs = calloc(count, sizeof *cs);
	int ep = epoll_create1(0);
	struct epoll_event evs[4096];
	long opened = 0, up = 0, pending = 0, failed = 0, dead = 0, ok = 0, missing = 0;
	double start = now(), lastround = start, lastline = start;
	long hosts = bits >= 31 ? (1L << 30) : (1L << bits);
	char b = 'x', buf[256];
	int binderr = 0;
	while (!stop && (secs <= 0 || now() - start < secs)) {
		// Open what this moment's rate allows
		long want = (long)((now() - start) * rate);
		if (want > count) want = count;
		while (opened < want) {
			struct conn *c = &cs[opened];
			int fd = socket(fam == 4 ? AF_INET : AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0), one = 1;
			if (fd < 0) { perror("socket"); stop = 1; break; }
			setsockopt(fd, IPPROTO_IP, IP_BIND_ADDRESS_NO_PORT, &one, sizeof one);
			long h = 1 + opened % (hosts - 1 > 0 ? hosts - 1 : 1);
			int r;
			if (fam == 4) {
				struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl((ntohl(s4.s_addr) & ~(uint32_t)(hosts - 1)) | (uint32_t)h)};
				struct sockaddr_in da = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr = d4};
				if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0 && !binderr++) perror("bind");
				r = connect(fd, (struct sockaddr *)&da, sizeof da);
			} else {
				struct sockaddr_in6 sa = {.sin6_family = AF_INET6, .sin6_addr = s6};
				// the low bits of the address, up to 30 of them
				uint32_t lo = (uint32_t)sa.sin6_addr.s6_addr[12] << 24 | sa.sin6_addr.s6_addr[13] << 16 | sa.sin6_addr.s6_addr[14] << 8 | sa.sin6_addr.s6_addr[15];
				lo = (lo & ~(uint32_t)(hosts - 1)) | (uint32_t)h;
				sa.sin6_addr.s6_addr[12] = lo >> 24, sa.sin6_addr.s6_addr[13] = lo >> 16, sa.sin6_addr.s6_addr[14] = lo >> 8, sa.sin6_addr.s6_addr[15] = lo;
				struct sockaddr_in6 da = {.sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = d6};
				// IPv6 binds to an address of a local route (not one on an interface) only freely
				setsockopt(fd, IPPROTO_IPV6, IPV6_FREEBIND, &one, sizeof one);
				if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0 && !binderr++) perror("bind");
				r = connect(fd, (struct sockaddr *)&da, sizeof da);
			}
			c->fd = fd, c->t0 = now();
			if (r == 0) c->st = S_UP, up++;
			else if (errno == EINPROGRESS) c->st = S_CONNECTING, pending++;
			else { c->st = S_FAILED, failed++; close(fd); c->fd = -1; opened++; continue; }
			struct epoll_event e = {.events = EPOLLIN | EPOLLOUT, .data.u64 = (uint64_t)opened};
			epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
			opened++;
		}
		int n = epoll_wait(ep, evs, 4096, 10);
		for (int i = 0; i < n; i++) {
			struct conn *c = &cs[evs[i].data.u64];
			if (c->st == S_CONNECTING) {
				int err = 0;
				socklen_t el = sizeof err;
				getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &el);
				pending--;
				if (err) { c->st = S_FAILED, failed++; epoll_ctl(ep, EPOLL_CTL_DEL, c->fd, NULL); close(c->fd); c->fd = -1; continue; }
				c->st = S_UP, up++;
				struct epoll_event e = {.events = EPOLLIN, .data.u64 = evs[i].data.u64};
				epoll_ctl(ep, EPOLL_CTL_MOD, c->fd, &e);
				continue;
			}
			if (c->st != S_UP) continue;
			ssize_t r = read(c->fd, buf, sizeof buf);
			if (r > 0) {
				if (c->waiting) c->waiting = 0, ok++;
			} else if (r == 0 || (errno != EAGAIN && errno != EINTR)) {
				c->st = S_DEAD, up--, dead++;
				epoll_ctl(ep, EPOLL_CTL_DEL, c->fd, NULL);
				close(c->fd);
				c->fd = -1;
			}
		}
		double t = now();
		// Connects that haven't finished in 15 s count as failed (the SYN was dropped)
		if (pending > 0 && t - lastline >= 1) {
			for (long i = 0; i < opened; i++)
				if (cs[i].st == S_CONNECTING && t - cs[i].t0 > 15) {
					cs[i].st = S_FAILED, pending--, failed++;
					epoll_ctl(ep, EPOLL_CTL_DEL, cs[i].fd, NULL);
					close(cs[i].fd);
					cs[i].fd = -1;
				}
		}
		if (every > 0 && t - lastround >= every) {
			// What didn't answer last round, then a byte on every established one
			missing = 0;
			for (long i = 0; i < opened; i++)
				if (cs[i].st == S_UP && cs[i].waiting) missing++;
			printf("t=%.0f opened=%ld up=%ld pending=%ld failed=%ld dead=%ld echo-ok=%ld echo-missing=%ld\n", t - start, opened, up, pending, failed, dead, ok, missing);
			fflush(stdout);
			ok = 0;
			for (long i = 0; i < opened; i++)
				if (cs[i].st == S_UP) {
					if (write(cs[i].fd, &b, 1) == 1) cs[i].waiting = 1;
				}
			lastround = lastline = t;
		} else if (t - lastline >= 5) {
			printf("t=%.0f opened=%ld up=%ld pending=%ld failed=%ld dead=%ld\n", t - start, opened, up, pending, failed, dead);
			fflush(stdout);
			lastline = t;
		}
	}
	missing = 0;
	for (long i = 0; i < opened; i++)
		if (cs[i].st == S_UP && cs[i].waiting) missing++;
	printf("done opened=%ld up=%ld pending=%ld failed=%ld dead=%ld echo-ok=%ld echo-missing=%ld\n", opened, up, pending, failed, dead, ok, missing);
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv) {
	signal(SIGTERM, onterm);
	signal(SIGINT, onterm);
	signal(SIGPIPE, SIG_IGN);
	rlimit();
	if (argc >= 3 && strcmp(argv[1], "serve") == 0) return serve(atoi(argv[2]));
	if (argc >= 2 && strcmp(argv[1], "dial") == 0) return dial(argc, argv);
	fprintf(stderr, "usage: hold serve <port> | hold dial <4|6> <src> <bits> <dst> <port> <count> <rate> <every> <seconds>\n");
	return 2;
}
