// flood: minimum-size TCP SYNs, UDP packets or ICMP echo requests, as fast as the threads can send, for the throughput
// suite's flood cases. Each packet has a random source port, and with spoof bits a random source
// address in the low bits of the one given, so every packet starts a new connection on the router.
// Built on the client with gcc (the Alpine lab VMs have it) and copied where it's needed:
//   gcc -O2 -static -pthread -o flood flood.c
//   flood <ifname> <next hop's MAC> <4|6> <syn|udp|icmp> <src> <dst> <dport> <seconds> <threads> <spoof bits> [pps per thread]
// Prints what it sent. It sends through AF_PACKET, so the sender's own firewall and routes don't apply.
// With FLOOD_RX=1 in the environment (syn only), a thread also reads the answers on the same interface
// and prints how many SYN-ACKs came back and how long each connection's setup took: each SYN carries
// its send time, in microseconds, as its sequence number, and the SYN-ACK acknowledges it plus one,
// so the round trip through the router (the SYN's first-packet path out, the SYN-ACK's reply path
// back) is read from the answer alone, with no table. Answers that come back after the run's end plus
// one second aren't counted; the sockets' own drops (rx-drops) are, so a reader that fell behind isn't
// taken for loss in the router. The answers are read by 4 threads, on sockets in one fanout group.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <poll.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int fam, syn, icmp, secs, spoof, ifindex;
static long rate;
static unsigned char dmac[6], smac[6];
static struct in6_addr src6, dst6;
static struct in_addr src4, dst4;
static uint16_t dport;
static volatile int stop, rxstop;

static uint32_t now_us(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (uint32_t)((uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u);
}

/* The answers: a histogram of setup times in microseconds, 1 us wide up to MAXUS, per reader. The
 * readers are RXT sockets in one fanout group, the kernel spreading answers over them by flow, bound to
 * the family's own protocol so the client's outgoing SYNs aren't copied to them. */
#define MAXUS 2000000
#define RXT 4
struct rx { uint32_t *hist; long answered, rsts, late; unsigned drops; };
static struct rx rxs[RXT];

static void *receiver(void *arg) {
	struct rx *me = arg;
	int proto = htons(fam == 4 ? ETH_P_IP : ETH_P_IPV6);
	int fd = socket(AF_PACKET, SOCK_RAW, proto);
	if (fd < 0) { perror("rx socket"); return NULL; }
	struct sockaddr_ll sa = {.sll_family = AF_PACKET, .sll_protocol = proto, .sll_ifindex = ifindex};
	if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) { perror("rx bind"); return NULL; }
	int big = 64 << 20;
	setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof big);
	int fo = (getpid() & 0xffff) | PACKET_FANOUT_HASH << 16;
	if (setsockopt(fd, SOL_PACKET, PACKET_FANOUT, &fo, sizeof fo) < 0) perror("fanout");
	unsigned char b[256];
	struct pollfd pf = {.fd = fd, .events = POLLIN};
	while (!rxstop) {
		if (poll(&pf, 1, 100) <= 0) continue;
		for (;;) {
			struct sockaddr_ll from;
			socklen_t fl = sizeof from;
			ssize_t n = recvfrom(fd, b, sizeof b, MSG_DONTWAIT | MSG_TRUNC, (struct sockaddr *)&from, &fl);
			if (n <= 0) break;
			uint32_t t = now_us();
			if (from.sll_pkttype == PACKET_OUTGOING || n < 54) continue;
			unsigned char *l4;
			if (fam == 4 && b[23] == 6) l4 = b + 14 + (b[14] & 15) * 4;
			else if (fam == 6 && b[20] == 6 && n >= 74) l4 = b + 54;
			else continue;
			if (l4 + 20 > b + sizeof b || (l4[0] << 8 | l4[1]) != dport) continue;
			if (l4[13] & 0x04) { me->rsts++; continue; }
			if ((l4[13] & 0x12) != 0x12) continue;
			uint32_t ack = (uint32_t)l4[8] << 24 | (uint32_t)l4[9] << 16 | (uint32_t)l4[10] << 8 | l4[11];
			uint32_t d = t - (ack - 1);
			if (stop == 2) { me->late++; continue; }
			me->answered++;
			me->hist[d < MAXUS ? d : MAXUS - 1]++;
		}
	}
	struct tpacket_stats st;
	socklen_t sl = sizeof st;
	if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &st, &sl) == 0) me->drops = st.tp_drops;
	close(fd);
	return NULL;
}

static long pct(const uint32_t *hist, long n, double q) {
	long want = (long)(n * q), seen = 0;
	for (long i = 0; i < MAXUS; i++) {
		seen += hist[i];
		if (seen > want) return i;
	}
	return MAXUS;
}

static uint32_t csum_add(uint32_t s, const void *p, size_t n) {
	const uint8_t *b = p;
	for (; n > 1; n -= 2, b += 2) s += (uint32_t)b[0] << 8 | b[1];
	if (n) s += (uint32_t)b[0] << 8;
	return s;
}

static uint16_t csum_fold(uint32_t s) {
	while (s >> 16) s = (s & 0xffff) + (s >> 16);
	return htons((uint16_t)~s);
}

static uint64_t rnd(uint64_t *x) {
	*x ^= *x << 13;
	*x ^= *x >> 7;
	*x ^= *x << 17;
	return *x;
}

static void *sender(void *arg) {
	long id = (long)arg;
	int fd = socket(AF_PACKET, SOCK_RAW, 0);
	if (fd < 0) { perror("socket"); return NULL; }
	struct sockaddr_ll to = {.sll_family = AF_PACKET, .sll_ifindex = ifindex, .sll_halen = 6};
	memcpy(to.sll_addr, dmac, 6);
	unsigned char f[128];
	uint64_t x = 0x9e3779b97f4a7c15ull ^ (uint64_t)(id + 1) * 0x2545f4914f6cdd1dull ^ (uint64_t)time(NULL);
	long sent = 0;
	struct timespec start, now;
	clock_gettime(CLOCK_MONOTONIC, &start);
	while (!stop) {
		memset(f, 0, sizeof f);
		memcpy(f, dmac, 6);
		memcpy(f + 6, smac, 6);
		int l4len = syn ? 24 : 8 + 18; // a SYN with its MSS option, or UDP or an echo with a little payload
		int proto = syn ? 6 : icmp ? (fam == 4 ? 1 : 58) : 17;
		unsigned char *ip = f + 14, *l4;
		uint32_t s = 0;
		uint16_t sp = 1024 + rnd(&x) % 64000;
		int len;
		if (fam == 4) {
			f[12] = 0x08, f[13] = 0x00;
			struct in_addr a = src4;
			if (spoof) a.s_addr = htonl(ntohl(a.s_addr) ^ (uint32_t)(rnd(&x) & ((1ull << spoof) - 1)));
			ip[0] = 0x45, ip[8] = 64, ip[9] = proto;
			uint16_t tot = htons(20 + l4len);
			memcpy(ip + 2, &tot, 2);
			memcpy(ip + 12, &a, 4);
			memcpy(ip + 16, &dst4, 4);
			uint16_t c = csum_fold(csum_add(0, ip, 20));
			memcpy(ip + 10, &c, 2);
			l4 = ip + 20;
			s = csum_add(s, ip + 12, 8);
			len = 14 + 20 + l4len;
		} else {
			f[12] = 0x86, f[13] = 0xdd;
			struct in6_addr a = src6;
			if (spoof) {
				uint64_t r = rnd(&x) & (spoof >= 64 ? ~0ull : ((1ull << spoof) - 1));
				for (int i = 0; i < 8; i++) a.s6_addr[15 - i] ^= (uint8_t)(r >> (8 * i));
			}
			ip[0] = 0x60, ip[6] = proto, ip[7] = 64;
			uint16_t pl = htons(l4len);
			memcpy(ip + 4, &pl, 2);
			memcpy(ip + 8, &a, 16);
			memcpy(ip + 24, &dst6, 16);
			l4 = ip + 40;
			s = csum_add(s, ip + 8, 32);
			len = 14 + 40 + l4len;
		}
		uint16_t spn = htons(sp), dpn = htons(dport);
		if (icmp) {
			/* An echo request: its identifier random, as a source port is, so each is a new
			 * connection; the sequence number is the dport given */
			l4[0] = fam == 4 ? 8 : 128;
			memcpy(l4 + 4, &spn, 2);
			memcpy(l4 + 6, &dpn, 2);
		} else {
			memcpy(l4, &spn, 2);
			memcpy(l4 + 2, &dpn, 2);
		}
		if (icmp) {
		} else if (syn) {
			/* Its send time, which the SYN-ACK hands back as its acknowledgement less one */
			uint32_t seq = htonl(now_us());
			memcpy(l4 + 4, &seq, 4);
			l4[12] = 6 << 4, l4[13] = 0x02, l4[14] = 0xfa, l4[15] = 0xf0;
			l4[20] = 2, l4[21] = 4, l4[22] = 0x05, l4[23] = 0xb4; // MSS 1460
		} else {
			uint16_t ul = htons(l4len);
			memcpy(l4 + 4, &ul, 2);
		}
		/* ICMPv4's checksum has no pseudo-header; ICMPv6's, TCP's and UDP's do */
		if (icmp && fam == 4) s = 0;
		else s += proto + l4len;
		uint16_t c = csum_fold(csum_add(s, l4, l4len));
		memcpy(l4 + (syn ? 16 : icmp ? 2 : 6), &c, 2);
		if (len < 60) len = 60;
		if (sendto(fd, f, len, 0, (struct sockaddr *)&to, sizeof to) == len) sent++;
		/* Paced every 64 packets, or every packet at a slow rate, which would otherwise go as one burst */
		if (rate > 0 && (rate < 1000 || sent % 64 == 0)) {
			for (;;) {
				clock_gettime(CLOCK_MONOTONIC, &now);
				double el = now.tv_sec - start.tv_sec + (now.tv_nsec - start.tv_nsec) / 1e9;
				if (sent <= el * rate || stop) break;
				struct timespec ns = {0, 200000};
				nanosleep(&ns, NULL);
			}
		}
	}
	close(fd);
	return (void *)sent;
}

static int mac(const char *s, unsigned char *m) {
	return sscanf(s, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6;
}

int main(int argc, char **argv) {
	if (argc < 11) {
		fprintf(stderr, "usage: flood <ifname> <next hop's MAC> <4|6> <syn|udp|icmp> <src> <dst> <dport> <seconds> <threads> <spoof bits> [pps per thread]\n");
		return 2;
	}
	fam = atoi(argv[3]);
	syn = strcmp(argv[4], "syn") == 0;
	icmp = strcmp(argv[4], "icmp") == 0;
	int ok = fam == 4 ? inet_pton(AF_INET, argv[5], &src4) == 1 && inet_pton(AF_INET, argv[6], &dst4) == 1
	                  : inet_pton(AF_INET6, argv[5], &src6) == 1 && inet_pton(AF_INET6, argv[6], &dst6) == 1;
	if (!ok || !mac(argv[2], dmac)) { fprintf(stderr, "bad address\n"); return 2; }
	dport = atoi(argv[7]), secs = atoi(argv[8]);
	int threads = atoi(argv[9]);
	spoof = atoi(argv[10]);
	rate = argc > 11 ? atol(argv[11]) : 0;
	ifindex = if_nametoindex(argv[1]);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct ifreq ifr = {0};
	strncpy(ifr.ifr_name, argv[1], IFNAMSIZ - 1);
	if (!ifindex || ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { perror(argv[1]); return 1; }
	memcpy(smac, ifr.ifr_hwaddr.sa_data, 6);
	close(fd);
	pthread_t t[64], rx[RXT];
	if (threads < 1 || threads > 64) threads = 1;
	const char *rxenv = getenv("FLOOD_RX");
	int dorx = syn && rxenv && strcmp(rxenv, "1") == 0;
	if (dorx) {
		for (int i = 0; i < RXT; i++) {
			rxs[i].hist = calloc(MAXUS, sizeof(uint32_t));
			pthread_create(&rx[i], NULL, receiver, &rxs[i]);
		}
		usleep(100000);
	}
	for (long i = 0; i < threads; i++) pthread_create(&t[i], NULL, sender, (void *)i);
	sleep(secs);
	stop = 1;
	long total = 0;
	for (int i = 0; i < threads; i++) {
		void *r;
		pthread_join(t[i], &r);
		total += (long)r;
	}
	if (dorx) {
		/* The last answers are on their way: a second more, then anything later is late */
		sleep(1);
		stop = 2;
		usleep(200000);
		rxstop = 1;
		long answered = 0, rsts = 0, late = 0;
		unsigned drops = 0;
		for (int i = 0; i < RXT; i++) {
			pthread_join(rx[i], NULL);
			answered += rxs[i].answered, rsts += rxs[i].rsts, late += rxs[i].late, drops += rxs[i].drops;
			if (i)
				for (long k = 0; k < MAXUS; k++) rxs[0].hist[k] += rxs[i].hist[k];
		}
		uint32_t *h = rxs[0].hist;
		printf("answered=%ld answered-pct=%.2f setup-us-p50=%ld setup-us-p90=%ld setup-us-p99=%ld setup-us-p999=%ld setup-us-max=%ld rsts=%ld late=%ld rx-drops=%u ",
		       answered, total ? 100.0 * answered / total : 0, pct(h, answered, .5), pct(h, answered, .9), pct(h, answered, .99), pct(h, answered, .999),
		       pct(h, answered, 1), rsts, late, drops);
	}
	printf("sent=%ld kpps=%ld threads=%d family=%d kind=%s spoof=%d\n", total, total / secs / 1000, threads, fam, argv[4], spoof);
	return 0;
}
