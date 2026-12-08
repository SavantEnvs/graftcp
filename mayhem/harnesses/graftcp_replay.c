/*
 * graftcp-replay: the TRACEE for the graftcp-cli-replay target.  Not a fuzz
 * harness itself and built without instrumentation: the fuzzed program is the
 * tracer (graftcp_cli), which intercepts every syscall this helper makes and
 * rewrites/restores sockaddrs in its memory and tracks its fds.
 *
 * It reads the input file as an op list and replays it as real syscalls
 * (socket, connect, sendto, sendmsg, sendmmsg, dup/dup2/dup3, fcntl, close,
 * close_range) with fuzzer-chosen families, address lengths, msghdr layouts
 * and fds.  Sockets are non-blocking and SIGPIPE is ignored so no op blocks;
 * destination IPs are forced onto loopback so nothing leaves the host (the
 * family, length and layout the tracer parses stay fuzzed).  At most MAX_OPS
 * ops run.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#define MAX_OPS 64
#define MAX_FDS 16

static const uint8_t *in;
static size_t in_left;

static uint8_t u8(void)
{
	if (in_left == 0)
		return 0;
	in_left--;
	return *in++;
}

static uint16_t u16(void)
{
	return (uint16_t)(u8() | (u8() << 8));
}

static int fds[MAX_FDS];

static int pick_fd(void)
{
	uint8_t b = u8();
	if (b >= 0xf0)
		return (int)b - 0x100;	/* small negative fds */
	if (b & 0x80)
		return b & 0x7f;	/* raw fd number */
	return fds[b % MAX_FDS];
}

/* Fill a sockaddr buffer from the input; keep the destination on loopback. */
static socklen_t make_addr(unsigned char *buf, size_t cap)
{
	uint8_t sel = u8();
	socklen_t len;
	sa_family_t fam;

	memset(buf, 0, cap);
	switch (sel & 3) {
	case 0: fam = AF_INET; break;
	case 1: fam = AF_INET6; break;
	case 2: fam = AF_UNSPEC; break;
	default: fam = u16(); break;
	}
	memcpy(buf, &fam, sizeof(fam));
	for (size_t i = sizeof(fam); i < cap && i < 28; i++)
		buf[i] = u8();
	if (fam == AF_INET)
		buf[4] = 127;
	if (fam == AF_INET6 && cap >= 24) {
		/* ::1 or ::ffff:127.x.y.z */
		memset(buf + 8, 0, 16);
		if (sel & 4) {
			buf[18] = buf[19] = 0xff;
			buf[20] = 127;
			buf[21] = (uint8_t)(sel >> 3);
			buf[23] = 1;
		} else {
			buf[23] = 1;
		}
	}
	len = (sel & 0x80) ? u8() % cap : (fam == AF_INET6 ? 28 : 16);
	return len;
}

int main(int argc, char **argv)
{
	static uint8_t data[4096];
	unsigned char addrs[8][128];
	struct iovec iov[2];
	char payload[16] = "graftcp-replay";
	FILE *f;
	size_t n;

	if (argc < 2 || (f = fopen(argv[1], "rb")) == NULL)
		return 2;
	n = fread(data, 1, sizeof(data), f);
	fclose(f);
	in = data;
	in_left = n;
	signal(SIGPIPE, SIG_IGN);
	for (int i = 0; i < MAX_FDS; i++)
		fds[i] = -1;
	iov[0].iov_base = payload;
	iov[0].iov_len = 8;
	iov[1].iov_base = payload + 8;
	iov[1].iov_len = 6;

	for (int op = 0; op < MAX_OPS && in_left > 0; op++) {
		uint8_t c = u8();
		int slot = (c >> 4) % MAX_FDS;

		switch (c & 0x0f) {
		case 0: case 1: {
			int dom = (u8() & 1) ? AF_INET6 : AF_INET;
			int type = (c & 1) ? SOCK_DGRAM : SOCK_STREAM;
			if (u8() & 1)
				type |= SOCK_CLOEXEC;
			fds[slot] = socket(dom, type | SOCK_NONBLOCK, 0);
			break;
		}
		case 2: {
			socklen_t l = make_addr(addrs[0], sizeof(addrs[0]));
			connect(pick_fd(), (struct sockaddr *)addrs[0], l);
			break;
		}
		case 3: {
			socklen_t l = make_addr(addrs[0], sizeof(addrs[0]));
			sendto(pick_fd(), payload, 4, MSG_DONTWAIT,
			       (u8() & 1) ? NULL : (struct sockaddr *)addrs[0], l);
			break;
		}
		case 4: {
			struct msghdr m = {0};
			m.msg_namelen = make_addr(addrs[0], sizeof(addrs[0]));
			m.msg_name = (u8() & 1) ? NULL : addrs[0];
			m.msg_iov = iov;
			m.msg_iovlen = 1 + (u8() & 1);
			sendmsg(pick_fd(), &m, MSG_DONTWAIT);
			break;
		}
		case 5: {
			struct mmsghdr mm[8];
			unsigned int cnt = 1 + (u8() % 8);
			memset(mm, 0, sizeof(mm));
			for (unsigned int i = 0; i < cnt; i++) {
				mm[i].msg_hdr.msg_namelen = make_addr(addrs[i], sizeof(addrs[i]));
				mm[i].msg_hdr.msg_name = (u8() & 1) ? NULL : addrs[i];
				mm[i].msg_hdr.msg_iov = iov;
				mm[i].msg_hdr.msg_iovlen = 1;
			}
			sendmmsg(pick_fd(), mm, cnt, MSG_DONTWAIT);
			break;
		}
		case 6:
			fds[slot] = dup(pick_fd());
			break;
		case 7: {
			int o = pick_fd();
			fds[slot] = dup2(o, 3 + u8() % 60);
			break;
		}
		case 8: {
			int o = pick_fd();
			fds[slot] = dup3(o, 3 + u8() % 60, (u8() & 1) ? O_CLOEXEC : 0);
			break;
		}
		case 9: {
			int o = pick_fd();
			int r = u8();
			fds[slot] = fcntl(o, (r & 1) ? F_DUPFD_CLOEXEC : F_DUPFD, r >> 2);
			break;
		}
		case 10: {
			int o = pick_fd();
			fcntl(o, F_SETFD, (u8() & 1) ? FD_CLOEXEC : 0);
			break;
		}
		case 11:
			close(pick_fd());
			break;
		case 12: {
			unsigned int first = 3 + u8() % 64;
			unsigned int last = first + u8();
			unsigned int fl = u8() & 1 ? 4 /* CLOSE_RANGE_CLOEXEC */ : 0;
			syscall(SYS_close_range, first, last, fl);
			break;
		}
		case 13: {
			int o = pick_fd();
			fcntl(o, F_GETFD);
			break;
		}
		default: {
			/* a bad sockaddr pointer: the tracer must not trust it */
			connect(pick_fd(), (struct sockaddr *)(uintptr_t)u16(), 16);
			break;
		}
		}
	}
	return 0;
}
