/*
 * Standalone C entry point for graftcp's tracer (graftcp.c client_main), the
 * code mgraftcp runs, without the Go proxy side.  The seven callbacks the Go
 * side normally exports through cgo are stubbed: connection tokens are handed
 * out from 127.1.0.1 upward / 127.2.0.1 upward (the token becomes the
 * rewritten IPv4 address, so it must stay on loopback), UDP use is always
 * allowed, and forget/finish are no-ops.
 *
 * Used as a file-input target: `graftcp_cli -n -b <ipfile> -w <ipfile> <tracee>`
 * reads the IP list files (load_ip_file -> cidr_trie_insert_str), then traces
 * the given program.
 *
 * `graftcp_cli --replay-input <file> <graftcp options> <tracee...>` is the
 * graftcp-cli-replay form: the tracer process itself reads <file> (so the
 * fuzzed, instrumented process is the one consuming the input), copies it into
 * an inherited memfd and appends `/proc/self/fd/<n>` to the tracee's argv, so
 * the traced graftcp-replay helper replays those bytes as syscalls.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

int client_main(int argc, char **argv);

uint32_t mgraftcp_register_connect(int family, const void *addr, uint16_t port)
{
	static uint32_t token = 0x7f010001;
	(void)family; (void)addr; (void)port;
	return token++;
}

uint64_t mgraftcp_reserve_udp(int family, const void *addr, uint16_t port, int mode)
{
	static uint32_t token = 0x7f020001;
	(void)family; (void)addr; (void)port; (void)mode;
	return token++;
}

void mgraftcp_forget_connect(uint32_t token) { (void)token; }
void mgraftcp_finish_udp_rewrite(uint32_t token, int rewritten) { (void)token; (void)rewritten; }
void mgraftcp_start_udp_use(uint32_t token) { (void)token; }
int mgraftcp_start_exposed_udp_use(uint32_t token) { (void)token; return 1; }
void mgraftcp_finish_udp_use(uint32_t token, int a) { (void)token; (void)a; }

/* Read <path> in this process and return a non-CLOEXEC fd (>= 900, clear of
 * the fds the tracee's ops touch) holding the same bytes. */
static int input_to_memfd(const char *path)
{
	static unsigned char buf[1 << 16];
	FILE *f = fopen(path, "rb");
	size_t n;
	int mfd, hi;

	if (f == NULL) {
		perror(path);
		exit(1);
	}
	n = fread(buf, 1, sizeof(buf), f);
	fclose(f);
	mfd = memfd_create("replay-input", 0);
	if (mfd < 0 || (n && write(mfd, buf, n) != (ssize_t)n) || lseek(mfd, 0, SEEK_SET) != 0) {
		perror("memfd");
		exit(1);
	}
	hi = fcntl(mfd, F_DUPFD, 900);
	if (hi < 0) {
		perror("F_DUPFD");
		exit(1);
	}
	close(mfd);
	return hi;
}

int main(int argc, char **argv)
{
	if (argc >= 3 && strcmp(argv[1], "--replay-input") == 0) {
		static char fdpath[64];
		char **nargv = calloc((size_t)argc, sizeof(char *));
		int fd = input_to_memfd(argv[2]), i, j = 0;

		snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", fd);
		nargv[j++] = argv[0];
		for (i = 3; i < argc; i++)
			nargv[j++] = argv[i];
		nargv[j++] = fdpath;
		nargv[j] = NULL;
		return client_main(j, nargv);
	}
	return client_main(argc, argv);
}
