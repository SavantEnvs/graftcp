/*
 * libFuzzer harness for graftcp's per-process socket table (util.c), the fd
 * tracking the tracer updates on socket/dup/fcntl/close_range/clone/execve of
 * the traced program.  The input is an op list driving the public API in
 * graftcp.h over four proc_info slots, the way the syscall handlers in
 * graftcp.c call it.  fds are bounded to < 65536 to keep the fd map small
 * (the real tracer is bounded by the tracee's RLIMIT_NOFILE).
 * Every proc_info is freed at the end of each input.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/socket.h>

#include "graftcp.h"

#define NPROC 4
#define MAX_OPS 4096

static int rd_fd(const uint8_t **p, size_t *left)
{
	int v;

	if (*left < 2)
		return -1;
	v = ((*p)[0] | ((*p)[1] << 8));
	*p += 2;
	*left -= 2;
	/* a few negative fds too, like a buggy tracee would pass */
	return v >= 0xfff0 ? v - 0x10000 : v;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct proc_info *procs[NPROC];
	const uint8_t *p = data;
	size_t left = size;
	unsigned int ops = 0;

	for (int i = 0; i < NPROC; i++) {
		procs[i] = alloc_proc_info(1000 + i);
		if (procs[i] == NULL) {
			free_all_proc_info();
			return 0;
		}
	}

	while (left >= 1 && ops++ < MAX_OPS) {
		uint8_t op = *p++;
		left--;
		struct proc_info *a = procs[(op >> 4) & 3];
		struct proc_info *b = procs[(op >> 6) & 3];
		int fd = rd_fd(&p, &left);
		int fd2, type;

		switch (op & 0x0f) {
		case 0:
			type = (left && (*p & 1)) ? SOCK_DGRAM : SOCK_STREAM;
			if (left && (*p & 2))
				type |= SOCK_CLOEXEC;
			if (left && (*p & 4))
				type |= SOCK_NONBLOCK;
			if (left) {
				p++;
				left--;
			}
			track_socket_fd(a, fd, type);
			break;
		case 1:
			fd2 = rd_fd(&p, &left);
			copy_tracked_socket_fd(b, a, fd, fd2);
			break;
		case 2:
			copy_tracked_sockets(b, a);
			break;
		case 3:
			if (a != b)
				share_tracked_sockets(b, a);
			break;
		case 4:
			unshare_tracked_sockets(a);
			break;
		case 5:
			set_socket_cloexec(a, fd, fd & 1);
			break;
		case 6:
			fd2 = rd_fd(&p, &left);
			close_tracked_range(a, (unsigned int)fd, (unsigned int)fd2,
					    (op & 0x80) != 0);
			break;
		case 7:
			close_exec_sockets(a);
			break;
		case 8:
			untrack_socket_fd(a, fd);
			break;
		case 9:
			mark_socket_may_cork(a, fd);
			break;
		case 10:
			(void)socket_may_cork(a, fd);
			(void)is_tracked_stream_socket_fd(a, fd);
			(void)is_tracked_dgram_socket_fd(a, fd);
			break;
		case 11: {
			struct tracked_socket *s = find_tracked_socket(a, fd);
			if (s != NULL)
				(void)tracked_socket_may_cork(s);
			(void)tracked_socket_count(a);
			(void)tracked_socket_table_shared(a);
			break;
		}
		case 12: {
			/* a process exits and a new one takes its slot */
			int slot = (op >> 4) & 3;
			pid_t pid = procs[slot]->pid;
			free_proc_info(procs[slot]);
			procs[slot] = alloc_proc_info(pid + NPROC);
			if (procs[slot] == NULL) {
				free_all_proc_info();
				return 0;
			}
			break;
		}
		default:
			(void)is_tracked_socket_fd(a, fd);
			(void)find_proc_info(a->pid);
			break;
		}
	}

	free_all_proc_info();
	return 0;
}
