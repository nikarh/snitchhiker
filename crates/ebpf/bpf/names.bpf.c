// SPDX-License-Identifier: GPL-2.0-only OR MIT
//
// The names programs resolve: uprobes on libc's getaddrinfo(). On entry the name asked and where the result goes are
// kept for the thread; on return, when it succeeded, the addresses of the result list are read and sent with the name
// to the daemon (a ring buffer). This runs in the process that resolves, before getaddrinfo() returns to it, so the
// name is known before the process can connect to one of the addresses: whatever resolver is behind libc
// (systemd-resolved's library interface, nscd, /etc/hosts), and however the answer reached it.
//
// What a process resolves is read from its own memory: it is what the process says, and counts for its own
// connections only (the daemon keeps it so).

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define AF_INET 2
#define AF_INET6 10
// Addresses read from a result list, at most.
#define ADDRESSES 8
#define NAME_LEN 256

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct task_struct {
	struct task_struct *group_leader;
	__u64 start_boottime;
} __attribute__((preserve_access_index));

// struct addrinfo as glibc and musl lay it out on 64-bit machines: the offsets of what is read.
#define AI_FAMILY 4
#define AI_ADDR 24
#define AI_NEXT 40
// struct sockaddr_in / sockaddr_in6: where the address is.
#define SIN_ADDR 4
#define SIN6_ADDR 8

// getaddrinfo()'s name and result pointer, while the call runs.
struct call {
	__u64 node;
	__u64 res;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct call);
} calls SEC(".maps");

// What a process resolved. 408 bytes, no padding.
struct resolved {
	// When the process started, in nanoseconds since boot: with the pid, it identifies the process.
	__u64 start_boottime;
	__u32 tgid;
	__u32 count;
	__u8 families[ADDRESSES];
	__u8 addresses[ADDRESSES][16];
	char name[NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} resolutions SEC(".maps");

// BPF_KPROBE and BPF_KRETPROBE, not BPF_UPROBE and BPF_URETPROBE: libbpf 1.0 defines those as these same macros,
// and the releases build on Ubuntu 22.04 (for its older glibc), whose libbpf 0.5 has only these.
SEC("uprobe")
int BPF_KPROBE(on_getaddrinfo, const char *node, const char *service, const void *hints, void **res)
{
	if (!node || !res)
		return 0;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct call call = { .node = (__u64)node, .res = (__u64)res };

	bpf_map_update_elem(&calls, &pid_tgid, &call, BPF_ANY);
	return 0;
}

SEC("uretprobe")
int BPF_KRETPROBE(on_getaddrinfo_return, int ret)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	struct call *call = bpf_map_lookup_elem(&calls, &pid_tgid);

	if (!call)
		return 0;
	struct call found = *call;

	bpf_map_delete_elem(&calls, &pid_tgid);
	if (ret != 0)
		return 0;
	void *info = 0;

	if (bpf_probe_read_user(&info, sizeof(info), (void *)found.res) || !info)
		return 0;
	struct resolved *event = bpf_ringbuf_reserve(&resolutions, sizeof(*event), 0);

	if (!event)
		return 0;
	__builtin_memset(event, 0, sizeof(*event));
	if (bpf_probe_read_user_str(event->name, sizeof(event->name), (void *)found.node) <= 1) {
		bpf_ringbuf_discard(event, 0);
		return 0;
	}
	__u32 count = 0;

	for (int i = 0; i < ADDRESSES * 2 && info && count < ADDRESSES; i++) {
		int family = 0;
		void *addr = 0;

		if (bpf_probe_read_user(&family, sizeof(family), info + AI_FAMILY) ||
		    bpf_probe_read_user(&addr, sizeof(addr), info + AI_ADDR))
			break;
		if (addr && count < ADDRESSES) {
			if (family == AF_INET &&
			    !bpf_probe_read_user(event->addresses[count], 4, addr + SIN_ADDR)) {
				event->families[count] = AF_INET;
				count++;
			} else if (family == AF_INET6 &&
				   !bpf_probe_read_user(event->addresses[count], 16, addr + SIN6_ADDR)) {
				event->families[count] = AF_INET6;
				count++;
			}
		}
		if (bpf_probe_read_user(&info, sizeof(info), info + AI_NEXT))
			break;
	}
	if (!count) {
		bpf_ringbuf_discard(event, 0);
		return 0;
	}
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();

	event->start_boottime = BPF_CORE_READ(task, group_leader, start_boottime);
	event->tgid = pid_tgid >> 32;
	event->count = count;
	bpf_ringbuf_submit(event, 0);
	return 0;
}
