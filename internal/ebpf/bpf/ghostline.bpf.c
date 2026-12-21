// SPDX-License-Identifier: GPL-2.0
// Ghostline eBPF probes: process exec and outbound TCP connects.
// Built with: clang -O2 -g -target bpf -c ghostline.bpf.c -o ghostline.bpf.o
// CO-RE: the struct definitions below are relocated against the running
// kernel's BTF, so one object works on every 5.8+ kernel.
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define AF_INET 2
#define AF_INET6 10
#define TCP_SYN_SENT 2

// Minimal kernel types, relocated with CO-RE.
struct kuid_s { unsigned int val; } __attribute__((preserve_access_index));
struct mm_struct { unsigned long arg_start; unsigned long arg_end; } __attribute__((preserve_access_index));
struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct pid_namespace { struct ns_common ns; } __attribute__((preserve_access_index));
struct upid { int nr; struct pid_namespace *ns; };
struct pid { unsigned int level; struct upid numbers[1]; } __attribute__((preserve_access_index));
struct task_struct {
	int pid;
	int tgid;
	struct task_struct *real_parent;
	struct task_struct *group_leader;
	struct pid *thread_pid;
	struct mm_struct *mm;
	unsigned int sessionid;
	struct kuid_s loginuid;
} __attribute__((preserve_access_index));

struct trace_entry { unsigned short type; unsigned char flags; unsigned char preempt_count; int pid; };

struct trace_event_raw_sched_process_exec {
	struct trace_entry ent;
	unsigned int __data_loc_filename;
	int pid;
	int old_pid;
	char __data[0];
} __attribute__((preserve_access_index));

struct trace_event_raw_inet_sock_set_state {
	struct trace_entry ent;
	const void *skaddr;
	int oldstate;
	int newstate;
	__u16 sport;
	__u16 dport;
	__u16 family;
	__u16 protocol;
	__u8 saddr[4];
	__u8 daddr[4];
	__u8 saddr_v6[16];
	__u8 daddr_v6[16];
} __attribute__((preserve_access_index));

#define EV_EXEC 1
#define EV_CONNECT 2
#define ARGS_LEN 256
#define FILE_LEN 160

struct event {
	__u32 type;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 loginuid;
	__u32 sessionid;
	__u64 ts;
	char comm[16];
	// exec
	char filename[FILE_LEN];
	char args[ARGS_LEN];
	__u32 args_len;
	// connect
	__u16 family;
	__u16 dport;
	__u16 sport;
	__u16 _pad;
	__u8 daddr[16];
	__u8 saddr[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

// Inode of the agent's pid namespace, set by the loader. When the agent runs
// inside a container, kernel pids differ from the pids it sees in /proc, so
// pids are translated into its namespace (0 = not visible from there).
volatile const __u32 target_pidns = 0;

#define MAX_PIDNS_LEVEL 8

static __always_inline __u32 ns_tgid(struct task_struct *t) {
	if (!t)
		return 0;
	if (!target_pidns)
		return BPF_CORE_READ(t, tgid);
	struct pid *p = BPF_CORE_READ(t, group_leader, thread_pid);
	if (!p)
		return 0;
	unsigned int level = BPF_CORE_READ(p, level);
	// Unrolled with CO-RE array reads: a plain loop over manual offsets is
	// rejected with EFAULT by some kernels (seen on WSL2 6.6).
#pragma unroll
	for (int i = 0; i < MAX_PIDNS_LEVEL; i++) {
		if (i > level)
			break;
		struct pid_namespace *ns = BPF_CORE_READ(p, numbers[i].ns);
		if (ns && BPF_CORE_READ(ns, ns.inum) == target_pidns)
			return BPF_CORE_READ(p, numbers[i].nr);
	}
	return 0;
}

static __always_inline void fill_common(struct event *e, __u32 type) {
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	e->type = type;
	e->pid = ns_tgid(task);
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->ts = bpf_ktime_get_ns();
	e->ppid = ns_tgid(BPF_CORE_READ(task, real_parent));
	if (bpf_core_field_exists(task->sessionid)) {
		e->sessionid = BPF_CORE_READ(task, sessionid);
		e->loginuid = BPF_CORE_READ(task, loginuid.val);
	} else {
		e->sessionid = (__u32)-1;
		e->loginuid = (__u32)-1;
	}
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx) {
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	fill_common(e, EV_EXEC);
	if (!e->pid) { // not in the agent's pid namespace
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	unsigned int loc = BPF_CORE_READ(ctx, __data_loc_filename) & 0xFFFF;
	bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename), (void *)ctx + loc);
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	unsigned long start = BPF_CORE_READ(task, mm, arg_start);
	unsigned long end = BPF_CORE_READ(task, mm, arg_end);
	unsigned long len = end - start;
	if (len > ARGS_LEN)
		len = ARGS_LEN;
	// argv lives on the new stack, followed by envp, so a fixed-size read is safe.
	if (len > 0 && bpf_probe_read_user(&e->args, ARGS_LEN, (void *)start) == 0)
		e->args_len = len;
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int handle_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
	if (BPF_CORE_READ(ctx, protocol) != 6 /* IPPROTO_TCP */)
		return 0;
	if (BPF_CORE_READ(ctx, newstate) != TCP_SYN_SENT)
		return 0;
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	fill_common(e, EV_CONNECT);
	if (!e->pid) { // not in the agent's pid namespace
		bpf_ringbuf_discard(e, 0);
		return 0;
	}
	e->family = BPF_CORE_READ(ctx, family);
	e->dport = BPF_CORE_READ(ctx, dport);
	e->sport = BPF_CORE_READ(ctx, sport);
	if (e->family == AF_INET) {
		bpf_core_read(&e->daddr, 4, &ctx->daddr);
		bpf_core_read(&e->saddr, 4, &ctx->saddr);
	} else {
		bpf_core_read(&e->daddr, 16, &ctx->daddr_v6);
		bpf_core_read(&e->saddr, 16, &ctx->saddr_v6);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
