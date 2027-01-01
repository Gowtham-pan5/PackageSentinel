// PackageSentinel install-time telemetry probe.
//
// Runs on a dedicated Linux analysis worker only. Every handler first
// checks that the current process belongs to a tracked sandbox-job cgroup
// (populated by the userspace loader in telemetry/loader.py), so host
// activity outside the job is never recorded.
//
// Events are metadata only: no file contents, no network payloads.
// A connect event records the attempted destination; in the
// network-disabled sandbox that is an attempt, not a transmission.
// An openat event records an access attempt, not a successful read.
//
// Build (worker VM, see ebpf/README.md):
//   bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
//   clang -target bpf -O2 -g -I. -c sentinel_probe.bpf.c -o sentinel_probe.bpf.o

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define TASK_COMM_LEN 16
#define TARGET_LEN 128
#define ADDR_LEN 16

enum ps_event_type {
    PS_EVENT_EXECVE = 1,
    PS_EVENT_CONNECT = 2,
    PS_EVENT_OPENAT_SENSITIVE = 3,
    PS_EVENT_UNLINKAT = 4,
};

/* Wire layout shared with telemetry/loader.py (ctypes) and the correlator.
 * Keep fields in this order; both sides assert the size (224 bytes with tail padding). */
struct ps_event {
    __u64 timestamp_ns;        /* bpf_ktime_get_ns() at event time */
    __u64 cgroup_id;           /* bpf_get_current_cgroup_id() */
    __u64 start_time_ns;       /* task start_time: PID-reuse-safe identity */
    __u64 parent_start_time_ns;
    __u32 pid;                 /* tgid */
    __u32 ppid;
    __u32 uid;
    __u32 event_type;          /* enum ps_event_type */
    __u32 family;              /* connect only: AF_INET/AF_INET6/AF_UNIX */
    __u32 port;                /* connect only: host byte order */
    __u32 flags;               /* openat/unlinkat flags, else 0 */
    __u8 addr[ADDR_LEN];       /* connect only: IPv4 in first 4 bytes */
    char comm[TASK_COMM_LEN];
    char target[TARGET_LEN];   /* exec path / opened path / unix socket path */
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);   /* cgroup_id */
    __type(value, __u32); /* active job marker (1) */
} tracked_cgroups SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); /* 4 MiB */
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_events SEC(".maps");

static __always_inline int is_tracked_cgroup(__u64 cgid)
{
    __u32 *val = bpf_map_lookup_elem(&tracked_cgroups, &cgid);
    return val != NULL;
}

static __always_inline void count_drop(void)
{
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&dropped_events, &key);
    if (count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline struct ps_event *reserve_event(void)
{
    struct ps_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        count_drop();
    return e;
}

static __always_inline void fill_common(struct ps_event *e, __u64 cgid,
                                        __u32 event_type)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);

    e->timestamp_ns = bpf_ktime_get_ns();
    e->cgroup_id = cgid;
    e->start_time_ns = BPF_CORE_READ(task, start_time);
    e->parent_start_time_ns = parent ? BPF_CORE_READ(parent, start_time) : 0;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = parent ? BPF_CORE_READ(parent, tgid) : 0;
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->event_type = event_type;
    e->family = 0;
    e->port = 0;
    e->flags = 0;
    __builtin_memset(e->addr, 0, sizeof(e->addr));
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->target[0] = '\0';
}

/* Bounded substring search for the in-kernel sensitive-path filter.
 * hay must be a TARGET_LEN-sized, NUL-terminated buffer. */
static __always_inline int contains(const char *hay, const char *needle,
                                    int needle_len)
{
#pragma unroll
    for (int i = 0; i < TARGET_LEN; i++) {
        if (hay[i] == '\0')
            break;
        int matched = 1;
#pragma unroll
        for (int j = 0; j < 16; j++) {
            if (j >= needle_len)
                break;
            if (i + j >= TARGET_LEN || hay[i + j] != needle[j]) {
                matched = 0;
                break;
            }
        }
        if (matched)
            return 1;
    }
    return 0;
}

static const char pat_ssh[] = ".ssh/";
static const char pat_aws[] = ".aws/";
static const char pat_npmrc[] = ".npmrc";
static const char pat_pypirc[] = ".pypirc";
static const char pat_id_rsa[] = "id_rsa";
static const char pat_netrc[] = ".netrc";
static const char pat_credentials[] = "credentials";
static const char pat_docker[] = ".docker/config";
static const char pat_kube[] = ".kube/config";
static const char pat_gnupg[] = ".gnupg/";

static __always_inline int is_sensitive_path(const char *path)
{
    return contains(path, pat_ssh, sizeof(pat_ssh) - 1) ||
           contains(path, pat_aws, sizeof(pat_aws) - 1) ||
           contains(path, pat_npmrc, sizeof(pat_npmrc) - 1) ||
           contains(path, pat_pypirc, sizeof(pat_pypirc) - 1) ||
           contains(path, pat_id_rsa, sizeof(pat_id_rsa) - 1) ||
           contains(path, pat_netrc, sizeof(pat_netrc) - 1) ||
           contains(path, pat_credentials, sizeof(pat_credentials) - 1) ||
           contains(path, pat_docker, sizeof(pat_docker) - 1) ||
           contains(path, pat_kube, sizeof(pat_kube) - 1) ||
           contains(path, pat_gnupg, sizeof(pat_gnupg) - 1);
}

SEC("tracepoint/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    if (!is_tracked_cgroup(cgid))
        return 0;

    struct ps_event *e = reserve_event();
    if (!e)
        return 0;
    fill_common(e, cgid, PS_EVENT_EXECVE);

    unsigned fname_off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_str(&e->target, sizeof(e->target),
                       (void *)ctx + fname_off);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    if (!is_tracked_cgroup(cgid))
        return 0;

    /* args: fd, struct sockaddr *uservaddr, addrlen */
    const void *uaddr = (const void *)ctx->args[1];
    __u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), uaddr) != 0)
        return 0;
    if (family != 2 /* AF_INET */ && family != 10 /* AF_INET6 */ &&
        family != 1 /* AF_UNIX */)
        return 0;

    struct ps_event *e = reserve_event();
    if (!e)
        return 0;
    fill_common(e, cgid, PS_EVENT_CONNECT);
    e->family = family;

    if (family == 2) {
        __u16 port_be = 0;
        bpf_probe_read_user(&port_be, sizeof(port_be), uaddr + 2);
        e->port = bpf_ntohs(port_be);
        bpf_probe_read_user(e->addr, 4, uaddr + 4);
    } else if (family == 10) {
        __u16 port_be = 0;
        bpf_probe_read_user(&port_be, sizeof(port_be), uaddr + 2);
        e->port = bpf_ntohs(port_be);
        bpf_probe_read_user(e->addr, ADDR_LEN, uaddr + 8);
    } else { /* AF_UNIX: sun_path follows the 2-byte family */
        bpf_probe_read_user_str(&e->target, sizeof(e->target), uaddr + 2);
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int handle_openat(struct trace_event_raw_sys_enter *ctx)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    if (!is_tracked_cgroup(cgid))
        return 0;

    /* args: dfd, filename, flags, mode. Filter in-kernel so ordinary
     * install file opens never reach the ring buffer. */
    char path[TARGET_LEN];
    long len = bpf_probe_read_user_str(path, sizeof(path),
                                       (const void *)ctx->args[1]);
    if (len <= 0 || !is_sensitive_path(path))
        return 0;

    struct ps_event *e = reserve_event();
    if (!e)
        return 0;
    fill_common(e, cgid, PS_EVENT_OPENAT_SENSITIVE);
    e->flags = (__u32)ctx->args[2];
    __builtin_memcpy(e->target, path, sizeof(e->target));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int handle_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
    __u64 cgid = bpf_get_current_cgroup_id();
    if (!is_tracked_cgroup(cgid))
        return 0;

    /* args: dfd, pathname, flag */
    struct ps_event *e = reserve_event();
    if (!e)
        return 0;
    fill_common(e, cgid, PS_EVENT_UNLINKAT);
    e->flags = (__u32)ctx->args[2];
    bpf_probe_read_user_str(&e->target, sizeof(e->target),
                            (const void *)ctx->args[1]);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
