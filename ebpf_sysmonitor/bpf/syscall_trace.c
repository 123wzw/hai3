#include <uapi/linux/ptrace.h>
#include <uapi/linux/socket.h>
#include <linux/sched.h>
#include <linux/in.h>

#define EVT_OPEN    1
#define EVT_READ    2
#define EVT_WRITE   3
#define EVT_CONNECT 4

#define COMM_LEN  16
#define FNAME_LEN 512
#define MAX_STACK_DEPTH 32

struct event {
    u32 evt_type;
    u32 pid;
    u32 tid;
    u64 ts_ns;
    char comm[COMM_LEN];
    s32 ret;
    s32 stack_id;
    union {
        struct {
            char filename[FNAME_LEN];
        } open_data;
        struct {
            u32 fd;
            u64 bytes;
        } io_data;
        struct {
            u32 daddr;
            u16 dport;
            u16 family;
        } connect_data;
    };
};

BPF_RINGBUF_OUTPUT(events, 1 << 27);
BPF_STACK_TRACE(stack_traces, 16384);

struct open_saved_t {
    const char *filename_ptr;
};

struct io_saved_t {
    u32 fd;
};

struct connect_saved_t {
    const struct sockaddr *addr_ptr;
};

BPF_HASH(open_map, u64, struct open_saved_t);
BPF_HASH(io_map, u64, struct io_saved_t);
BPF_HASH(connect_map, u64, struct connect_saved_t);

BPF_ARRAY(drop_cnt, u64, 4);

static inline void record_drop(u32 evt_type)
{
    u64 zero = 0;
    u32 idx = evt_type - 1;
    if (idx >= 4)
        return;
    u64 *val = drop_cnt.lookup(&idx);
    if (val)
        __sync_fetch_and_add(val, 1);
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat)
{
    if (args->filename == NULL)
        return 0;

    u64 id = bpf_get_current_pid_tgid();
    struct open_saved_t saved = {};
    saved.filename_ptr = args->filename;
    open_map.update(&id, &saved);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat)
{
    u64 id = bpf_get_current_pid_tgid();
    struct open_saved_t *saved = open_map.lookup(&id);
    if (saved == NULL)
        return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);
    if (e == NULL) {
        record_drop(EVT_OPEN);
        goto cleanup;
    }

    e->evt_type = EVT_OPEN;
    e->pid = id >> 32;
    e->tid = (u32)id;
    e->ts_ns = bpf_ktime_get_ns();
    e->ret = args->ret;
    e->stack_id = bpf_get_stackid(ctx, &stack_traces, BPF_F_USER_STACK);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    __builtin_memset(e->open_data.filename, 0, sizeof(e->open_data.filename));
    bpf_probe_read_user_str(e->open_data.filename, sizeof(e->open_data.filename),
                            saved->filename_ptr);

    bpf_ringbuf_submit(e, 0);

cleanup:
    open_map.delete(&id);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_read)
{
    u64 id = bpf_get_current_pid_tgid();
    struct io_saved_t saved = {};
    saved.fd = args->fd;
    io_map.update(&id, &saved);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_read)
{
    u64 id = bpf_get_current_pid_tgid();
    struct io_saved_t *saved = io_map.lookup(&id);
    if (saved == NULL)
        return 0;

    s32 retval = args->ret;
    if (retval <= 0)
        goto cleanup;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);
    if (e == NULL) {
        record_drop(EVT_READ);
        goto cleanup;
    }

    e->evt_type = EVT_READ;
    e->pid = id >> 32;
    e->tid = (u32)id;
    e->ts_ns = bpf_ktime_get_ns();
    e->ret = retval;
    e->stack_id = bpf_get_stackid(ctx, &stack_traces, BPF_F_USER_STACK);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->io_data.fd = saved->fd;
    e->io_data.bytes = (u64)retval;

    bpf_ringbuf_submit(e, 0);

cleanup:
    io_map.delete(&id);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_write)
{
    u64 id = bpf_get_current_pid_tgid();
    struct io_saved_t saved = {};
    saved.fd = args->fd;
    io_map.update(&id, &saved);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_write)
{
    u64 id = bpf_get_current_pid_tgid();
    struct io_saved_t *saved = io_map.lookup(&id);
    if (saved == NULL)
        return 0;

    s32 retval = args->ret;
    if (retval <= 0)
        goto cleanup;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);
    if (e == NULL) {
        record_drop(EVT_WRITE);
        goto cleanup;
    }

    e->evt_type = EVT_WRITE;
    e->pid = id >> 32;
    e->tid = (u32)id;
    e->ts_ns = bpf_ktime_get_ns();
    e->ret = retval;
    e->stack_id = bpf_get_stackid(ctx, &stack_traces, BPF_F_USER_STACK);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->io_data.fd = saved->fd;
    e->io_data.bytes = (u64)retval;

    bpf_ringbuf_submit(e, 0);

cleanup:
    io_map.delete(&id);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_connect)
{
    if (args->uservaddr == NULL)
        return 0;

    u64 id = bpf_get_current_pid_tgid();
    struct connect_saved_t saved = {};
    saved.addr_ptr = args->uservaddr;
    connect_map.update(&id, &saved);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_connect)
{
    u64 id = bpf_get_current_pid_tgid();
    struct connect_saved_t *saved = connect_map.lookup(&id);
    if (saved == NULL)
        return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);
    if (e == NULL) {
        record_drop(EVT_CONNECT);
        goto cleanup;
    }

    e->evt_type = EVT_CONNECT;
    e->pid = id >> 32;
    e->tid = (u32)id;
    e->ts_ns = bpf_ktime_get_ns();
    e->ret = args->ret;
    e->stack_id = bpf_get_stackid(ctx, &stack_traces, BPF_F_USER_STACK);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    struct sockaddr sa;
    __builtin_memset(&sa, 0, sizeof(sa));
    bpf_probe_read_user(&sa, sizeof(sa), saved->addr_ptr);

    e->connect_data.family = sa.sa_family;

    if (sa.sa_family == AF_INET) {
        struct sockaddr_in sin;
        __builtin_memset(&sin, 0, sizeof(sin));
        bpf_probe_read_user(&sin, sizeof(sin), saved->addr_ptr);
        e->connect_data.daddr = sin.sin_addr.s_addr;
        e->connect_data.dport = __builtin_bswap16(sin.sin_port);
    } else {
        e->connect_data.daddr = 0;
        e->connect_data.dport = 0;
    }

    bpf_ringbuf_submit(e, 0);

cleanup:
    connect_map.delete(&id);
    return 0;
}
