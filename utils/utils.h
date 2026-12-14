#ifndef UTILS_H
#define UTILS_H

#define BPF_NO_GLOBAL_DATA

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "../include/bpfima_kfunc_types.h"

typedef unsigned int u32;
typedef unsigned long long u64;
typedef int pid_t;
typedef unsigned char u8;

#define ATTR_MODE (1 << 0)
#define ATTR_UID (1 << 1)
#define ATTR_GID (1 << 2)
#define ATTR_SIZE (1 << 3)
#define ATTR_ATIME (1 << 4)
#define ATTR_MTIME (1 << 5)
#define ATTR_CTIME (1 << 6)
#define ATTR_ATIME_SET (1 << 7)
#define ATTR_MTIME_SET (1 << 8)
#define ATTR_FORCE (1 << 9) /* Not a change, but a change it */
#define ATTR_KILL_SUID (1 << 11)
#define ATTR_KILL_SGID (1 << 12)
#define ATTR_FILE (1 << 13)
#define ATTR_KILL_PRIV (1 << 14)
#define ATTR_OPEN (1 << 15) /* Truncating from open(O_TRUNC) */
#define ATTR_TIMES_SET (1 << 16)
#define ATTR_TOUCH (1 << 17)
#define ATTR_DELEG (1 << 18)

#define AF_UNIX 1
#define AF_INET 2
#define MAX_DATA_BUF_SIZE 64
#define MAX_PATH_LEN 108
#define PATH_LEN_MASK 0x7F
#define DEPS_BUF_SIZE 128

/* Per-CPU scratch buffer to avoid large stack allocations and heavy inlining
 * which can blow up the verifier. Value contains a small buffer and a length.
 */
/* Use a larger buffer and keep layout simple (no trailing metadata) so the
 * verifier can reason about map value bounds when we write fixed-size slots.
 */
/* Provide 8-byte alignment for the BPF measurement request to prevent Clang
 * from emitting external memset calls.
 */
struct scratch_t {
    char buf[DEPS_BUF_SIZE];
    char digest_hex[68];
    struct bpfima_measurement_request measurement __attribute__((aligned(8)));
    struct bpfima_policy_context policy_context;
    struct bpfima_policy_result policy_result;
};

// BPF_MAP_TYPE_TASK_STORAGE is safer then BPF_MAP_TYPE_PERCPU_ARRAY against race conditions
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(max_entries, 0);
    __type(key, u32);
    __type(value, struct scratch_t);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} scratch_buf_map SEC(".maps");


#define TIMING_BPRM 0
#define TIMING_SOCKET 1
#define TIMING_MAX_ENTRIES 1024
#define TIMING_MAX_BUF 64
struct hook_timing {
    u64 total_time;
    u64 deps_time;
    u64 measure_time;
    u64 hash_time;
    u64 extend_time;
    u64 get_config_time;
    u64 filtering_time;
    char binary_name[TIMING_MAX_BUF];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, TIMING_MAX_ENTRIES);
    __type(key, u32);
    __type(value, struct hook_timing);
} bpf_timing_stats_bprm SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, TIMING_MAX_ENTRIES);
    __type(key, u32);
    __type(value, struct hook_timing);
} bpf_timing_stats_socket SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, u32);
    __type(value, u64);
} bpf_timing_stats_count SEC(".maps");


/* Helper function to convert u32 to string and append to buffer */
static __always_inline int append_u32_to_buffer(char *buf, int *len, int max_len, u32 value)
{
    char temp[16];
    int temp_len = 0;

    /* Handle zero case */
    if (value == 0) {
        if (*len >= max_len - 1) return -1;
        buf[(*len)++] = '0';
        return 0;
    }

    /* Convert to string (digits in reverse order) */
    u32 temp_val = value;
    while (temp_val > 0 && temp_len < 15) {
        temp[temp_len++] = '0' + (temp_val % 10);
        temp_val /= 10;
    }

    /* Check if we have space */
    if (*len + temp_len >= max_len) return -1;

    /* Reverse and copy to buffer */
    for (int i = temp_len - 1; i >= 0; i--) {
        buf[(*len)++] = temp[i];
    }

    return 0;
}


/* Helper function to append string to buffer */
static __always_inline int append_string_to_buffer(char *buf, int *len, int max_len, const char *str, int str_max_len)
{
    for (int i = 0; i < str_max_len && str[i] != 0; i++) {
        if (*len >= max_len - 1) return -1;
        buf[(*len)++] = str[i];
    }
    return 0;
}


/* Helper function to append separator to buffer */
static __always_inline int append_separator(char *buf, int *len, int max_len)
{
    if (*len >= max_len - 1) return -1;
    buf[(*len)++] = '_';
    return 0;
}

/* Build measurement data string: "comm_pid_uid" */
static __always_inline int build_measurement_data(char *measurement_data, int max_len,
                                                  const char *comm, pid_t pid, u32 uid)
{
    int len = 0;

    /* Add process name */
    if (append_string_to_buffer(measurement_data, &len, max_len, comm, 16) < 0)
        return -1;

    /* Add separator and PID */
    if (append_separator(measurement_data, &len, max_len) < 0)
        return -1;
    if (append_u32_to_buffer(measurement_data, &len, max_len, pid) < 0)
        return -1;

    /* Add separator and UID */
    if (append_separator(measurement_data, &len, max_len) < 0)
        return -1;
    if (append_u32_to_buffer(measurement_data, &len, max_len, uid) < 0)
        return -1;

    /* Null terminate */
    if (len < max_len) {
        measurement_data[len] = '\0';
    } else {
        return -1;
    }

    return len;
}

/*
 * Build a dependency chain by walking up to 10 ancestor processes.
 *
 * @param deps: Output buffer for the dependency string (colon-separated)
 * @param deps_max: Maximum size of the deps buffer
 * @param initial_name: Initial name to prepend (e.g., filename), can be NULL
 * @param current_task: The current task_struct pointer
 *
 * @returns the actual length of the dependency string (excluding null terminator).
 *
 * The resulting string format is: "initial_name:parent1:parent2:...:parent10"
 * If initial_name is NULL, starts with "unknown:"
 */
 // Context structure passed into the bpf_loop callback
struct deps_loop_ctx {
    char *deps;
    int deps_actual;
    int deps_max;
    struct task_struct *ancestor;
};

static __attribute__((noinline, unused)) void fetch_cgroup_name(struct task_struct *cur, char *cgroup_name, size_t size)
{
    if (!cgroup_name || size == 0)
        return;
    cgroup_name[0] = '\0';
    if (!cur)
        return;

    struct css_set *cgroups = BPF_CORE_READ(cur, cgroups);
    if (!cgroups)
        return;

    struct cgroup *dfl = BPF_CORE_READ(cgroups, dfl_cgrp);
    if (!dfl)
        return;

    struct kernfs_node *kn = BPF_CORE_READ(dfl, kn);
    if (!kn)
        return;

    bpf_probe_read_kernel_str(cgroup_name, size, BPF_CORE_READ(kn, name));
}

static __attribute__((noinline, unused)) int append_parent_comm(char *deps, int deps_actual, int deps_max,
                                                                struct task_struct *ancestor,
                                                                struct task_struct **next_out)
{
    if (!ancestor)
        return -1;

    *next_out = BPF_CORE_READ(ancestor, real_parent);
    // Additional checks to make happy the ebpf verifier on kernel versions before the 7.0.0
    if (deps_actual >= deps_max - 16 || deps_actual >= DEPS_BUF_SIZE - 16)
        return deps_actual;

    int ret = bpf_probe_read_kernel_str(&deps[deps_actual], 16, BPF_CORE_READ(ancestor, comm));
    if (ret > 1) {
        deps_actual += (ret - 1);
        if (deps_actual < deps_max || deps_actual < DEPS_BUF_SIZE) {
            deps[deps_actual++] = ':';
        }
    }
    return deps_actual;
}

/*
 * Callback invoked by bpf_loop for each depth level
 */
static __attribute__((noinline, unused)) long build_deps_cb(u64 index, void *data)
{
    struct deps_loop_ctx *ctx = data;
    (void)index;

    if (!ctx || !ctx->deps || ctx->deps_actual >= ctx->deps_max || ctx->deps_actual >= DEPS_BUF_SIZE)
        return 1;

    struct task_struct *next = NULL;
    int next_deps = append_parent_comm(ctx->deps, ctx->deps_actual, ctx->deps_max,
                                        ctx->ancestor, &next);
    if (next_deps < 0)
        return 1;

    ctx->deps_actual = next_deps;
    if (!next || next == ctx->ancestor)
        return 1;

    ctx->ancestor = next;
    return 0;
}

/*
 * Build a dependency chain by walking up the ancestor processes.
 */
 static __attribute__((noinline, unused)) int build_dependencies(char *deps, int deps_max,
                                                      const char *initial_name,
                                                      struct task_struct *current_task, u32 max_depth)
{
    int deps_actual = 0;

    if (initial_name) {
        int ret = bpf_probe_read_kernel_str(deps, deps_max, initial_name);
        if (ret > 1) {
            deps_actual = ret - 1;
            if (deps_actual < deps_max) {
                deps[deps_actual++] = ':';
            }
        }
    }

    if (deps_actual == 0) {
        bpf_probe_read_kernel_str(deps, deps_max, "unknown:");
        deps_actual = 8;
    }

    struct task_struct *ancestor = NULL;
    if (current_task) {
        ancestor = BPF_CORE_READ(current_task, real_parent);
    }

    if (max_depth > 32)
        max_depth = 32;

    /* Setup context for bpf_loop */
    struct deps_loop_ctx loop_ctx = {
        .deps = deps,
        .deps_actual = deps_actual,
        .deps_max = deps_max,
        .ancestor = ancestor,
    };

    /* Execute the loop using bpf_loop helper */
    long loop_ret = bpf_loop(max_depth, build_deps_cb, &loop_ctx, 0);
    if (loop_ret < 0)
        return -1;

    /* Retrieve updated deps_actual from context */
    deps_actual = loop_ctx.deps_actual;

    if (deps_actual > 0 && deps_actual <= deps_max) {
        deps[--deps_actual] = '\0';
    }

    return deps_actual;
}

struct socket_addr_info {
    char *additional_data;
    int buf_size;
    u32 saddr;
    u32 daddr;
    u16 sport;
    u16 dport;
};

static __attribute__((noinline, unused)) long build_socket_additional_data(struct socket_addr_info *info)
{
    if (!info || !info->additional_data || info->buf_size <= 0)
        return -1;

    u64 params[10] = {
        (u64)(info->saddr & 0xFF),
        (u64)((info->saddr >> 8) & 0xFF),
        (u64)((info->saddr >> 16) & 0xFF),
        (u64)((info->saddr >> 24) & 0xFF),
        (u64)info->sport,
        (u64)(info->daddr & 0xFF),
        (u64)((info->daddr >> 8) & 0xFF),
        (u64)((info->daddr >> 16) & 0xFF),
        (u64)((info->daddr >> 24) & 0xFF),
        (u64)info->dport
    };

    return bpf_snprintf(info->additional_data, info->buf_size,
                        "%u.%u.%u.%u:%u-%u.%u.%u.%u:%u",
                        params, sizeof(params));
}

static __attribute__((noinline, unused)) int bytes_to_hex_str(const u8 *bytes, int len, char *out, int out_len)
{
    int pos = 0;
    int max = (len > 32) ? 32 : len;
    const char *hex = "0123456789abcdef";

    for (int i = 0; i < 32; i++) {
        if (i >= max)
            break;
        if (pos + 2 >= out_len)
            return -1;
        u8 b = bytes[i];
        out[pos++] = hex[(b >> 4) & 0xf];
        out[pos++] = hex[b & 0xf];
    }

    if (pos < out_len) {
        out[pos] = '\0';
        return pos;
    }
    return -1;
}



static __attribute__((noinline, unused)) void append_attr(char *buf, int buf_max,
                                                int *off, const char *fmt, __u64 val)
{
    if (!buf || !off)
        return;

    int offset = *off;
    if (offset < 0 || offset >= buf_max) {
        *off = -1;
        return;
    }

    int remaining = buf_max - offset;
    char formatted[64] = {0};
    __u64 args[1];
    args[0] = val;

    /* Keep helper writes at a fixed stack address with a constant size. */
    long n = bpf_snprintf(formatted,
                         sizeof(formatted),
                         fmt,
                         args,
                         sizeof(args));

    /* bpf_snprintf includes the NUL and reports the required size on truncation. */
    if (n <= 0 || n > sizeof(formatted) || n > remaining) {
        *off = -1;
        return;
    }

    /* Check each destination index: the verifier does not retain offset/size correlations. */
    #pragma clang loop unroll(disable)
    for (int i = 0; i < sizeof(formatted); i++) {
        if (i >= n)
            break;
        int position = offset + i;
        /* Preserve this range check and the combined index in BPF code. */
        barrier_var(position);
        if (position < 0 || position >= buf_max) {
            *off = -1;
            return;
        }
        buf[position] = formatted[i];
    }
    *off = offset + n - 1;
}

static __attribute__((noinline, unused)) int build_attributes(char *attrs, int attrs_max, struct iattr *attr)
{
    int off = 0;

    if (!attr || !attrs || attrs_max <= 0)
        return 0;

    if (attr->ia_valid & ATTR_MODE)
        append_attr(attrs, attrs_max, &off, "mode=%llu,", (__u64)attr->ia_mode);

    if (attr->ia_valid & ATTR_UID)
        append_attr(attrs, attrs_max, &off, "uid=%llu,", (__u64)attr->ia_uid.val);

    if (attr->ia_valid & ATTR_GID)
        append_attr(attrs, attrs_max, &off, "gid=%llu,", (__u64)attr->ia_gid.val);

    if (attr->ia_valid & ATTR_SIZE)
        append_attr(attrs, attrs_max, &off, "size=%llu,", (__u64)attr->ia_size);

    if (attr->ia_valid & ATTR_KILL_PRIV)
        append_attr(attrs, attrs_max, &off, "kill_priv=1,", 0);

    if (attr->ia_valid & ATTR_KILL_SUID)
        append_attr(attrs, attrs_max, &off, "kill_suid=1,", 0);

    if (attr->ia_valid & ATTR_KILL_SGID)
        append_attr(attrs, attrs_max, &off, "kill_sgid=1,", 0);

    if (off < 0 || off >= attrs_max)
        return -1;

    if (off > 0) {
        if (attrs[off - 1] == ',')
            off--;
    }
    attrs[off] = '\0';

    return off;
}

#endif /* UTILS_H */
