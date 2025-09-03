// SPDX-License-Identifier: GPL-2.0
// Simple file monitor eBPF program for transparent encryption

#include "common.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

// Event types
enum event_type {
    EVENT_FILE_OPEN = 1,
    EVENT_FILE_READ = 2,
    EVENT_FILE_WRITE = 3,
    EVENT_FILE_CLOSE = 4,
};

// File event structure
struct file_event {
    __u64 timestamp;
    __u32 pid;
    __u32 uid;
    __u32 gid;
    __u32 operation;
    __u64 file_size;
    char filename[256];
    char process_name[64];
    char process_path[256];
};

// Ring buffer for events
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024); // 256KB ring buffer
} file_events SEC(".maps");

// Policy map for access control
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);  // UID
    __type(value, __u32); // Permission flags
} policy_map SEC(".maps");

// Tracepoint for openat system call
SEC("tracepoint/syscalls/sys_enter_openat")
int file_monitor(struct syscall_trace_enter *ctx) {
    struct file_event *e;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;
    __u32 tid = pid_tgid;
    
    // Reserve space in ring buffer
    e = bpf_ringbuf_reserve(&file_events, sizeof(*e), 0);
    if (!e)
        return 0;
    
    // Fill event data
    e->timestamp = bpf_ktime_get_ns();
    e->pid = pid;
    e->uid = bpf_get_current_uid_gid() & 0xffffffff;
    e->gid = bpf_get_current_uid_gid() >> 32;
    e->operation = EVENT_FILE_OPEN;
    e->file_size = 0;
    
    // Get process name
    bpf_get_current_comm(e->process_name, sizeof(e->process_name));
    
    // Get filename from syscall args
    char __user *filename_ptr = (char __user *)ctx->args[1];
    bpf_probe_read_user_str(e->filename, sizeof(e->filename), filename_ptr);
    
    // Submit event
    bpf_ringbuf_submit(e, 0);
    
    return 0;
}

// Simple read monitor
SEC("tracepoint/syscalls/sys_enter_read")
int monitor_read(struct syscall_trace_enter *ctx) {
    struct file_event *e;
    __u32 uid = bpf_get_current_uid_gid() & 0xffffffff;
    __u32 *perms;
    
    // Check policy map for permissions
    perms = bpf_map_lookup_elem(&policy_map, &uid);
    if (!perms || !(*perms & 0x1)) // Check read permission bit
        return 0;
    
    // Reserve space in ring buffer
    e = bpf_ringbuf_reserve(&file_events, sizeof(*e), 0);
    if (!e)
        return 0;
    
    // Fill basic event data
    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = uid;
    e->gid = bpf_get_current_uid_gid() >> 32;
    e->operation = EVENT_FILE_READ;
    e->file_size = ctx->args[2]; // count argument
    
    bpf_get_current_comm(e->process_name, sizeof(e->process_name));
    
    // Submit event
    bpf_ringbuf_submit(e, 0);
    
    return 0;
}

// Simple write monitor
SEC("tracepoint/syscalls/sys_enter_write") 
int monitor_write(struct syscall_trace_enter *ctx) {
    struct file_event *e;
    __u32 uid = bpf_get_current_uid_gid() & 0xffffffff;
    __u32 *perms;
    
    // Check policy map for permissions
    perms = bpf_map_lookup_elem(&policy_map, &uid);
    if (!perms || !(*perms & 0x2)) // Check write permission bit
        return 0;
    
    // Reserve space in ring buffer
    e = bpf_ringbuf_reserve(&file_events, sizeof(*e), 0);
    if (!e)
        return 0;
    
    // Fill basic event data
    e->timestamp = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->uid = uid;
    e->gid = bpf_get_current_uid_gid() >> 32;
    e->operation = EVENT_FILE_WRITE;
    e->file_size = ctx->args[2]; // count argument
    
    bpf_get_current_comm(e->process_name, sizeof(e->process_name));
    
    // Submit event
    bpf_ringbuf_submit(e, 0);
    
    return 0;
}