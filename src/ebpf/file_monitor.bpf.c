#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "../include/file_encryption.h"

char LICENSE[] SEC("license") = "GPL";

// Simple test eBPF program for standalone mode
// This is a minimal version for testing basic functionality

// Map to store events (simplified for testing)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, int);
    __type(value, int);
} test_map SEC(".maps");

// Simple tracepoint for testing
SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat_test(void *ctx) {
    int key = 0;
    int value = 1;
    
    // Just update a counter to show the program is working
    bpf_map_update_elem(&test_map, &key, &value, BPF_ANY);
    
    return 0;
}

// Test function for program loading
SEC("tracepoint/syscalls/sys_enter_read")
int trace_read_test(void *ctx) {
    int key = 0;
    int value = 2;
    
    bpf_map_update_elem(&test_map, &key, &value, BPF_ANY);
    
    return 0;
}#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/mount.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "../include/file_encryption.h"

char LICENSE[] SEC("license") = "GPL";

// Map to store process authorization status
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_PROCESSES);
    __type(key, __u32);  // PID
    __type(value, struct process_auth);
} process_auth_map SEC(".maps");

// Map to store file encryption metadata
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_FILES);
    __type(key, __u64);  // Inode
    __type(value, struct file_crypto_info);
} file_crypto_map SEC(".maps");

// Ring buffer for sending events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);  // 16MB ring buffer
} events SEC(".maps");

// Helper function to get the full path of a file
static int get_file_path(struct file *file, char *buf, int buf_size) {
    struct dentry *dentry;
    struct qstr name;
    int ret;
    
    if (!file || !buf || buf_size <= 0)
        return -1;
    
    dentry = BPF_CORE_READ(file, f_path.dentry);
    if (!dentry)
        return -1;
    
    name = BPF_CORE_READ(dentry, d_name);
    ret = bpf_probe_read_kernel_str(buf, buf_size, name.name);
    
    return ret > 0 ? 0 : -1;
}

// Helper function to check if process is authorized
static int is_process_authorized(__u32 pid) {
    struct process_auth *auth;
    
    auth = bpf_map_lookup_elem(&process_auth_map, &pid);
    if (!auth)
        return 0;  // Not found, assume unauthorized
    
    return auth->authorized;
}

// Helper function to check if file should be encrypted
static int should_encrypt_file(__u64 inode, const char *path) {
    struct file_crypto_info *info;
    
    info = bpf_map_lookup_elem(&file_crypto_map, &inode);
    if (!info)
        return 0;  // Not in our encryption list
    
    return info->encrypted;
}

// Helper function to send event to userspace
static int send_event(struct file_event *event) {
    struct file_event *ringbuf_event;
    
    ringbuf_event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!ringbuf_event)
        return -1;
    
    __builtin_memcpy(ringbuf_event, event, sizeof(*event));
    bpf_ringbuf_submit(ringbuf_event, 0);
    
    return 0;
}

// Tracepoint for openat system call
SEC("tp/syscalls/sys_enter_openat")
int trace_openat_enter(struct trace_event_raw_sys_enter *ctx) {
    struct file_event event = {};
    struct task_struct *task;
    __u64 pid_tgid;
    __u32 pid, tgid;
    const char __user *filename_ptr;
    int flags;
    
    // Get current task info
    task = (struct task_struct *)bpf_get_current_task();
    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid & 0xffffffff;
    tgid = pid_tgid >> 32;
    
    // Get system call arguments
    filename_ptr = (const char __user *)ctx->args[1];  // filename argument
    flags = (int)ctx->args[2];  // flags argument
    
    // Read filename from user space
    if (bpf_probe_read_user_str(event.filename, MAX_FILENAME_LEN, filename_ptr) < 0)
        return 0;
    
    // Fill event structure
    event.type = EVENT_FILE_OPEN;
    event.pid = pid;
    event.tgid = tgid;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.gid = bpf_get_current_uid_gid() >> 32;
    event.flags = flags;
    event.timestamp = bpf_ktime_get_ns();
    
    // Get process name
    bpf_get_current_comm(event.comm, sizeof(event.comm));
    
    // Send event to userspace for authorization check
    send_event(&event);
    
    return 0;
}

// Tracepoint for read system call
SEC("tp/syscalls/sys_enter_read")
int trace_read_enter(struct trace_event_raw_sys_enter *ctx) {
    struct file_event event = {};
    struct task_struct *task;
    __u64 pid_tgid;
    __u32 pid, tgid;
    int fd;
    size_t count;
    
    // Get current task info
    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid & 0xffffffff;
    tgid = pid_tgid >> 32;
    
    // Check if process is authorized first
    if (!is_process_authorized(pid))
        return 0;  // Unauthorized process, ignore
    
    // Get system call arguments
    fd = (int)ctx->args[0];      // file descriptor
    count = (size_t)ctx->args[2]; // number of bytes to read
    
    // Fill event structure
    event.type = EVENT_FILE_READ;
    event.pid = pid;
    event.tgid = tgid;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.gid = bpf_get_current_uid_gid() >> 32;
    event.size = count;
    event.timestamp = bpf_ktime_get_ns();
    
    // Get process name
    bpf_get_current_comm(event.comm, sizeof(event.comm));
    
    // Note: We can't easily get filename from fd in eBPF tracepoint
    // This would need to be tracked in userspace or use kprobes
    
    // Send event to userspace
    send_event(&event);
    
    return 0;
}

// Tracepoint for write system call
SEC("tp/syscalls/sys_enter_write")
int trace_write_enter(struct trace_event_raw_sys_enter *ctx) {
    struct file_event event = {};
    struct task_struct *task;
    __u64 pid_tgid;
    __u32 pid, tgid;
    int fd;
    size_t count;
    
    // Get current task info
    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid & 0xffffffff;
    tgid = pid_tgid >> 32;
    
    // Check if process is authorized first
    if (!is_process_authorized(pid))
        return 0;  // Unauthorized process, ignore
    
    // Get system call arguments
    fd = (int)ctx->args[0];      // file descriptor
    count = (size_t)ctx->args[2]; // number of bytes to write
    
    // Fill event structure
    event.type = EVENT_FILE_WRITE;
    event.pid = pid;
    event.tgid = tgid;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.gid = bpf_get_current_uid_gid() >> 32;
    event.size = count;
    event.timestamp = bpf_ktime_get_ns();
    
    // Get process name
    bpf_get_current_comm(event.comm, sizeof(event.comm));
    
    // Send event to userspace
    send_event(&event);
    
    return 0;
}

// Kprobe for more detailed file operations - security_file_open
SEC("kprobe/security_file_open")
int kprobe_security_file_open(struct pt_regs *ctx) {
    struct file_event event = {};
    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    struct inode *inode;
    __u64 pid_tgid;
    __u32 pid, tgid;
    
    if (!file)
        return 0;
    
    // Get current task info
    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid & 0xffffffff;
    tgid = pid_tgid >> 32;
    
    // Get inode
    inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    
    event.inode = BPF_CORE_READ(inode, i_ino);
    
    // Get file path
    if (get_file_path(file, event.filename, sizeof(event.filename)) < 0)
        return 0;
    
    // Check if this file should be encrypted
    if (!should_encrypt_file(event.inode, event.filename))
        return 0;  // Not an encrypted file, ignore
    
    // Fill event structure
    event.type = EVENT_FILE_OPEN;
    event.pid = pid;
    event.tgid = tgid;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.gid = bpf_get_current_uid_gid() >> 32;
    event.timestamp = bpf_ktime_get_ns();
    
    // Get process name
    bpf_get_current_comm(event.comm, sizeof(event.comm));
    
    // Send event to userspace for authorization and key retrieval
    send_event(&event);
    
    return 0;
}

// Tracepoint for process execution
SEC("tp/sched/sched_process_exec")
int trace_process_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct file_event event = {};
    struct task_struct *task;
    __u64 pid_tgid;
    __u32 pid, tgid;
    
    // Get current task info
    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid & 0xffffffff;
    tgid = pid_tgid >> 32;
    
    // Fill event structure
    event.type = EVENT_PROCESS_EXEC;
    event.pid = pid;
    event.tgid = tgid;
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.gid = bpf_get_current_uid_gid() >> 32;
    event.timestamp = bpf_ktime_get_ns();
    
    // Get process name
    bpf_get_current_comm(event.comm, sizeof(event.comm));
    
    // Get executable filename
    bpf_probe_read_kernel_str(event.filename, sizeof(event.filename), ctx->filename);
    
    // Send event to userspace for authorization check
    send_event(&event);
    
    return 0;
}