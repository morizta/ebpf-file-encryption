#include <linux/bpf.h>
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

// Map for real-time encryption requests
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);  // Request ID (timestamp + PID)
    __type(value, struct crypto_request);
} realtime_requests SEC(".maps");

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

// Helper function to send real-time encryption request
static int send_realtime_request(struct crypto_request *req) {
    struct crypto_request *ringbuf_req;
    
    // Send via ring buffer for immediate processing
    ringbuf_req = bpf_ringbuf_reserve(&events, sizeof(*req) + sizeof(__u32), 0);
    if (!ringbuf_req)
        return -1;
    
    // Add request type identifier
    __u32 req_type = 0xDEADBEEF; // Special identifier for crypto requests
    __builtin_memcpy(ringbuf_req, &req_type, sizeof(req_type));
    __builtin_memcpy((char *)ringbuf_req + sizeof(req_type), req, sizeof(*req));
    bpf_ringbuf_submit(ringbuf_req, 0);
    
    return 0;
}

// Fentry probe for read system call - intercepts data during system call
SEC("fentry/__x64_sys_read")
int BPF_PROG(trace_read_fentry, struct pt_regs *regs) {
    struct file_event event = {};
    struct crypto_request req = {};
    struct task_struct *task;
    struct file *file;
    struct inode *inode;
    __u64 pid_tgid, inode_num;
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
    fd = (int)PT_REGS_PARM1(regs);      // file descriptor
    count = (size_t)PT_REGS_PARM3(regs); // number of bytes to read
    
    // Get file structure from fd
    struct task_struct *current = (struct task_struct *)bpf_get_current_task();
    struct files_struct *files = BPF_CORE_READ(current, files);
    if (!files)
        return 0;
    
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
    
    // Send event to userspace
    send_event(&event);
    
    return 0;
}

// Fentry probe for write system call - intercepts data during system call
SEC("fentry/__x64_sys_write")
int BPF_PROG(trace_write_fentry, struct pt_regs *regs) {
    struct file_event event = {};
    struct crypto_request req = {};
    struct task_struct *task;
    struct file *file;
    struct inode *inode;
    __u64 pid_tgid, inode_num;
    __u32 pid, tgid;
    int fd;
    char __user *buf;
    size_t count;
    
    // Get current task info
    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid & 0xffffffff;
    tgid = pid_tgid >> 32;
    
    // Check if process is authorized first
    if (!is_process_authorized(pid))
        return 0;  // Unauthorized process, ignore
    
    // Get system call arguments
    fd = (int)PT_REGS_PARM1(regs);      // file descriptor
    buf = (char __user *)PT_REGS_PARM2(regs); // buffer address
    count = (size_t)PT_REGS_PARM3(regs); // number of bytes to write
    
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
    
    // Prepare real-time encryption request
    req.operation = 1; // 1 = encrypt
    req.pid = pid;
    req.offset = 0; // Will be determined by userspace
    req.size = count;
    
    // Try to get file info
    struct task_struct *current = (struct task_struct *)bpf_get_current_task();
    // Note: Getting file info from fd requires more complex logic that's beyond this example
    
    // Send real-time encryption request to userspace daemon
    send_realtime_request(&req);
    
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