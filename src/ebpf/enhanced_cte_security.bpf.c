#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Enhanced eBPF program with CTE-style security controls
// Addresses mixed state vulnerabilities discovered in analysis

// Guardpoint security policies
#define ENCRYPTION_MODE_IMMEDIATE   0
#define ENCRYPTION_MODE_LAZY        1  
#define ENCRYPTION_MODE_BACKGROUND  2
#define ENCRYPTION_MODE_IDT         3

#define COPY_PROTECTION_NONE        0
#define COPY_PROTECTION_MONITOR     1
#define COPY_PROTECTION_BLOCK       2

#define MAX_GUARDPOINTS 64
#define MAX_PATH_LEN 256

// Guardpoint policy structure
struct guardpoint_policy {
    char path[MAX_PATH_LEN];
    __u32 encryption_mode;
    __u32 copy_protection;
    __u32 max_plaintext_seconds;
    __u32 background_priority;
    __u32 min_encryption_threshold;  // Minimum % encrypted before copy allowed
    __u8  audit_enabled;
    __u8  idt_enabled;
};

// File encryption status tracking
struct file_encryption_status {
    __u64 inode;
    __u64 total_blocks;
    __u64 encrypted_blocks;
    __u64 last_access_time;
    __u64 encryption_start_time;
    __u32 encryption_percentage;
    __u32 access_count;
};

// Security event structure
struct security_event {
    __u64 timestamp;
    __u32 pid;
    __u32 uid;
    __u32 event_type;
    char src_path[MAX_PATH_LEN];
    char dst_path[MAX_PATH_LEN];
    char process_name[16];
    __u32 encryption_percentage;
    __u32 action_taken;  // ALLOWED, BLOCKED, MONITORED
};

// Event types for security monitoring
#define EVENT_FILE_COPY_FROM_GUARDPOINT  1
#define EVENT_FILE_MOVE_FROM_GUARDPOINT  2
#define EVENT_INCOMPLETE_ENCRYPTION_COPY 3
#define EVENT_BACKGROUND_ENCRYPTION_START 4
#define EVENT_IMMEDIATE_ENCRYPTION_FORCE 5

// Action types
#define ACTION_ALLOWED   0
#define ACTION_BLOCKED   1
#define ACTION_MONITORED 2

// BPF Maps
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_GUARDPOINTS);
    __type(key, char[MAX_PATH_LEN]);
    __type(value, struct guardpoint_policy);
} guardpoint_policies SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10000);
    __type(key, __u64);  // inode
    __type(value, struct file_encryption_status);
} file_encryption_status SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} security_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1000);
    __type(key, __u32);  // pid
    __type(value, __u8);  // authorized flag
} authorized_processes SEC(".maps");

// Helper function to check if path is in guardpoint
static int is_guardpoint_path(const char *filepath, struct guardpoint_policy **policy_out) {
    struct guardpoint_policy *policy;
    char guardpoint_path[MAX_PATH_LEN];
    
    // Iterate through guardpoint policies
    for (int i = 0; i < MAX_GUARDPOINTS; i++) {
        __builtin_memset(guardpoint_path, 0, MAX_PATH_LEN);
        bpf_snprintf(guardpoint_path, MAX_PATH_LEN, "/guardpoint_%d", i);
        
        policy = bpf_map_lookup_elem(&guardpoint_policies, guardpoint_path);
        if (!policy) continue;
        
        // Check if filepath starts with guardpoint path
        if (bpf_strncmp(filepath, policy->path, bpf_strlen(policy->path)) == 0) {
            if (policy_out) *policy_out = policy;
            return 1;
        }
    }
    return 0;
}

// Calculate encryption percentage for a file
static __u32 calculate_encryption_percentage(struct file_encryption_status *status) {
    if (status->total_blocks == 0) return 0;
    return (status->encrypted_blocks * 100) / status->total_blocks;
}

// Log security event
static void log_security_event(__u32 event_type, const char *src_path, 
                               const char *dst_path, __u32 action, 
                               __u32 encryption_percent) {
    struct security_event *event;
    
    event = bpf_ringbuf_reserve(&security_events, sizeof(*event), 0);
    if (!event) return;
    
    event->timestamp = bpf_ktime_get_ns();
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event->event_type = event_type;
    event->action_taken = action;
    event->encryption_percentage = encryption_percent;
    
    bpf_get_current_comm(event->process_name, sizeof(event->process_name));
    bpf_strncpy(event->src_path, src_path, MAX_PATH_LEN);
    bpf_strncpy(event->dst_path, dst_path, MAX_PATH_LEN);
    
    bpf_ringbuf_submit(event, 0);
}

// Enhanced file copy/move detection with CTE-style protection
SEC("lsm/file_open")
int file_copy_protection_hook(struct file *file) {
    char src_path[MAX_PATH_LEN];
    char dst_path[MAX_PATH_LEN];
    struct guardpoint_policy *policy;
    struct file_encryption_status *enc_status;
    __u64 inode;
    __u32 encryption_percent;
    __u32 action = ACTION_ALLOWED;
    
    // Get file path
    struct dentry *dentry = file->f_path.dentry;
    // ... extract file path logic (simplified for demo) ...
    bpf_strncpy(src_path, "extracted_path", MAX_PATH_LEN);
    
    // Check if this is a guardpoint file
    if (!is_guardpoint_path(src_path, &policy)) {
        return 0;  // Not a guardpoint file, allow
    }
    
    // Get file encryption status
    inode = file->f_inode->i_ino;
    enc_status = bpf_map_lookup_elem(&file_encryption_status, &inode);
    if (!enc_status) {
        // File not tracked yet - assume plaintext
        encryption_percent = 0;
    } else {
        encryption_percent = calculate_encryption_percentage(enc_status);
    }
    
    // Apply CTE-style copy protection policies
    switch (policy->copy_protection) {
        case COPY_PROTECTION_BLOCK:
            if (encryption_percent < policy->min_encryption_threshold) {
                log_security_event(EVENT_INCOMPLETE_ENCRYPTION_COPY, 
                                 src_path, dst_path, ACTION_BLOCKED, 
                                 encryption_percent);
                return -EACCES;  // Block the operation
            }
            break;
            
        case COPY_PROTECTION_MONITOR:
            if (encryption_percent < 100) {
                log_security_event(EVENT_INCOMPLETE_ENCRYPTION_COPY,
                                 src_path, dst_path, ACTION_MONITORED,
                                 encryption_percent);
            }
            break;
            
        case COPY_PROTECTION_NONE:
        default:
            // Allow all operations
            break;
    }
    
    return 0;  // Allow operation
}

// Enhanced file access hook with immediate encryption option
SEC("lsm/file_permission") 
int file_access_encryption_hook(struct file *file, int mask) {
    char filepath[MAX_PATH_LEN];
    struct guardpoint_policy *policy;
    struct file_encryption_status *enc_status;
    __u64 inode;
    __u64 current_time;
    __u32 *authorized;
    __u32 pid;
    
    // Check process authorization
    pid = bpf_get_current_pid_tgid() >> 32;
    authorized = bpf_map_lookup_elem(&authorized_processes, &pid);
    if (!authorized || *authorized == 0) {
        return -EACCES;  // Unauthorized process
    }
    
    // Get file path (simplified)
    bpf_strncpy(filepath, "extracted_path", MAX_PATH_LEN);
    
    // Check if file is in guardpoint
    if (!is_guardpoint_path(filepath, &policy)) {
        return 0;  // Not a guardpoint file
    }
    
    inode = file->f_inode->i_ino;
    current_time = bpf_ktime_get_ns();
    
    // Get or create encryption status
    enc_status = bpf_map_lookup_elem(&file_encryption_status, &inode);
    if (!enc_status) {
        // New file - initialize encryption status
        struct file_encryption_status new_status = {
            .inode = inode,
            .total_blocks = (file->f_inode->i_size + 65535) / 65536,  // 64KB blocks
            .encrypted_blocks = 0,
            .last_access_time = current_time,
            .encryption_start_time = current_time,
            .access_count = 1
        };
        
        bpf_map_update_elem(&file_encryption_status, &inode, &new_status, BPF_ANY);
        
        // Apply encryption policy
        switch (policy->encryption_mode) {
            case ENCRYPTION_MODE_IMMEDIATE:
                // Schedule immediate encryption
                log_security_event(EVENT_IMMEDIATE_ENCRYPTION_FORCE,
                                 filepath, "", ACTION_ALLOWED, 0);
                // Signal userspace to encrypt immediately
                break;
                
            case ENCRYPTION_MODE_BACKGROUND:
                // Schedule background encryption  
                log_security_event(EVENT_BACKGROUND_ENCRYPTION_START,
                                 filepath, "", ACTION_ALLOWED, 0);
                break;
                
            case ENCRYPTION_MODE_LAZY:
            default:
                // Encrypt on next write access
                break;
        }
    } else {
        // Update access tracking
        enc_status->last_access_time = current_time;
        enc_status->access_count++;
        
        // Check if file should be forcibly encrypted due to time limits
        __u64 plaintext_time_seconds = (current_time - enc_status->encryption_start_time) / 1000000000;
        if (plaintext_time_seconds > policy->max_plaintext_seconds && 
            enc_status->encrypted_blocks < enc_status->total_blocks) {
            // Force encryption due to time limit
            log_security_event(EVENT_IMMEDIATE_ENCRYPTION_FORCE,
                             filepath, "", ACTION_ALLOWED, 
                             calculate_encryption_percentage(enc_status));
        }
    }
    
    return 0;  // Allow access
}

// Block-level encryption tracking (called by userspace agent)
SEC("lsm/file_mmap")
int block_encryption_tracking(struct file *file, unsigned long reqprot,
                             unsigned long prot, unsigned long flags) {
    __u64 inode = file->f_inode->i_ino;
    struct file_encryption_status *enc_status;
    
    enc_status = bpf_map_lookup_elem(&file_encryption_status, &inode);
    if (!enc_status) return 0;
    
    // Update encryption status (would be called by userspace agent)
    // This is a simplified example - real implementation would track
    // which specific blocks are encrypted
    
    return 0;
}

// Utility function to update encryption progress
SEC("lsm/file_release")
int update_encryption_progress(struct inode *inode) {
    __u64 inode_num = inode->i_ino;
    struct file_encryption_status *enc_status;
    
    enc_status = bpf_map_lookup_elem(&file_encryption_status, &inode_num);
    if (!enc_status) return 0;
    
    // Update encryption percentage
    enc_status->encryption_percentage = calculate_encryption_percentage(enc_status);
    
    // Log completion if fully encrypted
    if (enc_status->encryption_percentage == 100) {
        log_security_event(EVENT_BACKGROUND_ENCRYPTION_START, 
                         "", "", ACTION_ALLOWED, 100);
    }
    
    return 0;
}

char LICENSE[] SEC("license") = "GPL";