#ifndef FILE_ENCRYPTION_H
#define FILE_ENCRYPTION_H

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// Constants
#define MAX_FILENAME_LEN 256
#define MAX_PROCESS_NAME_LEN 16
#define MAX_PROCESSES 1024
#define MAX_FILES 4096
#define ENCRYPTION_KEY_SIZE 32
#define IV_SIZE 16

// Event types for communication between eBPF and userspace
enum event_type {
    EVENT_FILE_OPEN = 1,
    EVENT_FILE_READ = 2,
    EVENT_FILE_WRITE = 3,
    EVENT_FILE_CLOSE = 4,
    EVENT_PROCESS_EXEC = 5
};

// File operation event structure
struct file_event {
    enum event_type type;
    __u32 pid;                              // Process ID
    __u32 tgid;                             // Thread group ID
    __u32 uid;                              // User ID
    __u32 gid;                              // Group ID
    char comm[MAX_PROCESS_NAME_LEN];        // Process name
    char filename[MAX_FILENAME_LEN];        // File path
    __u64 inode;                            // Inode number
    __u32 flags;                            // Open flags
    __u64 offset;                           // Read/write offset
    __u32 size;                             // Data size
    __u64 timestamp;                        // Event timestamp
};

// Process authorization entry
struct process_auth {
    __u32 pid;
    __u32 uid;
    char comm[MAX_PROCESS_NAME_LEN];
    __u8 authorized;                        // 1 if authorized, 0 if not
    __u64 last_access;                      // Last access timestamp
};

// File encryption metadata
struct file_crypto_info {
    __u64 inode;
    char path[MAX_FILENAME_LEN];
    __u8 encrypted;                         // 1 if file is encrypted
    __u8 key_id[32];                        // Key identifier
    __u64 file_size;                        // Original file size
    __u64 last_modified;                    // Last modification time
};

// Encryption/decryption request
struct crypto_request {
    __u32 operation;                        // 0=decrypt, 1=encrypt
    __u32 pid;                              // Requesting process
    __u64 inode;                            // File inode
    char path[MAX_FILENAME_LEN];            // File path
    __u8 key_id[32];                        // Key identifier
    __u64 offset;                           // Data offset
    __u32 size;                             // Data size
};

// Encryption server response
struct crypto_response {
    __u32 status;                           // 0=success, error code otherwise
    __u8 key[ENCRYPTION_KEY_SIZE];          // Encryption key
    __u8 iv[IV_SIZE];                       // Initialization vector
    char error_msg[128];                    // Error message if any
};

// Policy rule for file encryption
struct encryption_policy {
    char path_pattern[MAX_FILENAME_LEN];    // File path pattern (glob-style)
    char process_pattern[MAX_PROCESS_NAME_LEN]; // Process name pattern
    __u32 encrypt_mode;                     // Encryption mode (AES256, etc.)
    __u32 access_flags;                     // Required access flags
    __u8 enabled;                           // 1 if rule is enabled
};

// Configuration structure
struct agent_config {
    char encryption_server_url[256];       // URL of encryption server
    char policy_file[256];                  // Path to policy configuration
    __u32 log_level;                        // Logging level
    __u32 max_cached_keys;                  // Maximum cached encryption keys
    __u32 key_cache_timeout;                // Key cache timeout in seconds
    __u8 enforce_policies;                  // 1 to enforce policies, 0 for monitoring only
};

// Return codes
#define SUCCESS 0
#define ERROR_PERMISSION_DENIED -1
#define ERROR_FILE_NOT_FOUND -2
#define ERROR_ENCRYPTION_FAILED -3
#define ERROR_KEY_NOT_FOUND -4
#define ERROR_INVALID_REQUEST -5
#define ERROR_SERVER_UNAVAILABLE -6

#endif /* FILE_ENCRYPTION_H */