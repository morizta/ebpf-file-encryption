#ifndef ENHANCED_POLICY_ENGINE_H
#define ENHANCED_POLICY_ENGINE_H

#include <stdint.h>
#include <time.h>
// #include "../include/file_encryption.h"
#include "policy_engine.h"

// Define constants if not available
#ifndef MAX_FILENAME_LEN
#define MAX_FILENAME_LEN 512
#endif

#ifndef MAX_PROCESS_NAME_LEN
#define MAX_PROCESS_NAME_LEN 64
#endif

#ifndef MAX_GUARDPOINTS
#define MAX_GUARDPOINTS 64
#endif

// Enhanced encryption modes (like Thales CTE)
enum encryption_mode {
    ENCRYPTION_MODE_AUTO_GUARD = 0,     // Default: encrypt on access (vulnerable but fast)
    ENCRYPTION_MODE_MANUAL_GUARD = 1,   // Immediate: encrypt on guardpoint entry (secure but slower)  
    ENCRYPTION_MODE_BACKGROUND = 2,     // Balanced: auto + background encryption
    ENCRYPTION_MODE_IDT = 3,           // In-place transformation for existing data
    ENCRYPTION_MODE_ADAPTIVE = 4       // AI-driven based on access patterns
};

// Copy protection levels (addresses mixed state vulnerabilities)
enum copy_protection_level {
    COPY_PROTECTION_NONE = 0,          // No protection (development only)
    COPY_PROTECTION_MONITOR = 1,       // Monitor and audit only
    COPY_PROTECTION_WARN = 2,          // Warn but allow incomplete copies
    COPY_PROTECTION_BLOCK_INCOMPLETE = 3, // Block copies below threshold
    COPY_PROTECTION_BLOCK_ALL = 4      // Block all external copies
};

// Background encryption priorities
enum background_priority {
    BG_PRIORITY_LOW = 0,               // Minimal system impact
    BG_PRIORITY_NORMAL = 1,            // Balanced approach
    BG_PRIORITY_HIGH = 2,              // Aggressive encryption
    BG_PRIORITY_CRITICAL = 3           // Maximum security (emergency mode)
};

// Enhanced guardpoint policy structure
struct enhanced_guardpoint_policy {
    uint32_t policy_id;                          // Unique policy ID
    char name[128];                              // Policy name
    char guardpoint_path[MAX_FILENAME_LEN];      // Protected path
    
    // Core encryption settings
    enum encryption_mode mode;                   // Encryption mode
    enum copy_protection_level copy_protection;  // Copy protection level
    enum background_priority bg_priority;        // Background encryption priority
    
    // Security thresholds
    uint32_t min_encryption_percent;             // Minimum % encrypted before copy allowed (0-100)
    uint32_t max_plaintext_seconds;              // Maximum time file can remain plaintext
    uint32_t block_size;                         // Encryption block size (default 64KB)
    
    // Performance tuning
    uint32_t bg_start_delay_seconds;             // Delay before background encryption starts
    uint32_t bg_completion_target_hours;         // Target time for full encryption
    uint32_t max_concurrent_encryptions;         // Max parallel encryption operations
    uint8_t  throttle_during_peak_hours;         // Slow down during business hours
    
    // Monitoring and compliance
    uint8_t  audit_all_operations;               // Log every file operation
    uint8_t  audit_copy_attempts;                // Log copy/move attempts
    uint8_t  audit_encryption_progress;          // Log encryption status changes
    uint8_t  compliance_mode;                    // Strict compliance requirements
    
    // Advanced features
    uint8_t  adaptive_encryption;                // Use AI to predict access patterns
    uint8_t  real_time_monitoring;               // Monitor file operations in real-time
    uint8_t  emergency_lockdown;                 // Emergency security mode
    
    // Time-based policies
    time_t   policy_start_time;                  // When policy becomes active
    time_t   policy_end_time;                    // When policy expires (0 = never)
    uint32_t peak_hours_start;                   // Peak hours start (hour 0-23)
    uint32_t peak_hours_end;                     // Peak hours end (hour 0-23)
    
    // Statistics and health
    time_t   created_time;                       // Policy creation time
    time_t   last_modified;                      // Last modification time
    uint64_t files_protected;                    // Number of files under this policy
    uint64_t total_encryption_operations;        // Total encryption operations
    uint64_t copy_operations_blocked;            // Blocked copy operations
    uint64_t security_violations;                // Security violations detected
};

// File encryption status with enhanced tracking
struct enhanced_file_encryption_status {
    uint64_t inode;                              // File inode
    char file_path[MAX_FILENAME_LEN];            // Full file path
    uint32_t guardpoint_policy_id;               // Associated guardpoint policy
    
    // Block-level encryption tracking
    uint64_t total_blocks;                       // Total number of blocks
    uint64_t encrypted_blocks;                   // Number of encrypted blocks
    uint32_t encryption_percentage;              // Percentage encrypted (0-100)
    uint8_t  *block_encryption_bitmap;           // Bitmap of encrypted blocks
    
    // Timing information
    time_t   file_created;                       // When file was created
    time_t   guardpoint_entry_time;              // When file entered guardpoint
    time_t   encryption_start_time;              // When encryption started
    time_t   last_access_time;                   // Last access time
    time_t   estimated_completion_time;          // Estimated full encryption time
    
    // Access patterns (for adaptive encryption)
    uint32_t total_accesses;                     // Total access count
    uint32_t read_accesses;                      // Read access count
    uint32_t write_accesses;                     // Write access count
    uint32_t sequential_access_ratio;            // % of sequential vs random access
    uint32_t hot_blocks_count;                   // Number of frequently accessed blocks
    
    // Security status
    uint8_t  copy_protection_active;             // Copy protection enabled
    uint8_t  background_encryption_scheduled;    // Background encryption scheduled
    uint8_t  emergency_encryption_required;      // Emergency encryption flagged
    uint8_t  compliance_validated;               // Compliance requirements met
    
    // Performance metrics
    uint64_t total_encryption_time_ms;           // Total time spent encrypting
    uint64_t average_block_encryption_time_ms;   // Average time per block
    uint32_t encryption_throughput_mbps;         // Encryption throughput
    
    // Audit trail
    uint32_t audit_events_count;                 // Number of audit events
    time_t   last_audit_event;                   // Last audit event time
};

// Security event types for enhanced monitoring
#define SECURITY_EVENT_FILE_GUARDPOINT_ENTRY       1000
#define SECURITY_EVENT_COPY_ATTEMPT_BLOCKED         1001
#define SECURITY_EVENT_INCOMPLETE_COPY_DETECTED     1002
#define SECURITY_EVENT_EMERGENCY_ENCRYPTION         1003
#define SECURITY_EVENT_PLAINTEXT_TIMEOUT           1004
#define SECURITY_EVENT_BACKGROUND_ENCRYPTION_START  1005
#define SECURITY_EVENT_BACKGROUND_ENCRYPTION_COMPLETE 1006
#define SECURITY_EVENT_POLICY_VIOLATION             1007
#define SECURITY_EVENT_COMPLIANCE_FAILURE           1008

// Enhanced security event structure
struct enhanced_security_event {
    uint64_t event_id;                           // Unique event ID
    uint32_t event_type;                         // Event type
    time_t   timestamp;                          // Event timestamp
    uint32_t severity;                           // Event severity (1-5)
    
    // Process information
    uint32_t pid;                                // Process ID
    uint32_t uid;                                // User ID  
    uint32_t gid;                                // Group ID
    char     process_name[MAX_PROCESS_NAME_LEN]; // Process name
    char     process_path[MAX_FILENAME_LEN];     // Process executable path
    
    // File information
    char     src_file_path[MAX_FILENAME_LEN];    // Source file path
    char     dst_file_path[MAX_FILENAME_LEN];    // Destination file path (for copies)
    uint64_t file_size;                          // File size
    uint32_t encryption_percentage;              // File encryption percentage
    
    // Policy information
    uint32_t guardpoint_policy_id;               // Related guardpoint policy
    uint32_t violated_rule_id;                   // Violated rule (if any)
    
    // Action taken
    uint32_t action_taken;                       // ALLOW, BLOCK, MONITOR, etc.
    char     action_reason[256];                 // Reason for action
    
    // Additional context
    char     additional_details[512];            // Additional event details
    uint8_t  requires_admin_attention;           // Needs admin review
    uint8_t  compliance_relevant;                // Relevant for compliance reporting
};

// Performance monitoring structure
struct encryption_performance_metrics {
    // Throughput metrics
    uint64_t total_bytes_encrypted;              // Total bytes encrypted
    uint64_t total_encryption_time_ms;           // Total encryption time
    uint32_t average_throughput_mbps;            // Average throughput MB/s
    uint32_t peak_throughput_mbps;               // Peak throughput MB/s
    
    // Latency metrics
    uint32_t average_access_latency_ms;          // Average file access latency
    uint32_t block_encryption_latency_ms;        // Average block encryption time
    uint32_t background_encryption_rate;         // Background blocks per second
    
    // System impact metrics
    uint32_t cpu_usage_percent;                  // CPU usage for encryption
    uint32_t memory_usage_mb;                    // Memory usage
    uint32_t io_impact_percent;                  // I/O performance impact
    
    // Efficiency metrics
    uint32_t cache_hit_rate_percent;             // Encryption cache hit rate
    uint32_t duplicate_encryption_avoided;       // Avoided redundant encryptions
    
    // Timeline metrics
    time_t   metrics_start_time;                 // When metrics collection started
    time_t   last_updated;                       // Last metrics update
};

// Function prototypes for enhanced policy engine

/**
 * Initialize enhanced policy engine with CTE-style features
 * @param config_file Path to configuration file
 * @return 0 on success, negative on error
 */
int init_enhanced_policy_engine(const char *config_file);

/**
 * Create or update a guardpoint policy
 * @param policy Guardpoint policy configuration
 * @return 0 on success, negative on error
 */
int create_guardpoint_policy(const struct enhanced_guardpoint_policy *policy);

/**
 * Check file operation against enhanced security policies
 * @param file_path File path being accessed
 * @param operation Operation type (read, write, copy, etc.)
 * @param process_info Process attempting access
 * @return Security decision (ALLOW, BLOCK, MONITOR)
 */
int check_enhanced_file_security(const char *file_path, uint32_t operation, 
                                const struct process_info *process_info);

/**
 * Handle file entry into guardpoint (trigger appropriate encryption mode)
 * @param file_path File path entering guardpoint
 * @param policy Associated guardpoint policy
 * @return 0 on success, negative on error
 */
int handle_guardpoint_file_entry(const char *file_path, 
                                 const struct enhanced_guardpoint_policy *policy);

/**
 * Check and enforce copy protection policies
 * @param src_path Source file path
 * @param dst_path Destination file path  
 * @param encryption_status File encryption status
 * @return 1 if copy allowed, 0 if blocked
 */
int enforce_copy_protection(const char *src_path, const char *dst_path,
                           const struct enhanced_file_encryption_status *encryption_status);

/**
 * Schedule background encryption for a file
 * @param file_path File to encrypt
 * @param priority Encryption priority
 * @param target_completion_time Target completion time
 * @return 0 on success, negative on error
 */
int schedule_background_encryption(const char *file_path, 
                                  enum background_priority priority,
                                  time_t target_completion_time);

/**
 * Update file encryption status and progress
 * @param file_path File path
 * @param blocks_encrypted Number of newly encrypted blocks
 * @return 0 on success, negative on error
 */
int update_encryption_progress(const char *file_path, uint32_t blocks_encrypted);

/**
 * Generate security event for monitoring/audit
 * @param event Security event to log
 * @return 0 on success, negative on error
 */
int log_enhanced_security_event(const struct enhanced_security_event *event);

/**
 * Get encryption performance metrics
 * @param metrics Output structure for metrics
 * @return 0 on success, negative on error
 */
int get_encryption_performance_metrics(struct encryption_performance_metrics *metrics);

/**
 * Emergency lockdown - force immediate encryption of all files
 * @param guardpoint_path Guardpoint to lock down
 * @return 0 on success, negative on error
 */
int emergency_lockdown_guardpoint(const char *guardpoint_path);

/**
 * Adaptive encryption decision based on access patterns
 * @param file_path File path
 * @param access_pattern Historical access pattern
 * @return Recommended encryption mode
 */
enum encryption_mode get_adaptive_encryption_mode(const char *file_path,
                                                 const struct enhanced_file_encryption_status *status);

/**
 * Cleanup enhanced policy engine
 */
void cleanup_enhanced_policy_engine(void);

#endif // ENHANCED_POLICY_ENGINE_H