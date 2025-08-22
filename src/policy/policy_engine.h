#ifndef POLICY_ENGINE_H
#define POLICY_ENGINE_H

#include <stdint.h>
#include <time.h>
#include "../include/file_encryption.h"

// Policy types
#define POLICY_TYPE_FILE_ENCRYPTION 1
#define POLICY_TYPE_PROCESS_AUTH 2
#define POLICY_TYPE_ACCESS_CONTROL 3
#define POLICY_TYPE_AUDIT 4

// Policy actions
#define POLICY_ACTION_ALLOW 1
#define POLICY_ACTION_DENY 2
#define POLICY_ACTION_ENCRYPT 3
#define POLICY_ACTION_AUDIT 4

// Policy conditions
#define POLICY_CONDITION_ALWAYS 1
#define POLICY_CONDITION_TIME_BASED 2
#define POLICY_CONDITION_USER_BASED 3
#define POLICY_CONDITION_GROUP_BASED 4
#define POLICY_CONDITION_PROCESS_BASED 5
#define POLICY_CONDITION_PATH_BASED 6

// Policy rule structure
struct policy_rule {
    uint32_t id;                            // Unique rule ID
    uint32_t type;                          // Policy type
    uint32_t action;                        // Policy action
    uint32_t condition;                     // Policy condition
    uint32_t priority;                      // Rule priority (higher = more important)
    uint8_t enabled;                        // 1 if enabled, 0 if disabled
    
    // Rule conditions
    char path_pattern[MAX_FILENAME_LEN];    // File path pattern (glob-style)
    char process_pattern[MAX_PROCESS_NAME_LEN]; // Process name pattern
    char user_pattern[64];                  // User name pattern
    char group_pattern[64];                 // Group name pattern
    
    // Time-based conditions
    time_t start_time;                      // Rule start time (0 = always)
    time_t end_time;                        // Rule end time (0 = never)
    uint8_t days_of_week;                   // Bitmask for days of week
    uint32_t start_hour;                    // Start hour (0-23)
    uint32_t end_hour;                      // End hour (0-23)
    
    // Encryption specific
    uint32_t encryption_algorithm;          // Encryption algorithm
    uint32_t key_rotation_interval;         // Key rotation interval in seconds
    
    // Audit specific
    uint8_t audit_reads;                    // Audit read operations
    uint8_t audit_writes;                   // Audit write operations
    uint8_t audit_access;                   // Audit access attempts
    
    // Metadata
    time_t created_time;                    // Rule creation time
    time_t modified_time;                   // Last modification time
    char description[256];                  // Rule description
};

// Process authorization info
struct process_info {
    uint32_t pid;                           // Process ID
    uint32_t ppid;                          // Parent process ID
    uint32_t uid;                           // User ID
    uint32_t gid;                           // Group ID
    char comm[MAX_PROCESS_NAME_LEN];        // Process name
    char executable[MAX_FILENAME_LEN];      // Executable path
    char cmdline[512];                      // Command line
    time_t start_time;                      // Process start time
    uint8_t authorized;                     // Authorization status
    uint32_t auth_rule_id;                  // Authorizing rule ID
};

// File access info
struct file_access_info {
    char path[MAX_FILENAME_LEN];            // File path
    uint64_t inode;                         // Inode number
    uint32_t mode;                          // File mode
    uint32_t uid;                           // File owner UID
    uint32_t gid;                           // File owner GID
    time_t mtime;                           // Last modification time
    time_t atime;                           // Last access time
    uint64_t size;                          // File size
    uint8_t encrypted;                      // Encryption status
    uint32_t encryption_rule_id;            // Encryption rule ID
};

// Audit event
struct audit_event {
    uint32_t event_id;                      // Unique event ID
    uint32_t type;                          // Event type
    time_t timestamp;                       // Event timestamp
    uint32_t pid;                           // Process ID
    uint32_t uid;                           // User ID
    uint32_t gid;                           // Group ID
    char comm[MAX_PROCESS_NAME_LEN];        // Process name
    char path[MAX_FILENAME_LEN];            // File path
    uint32_t action;                        // Action taken
    uint32_t result;                        // Result code
    uint32_t rule_id;                       // Matching rule ID
    char details[512];                      // Additional details
};

// Policy engine statistics
struct policy_stats {
    uint64_t total_events;                  // Total events processed
    uint64_t allowed_events;                // Events allowed
    uint64_t denied_events;                 // Events denied
    uint64_t encrypted_files;               // Files encrypted
    uint64_t audit_events;                  // Audit events generated
    uint64_t rule_matches;                  // Rule matches
    uint64_t cache_hits;                    // Policy cache hits
    uint64_t cache_misses;                  // Policy cache misses
    time_t start_time;                      // Engine start time
    time_t last_update;                     // Last statistics update
};

// Function prototypes

/**
 * Initialize the policy engine
 * @param policy_file Path to policy configuration file
 * @return 0 on success, negative on error
 */
int init_policy_engine(const char *policy_file);

/**
 * Cleanup policy engine resources
 */
void cleanup_policy_engine(void);

/**
 * Load policies from file
 * @param policy_file Path to policy file
 * @return 0 on success, negative on error
 */
int load_policies(const char *policy_file);

/**
 * Update policies from file (reload)
 * @param policy_file Path to policy file
 * @return 0 on success, negative on error
 */
int update_policies(const char *policy_file);

/**
 * Check if a process should be authorized
 * @param process_name Process name
 * @param pid Process ID
 * @param uid User ID
 * @return 1 if authorized, 0 if not
 */
int check_process_authorization(const char *process_name, uint32_t pid, uint32_t uid);

/**
 * Check if a file should be encrypted
 * @param file_path File path
 * @param process_name Requesting process name
 * @return 1 if should be encrypted, 0 if not
 */
int check_file_encryption_policy(const char *file_path, const char *process_name);

/**
 * Check access control policy
 * @param file_path File path
 * @param process_name Process name
 * @param operation Operation type (read/write)
 * @param uid User ID
 * @param gid Group ID
 * @return 1 if allowed, 0 if denied
 */
int check_access_control_policy(const char *file_path, const char *process_name, 
                               uint32_t operation, uint32_t uid, uint32_t gid);

/**
 * Update process authorization in eBPF maps
 * @param skel BPF skeleton
 * @return 0 on success, negative on error
 */
int update_process_authorization(void *skel);

/**
 * Add a new policy rule
 * @param rule Policy rule to add
 * @return 0 on success, negative on error
 */
int add_policy_rule(const struct policy_rule *rule);

/**
 * Remove a policy rule
 * @param rule_id Rule ID to remove
 * @return 0 on success, negative on error
 */
int remove_policy_rule(uint32_t rule_id);

/**
 * Update a policy rule
 * @param rule Updated policy rule
 * @return 0 on success, negative on error
 */
int update_policy_rule(const struct policy_rule *rule);

/**
 * Get policy rule by ID
 * @param rule_id Rule ID
 * @param rule Buffer to store the rule
 * @return 0 on success, negative on error
 */
int get_policy_rule(uint32_t rule_id, struct policy_rule *rule);

/**
 * List all policy rules
 * @param rules Buffer to store rules
 * @param max_rules Maximum number of rules to return
 * @param actual_count Actual number of rules returned
 * @return 0 on success, negative on error
 */
int list_policy_rules(struct policy_rule *rules, uint32_t max_rules, uint32_t *actual_count);

/**
 * Generate audit event
 * @param event_type Event type
 * @param pid Process ID
 * @param uid User ID
 * @param gid Group ID
 * @param comm Process name
 * @param path File path
 * @param action Action taken
 * @param result Result code
 * @param rule_id Matching rule ID
 * @param details Additional details
 * @return 0 on success, negative on error
 */
int generate_audit_event(uint32_t event_type, uint32_t pid, uint32_t uid, uint32_t gid,
                        const char *comm, const char *path, uint32_t action, uint32_t result,
                        uint32_t rule_id, const char *details);

/**
 * Get policy engine statistics
 * @param stats Buffer to store statistics
 * @return 0 on success, negative on error
 */
int get_policy_stats(struct policy_stats *stats);

/**
 * Reset policy engine statistics
 * @return 0 on success, negative on error
 */
int reset_policy_stats(void);

/**
 * Enable or disable a policy rule
 * @param rule_id Rule ID
 * @param enabled 1 to enable, 0 to disable
 * @return 0 on success, negative on error
 */
int set_rule_enabled(uint32_t rule_id, uint8_t enabled);

/**
 * Check if current time matches time-based conditions
 * @param rule Policy rule with time conditions
 * @return 1 if matches, 0 if not
 */
int check_time_conditions(const struct policy_rule *rule);

/**
 * Match path pattern against file path
 * @param pattern Glob-style pattern
 * @param path File path to match
 * @return 1 if matches, 0 if not
 */
int match_path_pattern(const char *pattern, const char *path);

/**
 * Match process pattern against process name
 * @param pattern Process name pattern
 * @param process_name Process name to match
 * @return 1 if matches, 0 if not
 */
int match_process_pattern(const char *pattern, const char *process_name);

#endif /* POLICY_ENGINE_H */