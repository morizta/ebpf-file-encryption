#ifndef USER_BOUND_GUARDPOINT_H
#define USER_BOUND_GUARDPOINT_H

#include <stdint.h>
#include <limits.h>

// Constants
#define MAX_GUARDPOINTS 64
#define MAX_USERS_PER_GUARDPOINT 64
#define MAX_PROCESSES_PER_GUARDPOINT 32
#define MAX_PROCESSES_PER_USER 16

// Access permission flags
#define ACCESS_READ     0x01
#define ACCESS_WRITE    0x02
#define ACCESS_EXECUTE  0x04
#define ACCESS_ADMIN    0x08
#define ACCESS_FULL     0xFF

// Access result enum
enum access_result {
    ACCESS_DENIED = 0,
    ACCESS_GRANTED_USER = 1,
    ACCESS_GRANTED_PROCESS = 2,
    ACCESS_GRANTED_BOTH = 3
};

// User policy structure
struct user_policy {
    uint32_t uid;                                      // User ID
    uint32_t gid;                                      // Primary group ID
    uint32_t access_mask;                              // Allowed access types
    char user_name[64];                                // Human-readable username
    char allowed_processes[MAX_PROCESSES_PER_USER][256]; // Allowed processes for this user
    int process_count;                                 // Number of allowed processes
    uint32_t time_restrictions;                        // Time-based restrictions (future)
};

// Process policy structure
struct process_policy {
    char process_name[256];                            // Process name
    char process_path[PATH_MAX];                       // Full process path (optional)
    uint32_t access_mask;                              // Allowed access types
    uint32_t required_uid;                             // Must run as this user (0 = any)
};

// Main guardpoint policy structure
struct user_bound_policy {
    char guardpoint_path[PATH_MAX];                    // Guardpoint directory path
    char description[256];                             // Human-readable description
    uint32_t policy_version;                           // Policy version number
    uint64_t created_time;                             // Creation timestamp
    uint64_t modified_time;                            // Last modification timestamp
    
    struct user_policy users[MAX_USERS_PER_GUARDPOINT];     // User-based policies
    struct process_policy processes[MAX_PROCESSES_PER_GUARDPOINT]; // Process-based policies
    
    uint32_t user_count;                               // Number of user policies
    uint32_t process_count;                            // Number of process policies
};

// Function prototypes

/**
 * Initialize the user-bound guardpoint system
 * @return 0 on success, -1 on error
 */
int user_guardpoint_init();

/**
 * Create a new user-bound guardpoint
 * @param path Guardpoint directory path
 * @param description Human-readable description
 * @return 0 on success, -1 on error
 */
int create_user_bound_guardpoint(const char *path, const char *description);

/**
 * Add user policy to guardpoint
 * @param guardpoint_path Guardpoint directory path
 * @param username Username to add
 * @param access_mask Access permissions (ACCESS_* flags)
 * @param allowed_processes Array of allowed process names
 * @param process_count Number of allowed processes
 * @return 0 on success, -1 on error
 */
int add_user_to_guardpoint(const char *guardpoint_path, const char *username,
                          uint32_t access_mask, const char *allowed_processes[],
                          int process_count);

/**
 * Add process policy to guardpoint
 * @param guardpoint_path Guardpoint directory path
 * @param process_name Process name
 * @param access_mask Access permissions (ACCESS_* flags)
 * @param required_uid Required user ID (0 for any user)
 * @return 0 on success, -1 on error
 */
int add_process_to_guardpoint(const char *guardpoint_path, const char *process_name,
                             uint32_t access_mask, uint32_t required_uid);

/**
 * Check access to a file in guardpoint
 * @param filepath Full path to file
 * @param uid User ID making the request
 * @param process_name Name of the process making the request
 * @param requested_access Access type being requested (ACCESS_* flags)
 * @return access_result indicating if access is granted and why
 */
enum access_result check_user_bound_access(const char *filepath, uint32_t uid,
                                          const char *process_name, uint32_t requested_access);

/**
 * List all guardpoint policies
 */
void list_guardpoint_policies();

/**
 * Remove user from guardpoint
 * @param guardpoint_path Guardpoint directory path
 * @param username Username to remove
 * @return 0 on success, -1 on error
 */
int remove_user_from_guardpoint(const char *guardpoint_path, const char *username);

/**
 * Modify user access permissions
 * @param guardpoint_path Guardpoint directory path
 * @param username Username to modify
 * @param new_access_mask New access permissions
 * @return 0 on success, -1 on error
 */
int modify_user_access(const char *guardpoint_path, const char *username, uint32_t new_access_mask);

#endif // USER_BOUND_GUARDPOINT_H