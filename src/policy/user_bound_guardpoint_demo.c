#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>
#include <time.h>
#include <sys/stat.h>

#include "user_bound_guardpoint.h"

// Global policy storage (in real system, this would be persistent)
static struct user_bound_policy guardpoint_policies[MAX_GUARDPOINTS];
static int policy_count = 0;

// Initialize user-bound guardpoint system
int user_guardpoint_init() {
    memset(guardpoint_policies, 0, sizeof(guardpoint_policies));
    policy_count = 0;
    printf("User-bound guardpoint system initialized\n");
    return 0;
}

// Create a new guardpoint with user bindings
int create_user_bound_guardpoint(const char *path, const char *description) {
    if (policy_count >= MAX_GUARDPOINTS) {
        printf("Maximum guardpoints limit reached\n");
        return -1;
    }
    
    struct user_bound_policy *policy = &guardpoint_policies[policy_count];
    
    strncpy(policy->guardpoint_path, path, PATH_MAX - 1);
    strncpy(policy->description, description, sizeof(policy->description) - 1);
    policy->policy_version = 1;
    policy->created_time = time(NULL);
    policy->user_count = 0;
    policy->process_count = 0;
    
    policy_count++;
    
    printf("Created user-bound guardpoint: %s\n", path);
    printf("Description: %s\n", description);
    
    return 0;
}

// Add user policy to guardpoint
int add_user_to_guardpoint(const char *guardpoint_path, const char *username, 
                          uint32_t access_mask, const char *allowed_processes[],
                          int process_count) {
    
    // Find guardpoint
    struct user_bound_policy *policy = NULL;
    for (int i = 0; i < policy_count; i++) {
        if (strcmp(guardpoint_policies[i].guardpoint_path, guardpoint_path) == 0) {
            policy = &guardpoint_policies[i];
            break;
        }
    }
    
    if (!policy) {
        printf("Guardpoint not found: %s\n", guardpoint_path);
        return -1;
    }
    
    if (policy->user_count >= MAX_USERS_PER_GUARDPOINT) {
        printf("Maximum users limit reached for guardpoint\n");
        return -1;
    }
    
    // Get user information
    struct passwd *pwd = getpwnam(username);
    if (!pwd) {
        printf("User not found: %s\n", username);
        return -1;
    }
    
    // Add user policy
    struct user_policy *up = &policy->users[policy->user_count];
    up->uid = pwd->pw_uid;
    up->gid = pwd->pw_gid;
    up->access_mask = access_mask;
    strncpy(up->user_name, username, sizeof(up->user_name) - 1);
    
    // Add allowed processes
    int proc_to_add = (process_count < MAX_PROCESSES_PER_USER) ? process_count : MAX_PROCESSES_PER_USER;
    for (int i = 0; i < proc_to_add; i++) {
        strncpy(up->allowed_processes[i], allowed_processes[i], 255);
    }
    up->process_count = proc_to_add;
    
    policy->user_count++;
    
    printf("Added user '%s' (UID %d) to guardpoint '%s'\n", username, pwd->pw_uid, guardpoint_path);
    printf("Access: %s%s%s%s\n",
           (access_mask & ACCESS_READ) ? "READ " : "",
           (access_mask & ACCESS_WRITE) ? "WRITE " : "",
           (access_mask & ACCESS_EXECUTE) ? "EXECUTE " : "",
           (access_mask & ACCESS_ADMIN) ? "ADMIN " : "");
    
    return 0;
}

// Add process policy to guardpoint
int add_process_to_guardpoint(const char *guardpoint_path, const char *process_name,
                             uint32_t access_mask, uint32_t required_uid) {
    
    // Find guardpoint
    struct user_bound_policy *policy = NULL;
    for (int i = 0; i < policy_count; i++) {
        if (strcmp(guardpoint_policies[i].guardpoint_path, guardpoint_path) == 0) {
            policy = &guardpoint_policies[i];
            break;
        }
    }
    
    if (!policy) {
        printf("Guardpoint not found: %s\n", guardpoint_path);
        return -1;
    }
    
    if (policy->process_count >= MAX_PROCESSES_PER_GUARDPOINT) {
        printf("Maximum processes limit reached for guardpoint\n");
        return -1;
    }
    
    // Add process policy
    struct process_policy *pp = &policy->processes[policy->process_count];
    strncpy(pp->process_name, process_name, sizeof(pp->process_name) - 1);
    pp->access_mask = access_mask;
    pp->required_uid = required_uid;
    
    policy->process_count++;
    
    printf("Added process '%s' to guardpoint '%s'\n", process_name, guardpoint_path);
    if (required_uid > 0) {
        struct passwd *pwd = getpwuid(required_uid);
        printf("Required user: %s (UID %d)\n", pwd ? pwd->pw_name : "unknown", required_uid);
    } else {
        printf("Required user: any\n");
    }
    
    return 0;
}

// Check if process is allowed for user
static int is_process_allowed_for_user(struct user_policy *up, const char *process_name) {
    for (int i = 0; i < up->process_count; i++) {
        if (strcmp(up->allowed_processes[i], process_name) == 0 ||
            strcmp(up->allowed_processes[i], "*") == 0) {
            return 1;
        }
    }
    return 0;
}

// Main access checking function
enum access_result check_user_bound_access(const char *filepath, uint32_t uid, 
                                          const char *process_name, uint32_t requested_access) {
    
    // Find guardpoint that matches the file path
    struct user_bound_policy *policy = NULL;
    for (int i = 0; i < policy_count; i++) {
        if (strncmp(filepath, guardpoint_policies[i].guardpoint_path, 
                   strlen(guardpoint_policies[i].guardpoint_path)) == 0) {
            policy = &guardpoint_policies[i];
            break;
        }
    }
    
    if (!policy) {
        return ACCESS_DENIED;  // File not in any guardpoint
    }
    
    enum access_result result = ACCESS_DENIED;
    
    // Check user-specific policies first
    for (int i = 0; i < policy->user_count; i++) {
        struct user_policy *up = &policy->users[i];
        
        if (up->uid == uid) {
            // Check if requested access is allowed
            if ((up->access_mask & requested_access) == requested_access) {
                // Check if process is allowed for this user
                if (is_process_allowed_for_user(up, process_name)) {
                    result = ACCESS_GRANTED_USER;
                    printf("[ACCESS] User policy granted: %s -> %s (process: %s)\n", 
                           up->user_name, filepath, process_name);
                    break;
                }
            }
        }
    }
    
    // Check process-specific policies
    for (int i = 0; i < policy->process_count; i++) {
        struct process_policy *pp = &policy->processes[i];
        
        if (strcmp(pp->process_name, process_name) == 0) {
            // Check if process must run as specific user
            if (pp->required_uid == 0 || pp->required_uid == uid) {
                // Check if requested access is allowed
                if ((pp->access_mask & requested_access) == requested_access) {
                    if (result == ACCESS_GRANTED_USER) {
                        result = ACCESS_GRANTED_BOTH;
                        printf("[ACCESS] Both user and process policies granted\n");
                    } else {
                        result = ACCESS_GRANTED_PROCESS;
                        printf("[ACCESS] Process policy granted: %s -> %s\n", 
                               process_name, filepath);
                    }
                    break;
                }
            }
        }
    }
    
    if (result == ACCESS_DENIED) {
        printf("[DENIED] Access denied: UID %d, process %s -> %s\n", 
               uid, process_name, filepath);
    }
    
    return result;
}

// List all guardpoints and their policies
void list_guardpoint_policies() {
    printf("\n=== USER-BOUND GUARDPOINT POLICIES ===\n\n");
    
    for (int i = 0; i < policy_count; i++) {
        struct user_bound_policy *policy = &guardpoint_policies[i];
        
        printf("Guardpoint: %s\n", policy->guardpoint_path);
        printf("Description: %s\n", policy->description);
        printf("Created: %s", ctime(&policy->created_time));
        
        // List user policies
        if (policy->user_count > 0) {
            printf("User Policies:\n");
            for (int j = 0; j < policy->user_count; j++) {
                struct user_policy *up = &policy->users[j];
                printf("  - %s (UID %d): %s%s%s%s\n",
                       up->user_name, up->uid,
                       (up->access_mask & ACCESS_READ) ? "READ " : "",
                       (up->access_mask & ACCESS_WRITE) ? "WRITE " : "",
                       (up->access_mask & ACCESS_EXECUTE) ? "EXECUTE " : "",
                       (up->access_mask & ACCESS_ADMIN) ? "ADMIN " : "");
                
                printf("    Allowed processes: ");
                for (int k = 0; k < up->process_count; k++) {
                    printf("%s%s", up->allowed_processes[k], 
                           (k < up->process_count - 1) ? ", " : "");
                }
                printf("\n");
            }
        }
        
        // List process policies
        if (policy->process_count > 0) {
            printf("Process Policies:\n");
            for (int j = 0; j < policy->process_count; j++) {
                struct process_policy *pp = &policy->processes[j];
                printf("  - %s: %s%s%s%s",
                       pp->process_name,
                       (pp->access_mask & ACCESS_READ) ? "READ " : "",
                       (pp->access_mask & ACCESS_WRITE) ? "WRITE " : "",
                       (pp->access_mask & ACCESS_EXECUTE) ? "EXECUTE " : "",
                       (pp->access_mask & ACCESS_ADMIN) ? "ADMIN " : "");
                
                if (pp->required_uid > 0) {
                    struct passwd *pwd = getpwuid(pp->required_uid);
                    printf(" (requires %s)", pwd ? pwd->pw_name : "unknown");
                }
                printf("\n");
            }
        }
        
        printf("\n");
    }
}

// Simulate access requests
void simulate_access_requests() {
    printf("\n=== SIMULATING ACCESS REQUESTS ===\n\n");
    
    // Test scenarios
    struct {
        char filepath[PATH_MAX];
        uint32_t uid;
        char process_name[256];
        uint32_t requested_access;
        char description[256];
    } test_cases[] = {
        {"/secure/financial/accounts.db", 1001, "mysql", ACCESS_READ | ACCESS_WRITE, 
         "Alice accessing database with mysql"},
        {"/secure/financial/accounts.db", 1002, "mysql", ACCESS_READ,
         "Bob accessing database with mysql (read-only)"},
        {"/secure/financial/accounts.db", 1002, "mysql", ACCESS_WRITE,
         "Bob trying to write to database (should fail)"},
        {"/secure/financial/reports.txt", 1001, "vim", ACCESS_READ | ACCESS_WRITE,
         "Alice editing report with vim"},
        {"/secure/financial/reports.txt", 1003, "vim", ACCESS_READ,
         "Charlie trying to access (not authorized)"},
        {"/secure/financial/backup.sql", 0, "backup-agent", ACCESS_READ,
         "Root running backup agent"},
        {"/secure/financial/backup.sql", 1001, "backup-agent", ACCESS_READ,
         "Alice trying to run backup agent (should fail)"},
    };
    
    int num_tests = sizeof(test_cases) / sizeof(test_cases[0]);
    
    for (int i = 0; i < num_tests; i++) {
        printf("Test %d: %s\n", i + 1, test_cases[i].description);
        
        enum access_result result = check_user_bound_access(
            test_cases[i].filepath,
            test_cases[i].uid,
            test_cases[i].process_name,
            test_cases[i].requested_access
        );
        
        printf("Result: ");
        switch (result) {
            case ACCESS_DENIED:
                printf("DENIED\n");
                break;
            case ACCESS_GRANTED_USER:
                printf("GRANTED (user policy)\n");
                break;
            case ACCESS_GRANTED_PROCESS:
                printf("GRANTED (process policy)\n");
                break;
            case ACCESS_GRANTED_BOTH:
                printf("GRANTED (both user and process policies)\n");
                break;
        }
        printf("\n");
    }
}

// Demo program
int main() {
    printf("=== USER-BOUND GUARDPOINT DEMONSTRATION ===\n\n");
    
    // Initialize system
    user_guardpoint_init();
    
    // Create guardpoints
    create_user_bound_guardpoint("/secure/financial/", "Financial records - high security");
    create_user_bound_guardpoint("/secure/source/", "Source code repository");
    
    printf("\n");
    
    // Add user policies
    printf("Adding user policies...\n");
    const char *alice_processes[] = {"mysql", "vim", "cat"};
    add_user_to_guardpoint("/secure/financial/", "alice", 
                          ACCESS_READ | ACCESS_WRITE, alice_processes, 3);
    
    const char *bob_processes[] = {"mysql", "less"};
    add_user_to_guardpoint("/secure/financial/", "bob",
                          ACCESS_READ, bob_processes, 2);
    
    printf("\n");
    
    // Add process policies
    printf("Adding process policies...\n");
    add_process_to_guardpoint("/secure/financial/", "mysql", 
                             ACCESS_READ | ACCESS_WRITE, 0);  // Any user
    add_process_to_guardpoint("/secure/financial/", "backup-agent",
                             ACCESS_READ, 0);  // Root only
    
    // List all policies
    list_guardpoint_policies();
    
    // Simulate access requests
    simulate_access_requests();
    
    printf("=== USER-BOUND GUARDPOINT DEMO COMPLETE ===\n");
    
    return 0;
}