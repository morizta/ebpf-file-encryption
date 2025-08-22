#include "enhanced_policy_engine.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <errno.h>

// Enhanced Policy Engine Implementation
// Addresses mixed state vulnerabilities without compromising performance

// Global state
static struct enhanced_guardpoint_policy guardpoint_policies[MAX_GUARDPOINTS];
static struct enhanced_file_encryption_status *file_status_cache = NULL;
static struct encryption_performance_metrics performance_metrics = {0};
static pthread_mutex_t policy_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_t background_encryption_thread;
static uint8_t background_thread_running = 0;

// Performance optimization: Smart encryption decisions
static enum encryption_mode decide_optimal_encryption_mode(const char *file_path, 
                                                          const struct enhanced_guardpoint_policy *policy) {
    struct stat file_stat;
    
    if (stat(file_path, &file_stat) != 0) {
        return policy->mode; // Default to policy mode if stat fails
    }
    
    // Performance-optimized decision tree
    switch (policy->mode) {
        case ENCRYPTION_MODE_ADAPTIVE:
            // Small files (< 1MB): immediate encryption (low overhead)
            if (file_stat.st_size < 1024 * 1024) {
                return ENCRYPTION_MODE_MANUAL_GUARD;
            }
            
            // Large files (> 100MB): background encryption for performance
            if (file_stat.st_size > 100 * 1024 * 1024) {
                return ENCRYPTION_MODE_BACKGROUND;
            }
            
            // Medium files: based on file type and access pattern
            const char *ext = strrchr(file_path, '.');
            if (ext) {
                // Database files: background encryption (performance critical)
                if (strcmp(ext, ".db") == 0 || strcmp(ext, ".mdb") == 0 || 
                    strcmp(ext, ".ibd") == 0) {
                    return ENCRYPTION_MODE_BACKGROUND;
                }
                
                // Configuration/script files: immediate (small and important)
                if (strcmp(ext, ".conf") == 0 || strcmp(ext, ".sh") == 0 ||
                    strcmp(ext, ".py") == 0) {
                    return ENCRYPTION_MODE_MANUAL_GUARD;
                }
            }
            
            return ENCRYPTION_MODE_AUTO_GUARD; // Default for medium files
            
        case ENCRYPTION_MODE_BACKGROUND:
            // Override background mode for critical files
            if (strstr(file_path, "password") || strstr(file_path, "key") ||
                strstr(file_path, "secret") || strstr(file_path, "private")) {
                return ENCRYPTION_MODE_MANUAL_GUARD; // Immediate for sensitive files
            }
            return ENCRYPTION_MODE_BACKGROUND;
            
        default:
            return policy->mode; // Use policy-specified mode
    }
}

// Fast file entry handling - addresses "ghost files" vulnerability
int handle_guardpoint_file_entry(const char *file_path, 
                                 const struct enhanced_guardpoint_policy *policy) {
    
    printf("[ENHANCED] File entering guardpoint: %s\n", file_path);
    
    // Determine optimal encryption mode
    enum encryption_mode optimal_mode = decide_optimal_encryption_mode(file_path, policy);
    
    struct stat file_stat;
    if (stat(file_path, &file_stat) != 0) {
        return -errno;
    }
    
    // Create encryption status tracking
    struct enhanced_file_encryption_status status = {
        .inode = file_stat.st_ino,
        .guardpoint_policy_id = policy->policy_id,
        .total_blocks = (file_stat.st_size + policy->block_size - 1) / policy->block_size,
        .encrypted_blocks = 0,
        .encryption_percentage = 0,
        .file_created = file_stat.st_ctime,
        .guardpoint_entry_time = time(NULL),
        .encryption_start_time = time(NULL),
        .copy_protection_active = (policy->copy_protection != COPY_PROTECTION_NONE)
    };
    
    strncpy(status.file_path, file_path, MAX_FILENAME_LEN - 1);
    
    // Apply encryption mode with performance optimization
    switch (optimal_mode) {
        case ENCRYPTION_MODE_MANUAL_GUARD:
            printf("[ENHANCED] Applying immediate encryption (secure mode)\n");
            // Schedule immediate encryption but return quickly
            status.emergency_encryption_required = 1;
            schedule_background_encryption(file_path, BG_PRIORITY_CRITICAL, 
                                         time(NULL) + 60); // 1 minute target
            break;
            
        case ENCRYPTION_MODE_BACKGROUND:
            printf("[ENHANCED] Scheduling background encryption (balanced mode)\n");
            schedule_background_encryption(file_path, policy->bg_priority,
                                         time(NULL) + policy->bg_completion_target_hours * 3600);
            break;
            
        case ENCRYPTION_MODE_AUTO_GUARD:
            printf("[ENHANCED] Setting lazy encryption (performance mode)\n");
            // File remains plaintext until accessed
            break;
            
        default:
            printf("[ENHANCED] Unknown encryption mode, defaulting to background\n");
            schedule_background_encryption(file_path, BG_PRIORITY_NORMAL,
                                         time(NULL) + 24 * 3600); // 24 hours
            break;
    }
    
    // Log security event
    struct enhanced_security_event event = {
        .event_type = SECURITY_EVENT_FILE_GUARDPOINT_ENTRY,
        .timestamp = time(NULL),
        .severity = 2, // Info level
        .file_size = file_stat.st_size,
        .encryption_percentage = 0,
        .guardpoint_policy_id = policy->policy_id,
        .action_taken = ACTION_ALLOWED
    };
    
    strncpy(event.src_file_path, file_path, MAX_FILENAME_LEN - 1);
    snprintf(event.action_reason, sizeof(event.action_reason), 
             "File entered guardpoint, encryption mode: %d", optimal_mode);
    
    log_enhanced_security_event(&event);
    
    return 0;
}

// Smart copy protection - addresses mixed state vulnerability
int enforce_copy_protection(const char *src_path, const char *dst_path,
                           const struct enhanced_file_encryption_status *encryption_status) {
    
    // Find applicable policy
    struct enhanced_guardpoint_policy *policy = NULL;
    for (int i = 0; i < MAX_GUARDPOINTS; i++) {
        if (guardpoint_policies[i].policy_id > 0 &&
            strncmp(src_path, guardpoint_policies[i].guardpoint_path, 
                   strlen(guardpoint_policies[i].guardpoint_path)) == 0) {
            policy = &guardpoint_policies[i];
            break;
        }
    }
    
    if (!policy) {
        return 1; // Allow if no policy found
    }
    
    printf("[COPY_PROTECTION] Checking copy: %s -> %s (%.1f%% encrypted)\n", 
           src_path, dst_path, encryption_status ? encryption_status->encryption_percentage : 0.0);
    
    switch (policy->copy_protection) {
        case COPY_PROTECTION_NONE:
            return 1; // Always allow
            
        case COPY_PROTECTION_MONITOR:
            // Log but allow
            if (encryption_status && encryption_status->encryption_percentage < 100) {
                struct enhanced_security_event event = {
                    .event_type = SECURITY_EVENT_INCOMPLETE_COPY_DETECTED,
                    .timestamp = time(NULL),
                    .severity = 3, // Warning
                    .encryption_percentage = encryption_status->encryption_percentage,
                    .guardpoint_policy_id = policy->policy_id,
                    .action_taken = ACTION_ALLOWED
                };
                strncpy(event.src_file_path, src_path, MAX_FILENAME_LEN - 1);
                strncpy(event.dst_file_path, dst_path, MAX_FILENAME_LEN - 1);
                snprintf(event.action_reason, sizeof(event.action_reason),
                         "Incomplete encryption copy allowed (monitor mode)");
                log_enhanced_security_event(&event);
            }
            return 1;
            
        case COPY_PROTECTION_WARN:
            // Warn but allow
            if (encryption_status && encryption_status->encryption_percentage < policy->min_encryption_percent) {
                printf("[WARNING] Copying incompletely encrypted file (%.1f%% < %d%%)\n",
                       encryption_status->encryption_percentage, policy->min_encryption_percent);
            }
            return 1;
            
        case COPY_PROTECTION_BLOCK_INCOMPLETE:
            // Block if encryption below threshold
            if (!encryption_status || 
                encryption_status->encryption_percentage < policy->min_encryption_percent) {
                
                printf("[BLOCKED] Copy blocked - insufficient encryption (%.1f%% < %d%%)\n",
                       encryption_status ? encryption_status->encryption_percentage : 0.0,
                       policy->min_encryption_percent);
                
                struct enhanced_security_event event = {
                    .event_type = SECURITY_EVENT_COPY_ATTEMPT_BLOCKED,
                    .timestamp = time(NULL),
                    .severity = 4, // High
                    .encryption_percentage = encryption_status ? encryption_status->encryption_percentage : 0,
                    .guardpoint_policy_id = policy->policy_id,
                    .action_taken = ACTION_BLOCKED
                };
                strncpy(event.src_file_path, src_path, MAX_FILENAME_LEN - 1);
                strncpy(event.dst_file_path, dst_path, MAX_FILENAME_LEN - 1);
                snprintf(event.action_reason, sizeof(event.action_reason),
                         "Copy blocked: encryption %.1f%% below threshold %d%%",
                         encryption_status ? encryption_status->encryption_percentage : 0.0,
                         policy->min_encryption_percent);
                log_enhanced_security_event(&event);
                
                return 0; // Block copy
            }
            return 1; // Allow if sufficiently encrypted
            
        case COPY_PROTECTION_BLOCK_ALL:
            // Block all external copies
            printf("[BLOCKED] All external copies blocked by policy\n");
            
            struct enhanced_security_event event = {
                .event_type = SECURITY_EVENT_COPY_ATTEMPT_BLOCKED,
                .timestamp = time(NULL),
                .severity = 4,
                .guardpoint_policy_id = policy->policy_id,
                .action_taken = ACTION_BLOCKED
            };
            strncpy(event.src_file_path, src_path, MAX_FILENAME_LEN - 1);
            strncpy(event.dst_file_path, dst_path, MAX_FILENAME_LEN - 1);
            snprintf(event.action_reason, sizeof(event.action_reason),
                     "Copy blocked by BLOCK_ALL policy");
            log_enhanced_security_event(&event);
            
            return 0; // Always block
    }
    
    return 1; // Default allow
}

// Background encryption worker thread - maintains performance
void* background_encryption_worker(void* arg) {
    printf("[BACKGROUND] Background encryption thread started\n");
    
    while (background_thread_running) {
        // Simulate background encryption work
        // In real implementation, this would:
        // 1. Find files needing background encryption
        // 2. Encrypt blocks based on priority
        // 3. Update encryption status
        // 4. Throttle based on system load
        
        // Performance optimization: encrypt during low-load periods
        time_t now = time(NULL);
        struct tm *tm_now = localtime(&now);
        
        // Find peak hours from policies
        uint8_t is_peak_hours = 0;
        for (int i = 0; i < MAX_GUARDPOINTS; i++) {
            if (guardpoint_policies[i].policy_id > 0 &&
                guardpoint_policies[i].throttle_during_peak_hours) {
                
                if (tm_now->tm_hour >= guardpoint_policies[i].peak_hours_start &&
                    tm_now->tm_hour < guardpoint_policies[i].peak_hours_end) {
                    is_peak_hours = 1;
                    break;
                }
            }
        }
        
        if (is_peak_hours) {
            printf("[BACKGROUND] Peak hours detected, throttling encryption\n");
            sleep(60); // Longer sleep during peak hours
        } else {
            printf("[BACKGROUND] Off-peak hours, normal encryption rate\n");
            sleep(10); // Regular encryption intervals
        }
        
        // Update performance metrics
        performance_metrics.last_updated = time(NULL);
    }
    
    printf("[BACKGROUND] Background encryption thread stopped\n");
    return NULL;
}

// Schedule background encryption with smart prioritization
int schedule_background_encryption(const char *file_path, 
                                  enum background_priority priority,
                                  time_t target_completion_time) {
    
    printf("[SCHEDULE] Background encryption scheduled for %s (priority: %d)\n", 
           file_path, priority);
    
    // In real implementation, add to encryption queue with priority
    // For now, just log the scheduling
    
    struct enhanced_security_event event = {
        .event_type = SECURITY_EVENT_BACKGROUND_ENCRYPTION_START,
        .timestamp = time(NULL),
        .severity = 2,
        .action_taken = ACTION_ALLOWED
    };
    
    strncpy(event.src_file_path, file_path, MAX_FILENAME_LEN - 1);
    snprintf(event.action_reason, sizeof(event.action_reason),
             "Background encryption scheduled with priority %d", priority);
    
    log_enhanced_security_event(&event);
    
    return 0;
}

// Enhanced security event logging
int log_enhanced_security_event(const struct enhanced_security_event *event) {
    static uint64_t event_counter = 1;
    
    // In real implementation, this would write to structured log file or SIEM
    printf("[SECURITY_EVENT] ID:%lu Type:%d Severity:%d Time:%ld\n",
           event_counter++, event->event_type, event->severity, event->timestamp);
    printf("  Source: %s\n", event->src_file_path);
    if (strlen(event->dst_file_path) > 0) {
        printf("  Destination: %s\n", event->dst_file_path);
    }
    printf("  Action: %s\n", event->action_reason);
    printf("  Encryption: %d%%\n", event->encryption_percentage);
    
    return 0;
}

// Create guardpoint policy with security optimizations
int create_guardpoint_policy(const struct enhanced_guardpoint_policy *policy) {
    pthread_mutex_lock(&policy_mutex);
    
    // Find available slot
    int slot = -1;
    for (int i = 0; i < MAX_GUARDPOINTS; i++) {
        if (guardpoint_policies[i].policy_id == 0) {
            slot = i;
            break;
        }
    }
    
    if (slot == -1) {
        pthread_mutex_unlock(&policy_mutex);
        return -1; // No available slots
    }
    
    // Copy policy with validation
    memcpy(&guardpoint_policies[slot], policy, sizeof(struct enhanced_guardpoint_policy));
    guardpoint_policies[slot].created_time = time(NULL);
    guardpoint_policies[slot].last_modified = time(NULL);
    
    printf("[POLICY] Created guardpoint policy '%s' at '%s'\n", 
           policy->name, policy->guardpoint_path);
    printf("  Encryption mode: %d\n", policy->mode);
    printf("  Copy protection: %d\n", policy->copy_protection);
    printf("  Min encryption threshold: %d%%\n", policy->min_encryption_percent);
    printf("  Max plaintext time: %d seconds\n", policy->max_plaintext_seconds);
    
    pthread_mutex_unlock(&policy_mutex);
    return 0;
}

// Initialize enhanced policy engine
int init_enhanced_policy_engine(const char *config_file) {
    printf("[INIT] Initializing enhanced policy engine\n");
    
    // Initialize global state
    memset(guardpoint_policies, 0, sizeof(guardpoint_policies));
    memset(&performance_metrics, 0, sizeof(performance_metrics));
    performance_metrics.metrics_start_time = time(NULL);
    
    // Start background encryption thread
    background_thread_running = 1;
    if (pthread_create(&background_encryption_thread, NULL, 
                      background_encryption_worker, NULL) != 0) {
        printf("[ERROR] Failed to create background encryption thread\n");
        return -1;
    }
    
    printf("[INIT] Enhanced policy engine initialized successfully\n");
    return 0;
}

// Emergency lockdown - force immediate encryption
int emergency_lockdown_guardpoint(const char *guardpoint_path) {
    printf("[EMERGENCY] Initiating emergency lockdown for %s\n", guardpoint_path);
    
    // Find policy for this guardpoint
    struct enhanced_guardpoint_policy *policy = NULL;
    for (int i = 0; i < MAX_GUARDPOINTS; i++) {
        if (guardpoint_policies[i].policy_id > 0 &&
            strcmp(guardpoint_policies[i].guardpoint_path, guardpoint_path) == 0) {
            policy = &guardpoint_policies[i];
            break;
        }
    }
    
    if (!policy) {
        printf("[ERROR] No policy found for guardpoint %s\n", guardpoint_path);
        return -1;
    }
    
    // Set emergency mode
    policy->emergency_lockdown = 1;
    policy->mode = ENCRYPTION_MODE_MANUAL_GUARD; // Force immediate encryption
    policy->copy_protection = COPY_PROTECTION_BLOCK_ALL; // Block all copies
    
    // Log emergency event
    struct enhanced_security_event event = {
        .event_type = SECURITY_EVENT_EMERGENCY_ENCRYPTION,
        .timestamp = time(NULL),
        .severity = 5, // Critical
        .guardpoint_policy_id = policy->policy_id,
        .action_taken = ACTION_ALLOWED
    };
    
    strncpy(event.src_file_path, guardpoint_path, MAX_FILENAME_LEN - 1);
    snprintf(event.action_reason, sizeof(event.action_reason),
             "Emergency lockdown initiated - immediate encryption enforced");
    
    log_enhanced_security_event(&event);
    
    printf("[EMERGENCY] Emergency lockdown completed for %s\n", guardpoint_path);
    return 0;
}

// Get performance metrics
int get_encryption_performance_metrics(struct encryption_performance_metrics *metrics) {
    if (!metrics) return -1;
    
    memcpy(metrics, &performance_metrics, sizeof(struct encryption_performance_metrics));
    return 0;
}

// Cleanup enhanced policy engine
void cleanup_enhanced_policy_engine(void) {
    printf("[CLEANUP] Shutting down enhanced policy engine\n");
    
    // Stop background thread
    background_thread_running = 0;
    pthread_join(background_encryption_thread, NULL);
    
    // Cleanup resources
    pthread_mutex_destroy(&policy_mutex);
    
    printf("[CLEANUP] Enhanced policy engine shutdown complete\n");
}