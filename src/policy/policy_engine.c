#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <fnmatch.h>
#include <pthread.h>
#include <json-c/json.h>
#include <bpf/bpf.h>
#include "policy_engine.h"
#include "../agent/file_monitor.skel.h"

// Maximum number of policy rules
#define MAX_POLICY_RULES 1024

// Global state
static struct policy_rule policy_rules[MAX_POLICY_RULES];
static uint32_t num_rules = 0;
static pthread_mutex_t policy_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct policy_stats stats = {0};
static uint32_t next_rule_id = 1;
static uint32_t next_event_id = 1;

// Audit log file
static FILE *audit_log = NULL;
static pthread_mutex_t audit_mutex = PTHREAD_MUTEX_INITIALIZER;

// Policy cache for performance
#define POLICY_CACHE_SIZE 256
struct policy_cache_entry {
    char key[512];                          // Cache key (path + process)
    uint32_t rule_id;                       // Matching rule ID
    uint32_t action;                        // Policy action
    time_t timestamp;                       // Cache timestamp
    uint8_t valid;                          // Cache validity
};

static struct policy_cache_entry policy_cache[POLICY_CACHE_SIZE];
static pthread_mutex_t cache_mutex = PTHREAD_MUTEX_INITIALIZER;

// Helper function to generate cache key
static void generate_cache_key(const char *path, const char *process, char *key, size_t key_size) {
    snprintf(key, key_size, "%s|%s", path ? path : "", process ? process : "");
}

// Helper function to get cache entry
static struct policy_cache_entry *get_cache_entry(const char *key) {
    uint32_t hash = 0;
    
    // Simple hash function
    for (const char *p = key; *p; p++) {
        hash = hash * 31 + *p;
    }
    
    return &policy_cache[hash % POLICY_CACHE_SIZE];
}

// Initialize policy engine
int init_policy_engine(const char *policy_file) {
    // Initialize statistics
    stats.start_time = time(NULL);
    stats.last_update = stats.start_time;
    
    // Initialize policy cache
    pthread_mutex_lock(&cache_mutex);
    memset(policy_cache, 0, sizeof(policy_cache));
    pthread_mutex_unlock(&cache_mutex);
    
    // Open audit log
    pthread_mutex_lock(&audit_mutex);
    audit_log = fopen("/var/log/file-encryption-audit.log", "a");
    if (!audit_log) {
        fprintf(stderr, "Warning: Failed to open audit log file\n");
    }
    pthread_mutex_unlock(&audit_mutex);
    
    // Load initial policies
    if (policy_file && load_policies(policy_file) < 0) {
        fprintf(stderr, "Failed to load initial policies\n");
        return -1;
    }
    
    printf("Policy engine initialized with %u rules\n", num_rules);
    return 0;
}

// Cleanup policy engine
void cleanup_policy_engine(void) {
    pthread_mutex_lock(&policy_mutex);
    num_rules = 0;
    memset(policy_rules, 0, sizeof(policy_rules));
    pthread_mutex_unlock(&policy_mutex);
    
    pthread_mutex_lock(&cache_mutex);
    memset(policy_cache, 0, sizeof(policy_cache));
    pthread_mutex_unlock(&cache_mutex);
    
    pthread_mutex_lock(&audit_mutex);
    if (audit_log) {
        fclose(audit_log);
        audit_log = NULL;
    }
    pthread_mutex_unlock(&audit_mutex);
    
    printf("Policy engine cleaned up\n");
}

// Load policies from JSON file
int load_policies(const char *policy_file) {
    FILE *fp;
    char buffer[16384];
    json_object *root, *rules_array, *rule_obj, *obj;
    size_t bytes_read;
    int array_len;
    
    fp = fopen(policy_file, "r");
    if (!fp) {
        fprintf(stderr, "Failed to open policy file: %s\n", policy_file);
        return -1;
    }
    
    bytes_read = fread(buffer, 1, sizeof(buffer) - 1, fp);
    fclose(fp);
    buffer[bytes_read] = '\0';
    
    root = json_tokener_parse(buffer);
    if (!root) {
        fprintf(stderr, "Failed to parse policy JSON\n");
        return -1;
    }
    
    // Get rules array
    if (!json_object_object_get_ex(root, "rules", &rules_array)) {
        fprintf(stderr, "No 'rules' array found in policy file\n");
        json_object_put(root);
        return -1;
    }
    
    array_len = json_object_array_length(rules_array);
    
    pthread_mutex_lock(&policy_mutex);
    
    // Clear existing rules
    num_rules = 0;
    memset(policy_rules, 0, sizeof(policy_rules));
    
    // Load each rule
    for (int i = 0; i < array_len && num_rules < MAX_POLICY_RULES; i++) {
        rule_obj = json_object_array_get_idx(rules_array, i);
        if (!rule_obj) continue;
        
        struct policy_rule *rule = &policy_rules[num_rules];
        
        // Parse rule ID
        if (json_object_object_get_ex(rule_obj, "id", &obj)) {
            rule->id = json_object_get_int(obj);
        } else {
            rule->id = next_rule_id++;
        }
        
        // Parse rule type
        if (json_object_object_get_ex(rule_obj, "type", &obj)) {
            const char *type_str = json_object_get_string(obj);
            if (strcmp(type_str, "file_encryption") == 0) {
                rule->type = POLICY_TYPE_FILE_ENCRYPTION;
            } else if (strcmp(type_str, "process_auth") == 0) {
                rule->type = POLICY_TYPE_PROCESS_AUTH;
            } else if (strcmp(type_str, "access_control") == 0) {
                rule->type = POLICY_TYPE_ACCESS_CONTROL;
            } else if (strcmp(type_str, "audit") == 0) {
                rule->type = POLICY_TYPE_AUDIT;
            }
        }
        
        // Parse action
        if (json_object_object_get_ex(rule_obj, "action", &obj)) {
            const char *action_str = json_object_get_string(obj);
            if (strcmp(action_str, "allow") == 0) {
                rule->action = POLICY_ACTION_ALLOW;
            } else if (strcmp(action_str, "deny") == 0) {
                rule->action = POLICY_ACTION_DENY;
            } else if (strcmp(action_str, "encrypt") == 0) {
                rule->action = POLICY_ACTION_ENCRYPT;
            } else if (strcmp(action_str, "audit") == 0) {
                rule->action = POLICY_ACTION_AUDIT;
            }
        }
        
        // Parse priority
        if (json_object_object_get_ex(rule_obj, "priority", &obj)) {
            rule->priority = json_object_get_int(obj);
        }
        
        // Parse enabled flag
        if (json_object_object_get_ex(rule_obj, "enabled", &obj)) {
            rule->enabled = json_object_get_boolean(obj);
        } else {
            rule->enabled = 1; // Default to enabled
        }
        
        // Parse path pattern
        if (json_object_object_get_ex(rule_obj, "path_pattern", &obj)) {
            strncpy(rule->path_pattern, json_object_get_string(obj), sizeof(rule->path_pattern) - 1);
        }
        
        // Parse process pattern
        if (json_object_object_get_ex(rule_obj, "process_pattern", &obj)) {
            strncpy(rule->process_pattern, json_object_get_string(obj), sizeof(rule->process_pattern) - 1);
        }
        
        // Parse user pattern
        if (json_object_object_get_ex(rule_obj, "user_pattern", &obj)) {
            strncpy(rule->user_pattern, json_object_get_string(obj), sizeof(rule->user_pattern) - 1);
        }
        
        // Parse encryption algorithm
        if (json_object_object_get_ex(rule_obj, "encryption_algorithm", &obj)) {
            rule->encryption_algorithm = json_object_get_int(obj);
        }
        
        // Parse description
        if (json_object_object_get_ex(rule_obj, "description", &obj)) {
            strncpy(rule->description, json_object_get_string(obj), sizeof(rule->description) - 1);
        }
        
        rule->created_time = time(NULL);
        rule->modified_time = rule->created_time;
        
        num_rules++;
    }
    
    pthread_mutex_unlock(&policy_mutex);
    
    json_object_put(root);
    
    printf("Loaded %u policy rules from %s\n", num_rules, policy_file);
    return 0;
}

// Update policies (reload from file)
int update_policies(const char *policy_file) {
    // Clear cache when updating policies
    pthread_mutex_lock(&cache_mutex);
    memset(policy_cache, 0, sizeof(policy_cache));
    pthread_mutex_unlock(&cache_mutex);
    
    return load_policies(policy_file);
}

// Match path pattern using glob-style matching
int match_path_pattern(const char *pattern, const char *path) {
    if (!pattern || !path) return 0;
    if (strlen(pattern) == 0) return 1; // Empty pattern matches all
    
    return fnmatch(pattern, path, FNM_PATHNAME) == 0;
}

// Match process pattern
int match_process_pattern(const char *pattern, const char *process_name) {
    if (!pattern || !process_name) return 0;
    if (strlen(pattern) == 0) return 1; // Empty pattern matches all
    
    return fnmatch(pattern, process_name, 0) == 0;
}

// Check time conditions
int check_time_conditions(const struct policy_rule *rule) {
    time_t now = time(NULL);
    struct tm *tm_now = localtime(&now);
    
    // Check time range
    if (rule->start_time > 0 && now < rule->start_time) return 0;
    if (rule->end_time > 0 && now > rule->end_time) return 0;
    
    // Check day of week
    if (rule->days_of_week > 0) {
        uint8_t today_bit = 1 << tm_now->tm_wday;
        if (!(rule->days_of_week & today_bit)) return 0;
    }
    
    // Check hour range
    if (rule->start_hour < 24 && rule->end_hour < 24) {
        uint32_t current_hour = tm_now->tm_hour;
        if (rule->start_hour <= rule->end_hour) {
            if (current_hour < rule->start_hour || current_hour > rule->end_hour) return 0;
        } else {
            // Spans midnight
            if (current_hour < rule->start_hour && current_hour > rule->end_hour) return 0;
        }
    }
    
    return 1;
}

// Find matching policy rule
static struct policy_rule *find_matching_rule(uint32_t type, const char *path, const char *process_name, uint32_t uid) {
    struct policy_rule *best_match = NULL;
    uint32_t best_priority = 0;
    
    pthread_mutex_lock(&policy_mutex);
    
    for (uint32_t i = 0; i < num_rules; i++) {
        struct policy_rule *rule = &policy_rules[i];
        
        // Skip disabled rules
        if (!rule->enabled) continue;
        
        // Check rule type
        if (rule->type != type) continue;
        
        // Check priority (only consider higher priority rules)
        if (best_match && rule->priority <= best_priority) continue;
        
        // Check path pattern
        if (path && !match_path_pattern(rule->path_pattern, path)) continue;
        
        // Check process pattern
        if (process_name && !match_process_pattern(rule->process_pattern, process_name)) continue;
        
        // Check time conditions
        if (!check_time_conditions(rule)) continue;
        
        // This rule matches
        best_match = rule;
        best_priority = rule->priority;
    }
    
    pthread_mutex_unlock(&policy_mutex);
    
    return best_match;
}

// Check process authorization
int check_process_authorization(const char *process_name, uint32_t pid, uint32_t uid) {
    char cache_key[512];
    struct policy_cache_entry *cache_entry;
    struct policy_rule *rule;
    time_t now = time(NULL);
    
    stats.total_events++;
    
    // Generate cache key
    generate_cache_key("", process_name, cache_key, sizeof(cache_key));
    
    // Check cache first
    pthread_mutex_lock(&cache_mutex);
    cache_entry = get_cache_entry(cache_key);
    if (cache_entry->valid && strcmp(cache_entry->key, cache_key) == 0) {
        // Cache hit - check if still valid (cache for 60 seconds)
        if (now - cache_entry->timestamp < 60) {
            stats.cache_hits++;
            pthread_mutex_unlock(&cache_mutex);
            
            if (cache_entry->action == POLICY_ACTION_ALLOW) {
                stats.allowed_events++;
                return 1;
            } else {
                stats.denied_events++;
                return 0;
            }
        }
    }
    pthread_mutex_unlock(&cache_mutex);
    
    stats.cache_misses++;
    
    // Find matching authorization rule
    rule = find_matching_rule(POLICY_TYPE_PROCESS_AUTH, NULL, process_name, uid);
    
    int authorized = 0;
    uint32_t action = POLICY_ACTION_DENY;
    uint32_t rule_id = 0;
    
    if (rule) {
        rule_id = rule->id;
        action = rule->action;
        authorized = (action == POLICY_ACTION_ALLOW) ? 1 : 0;
        stats.rule_matches++;
    } else {
        // Default policy: deny unknown processes
        authorized = 0;
    }
    
    // Update cache
    pthread_mutex_lock(&cache_mutex);
    cache_entry = get_cache_entry(cache_key);
    strncpy(cache_entry->key, cache_key, sizeof(cache_entry->key) - 1);
    cache_entry->rule_id = rule_id;
    cache_entry->action = action;
    cache_entry->timestamp = now;
    cache_entry->valid = 1;
    pthread_mutex_unlock(&cache_mutex);
    
    // Generate audit event
    generate_audit_event(EVENT_PROCESS_EXEC, pid, uid, 0, process_name, "",
                        action, authorized ? SUCCESS : ERROR_PERMISSION_DENIED,
                        rule_id, "Process authorization check");
    
    if (authorized) {
        stats.allowed_events++;
    } else {
        stats.denied_events++;
    }
    
    return authorized;
}

// Check file encryption policy
int check_file_encryption_policy(const char *file_path, const char *process_name) {
    char cache_key[512];
    struct policy_cache_entry *cache_entry;
    struct policy_rule *rule;
    time_t now = time(NULL);
    
    stats.total_events++;
    
    // Generate cache key
    generate_cache_key(file_path, process_name, cache_key, sizeof(cache_key));
    
    // Check cache first
    pthread_mutex_lock(&cache_mutex);
    cache_entry = get_cache_entry(cache_key);
    if (cache_entry->valid && strcmp(cache_entry->key, cache_key) == 0) {
        // Cache hit - check if still valid (cache for 300 seconds)
        if (now - cache_entry->timestamp < 300) {
            stats.cache_hits++;
            pthread_mutex_unlock(&cache_mutex);
            
            return (cache_entry->action == POLICY_ACTION_ENCRYPT) ? 1 : 0;
        }
    }
    pthread_mutex_unlock(&cache_mutex);
    
    stats.cache_misses++;
    
    // Find matching encryption rule
    rule = find_matching_rule(POLICY_TYPE_FILE_ENCRYPTION, file_path, process_name, 0);
    
    int should_encrypt = 0;
    uint32_t action = POLICY_ACTION_ALLOW;
    uint32_t rule_id = 0;
    
    if (rule) {
        rule_id = rule->id;
        action = rule->action;
        should_encrypt = (action == POLICY_ACTION_ENCRYPT) ? 1 : 0;
        stats.rule_matches++;
        
        if (should_encrypt) {
            stats.encrypted_files++;
        }
    }
    
    // Update cache
    pthread_mutex_lock(&cache_mutex);
    cache_entry = get_cache_entry(cache_key);
    strncpy(cache_entry->key, cache_key, sizeof(cache_entry->key) - 1);
    cache_entry->rule_id = rule_id;
    cache_entry->action = action;
    cache_entry->timestamp = now;
    cache_entry->valid = 1;
    pthread_mutex_unlock(&cache_mutex);
    
    // Generate audit event if encryption is required
    if (should_encrypt) {
        generate_audit_event(EVENT_FILE_OPEN, 0, 0, 0, process_name, file_path,
                            POLICY_ACTION_ENCRYPT, SUCCESS, rule_id, "File marked for encryption");
    }
    
    return should_encrypt;
}

// Update process authorization in eBPF maps
int update_process_authorization(void *skel_ptr) {
    struct file_monitor_bpf *skel = (struct file_monitor_bpf *)skel_ptr;
    
    if (!skel) return -1;
    
    // This function would iterate through all processes and update their
    // authorization status in the eBPF map. For now, we'll just return success
    // as the actual implementation would require process enumeration.
    
    return 0;
}

// Generate audit event
int generate_audit_event(uint32_t event_type, uint32_t pid, uint32_t uid, uint32_t gid,
                        const char *comm, const char *path, uint32_t action, uint32_t result,
                        uint32_t rule_id, const char *details) {
    pthread_mutex_lock(&audit_mutex);
    
    if (audit_log) {
        time_t now = time(NULL);
        struct tm *tm_now = localtime(&now);
        char timestamp[64];
        
        strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_now);
        
        fprintf(audit_log, "[%s] EVENT_ID=%u TYPE=%u PID=%u UID=%u GID=%u COMM=%s PATH=%s ACTION=%u RESULT=%u RULE_ID=%u DETAILS=\"%s\"\n",
                timestamp, next_event_id++, event_type, pid, uid, gid,
                comm ? comm : "", path ? path : "", action, result, rule_id,
                details ? details : "");
        
        fflush(audit_log);
    }
    
    pthread_mutex_unlock(&audit_mutex);
    
    stats.audit_events++;
    return 0;
}

// Get policy statistics
int get_policy_stats(struct policy_stats *stats_out) {
    if (!stats_out) return -1;
    
    stats.last_update = time(NULL);
    memcpy(stats_out, &stats, sizeof(struct policy_stats));
    
    return 0;
}

// Reset policy statistics
int reset_policy_stats(void) {
    memset(&stats, 0, sizeof(struct policy_stats));
    stats.start_time = time(NULL);
    stats.last_update = stats.start_time;
    
    return 0;
}

// Add policy rule
int add_policy_rule(const struct policy_rule *rule) {
    if (!rule || num_rules >= MAX_POLICY_RULES) {
        return -1;
    }
    
    pthread_mutex_lock(&policy_mutex);
    
    memcpy(&policy_rules[num_rules], rule, sizeof(struct policy_rule));
    policy_rules[num_rules].id = next_rule_id++;
    policy_rules[num_rules].created_time = time(NULL);
    policy_rules[num_rules].modified_time = policy_rules[num_rules].created_time;
    
    num_rules++;
    
    pthread_mutex_unlock(&policy_mutex);
    
    // Clear cache when adding rules
    pthread_mutex_lock(&cache_mutex);
    memset(policy_cache, 0, sizeof(policy_cache));
    pthread_mutex_unlock(&cache_mutex);
    
    return 0;
}