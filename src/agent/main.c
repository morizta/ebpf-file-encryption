#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <pthread.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "file_monitor.skel.h"
#include "../include/file_encryption.h"
#include "../crypto/crypto_client.h"
#include "../policy/policy_engine.h"

// Global variables
static struct file_monitor_bpf *skel = NULL;
static volatile bool running = true;
static struct agent_config config;
static pthread_t event_thread;
static pthread_t policy_thread;

// Function prototypes
static int load_config(const char *config_file);
static int setup_eBPF_program(void);
static void cleanup(void);
static void signal_handler(int sig);
static void *event_handler_thread(void *arg);
static void *policy_updater_thread(void *arg);
static int handle_file_event(struct file_event *event);
static int authorize_process(struct file_event *event);
static int handle_file_open(struct file_event *event);
static int handle_file_read(struct file_event *event);
static int handle_file_write(struct file_event *event);

// Signal handler for graceful shutdown
static void signal_handler(int sig) {
    printf("Received signal %d, shutting down...\n", sig);
    running = false;
}

// Load configuration from JSON file
static int load_config(const char *config_file) {
    FILE *fp;
    char buffer[4096];
    json_object *root, *obj;
    
    fp = fopen(config_file, "r");
    if (!fp) {
        fprintf(stderr, "Failed to open config file: %s\n", config_file);
        return -1;
    }
    
    size_t bytes_read = fread(buffer, 1, sizeof(buffer) - 1, fp);
    fclose(fp);
    buffer[bytes_read] = '\0';
    
    root = json_tokener_parse(buffer);
    if (!root) {
        fprintf(stderr, "Failed to parse config JSON\n");
        return -1;
    }
    
    // Parse encryption server URL
    if (json_object_object_get_ex(root, "encryption_server_url", &obj)) {
        strncpy(config.encryption_server_url, json_object_get_string(obj), 
                sizeof(config.encryption_server_url) - 1);
    }
    
    // Parse policy file path
    if (json_object_object_get_ex(root, "policy_file", &obj)) {
        strncpy(config.policy_file, json_object_get_string(obj), 
                sizeof(config.policy_file) - 1);
    }
    
    // Parse log level
    if (json_object_object_get_ex(root, "log_level", &obj)) {
        config.log_level = json_object_get_int(obj);
    }
    
    // Parse max cached keys
    if (json_object_object_get_ex(root, "max_cached_keys", &obj)) {
        config.max_cached_keys = json_object_get_int(obj);
    }
    
    // Parse key cache timeout
    if (json_object_object_get_ex(root, "key_cache_timeout", &obj)) {
        config.key_cache_timeout = json_object_get_int(obj);
    }
    
    // Parse enforce policies flag
    if (json_object_object_get_ex(root, "enforce_policies", &obj)) {
        config.enforce_policies = json_object_get_boolean(obj);
    }
    
    json_object_put(root);
    
    printf("Configuration loaded:\n");
    printf("  Encryption Server: %s\n", config.encryption_server_url);
    printf("  Policy File: %s\n", config.policy_file);
    printf("  Log Level: %u\n", config.log_level);
    printf("  Enforce Policies: %s\n", config.enforce_policies ? "yes" : "no");
    
    return 0;
}

// Setup and load eBPF program
static int setup_eBPF_program(void) {
    int err;
    
    // Increase memory limit for eBPF
    struct rlimit rlim_new = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    
    err = setrlimit(RLIMIT_MEMLOCK, &rlim_new);
    if (err) {
        fprintf(stderr, "Failed to increase RLIMIT_MEMLOCK: %s\n", strerror(errno));
        return -1;
    }
    
    // Load and verify BPF application
    skel = file_monitor_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return -1;
    }
    
    // Load BPF program
    err = file_monitor_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load BPF skeleton: %d\n", err);
        file_monitor_bpf__destroy(skel);
        return -1;
    }
    
    // Attach BPF program
    err = file_monitor_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF skeleton: %d\n", err);
        file_monitor_bpf__destroy(skel);
        return -1;
    }
    
    printf("eBPF program loaded and attached successfully\n");
    return 0;
}

// Event handler thread - processes events from eBPF ring buffer
static void *event_handler_thread(void *arg) {
    struct ring_buffer *rb;
    int err;
    
    // Create ring buffer
    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), 
                         (ring_buffer_sample_fn)handle_file_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        return NULL;
    }
    
    printf("Event handler thread started\n");
    
    // Process events
    while (running) {
        err = ring_buffer__poll(rb, 100); // 100ms timeout
        if (err == -EINTR) {
            // Interrupted by signal
            break;
        }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }
    
    ring_buffer__free(rb);
    printf("Event handler thread stopped\n");
    return NULL;
}

// Policy updater thread - periodically updates policies and process authorization
static void *policy_updater_thread(void *arg) {
    printf("Policy updater thread started\n");
    
    while (running) {
        // Update policies from file
        if (update_policies(config.policy_file) < 0) {
            fprintf(stderr, "Failed to update policies\n");
        }
        
        // Update process authorization in eBPF maps
        if (update_process_authorization(skel) < 0) {
            fprintf(stderr, "Failed to update process authorization\n");
        }
        
        // Sleep for 5 seconds before next update
        sleep(5);
    }
    
    printf("Policy updater thread stopped\n");
    return NULL;
}

// Handle file events from eBPF
static int handle_file_event(struct file_event *event) {
    if (!event) return -1;
    
    if (config.log_level >= 2) {
        printf("Event: type=%d pid=%u comm=%s file=%s\n", 
               event->type, event->pid, event->comm, event->filename);
    }
    
    switch (event->type) {
        case EVENT_FILE_OPEN:
            return handle_file_open(event);
        case EVENT_FILE_READ:
            return handle_file_read(event);
        case EVENT_FILE_WRITE:
            return handle_file_write(event);
        case EVENT_PROCESS_EXEC:
            return authorize_process(event);
        default:
            if (config.log_level >= 1) {
                printf("Unknown event type: %d\n", event->type);
            }
            return -1;
    }
    
    return 0;
}

// Authorize process based on policies
static int authorize_process(struct file_event *event) {
    struct process_auth auth = {};
    int authorized;
    
    // Check if process should be authorized based on policies
    authorized = check_process_authorization(event->comm, event->pid, event->uid);
    
    // Update authorization in eBPF map
    auth.pid = event->pid;
    auth.uid = event->uid;
    strncpy(auth.comm, event->comm, sizeof(auth.comm) - 1);
    auth.authorized = authorized;
    auth.last_access = event->timestamp;
    
    int map_fd = bpf_map__fd(skel->maps.process_auth_map);
    if (bpf_map_update_elem(map_fd, &event->pid, &auth, BPF_ANY) < 0) {
        fprintf(stderr, "Failed to update process authorization for PID %u\n", event->pid);
        return -1;
    }
    
    if (config.log_level >= 1) {
        printf("Process authorization: pid=%u comm=%s authorized=%s\n", 
               event->pid, event->comm, authorized ? "yes" : "no");
    }
    
    return 0;
}

// Handle file open events
static int handle_file_open(struct file_event *event) {
    struct file_crypto_info crypto_info = {};
    
    // Check if file should be encrypted based on policies
    int should_encrypt = check_file_encryption_policy(event->filename, event->comm);
    
    if (should_encrypt) {
        // Register file for encryption
        crypto_info.inode = event->inode;
        strncpy(crypto_info.path, event->filename, sizeof(crypto_info.path) - 1);
        crypto_info.encrypted = 1;
        crypto_info.last_modified = event->timestamp;
        
        // Generate or retrieve key ID from encryption server
        if (get_encryption_key_id(event->filename, crypto_info.key_id) < 0) {
            fprintf(stderr, "Failed to get encryption key for file: %s\n", event->filename);
            return -1;
        }
        
        // Update file crypto info in eBPF map
        int map_fd = bpf_map__fd(skel->maps.file_crypto_map);
        if (bpf_map_update_elem(map_fd, &event->inode, &crypto_info, BPF_ANY) < 0) {
            fprintf(stderr, "Failed to update file crypto info for inode %lu\n", event->inode);
            return -1;
        }
        
        if (config.log_level >= 1) {
            printf("File registered for encryption: %s (inode=%lu)\n", 
                   event->filename, event->inode);
        }
    }
    
    return 0;
}

// Handle file read events
static int handle_file_read(struct file_event *event) {
    // For read operations on encrypted files, we need to decrypt the data
    // This would typically involve intercepting the read data and decrypting it
    // before returning to the application
    
    if (config.log_level >= 2) {
        printf("File read: pid=%u file=%s size=%u\n", 
               event->pid, event->filename, event->size);
    }
    
    // TODO: Implement transparent decryption logic
    // This would require intercepting the actual data flow
    
    return 0;
}

// Handle file write events
static int handle_file_write(struct file_event *event) {
    // For write operations on encrypted files, we need to encrypt the data
    // before it's written to disk
    
    if (config.log_level >= 2) {
        printf("File write: pid=%u file=%s size=%u\n", 
               event->pid, event->filename, event->size);
    }
    
    // TODO: Implement transparent encryption logic
    // This would require intercepting the actual data flow
    
    return 0;
}

// Cleanup resources
static void cleanup(void) {
    running = false;
    
    // Wait for threads to finish
    if (event_thread) {
        pthread_join(event_thread, NULL);
    }
    if (policy_thread) {
        pthread_join(policy_thread, NULL);
    }
    
    // Cleanup eBPF
    if (skel) {
        file_monitor_bpf__destroy(skel);
    }
    
    // Cleanup crypto client
    cleanup_crypto_client();
    
    // Cleanup policy engine
    cleanup_policy_engine();
    
    printf("Cleanup completed\n");
}

// Main function
int main(int argc, char **argv) {
    const char *config_file = "config/config.json";
    int err;
    
    // Parse command line arguments
    if (argc > 1) {
        if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
            printf("Usage: %s [config_file]\n", argv[0]);
            printf("Default config file: %s\n", config_file);
            return 0;
        }
        config_file = argv[1];
    }
    
    // Check if running as root
    if (geteuid() != 0) {
        fprintf(stderr, "This program must be run as root\n");
        return 1;
    }
    
    printf("Starting File Encryption Agent...\n");
    
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Load configuration
    if (load_config(config_file) < 0) {
        fprintf(stderr, "Failed to load configuration\n");
        return 1;
    }
    
    // Initialize crypto client
    if (init_crypto_client(config.encryption_server_url) < 0) {
        fprintf(stderr, "Failed to initialize crypto client\n");
        return 1;
    }
    
    // Initialize policy engine
    if (init_policy_engine(config.policy_file) < 0) {
        fprintf(stderr, "Failed to initialize policy engine\n");
        cleanup_crypto_client();
        return 1;
    }
    
    // Setup eBPF program
    if (setup_eBPF_program() < 0) {
        fprintf(stderr, "Failed to setup eBPF program\n");
        cleanup();
        return 1;
    }
    
    // Start event handler thread
    err = pthread_create(&event_thread, NULL, event_handler_thread, NULL);
    if (err) {
        fprintf(stderr, "Failed to create event handler thread: %s\n", strerror(err));
        cleanup();
        return 1;
    }
    
    // Start policy updater thread
    err = pthread_create(&policy_thread, NULL, policy_updater_thread, NULL);
    if (err) {
        fprintf(stderr, "Failed to create policy updater thread: %s\n", strerror(err));
        cleanup();
        return 1;
    }
    
    printf("File Encryption Agent is running. Press Ctrl+C to stop.\n");
    
    // Main loop - just wait for signals
    while (running) {
        sleep(1);
    }
    
    printf("Shutting down...\n");
    cleanup();
    
    return 0;
}#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <pthread.h>
#include <json-c/json.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "file_monitor.skel.h"
#include "../include/file_encryption.h"
#include "../crypto/crypto_client.h"
#include "../policy/policy_engine.h"

// Global variables
static struct file_monitor_bpf *skel = NULL;
static volatile bool running = true;
static struct agent_config config;
static pthread_t event_thread;
static pthread_t policy_thread;

// Function prototypes
static int load_config(const char *config_file);
static int setup_eBPF_program(void);
static void cleanup(void);
static void signal_handler(int sig);
static void *event_handler_thread(void *arg);
static void *policy_updater_thread(void *arg);
static int handle_file_event(struct file_event *event);
static int authorize_process(struct file_event *event);
static int handle_file_open(struct file_event *event);
static int handle_file_read(struct file_event *event);
static int handle_file_write(struct file_event *event);

// Signal handler for graceful shutdown
static void signal_handler(int sig) {
    printf("Received signal %d, shutting down...\n", sig);
    running = false;
}

// Load configuration from JSON file
static int load_config(const char *config_file) {
    FILE *fp;
    char buffer[4096];
    json_object *root, *obj;
    
    fp = fopen(config_file, "r");
    if (!fp) {
        fprintf(stderr, "Failed to open config file: %s\n", config_file);
        return -1;
    }
    
    size_t bytes_read = fread(buffer, 1, sizeof(buffer) - 1, fp);
    fclose(fp);
    buffer[bytes_read] = '\0';
    
    root = json_tokener_parse(buffer);
    if (!root) {
        fprintf(stderr, "Failed to parse config JSON\n");
        return -1;
    }
    
    // Parse encryption server URL
    if (json_object_object_get_ex(root, "encryption_server_url", &obj)) {
        strncpy(config.encryption_server_url, json_object_get_string(obj), 
                sizeof(config.encryption_server_url) - 1);
    }
    
    // Parse policy file path
    if (json_object_object_get_ex(root, "policy_file", &obj)) {
        strncpy(config.policy_file, json_object_get_string(obj), 
                sizeof(config.policy_file) - 1);
    }
    
    // Parse log level
    if (json_object_object_get_ex(root, "log_level", &obj)) {
        config.log_level = json_object_get_int(obj);
    }
    
    // Parse max cached keys
    if (json_object_object_get_ex(root, "max_cached_keys", &obj)) {
        config.max_cached_keys = json_object_get_int(obj);
    }
    
    // Parse key cache timeout
    if (json_object_object_get_ex(root, "key_cache_timeout", &obj)) {
        config.key_cache_timeout = json_object_get_int(obj);
    }
    
    // Parse enforce policies flag
    if (json_object_object_get_ex(root, "enforce_policies", &obj)) {
        config.enforce_policies = json_object_get_boolean(obj);
    }
    
    json_object_put(root);
    
    printf("Configuration loaded:\n");
    printf("  Encryption Server: %s\n", config.encryption_server_url);
    printf("  Policy File: %s\n", config.policy_file);
    printf("  Log Level: %u\n", config.log_level);
    printf("  Enforce Policies: %s\n", config.enforce_policies ? "yes" : "no");
    
    return 0;
}

// Setup and load eBPF program
static int setup_eBPF_program(void) {
    int err;
    
    // Increase memory limit for eBPF
    struct rlimit rlim_new = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    
    err = setrlimit(RLIMIT_MEMLOCK, &rlim_new);
    if (err) {
        fprintf(stderr, "Failed to increase RLIMIT_MEMLOCK: %s\n", strerror(errno));
        return -1;
    }
    
    // Load and verify BPF application
    skel = file_monitor_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return -1;
    }
    
    // Load BPF program
    err = file_monitor_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load BPF skeleton: %d\n", err);
        file_monitor_bpf__destroy(skel);
        return -1;
    }
    
    // Attach BPF program
    err = file_monitor_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF skeleton: %d\n", err);
        file_monitor_bpf__destroy(skel);
        return -1;
    }
    
    printf("eBPF program loaded and attached successfully\n");
    return 0;
}

// Event handler thread - processes events from eBPF ring buffer
static void *event_handler_thread(void *arg) {
    struct ring_buffer *rb;
    int err;
    
    // Create ring buffer
    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), 
                         (ring_buffer_sample_fn)handle_file_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        return NULL;
    }
    
    printf("Event handler thread started\n");
    
    // Process events
    while (running) {
        err = ring_buffer__poll(rb, 100); // 100ms timeout
        if (err == -EINTR) {
            // Interrupted by signal
            break;
        }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }
    
    ring_buffer__free(rb);
    printf("Event handler thread stopped\n");
    return NULL;
}

// Policy updater thread - periodically updates policies and process authorization
static void *policy_updater_thread(void *arg) {
    printf("Policy updater thread started\n");
    
    while (running) {
        // Update policies from file
        if (update_policies(config.policy_file) < 0) {
            fprintf(stderr, "Failed to update policies\n");
        }
        
        // Update process authorization in eBPF maps
        if (update_process_authorization(skel) < 0) {
            fprintf(stderr, "Failed to update process authorization\n");
        }
        
        // Sleep for 5 seconds before next update
        sleep(5);
    }
    
    printf("Policy updater thread stopped\n");
    return NULL;
}

// Handle file events from eBPF
static int handle_file_event(struct file_event *event) {
    if (!event) return -1;
    
    if (config.log_level >= 2) {
        printf("Event: type=%d pid=%u comm=%s file=%s\n", 
               event->type, event->pid, event->comm, event->filename);
    }
    
    switch (event->type) {
        case EVENT_FILE_OPEN:
            return handle_file_open(event);
        case EVENT_FILE_READ:
            return handle_file_read(event);
        case EVENT_FILE_WRITE:
            return handle_file_write(event);
        case EVENT_PROCESS_EXEC:
            return authorize_process(event);
        default:
            if (config.log_level >= 1) {
                printf("Unknown event type: %d\n", event->type);
            }
            return -1;
    }
    
    return 0;
}

// Authorize process based on policies
static int authorize_process(struct file_event *event) {
    struct process_auth auth = {};
    int authorized;
    
    // Check if process should be authorized based on policies
    authorized = check_process_authorization(event->comm, event->pid, event->uid);
    
    // Update authorization in eBPF map
    auth.pid = event->pid;
    auth.uid = event->uid;
    strncpy(auth.comm, event->comm, sizeof(auth.comm) - 1);
    auth.authorized = authorized;
    auth.last_access = event->timestamp;
    
    int map_fd = bpf_map__fd(skel->maps.process_auth_map);
    if (bpf_map_update_elem(map_fd, &event->pid, &auth, BPF_ANY) < 0) {
        fprintf(stderr, "Failed to update process authorization for PID %u\n", event->pid);
        return -1;
    }
    
    if (config.log_level >= 1) {
        printf("Process authorization: pid=%u comm=%s authorized=%s\n", 
               event->pid, event->comm, authorized ? "yes" : "no");
    }
    
    return 0;
}

// Handle file open events
static int handle_file_open(struct file_event *event) {
    struct file_crypto_info crypto_info = {};
    
    // Check if file should be encrypted based on policies
    int should_encrypt = check_file_encryption_policy(event->filename, event->comm);
    
    if (should_encrypt) {
        // Register file for encryption
        crypto_info.inode = event->inode;
        strncpy(crypto_info.path, event->filename, sizeof(crypto_info.path) - 1);
        crypto_info.encrypted = 1;
        crypto_info.last_modified = event->timestamp;
        
        // Generate or retrieve key ID from encryption server
        if (get_encryption_key_id(event->filename, crypto_info.key_id) < 0) {
            fprintf(stderr, "Failed to get encryption key for file: %s\n", event->filename);
            return -1;
        }
        
        // Update file crypto info in eBPF map
        int map_fd = bpf_map__fd(skel->maps.file_crypto_map);
        if (bpf_map_update_elem(map_fd, &event->inode, &crypto_info, BPF_ANY) < 0) {
            fprintf(stderr, "Failed to update file crypto info for inode %lu\n", event->inode);
            return -1;
        }
        
        if (config.log_level >= 1) {
            printf("File registered for encryption: %s (inode=%lu)\n", 
                   event->filename, event->inode);
        }
    }
    
    return 0;
}

// Handle file read events
static int handle_file_read(struct file_event *event) {
    // For read operations on encrypted files, we need to decrypt the data
    // This would typically involve intercepting the read data and decrypting it
    // before returning to the application
    
    if (config.log_level >= 2) {
        printf("File read: pid=%u file=%s size=%u\n", 
               event->pid, event->filename, event->size);
    }
    
    // TODO: Implement transparent decryption logic
    // This would require intercepting the actual data flow
    
    return 0;
}

// Handle file write events
static int handle_file_write(struct file_event *event) {
    // For write operations on encrypted files, we need to encrypt the data
    // before it's written to disk
    
    if (config.log_level >= 2) {
        printf("File write: pid=%u file=%s size=%u\n", 
               event->pid, event->filename, event->size);
    }
    
    // TODO: Implement transparent encryption logic
    // This would require intercepting the actual data flow
    
    return 0;
}

// Cleanup resources
static void cleanup(void) {
    running = false;
    
    // Wait for threads to finish
    if (event_thread) {
        pthread_join(event_thread, NULL);
    }
    if (policy_thread) {
        pthread_join(policy_thread, NULL);
    }
    
    // Cleanup eBPF
    if (skel) {
        file_monitor_bpf__destroy(skel);
    }
    
    // Cleanup crypto client
    cleanup_crypto_client();
    
    // Cleanup policy engine
    cleanup_policy_engine();
    
    printf("Cleanup completed\n");
}

// Main function
int main(int argc, char **argv) {
    const char *config_file = "config/config.json";
    int err;
    
    // Parse command line arguments
    if (argc > 1) {
        if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
            printf("Usage: %s [config_file]\n", argv[0]);
            printf("Default config file: %s\n", config_file);
            return 0;
        }
        config_file = argv[1];
    }
    
    // Check if running as root
    if (geteuid() != 0) {
        fprintf(stderr, "This program must be run as root\n");
        return 1;
    }
    
    printf("Starting File Encryption Agent...\n");
    
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Load configuration
    if (load_config(config_file) < 0) {
        fprintf(stderr, "Failed to load configuration\n");
        return 1;
    }
    
    // Initialize crypto client
    if (init_crypto_client(config.encryption_server_url) < 0) {
        fprintf(stderr, "Failed to initialize crypto client\n");
        return 1;
    }
    
    // Initialize policy engine
    if (init_policy_engine(config.policy_file) < 0) {
        fprintf(stderr, "Failed to initialize policy engine\n");
        cleanup_crypto_client();
        return 1;
    }
    
    // Setup eBPF program
    if (setup_eBPF_program() < 0) {
        fprintf(stderr, "Failed to setup eBPF program\n");
        cleanup();
        return 1;
    }
    
    // Start event handler thread
    err = pthread_create(&event_thread, NULL, event_handler_thread, NULL);
    if (err) {
        fprintf(stderr, "Failed to create event handler thread: %s\n", strerror(err));
        cleanup();
        return 1;
    }
    
    // Start policy updater thread
    err = pthread_create(&policy_thread, NULL, policy_updater_thread, NULL);
    if (err) {
        fprintf(stderr, "Failed to create policy updater thread: %s\n", strerror(err));
        cleanup();
        return 1;
    }
    
    printf("File Encryption Agent is running. Press Ctrl+C to stop.\n");
    
    // Main loop - just wait for signals
    while (running) {
        sleep(1);
    }
    
    printf("Shutting down...\n");
    cleanup();
    
    return 0;
}