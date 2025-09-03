#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/poll.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

// Global state for eBPF program
static struct bpf_object *obj = NULL;
static struct bpf_link *ebpf_link = NULL;
static int event_map_fd = -1;
static int policy_map_fd = -1;

// File event structure (must match the Go struct and eBPF program)
struct file_event {
    uint64_t timestamp;
    uint32_t pid;
    uint32_t uid;
    uint32_t gid;
    uint32_t operation;
    uint64_t file_size;
    char filename[256];
    char process_name[64];
    char process_path[256];
};

// Load eBPF program from object file
int load_ebpf_program(const char* program_path) {
    // Set libbpf error callback to reduce noise
    libbpf_set_print(NULL);
    
    // Open and load the eBPF object file
    obj = bpf_object__open(program_path);
    if (!obj) {
        fprintf(stderr, "Failed to open eBPF object file: %s\n", program_path);
        return -1;
    }
    
    // Load the eBPF program into the kernel
    if (bpf_object__load(obj)) {
        fprintf(stderr, "Failed to load eBPF program\n");
        bpf_object__close(obj);
        obj = NULL;
        return -2;
    }
    
    // Find the main eBPF program
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "file_monitor");
    if (!prog) {
        fprintf(stderr, "Failed to find 'file_monitor' program in object\n");
        bpf_object__close(obj);
        obj = NULL;
        return -3;
    }
    
    // Attach the program (this depends on the program type)
    ebpf_link = bpf_program__attach(prog);
    if (!ebpf_link) {
        fprintf(stderr, "Failed to attach eBPF program\n");
        bpf_object__close(obj);
        obj = NULL;
        return -4;
    }
    
    // Get map file descriptors
    event_map_fd = bpf_object__find_map_fd_by_name(obj, "file_events");
    policy_map_fd = bpf_object__find_map_fd_by_name(obj, "policy_map");
    
    if (event_map_fd < 0 || policy_map_fd < 0) {
        fprintf(stderr, "Failed to find required maps\n");
        bpf_link__destroy(ebpf_link);
        bpf_object__close(obj);
        obj = NULL;
        ebpf_link = NULL;
        return -5;
    }
    
    printf("eBPF program loaded successfully\n");
    printf("Event map FD: %d, Policy map FD: %d\n", event_map_fd, policy_map_fd);
    
    return 0;
}

// Unload eBPF program
int unload_ebpf_program(void) {
    if (ebpf_link) {
        bpf_link__destroy(ebpf_link);
        ebpf_link = NULL;
    }
    
    if (obj) {
        bpf_object__close(obj);
        obj = NULL;
    }
    
    event_map_fd = -1;
    policy_map_fd = -1;
    
    printf("eBPF program unloaded\n");
    return 0;
}

// Poll for file events from eBPF ring buffer
int poll_file_events(struct file_event* events, int max_events, int timeout_ms) {
    if (event_map_fd < 0) {
        return -1; // Program not loaded
    }
    
    // Create ring buffer for efficient event reading
    struct ring_buffer *rb = ring_buffer__new(event_map_fd, NULL, NULL, NULL);
    if (!rb) {
        return -2;
    }
    
    // Poll for events with timeout
    int ret = ring_buffer__poll(rb, timeout_ms);
    
    // For now, simulate reading events since ring buffer implementation
    // would require more complex setup. In a real implementation, you'd
    // read events from the ring buffer here.
    
    // TODO: Implement actual ring buffer event reading
    // This is a placeholder that returns no events
    int num_events = 0;
    
    ring_buffer__free(rb);
    return num_events;
}

// Update policy map with new values
int update_policy_map(uint32_t key, uint32_t value) {
    if (policy_map_fd < 0) {
        return -1; // Program not loaded
    }
    
    // Update the eBPF map
    if (bpf_map_update_elem(policy_map_fd, &key, &value, BPF_ANY) != 0) {
        return -2;
    }
    
    return 0;
}

// Get map file descriptor by name
int get_map_fd(const char* map_name) {
    if (!obj) {
        return -1;
    }
    
    return bpf_object__find_map_fd_by_name(obj, map_name);
}

// Helper function to check if program is loaded
int is_program_loaded(void) {
    return (obj != NULL && ebpf_link != NULL) ? 1 : 0;
}