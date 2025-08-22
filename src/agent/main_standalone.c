#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "file_monitor.skel.h"

// Simplified agent for standalone testing
static struct file_monitor_bpf *skel = NULL;
static volatile int running = 1;

// Signal handler
static void signal_handler(int sig) {
    printf("Received signal %d, shutting down...\n", sig);
    running = 0;
}

// Setup eBPF program
static int setup_ebpf_program(void) {
    struct rlimit rlim_new = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    
    if (setrlimit(RLIMIT_MEMLOCK, &rlim_new)) {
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
    if (file_monitor_bpf__load(skel)) {
        fprintf(stderr, "Failed to load BPF skeleton\n");
        file_monitor_bpf__destroy(skel);
        return -1;
    }
    
    // Attach BPF program
    if (file_monitor_bpf__attach(skel)) {
        fprintf(stderr, "Failed to attach BPF skeleton\n");
        file_monitor_bpf__destroy(skel);
        return -1;
    }
    
    printf("eBPF program loaded and attached successfully\n");
    return 0;
}

// Cleanup
static void cleanup(void) {
    if (skel) {
        file_monitor_bpf__destroy(skel);
    }
    printf("Cleanup completed\n");
}

int main(int argc, char **argv) {
    // Check if running as root
    if (geteuid() != 0) {
        printf("Warning: This program should be run as root for full functionality\n");
        printf("Some features may not work correctly.\n");
    }
    
    printf("Starting eBPF File Encryption Agent (standalone test mode)...\n");
    
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Setup eBPF program
    if (setup_ebpf_program() < 0) {
        fprintf(stderr, "Failed to setup eBPF program\n");
        return 1;
    }
    
    printf("Agent is running in test mode. Press Ctrl+C to stop.\n");
    printf("The agent is now monitoring file operations...\n");
    
    // Main loop
    while (running) {
        sleep(1);
    }
    
    printf("Shutting down...\n");
    cleanup();
    
    return 0;
}