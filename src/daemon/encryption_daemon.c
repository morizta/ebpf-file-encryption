#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/reg.h>
#include <pthread.h>
#include "../include/file_encryption.h"
#include "../crypto/crypto_client.h"
#include "../crypto/transparent_encryption.h"

// Global variables
static volatile int running = 1;
static pthread_t event_thread;
static pthread_t worker_threads[4];
static pthread_mutex_t request_queue_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t request_queue_cond = PTHREAD_COND_INITIALIZER;

// Request queue for crypto operations
struct crypto_request_queue {
    struct crypto_request *requests[1024];
    int head;
    int tail;
    int count;
};

static struct crypto_request_queue request_queue = { .head = 0, .tail = 0, .count = 0 };

// Function prototypes
static void signal_handler(int sig);
static void *event_handler_thread(void *arg);
static void *worker_thread(void *arg);
static int handle_realtime_request(struct crypto_request *req);
static int ptrace_read_buffer(pid_t pid, unsigned long addr, void *buffer, size_t size);
static int ptrace_write_buffer(pid_t pid, unsigned long addr, const void *buffer, size_t size);
static int encrypt_buffer_for_process(pid_t pid, void *buffer, size_t size);
static int decrypt_buffer_for_process(pid_t pid, void *buffer, size_t size);
static int queue_crypto_request(struct crypto_request *req);
static struct crypto_request *dequeue_crypto_request(void);

// Signal handler for graceful shutdown
static void signal_handler(int sig) {
    printf("Received signal %d, shutting down encryption daemon...\n", sig);
    running = 0;
}

// Queue a crypto request
static int queue_crypto_request(struct crypto_request *req) {
    pthread_mutex_lock(&request_queue_mutex);
    
    if (request_queue.count >= 1024) {
        pthread_mutex_unlock(&request_queue_mutex);
        return -1; // Queue full
    }
    
    request_queue.requests[request_queue.tail] = req;
    request_queue.tail = (request_queue.tail + 1) % 1024;
    request_queue.count++;
    
    pthread_cond_signal(&request_queue_cond);
    pthread_mutex_unlock(&request_queue_mutex);
    
    return 0;
}

// Dequeue a crypto request
static struct crypto_request *dequeue_crypto_request(void) {
    struct crypto_request *req = NULL;
    
    pthread_mutex_lock(&request_queue_mutex);
    
    while (request_queue.count == 0 && running) {
        pthread_cond_wait(&request_queue_cond, &request_queue_mutex);
    }
    
    if (!running) {
        pthread_mutex_unlock(&request_queue_mutex);
        return NULL;
    }
    
    req = request_queue.requests[request_queue.head];
    request_queue.head = (request_queue.head + 1) % 1024;
    request_queue.count--;
    
    pthread_mutex_unlock(&request_queue_mutex);
    
    return req;
}

// Event handler thread - processes events from eBPF ring buffer
static void *event_handler_thread(void *arg) {
    printf("Encryption daemon event handler thread started\n");
    
    // In a real implementation, we would connect to the eBPF ring buffer
    // and process real-time encryption requests
    
    // For now, simulate some requests
    while (running) {
        // Simulate receiving requests from eBPF
        struct crypto_request *req = malloc(sizeof(struct crypto_request));
        if (req) {
            req->operation = rand() % 2; // 0=decrypt, 1=encrypt
            req->pid = getpid();
            req->offset = 0;
            req->size = 1024 + (rand() % 4096);
            queue_crypto_request(req);
        }
        
        sleep(2); // Simulate delay between events
    }
    
    printf("Encryption daemon event handler thread stopped\n");
    return NULL;
}

// Worker thread - processes real-time encryption requests
static void *worker_thread(void *arg) {
    printf("Encryption daemon worker thread started\n");
    
    // Process encryption requests
    while (running) {
        struct crypto_request *req = dequeue_crypto_request();
        if (req && running) {
            handle_realtime_request(req);
            free(req);
        }
    }
    
    printf("Encryption daemon worker thread stopped\n");
    return NULL;
}

// Handle real-time encryption request
static int handle_realtime_request(struct crypto_request *req) {
    if (!req) {
        return -1;
    }
    
    printf("Processing real-time %s request for PID %u, size %u\n", 
           req->operation == 1 ? "encryption" : "decryption",
           req->pid, req->size);
    
    // In a real implementation, we would:
    // 1. Attach to the process using ptrace
    // 2. Read the data from the process memory
    // 3. Encrypt/decrypt the data
    // 4. Write the encrypted/decrypted data back to process memory
    // 5. Detach from the process
    
    // For demonstration, just simulate the work
    sleep(1);
    
    printf("Completed real-time %s request for PID %u\n",
           req->operation == 1 ? "encryption" : "decryption",
           req->pid);
    
    return 0;
}

// Read buffer from process memory using ptrace
static int ptrace_read_buffer(pid_t pid, unsigned long addr, void *buffer, size_t size) {
    size_t i;
    long word;
    long *buf = (long *)buffer;
    
    // Attach to process
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == -1) {
        perror("ptrace attach");
        return -1;
    }
    
    // Wait for attach to complete
    waitpid(pid, NULL, 0);
    
    // Read data word by word
    for (i = 0; i < size; i += sizeof(long)) {
        word = ptrace(PTRACE_PEEKDATA, pid, addr + i, NULL);
        if (word == -1 && errno) {
            perror("ptrace peekdata");
            ptrace(PTRACE_DETACH, pid, NULL, NULL);
            return -1;
        }
        buf[i / sizeof(long)] = word;
    }
    
    // Detach from process
    if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == -1) {
        perror("ptrace detach");
        return -1;
    }
    
    return 0;
}

// Write buffer to process memory using ptrace
static int ptrace_write_buffer(pid_t pid, unsigned long addr, const void *buffer, size_t size) {
    size_t i;
    const long *buf = (const long *)buffer;
    
    // Attach to process
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == -1) {
        perror("ptrace attach");
        return -1;
    }
    
    // Wait for attach to complete
    waitpid(pid, NULL, 0);
    
    // Write data word by word
    for (i = 0; i < size; i += sizeof(long)) {
        if (ptrace(PTRACE_POKEDATA, pid, addr + i, buf[i / sizeof(long)]) == -1) {
            perror("ptrace pokedata");
            ptrace(PTRACE_DETACH, pid, NULL, NULL);
            return -1;
        }
    }
    
    // Detach from process
    if (ptrace(PTRACE_DETACH, pid, NULL, NULL) == -1) {
        perror("ptrace detach");
        return -1;
    }
    
    return 0;
}

// Encrypt buffer for process
static int encrypt_buffer_for_process(pid_t pid, void *buffer, size_t size) {
    // In a real implementation, we would:
    // 1. Get the encryption key for this process/file
    // 2. Encrypt the buffer using the transparent encryption functions
    // 3. Return the encrypted data
    
    printf("Encrypting %zu bytes for process %d\n", size, pid);
    
    // For now, just return success
    return 0;
}

// Decrypt buffer for process
static int decrypt_buffer_for_process(pid_t pid, void *buffer, size_t size) {
    // In a real implementation, we would:
    // 1. Get the decryption key for this process/file
    // 2. Decrypt the buffer using the transparent encryption functions
    // 3. Return the decrypted data
    
    printf("Decrypting %zu bytes for process %d\n", size, pid);
    
    // For now, just return success
    return 0;
}

// Initialize encryption daemon
int init_encryption_daemon(void) {
    int i, err;
    
    printf("Initializing encryption daemon...\n");
    
    // Initialize crypto client
    if (init_crypto_client("standalone://localhost") < 0) {
        fprintf(stderr, "Failed to initialize crypto client\n");
        return -1;
    }
    
    // Initialize transparent encryption
    if (init_transparent_encryption() < 0) {
        fprintf(stderr, "Failed to initialize transparent encryption\n");
        cleanup_crypto_client();
        return -1;
    }
    
    // Set up signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Start event handler thread
    err = pthread_create(&event_thread, NULL, event_handler_thread, NULL);
    if (err) {
        fprintf(stderr, "Failed to create event handler thread: %s\n", strerror(err));
        cleanup_crypto_client();
        cleanup_transparent_encryption();
        return -1;
    }
    
    // Start worker threads
    for (i = 0; i < 4; i++) {
        err = pthread_create(&worker_threads[i], NULL, worker_thread, NULL);
        if (err) {
            fprintf(stderr, "Failed to create worker thread %d: %s\n", i, strerror(err));
            running = 0;
            // Wait for already created threads to finish
            for (int j = 0; j < i; j++) {
                pthread_join(worker_threads[j], NULL);
            }
            pthread_join(event_thread, NULL);
            cleanup_crypto_client();
            cleanup_transparent_encryption();
            return -1;
        }
    }
    
    printf("Encryption daemon initialized successfully\n");
    return 0;
}

// Cleanup encryption daemon
void cleanup_encryption_daemon(void) {
    int i;
    
    printf("Shutting down encryption daemon...\n");
    
    // Stop threads
    running = 0;
    pthread_cond_broadcast(&request_queue_cond);
    
    // Wait for event handler thread to finish
    if (event_thread) {
        pthread_join(event_thread, NULL);
    }
    
    // Wait for worker threads to finish
    for (i = 0; i < 4; i++) {
        if (worker_threads[i]) {
            pthread_join(worker_threads[i], NULL);
        }
    }
    
    // Cleanup transparent encryption
    cleanup_transparent_encryption();
    
    // Cleanup crypto client
    cleanup_crypto_client();
    
    printf("Encryption daemon shutdown complete\n");
}

// Main function for encryption daemon
int main(int argc, char **argv) {
    // Check if running as root
    if (geteuid() != 0) {
        fprintf(stderr, "This program must be run as root\n");
        return 1;
    }
    
    printf("Starting File Encryption Daemon...\n");
    
    // Initialize encryption daemon
    if (init_encryption_daemon() < 0) {
        fprintf(stderr, "Failed to initialize encryption daemon\n");
        return 1;
    }
    
    printf("File Encryption Daemon is running. Press Ctrl+C to stop.\n");
    
    // Main loop
    while (running) {
        sleep(1);
    }
    
    // Cleanup
    cleanup_encryption_daemon();
    
    return 0;
}