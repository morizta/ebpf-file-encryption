# Key Management and Security in Transparent Encryption

## Your Question: Key Storage and Security

> "I assume, we need to keep the encryption/decryption in memory or somewhere within the local machine not in the CM in the case of Thales right? how do we secure this key?"

**EXCELLENT Question!** This is the critical security challenge in transparent encryption.

## Key Management Architecture

### 1. **Multi-Tier Key Architecture (Like Thales CTE)**

```
┌─────────────────────────────────────────────────────────┐
│                   KEY HIERARCHY                         │
├─────────────────────────────────────────────────────────┤
│ Level 1: Master Keys (HSM/Key Manager)                 │
│ ├─ Stored in Hardware Security Module (HSM)            │
│ ├─ Or centralized key management server                │
│ ├─ Never leave secure environment                      │
│ └─ Used to encrypt Data Encryption Keys                │
├─────────────────────────────────────────────────────────┤
│ Level 2: Key Encryption Keys (KEK)                     │
│ ├─ Derived from Master Keys                            │
│ ├─ Used to encrypt Data Encryption Keys                │
│ ├─ Can be cached locally (encrypted form)              │
│ └─ Rotated regularly                                   │
├─────────────────────────────────────────────────────────┤
│ Level 3: Data Encryption Keys (DEK)                    │
│ ├─ Used for actual file encryption                     │
│ ├─ Cached in memory on local machine                   │
│ ├─ Encrypted with KEK when stored                      │
│ └─ Short-lived (rotated frequently)                    │
└─────────────────────────────────────────────────────────┘
```

### 2. **Local Key Caching Security**

```c
// Secure in-memory key storage
struct secure_key_cache {
    uint8_t encrypted_dek[32];      // Data Encryption Key (encrypted)
    uint8_t key_id[16];             // Key identifier
    time_t created_time;            // Creation timestamp
    time_t last_access;             // Last access time
    uint32_t access_count;          // Usage counter
    uint8_t process_auth_mask;      // Which processes can use this key
    bool is_decrypted;              // Is key currently decrypted in memory
    uint8_t plaintext_dek[32];      // Plaintext key (only when needed)
};

// Key security mechanisms
struct key_security {
    uint8_t memory_encryption;      // Encrypt keys in memory
    uint8_t memory_protection;      // Use mlock() to prevent swapping
    uint8_t secure_erasure;         // Securely wipe keys from memory
    uint32_t max_lifetime;          // Maximum key lifetime (seconds)
    uint32_t max_idle_time;         // Max time key can be idle
    bool require_reauthentication;  // Re-auth after idle timeout
};
```

## Key Security Strategies

### **Strategy 1: Memory Protection**

```c
// Protect keys in memory
int secure_key_storage_init(void) {
    // Allocate secure memory for keys
    key_cache = mmap(NULL, sizeof(struct secure_key_cache), 
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1, 0);
    
    // Prevent memory from being swapped to disk
    if (mlock(key_cache, sizeof(struct secure_key_cache)) != 0) {
        return -1;
    }
    
    // Set memory permissions (no execute, careful access)
    if (mprotect(key_cache, sizeof(struct secure_key_cache), 
                 PROT_READ | PROT_WRITE) != 0) {
        return -1;
    }
    
    return 0;
}

// Secure key erasure
void secure_erase_key(uint8_t *key, size_t len) {
    // Use explicit_bzero to prevent compiler optimization
    explicit_bzero(key, len);
    
    // Additional security: overwrite with random data
    if (getrandom(key, len, 0) != len) {
        // Fallback: multiple overwrites with different patterns
        memset(key, 0xFF, len);
        memset(key, 0xAA, len);
        memset(key, 0x00, len);
    }
}
```

### **Strategy 2: Time-Based Key Rotation**

```c
// Automatic key rotation
struct key_rotation_policy {
    uint32_t max_key_age;          // Maximum key age (e.g., 24 hours)
    uint32_t max_idle_time;        // Max idle time (e.g., 1 hour)
    uint32_t max_usage_count;      // Max operations per key
    bool rotate_on_process_change; // Rotate when new process accesses
};

// Key lifecycle management
int manage_key_lifecycle(struct secure_key_cache *cache) {
    time_t now = time(NULL);
    
    // Check if key is too old
    if (now - cache->created_time > key_policy.max_key_age) {
        rotate_key(cache);
        return KEY_ROTATED;
    }
    
    // Check if key has been idle too long
    if (now - cache->last_access > key_policy.max_idle_time) {
        secure_erase_key(cache->plaintext_dek, 32);
        cache->is_decrypted = false;
        return KEY_EVICTED;
    }
    
    // Check usage count
    if (cache->access_count > key_policy.max_usage_count) {
        rotate_key(cache);
        return KEY_ROTATED;
    }
    
    return KEY_VALID;
}
```

### **Strategy 3: Process Isolation**

```c
// Process-specific key derivation
int derive_process_key(pid_t pid, const uint8_t *master_key, 
                      uint8_t *process_key) {
    // Create unique key per process
    uint8_t derivation_input[64];
    
    // Include process ID and random salt
    memcpy(derivation_input, &pid, sizeof(pid));
    memcpy(derivation_input + sizeof(pid), master_key, 32);
    
    // Add process executable hash for additional security
    uint8_t exe_hash[32];
    if (get_process_executable_hash(pid, exe_hash) == 0) {
        memcpy(derivation_input + sizeof(pid) + 32, exe_hash, 32);
    }
    
    // Derive process-specific key using HKDF
    return hkdf_derive(derivation_input, sizeof(derivation_input),
                      process_key, 32);
}
```

## Real-World Key Management Examples

### **Thales CTE Architecture**

```
┌─────────────────────┐    ┌─────────────────────┐    ┌─────────────────────┐
│   Key Management    │    │    CTE Agent        │    │   Application       │
│     Server (KMS)    │    │  (Local Machine)    │    │    (Database)       │
├─────────────────────┤    ├─────────────────────┤    ├─────────────────────┤
│ • Master Keys       │◄──►│ • Cached DEKs       │◄──►│ • Sees plaintext    │
│ • Policy Management │    │ • Policy Engine     │    │ • No key knowledge  │
│ • Audit Logs        │    │ • eBPF/Kernel Hook  │    │ • Normal operations │
│ • Authentication    │    │ • Secure Memory     │    │                     │
└─────────────────────┘    └─────────────────────┘    └─────────────────────┘

Key Flow:
1. Agent authenticates to KMS
2. KMS provides encrypted DEK
3. Agent decrypts DEK locally
4. DEK used for file encryption/decryption
5. DEK rotated/expired automatically
```

### **Our eBPF Implementation**

```c
// Secure key management for eBPF agent
struct ebpf_key_manager {
    // Connection to key server
    char *key_server_url;
    char *client_certificate;
    char *client_private_key;
    
    // Local key cache
    struct secure_key_cache *key_cache;
    size_t cache_size;
    
    // Security policies
    struct key_rotation_policy rotation_policy;
    struct key_security security_config;
    
    // Authentication state
    time_t last_auth_time;
    uint8_t auth_token[64];
    bool authenticated;
};

// Secure key retrieval from server
int retrieve_key_from_server(const char *key_id, uint8_t *encrypted_key) {
    // 1. Authenticate with server using mTLS
    SSL_CTX *ctx = create_secure_ssl_context();
    
    // 2. Request key with proof of authorization
    struct key_request {
        char key_id[32];
        char process_name[256];
        pid_t requesting_pid;
        uint8_t challenge_response[32];
    } request;
    
    // 3. Receive encrypted key + metadata
    struct key_response {
        uint8_t encrypted_dek[48];  // DEK encrypted with KEK
        uint32_t key_lifetime;      // How long key is valid
        uint32_t rotation_interval; // When to rotate
        uint8_t access_policy[16];  // Which processes can use
    } response;
    
    // 4. Store encrypted key locally
    return store_encrypted_key_locally(key_id, &response);
}
```

## Implementation in C (Following Your Preference)

### **Secure Key Cache Implementation**

```c
// secure_key_cache.h
#ifndef SECURE_KEY_CACHE_H
#define SECURE_KEY_CACHE_H

#include <stdint.h>
#include <time.h>
#include <sys/mman.h>

#define MAX_CACHED_KEYS 100
#define KEY_SIZE 32
#define KEY_ID_SIZE 16

typedef struct {
    uint8_t key_id[KEY_ID_SIZE];
    uint8_t encrypted_dek[KEY_SIZE + 16];  // DEK + auth tag
    uint8_t plaintext_dek[KEY_SIZE];       // Only when decrypted
    time_t created_time;
    time_t last_access;
    uint32_t access_count;
    pid_t authorized_pids[16];             // Which processes can use
    bool is_decrypted;
    bool is_valid;
} secure_key_entry_t;

typedef struct {
    secure_key_entry_t keys[MAX_CACHED_KEYS];
    uint8_t kek[KEY_SIZE];                 // Key Encryption Key
    size_t num_keys;
    pthread_mutex_t cache_mutex;
    time_t last_cleanup;
} secure_key_cache_t;

// Function prototypes
int secure_cache_init(secure_key_cache_t **cache);
int secure_cache_add_key(secure_key_cache_t *cache, 
                        const uint8_t *key_id,
                        const uint8_t *encrypted_dek,
                        pid_t authorized_pid);
int secure_cache_get_key(secure_key_cache_t *cache,
                        const uint8_t *key_id,
                        pid_t requesting_pid,
                        uint8_t *plaintext_dek);
void secure_cache_cleanup(secure_key_cache_t *cache);
void secure_cache_destroy(secure_key_cache_t *cache);

#endif // SECURE_KEY_CACHE_H
```

### **Key Security Best Practices**

1. **Memory Protection**:
   ```c
   // Lock memory to prevent swapping
   mlock(key_memory, key_size);
   
   // Use secure memory allocation
   key_ptr = mmap(NULL, key_size, PROT_READ|PROT_WRITE,
                  MAP_PRIVATE|MAP_ANONYMOUS|MAP_LOCKED, -1, 0);
   ```

2. **Secure Erasure**:
   ```c
   // Securely wipe keys from memory
   explicit_bzero(key_buffer, KEY_SIZE);
   
   // Multiple overwrites for extra security
   memset_s(key_buffer, KEY_SIZE, 0xFF, KEY_SIZE);
   memset_s(key_buffer, KEY_SIZE, 0x00, KEY_SIZE);
   ```

3. **Time-Based Security**:
   ```c
   // Automatic key rotation
   if (time(NULL) - key->created_time > MAX_KEY_LIFETIME) {
       rotate_key(key);
   }
   
   // Idle timeout
   if (time(NULL) - key->last_access > MAX_IDLE_TIME) {
       evict_key(key);
   }
   ```

## Security Guarantees

### ✅ **What This Approach Secures**:
- **Data at Rest**: All files encrypted with strong keys
- **Key Transmission**: Keys encrypted in transit (TLS)
- **Memory Protection**: Keys protected in memory
- **Process Isolation**: Keys only available to authorized processes
- **Time Bounds**: Keys automatically expire/rotate
- **Audit Trail**: All key operations logged

### ⚠️ **Attack Vectors to Consider**:
- **Memory Dumps**: Protect with memory encryption
- **Process Injection**: Validate process identity
- **Side Channel**: Minimize key exposure time
- **Privileged Escalation**: Use principle of least privilege

## Integration with Your Encryption Server

```c
// Integration pattern for your existing encryption server
struct encryption_server_client {
    char *server_url;
    SSL_CTX *ssl_context;
    
    // Local cache for performance
    secure_key_cache_t *key_cache;
    
    // Authentication credentials
    char *client_cert_path;
    char *client_key_path;
};

// Key retrieval with fallback to local cache
int get_encryption_key(const char *file_path, pid_t process_pid, 
                      uint8_t *key_out) {
    // 1. Check local cache first
    if (secure_cache_get_key(cache, file_path, process_pid, key_out) == 0) {
        return 0;  // Cache hit
    }
    
    // 2. Request from server
    if (request_key_from_server(file_path, process_pid, key_out) == 0) {
        // Cache for future use
        secure_cache_add_key(cache, file_path, key_out, process_pid);
        return 0;
    }
    
    return -1;  // Failed to get key
}
```

This architecture ensures that keys are:
- **Never stored in plaintext on disk**
- **Protected in memory with multiple layers**
- **Automatically rotated and expired**
- **Only available to authorized processes**
- **Centrally managed but locally cached for performance**

This is exactly how enterprise systems like Thales CTE, IBM Guardium, and others handle the critical balance between security and performance!