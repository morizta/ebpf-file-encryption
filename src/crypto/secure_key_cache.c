/*
 * Secure Key Cache Implementation
 * 
 * This module provides secure in-memory caching of encryption keys
 * with proper security measures including:
 * - Memory protection (mlock, mprotect)
 * - Secure erasure
 * - Time-based key rotation
 * - Process-based access control
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <sys/mman.h>
#include <pthread.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/aes.h>

#include "secure_key_cache.h"

// Security configuration
#define MAX_KEY_LIFETIME    3600    // 1 hour
#define MAX_IDLE_TIME       300     // 5 minutes
#define MAX_USAGE_COUNT     10000   // Max operations per key
#define CLEANUP_INTERVAL    60      // Cleanup every minute

// Secure memory allocation for keys
static void* secure_alloc(size_t size) {
    void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    
    if (ptr == MAP_FAILED) {
        return NULL;
    }
    
    // Lock memory to prevent swapping to disk
    if (mlock(ptr, size) != 0) {
        munmap(ptr, size);
        return NULL;
    }
    
    return ptr;
}

// Secure memory deallocation
static void secure_free(void *ptr, size_t size) {
    if (ptr) {
        // Securely wipe memory before freeing
        explicit_bzero(ptr, size);
        munlock(ptr, size);
        munmap(ptr, size);
    }
}

// Secure key erasure
static void secure_erase_key(uint8_t *key, size_t len) {
    if (!key || len == 0) return;
    
    // Use explicit_bzero to prevent compiler optimization
    explicit_bzero(key, len);
    
    // Additional security: overwrite with random data
    if (RAND_bytes(key, len) != 1) {
        // Fallback: multiple overwrites with different patterns
        memset(key, 0xFF, len);
        memset(key, 0xAA, len);
        memset(key, 0x55, len);
        memset(key, 0x00, len);
    }
}

// Generate a random Key Encryption Key (KEK)
static int generate_kek(uint8_t *kek) {
    return RAND_bytes(kek, KEY_SIZE) == 1 ? 0 : -1;
}

// Encrypt DEK with KEK
static int encrypt_dek(const uint8_t *plaintext_dek, const uint8_t *kek,
                      uint8_t *encrypted_dek) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    
    uint8_t iv[16];
    if (RAND_bytes(iv, sizeof(iv)) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    
    // Copy IV to beginning of encrypted output
    memcpy(encrypted_dek, iv, sizeof(iv));
    
    int len, ciphertext_len;
    
    // Initialize encryption
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, kek, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    
    // Encrypt the DEK
    if (EVP_EncryptUpdate(ctx, encrypted_dek + 16, &len, 
                         plaintext_dek, KEY_SIZE) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len = len;
    
    // Finalize encryption
    if (EVP_EncryptFinal_ex(ctx, encrypted_dek + 16 + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len += len;
    
    EVP_CIPHER_CTX_free(ctx);
    return 0;
}

// Decrypt DEK with KEK
static int decrypt_dek(const uint8_t *encrypted_dek, const uint8_t *kek,
                      uint8_t *plaintext_dek) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    
    // Extract IV from encrypted data
    uint8_t iv[16];
    memcpy(iv, encrypted_dek, sizeof(iv));
    
    int len, plaintext_len;
    
    // Initialize decryption
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, kek, iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    
    // Decrypt the DEK
    if (EVP_DecryptUpdate(ctx, plaintext_dek, &len,
                         encrypted_dek + 16, KEY_SIZE + 16) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len = len;
    
    // Finalize decryption
    if (EVP_DecryptFinal_ex(ctx, plaintext_dek + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len += len;
    
    EVP_CIPHER_CTX_free(ctx);
    return plaintext_len == KEY_SIZE ? 0 : -1;
}

// Check if process is authorized for key
static bool is_process_authorized(const secure_key_entry_t *entry, pid_t pid) {
    for (int i = 0; i < 16; i++) {
        if (entry->authorized_pids[i] == pid) {
            return true;
        }
        if (entry->authorized_pids[i] == 0) {
            break;  // End of authorized PIDs list
        }
    }
    return false;
}

// Add PID to authorized list
static int add_authorized_pid(secure_key_entry_t *entry, pid_t pid) {
    for (int i = 0; i < 16; i++) {
        if (entry->authorized_pids[i] == 0) {
            entry->authorized_pids[i] = pid;
            return 0;
        }
    }
    return -1;  // List full
}

// Find key entry by ID
static secure_key_entry_t* find_key_entry(secure_key_cache_t *cache,
                                          const uint8_t *key_id) {
    for (size_t i = 0; i < cache->num_keys; i++) {
        if (cache->keys[i].is_valid &&
            memcmp(cache->keys[i].key_id, key_id, KEY_ID_SIZE) == 0) {
            return &cache->keys[i];
        }
    }
    return NULL;
}

// Check if key needs rotation
static bool key_needs_rotation(const secure_key_entry_t *entry) {
    time_t now = time(NULL);
    
    // Check age
    if (now - entry->created_time > MAX_KEY_LIFETIME) {
        return true;
    }
    
    // Check idle time
    if (now - entry->last_access > MAX_IDLE_TIME) {
        return true;
    }
    
    // Check usage count
    if (entry->access_count > MAX_USAGE_COUNT) {
        return true;
    }
    
    return false;
}

// Evict key from cache
static void evict_key(secure_key_entry_t *entry) {
    if (!entry->is_valid) return;
    
    // Securely erase all key material
    secure_erase_key(entry->key_id, KEY_ID_SIZE);
    secure_erase_key(entry->encrypted_dek, sizeof(entry->encrypted_dek));
    secure_erase_key(entry->plaintext_dek, KEY_SIZE);
    
    // Clear metadata
    memset(entry, 0, sizeof(*entry));
    entry->is_valid = false;
}

// Cleanup expired keys
static void cleanup_expired_keys(secure_key_cache_t *cache) {
    time_t now = time(NULL);
    
    // Only cleanup periodically
    if (now - cache->last_cleanup < CLEANUP_INTERVAL) {
        return;
    }
    
    for (size_t i = 0; i < cache->num_keys; i++) {
        if (cache->keys[i].is_valid && key_needs_rotation(&cache->keys[i])) {
            printf("[KEY_CACHE] Evicting expired key %zu\n", i);
            evict_key(&cache->keys[i]);
        }
    }
    
    cache->last_cleanup = now;
}

// Public functions implementation

int secure_cache_init(secure_key_cache_t **cache) {
    if (!cache) return -1;
    
    // Allocate secure memory for cache
    *cache = (secure_key_cache_t*)secure_alloc(sizeof(secure_key_cache_t));
    if (!*cache) {
        return -1;
    }
    
    // Initialize cache structure
    memset(*cache, 0, sizeof(secure_key_cache_t));
    
    // Generate Key Encryption Key
    if (generate_kek((*cache)->kek) != 0) {
        secure_free(*cache, sizeof(secure_key_cache_t));
        return -1;
    }
    
    // Initialize mutex
    if (pthread_mutex_init(&(*cache)->cache_mutex, NULL) != 0) {
        secure_free(*cache, sizeof(secure_key_cache_t));
        return -1;
    }
    
    (*cache)->last_cleanup = time(NULL);
    
    printf("[KEY_CACHE] Secure key cache initialized\n");
    return 0;
}

int secure_cache_add_key(secure_key_cache_t *cache,
                        const uint8_t *key_id,
                        const uint8_t *plaintext_dek,
                        pid_t authorized_pid) {
    if (!cache || !key_id || !plaintext_dek) return -1;
    
    pthread_mutex_lock(&cache->cache_mutex);
    
    // Check if key already exists
    secure_key_entry_t *existing = find_key_entry(cache, key_id);
    if (existing) {
        // Add PID to existing key
        int result = add_authorized_pid(existing, authorized_pid);
        pthread_mutex_unlock(&cache->cache_mutex);
        return result;
    }
    
    // Find empty slot
    secure_key_entry_t *entry = NULL;
    for (size_t i = 0; i < MAX_CACHED_KEYS; i++) {
        if (!cache->keys[i].is_valid) {
            entry = &cache->keys[i];
            break;
        }
    }
    
    if (!entry) {
        pthread_mutex_unlock(&cache->cache_mutex);
        return -1;  // Cache full
    }
    
    // Initialize entry
    memcpy(entry->key_id, key_id, KEY_ID_SIZE);
    memcpy(entry->plaintext_dek, plaintext_dek, KEY_SIZE);
    
    // Encrypt DEK for storage
    if (encrypt_dek(plaintext_dek, cache->kek, entry->encrypted_dek) != 0) {
        pthread_mutex_unlock(&cache->cache_mutex);
        return -1;
    }
    
    // Set metadata
    entry->created_time = time(NULL);
    entry->last_access = entry->created_time;
    entry->access_count = 0;
    entry->is_decrypted = true;
    entry->is_valid = true;
    
    // Add authorized PID
    memset(entry->authorized_pids, 0, sizeof(entry->authorized_pids));
    entry->authorized_pids[0] = authorized_pid;
    
    cache->num_keys++;
    
    pthread_mutex_unlock(&cache->cache_mutex);
    
    printf("[KEY_CACHE] Added key for PID %d\n", authorized_pid);
    return 0;
}

int secure_cache_get_key(secure_key_cache_t *cache,
                        const uint8_t *key_id,
                        pid_t requesting_pid,
                        uint8_t *plaintext_dek) {
    if (!cache || !key_id || !plaintext_dek) return -1;
    
    pthread_mutex_lock(&cache->cache_mutex);
    
    // Cleanup expired keys
    cleanup_expired_keys(cache);
    
    // Find key entry
    secure_key_entry_t *entry = find_key_entry(cache, key_id);
    if (!entry) {
        pthread_mutex_unlock(&cache->cache_mutex);
        return -1;  // Key not found
    }
    
    // Check authorization
    if (!is_process_authorized(entry, requesting_pid)) {
        pthread_mutex_unlock(&cache->cache_mutex);
        printf("[KEY_CACHE] Access denied for PID %d\n", requesting_pid);
        return -1;  // Not authorized
    }
    
    // Check if key needs rotation
    if (key_needs_rotation(entry)) {
        evict_key(entry);
        pthread_mutex_unlock(&cache->cache_mutex);
        return -1;  // Key expired
    }
    
    // Decrypt key if needed
    if (!entry->is_decrypted) {
        if (decrypt_dek(entry->encrypted_dek, cache->kek, 
                       entry->plaintext_dek) != 0) {
            pthread_mutex_unlock(&cache->cache_mutex);
            return -1;
        }
        entry->is_decrypted = true;
    }
    
    // Copy key to output
    memcpy(plaintext_dek, entry->plaintext_dek, KEY_SIZE);
    
    // Update access metadata
    entry->last_access = time(NULL);
    entry->access_count++;
    
    pthread_mutex_unlock(&cache->cache_mutex);
    
    printf("[KEY_CACHE] Provided key to PID %d (access #%u)\n", 
           requesting_pid, entry->access_count);
    return 0;
}

void secure_cache_cleanup(secure_key_cache_t *cache) {
    if (!cache) return;
    
    pthread_mutex_lock(&cache->cache_mutex);
    cleanup_expired_keys(cache);
    pthread_mutex_unlock(&cache->cache_mutex);
}

void secure_cache_destroy(secure_key_cache_t *cache) {
    if (!cache) return;
    
    // Evict all keys
    for (size_t i = 0; i < MAX_CACHED_KEYS; i++) {
        if (cache->keys[i].is_valid) {
            evict_key(&cache->keys[i]);
        }
    }
    
    // Securely erase KEK
    secure_erase_key(cache->kek, KEY_SIZE);
    
    // Destroy mutex
    pthread_mutex_destroy(&cache->cache_mutex);
    
    // Free secure memory
    secure_free(cache, sizeof(secure_key_cache_t));
    
    printf("[KEY_CACHE] Secure key cache destroyed\n");
}

// Test function to demonstrate usage
int test_secure_key_cache(void) {
    printf("[TEST] Testing secure key cache...\n");
    
    secure_key_cache_t *cache;
    if (secure_cache_init(&cache) != 0) {
        printf("[TEST] Failed to initialize cache\n");
        return -1;
    }
    
    // Test data
    uint8_t key_id[KEY_ID_SIZE] = "test_key_001234";
    uint8_t test_dek[KEY_SIZE];
    uint8_t retrieved_key[KEY_SIZE];
    
    // Generate test key
    if (RAND_bytes(test_dek, KEY_SIZE) != 1) {
        printf("[TEST] Failed to generate test key\n");
        secure_cache_destroy(cache);
        return -1;
    }
    
    pid_t test_pid = getpid();
    
    // Add key to cache
    if (secure_cache_add_key(cache, key_id, test_dek, test_pid) != 0) {
        printf("[TEST] Failed to add key to cache\n");
        secure_cache_destroy(cache);
        return -1;
    }
    
    // Retrieve key
    if (secure_cache_get_key(cache, key_id, test_pid, retrieved_key) != 0) {
        printf("[TEST] Failed to retrieve key from cache\n");
        secure_cache_destroy(cache);
        return -1;
    }
    
    // Verify key matches
    if (memcmp(test_dek, retrieved_key, KEY_SIZE) == 0) {
        printf("[TEST] ✓ Key retrieval successful\n");
    } else {
        printf("[TEST] ✗ Key mismatch\n");
        secure_cache_destroy(cache);
        return -1;
    }
    
    // Test unauthorized access
    if (secure_cache_get_key(cache, key_id, test_pid + 1, retrieved_key) == 0) {
        printf("[TEST] ✗ Unauthorized access should have failed\n");
        secure_cache_destroy(cache);
        return -1;
    } else {
        printf("[TEST] ✓ Unauthorized access correctly denied\n");
    }
    
    secure_cache_destroy(cache);
    printf("[TEST] ✓ All tests passed\n");
    return 0;
}