/*
 * Secure Key Cache Header
 * 
 * Provides secure in-memory caching of encryption keys with:
 * - Memory protection and secure erasure
 * - Time-based key rotation
 * - Process-based access control
 * - Thread-safe operations
 */

#ifndef SECURE_KEY_CACHE_H
#define SECURE_KEY_CACHE_H

#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <pthread.h>
#include <sys/types.h>

// Configuration constants
#define MAX_CACHED_KEYS 100
#define KEY_SIZE 32
#define KEY_ID_SIZE 16

/**
 * Secure key entry structure
 * 
 * Stores a single encryption key with associated metadata
 * and security controls.
 */
typedef struct {
    uint8_t key_id[KEY_ID_SIZE];           // Unique key identifier
    uint8_t encrypted_dek[KEY_SIZE + 16];  // Data Encryption Key (encrypted with KEK)
    uint8_t plaintext_dek[KEY_SIZE];       // Plaintext DEK (only when decrypted)
    
    // Temporal security
    time_t created_time;                   // When key was created
    time_t last_access;                    // Last access timestamp
    uint32_t access_count;                 // Number of times accessed
    
    // Process access control
    pid_t authorized_pids[16];             // PIDs authorized to use this key
    
    // State flags
    bool is_decrypted;                     // Is plaintext_dek valid?
    bool is_valid;                         // Is this entry active?
} secure_key_entry_t;

/**
 * Secure key cache structure
 * 
 * Main cache structure containing all keys and security state.
 */
typedef struct {
    secure_key_entry_t keys[MAX_CACHED_KEYS];  // Key storage
    uint8_t kek[KEY_SIZE];                     // Key Encryption Key
    size_t num_keys;                           // Number of active keys
    pthread_mutex_t cache_mutex;               // Thread synchronization
    time_t last_cleanup;                       // Last cleanup timestamp
} secure_key_cache_t;

/**
 * Initialize secure key cache
 * 
 * Allocates secure memory and initializes the key cache structure.
 * Memory is locked to prevent swapping to disk.
 * 
 * @param cache Pointer to cache pointer (allocated by this function)
 * @return 0 on success, -1 on error
 */
int secure_cache_init(secure_key_cache_t **cache);

/**
 * Add key to secure cache
 * 
 * Stores a new encryption key in the cache with proper security measures.
 * The key is encrypted with the KEK before storage.
 * 
 * @param cache Cache instance
 * @param key_id Unique identifier for the key
 * @param plaintext_dek The data encryption key to store
 * @param authorized_pid Process ID authorized to use this key
 * @return 0 on success, -1 on error
 */
int secure_cache_add_key(secure_key_cache_t *cache,
                        const uint8_t *key_id,
                        const uint8_t *plaintext_dek,
                        pid_t authorized_pid);

/**
 * Retrieve key from secure cache
 * 
 * Looks up and returns a key if the requesting process is authorized.
 * Performs security checks including:
 * - Process authorization
 * - Key expiration
 * - Access limits
 * 
 * @param cache Cache instance
 * @param key_id Identifier of key to retrieve
 * @param requesting_pid Process ID making the request
 * @param plaintext_dek Buffer to store retrieved key
 * @return 0 on success, -1 on error or unauthorized access
 */
int secure_cache_get_key(secure_key_cache_t *cache,
                        const uint8_t *key_id,
                        pid_t requesting_pid,
                        uint8_t *plaintext_dek);

/**
 * Cleanup expired keys
 * 
 * Removes expired keys based on time and usage policies.
 * Should be called periodically to maintain cache security.
 * 
 * @param cache Cache instance
 */
void secure_cache_cleanup(secure_key_cache_t *cache);

/**
 * Destroy secure key cache
 * 
 * Securely erases all key material and frees memory.
 * All keys are wiped with multiple overwrite passes.
 * 
 * @param cache Cache instance to destroy
 */
void secure_cache_destroy(secure_key_cache_t *cache);

/**
 * Test function for secure key cache
 * 
 * Demonstrates proper usage and validates functionality.
 * 
 * @return 0 on success, -1 on test failure
 */
int test_secure_key_cache(void);

#endif // SECURE_KEY_CACHE_H