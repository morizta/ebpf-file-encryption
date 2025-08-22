#ifndef CRYPTO_CLIENT_H
#define CRYPTO_CLIENT_H

#include <stdint.h>
#include <stddef.h>
#include "../include/file_encryption.h"

// Encryption operations
#define CRYPTO_OP_ENCRYPT 1
#define CRYPTO_OP_DECRYPT 0

// Key management operations
#define KEY_OP_GET 1
#define KEY_OP_CREATE 2
#define KEY_OP_DELETE 3
#define KEY_OP_ROTATE 4

// Encryption algorithms
#define ALGO_AES256_GCM 1
#define ALGO_AES256_CBC 2
#define ALGO_CHACHA20_POLY1305 3

// Key types
#define KEY_TYPE_FILE 1
#define KEY_TYPE_PROCESS 2
#define KEY_TYPE_MASTER 3

// Key cache entry
struct key_cache_entry {
    uint8_t key_id[32];                     // Key identifier
    uint8_t key[ENCRYPTION_KEY_SIZE];       // Encryption key
    uint8_t iv[IV_SIZE];                    // Initialization vector
    uint32_t algorithm;                     // Encryption algorithm
    uint64_t timestamp;                     // Cache timestamp
    uint64_t expiry;                        // Expiry timestamp
    uint32_t ref_count;                     // Reference count
    char file_path[MAX_FILENAME_LEN];       // Associated file path
};

// Server request structure
struct server_request {
    uint32_t version;                       // Protocol version
    uint32_t request_id;                    // Request identifier
    uint32_t operation;                     // Operation type
    uint32_t key_type;                      // Key type
    uint32_t algorithm;                     // Encryption algorithm
    uint32_t flags;                         // Request flags
    char client_id[64];                     // Client identifier
    char file_path[MAX_FILENAME_LEN];       // File path
    char process_name[MAX_PROCESS_NAME_LEN]; // Process name
    uint8_t key_id[32];                     // Key identifier (for existing keys)
    uint64_t file_size;                     // File size
    uint64_t timestamp;                     // Request timestamp
    uint8_t checksum[32];                   // Request checksum
};

// Server response structure
struct server_response {
    uint32_t version;                       // Protocol version
    uint32_t request_id;                    // Matching request ID
    uint32_t status;                        // Response status
    uint32_t algorithm;                     // Encryption algorithm
    uint32_t flags;                         // Response flags
    uint8_t key_id[32];                     // Key identifier
    uint8_t key[ENCRYPTION_KEY_SIZE];       // Encryption key
    uint8_t iv[IV_SIZE];                    // Initialization vector
    uint64_t expiry;                        // Key expiry timestamp
    char error_message[256];                // Error message if any
    uint8_t checksum[32];                   // Response checksum
};

// Function prototypes

/**
 * Initialize the crypto client with server URL
 * @param server_url URL of the encryption server
 * @return 0 on success, negative on error
 */
int init_crypto_client(const char *server_url);

/**
 * Cleanup crypto client resources
 */
void cleanup_crypto_client(void);

/**
 * Get encryption key for a file
 * @param file_path Path to the file
 * @param process_name Name of the requesting process
 * @param key_response Pointer to store the key response
 * @return 0 on success, negative on error
 */
int get_encryption_key(const char *file_path, const char *process_name, 
                      struct crypto_response *key_response);

/**
 * Get encryption key ID for a file (creates if doesn't exist)
 * @param file_path Path to the file
 * @param key_id Buffer to store the key ID (32 bytes)
 * @return 0 on success, negative on error
 */
int get_encryption_key_id(const char *file_path, uint8_t *key_id);

/**
 * Create a new encryption key for a file
 * @param file_path Path to the file
 * @param process_name Name of the requesting process
 * @param algorithm Encryption algorithm to use
 * @param key_response Pointer to store the key response
 * @return 0 on success, negative on error
 */
int create_encryption_key(const char *file_path, const char *process_name,
                         uint32_t algorithm, struct crypto_response *key_response);

/**
 * Rotate encryption key for a file
 * @param key_id Current key ID
 * @param key_response Pointer to store the new key response
 * @return 0 on success, negative on error
 */
int rotate_encryption_key(const uint8_t *key_id, struct crypto_response *key_response);

/**
 * Delete encryption key
 * @param key_id Key ID to delete
 * @return 0 on success, negative on error
 */
int delete_encryption_key(const uint8_t *key_id);

/**
 * Encrypt data using specified key
 * @param key_id Key ID to use for encryption
 * @param plaintext Input plaintext data
 * @param plaintext_len Length of plaintext
 * @param ciphertext Output buffer for ciphertext
 * @param ciphertext_len Length of output buffer
 * @param actual_len Actual length of ciphertext
 * @return 0 on success, negative on error
 */
int encrypt_data(const uint8_t *key_id, const uint8_t *plaintext, size_t plaintext_len,
                uint8_t *ciphertext, size_t ciphertext_len, size_t *actual_len);

/**
 * Decrypt data using specified key
 * @param key_id Key ID to use for decryption
 * @param ciphertext Input ciphertext data
 * @param ciphertext_len Length of ciphertext
 * @param plaintext Output buffer for plaintext
 * @param plaintext_len Length of output buffer
 * @param actual_len Actual length of plaintext
 * @return 0 on success, negative on error
 */
int decrypt_data(const uint8_t *key_id, const uint8_t *ciphertext, size_t ciphertext_len,
                uint8_t *plaintext, size_t plaintext_len, size_t *actual_len);

/**
 * Get cached key by ID
 * @param key_id Key ID to lookup
 * @param cache_entry Pointer to store the cache entry
 * @return 0 on success, negative on error
 */
int get_cached_key(const uint8_t *key_id, struct key_cache_entry *cache_entry);

/**
 * Cache a key
 * @param key_response Key response from server
 * @param file_path Associated file path
 * @return 0 on success, negative on error
 */
int cache_key(const struct crypto_response *key_response, const char *file_path);

/**
 * Clear expired keys from cache
 * @return Number of keys removed
 */
int cleanup_expired_keys(void);

/**
 * Set client authentication credentials
 * @param client_id Client identifier
 * @param client_secret Client secret/token
 * @return 0 on success, negative on error
 */
int set_client_credentials(const char *client_id, const char *client_secret);

/**
 * Check if crypto client is connected to server
 * @return 1 if connected, 0 if not
 */
int is_server_connected(void);

/**
 * Get server status and capabilities
 * @param status_buffer Buffer to store status information
 * @param buffer_size Size of status buffer
 * @return 0 on success, negative on error
 */
int get_server_status(char *status_buffer, size_t buffer_size);

#endif /* CRYPTO_CLIENT_H */