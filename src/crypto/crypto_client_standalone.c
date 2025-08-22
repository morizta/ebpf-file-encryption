#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include "crypto_client.h"

// Standalone mode - no server communication
static int standalone_mode = 1;
static pthread_mutex_t cache_mutex = PTHREAD_MUTEX_INITIALIZER;

// Key cache
#define MAX_CACHED_KEYS 1024
static struct key_cache_entry key_cache[MAX_CACHED_KEYS];
static int cache_size = 0;

// Generate random key ID
static void generate_key_id(uint8_t *key_id) {
    RAND_bytes(key_id, 32);
}

// Generate random encryption key
static void generate_encryption_key(uint8_t *key) {
    RAND_bytes(key, ENCRYPTION_KEY_SIZE);
}

// Generate random IV
static void generate_iv(uint8_t *iv) {
    RAND_bytes(iv, IV_SIZE);
}

// Calculate SHA256 checksum
static int calculate_checksum(const void *data, size_t len, uint8_t *checksum) {
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, data, len);
    SHA256_Final(checksum, &sha256);
    return 0;
}

// Initialize crypto client (standalone mode)
int init_crypto_client(const char *server_url_param) {
    printf("Crypto client initialized in STANDALONE mode\n");
    printf("Note: No server communication - keys generated locally\n");
    
    // Initialize key cache
    memset(key_cache, 0, sizeof(key_cache));
    cache_size = 0;
    
    return SUCCESS;
}

// Cleanup crypto client
void cleanup_crypto_client(void) {
    // Clear key cache
    pthread_mutex_lock(&cache_mutex);
    memset(key_cache, 0, sizeof(key_cache));
    cache_size = 0;
    pthread_mutex_unlock(&cache_mutex);
    
    printf("Crypto client cleaned up\n");
}

// Set client credentials (no-op in standalone mode)
int set_client_credentials(const char *client_id_param, const char *client_secret_param) {
    printf("Client credentials set (standalone mode): %s\n", client_id_param ? client_id_param : "test-client");
    return SUCCESS;
}

// Get encryption key (generate locally in standalone mode)
int get_encryption_key(const char *file_path, const char *process_name, struct crypto_response *key_response) {
    if (!file_path || !key_response) {
        return ERROR_INVALID_REQUEST;
    }
    
    // Clear response structure
    memset(key_response, 0, sizeof(struct crypto_response));
    
    // Generate key based on file path hash (for consistency)
    uint8_t hash[32];
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, file_path, strlen(file_path));
    SHA256_Final(hash, &sha256);
    
    // Use first 32 bytes of hash as key ID
    memcpy(key_response->key_id, hash, 32);
    
    // Generate encryption key and IV
    generate_encryption_key(key_response->key);
    generate_iv(key_response->iv);
    
    key_response->status = SUCCESS;
    
    printf("[STANDALONE] Generated key for file: %s\n", file_path);
    printf("[STANDALONE] Key ID: ");
    for (int i = 0; i < 8; i++) {
        printf("%02x", key_response->key_id[i]);
    }
    printf("...\n");
    
    return SUCCESS;
}

// Get encryption key ID for a file
int get_encryption_key_id(const char *file_path, uint8_t *key_id) {
    if (!file_path || !key_id) {
        return ERROR_INVALID_REQUEST;
    }
    
    // Generate key ID based on file path hash
    uint8_t hash[32];
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, file_path, strlen(file_path));
    SHA256_Final(hash, &sha256);
    
    memcpy(key_id, hash, 32);
    
    printf("[STANDALONE] Generated key ID for: %s\n", file_path);
    return SUCCESS;
}

// Create new encryption key (generate locally)
int create_encryption_key(const char *file_path, const char *process_name, uint32_t algorithm, struct crypto_response *key_response) {
    if (!file_path || !key_response) {
        return ERROR_INVALID_REQUEST;
    }
    
    // Generate new key
    int result = get_encryption_key(file_path, process_name, key_response);
    
    if (result == SUCCESS) {
        // Cache the new key
        cache_key(key_response, file_path);
        printf("[STANDALONE] Created and cached key for: %s\n", file_path);
    }
    
    return result;
}

// Cache a key
int cache_key(const struct crypto_response *key_response, const char *file_path) {
    if (!key_response) return ERROR_INVALID_REQUEST;
    
    pthread_mutex_lock(&cache_mutex);
    
    if (cache_size >= MAX_CACHED_KEYS) {
        // Cache is full, remove oldest entry
        memmove(&key_cache[0], &key_cache[1], (MAX_CACHED_KEYS - 1) * sizeof(struct key_cache_entry));
        cache_size--;
    }
    
    // Add new entry
    struct key_cache_entry *entry = &key_cache[cache_size];
    memcpy(entry->key_id, key_response->key_id, 32);
    memcpy(entry->key, key_response->key, ENCRYPTION_KEY_SIZE);
    memcpy(entry->iv, key_response->iv, IV_SIZE);
    entry->timestamp = time(NULL);
    entry->expiry = entry->timestamp + 3600; // 1 hour default
    entry->ref_count = 1;
    entry->algorithm = ALGO_AES256_GCM;
    
    if (file_path) {
        strncpy(entry->file_path, file_path, sizeof(entry->file_path) - 1);
    }
    
    cache_size++;
    
    pthread_mutex_unlock(&cache_mutex);
    
    return SUCCESS;
}

// Get cached key
int get_cached_key(const uint8_t *key_id, struct key_cache_entry *cache_entry) {
    if (!key_id || !cache_entry) return ERROR_INVALID_REQUEST;
    
    pthread_mutex_lock(&cache_mutex);
    
    for (int i = 0; i < cache_size; i++) {
        if (memcmp(key_cache[i].key_id, key_id, 32) == 0) {
            // Check if key is still valid
            if (time(NULL) < key_cache[i].expiry) {
                memcpy(cache_entry, &key_cache[i], sizeof(struct key_cache_entry));
                key_cache[i].ref_count++;
                pthread_mutex_unlock(&cache_mutex);
                return SUCCESS;
            } else {
                // Key expired, remove it
                memmove(&key_cache[i], &key_cache[i + 1], (cache_size - i - 1) * sizeof(struct key_cache_entry));
                cache_size--;
                break;
            }
        }
    }
    
    pthread_mutex_unlock(&cache_mutex);
    return ERROR_KEY_NOT_FOUND;
}

// Cleanup expired keys
int cleanup_expired_keys(void) {
    int removed = 0;
    time_t now = time(NULL);
    
    pthread_mutex_lock(&cache_mutex);
    
    for (int i = 0; i < cache_size; i++) {
        if (now >= key_cache[i].expiry) {
            memmove(&key_cache[i], &key_cache[i + 1], (cache_size - i - 1) * sizeof(struct key_cache_entry));
            cache_size--;
            removed++;
            i--; // Adjust index after removal
        }
    }
    
    pthread_mutex_unlock(&cache_mutex);
    
    return removed;
}

// Check server connection (always return connected in standalone mode)
int is_server_connected(void) {
    return 1; // Always connected in standalone mode
}

// Encrypt data using cached key
int encrypt_data(const uint8_t *key_id, const uint8_t *plaintext, size_t plaintext_len,
                uint8_t *ciphertext, size_t ciphertext_len, size_t *actual_len) {
    struct key_cache_entry cache_entry;
    EVP_CIPHER_CTX *ctx;
    int len, ciphertext_len_int;
    
    if (!key_id || !plaintext || !ciphertext || !actual_len) {
        return ERROR_INVALID_REQUEST;
    }
    
    // Get key from cache or generate it
    if (get_cached_key(key_id, &cache_entry) != SUCCESS) {
        // Key not in cache, this shouldn't happen in normal operation
        printf("[STANDALONE] Warning: Key not found in cache\n");
        return ERROR_KEY_NOT_FOUND;
    }
    
    // Create cipher context
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Initialize encryption
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, cache_entry.key, cache_entry.iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Encrypt data
    if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return ERROR_ENCRYPTION_FAILED;
    }
    ciphertext_len_int = len;
    
    // Finalize encryption
    if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return ERROR_ENCRYPTION_FAILED;
    }
    ciphertext_len_int += len;
    
    // Get the authentication tag
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, ciphertext + ciphertext_len_int) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return ERROR_ENCRYPTION_FAILED;
    }
    ciphertext_len_int += 16; // Add tag length
    
    *actual_len = ciphertext_len_int;
    
    EVP_CIPHER_CTX_free(ctx);
    return SUCCESS;
}

// Decrypt data using cached key
int decrypt_data(const uint8_t *key_id, const uint8_t *ciphertext, size_t ciphertext_len,
                uint8_t *plaintext, size_t plaintext_len, size_t *actual_len) {
    struct key_cache_entry cache_entry;
    EVP_CIPHER_CTX *ctx;
    int len, plaintext_len_int;
    
    if (!key_id || !ciphertext || !plaintext || !actual_len) {
        return ERROR_INVALID_REQUEST;
    }
    
    if (ciphertext_len < 16) { // Must have at least tag
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Get key from cache
    if (get_cached_key(key_id, &cache_entry) != SUCCESS) {
        printf("[STANDALONE] Warning: Key not found in cache\n");
        return ERROR_KEY_NOT_FOUND;
    }
    
    // Create cipher context
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Initialize decryption
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, cache_entry.key, cache_entry.iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Set the authentication tag
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void*)(ciphertext + ciphertext_len - 16)) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Decrypt data (excluding the tag)
    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len - 16) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return ERROR_ENCRYPTION_FAILED;
    }
    plaintext_len_int = len;
    
    // Finalize decryption
    if (EVP_DecryptFinal_ex(ctx, plaintext + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return ERROR_ENCRYPTION_FAILED;
    }
    plaintext_len_int += len;
    
    *actual_len = plaintext_len_int;
    
    EVP_CIPHER_CTX_free(ctx);
    return SUCCESS;
}

// Rotate encryption key (generate new key in standalone mode)
int rotate_encryption_key(const uint8_t *key_id, struct crypto_response *key_response) {
    if (!key_id || !key_response) {
        return ERROR_INVALID_REQUEST;
    }
    
    // In standalone mode, just generate a new key with the same key_id
    memcpy(key_response->key_id, key_id, 32);
    generate_encryption_key(key_response->key);
    generate_iv(key_response->iv);
    key_response->status = SUCCESS;
    
    printf("[STANDALONE] Rotated key for key_id: ");
    for (int i = 0; i < 8; i++) {
        printf("%02x", key_id[i]);
    }
    printf("...\n");
    
    return SUCCESS;
}

// Delete encryption key (remove from cache in standalone mode)
int delete_encryption_key(const uint8_t *key_id) {
    if (!key_id) {
        return ERROR_INVALID_REQUEST;
    }
    
    pthread_mutex_lock(&cache_mutex);
    
    for (int i = 0; i < cache_size; i++) {
        if (memcmp(key_cache[i].key_id, key_id, 32) == 0) {
            // Remove from cache
            memmove(&key_cache[i], &key_cache[i + 1], (cache_size - i - 1) * sizeof(struct key_cache_entry));
            cache_size--;
            pthread_mutex_unlock(&cache_mutex);
            
            printf("[STANDALONE] Deleted key from cache\n");
            return SUCCESS;
        }
    }
    
    pthread_mutex_unlock(&cache_mutex);
    return ERROR_KEY_NOT_FOUND;
}

// Get server status (always return success in standalone mode)
int get_server_status(char *status_buffer, size_t buffer_size) {
    if (!status_buffer) return ERROR_INVALID_REQUEST;
    
    snprintf(status_buffer, buffer_size, 
             "STANDALONE MODE - Local key generation active, %d keys cached", cache_size);
    return SUCCESS;
}