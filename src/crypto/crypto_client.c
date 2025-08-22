#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>
#include <curl/curl.h>
#include <json-c/json.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include "crypto_client.h"

// Global state
static char server_url[512] = {0};
static char client_id[64] = {0};
static char client_secret[256] = {0};
static CURL *curl_handle = NULL;
static pthread_mutex_t cache_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t curl_mutex = PTHREAD_MUTEX_INITIALIZER;

// Key cache
#define MAX_CACHED_KEYS 1024
static struct key_cache_entry key_cache[MAX_CACHED_KEYS];
static int cache_size = 0;

// HTTP response structure
struct http_response {
    char *data;
    size_t size;
};

// Write callback for curl
static size_t write_callback(void *contents, size_t size, size_t nmemb, struct http_response *response) {
    size_t realsize = size * nmemb;
    char *ptr = realloc(response->data, response->size + realsize + 1);
    
    if (!ptr) {
        printf("Not enough memory (realloc returned NULL)\n");
        return 0;
    }
    
    response->data = ptr;
    memcpy(&(response->data[response->size]), contents, realsize);
    response->size += realsize;
    response->data[response->size] = 0;
    
    return realsize;
}

// Calculate SHA256 checksum
static int calculate_checksum(const void *data, size_t len, uint8_t *checksum) {
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, data, len);
    SHA256_Final(checksum, &sha256);
    return 0;
}

// Generate random key ID
static void generate_key_id(uint8_t *key_id) {
    RAND_bytes(key_id, 32);
}

// Initialize crypto client
int init_crypto_client(const char *server_url_param) {
    if (!server_url_param) {
        return ERROR_INVALID_REQUEST;
    }
    
    strncpy(server_url, server_url_param, sizeof(server_url) - 1);
    
    // Initialize curl
    curl_global_init(CURL_GLOBAL_DEFAULT);
    curl_handle = curl_easy_init();
    if (!curl_handle) {
        fprintf(stderr, "Failed to initialize curl\n");
        return ERROR_SERVER_UNAVAILABLE;
    }
    
    // Set default curl options
    curl_easy_setopt(curl_handle, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl_handle, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, write_callback);
    
    // Initialize key cache
    memset(key_cache, 0, sizeof(key_cache));
    cache_size = 0;
    
    printf("Crypto client initialized with server: %s\n", server_url);
    return SUCCESS;
}

// Cleanup crypto client
void cleanup_crypto_client(void) {
    pthread_mutex_lock(&curl_mutex);
    if (curl_handle) {
        curl_easy_cleanup(curl_handle);
        curl_handle = NULL;
    }
    curl_global_cleanup();
    pthread_mutex_unlock(&curl_mutex);
    
    // Clear key cache
    pthread_mutex_lock(&cache_mutex);
    memset(key_cache, 0, sizeof(key_cache));
    cache_size = 0;
    pthread_mutex_unlock(&cache_mutex);
    
    printf("Crypto client cleaned up\n");
}

// Set client credentials
int set_client_credentials(const char *client_id_param, const char *client_secret_param) {
    if (!client_id_param || !client_secret_param) {
        return ERROR_INVALID_REQUEST;
    }
    
    strncpy(client_id, client_id_param, sizeof(client_id) - 1);
    strncpy(client_secret, client_secret_param, sizeof(client_secret) - 1);
    
    printf("Client credentials set: %s\n", client_id);
    return SUCCESS;
}

// Send HTTP request to encryption server
static int send_server_request(const char *endpoint, const char *json_data, struct http_response *response) {
    CURLcode res;
    char url[1024];
    struct curl_slist *headers = NULL;
    char auth_header[512];
    
    // Prepare URL
    snprintf(url, sizeof(url), "%s%s", server_url, endpoint);
    
    // Prepare headers
    headers = curl_slist_append(headers, "Content-Type: application/json");
    if (strlen(client_id) > 0 && strlen(client_secret) > 0) {
        snprintf(auth_header, sizeof(auth_header), "Authorization: Bearer %s:%s", client_id, client_secret);
        headers = curl_slist_append(headers, auth_header);
    }
    
    pthread_mutex_lock(&curl_mutex);
    
    // Set curl options
    curl_easy_setopt(curl_handle, CURLOPT_URL, url);
    curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, json_data);
    curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, response);
    
    // Initialize response
    response->data = malloc(1);
    response->size = 0;
    
    // Perform request
    res = curl_easy_perform(curl_handle);
    
    pthread_mutex_unlock(&curl_mutex);
    
    // Cleanup headers
    curl_slist_free_all(headers);
    
    if (res != CURLE_OK) {
        fprintf(stderr, "Curl request failed: %s\n", curl_easy_strerror(res));
        if (response->data) {
            free(response->data);
            response->data = NULL;
        }
        return ERROR_SERVER_UNAVAILABLE;
    }
    
    return SUCCESS;
}

// Parse server response
static int parse_server_response(const char *json_data, struct crypto_response *key_response) {
    json_object *root, *obj;
    const char *str_val;
    
    root = json_tokener_parse(json_data);
    if (!root) {
        fprintf(stderr, "Failed to parse server response JSON\n");
        return ERROR_INVALID_REQUEST;
    }
    
    // Parse status
    if (json_object_object_get_ex(root, "status", &obj)) {
        key_response->status = json_object_get_int(obj);
    }
    
    // Parse error message
    if (json_object_object_get_ex(root, "error", &obj)) {
        str_val = json_object_get_string(obj);
        if (str_val) {
            strncpy(key_response->error_msg, str_val, sizeof(key_response->error_msg) - 1);
        }
    }
    
    // If successful, parse key data
    if (key_response->status == SUCCESS) {
        // Parse key ID
        if (json_object_object_get_ex(root, "key_id", &obj)) {
            str_val = json_object_get_string(obj);
            if (str_val && strlen(str_val) == 64) { // 32 bytes in hex
                for (int i = 0; i < 32; i++) {
                    sscanf(str_val + (i * 2), "%2hhx", &key_response->key_id[i]);
                }
            }
        }
        
        // Parse encryption key
        if (json_object_object_get_ex(root, "key", &obj)) {
            str_val = json_object_get_string(obj);
            if (str_val && strlen(str_val) == 64) { // 32 bytes in hex
                for (int i = 0; i < 32; i++) {
                    sscanf(str_val + (i * 2), "%2hhx", &key_response->key[i]);
                }
            }
        }
        
        // Parse IV
        if (json_object_object_get_ex(root, "iv", &obj)) {
            str_val = json_object_get_string(obj);
            if (str_val && strlen(str_val) == 32) { // 16 bytes in hex
                for (int i = 0; i < 16; i++) {
                    sscanf(str_val + (i * 2), "%2hhx", &key_response->iv[i]);
                }
            }
        }
    }
    
    json_object_put(root);
    return key_response->status;
}

// Get encryption key from server
int get_encryption_key(const char *file_path, const char *process_name, struct crypto_response *key_response) {
    json_object *request_obj, *obj;
    const char *json_string;
    struct http_response response = {0};
    int result;
    
    if (!file_path || !key_response) {
        return ERROR_INVALID_REQUEST;
    }
    
    // Create JSON request
    request_obj = json_object_new_object();
    
    obj = json_object_new_string("get_key");
    json_object_object_add(request_obj, "operation", obj);
    
    obj = json_object_new_string(file_path);
    json_object_object_add(request_obj, "file_path", obj);
    
    if (process_name) {
        obj = json_object_new_string(process_name);
        json_object_object_add(request_obj, "process_name", obj);
    }
    
    obj = json_object_new_string(client_id);
    json_object_object_add(request_obj, "client_id", obj);
    
    obj = json_object_new_int64(time(NULL));
    json_object_object_add(request_obj, "timestamp", obj);
    
    json_string = json_object_to_json_string(request_obj);
    
    // Send request to server
    result = send_server_request("/api/keys", json_string, &response);
    
    if (result == SUCCESS && response.data) {
        result = parse_server_response(response.data, key_response);
    }
    
    // Cleanup
    json_object_put(request_obj);
    if (response.data) {
        free(response.data);
    }
    
    return result;
}

// Get encryption key ID for a file
int get_encryption_key_id(const char *file_path, uint8_t *key_id) {
    struct crypto_response response = {0};
    int result;
    
    // First try to get existing key
    result = get_encryption_key(file_path, NULL, &response);
    
    if (result == SUCCESS) {
        // Key exists, return its ID
        memcpy(key_id, response.key_id, 32);
        return SUCCESS;
    }
    
    // Key doesn't exist, create a new one
    result = create_encryption_key(file_path, NULL, ALGO_AES256_GCM, &response);
    
    if (result == SUCCESS) {
        memcpy(key_id, response.key_id, 32);
    }
    
    return result;
}

// Create new encryption key
int create_encryption_key(const char *file_path, const char *process_name, uint32_t algorithm, struct crypto_response *key_response) {
    json_object *request_obj, *obj;
    const char *json_string;
    struct http_response response = {0};
    int result;
    
    if (!file_path || !key_response) {
        return ERROR_INVALID_REQUEST;
    }
    
    // Create JSON request
    request_obj = json_object_new_object();
    
    obj = json_object_new_string("create_key");
    json_object_object_add(request_obj, "operation", obj);
    
    obj = json_object_new_string(file_path);
    json_object_object_add(request_obj, "file_path", obj);
    
    if (process_name) {
        obj = json_object_new_string(process_name);
        json_object_object_add(request_obj, "process_name", obj);
    }
    
    obj = json_object_new_int(algorithm);
    json_object_object_add(request_obj, "algorithm", obj);
    
    obj = json_object_new_string(client_id);
    json_object_object_add(request_obj, "client_id", obj);
    
    obj = json_object_new_int64(time(NULL));
    json_object_object_add(request_obj, "timestamp", obj);
    
    json_string = json_object_to_json_string(request_obj);
    
    // Send request to server
    result = send_server_request("/api/keys", json_string, &response);
    
    if (result == SUCCESS && response.data) {
        result = parse_server_response(response.data, key_response);
        
        // Cache the new key
        if (result == SUCCESS) {
            cache_key(key_response, file_path);
        }
    }
    
    // Cleanup
    json_object_put(request_obj);
    if (response.data) {
        free(response.data);
    }
    
    return result;
}

// Cache a key
int cache_key(const struct crypto_response *key_response, const char *file_path) {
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
    
    if (file_path) {
        strncpy(entry->file_path, file_path, sizeof(entry->file_path) - 1);
    }
    
    cache_size++;
    
    pthread_mutex_unlock(&cache_mutex);
    
    return SUCCESS;
}

// Get cached key
int get_cached_key(const uint8_t *key_id, struct key_cache_entry *cache_entry) {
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

// Check server connection
int is_server_connected(void) {
    json_object *request_obj, *obj;
    const char *json_string;
    struct http_response response = {0};
    int result;
    
    // Create simple ping request
    request_obj = json_object_new_object();
    obj = json_object_new_string("ping");
    json_object_object_add(request_obj, "operation", obj);
    
    json_string = json_object_to_json_string(request_obj);
    
    result = send_server_request("/api/status", json_string, &response);
    
    json_object_put(request_obj);
    if (response.data) {
        free(response.data);
    }
    
    return (result == SUCCESS) ? 1 : 0;
}

// Encrypt data (local implementation using cached key)
int encrypt_data(const uint8_t *key_id, const uint8_t *plaintext, size_t plaintext_len,
                uint8_t *ciphertext, size_t ciphertext_len, size_t *actual_len) {
    struct key_cache_entry cache_entry;
    EVP_CIPHER_CTX *ctx;
    int len, ciphertext_len_int;
    
    // Get key from cache
    if (get_cached_key(key_id, &cache_entry) != SUCCESS) {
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
    
    *actual_len = ciphertext_len_int;
    
    EVP_CIPHER_CTX_free(ctx);
    return SUCCESS;
}

// Decrypt data (local implementation using cached key)
int decrypt_data(const uint8_t *key_id, const uint8_t *ciphertext, size_t ciphertext_len,
                uint8_t *plaintext, size_t plaintext_len, size_t *actual_len) {
    struct key_cache_entry cache_entry;
    EVP_CIPHER_CTX *ctx;
    int len, plaintext_len_int;
    
    // Get key from cache
    if (get_cached_key(key_id, &cache_entry) != SUCCESS) {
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
    
    // Decrypt data
    if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len) != 1) {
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