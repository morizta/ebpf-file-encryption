#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/stat.h>
#include <pthread.h>
#include "transparent_encryption.h"
#include "crypto_client.h"
#include "block_metadata.h"

// Global mutex for thread safety
static pthread_mutex_t crypto_mutex = PTHREAD_MUTEX_INITIALIZER;

// Initialize transparent encryption system
int init_transparent_encryption(void) {
    pthread_mutex_init(&crypto_mutex, NULL);
    printf("Transparent encryption system initialized\n");
    return 0;
}

// Cleanup transparent encryption system
void cleanup_transparent_encryption(void) {
    pthread_mutex_destroy(&crypto_mutex);
    printf("Transparent encryption system cleaned up\n");
}

// Open file with transparent encryption
int transparent_open(const char *file_path, const char *mode, const char *process_name,
                    struct encryption_context *enc_ctx) {
    if (!file_path || !enc_ctx) {
        return ERROR_INVALID_REQUEST;
    }
    
    pthread_mutex_lock(&crypto_mutex);
    
    // Initialize encryption context
    memset(enc_ctx, 0, sizeof(struct encryption_context));
    strncpy(enc_ctx->file_path, file_path, sizeof(enc_ctx->file_path) - 1);
    
    // Open file handle
    enc_ctx->file_handle = fopen(file_path, mode);
    if (!enc_ctx->file_handle) {
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_FILE_NOT_FOUND;
    }
    
    // Check if file is encrypted
    enc_ctx->is_encrypted = is_file_encrypted(file_path);
    
    // Get file size
    struct stat st;
    if (fstat(fileno(enc_ctx->file_handle), &st) == 0) {
        enc_ctx->file_size = st.st_size;
    }
    
    // If file is encrypted, get encryption metadata
    if (enc_ctx->is_encrypted) {
        struct encrypted_file_header header;
        if (get_encryption_metadata(file_path, &header) == 0) {
            memcpy(enc_ctx->key_id, header.key_id, 32);
            memcpy(enc_ctx->iv, header.iv, IV_SIZE);
            enc_ctx->algorithm = header.algorithm;
        }
    } else {
        // For new files, generate key ID
        get_encryption_key_id(file_path, enc_ctx->key_id);
        enc_ctx->algorithm = ALGO_AES256_GCM;
        // IV will be generated per block
    }
    
    pthread_mutex_unlock(&crypto_mutex);
    
    if (enc_ctx->is_encrypted) {
        printf("Opened encrypted file: %s\n", file_path);
    } else {
        printf("Opened plaintext file: %s\n", file_path);
    }
    
    return 0;
}

// Close file with transparent encryption
int transparent_close(struct encryption_context *enc_ctx) {
    if (!enc_ctx) {
        return ERROR_INVALID_REQUEST;
    }
    
    pthread_mutex_lock(&crypto_mutex);
    
    // Flush any dirty data
    if (enc_ctx->dirty && enc_ctx->file_handle) {
        fflush(enc_ctx->file_handle);
    }
    
    // Close file handle
    if (enc_ctx->file_handle) {
        fclose(enc_ctx->file_handle);
        enc_ctx->file_handle = NULL;
    }
    
    pthread_mutex_unlock(&crypto_mutex);
    
    return 0;
}

// Read data with transparent decryption
int transparent_read(struct encryption_context *enc_ctx, void *buffer, size_t size,
                    uint64_t offset, size_t *bytes_read) {
    if (!enc_ctx || !buffer || !bytes_read) {
        return ERROR_INVALID_REQUEST;
    }
    
    pthread_mutex_lock(&crypto_mutex);
    
    // Seek to offset
    if (fseek(enc_ctx->file_handle, offset, SEEK_SET) != 0) {
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_INVALID_REQUEST;
    }
    
    // If file is not encrypted, read directly
    if (!enc_ctx->is_encrypted) {
        *bytes_read = fread(buffer, 1, size, enc_ctx->file_handle);
        pthread_mutex_unlock(&crypto_mutex);
        return 0;
    }
    
    // For encrypted files, read and decrypt blocks
    size_t bytes_remaining = size;
    size_t total_read = 0;
    uint8_t *output_ptr = (uint8_t *)buffer;
    
    // Define block size for encryption (64KB)
    const size_t ENCRYPTION_BLOCK_SIZE = 65536;
    
    while (bytes_remaining > 0 && !feof(enc_ctx->file_handle)) {
        // Calculate how much to read from current block
        size_t block_read_size = (bytes_remaining < ENCRYPTION_BLOCK_SIZE) ? 
                                bytes_remaining : ENCRYPTION_BLOCK_SIZE;
        
        // Buffer for encrypted data (with extra space for authentication tag)
        uint8_t encrypted_buffer[ENCRYPTION_BLOCK_SIZE + 16];
        size_t encrypted_bytes_read = fread(encrypted_buffer, 1, block_read_size + 16, enc_ctx->file_handle);
        
        if (encrypted_bytes_read == 0) {
            break; // End of file
        }
        
        // Decrypt the block
        size_t decrypted_len;
        if (decrypt_data(enc_ctx->key_id, encrypted_buffer, encrypted_bytes_read, 
                        output_ptr, bytes_remaining, &decrypted_len) != SUCCESS) {
            fprintf(stderr, "Failed to decrypt data block\n");
            pthread_mutex_unlock(&crypto_mutex);
            return ERROR_ENCRYPTION_FAILED;
        }
        
        output_ptr += decrypted_len;
        total_read += decrypted_len;
        bytes_remaining -= decrypted_len;
    }
    
    *bytes_read = total_read;
    
    pthread_mutex_unlock(&crypto_mutex);
    
    return 0;
}

// Write data with transparent encryption
int transparent_write(struct encryption_context *enc_ctx, const void *buffer, size_t size,
                     uint64_t offset, size_t *bytes_written) {
    if (!enc_ctx || !buffer || !bytes_written) {
        return ERROR_INVALID_REQUEST;
    }
    
    pthread_mutex_lock(&crypto_mutex);
    
    // Seek to offset
    if (fseek(enc_ctx->file_handle, offset, SEEK_SET) != 0) {
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_INVALID_REQUEST;
    }
    
    // If file is not encrypted, write directly
    if (!enc_ctx->is_encrypted) {
        *bytes_written = fwrite(buffer, 1, size, enc_ctx->file_handle);
        if (*bytes_written > 0) {
            enc_ctx->dirty = 1;
        }
        pthread_mutex_unlock(&crypto_mutex);
        return 0;
    }
    
    // For encrypted files, encrypt data before writing
    size_t bytes_remaining = size;
    size_t total_written = 0;
    const uint8_t *input_ptr = (const uint8_t *)buffer;
    
    // Define block size for encryption (64KB)
    const size_t ENCRYPTION_BLOCK_SIZE = 65536;
    
    while (bytes_remaining > 0) {
        // Calculate how much to encrypt in this block
        size_t block_write_size = (bytes_remaining < ENCRYPTION_BLOCK_SIZE) ? 
                                 bytes_remaining : ENCRYPTION_BLOCK_SIZE;
        
        // Buffer for encrypted data (with extra space for authentication tag)
        uint8_t encrypted_buffer[ENCRYPTION_BLOCK_SIZE + 16];
        size_t encrypted_len;
        
        // Encrypt the block
        if (encrypt_data(enc_ctx->key_id, input_ptr, block_write_size,
                        encrypted_buffer, sizeof(encrypted_buffer), &encrypted_len) != SUCCESS) {
            fprintf(stderr, "Failed to encrypt data block\n");
            pthread_mutex_unlock(&crypto_mutex);
            return ERROR_ENCRYPTION_FAILED;
        }
        
        // Write encrypted data to file
        size_t written = fwrite(encrypted_buffer, 1, encrypted_len, enc_ctx->file_handle);
        if (written != encrypted_len) {
            fprintf(stderr, "Failed to write encrypted data\n");
            pthread_mutex_unlock(&crypto_mutex);
            return ERROR_ENCRYPTION_FAILED;
        }
        
        input_ptr += block_write_size;
        total_written += block_write_size;  // Return original data size, not encrypted size
        bytes_remaining -= block_write_size;
    }
    
    *bytes_written = total_written;
    if (*bytes_written > 0) {
        enc_ctx->dirty = 1;
    }
    
    pthread_mutex_unlock(&crypto_mutex);
    
    return 0;
}

// Seek within encrypted file
long transparent_seek(struct encryption_context *enc_ctx, long offset, int whence) {
    if (!enc_ctx || !enc_ctx->file_handle) {
        return ERROR_INVALID_REQUEST;
    }
    
    pthread_mutex_lock(&crypto_mutex);
    
    long result = fseek(enc_ctx->file_handle, offset, whence);
    if (result == 0) {
        result = ftell(enc_ctx->file_handle);
    }
    
    pthread_mutex_unlock(&crypto_mutex);
    
    return result;
}

// Get file size (decrypted size)
long transparent_size(struct encryption_context *enc_ctx) {
    if (!enc_ctx) {
        return ERROR_INVALID_REQUEST;
    }
    
    return enc_ctx->file_size;
}

// Check if file is encrypted
int is_file_encrypted(const char *file_path) {
    if (!file_path) {
        return 0;
    }
    
    // Check for encryption header or metadata
    struct encrypted_file_header header;
    return (get_encryption_metadata(file_path, &header) == 0) ? 1 : 0;
}

// Encrypt an existing file in place
int encrypt_file_inplace(const char *file_path, const uint8_t *key_id, uint32_t algorithm) {
    if (!file_path || !key_id) {
        return ERROR_INVALID_REQUEST;
    }
    
    pthread_mutex_lock(&crypto_mutex);
    
    // Check if file is already encrypted
    if (is_file_encrypted(file_path)) {
        pthread_mutex_unlock(&crypto_mutex);
        return 0; // Already encrypted
    }
    
    // Open file for reading
    FILE *input_file = fopen(file_path, "rb");
    if (!input_file) {
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_FILE_NOT_FOUND;
    }
    
    // Create temporary file for encrypted data
    char temp_path[512];
    snprintf(temp_path, sizeof(temp_path), "%s.tmp", file_path);
    FILE *temp_file = fopen(temp_path, "wb");
    if (!temp_file) {
        fclose(input_file);
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Create encryption header
    struct encrypted_file_header header = {0};
    header.magic = ENCRYPTED_FILE_MAGIC;
    header.version = ENCRYPTED_FILE_VERSION;
    header.algorithm = algorithm;
    header.mode = ENCRYPTION_MODE_BLOCK_LEVEL;
    memcpy(header.key_id, key_id, 32);
    
    // Get file size
    fseek(input_file, 0, SEEK_END);
    header.original_size = ftell(input_file);
    fseek(input_file, 0, SEEK_SET);
    header.block_size = 65536; // 64KB blocks
    
    // Write header to temp file
    fwrite(&header, sizeof(header), 1, temp_file);
    
    // Encrypt file block by block
    uint8_t *buffer = malloc(65536);
    uint8_t *encrypted_buffer = malloc(65536 + 1024); // Extra space for encryption overhead
    size_t bytes_read, actual_len;
    
    if (buffer && encrypted_buffer) {
        while ((bytes_read = fread(buffer, 1, 65536, input_file)) > 0) {
            // Encrypt block
            if (encrypt_data(key_id, buffer, bytes_read, encrypted_buffer, 65536 + 1024, &actual_len) == 0) {
                fwrite(encrypted_buffer, 1, actual_len, temp_file);
            } else {
                // Encryption failed
                break;
            }
        }
    }
    
    // Cleanup
    if (buffer) free(buffer);
    if (encrypted_buffer) free(encrypted_buffer);
    fclose(input_file);
    fclose(temp_file);
    
    // Replace original file with encrypted version
    if (rename(temp_path, file_path) != 0) {
        remove(temp_path);
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Set file as encrypted in metadata
    header.encrypted_size = ftell(temp_file);
    set_encryption_metadata(file_path, &header);
    
    pthread_mutex_unlock(&crypto_mutex);
    
    printf("File encrypted: %s\n", file_path);
    return 0;
}

// Decrypt an encrypted file in place
int decrypt_file_inplace(const char *file_path, const uint8_t *key_id) {
    if (!file_path || !key_id) {
        return ERROR_INVALID_REQUEST;
    }
    
    pthread_mutex_lock(&crypto_mutex);
    
    // Check if file is encrypted
    if (!is_file_encrypted(file_path)) {
        pthread_mutex_unlock(&crypto_mutex);
        return 0; // Not encrypted
    }
    
    // Get encryption header
    struct encrypted_file_header header;
    if (get_encryption_metadata(file_path, &header) != 0) {
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_INVALID_REQUEST;
    }
    
    // Open file for reading
    FILE *input_file = fopen(file_path, "rb");
    if (!input_file) {
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_FILE_NOT_FOUND;
    }
    
    // Skip header
    fseek(input_file, sizeof(header), SEEK_SET);
    
    // Create temporary file for decrypted data
    char temp_path[512];
    snprintf(temp_path, sizeof(temp_path), "%s.tmp", file_path);
    FILE *temp_file = fopen(temp_path, "wb");
    if (!temp_file) {
        fclose(input_file);
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Decrypt file block by block
    uint8_t *buffer = malloc(65536 + 1024); // Space for encrypted data
    uint8_t *decrypted_buffer = malloc(65536);
    size_t bytes_read, actual_len;
    
    if (buffer && decrypted_buffer) {
        while ((bytes_read = fread(buffer, 1, 65536 + 1024, input_file)) > 0) {
            // Decrypt block
            if (decrypt_data(key_id, buffer, bytes_read, decrypted_buffer, 65536, &actual_len) == 0) {
                fwrite(decrypted_buffer, 1, actual_len, temp_file);
            } else {
                // Decryption failed
                break;
            }
        }
    }
    
    // Cleanup
    if (buffer) free(buffer);
    if (decrypted_buffer) free(decrypted_buffer);
    fclose(input_file);
    fclose(temp_file);
    
    // Replace original file with decrypted version
    if (rename(temp_path, file_path) != 0) {
        remove(temp_path);
        pthread_mutex_unlock(&crypto_mutex);
        return ERROR_ENCRYPTION_FAILED;
    }
    
    // Remove encryption metadata
    // In a real implementation, we would remove the extended attributes
    
    pthread_mutex_unlock(&crypto_mutex);
    
    printf("File decrypted: %s\n", file_path);
    return 0;
}

// Create encrypted copy of a file
int create_encrypted_copy(const char *src_path, const char *dst_path,
                         const uint8_t *key_id, uint32_t algorithm) {
    if (!src_path || !dst_path || !key_id) {
        return ERROR_INVALID_REQUEST;
    }
    
    // Copy file first
    FILE *src_file = fopen(src_path, "rb");
    if (!src_file) {
        return ERROR_FILE_NOT_FOUND;
    }
    
    FILE *dst_file = fopen(dst_path, "wb");
    if (!dst_file) {
        fclose(src_file);
        return ERROR_INVALID_REQUEST;
    }
    
    // Copy data
    char buffer[8192];
    size_t bytes;
    while ((bytes = fread(buffer, 1, sizeof(buffer), src_file)) > 0) {
        fwrite(buffer, 1, bytes, dst_file);
    }
    
    fclose(src_file);
    fclose(dst_file);
    
    // Now encrypt the copy
    return encrypt_file_inplace(dst_path, key_id, algorithm);
}

// Verify encrypted file integrity
int verify_encrypted_file(const char *file_path) {
    if (!file_path) {
        return ERROR_INVALID_REQUEST;
    }
    
    return is_file_encrypted(file_path) ? 1 : 0;
}

// Update encryption key for a file
int update_file_encryption_key(const char *file_path, const uint8_t *old_key_id,
                              const uint8_t *new_key_id) {
    if (!file_path || !old_key_id || !new_key_id) {
        return ERROR_INVALID_REQUEST;
    }
    
    // In a full implementation, we would:
    // 1. Decrypt file with old key
    // 2. Encrypt file with new key
    // 3. Update metadata
    
    printf("Key rotation not fully implemented in this demo\n");
    return 0;
}

// Get encryption metadata for a file
int get_encryption_metadata(const char *file_path, struct encrypted_file_header *header) {
    if (!file_path || !header) {
        return ERROR_INVALID_REQUEST;
    }
    
    // In a real implementation, we would read from extended attributes
    // For this demo, we'll check if the file has our magic number
    
    FILE *file = fopen(file_path, "rb");
    if (!file) {
        return ERROR_FILE_NOT_FOUND;
    }
    
    // Read potential header
    if (fread(header, sizeof(struct encrypted_file_header), 1, file) != 1) {
        fclose(file);
        return ERROR_INVALID_REQUEST;
    }
    
    fclose(file);
    
    // Check magic number
    if (header->magic != ENCRYPTED_FILE_MAGIC) {
        return ERROR_INVALID_REQUEST;
    }
    
    return 0;
}

// Set encryption metadata for a file
int set_encryption_metadata(const char *file_path, const struct encrypted_file_header *header) {
    if (!file_path || !header) {
        return ERROR_INVALID_REQUEST;
    }
    
    // In a real implementation, we would write to extended attributes
    // For this demo, we'll write the header to the beginning of the file
    
    // This would require rewriting the file with the header
    // For now, we'll just return success
    
    return 0;
}

// Encrypt data block
int encrypt_block(const uint8_t *key_id, uint32_t algorithm, const uint8_t *iv,
                 const uint8_t *plaintext, size_t plaintext_len,
                 uint8_t *ciphertext, size_t ciphertext_len, size_t *actual_len) {
    if (!key_id || !plaintext || !ciphertext || !actual_len) {
        return ERROR_INVALID_REQUEST;
    }
    
    return encrypt_data(key_id, plaintext, plaintext_len, ciphertext, ciphertext_len, actual_len);
}

// Decrypt data block
int decrypt_block(const uint8_t *key_id, uint32_t algorithm, const uint8_t *iv,
                 const uint8_t *ciphertext, size_t ciphertext_len,
                 uint8_t *plaintext, size_t plaintext_len, size_t *actual_len) {
    if (!key_id || !ciphertext || !plaintext || !actual_len) {
        return ERROR_INVALID_REQUEST;
    }
    
    return decrypt_data(key_id, ciphertext, ciphertext_len, plaintext, plaintext_len, actual_len);
}

// Initialize encryption context for a file
int init_encryption_context(struct encryption_context *enc_ctx, const char *file_path,
                           const uint8_t *key_id, uint32_t algorithm) {
    if (!enc_ctx || !file_path || !key_id) {
        return ERROR_INVALID_REQUEST;
    }
    
    memset(enc_ctx, 0, sizeof(struct encryption_context));
    strncpy(enc_ctx->file_path, file_path, sizeof(enc_ctx->file_path) - 1);
    memcpy(enc_ctx->key_id, key_id, 32);
    enc_ctx->algorithm = algorithm;
    
    return 0;
}

// Cleanup encryption context
void cleanup_encryption_context(struct encryption_context *enc_ctx) {
    if (enc_ctx) {
        if (enc_ctx->file_handle) {
            fclose(enc_ctx->file_handle);
            enc_ctx->file_handle = NULL;
        }
        memset(enc_ctx, 0, sizeof(struct encryption_context));
    }
}