#ifndef TRANSPARENT_ENCRYPTION_H
#define TRANSPARENT_ENCRYPTION_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include "../include/file_encryption.h"

// Encryption modes
#define ENCRYPTION_MODE_NONE 0
#define ENCRYPTION_MODE_TRANSPARENT 1
#define ENCRYPTION_MODE_FULL_FILE 2
#define ENCRYPTION_MODE_BLOCK_LEVEL 3

// File header for encrypted files
struct encrypted_file_header {
    uint32_t magic;                         // Magic number to identify encrypted files
    uint32_t version;                       // Encryption format version
    uint32_t algorithm;                     // Encryption algorithm used
    uint32_t mode;                          // Encryption mode
    uint64_t original_size;                 // Original file size
    uint64_t encrypted_size;                // Encrypted data size
    uint8_t key_id[32];                     // Key identifier
    uint8_t iv[IV_SIZE];                    // Initialization vector
    uint32_t block_size;                    // Encryption block size
    uint32_t header_checksum;               // Header checksum
    uint8_t reserved[32];                   // Reserved for future use
};

#define ENCRYPTED_FILE_MAGIC 0x454E4352     // "ENCR"
#define ENCRYPTED_FILE_VERSION 1
#define ENCRYPTED_HEADER_SIZE sizeof(struct encrypted_file_header)

// Transparent encryption context
struct encryption_context {
    uint8_t key_id[32];                     // Key identifier
    uint8_t key[ENCRYPTION_KEY_SIZE];       // Encryption key
    uint8_t iv[IV_SIZE];                    // Initialization vector
    uint32_t algorithm;                     // Encryption algorithm
    uint32_t mode;                          // Encryption mode
    uint64_t file_size;                     // File size
    FILE *file_handle;                      // File handle
    char file_path[MAX_FILENAME_LEN];       // File path
    uint8_t is_encrypted;                   // 1 if file is encrypted
    uint8_t dirty;                          // 1 if data needs to be written
    void *crypto_ctx;                       // Crypto library context
};

// I/O operation context
struct io_context {
    uint32_t operation;                     // Read/write operation
    uint64_t offset;                        // File offset
    size_t size;                            // Data size
    void *buffer;                           // Data buffer
    struct encryption_context *enc_ctx;    // Encryption context
};

// Function prototypes

/**
 * Initialize transparent encryption system
 * @return 0 on success, negative on error
 */
int init_transparent_encryption(void);

/**
 * Cleanup transparent encryption system
 */
void cleanup_transparent_encryption(void);

/**
 * Open file with transparent encryption
 * @param file_path Path to the file
 * @param mode File open mode
 * @param process_name Name of the requesting process
 * @param enc_ctx Encryption context to initialize
 * @return 0 on success, negative on error
 */
int transparent_open(const char *file_path, const char *mode, const char *process_name,
                    struct encryption_context *enc_ctx);

/**
 * Close file with transparent encryption
 * @param enc_ctx Encryption context
 * @return 0 on success, negative on error
 */
int transparent_close(struct encryption_context *enc_ctx);

/**
 * Read data with transparent decryption
 * @param enc_ctx Encryption context
 * @param buffer Buffer to store decrypted data
 * @param size Number of bytes to read
 * @param offset File offset
 * @param bytes_read Actual number of bytes read
 * @return 0 on success, negative on error
 */
int transparent_read(struct encryption_context *enc_ctx, void *buffer, size_t size,
                    uint64_t offset, size_t *bytes_read);

/**
 * Write data with transparent encryption
 * @param enc_ctx Encryption context
 * @param buffer Buffer containing data to encrypt and write
 * @param size Number of bytes to write
 * @param offset File offset
 * @param bytes_written Actual number of bytes written
 * @return 0 on success, negative on error
 */
int transparent_write(struct encryption_context *enc_ctx, const void *buffer, size_t size,
                     uint64_t offset, size_t *bytes_written);

/**
 * Seek within encrypted file
 * @param enc_ctx Encryption context
 * @param offset File offset
 * @param whence Seek origin (SEEK_SET, SEEK_CUR, SEEK_END)
 * @return New file position on success, negative on error
 */
long transparent_seek(struct encryption_context *enc_ctx, long offset, int whence);

/**
 * Get file size (decrypted size)
 * @param enc_ctx Encryption context
 * @return File size on success, negative on error
 */
long transparent_size(struct encryption_context *enc_ctx);

/**
 * Check if file is encrypted
 * @param file_path Path to the file
 * @return 1 if encrypted, 0 if not, negative on error
 */
int is_file_encrypted(const char *file_path);

/**
 * Encrypt an existing file in place
 * @param file_path Path to the file
 * @param key_id Key identifier for encryption
 * @param algorithm Encryption algorithm
 * @return 0 on success, negative on error
 */
int encrypt_file_inplace(const char *file_path, const uint8_t *key_id, uint32_t algorithm);

/**
 * Decrypt an encrypted file in place
 * @param file_path Path to the encrypted file
 * @param key_id Key identifier for decryption
 * @return 0 on success, negative on error
 */
int decrypt_file_inplace(const char *file_path, const uint8_t *key_id);

/**
 * Create encrypted copy of a file
 * @param src_path Source file path
 * @param dst_path Destination file path
 * @param key_id Key identifier for encryption
 * @param algorithm Encryption algorithm
 * @return 0 on success, negative on error
 */
int create_encrypted_copy(const char *src_path, const char *dst_path,
                         const uint8_t *key_id, uint32_t algorithm);

/**
 * Verify encrypted file integrity
 * @param file_path Path to the encrypted file
 * @return 1 if valid, 0 if corrupted, negative on error
 */
int verify_encrypted_file(const char *file_path);

/**
 * Update encryption key for a file
 * @param file_path Path to the encrypted file
 * @param old_key_id Old key identifier
 * @param new_key_id New key identifier
 * @return 0 on success, negative on error
 */
int update_file_encryption_key(const char *file_path, const uint8_t *old_key_id,
                              const uint8_t *new_key_id);

/**
 * Get encryption metadata for a file
 * @param file_path Path to the file
 * @param header Buffer to store encryption header
 * @return 0 on success, negative on error
 */
int get_encryption_metadata(const char *file_path, struct encrypted_file_header *header);

/**
 * Set encryption metadata for a file
 * @param file_path Path to the file
 * @param header Encryption header to write
 * @return 0 on success, negative on error
 */
int set_encryption_metadata(const char *file_path, const struct encrypted_file_header *header);

/**
 * Encrypt data block
 * @param key_id Key identifier
 * @param algorithm Encryption algorithm
 * @param iv Initialization vector
 * @param plaintext Input plaintext data
 * @param plaintext_len Length of plaintext
 * @param ciphertext Output buffer for ciphertext
 * @param ciphertext_len Length of output buffer
 * @param actual_len Actual length of ciphertext
 * @return 0 on success, negative on error
 */
int encrypt_block(const uint8_t *key_id, uint32_t algorithm, const uint8_t *iv,
                 const uint8_t *plaintext, size_t plaintext_len,
                 uint8_t *ciphertext, size_t ciphertext_len, size_t *actual_len);

/**
 * Decrypt data block
 * @param key_id Key identifier
 * @param algorithm Encryption algorithm
 * @param iv Initialization vector
 * @param ciphertext Input ciphertext data
 * @param ciphertext_len Length of ciphertext
 * @param plaintext Output buffer for plaintext
 * @param plaintext_len Length of output buffer
 * @param actual_len Actual length of plaintext
 * @return 0 on success, negative on error
 */
int decrypt_block(const uint8_t *key_id, uint32_t algorithm, const uint8_t *iv,
                 const uint8_t *ciphertext, size_t ciphertext_len,
                 uint8_t *plaintext, size_t plaintext_len, size_t *actual_len);

/**
 * Initialize encryption context for a file
 * @param enc_ctx Encryption context to initialize
 * @param file_path File path
 * @param key_id Key identifier
 * @param algorithm Encryption algorithm
 * @return 0 on success, negative on error
 */
int init_encryption_context(struct encryption_context *enc_ctx, const char *file_path,
                           const uint8_t *key_id, uint32_t algorithm);

/**
 * Cleanup encryption context
 * @param enc_ctx Encryption context to cleanup
 */
void cleanup_encryption_context(struct encryption_context *enc_ctx);

#endif /* TRANSPARENT_ENCRYPTION_H */