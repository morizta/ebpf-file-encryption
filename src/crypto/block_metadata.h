#ifndef BLOCK_METADATA_H
#define BLOCK_METADATA_H

#include <stdint.h>
#include <pthread.h>

// Block status constants
#define BLOCK_STATUS_PLAINTEXT  0
#define BLOCK_STATUS_ENCRYPTED  1
#define BLOCK_STATUS_DECRYPTING 2
#define BLOCK_STATUS_ENCRYPTING 3

// Function prototypes for block metadata management

/**
 * Initialize block metadata for a file
 * @param filepath Path to the file
 * @param file_size Size of the file in bytes
 * @param block_size Size of each block (typically 65536)
 * @return 0 on success, -1 on error
 */
int block_metadata_init(const char *filepath, uint64_t file_size, uint32_t block_size);

/**
 * Get block metadata structure from file
 * @param filepath Path to the file
 * @return Pointer to metadata structure (caller must free), NULL on error
 */
struct file_block_metadata* block_metadata_get(const char *filepath);

/**
 * Check if a specific block is encrypted
 * @param filepath Path to the file
 * @param block_number Block number to check (0-based)
 * @return 1 if encrypted, 0 if plaintext, -1 on error
 */
int block_is_encrypted(const char *filepath, uint32_t block_number);

/**
 * Mark a block as encrypted or plaintext
 * @param filepath Path to the file
 * @param block_number Block number to update
 * @param encrypted 1 to mark as encrypted, 0 for plaintext
 * @return 0 on success, -1 on error
 */
int block_set_encrypted(const char *filepath, uint32_t block_number, int encrypted);

/**
 * Get encryption statistics for a file
 * @param filepath Path to the file
 */
void block_get_stats(const char *filepath);

/**
 * Add block status to in-memory cache
 * @param inode File inode number
 * @param block_num Block number
 * @param status Block status (BLOCK_STATUS_*)
 */
void block_cache_add(uint64_t inode, uint32_t block_num, uint8_t status);

/**
 * Get block status from cache
 * @param inode File inode number
 * @param block_num Block number
 * @return Block status or -1 if not in cache
 */
int block_cache_get_status(uint64_t inode, uint32_t block_num);

#endif // BLOCK_METADATA_H