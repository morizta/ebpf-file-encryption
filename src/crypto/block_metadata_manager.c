#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/xattr.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>

#include "block_metadata.h"

// Extended attribute name for block metadata
#define BLOCK_METADATA_XATTR "user.cte.blocks"
#define MAX_BLOCKS 16777216  // Support up to 1TB files (64KB blocks)

// Block metadata structure stored in xattr
struct file_block_metadata {
    uint32_t magic;              // Magic number for validation
    uint32_t version;            // Metadata version
    uint64_t file_size;          // Original file size
    uint32_t block_size;         // Block size (typically 65536)
    uint32_t total_blocks;       // Total number of blocks
    uint64_t created_time;       // When metadata was created
    uint64_t modified_time;      // Last modification
    uint8_t  key_id[32];        // Encryption key identifier
    uint8_t  file_hash[32];     // File integrity hash
    uint32_t encrypted_bitmap_size; // Size of encrypted blocks bitmap
    // Followed by: uint8_t encrypted_bitmap[bitmap_size]
} __attribute__((packed));

#define METADATA_MAGIC 0x43544531  // "CTE1" in hex

// In-memory block cache for performance
struct block_cache_entry {
    uint64_t inode;
    uint32_t block_number;
    uint64_t last_access;
    uint8_t  status;            // 0=plaintext, 1=encrypted, 2=decrypting
    uint8_t  dirty;             // Needs to be written back
    struct block_cache_entry *next;
};

static struct block_cache_entry *block_cache[1024] = {0}; // Hash table
static pthread_mutex_t cache_mutex = PTHREAD_MUTEX_INITIALIZER;

// Initialize block metadata for a file
int block_metadata_init(const char *filepath, uint64_t file_size, uint32_t block_size) {
    struct stat st;
    if (stat(filepath, &st) != 0) {
        perror("stat");
        return -1;
    }
    
    uint32_t total_blocks = (file_size + block_size - 1) / block_size;
    uint32_t bitmap_size = (total_blocks + 7) / 8;  // Bits to bytes
    
    // Allocate metadata structure + bitmap
    size_t metadata_size = sizeof(struct file_block_metadata) + bitmap_size;
    struct file_block_metadata *metadata = calloc(1, metadata_size);
    if (!metadata) {
        return -ENOMEM;
    }
    
    // Initialize metadata
    metadata->magic = METADATA_MAGIC;
    metadata->version = 1;
    metadata->file_size = file_size;
    metadata->block_size = block_size;
    metadata->total_blocks = total_blocks;
    metadata->created_time = time(NULL);
    metadata->modified_time = metadata->created_time;
    metadata->encrypted_bitmap_size = bitmap_size;
    
    // Generate placeholder key ID (in real system, get from key manager)
    snprintf((char*)metadata->key_id, 32, "key_%lu_%u", st.st_ino, (uint32_t)time(NULL));
    
    // Initially all blocks are unencrypted (bitmap = 0)
    // The bitmap follows the metadata structure
    
    // Store metadata in extended attribute
    int result = setxattr(filepath, BLOCK_METADATA_XATTR, metadata, metadata_size, 0);
    if (result != 0) {
        perror("setxattr");
        free(metadata);
        return -1;
    }
    
    printf("Block metadata initialized for %s:\n", filepath);
    printf("  File size: %lu bytes\n", file_size);
    printf("  Block size: %u bytes\n", block_size);
    printf("  Total blocks: %u\n", total_blocks);
    printf("  Metadata size: %zu bytes\n", metadata_size);
    
    free(metadata);
    return 0;
}

// Get block metadata from file
struct file_block_metadata* block_metadata_get(const char *filepath) {
    // First, get the size of the metadata
    ssize_t attr_size = getxattr(filepath, BLOCK_METADATA_XATTR, NULL, 0);
    if (attr_size <= 0) {
        if (errno == ENODATA) {
            printf("No block metadata found for %s\n", filepath);
        } else {
            perror("getxattr size");
        }
        return NULL;
    }
    
    // Allocate buffer and read metadata
    struct file_block_metadata *metadata = malloc(attr_size);
    if (!metadata) {
        return NULL;
    }
    
    ssize_t result = getxattr(filepath, BLOCK_METADATA_XATTR, metadata, attr_size);
    if (result != attr_size) {
        perror("getxattr data");
        free(metadata);
        return NULL;
    }
    
    // Validate metadata
    if (metadata->magic != METADATA_MAGIC) {
        printf("Invalid metadata magic number\n");
        free(metadata);
        return NULL;
    }
    
    return metadata;
}

// Check if a specific block is encrypted
int block_is_encrypted(const char *filepath, uint32_t block_number) {
    struct file_block_metadata *metadata = block_metadata_get(filepath);
    if (!metadata) {
        return -1;
    }
    
    if (block_number >= metadata->total_blocks) {
        printf("Block number %u exceeds total blocks %u\n", block_number, metadata->total_blocks);
        free(metadata);
        return -1;
    }
    
    // Get bitmap (follows the metadata structure)
    uint8_t *bitmap = (uint8_t*)metadata + sizeof(struct file_block_metadata);
    
    // Check bit in bitmap
    uint32_t byte_index = block_number / 8;
    uint32_t bit_index = block_number % 8;
    int is_encrypted = (bitmap[byte_index] & (1 << bit_index)) != 0;
    
    free(metadata);
    return is_encrypted;
}

// Mark a block as encrypted
int block_set_encrypted(const char *filepath, uint32_t block_number, int encrypted) {
    struct file_block_metadata *metadata = block_metadata_get(filepath);
    if (!metadata) {
        return -1;
    }
    
    if (block_number >= metadata->total_blocks) {
        printf("Block number %u exceeds total blocks %u\n", block_number, metadata->total_blocks);
        free(metadata);
        return -1;
    }
    
    // Get bitmap
    uint8_t *bitmap = (uint8_t*)metadata + sizeof(struct file_block_metadata);
    
    // Set/clear bit in bitmap
    uint32_t byte_index = block_number / 8;
    uint32_t bit_index = block_number % 8;
    
    if (encrypted) {
        bitmap[byte_index] |= (1 << bit_index);
    } else {
        bitmap[byte_index] &= ~(1 << bit_index);
    }
    
    // Update modification time
    metadata->modified_time = time(NULL);
    
    // Write updated metadata back to file
    size_t metadata_size = sizeof(struct file_block_metadata) + metadata->encrypted_bitmap_size;
    int result = setxattr(filepath, BLOCK_METADATA_XATTR, metadata, metadata_size, 0);
    
    free(metadata);
    
    if (result != 0) {
        perror("setxattr update");
        return -1;
    }
    
    return 0;
}

// Get block encryption statistics
void block_get_stats(const char *filepath) {
    struct file_block_metadata *metadata = block_metadata_get(filepath);
    if (!metadata) {
        printf("No metadata found for %s\n", filepath);
        return;
    }
    
    // Count encrypted blocks
    uint8_t *bitmap = (uint8_t*)metadata + sizeof(struct file_block_metadata);
    uint32_t encrypted_count = 0;
    
    for (uint32_t i = 0; i < metadata->total_blocks; i++) {
        uint32_t byte_index = i / 8;
        uint32_t bit_index = i % 8;
        if (bitmap[byte_index] & (1 << bit_index)) {
            encrypted_count++;
        }
    }
    
    printf("Block Statistics for %s:\n", filepath);
    printf("  File size: %lu bytes (%.2f MB)\n", 
           metadata->file_size, metadata->file_size / (1024.0 * 1024.0));
    printf("  Block size: %u bytes (%.0f KB)\n", 
           metadata->block_size, metadata->block_size / 1024.0);
    printf("  Total blocks: %u\n", metadata->total_blocks);
    printf("  Encrypted blocks: %u (%.1f%%)\n", 
           encrypted_count, (100.0 * encrypted_count) / metadata->total_blocks);
    printf("  Plaintext blocks: %u (%.1f%%)\n", 
           metadata->total_blocks - encrypted_count, 
           (100.0 * (metadata->total_blocks - encrypted_count)) / metadata->total_blocks);
    printf("  Key ID: %.32s\n", metadata->key_id);
    printf("  Created: %s", ctime((time_t*)&metadata->created_time));
    printf("  Modified: %s", ctime((time_t*)&metadata->modified_time));
    
    free(metadata);
}

// Cache management functions
static uint32_t cache_hash(uint64_t inode, uint32_t block_num) {
    return (inode ^ block_num) % 1024;
}

// Add block to cache
void block_cache_add(uint64_t inode, uint32_t block_num, uint8_t status) {
    pthread_mutex_lock(&cache_mutex);
    
    uint32_t hash = cache_hash(inode, block_num);
    
    // Check if already in cache
    struct block_cache_entry *entry = block_cache[hash];
    while (entry) {
        if (entry->inode == inode && entry->block_number == block_num) {
            // Update existing entry
            entry->status = status;
            entry->last_access = time(NULL);
            pthread_mutex_unlock(&cache_mutex);
            return;
        }
        entry = entry->next;
    }
    
    // Add new entry
    entry = malloc(sizeof(struct block_cache_entry));
    if (entry) {
        entry->inode = inode;
        entry->block_number = block_num;
        entry->status = status;
        entry->last_access = time(NULL);
        entry->dirty = 0;
        entry->next = block_cache[hash];
        block_cache[hash] = entry;
    }
    
    pthread_mutex_unlock(&cache_mutex);
}

// Check cache for block status
int block_cache_get_status(uint64_t inode, uint32_t block_num) {
    pthread_mutex_lock(&cache_mutex);
    
    uint32_t hash = cache_hash(inode, block_num);
    struct block_cache_entry *entry = block_cache[hash];
    
    while (entry) {
        if (entry->inode == inode && entry->block_number == block_num) {
            int status = entry->status;
            entry->last_access = time(NULL);
            pthread_mutex_unlock(&cache_mutex);
            return status;
        }
        entry = entry->next;
    }
    
    pthread_mutex_unlock(&cache_mutex);
    return -1;  // Not in cache
}

// Demonstrate the block metadata system
int main(int argc, char *argv[]) {
    if (argc != 2) {
        printf("Usage: %s <filepath>\n", argv[0]);
        printf("This program demonstrates block metadata management\n");
        return 1;
    }
    
    const char *filepath = argv[1];
    
    printf("=== Block Metadata Management Demo ===\n\n");
    
    // Check if file exists
    struct stat st;
    if (stat(filepath, &st) != 0) {
        printf("Creating demo file: %s\n", filepath);
        FILE *f = fopen(filepath, "w");
        if (!f) {
            perror("fopen");
            return 1;
        }
        
        // Create a 1MB test file
        for (int i = 0; i < 1024; i++) {
            fwrite("This is test data for block encryption demonstration. ", 1, 54, f);
        }
        fclose(f);
        stat(filepath, &st);
    }
    
    printf("1. Initializing block metadata...\n");
    if (block_metadata_init(filepath, st.st_size, 65536) != 0) {
        printf("Failed to initialize metadata\n");
        return 1;
    }
    
    printf("\n2. Getting initial statistics...\n");
    block_get_stats(filepath);
    
    printf("\n3. Simulating block encryption...\n");
    // Encrypt some blocks
    int blocks_to_encrypt[] = {0, 1, 5, 10, 15};
    for (int i = 0; i < 5; i++) {
        int block_num = blocks_to_encrypt[i];
        printf("Encrypting block %d...\n", block_num);
        block_set_encrypted(filepath, block_num, 1);
        
        // Add to cache
        block_cache_add(st.st_ino, block_num, 1);  // 1 = encrypted
    }
    
    printf("\n4. Updated statistics after encryption...\n");
    block_get_stats(filepath);
    
    printf("\n5. Testing block status queries...\n");
    for (int i = 0; i < 20; i++) {
        int encrypted = block_is_encrypted(filepath, i);
        int cached_status = block_cache_get_status(st.st_ino, i);
        
        printf("Block %2d: %s", i, encrypted ? "ENCRYPTED" : "PLAINTEXT");
        if (cached_status >= 0) {
            printf(" (cached: %s)", cached_status ? "ENCRYPTED" : "PLAINTEXT");
        }
        printf("\n");
    }
    
    printf("\n=== Demo Complete ===\n");
    printf("Block metadata is now stored in file's extended attributes\n");
    printf("Cache provides fast access to frequently used block status\n");
    
    return 0;
}