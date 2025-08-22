# Block Metadata Management in Transparent Encryption

## Question: Who keeps the block information?

**Answer**: Multiple components work together to maintain block metadata, with different responsibilities:

## 1. File System Extended Attributes (Primary Storage)

The **file system itself** stores most block metadata using extended attributes (xattrs):

```c
// Example block metadata stored in file xattrs
struct block_metadata {
    uint64_t file_size;           // Original file size
    uint32_t block_size;          // Block size (typically 64KB)
    uint32_t total_blocks;        // Total number of blocks
    uint8_t  encryption_version;  // Encryption algorithm version
    uint8_t  key_id[32];         // Reference to encryption key
    uint64_t creation_time;       // When encryption was applied
    uint32_t encrypted_blocks[];  // Bitmap: which blocks are encrypted
};
```

### Storage Location:
- **Linux**: `user.cte.metadata` extended attribute
- **Windows**: Alternate Data Stream (ADS)
- **Persistent**: Survives file moves, renames, system reboots

## 2. CTE Agent In-Memory Cache (Performance)

The **CTE agent** maintains a fast in-memory cache for active files:

```c
// In-memory block cache entry
struct cached_block_info {
    char filepath[PATH_MAX];
    uint64_t file_inode;
    uint32_t block_number;
    uint64_t last_access;
    uint8_t  encryption_status;   // PLAINTEXT, ENCRYPTED, DECRYPTING
    uint8_t  block_hash[32];     // Integrity verification
    void*    cached_data;        // Decrypted block data (if cached)
};
```

### Cache Benefits:
- **Fast lookup**: No filesystem xattr reads
- **Block status**: Real-time encryption state
- **Performance**: Avoid repeated decryption

## 3. Kernel Module State (eBPF Maps)

The **eBPF kernel module** tracks real-time block access:

```c
// eBPF map for tracking block access
struct bpf_map_def SEC("maps") block_access_map = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = sizeof(struct block_key),
    .value_size = sizeof(struct block_access_info),
    .max_entries = 65536,
};

struct block_key {
    uint64_t inode;
    uint32_t block_num;
};

struct block_access_info {
    uint64_t last_access_time;
    uint32_t access_count;
    uint16_t process_count;
    uint8_t  current_state;  // READING, WRITING, ENCRYPTING
};
```

## 4. Detailed Implementation Example

Let me show you a complete block metadata system: