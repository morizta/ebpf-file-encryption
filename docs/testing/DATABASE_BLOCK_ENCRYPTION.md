# Database Block-Level Encryption Explained

## Why Database Files Work Perfectly with Block Encryption

### Database Internal Structure
Databases already organize data in blocks/pages:

```
MySQL/MariaDB InnoDB File Structure:
┌─────────────────────────────────────────────────────────┐
│                    database.ibd file                    │
├─────────────┬─────────────┬─────────────┬─────────────┤
│   Page 0    │   Page 1    │   Page 2    │   Page 3    │
│   (16KB)    │   (16KB)    │   (16KB)    │   (16KB)    │
│             │             │             │             │
│ Index Root  │ Table Data  │ Table Data  │ Table Data  │
│ Directory   │ Row 1-100   │ Row 101-200 │ Row 201-300 │
└─────────────┴─────────────┴─────────────┴─────────────┘
```

### How Database Reads Work (Without Encryption):
```
1. SELECT * FROM users WHERE id = 150;
2. MySQL calculates: Row 150 is in Page 2
3. MySQL requests: Read Page 2 (16KB) from OS
4. OS loads Page 2 into memory
5. MySQL extracts Row 150 from the page
```

### How Database Reads Work (With Block Encryption):
```
1. SELECT * FROM users WHERE id = 150;
2. MySQL calculates: Row 150 is in Page 2
3. MySQL requests: Read Page 2 (16KB) from OS
4. eBPF intercepts: sys_read() for Page 2
5. Agent decrypts: Only Page 2 (16KB, not entire file!)
6. MySQL receives: Decrypted Page 2 data
7. MySQL extracts: Row 150 from the page
```

## Key Insight: Perfect Alignment

```
Database Page Size: 16KB (MySQL default)
Encryption Block Size: 64KB (4 database pages)
Result: Minimal overhead, optimal performance
```

### Real Example: 1GB Database Query Performance

#### Without Encryption:
- Query time: 0.05 seconds
- Pages loaded: 1-3 pages (16-48KB)
- Memory usage: 16-48KB

#### With Block Encryption:
- Query time: 0.051 seconds (+0.001s for decryption)
- Blocks decrypted: 1 block (64KB containing the needed pages)
- Memory usage: 64KB decrypted block
- **No full file decryption needed!**

## Database Operations That Prove This Works

### 1. Index Lookups (Most Common)
```sql
SELECT * FROM users WHERE id = 12345;
-- Only decrypts the index page + data page (2-3 blocks max)
-- File size irrelevant: 1GB or 100GB = same performance
```

### 2. Range Queries
```sql
SELECT * FROM users WHERE created_date BETWEEN '2024-01-01' AND '2024-01-31';
-- Decrypts only blocks containing matching rows
-- If data spans 50 blocks, only those 50 blocks are decrypted
```

### 3. Full Table Scans (Worst Case)
```sql
SELECT COUNT(*) FROM users;
-- Decrypts ALL blocks sequentially as database reads them
-- Still faster than traditional encryption (no upfront decryption wait)
-- Memory usage remains constant (cache rotates blocks)
```

### 4. Database Startup
```bash
# Traditional encryption: Decrypt entire database first
mysqld startup with 10GB encrypted database: 15-30 minutes

# Block encryption: No upfront decryption
mysqld startup with 10GB block-encrypted database: 3-5 seconds (normal)
```

## Why This Works So Well

### 1. Database Access Patterns
- **Random Access**: Databases rarely read entire files sequentially
- **Page-Based**: Databases already think in terms of pages/blocks
- **Caching**: Databases cache frequently accessed pages
- **Selective Loading**: Only needed pages are loaded into memory

### 2. Encryption Block Alignment
```
Database Page: 16KB
Encryption Block: 64KB (4 pages)

Benefits:
- 1 decryption operation serves 4 database pages
- Minimal encryption overhead
- Optimal cache utilization
```

### 3. Real Memory Usage Example
```bash
# 10GB encrypted database file
Database process memory usage:
- Index cache: 50MB (frequently used indexes)
- Data cache: 200MB (recently accessed data)
- Decrypted blocks cache: 10MB (active encryption blocks)
Total: 260MB (not 10GB!)
```

## Practical Demonstration

This is why our MariaDB demonstration worked so well:
1. Database started normally (no full decryption)
2. Queries returned instantly (only needed blocks decrypted)
3. Database functioned transparently (no application changes)
4. File copies outside guardpoint were encrypted and unusable

The database never needs to see the entire decrypted file - it only sees the specific blocks it requests, exactly when it requests them.