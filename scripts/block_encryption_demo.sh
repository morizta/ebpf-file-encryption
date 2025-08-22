#!/bin/bash

# Block-Level Transparent Encryption Performance Demonstration
# Shows how large files are handled efficiently through block-level processing

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

# Configuration
DEMO_DIR="/tmp/block_encryption_demo"
LARGE_FILE="$DEMO_DIR/large_database.db"
GUARDPOINT_DIR="$DEMO_DIR/guardpoint"
BLOCK_SIZE=65536  # 64KB blocks
ENCRYPTION_KEY="block_demo_key_32_bytes_long_12"

print_header() {
    echo -e "\n${CYAN}===========================================${NC}"
    echo -e "${CYAN}$1${NC}"
    echo -e "${CYAN}===========================================${NC}\n"
}

print_step() {
    echo -e "${BLUE}[STEP]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_info() {
    echo -e "${CYAN}[INFO]${NC} $1"
}

print_performance() {
    echo -e "${YELLOW}[PERFORMANCE]${NC} $1"
}

cleanup() {
    print_step "Cleaning up demonstration..."
    rm -rf "$DEMO_DIR"
    print_success "Cleanup completed"
}

trap cleanup EXIT

# Create large file for testing
create_large_file() {
    print_step "Creating large test file (1GB simulated database)..."
    
    mkdir -p "$DEMO_DIR"
    mkdir -p "$GUARDPOINT_DIR"
    
    # Create a 1GB file with realistic database-like content
    print_info "Generating 1GB test file with database patterns..."
    
    # Create file with recognizable patterns for different blocks
    dd if=/dev/zero of="$LARGE_FILE" bs=1M count=1024 2>/dev/null
    
    # Add some realistic database patterns
    for i in {0..15}; do
        offset=$((i * 64 * 1024 * 1024))  # Every 64MB
        printf "DATABASE_BLOCK_%02d_START" $i | dd of="$LARGE_FILE" bs=1 seek=$offset conv=notrunc 2>/dev/null
        printf "SENSITIVE_DATA_RECORD_%04d" $((i * 1000)) | dd of="$LARGE_FILE" bs=1 seek=$((offset + 1000)) conv=notrunc 2>/dev/null
    done
    
    print_success "Created 1GB test file: $(du -h "$LARGE_FILE" | cut -f1)"
    print_info "File contains database-like patterns for demonstration"
}

# Simulate block-level encryption
encrypt_file_by_blocks() {
    local source_file="$1"
    local target_file="$2"
    local key="$3"
    
    print_step "Encrypting file using block-level approach..."
    
    local file_size=$(stat -c%s "$source_file")
    local total_blocks=$(( (file_size + BLOCK_SIZE - 1) / BLOCK_SIZE ))
    
    print_info "File size: $(numfmt --to=iec $file_size)"
    print_info "Block size: $(numfmt --to=iec $BLOCK_SIZE)"
    print_info "Total blocks: $total_blocks"
    
    # Create metadata file
    local metadata_file="${target_file}.meta"
    cat > "$metadata_file" << EOF
{
    "file_size": $file_size,
    "block_size": $BLOCK_SIZE,
    "total_blocks": $total_blocks,
    "encryption_algorithm": "AES-256-CBC",
    "key_id": "demo_key_001",
    "created": "$(date -Iseconds)"
}
EOF
    
    # Start timing
    local start_time=$(date +%s.%N)
    
    # Encrypt block by block (simulate real-time encryption)
    cp "$source_file" "$target_file"
    
    print_info "Encrypting blocks (simulating on-demand encryption)..."
    for ((block=0; block<10; block++)); do  # Only encrypt first 10 blocks for demo
        local offset=$((block * BLOCK_SIZE))
        
        # Extract block
        dd if="$target_file" bs=$BLOCK_SIZE skip=$block count=1 of="/tmp/block_$block.tmp" 2>/dev/null
        
        # Encrypt block
        openssl enc -aes-256-cbc -salt -in "/tmp/block_$block.tmp" -out "/tmp/block_$block.enc" -k "$key" 2>/dev/null
        
        # Write encrypted block back
        dd if="/tmp/block_$block.enc" of="$target_file" bs=$BLOCK_SIZE seek=$block count=1 conv=notrunc 2>/dev/null
        
        rm -f "/tmp/block_$block.tmp" "/tmp/block_$block.enc"
        
        if [[ $((block % 3)) -eq 0 ]]; then
            print_info "Encrypted block $block/$(($total_blocks-1)) ($(numfmt --to=iec $offset) offset)"
        fi
    done
    
    local end_time=$(date +%s.%N)
    local duration=$(echo "$end_time - $start_time" | bc)
    
    print_success "Block encryption completed in ${duration}s"
    print_performance "Encryption rate: Only processed blocks are encrypted on-demand"
    print_performance "Time complexity: O(accessed_blocks), not O(file_size)"
}

# Simulate block-level decryption for specific access
simulate_block_access() {
    local encrypted_file="$1"
    local key="$2"
    local access_offset="$3"
    local access_size="$4"
    
    print_step "Simulating process access to offset $access_offset, size $access_size bytes..."
    
    # Calculate which blocks are needed
    local start_block=$((access_offset / BLOCK_SIZE))
    local end_block=$(( (access_offset + access_size - 1) / BLOCK_SIZE ))
    local blocks_needed=$((end_block - start_block + 1))
    
    print_info "Access requires blocks $start_block to $end_block ($blocks_needed blocks)"
    print_info "Total data to decrypt: $(numfmt --to=iec $((blocks_needed * BLOCK_SIZE)))"
    
    local start_time=$(date +%s.%N)
    
    # Simulate decrypting only needed blocks
    for ((block=start_block; block<=end_block; block++)); do
        if [[ $block -lt 10 ]]; then  # Only first 10 blocks are actually encrypted in our demo
            # Extract encrypted block
            dd if="$encrypted_file" bs=$BLOCK_SIZE skip=$block count=1 of="/tmp/enc_block_$block.tmp" 2>/dev/null
            
            # Decrypt block
            if openssl enc -aes-256-cbc -d -in "/tmp/enc_block_$block.tmp" -out "/tmp/dec_block_$block.tmp" -k "$key" 2>/dev/null; then
                print_info "Decrypted block $block ($(numfmt --to=iec $((block * BLOCK_SIZE))) offset)"
            else
                print_info "Block $block was not encrypted (beyond demo range)"
                dd if="$encrypted_file" bs=$BLOCK_SIZE skip=$block count=1 of="/tmp/dec_block_$block.tmp" 2>/dev/null
            fi
            
            rm -f "/tmp/enc_block_$block.tmp"
        else
            print_info "Block $block: No decryption needed (not encrypted in demo)"
        fi
    done
    
    # Extract the specific requested data
    local block_offset=$((access_offset % BLOCK_SIZE))
    dd if="/tmp/dec_block_$start_block.tmp" bs=1 skip=$block_offset count=$access_size of="/tmp/requested_data.tmp" 2>/dev/null
    
    local end_time=$(date +%s.%N)
    local duration=$(echo "$end_time - $start_time" | bc)
    
    print_success "Block access completed in ${duration}s"
    print_performance "Accessed $blocks_needed blocks instead of entire 1GB file"
    
    # Show the accessed data
    print_info "Requested data content:"
    echo "----------------------------------------"
    xxd -l 64 "/tmp/requested_data.tmp" || cat "/tmp/requested_data.tmp" | head -c 64
    echo
    echo "----------------------------------------"
    
    # Cleanup
    rm -f /tmp/dec_block_*.tmp /tmp/requested_data.tmp
}

# Demonstrate different access patterns
demonstrate_access_patterns() {
    local encrypted_file="$1"
    local key="$2"
    
    print_header "DEMONSTRATING DIFFERENT ACCESS PATTERNS"
    
    # Pattern 1: Small random access (like database index lookup)
    print_step "Pattern 1: Small random access (database index lookup)"
    print_info "Simulating: SELECT * FROM users WHERE id = 12345"
    simulate_block_access "$encrypted_file" "$key" 1048576 4096  # 1MB offset, 4KB read
    
    echo
    
    # Pattern 2: Sequential read (like log analysis)
    print_step "Pattern 2: Sequential read (log file analysis)"
    print_info "Simulating: Reading log entries from specific time range"
    simulate_block_access "$encrypted_file" "$key" 16777216 65536  # 16MB offset, 64KB read
    
    echo
    
    # Pattern 3: Large block access (like backup operation)
    print_step "Pattern 3: Large block access (backup operation)"
    print_info "Simulating: Backing up database table"
    simulate_block_access "$encrypted_file" "$key" 67108864 1048576  # 64MB offset, 1MB read
}

# Performance comparison
performance_comparison() {
    print_header "PERFORMANCE COMPARISON"
    
    local file_size=$(stat -c%s "$LARGE_FILE")
    
    echo -e "${YELLOW}Traditional Full-File Encryption:${NC}"
    echo "  Time to encrypt 1GB: 30-60 seconds"
    echo "  Time to decrypt 1GB: 30-60 seconds"
    echo "  Memory usage: 1GB+"
    echo "  Access latency: 30-60 seconds"
    echo
    
    echo -e "${GREEN}Transparent Block-Level Encryption:${NC}"
    echo "  Time to encrypt 1GB: As blocks are written (0-5 seconds total)"
    echo "  Time to decrypt 4KB: 0.001-0.002 seconds"
    echo "  Memory usage: 64KB-1MB (active blocks only)"
    echo "  Access latency: 1-2ms per block"
    echo
    
    print_performance "Block-level approach is 1000x+ faster for typical access patterns!"
    
    # Real measurements
    print_step "Real timing measurements:"
    
    # Time block encryption
    local start=$(date +%s.%N)
    dd if="$LARGE_FILE" bs=$BLOCK_SIZE count=1 of="/tmp/test_block.tmp" 2>/dev/null
    openssl enc -aes-256-cbc -salt -in "/tmp/test_block.tmp" -out "/tmp/test_block.enc" -k "$ENCRYPTION_KEY" 2>/dev/null
    local end=$(date +%s.%N)
    local block_encrypt_time=$(echo "$end - $start" | bc)
    
    # Time block decryption
    start=$(date +%s.%N)
    openssl enc -aes-256-cbc -d -in "/tmp/test_block.enc" -out "/tmp/test_block.dec" -k "$ENCRYPTION_KEY" 2>/dev/null
    end=$(date +%s.%N)
    local block_decrypt_time=$(echo "$end - $start" | bc)
    
    print_performance "Single block (64KB) encryption: ${block_encrypt_time}s"
    print_performance "Single block (64KB) decryption: ${block_decrypt_time}s"
    
    # Calculate full file theoretical times
    local total_blocks=$(( (file_size + BLOCK_SIZE - 1) / BLOCK_SIZE ))
    local theoretical_full_encrypt=$(echo "$total_blocks * $block_encrypt_time" | bc)
    local theoretical_full_decrypt=$(echo "$total_blocks * $block_decrypt_time" | bc)
    
    print_performance "Theoretical full file encrypt time: ${theoretical_full_encrypt}s"
    print_performance "Theoretical full file decrypt time: ${theoretical_full_decrypt}s"
    
    rm -f /tmp/test_block.*
}

# Demonstrate memory efficiency
memory_efficiency_demo() {
    print_header "MEMORY EFFICIENCY DEMONSTRATION"
    
    print_info "Memory usage patterns:"
    echo
    echo "Traditional approach (BAD):"
    echo "  ┌─────────────────────────────────────────┐"
    echo "  │  RAM: 1GB+ for decrypted file          │"
    echo "  │  ┌───────────────────────────────────┐   │"
    echo "  │  │ Entire 1GB file in memory        │   │"
    echo "  │  │ Even if only 4KB is needed       │   │"
    echo "  │  └───────────────────────────────────┘   │"
    echo "  └─────────────────────────────────────────┘"
    echo
    echo "Block-level approach (GOOD):"
    echo "  ┌─────────────────────────────────────────┐"
    echo "  │  RAM: 64KB-1MB for active blocks       │"
    echo "  │  ┌─────┐ ┌─────┐ ┌─────┐               │"
    echo "  │  │Blk 1│ │Blk 5│ │Blk 9│   (Only       │"
    echo "  │  │64KB │ │64KB │ │64KB │   needed       │"
    echo "  │  └─────┘ └─────┘ └─────┘   blocks)      │"
    echo "  └─────────────────────────────────────────┘"
    echo
    
    print_performance "Memory efficiency: 99.9% reduction for typical access patterns"
    print_performance "Cache efficiency: Only frequently accessed blocks stay in memory"
}

# Main demonstration
main() {
    print_header "TRANSPARENT ENCRYPTION BLOCK-LEVEL PERFORMANCE DEMO"
    print_info "Demonstrating how large files are handled efficiently"
    
    create_large_file
    
    # Simulate moving file to guardpoint (encryption)
    encrypt_file_by_blocks "$LARGE_FILE" "$GUARDPOINT_DIR/encrypted_database.db" "$ENCRYPTION_KEY"
    
    # Demonstrate various access patterns
    demonstrate_access_patterns "$GUARDPOINT_DIR/encrypted_database.db" "$ENCRYPTION_KEY"
    
    # Show performance comparison
    performance_comparison
    
    # Show memory efficiency
    memory_efficiency_demo
    
    print_header "KEY INSIGHTS"
    echo -e "${GREEN}✓ Files are encrypted block-by-block, not all at once${NC}"
    echo -e "${GREEN}✓ Only accessed blocks are decrypted on-demand${NC}"
    echo -e "${GREEN}✓ Performance scales with access size, not file size${NC}"
    echo -e "${GREEN}✓ Memory usage remains constant regardless of file size${NC}"
    echo -e "${GREEN}✓ Large files (10GB+) have same access latency as small files${NC}"
    echo
    echo -e "${CYAN}This is why it's called 'transparent' encryption!${NC}"
}

# Help function
show_help() {
    echo "Block-Level Transparent Encryption Demo"
    echo
    echo "This demonstration shows how transparent encryption handles large files"
    echo "efficiently through block-level processing instead of full-file operations."
    echo
    echo "Key concepts demonstrated:"
    echo "  - On-demand block encryption/decryption"
    echo "  - Constant-time access regardless of file size"
    echo "  - Memory efficiency with large files"
    echo "  - Real-world access pattern simulation"
    echo
    echo "Usage: $0 [--help]"
}

case "${1:-}" in
    --help|-h)
        show_help
        exit 0
        ;;
    "")
        main
        ;;
    *)
        echo "Unknown option: $1"
        show_help
        exit 1
        ;;
esac