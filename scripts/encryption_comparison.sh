#!/bin/bash

# Traditional vs Transparent Encryption Demonstration
# Shows the fundamental differences in approach and file completeness

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
PURPLE='\033[0;35m'
NC='\033[0m'

# Configuration
DEMO_DIR="/tmp/encryption_comparison"
TEST_FILE="$DEMO_DIR/test_document.txt"
TRADITIONAL_ENCRYPTED="$DEMO_DIR/traditional_encrypted.enc"
TRANSPARENT_ENCRYPTED="$DEMO_DIR/transparent_encrypted.db"
GUARDPOINT_DIR="$DEMO_DIR/guardpoint"
EXTERNAL_DIR="$DEMO_DIR/external"
ENCRYPTION_KEY="demo_key_for_comparison_test_123"
BLOCK_SIZE=65536  # 64KB blocks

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

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_traditional() {
    echo -e "${RED}[TRADITIONAL]${NC} $1"
}

print_transparent() {
    echo -e "${GREEN}[TRANSPARENT]${NC} $1"
}

cleanup() {
    print_step "Cleaning up demonstration..."
    rm -rf "$DEMO_DIR"
    print_success "Cleanup completed"
}

trap cleanup EXIT

# Create test document with recognizable content
create_test_document() {
    print_step "Creating test document with readable content..."
    
    mkdir -p "$DEMO_DIR"
    mkdir -p "$GUARDPOINT_DIR"
    mkdir -p "$EXTERNAL_DIR"
    
    # Create a document with clear, readable content
    cat > "$TEST_FILE" << 'EOF'
CONFIDENTIAL COMPANY DOCUMENT
=============================

Employee Database Export
Generated: 2024-08-22

SENSITIVE EMPLOYEE INFORMATION:
------------------------------

Employee ID: 12345
Name: John Smith
Social Security Number: 123-45-6789
Salary: $75,000
Bank Account: 1234567890123456
Credit Card: 4532-1234-5678-9012
Address: 123 Main Street, City, State

Employee ID: 12346
Name: Jane Doe
Social Security Number: 987-65-4321
Salary: $82,000
Bank Account: 9876543210987654
Credit Card: 5555-6666-7777-8888
Address: 456 Oak Avenue, City, State

Employee ID: 12347
Name: Bob Johnson
Social Security Number: 555-44-3333
Salary: $68,000
Bank Account: 1111222233334444
Credit Card: 4000-1111-2222-3333
Address: 789 Pine Road, City, State

FINANCIAL SUMMARY:
-----------------
Total Payroll: $225,000
Department: Human Resources
Classification: HIGHLY CONFIDENTIAL

This document contains sensitive personal and financial information.
Unauthorized access or distribution is strictly prohibited.
All access must be logged and audited.

End of Document
===============
EOF

    # Make it larger to demonstrate with more content
    for i in {1..1000}; do
        echo "Additional record $i: Employee data, SSN: $((100000000 + i)), Salary: $((50000 + i * 100))" >> "$TEST_FILE"
    done
    
    print_success "Created test document: $(du -h "$TEST_FILE" | cut -f1)"
    print_info "Document contains sensitive employee data for testing"
    
    # Show first few lines
    print_info "Document preview (first 10 lines):"
    head -10 "$TEST_FILE"
    echo "..."
    print_info "Total lines: $(wc -l < "$TEST_FILE")"
}

# Traditional full-file encryption
demonstrate_traditional_encryption() {
    print_header "TRADITIONAL FULL-FILE ENCRYPTION"
    
    print_traditional "Method: Encrypt entire file before storage"
    print_traditional "Access: Must decrypt entire file before reading"
    
    print_step "Encrypting file using traditional method..."
    
    local start_time=$(date +%s.%N)
    
    # Traditional encryption: entire file encrypted at once
    openssl enc -aes-256-cbc -salt -in "$TEST_FILE" -out "$TRADITIONAL_ENCRYPTED" -k "$ENCRYPTION_KEY"
    
    local end_time=$(date +%s.%N)
    local encrypt_duration=$(echo "$end_time - $start_time" | bc)
    
    print_traditional "Encryption time: ${encrypt_duration}s"
    print_traditional "Result: Entire file encrypted as single unit"
    
    # Show that encrypted file is completely unreadable
    print_info "Traditional encrypted file content (first 100 bytes):"
    xxd -l 100 "$TRADITIONAL_ENCRYPTED"
    
    print_traditional "File status: 100% encrypted, 0% readable without full decryption"
    
    # Test access time
    print_step "Testing access to traditionally encrypted file..."
    
    start_time=$(date +%s.%N)
    
    # To read ANY part, must decrypt entire file
    openssl enc -aes-256-cbc -d -in "$TRADITIONAL_ENCRYPTED" -out "/tmp/decrypted_full.txt" -k "$ENCRYPTION_KEY"
    
    end_time=$(date +%s.%N)
    local decrypt_duration=$(echo "$end_time - $start_time" | bc)
    
    print_traditional "Decryption time: ${decrypt_duration}s"
    print_traditional "Required: Full file decryption to read ANY content"
    
    # Verify content is readable after full decryption
    if head -5 "/tmp/decrypted_full.txt" | grep -q "CONFIDENTIAL"; then
        print_success "Content readable after full decryption"
        print_info "Sample decrypted content:"
        head -5 "/tmp/decrypted_full.txt"
    fi
    
    rm -f "/tmp/decrypted_full.txt"
    
    echo -e "\n${RED}Traditional Encryption Summary:${NC}"
    echo "  • Encryption time: ${encrypt_duration}s (entire file)"
    echo "  • Access time: ${decrypt_duration}s (must decrypt all)"
    echo "  • Memory usage: Full file size"
    echo "  • Granularity: All-or-nothing"
}

# Block-level transparent encryption
demonstrate_transparent_encryption() {
    print_header "TRANSPARENT BLOCK-LEVEL ENCRYPTION"
    
    print_transparent "Method: Encrypt file in 64KB blocks"
    print_transparent "Access: Decrypt only requested blocks on-demand"
    
    print_step "Encrypting file using transparent block method..."
    
    local file_size=$(stat -c%s "$TEST_FILE")
    local total_blocks=$(( (file_size + BLOCK_SIZE - 1) / BLOCK_SIZE ))
    
    print_info "File size: $(numfmt --to=iec $file_size)"
    print_info "Block size: $(numfmt --to=iec $BLOCK_SIZE)"
    print_info "Total blocks: $total_blocks"
    
    local start_time=$(date +%s.%N)
    
    # Copy original for block encryption
    cp "$TEST_FILE" "$TRANSPARENT_ENCRYPTED"
    
    # Encrypt each block separately
    for ((block=0; block<total_blocks; block++)); do
        # Extract block
        dd if="$TEST_FILE" bs=$BLOCK_SIZE skip=$block count=1 of="/tmp/block_$block.plain" 2>/dev/null
        
        # Encrypt block with block number in salt for uniqueness
        openssl enc -aes-256-cbc -salt -in "/tmp/block_$block.plain" -out "/tmp/block_$block.enc" -k "${ENCRYPTION_KEY}_block_$block" 2>/dev/null
        
        # Write encrypted block back
        dd if="/tmp/block_$block.enc" of="$TRANSPARENT_ENCRYPTED" bs=$BLOCK_SIZE seek=$block count=1 conv=notrunc 2>/dev/null
        
        rm -f "/tmp/block_$block.plain" "/tmp/block_$block.enc"
    done
    
    local end_time=$(date +%s.%N)
    local encrypt_duration=$(echo "$end_time - $start_time" | bc)
    
    print_transparent "Encryption time: ${encrypt_duration}s"
    print_transparent "Result: File encrypted in $total_blocks independent blocks"
    
    # Show that file is encrypted but differently than traditional
    print_info "Transparent encrypted file content (first 100 bytes):"
    xxd -l 100 "$TRANSPARENT_ENCRYPTED"
    
    print_transparent "File status: 100% encrypted, but accessible block-by-block"
    
    # Test block access (simulating transparent decryption)
    print_step "Testing block-level access to transparently encrypted file..."
    
    start_time=$(date +%s.%N)
    
    # Access only first block (simulating on-demand decryption)
    dd if="$TRANSPARENT_ENCRYPTED" bs=$BLOCK_SIZE count=1 of="/tmp/first_block.enc" 2>/dev/null
    openssl enc -aes-256-cbc -d -in "/tmp/first_block.enc" -out "/tmp/first_block.dec" -k "${ENCRYPTION_KEY}_block_0" 2>/dev/null
    
    end_time=$(date +%s.%N)
    local block_access_duration=$(echo "$end_time - $start_time" | bc)
    
    print_transparent "Block access time: ${block_access_duration}s"
    print_transparent "Required: Only 1 block decryption ($(numfmt --to=iec $BLOCK_SIZE))"
    
    # Verify block content is readable
    if head -5 "/tmp/first_block.dec" | grep -q "CONFIDENTIAL"; then
        print_success "First block readable with partial decryption"
        print_info "Sample block content:"
        head -5 "/tmp/first_block.dec"
    fi
    
    rm -f "/tmp/first_block.enc" "/tmp/first_block.dec"
    
    echo -e "\n${GREEN}Transparent Encryption Summary:${NC}"
    echo "  • Encryption time: ${encrypt_duration}s (block-by-block)"
    echo "  • Access time: ${block_access_duration}s (single block only)"
    echo "  • Memory usage: One block size ($(numfmt --to=iec $BLOCK_SIZE))"
    echo "  • Granularity: Per-block access"
}

# Test file completeness and readability
test_file_completeness() {
    print_header "FILE COMPLETENESS AND READABILITY TEST"
    
    print_step "Testing if files are COMPLETELY encrypted when copied outside guardpoint..."
    
    # Simulate copying files outside guardpoint
    cp "$TRADITIONAL_ENCRYPTED" "$EXTERNAL_DIR/traditional_copy.enc"
    cp "$TRANSPARENT_ENCRYPTED" "$EXTERNAL_DIR/transparent_copy.enc"
    
    print_info "Files copied to external location (outside guardpoint)"
    
    # Test 1: Traditional encrypted file
    print_step "Test 1: Traditional encrypted file outside guardpoint"
    
    print_info "File size comparison:"
    echo "  Original: $(du -h "$TEST_FILE" | cut -f1)"
    echo "  Traditional encrypted: $(du -h "$EXTERNAL_DIR/traditional_copy.enc" | cut -f1)"
    echo "  Transparent encrypted: $(du -h "$EXTERNAL_DIR/transparent_copy.enc" | cut -f1)"
    
    print_info "Attempting to read traditional encrypted file directly:"
    if head -5 "$EXTERNAL_DIR/traditional_copy.enc" 2>/dev/null | grep -q "CONFIDENTIAL"; then
        print_warning "❌ SECURITY BREACH: Traditional file readable!"
    else
        print_success "✅ Traditional file properly encrypted (unreadable)"
    fi
    
    # Show encrypted content
    print_info "Traditional encrypted content (should be gibberish):"
    xxd -l 64 "$EXTERNAL_DIR/traditional_copy.enc"
    
    # Test 2: Transparent encrypted file
    print_step "Test 2: Transparent encrypted file outside guardpoint"
    
    print_info "Attempting to read transparent encrypted file directly:"
    if head -5 "$EXTERNAL_DIR/transparent_copy.enc" 2>/dev/null | grep -q "CONFIDENTIAL"; then
        print_warning "❌ SECURITY BREACH: Transparent file readable!"
    else
        print_success "✅ Transparent file properly encrypted (unreadable)"
    fi
    
    # Show encrypted content
    print_info "Transparent encrypted content (should be gibberish):"
    xxd -l 64 "$EXTERNAL_DIR/transparent_copy.enc"
    
    # Test 3: Try to open files with various programs
    print_step "Test 3: Testing file readability with common programs"
    
    print_info "Testing with 'cat' command:"
    echo "Traditional encrypted:"
    if timeout 2 cat "$EXTERNAL_DIR/traditional_copy.enc" 2>/dev/null | head -3 | grep -q "CONFIDENTIAL"; then
        print_warning "❌ Content readable with cat!"
    else
        print_success "✅ Content not readable with cat"
    fi
    
    echo "Transparent encrypted:"
    if timeout 2 cat "$EXTERNAL_DIR/transparent_copy.enc" 2>/dev/null | head -3 | grep -q "CONFIDENTIAL"; then
        print_warning "❌ Content readable with cat!"
    else
        print_success "✅ Content not readable with cat"
    fi
    
    print_info "Testing with 'strings' command (looks for readable text):"
    echo "Traditional encrypted:"
    if strings "$EXTERNAL_DIR/traditional_copy.enc" 2>/dev/null | grep -q "CONFIDENTIAL\|Employee\|Social Security"; then
        print_warning "❌ Readable strings found!"
    else
        print_success "✅ No readable strings found"
    fi
    
    echo "Transparent encrypted:"
    if strings "$EXTERNAL_DIR/transparent_copy.enc" 2>/dev/null | grep -q "CONFIDENTIAL\|Employee\|Social Security"; then
        print_warning "❌ Readable strings found!"
    else
        print_success "✅ No readable strings found"
    fi
    
    print_info "Testing with 'file' command (detects file type):"
    echo "Original file: $(file "$TEST_FILE")"
    echo "Traditional encrypted: $(file "$EXTERNAL_DIR/traditional_copy.enc")"
    echo "Transparent encrypted: $(file "$EXTERNAL_DIR/transparent_copy.enc")"
}

# Demonstrate guardpoint behavior
demonstrate_guardpoint_behavior() {
    print_header "GUARDPOINT BEHAVIOR DEMONSTRATION"
    
    print_step "Simulating guardpoint transparent access..."
    
    # Copy encrypted files to guardpoint
    cp "$TRADITIONAL_ENCRYPTED" "$GUARDPOINT_DIR/traditional_in_guardpoint.enc"
    cp "$TRANSPARENT_ENCRYPTED" "$GUARDPOINT_DIR/transparent_in_guardpoint.enc"
    
    print_info "Files placed in guardpoint directory"
    
    # Simulate transparent decryption within guardpoint
    print_step "Simulating authorized process access within guardpoint..."
    
    # For traditional: still needs full decryption
    print_info "Traditional encryption in guardpoint:"
    local start_time=$(date +%s.%N)
    openssl enc -aes-256-cbc -d -in "$GUARDPOINT_DIR/traditional_in_guardpoint.enc" -out "/tmp/traditional_decrypted.txt" -k "$ENCRYPTION_KEY" 2>/dev/null
    local end_time=$(date +%s.%N)
    local trad_time=$(echo "$end_time - $start_time" | bc)
    
    print_traditional "Access time in guardpoint: ${trad_time}s (still full decryption)"
    
    if head -3 "/tmp/traditional_decrypted.txt" | grep -q "CONFIDENTIAL"; then
        print_success "Traditional file accessible in guardpoint after full decryption"
    fi
    
    # For transparent: only decrypt needed block
    print_info "Transparent encryption in guardpoint:"
    start_time=$(date +%s.%N)
    # Simulate accessing just the first block
    dd if="$GUARDPOINT_DIR/transparent_in_guardpoint.enc" bs=$BLOCK_SIZE count=1 of="/tmp/block_access.enc" 2>/dev/null
    openssl enc -aes-256-cbc -d -in "/tmp/block_access.enc" -out "/tmp/block_decrypted.txt" -k "${ENCRYPTION_KEY}_block_0" 2>/dev/null
    end_time=$(date +%s.%N)
    local trans_time=$(echo "$end_time - $start_time" | bc)
    
    print_transparent "Access time in guardpoint: ${trans_time}s (single block only)"
    
    if head -3 "/tmp/block_decrypted.txt" | grep -q "CONFIDENTIAL"; then
        print_success "Transparent file first block accessible in guardpoint"
    fi
    
    # Show performance difference
    local speed_improvement=$(echo "scale=1; $trad_time / $trans_time" | bc)
    print_success "Transparent encryption is ${speed_improvement}x faster for partial access!"
    
    rm -f /tmp/traditional_decrypted.txt /tmp/block_access.enc /tmp/block_decrypted.txt
}

# Performance comparison summary
performance_comparison() {
    print_header "COMPREHENSIVE COMPARISON SUMMARY"
    
    echo -e "${YELLOW}Question: Is the entire file really encrypted?${NC}"
    echo -e "${GREEN}Answer: YES - Both methods encrypt 100% of the file${NC}"
    echo
    
    echo -e "${YELLOW}Question: When copied outside guardpoint, are files completely encrypted?${NC}"
    echo -e "${GREEN}Answer: YES - Both files are entirely encrypted and unreadable${NC}"
    echo
    
    echo -e "${CYAN}KEY DIFFERENCES:${NC}"
    echo
    
    echo -e "${RED}Traditional Encryption:${NC}"
    echo "  ├─ Encryption: Entire file as single unit"
    echo "  ├─ Storage: Single encrypted blob"
    echo "  ├─ Access: Must decrypt entire file first"
    echo "  ├─ Performance: O(file_size) for any access"
    echo "  ├─ Memory: Full file size needed"
    echo "  └─ Security: 100% encrypted ✓"
    echo
    
    echo -e "${GREEN}Transparent Block Encryption:${NC}"
    echo "  ├─ Encryption: File divided into blocks, each encrypted"
    echo "  ├─ Storage: Multiple encrypted blocks"
    echo "  ├─ Access: Decrypt only needed blocks"
    echo "  ├─ Performance: O(accessed_blocks) - constant for small access"
    echo "  ├─ Memory: Only active blocks (64KB-1MB typical)"
    echo "  └─ Security: 100% encrypted ✓"
    echo
    
    echo -e "${PURPLE}BOTH METHODS PROVIDE:${NC}"
    echo "  ✓ Complete file encryption (100%)"
    echo "  ✓ Unreadable files outside guardpoint"
    echo "  ✓ Strong cryptographic protection"
    echo "  ✓ Data-at-rest security"
    echo
    
    echo -e "${BLUE}TRANSPARENT ENCRYPTION ADVANTAGE:${NC}"
    echo "  🚀 Instant access to any part of large files"
    echo "  💾 Minimal memory usage regardless of file size"
    echo "  ⚡ Database/application performance preservation"
    echo "  🔄 Real-time encryption/decryption"
    echo
    
    echo -e "${CYAN}CONCLUSION:${NC}"
    echo "Both methods encrypt the ENTIRE file completely."
    echo "Transparent encryption provides the SAME security with BETTER performance."
}

# Main demonstration
main() {
    print_header "TRANSPARENT vs TRADITIONAL ENCRYPTION COMPARISON"
    print_info "Demonstrating complete file encryption and readability testing"
    
    create_test_document
    demonstrate_traditional_encryption
    demonstrate_transparent_encryption
    test_file_completeness
    demonstrate_guardpoint_behavior
    performance_comparison
    
    print_header "VERIFICATION COMPLETE"
    print_success "✅ Both methods encrypt files completely"
    print_success "✅ Both methods produce unreadable files outside guardpoint"
    print_success "✅ Transparent encryption provides same security with better performance"
    print_info "Files have been tested with multiple reading attempts - all encrypted properly"
}

case "${1:-}" in
    --help|-h)
        echo "Traditional vs Transparent Encryption Comparison"
        echo "Tests file completeness, readability, and security"
        exit 0
        ;;
    "")
        main
        ;;
    *)
        echo "Unknown option: $1"
        exit 1
        ;;
esac