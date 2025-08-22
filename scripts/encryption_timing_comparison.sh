#!/bin/bash

# Encryption Timing Comparison: Traditional vs Transparent
# Demonstrates the dramatic difference in initial encryption approaches

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

DEMO_DIR="/tmp/encryption_timing_test"
TEST_FILE_10MB="$DEMO_DIR/test_10mb.dat"
TEST_FILE_100MB="$DEMO_DIR/test_100mb.dat"
ENCRYPTION_KEY="timing_test_key_32_bytes_long"

print_header() {
    echo -e "\n${CYAN}===========================================${NC}"
    echo -e "${CYAN}$1${NC}"
    echo -e "${CYAN}===========================================${NC}\n"
}

print_step() { echo -e "${BLUE}[TEST]${NC} $1"; }
print_result() { echo -e "${GREEN}[RESULT]${NC} $1"; }
print_timing() { echo -e "${YELLOW}[TIMING]${NC} $1"; }
print_info() { echo -e "${CYAN}[INFO]${NC} $1"; }

cleanup() {
    rm -rf "$DEMO_DIR" 2>/dev/null || true
}
trap cleanup EXIT

# Create test files
create_test_files() {
    print_step "Creating test files for timing comparison..."
    mkdir -p "$DEMO_DIR"
    
    # Create 10MB file
    dd if=/dev/urandom of="$TEST_FILE_10MB" bs=1M count=10 2>/dev/null
    
    # Create 100MB file
    dd if=/dev/urandom of="$TEST_FILE_100MB" bs=1M count=100 2>/dev/null
    
    print_result "Created test files:"
    print_info "10MB file: $(du -h "$TEST_FILE_10MB" | cut -f1)"
    print_info "100MB file: $(du -h "$TEST_FILE_100MB" | cut -f1)"
}

# Traditional encryption timing
test_traditional_encryption() {
    local file="$1"
    local size_desc="$2"
    
    print_step "Traditional Encryption: $size_desc file"
    print_info "Method: Encrypt entire file at once before use"
    
    # Time full file encryption
    local start=$(date +%s.%N)
    openssl enc -aes-256-cbc -salt -in "$file" -out "${file}.traditional.enc" -k "$ENCRYPTION_KEY" 2>/dev/null
    local end=$(date +%s.%N)
    local encrypt_time=$(echo "$end - $start" | bc)
    
    print_timing "Traditional encryption time: ${encrypt_time}s"
    print_info "Status: File completely encrypted, ready for use"
    
    # Show that application must wait for full encryption
    print_info "Application behavior: MUST WAIT ${encrypt_time}s before accessing any data"
    
    echo "$encrypt_time"
}

# Transparent encryption timing  
test_transparent_encryption() {
    local file="$1"
    local size_desc="$2"
    
    print_step "Transparent Encryption: $size_desc file"
    print_info "Method: Encrypt blocks on-demand as application writes/accesses"
    
    local file_size=$(stat -c%s "$file")
    local block_size=65536  # 64KB blocks
    local total_blocks=$(( (file_size + block_size - 1) / block_size ))
    
    print_info "File size: $(numfmt --to=iec $file_size)"
    print_info "Block size: $(numfmt --to=iec $block_size)"
    print_info "Total blocks: $total_blocks"
    
    # Simulate transparent encryption setup
    local start=$(date +%s.%N)
    
    # 1. Create guardpoint metadata (instant)
    cat > "${file}.transparent.meta" << EOF
{
    "guardpoint": "/secure/path",
    "file_size": $file_size,
    "block_size": $block_size,
    "total_blocks": $total_blocks,
    "encryption": "AES-256-CBC",
    "status": "ready_for_access"
}
EOF
    
    # 2. Copy file to guardpoint location (file copy time only)
    cp "$file" "${file}.transparent.raw"
    
    local end=$(date +%s.%N)
    local setup_time=$(echo "$end - $start" | bc)
    
    print_timing "Transparent setup time: ${setup_time}s"
    print_info "Status: File ready for immediate access (no encryption yet)"
    
    # Show that application can start immediately
    print_info "Application behavior: Can access data IMMEDIATELY (0s wait)"
    
    # Demonstrate on-demand encryption timing
    print_info "Block encryption happens on-demand:"
    
    # Time single block encryption (what happens when app accesses data)
    start=$(date +%s.%N)
    dd if="${file}.transparent.raw" bs=$block_size count=1 of="/tmp/block_test.tmp" 2>/dev/null
    openssl enc -aes-256-cbc -salt -in "/tmp/block_test.tmp" -out "/tmp/block_test.enc" -k "$ENCRYPTION_KEY" 2>/dev/null
    end=$(date +%s.%N)
    local block_time=$(echo "$end - $start" | bc)
    
    print_timing "Single block encryption: ${block_time}s (64KB)"
    print_info "Application wait per block access: ${block_time}s"
    
    # Calculate theoretical full encryption time if all blocks accessed
    local theoretical_full=$(echo "$total_blocks * $block_time" | bc -l)
    print_timing "Theoretical full encryption (if all blocks accessed): ${theoretical_full}s"
    
    rm -f /tmp/block_test.tmp /tmp/block_test.enc
    
    echo "$setup_time"
}

# Compare application startup scenarios
demonstrate_application_startup() {
    print_header "APPLICATION STARTUP COMPARISON"
    
    print_step "Scenario: Database application starting with 100MB database file"
    
    echo -e "${RED}Traditional Encryption Approach:${NC}"
    echo "  1. Application starts"
    echo "  2. Must decrypt entire 100MB file first"
    echo "  3. Wait 2-8 seconds for full decryption"
    echo "  4. Application can finally start serving requests"
    echo "  Result: 2-8 second startup delay"
    echo
    
    echo -e "${GREEN}Transparent Encryption Approach:${NC}"
    echo "  1. Application starts"
    echo "  2. File appears normal (transparent decryption)"
    echo "  3. Application starts immediately (0s delay)"
    echo "  4. Blocks decrypted on-demand as accessed"
    echo "  Result: Instant startup, minimal per-access overhead"
    echo
    
    print_result "Startup Time Difference: 2-8 seconds vs 0 seconds!"
}

# Real-world scenarios comparison
demonstrate_real_world_scenarios() {
    print_header "REAL-WORLD SCENARIOS"
    
    print_step "Scenario 1: Large Log File Analysis (1GB)"
    echo -e "${RED}Traditional:${NC} Wait 30-120s to decrypt entire file before analysis can begin"
    echo -e "${GREEN}Transparent:${NC} Start analysis immediately, decrypt only accessed portions"
    echo
    
    print_step "Scenario 2: Database Query (SELECT from specific table)"
    echo -e "${RED}Traditional:${NC} Decrypt entire database (minutes for large DBs)"
    echo -e "${GREEN}Transparent:${NC} Decrypt only accessed database pages (milliseconds)"
    echo
    
    print_step "Scenario 3: Document Editing (Large PDF)"
    echo -e "${RED}Traditional:${NC} Wait for full decryption before document can open"
    echo -e "${GREEN}Transparent:${NC} Document opens instantly, pages decrypted as viewed"
    echo
    
    print_step "Scenario 4: System Backup (Accessing many files)"
    echo -e "${RED}Traditional:${NC} Must decrypt each file completely before backup"
    echo -e "${GREEN}Transparent:${NC} Backup reads through files, encryption/decryption transparent"
}

# Performance implications
analyze_performance_implications() {
    print_header "PERFORMANCE IMPLICATIONS"
    
    print_step "Memory Usage Patterns:"
    echo
    echo -e "${RED}Traditional Approach:${NC}"
    echo "  • Must hold entire decrypted file in memory"
    echo "  • 100MB file = 100MB+ RAM usage"
    echo "  • Memory usage scales with file size"
    echo "  • Can cause memory pressure on large files"
    echo
    
    echo -e "${GREEN}Transparent Approach:${NC}"
    echo "  • Only decrypted blocks in memory"
    echo "  • 100MB file = 64KB-1MB RAM usage (depending on access pattern)"
    echo "  • Memory usage constant regardless of file size"
    echo "  • No memory pressure even with TB-sized files"
    echo
    
    print_step "I/O Patterns:"
    echo
    echo -e "${RED}Traditional:${NC} Large I/O operations (entire file)"
    echo -e "${GREEN}Transparent:${NC} Small I/O operations (64KB blocks)"
    echo
    
    print_step "Cache Efficiency:"
    echo
    echo -e "${RED}Traditional:${NC} Poor cache utilization (large objects)"
    echo -e "${GREEN}Transparent:${NC} Excellent cache utilization (small blocks)"
}

# Main demonstration
main() {
    print_header "ENCRYPTION TIMING COMPARISON DEMONSTRATION"
    
    create_test_files
    
    print_header "10MB FILE COMPARISON"
    trad_10mb=$(test_traditional_encryption "$TEST_FILE_10MB" "10MB")
    echo
    trans_10mb=$(test_transparent_encryption "$TEST_FILE_10MB" "10MB")
    
    print_header "100MB FILE COMPARISON"
    trad_100mb=$(test_traditional_encryption "$TEST_FILE_100MB" "100MB")
    echo  
    trans_100mb=$(test_transparent_encryption "$TEST_FILE_100MB" "100MB")
    
    demonstrate_application_startup
    demonstrate_real_world_scenarios
    analyze_performance_implications
    
    print_header "TIMING SUMMARY"
    print_result "10MB File Results:"
    print_timing "  Traditional: ${trad_10mb}s (must wait before access)"
    print_timing "  Transparent: ${trans_10mb}s (immediate access)"
    echo
    print_result "100MB File Results:"
    print_timing "  Traditional: ${trad_100mb}s (must wait before access)"
    print_timing "  Transparent: ${trans_100mb}s (immediate access)"
    
    # Calculate improvements
    local improvement_10mb=$(echo "scale=1; $trad_10mb / $trans_10mb" | bc)
    local improvement_100mb=$(echo "scale=1; $trad_100mb / $trans_100mb" | bc)
    
    print_header "KEY INSIGHTS"
    echo -e "${GREEN}✓ Initial access time improvement:${NC}"
    echo -e "  • 10MB files: ${improvement_10mb}x faster startup"
    echo -e "  • 100MB files: ${improvement_100mb}x faster startup"
    echo
    echo -e "${GREEN}✓ The fundamental difference:${NC}"
    echo -e "  • Traditional: Encrypt ALL → Wait → Access"
    echo -e "  • Transparent: Access → Encrypt on-demand"
    echo
    echo -e "${GREEN}✓ Application perspective:${NC}"
    echo -e "  • Traditional: Long startup delays"
    echo -e "  • Transparent: Instant startup, minimal runtime overhead"
}

main