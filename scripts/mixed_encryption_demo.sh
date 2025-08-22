#!/bin/bash

# Mixed Encryption State Demonstration
# Shows how files inside guardpoints have mixed plaintext/encrypted blocks

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

DEMO_DIR="/tmp/mixed_encryption_demo"
GUARDPOINT_DIR="$DEMO_DIR/guardpoint"
TEST_FILE="$GUARDPOINT_DIR/mixed_file.dat"
ENCRYPTION_KEY="demo_key_mixed_encryption_test"

print_header() {
    echo -e "\n${CYAN}===========================================${NC}"
    echo -e "${CYAN}$1${NC}"
    echo -e "${CYAN}===========================================${NC}\n"
}

print_step() { echo -e "${BLUE}[DEMO]${NC} $1"; }
print_result() { echo -e "${GREEN}[RESULT]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
print_info() { echo -e "${CYAN}[INFO]${NC} $1"; }

cleanup() {
    rm -rf "$DEMO_DIR" 2>/dev/null || true
}
trap cleanup EXIT

# Create a test file with identifiable content
create_test_file() {
    print_step "Creating test file with identifiable block content..."
    
    mkdir -p "$GUARDPOINT_DIR"
    
    # Create 1MB file with block-specific content
    > "$TEST_FILE"
    
    for block in {0..15}; do
        # Each block (64KB) gets unique identifiable content
        block_content="BLOCK_${block}_PLAINTEXT_DATA_"
        while [ ${#block_content} -lt 65536 ]; do
            block_content="${block_content}${block_content}"
        done
        # Truncate to exactly 64KB
        echo "${block_content:0:65536}" | tr -d '\n' >> "$TEST_FILE"
    done
    
    local file_size=$(stat -c%s "$TEST_FILE")
    print_result "Created test file: $(numfmt --to=iec $file_size) (16 blocks of 64KB each)"
    
    # Show initial content (should be readable)
    print_info "Initial block content (plaintext):"
    echo "Block 0: $(head -c 32 "$TEST_FILE")"
    echo "Block 1: $(dd if="$TEST_FILE" bs=65536 skip=1 count=1 2>/dev/null | head -c 32)"
    echo "Block 5: $(dd if="$TEST_FILE" bs=65536 skip=5 count=1 2>/dev/null | head -c 32)"
}

# Simulate mixed encryption by encrypting some blocks
simulate_mixed_encryption() {
    print_step "Simulating on-demand encryption (mixed state)..."
    
    # Blocks that get "accessed" and therefore encrypted
    local accessed_blocks=(0 1 3 7 8 12)
    
    print_info "Simulating application accessing blocks: ${accessed_blocks[*]}"
    
    for block in "${accessed_blocks[@]}"; do
        print_info "Encrypting block $block (application accessed it)..."
        
        # Extract the block
        dd if="$TEST_FILE" bs=65536 skip=$block count=1 of="/tmp/block_${block}.tmp" 2>/dev/null
        
        # Encrypt the block
        openssl enc -aes-256-cbc -salt -in "/tmp/block_${block}.tmp" -out "/tmp/block_${block}.enc" -k "$ENCRYPTION_KEY" 2>/dev/null
        
        # Write encrypted block back to file
        dd if="/tmp/block_${block}.enc" of="$TEST_FILE" bs=65536 seek=$block count=1 conv=notrunc 2>/dev/null
        
        rm -f "/tmp/block_${block}.tmp" "/tmp/block_${block}.enc"
    done
    
    print_result "Mixed encryption complete!"
    print_info "Encrypted blocks: ${accessed_blocks[*]} (6 out of 16 blocks = 37.5%)"
    print_info "Plaintext blocks: 2,4,5,6,9,10,11,13,14,15 (10 out of 16 blocks = 62.5%)"
}

# Analyze the mixed state
analyze_mixed_state() {
    print_step "Analyzing mixed encryption state inside guardpoint..."
    
    echo
    print_info "Block-by-block analysis:"
    
    for block in {0..15}; do
        # Extract first 32 bytes of each block
        block_content=$(dd if="$TEST_FILE" bs=65536 skip=$block count=1 2>/dev/null | head -c 32)
        
        # Check if content looks like plaintext or encrypted
        if [[ "$block_content" =~ BLOCK_.*_PLAINTEXT ]]; then
            status="${GREEN}PLAINTEXT${NC}"
            sample="$block_content"
        else
            status="${RED}ENCRYPTED${NC}"
            sample=$(echo "$block_content" | xxd -l 32 | head -1 | cut -d' ' -f2-9)
        fi
        
        printf "Block %2d: %s - %s\n" "$block" "$status" "$sample"
    done
    
    echo
    print_result "Current guardpoint state: MIXED (some blocks encrypted, some plaintext)"
}

# Show what happens when file is copied outside guardpoint
test_outside_guardpoint() {
    print_step "Testing file behavior OUTSIDE guardpoint..."
    
    local external_file="$DEMO_DIR/external_copy.dat"
    cp "$TEST_FILE" "$external_file"
    
    print_info "File copied outside guardpoint to: $external_file"
    
    # Try to read the file outside guardpoint
    print_info "Attempting to read file content outside guardpoint:"
    
    for block in {0..5}; do
        block_content=$(dd if="$external_file" bs=65536 skip=$block count=1 2>/dev/null | head -c 32)
        
        if [[ "$block_content" =~ BLOCK_.*_PLAINTEXT ]]; then
            status="${YELLOW}READABLE${NC} (security issue!)"
            sample="$block_content"
        else
            status="${GREEN}ENCRYPTED${NC} (secure)"
            sample=$(echo "$block_content" | xxd -l 16 | head -1 | cut -d' ' -f2-5)
        fi
        
        printf "Block %d: %s - %s\n" "$block" "$status" "$sample"
    done
    
    print_warning "SECURITY CONCERN: Plaintext blocks readable outside guardpoint!"
    print_info "This is why background encryption is important for full security"
}

# Demonstrate background encryption
simulate_background_encryption() {
    print_step "Simulating background encryption of remaining blocks..."
    
    local plaintext_blocks=(2 4 5 6 9 10 11 13 14 15)
    
    print_info "Background process encrypting remaining ${#plaintext_blocks[@]} blocks..."
    
    for block in "${plaintext_blocks[@]}"; do
        print_info "Background encrypting block $block..."
        
        # Extract the block
        dd if="$TEST_FILE" bs=65536 skip=$block count=1 of="/tmp/block_${block}.tmp" 2>/dev/null
        
        # Encrypt the block
        openssl enc -aes-256-cbc -salt -in "/tmp/block_${block}.tmp" -out "/tmp/block_${block}.enc" -k "$ENCRYPTION_KEY" 2>/dev/null
        
        # Write encrypted block back to file
        dd if="/tmp/block_${block}.enc" of="$TEST_FILE" bs=65536 seek=$block count=1 conv=notrunc 2>/dev/null
        
        rm -f "/tmp/block_${block}.tmp" "/tmp/block_${block}.enc"
    done
    
    print_result "Background encryption complete - file now 100% encrypted!"
}

# Final analysis
final_analysis() {
    print_step "Final analysis: Fully encrypted file state..."
    
    print_info "Checking all blocks after background encryption:"
    
    local encrypted_count=0
    for block in {0..15}; do
        block_content=$(dd if="$TEST_FILE" bs=65536 skip=$block count=1 2>/dev/null | head -c 32)
        
        if [[ "$block_content" =~ BLOCK_.*_PLAINTEXT ]]; then
            status="${RED}PLAINTEXT${NC} (ERROR)"
        else
            status="${GREEN}ENCRYPTED${NC}"
            ((encrypted_count++))
        fi
        
        printf "Block %2d: %s\n" "$block" "$status"
    done
    
    echo
    print_result "Final state: $encrypted_count/16 blocks encrypted ($(($encrypted_count * 100 / 16))%)"
    
    # Test security outside guardpoint
    print_info "Testing security outside guardpoint after full encryption:"
    local external_file2="$DEMO_DIR/external_copy_final.dat"
    cp "$TEST_FILE" "$external_file2"
    
    local sample_content=$(head -c 64 "$external_file2" | xxd -l 32 | head -1 | cut -d' ' -f2-9)
    print_result "File content outside guardpoint: $sample_content (fully encrypted)"
}

# Show the policy implications
show_policy_implications() {
    print_header "POLICY IMPLICATIONS OF MIXED ENCRYPTION"
    
    echo -e "${YELLOW}Encryption Policies:${NC}"
    echo "1. LAZY ENCRYPTION (Default)"
    echo "   - Encrypt blocks only when accessed"
    echo "   - Fast application startup"
    echo "   - Some blocks may remain plaintext"
    echo "   - Risk: Plaintext data accessible if file copied outside"
    echo
    
    echo "2. AGGRESSIVE ENCRYPTION"
    echo "   - Encrypt all blocks immediately when file enters guardpoint"
    echo "   - Slower application startup"
    echo "   - All blocks encrypted from start"
    echo "   - Benefit: Full security immediately"
    echo
    
    echo "3. BACKGROUND ENCRYPTION (Recommended)"
    echo "   - Start with lazy encryption for performance"
    echo "   - Background process encrypts remaining blocks"
    echo "   - Balance of performance and security"
    echo "   - Best of both approaches"
    echo
    
    echo -e "${GREEN}Real-world recommendation:${NC}"
    echo "Use LAZY + BACKGROUND encryption for optimal security and performance"
}

# Main demonstration
main() {
    print_header "MIXED ENCRYPTION STATE DEMONSTRATION"
    print_info "Showing how files inside guardpoints have mixed plaintext/encrypted blocks"
    
    create_test_file
    simulate_mixed_encryption
    analyze_mixed_state
    test_outside_guardpoint
    
    echo
    print_step "Press Enter to continue with background encryption demonstration..."
    read
    
    simulate_background_encryption
    final_analysis
    show_policy_implications
    
    print_header "KEY INSIGHTS"
    echo -e "${GREEN}✓ Files in guardpoints start as plaintext${NC}"
    echo -e "${GREEN}✓ Blocks are encrypted on-demand as accessed${NC}"
    echo -e "${GREEN}✓ Mixed state (some encrypted, some plaintext) is normal${NC}"
    echo -e "${GREEN}✓ Background encryption can complete the process${NC}"
    echo -e "${GREEN}✓ Security depends on guardpoint protection, not full encryption${NC}"
    echo
    echo -e "${CYAN}Your observation was exactly correct!${NC}"
    echo -e "${CYAN}Transparent encryption = mixed state until fully accessed or background encrypted${NC}"
}

main