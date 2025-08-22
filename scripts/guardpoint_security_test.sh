#!/bin/bash

# Guardpoint File Movement Security Test
# Demonstrates security implications of moving files at different encryption states

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

DEMO_DIR="/tmp/guardpoint_movement_test"
GUARDPOINT_DIR="$DEMO_DIR/guardpoint"
EXTERNAL_DIR="$DEMO_DIR/external"
ORIGINAL_FILE="$DEMO_DIR/sensitive_document.txt"
ENCRYPTION_KEY="guardpoint_test_key_demo"

print_header() {
    echo -e "\n${CYAN}===========================================${NC}"
    echo -e "${CYAN}$1${NC}"
    echo -e "${CYAN}===========================================${NC}\n"
}

print_step() { echo -e "${BLUE}[TEST]${NC} $1"; }
print_result() { echo -e "${GREEN}[RESULT]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
print_security() { echo -e "${RED}[SECURITY]${NC} $1"; }
print_info() { echo -e "${CYAN}[INFO]${NC} $1"; }

cleanup() {
    rm -rf "$DEMO_DIR" 2>/dev/null || true
}
trap cleanup EXIT

# Create sensitive test document
create_sensitive_document() {
    print_step "Creating sensitive document with confidential data..."
    
    mkdir -p "$DEMO_DIR" "$GUARDPOINT_DIR" "$EXTERNAL_DIR"
    
    cat > "$ORIGINAL_FILE" << 'EOF'
CONFIDENTIAL COMPANY DOCUMENT
=============================
Employee Social Security Numbers:
- John Doe: 123-45-6789
- Jane Smith: 987-65-4321
- Bob Johnson: 555-44-3333

Financial Information:
- Bank Account: 1234567890123456
- Credit Card: 4532-1234-5678-9012
- Routing Number: 123456789

This document contains highly sensitive information that should be protected.
If you can read this text clearly, the file is NOT properly encrypted!

Additional sensitive data follows below...
[Imagine 10MB of sensitive employee records, financial data, etc.]
EOF

    print_result "Created sensitive document: $(wc -l < "$ORIGINAL_FILE") lines of confidential data"
    print_info "Document contains: SSNs, bank accounts, credit cards"
}

# Test Case 1: Move to guardpoint and immediately move back
test_immediate_move_back() {
    print_header "TEST 1: IMMEDIATE MOVE BACK (NO ACCESS)"
    
    print_step "1.1 Moving file TO guardpoint..."
    cp "$ORIGINAL_FILE" "$GUARDPOINT_DIR/document.txt"
    print_result "File moved to guardpoint: $GUARDPOINT_DIR/document.txt"
    print_info "Status: File is in guardpoint but NO application has accessed it yet"
    
    print_step "1.2 Immediately moving file BACK OUT of guardpoint..."
    cp "$GUARDPOINT_DIR/document.txt" "$EXTERNAL_DIR/extracted_document.txt"
    print_result "File moved back outside guardpoint"
    
    print_step "1.3 Testing readability of extracted file..."
    print_info "First few lines of extracted file:"
    echo "----------------------------------------"
    head -10 "$EXTERNAL_DIR/extracted_document.txt"
    echo "----------------------------------------"
    
    print_security "SECURITY BREACH: File is completely readable!"
    print_security "Reason: No encryption occurred because no application accessed it"
    print_warning "The file was in plaintext the entire time!"
}

# Test Case 2: Simulate partial access then extract
test_partial_access_extraction() {
    print_header "TEST 2: PARTIAL ACCESS THEN EXTRACTION"
    
    print_step "2.1 Simulating application accessing first part of file..."
    
    # Simulate encrypting first 1KB (as if application read header)
    local guardpoint_file="$GUARDPOINT_DIR/document.txt"
    local temp_file="/tmp/partial_encrypted.tmp"
    
    # Extract first 1KB and encrypt it
    head -c 1024 "$guardpoint_file" > "/tmp/first_1kb.tmp"
    openssl enc -aes-256-cbc -salt -in "/tmp/first_1kb.tmp" -out "/tmp/first_1kb.enc" -k "$ENCRYPTION_KEY" 2>/dev/null
    
    # Get the rest of the file (unchanged)
    tail -c +1025 "$guardpoint_file" > "/tmp/rest_of_file.tmp"
    
    # Combine encrypted header with plaintext rest
    cat "/tmp/first_1kb.enc" "/tmp/rest_of_file.tmp" > "$temp_file"
    cp "$temp_file" "$guardpoint_file"
    
    print_result "Simulated: Application accessed first 1KB (now encrypted)"
    print_info "File state: First 1KB encrypted, rest plaintext"
    
    print_step "2.2 Extracting partially encrypted file..."
    cp "$guardpoint_file" "$EXTERNAL_DIR/partial_extracted.txt"
    
    print_step "2.3 Analyzing extracted file security..."
    print_info "First 1KB (should be encrypted gibberish):"
    echo "----------------------------------------"
    head -c 100 "$EXTERNAL_DIR/partial_extracted.txt" | xxd -l 50
    echo "----------------------------------------"
    
    print_info "Rest of file (checking if readable):"
    echo "----------------------------------------"
    tail -c +1025 "$EXTERNAL_DIR/partial_extracted.txt" | head -10
    echo "----------------------------------------"
    
    print_security "SECURITY BREACH: Most of the file is still readable!"
    print_security "Only the accessed portion (first 1KB) is encrypted"
    print_warning "Unaccessed data remains in plaintext and is exposed!"
    
    # Clean up temp files
    rm -f /tmp/first_1kb.tmp /tmp/first_1kb.enc /tmp/rest_of_file.tmp "$temp_file"
}

# Test Case 3: Full access then extract
test_full_access_extraction() {
    print_header "TEST 3: FULL ACCESS THEN EXTRACTION"
    
    print_step "3.1 Simulating full file encryption (after complete access)..."
    
    local guardpoint_file="$GUARDPOINT_DIR/document.txt"
    
    # Restore original file first
    cp "$ORIGINAL_FILE" "$guardpoint_file"
    
    # Encrypt entire file (simulate complete access over time)
    openssl enc -aes-256-cbc -salt -in "$guardpoint_file" -out "/tmp/fully_encrypted.tmp" -k "$ENCRYPTION_KEY" 2>/dev/null
    cp "/tmp/fully_encrypted.tmp" "$guardpoint_file"
    
    print_result "Simulated: Application has accessed entire file over time"
    print_info "File state: 100% encrypted"
    
    print_step "3.2 Extracting fully encrypted file..."
    cp "$guardpoint_file" "$EXTERNAL_DIR/fully_encrypted_extracted.txt"
    
    print_step "3.3 Testing readability of fully encrypted extraction..."
    print_info "Extracted file content:"
    echo "----------------------------------------"
    head -c 200 "$EXTERNAL_DIR/fully_encrypted_extracted.txt" | xxd -l 100
    echo "----------------------------------------"
    
    # Try to find any readable text
    if grep -q "CONFIDENTIAL" "$EXTERNAL_DIR/fully_encrypted_extracted.txt" 2>/dev/null; then
        print_security "SECURITY BREACH: Readable text found!"
    else
        print_result "SECURE: File is completely encrypted and unreadable"
    fi
    
    rm -f /tmp/fully_encrypted.tmp
}

# Test Case 4: Real-world database scenario
test_database_scenario() {
    print_header "TEST 4: REAL-WORLD DATABASE SCENARIO"
    
    print_step "4.1 Creating simulated database file..."
    
    # Create a larger file simulating database structure
    local db_file="$GUARDPOINT_DIR/customer_database.db"
    
    cat > "$db_file" << 'EOF'
DATABASE_HEADER_MAGIC_BYTES_12345
TABLE: customers
ID | NAME | SSN | CREDIT_CARD | PHONE
1 | Alice Johnson | 111-11-1111 | 4532-1111-1111-1111 | 555-0001
2 | Bob Wilson | 222-22-2222 | 4532-2222-2222-2222 | 555-0002
3 | Carol Davis | 333-33-3333 | 4532-3333-3333-3333 | 555-0003

TABLE: transactions
ID | CUSTOMER_ID | AMOUNT | DATE | DESCRIPTION
1001 | 1 | $5000.00 | 2025-01-01 | Salary Deposit
1002 | 2 | $2500.00 | 2025-01-02 | Consulting Fee
1003 | 3 | $750.00 | 2025-01-03 | Freelance Payment

TABLE: audit_log
[This table is rarely accessed and contains historical data]
TIMESTAMP | USER | ACTION | DETAILS
2024-01-01 | admin | CREATE_TABLE | customers
2024-01-02 | admin | CREATE_TABLE | transactions
[... thousands of historical audit entries ...]

SENSITIVE_ARCHIVE_DATA_RARELY_ACCESSED:
Historical customer data from 2020-2023...
[This section is almost never accessed by the database]
EOF

    print_result "Created simulated customer database"
    
    print_step "4.2 Simulating database startup (accessing header + active tables)..."
    
    # Simulate database reading header and active customer/transaction tables
    # Encrypt first 1KB (header + customers + transactions)
    head -c 1024 "$db_file" > "/tmp/active_data.tmp"
    openssl enc -aes-256-cbc -salt -in "/tmp/active_data.tmp" -out "/tmp/active_data.enc" -k "$ENCRYPTION_KEY" 2>/dev/null
    
    # Leave audit log and archive data unencrypted
    tail -c +1025 "$db_file" > "/tmp/inactive_data.tmp"
    
    # Combine
    cat "/tmp/active_data.enc" "/tmp/inactive_data.tmp" > "$db_file"
    
    print_result "Database simulation complete"
    print_info "Encrypted: Header + active customer/transaction data"
    print_info "Plaintext: Audit logs + historical archive data"
    
    print_step "4.3 Simulating data breach (attacker copies database file)..."
    cp "$db_file" "$EXTERNAL_DIR/stolen_database.db"
    
    print_step "4.4 Analyzing what attacker can access..."
    
    print_info "Checking if active customer data is protected:"
    echo "First 100 bytes (should be encrypted):"
    head -c 100 "$EXTERNAL_DIR/stolen_database.db" | xxd -l 50
    
    print_info "Checking if historical data is exposed:"
    echo "Historical data section:"
    tail -c +1025 "$EXTERNAL_DIR/stolen_database.db" | grep -A 5 "SENSITIVE_ARCHIVE_DATA" || echo "Not found in encrypted portion"
    
    # Check what's readable in the unencrypted portion
    echo "Searching for exposed sensitive data in unencrypted portion..."
    if tail -c +1025 "$EXTERNAL_DIR/stolen_database.db" | grep -q "SENSITIVE_ARCHIVE_DATA"; then
        print_security "SECURITY BREACH: Historical sensitive data is exposed!"
        print_security "Attacker can read:"
        tail -c +1025 "$EXTERNAL_DIR/stolen_database.db" | head -5
    fi
    
    rm -f /tmp/active_data.tmp /tmp/active_data.enc /tmp/inactive_data.tmp
}

# Show security recommendations
show_security_recommendations() {
    print_header "SECURITY RECOMMENDATIONS"
    
    echo -e "${YELLOW}Critical Security Findings:${NC}"
    echo "1. Files moved to guardpoint remain PLAINTEXT until accessed"
    echo "2. Files with partial access have mixed encryption state"
    echo "3. Copying files out exposes all unencrypted blocks"
    echo "4. Historical/archive data may never get encrypted"
    echo
    
    echo -e "${GREEN}Recommended Solutions:${NC}"
    echo
    echo "1. IMMEDIATE ENCRYPTION POLICY"
    echo "   - Encrypt files immediately upon entering guardpoint"
    echo "   - Trade performance for security"
    echo "   - Best for high-security environments"
    echo
    
    echo "2. BACKGROUND ENCRYPTION + FILE MONITORING"
    echo "   - Start background encryption immediately"
    echo "   - Monitor file movement out of guardpoints"
    echo "   - Alert/block extraction of incompletely encrypted files"
    echo
    
    echo "3. COPY PREVENTION POLICY"
    echo "   - Block copying files out of guardpoints"
    echo "   - Only allow authorized export processes"
    echo "   - Require encryption verification before export"
    echo
    
    echo "4. RAPID ENCRYPTION TRIGGERS"
    echo "   - Encrypt on ANY file access (read or write)"
    echo "   - Use faster encryption algorithms for real-time processing"
    echo "   - Accept performance overhead for security"
    echo
    
    echo -e "${RED}Production Deployment Rules:${NC}"
    echo "✓ Enable background encryption immediately"
    echo "✓ Monitor guardpoint file operations"
    echo "✓ Prevent unauthorized file extraction"
    echo "✓ Audit incomplete encryption states"
    echo "✓ Set maximum time limits for full encryption"
}

# Main demonstration
main() {
    print_header "GUARDPOINT FILE MOVEMENT SECURITY ANALYSIS"
    print_info "Testing security implications of moving files in/out of guardpoints"
    
    create_sensitive_document
    
    # Answer to Question 1
    test_immediate_move_back
    
    echo
    print_step "Press Enter to continue to partial access test..."
    read
    
    # Answer to Question 2  
    test_partial_access_extraction
    
    echo
    print_step "Press Enter to continue to full encryption test..."
    read
    
    test_full_access_extraction
    
    echo
    print_step "Press Enter to continue to database scenario..."
    read
    
    test_database_scenario
    
    show_security_recommendations
    
    print_header "ANSWERS TO YOUR QUESTIONS"
    echo -e "${GREEN}Question 1: Moving file to guardpoint and back - is it encrypted?${NC}"
    echo -e "${RED}Answer: NO! File remains completely plaintext if not accessed${NC}"
    echo
    echo -e "${GREEN}Question 2: Copying out partially accessed file - mixed encryption?${NC}"
    echo -e "${RED}Answer: YES! Unaccessed blocks remain plaintext and exposed${NC}"
    echo
    echo -e "${CYAN}This demonstrates why transparent encryption needs careful security policies!${NC}"
}

main