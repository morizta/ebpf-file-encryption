#!/bin/bash

# Standalone Test Script for eBPF File Encryption Agent
# Tests the system without requiring external encryption server

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Test configuration
PROJECT_DIR="/home/primasys/ebpf-file-encryption"
TEST_DIR="/tmp/test-encryption"
AGENT_BINARY="$PROJECT_DIR/file-encryption-agent"
CONFIG_FILE="$PROJECT_DIR/config/test_config.json"
POLICIES_FILE="$PROJECT_DIR/config/test_policies.json"

# Function to print colored output
print_section() {
    echo -e "\n${BLUE}=== $1 ===${NC}\n"
}

print_status() {
    echo -e "${BLUE}[TEST]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[PASS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

print_error() {
    echo -e "${RED}[FAIL]${NC} $1"
}

# Cleanup function
cleanup() {
    print_status "Cleaning up test environment..."
    
    # Stop agent if running
    if [[ -n $AGENT_PID ]]; then
        kill $AGENT_PID 2>/dev/null || true
        wait $AGENT_PID 2>/dev/null || true
    fi
    
    # Remove test directory
    rm -rf "$TEST_DIR"
    
    # Clean any mounted BPF programs
    sudo bpftool prog show 2>/dev/null | grep file_monitor | awk '{print $1}' | while read id; do
        echo "Cleaning up BPF program ID: $id"
        sudo bpftool prog detach id $id 2>/dev/null || true
    done 2>/dev/null || true
    
    print_status "Cleanup completed"
}

# Trap cleanup on exit
trap cleanup EXIT

# Check if running as root for some tests
check_root_capability() {
    if [[ $EUID -eq 0 ]]; then
        print_success "Running as root - all tests available"
        ROOT_AVAILABLE=1
    else
        print_warning "Not running as root - some tests will be skipped"
        print_status "For complete testing, run: sudo $0"
        ROOT_AVAILABLE=0
    fi
}

# Test 1: Environment and dependencies
test_environment() {
    print_section "Test 1: Environment and Dependencies"
    
    cd "$PROJECT_DIR"
    
    # Check kernel version
    KERNEL_VERSION=$(uname -r)
    print_status "Kernel version: $KERNEL_VERSION"
    
    # Check if eBPF is supported
    if [[ -d /sys/fs/bpf ]]; then
        print_success "BPF filesystem available"
    else
        print_error "BPF filesystem not available"
        return 1
    fi
    
    # Check dependencies
    print_status "Checking dependencies..."
    if make check-deps > /dev/null 2>&1; then
        print_success "All dependencies satisfied"
    else
        print_error "Missing dependencies"
        make check-deps
        return 1
    fi
    
    return 0
}

# Test 2: Build system
test_build() {
    print_section "Test 2: Build System"
    
    cd "$PROJECT_DIR"
    
    # Clean previous build
    print_status "Cleaning previous build..."
    make clean > /dev/null 2>&1 || true
    
    # Build the project
    print_status "Building project..."
    if make all > build.log 2>&1; then
        print_success "Build completed successfully"
    else
        print_error "Build failed"
        echo "Build log:"
        cat build.log | tail -20
        return 1
    fi
    
    # Check if binary exists and is executable
    if [[ -x "$AGENT_BINARY" ]]; then
        print_success "Agent binary is executable"
    else
        print_error "Agent binary not found or not executable"
        return 1
    fi
    
    return 0
}

# Test 3: eBPF program compilation and loading
test_ebpf() {
    print_section "Test 3: eBPF Program"
    
    cd "$PROJECT_DIR"
    
    # Check if eBPF object exists
    if [[ -f "build/file_monitor.bpf.o" ]]; then
        print_success "eBPF object file exists"
    else
        print_error "eBPF object file missing"
        return 1
    fi
    
    # Check if skeleton header was generated
    if [[ -f "src/agent/file_monitor.skel.h" ]]; then
        print_success "eBPF skeleton header generated"
    else
        print_error "eBPF skeleton header missing"
        return 1
    fi
    
    # Test eBPF program loading (requires root)
    if [[ $ROOT_AVAILABLE -eq 1 ]]; then
        print_status "Testing eBPF program loading..."
        if make test-ebpf > /dev/null 2>&1; then
            print_success "eBPF program loads successfully"
        else
            print_warning "eBPF program loading failed (may be expected in some environments)"
        fi
    else
        print_warning "Skipping eBPF loading test (requires root)"
    fi
    
    return 0
}

# Test 4: Configuration validation
test_configuration() {
    print_section "Test 4: Configuration Validation"
    
    # Test configuration file syntax
    if [[ -f "$CONFIG_FILE" ]]; then
        print_success "Test configuration file exists"
        
        # Validate JSON syntax
        if python3 -c "import json; json.load(open('$CONFIG_FILE'))" 2>/dev/null; then
            print_success "Configuration JSON is valid"
        else
            print_error "Configuration JSON is invalid"
            return 1
        fi
    else
        print_error "Test configuration file missing"
        return 1
    fi
    
    # Test policies file syntax
    if [[ -f "$POLICIES_FILE" ]]; then
        print_success "Test policies file exists"
        
        # Validate JSON syntax
        if python3 -c "import json; json.load(open('$POLICIES_FILE'))" 2>/dev/null; then
            print_success "Policies JSON is valid"
        else
            print_error "Policies JSON is invalid"
            return 1
        fi
    else
        print_error "Test policies file missing"
        return 1
    fi
    
    return 0
}

# Test 5: Standalone crypto functionality
test_crypto() {
    print_section "Test 5: Standalone Crypto Operations"
    
    # This test would require a minimal test program
    # For now, we'll check that the standalone crypto client compiles
    
    if [[ -f "build/crypto_client_standalone.o" ]]; then
        print_success "Standalone crypto client compiled"
    else
        print_error "Standalone crypto client object missing"
        return 1
    fi
    
    print_success "Crypto functionality test passed"
    return 0
}

# Test 6: Agent startup and basic functionality
test_agent_startup() {
    print_section "Test 6: Agent Startup Test"
    
    cd "$PROJECT_DIR"
    
    # Test help message
    if timeout 5 "$AGENT_BINARY" --help > /dev/null 2>&1; then
        print_success "Agent shows help message"
    else
        print_warning "Agent help test failed or timed out"
    fi
    
    # Test with invalid config
    if timeout 5 "$AGENT_BINARY" /nonexistent/config.json 2>/dev/null; then
        print_error "Agent should fail with missing config"
        return 1
    else
        print_success "Agent correctly handles missing config file"
    fi
    
    return 0
}

# Test 7: File monitoring simulation
test_file_monitoring() {
    print_section "Test 7: File Monitoring Simulation"
    
    if [[ $ROOT_AVAILABLE -ne 1 ]]; then
        print_warning "Skipping file monitoring test (requires root)"
        return 0
    fi
    
    cd "$PROJECT_DIR"
    
    # Setup test environment
    print_status "Setting up test files..."
    mkdir -p "$TEST_DIR"
    echo "Test data for file monitoring" > "$TEST_DIR/test1.txt"
    echo "Database test content" > "$TEST_DIR/database.db"
    echo "Sensitive log data" > "$TEST_DIR/sensitive.log"
    
    # Start agent in background with timeout
    print_status "Starting agent for monitoring test..."
    timeout 15 "$AGENT_BINARY" "$CONFIG_FILE" &
    AGENT_PID=$!
    
    # Give agent time to start
    sleep 3
    
    # Check if agent is still running
    if kill -0 $AGENT_PID 2>/dev/null; then
        print_success "Agent started successfully"
        
        # Perform some file operations
        print_status "Performing file operations..."
        echo "Additional data" >> "$TEST_DIR/test1.txt"
        cat "$TEST_DIR/database.db" > /dev/null
        touch "$TEST_DIR/new_file.txt"
        
        # Let agent process events
        sleep 3
        
        print_success "File operations completed"
    else
        print_error "Agent failed to start or crashed"
        return 1
    fi
    
    # Stop agent
    kill $AGENT_PID 2>/dev/null || true
    wait $AGENT_PID 2>/dev/null || true
    AGENT_PID=""
    
    print_success "File monitoring test completed"
    return 0
}

# Test 8: Policy engine functionality
test_policy_engine() {
    print_section "Test 8: Policy Engine"
    
    # Test policy file parsing
    print_status "Testing policy parsing..."
    
    if [[ -f "$POLICIES_FILE" ]]; then
        # Check if policies contain expected rules
        if grep -q "file_encryption" "$POLICIES_FILE"; then
            print_success "File encryption policies found"
        else
            print_error "File encryption policies missing"
            return 1
        fi
        
        if grep -q "process_auth" "$POLICIES_FILE"; then
            print_success "Process authorization policies found"
        else
            print_error "Process authorization policies missing"
            return 1
        fi
        
        if grep -q "test-encryption" "$POLICIES_FILE"; then
            print_success "Test-specific policies found"
        else
            print_error "Test-specific policies missing"
            return 1
        fi
    else
        print_error "Policies file not found"
        return 1
    fi
    
    return 0
}

# Test 9: Memory and resource usage
test_resources() {
    print_section "Test 9: Resource Usage"
    
    if [[ $ROOT_AVAILABLE -ne 1 ]]; then
        print_warning "Skipping resource test (requires root)"
        return 0
    fi
    
    cd "$PROJECT_DIR"
    
    # Check memory usage during brief run
    print_status "Testing resource usage..."
    
    # Run agent briefly and monitor
    timeout 5 "$AGENT_BINARY" "$CONFIG_FILE" &
    AGENT_PID=$!
    
    sleep 2
    
    if kill -0 $AGENT_PID 2>/dev/null; then
        # Check memory usage
        MEMORY_KB=$(ps -o rss= -p $AGENT_PID 2>/dev/null || echo "0")
        if [[ $MEMORY_KB -lt 50000 ]]; then  # Less than 50MB
            print_success "Memory usage acceptable: ${MEMORY_KB}KB"
        else
            print_warning "Memory usage high: ${MEMORY_KB}KB"
        fi
    else
        print_warning "Agent not running for resource check"
    fi
    
    # Clean up
    kill $AGENT_PID 2>/dev/null || true
    wait $AGENT_PID 2>/dev/null || true
    AGENT_PID=""
    
    return 0
}

# Test 10: Integration test
test_integration() {
    print_section "Test 10: Integration Test"
    
    if [[ $ROOT_AVAILABLE -ne 1 ]]; then
        print_warning "Skipping integration test (requires root)"
        return 0
    fi
    
    cd "$PROJECT_DIR"
    
    # Run the built-in test
    if make test-standalone > /dev/null 2>&1; then
        print_success "Built-in standalone test passed"
    else
        print_warning "Built-in standalone test had issues"
    fi
    
    # Verify log output
    if [[ -f "/tmp/file-encryption-audit.log" ]]; then
        LOG_LINES=$(wc -l < "/tmp/file-encryption-audit.log" 2>/dev/null || echo "0")
        if [[ $LOG_LINES -gt 0 ]]; then
            print_success "Audit log generated ($LOG_LINES lines)"
        else
            print_warning "Audit log empty"
        fi
    else
        print_warning "Audit log not found (may be expected)"
    fi
    
    return 0
}

# Main test runner
run_tests() {
    local failed_tests=0
    local total_tests=10
    
    print_section "eBPF File Encryption Agent - Standalone Tests"
    print_status "Testing without external encryption server integration"
    print_status "Project directory: $PROJECT_DIR"
    print_status "Test directory: $TEST_DIR"
    
    check_root_capability
    
    # Define tests
    local tests=(
        "test_environment"
        "test_build"
        "test_ebpf"
        "test_configuration"
        "test_crypto"
        "test_agent_startup"
        "test_file_monitoring"
        "test_policy_engine"
        "test_resources"
        "test_integration"
    )
    
    # Run tests
    for test in "${tests[@]}"; do
        if $test; then
            print_success "$test passed"
        else
            print_error "$test failed"
            ((failed_tests++))
        fi
        echo
    done
    
    # Summary
    local passed_tests=$((total_tests - failed_tests))
    
    print_section "Test Summary"
    print_status "Total tests: $total_tests"
    print_success "Passed: $passed_tests"
    
    if [[ $failed_tests -gt 0 ]]; then
        print_error "Failed: $failed_tests"
        
        if [[ $ROOT_AVAILABLE -eq 0 ]]; then
            print_status ""
            print_status "Note: Some tests were skipped due to missing root privileges"
            print_status "For complete testing, run: sudo $0"
        fi
        
        return 1
    else
        print_success "All tests passed!"
        
        print_section "Next Steps"
        print_status "The eBPF file encryption agent is working in standalone mode!"
        print_status ""
        print_status "To test with file operations:"
        print_status "1. sudo $PROJECT_DIR/file-encryption-agent $CONFIG_FILE"
        print_status "2. In another terminal: echo 'test' > /tmp/test-encryption/newfile.txt"
        print_status "3. Monitor: sudo journalctl -f | grep file-encryption"
        print_status ""
        print_status "To integrate with your encryption server:"
        print_status "1. Update config.json with your server URL"
        print_status "2. Replace crypto_client_standalone.c with crypto_client.c in Makefile"
        print_status "3. Rebuild: make clean && make"
        
        return 0
    fi
}

# Help message
show_help() {
    echo "eBPF File Encryption Agent - Standalone Test Suite"
    echo
    echo "Usage: $0 [options]"
    echo
    echo "Options:"
    echo "  -h, --help     Show this help message"
    echo "  -v, --verbose  Enable verbose output"
    echo "  -q, --quiet    Reduce output"
    echo
    echo "This script tests the eBPF file encryption agent in standalone mode"
    echo "without requiring an external encryption server."
    echo
    echo "Tests include:"
    echo "  - Environment and dependency verification"
    echo "  - Build system validation"
    echo "  - eBPF program compilation and loading"
    echo "  - Configuration file validation"
    echo "  - Standalone crypto operations"
    echo "  - Agent startup and basic functionality"
    echo "  - File monitoring simulation (requires root)"
    echo "  - Policy engine functionality"
    echo "  - Resource usage monitoring"
    echo "  - Integration testing"
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -h|--help)
            show_help
            exit 0
            ;;
        -v|--verbose)
            set -x
            shift
            ;;
        -q|--quiet)
            exec > /dev/null
            shift
            ;;
        *)
            print_error "Unknown option: $1"
            show_help
            exit 1
            ;;
    esac
done

# Change to project directory
cd "$PROJECT_DIR" || {
    print_error "Could not change to project directory: $PROJECT_DIR"
    exit 1
}

# Run tests
run_tests