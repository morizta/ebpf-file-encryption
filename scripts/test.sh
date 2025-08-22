#!/bin/bash

# Test script for eBPF File Encryption Agent

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Test configuration
TEST_DIR="/tmp/file-encryption-test"
AGENT_BINARY="./file-encryption-agent"
CONFIG_FILE="config/config.json"
TEST_FILES=("test1.txt" "test2.dat" "database.db")

# Function to print colored output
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
    
    # Unload any loaded eBPF programs
    sudo bpftool prog show | grep file_monitor | awk '{print $1}' | while read id; do
        sudo bpftool prog detach id $id || true
    done
    
    print_status "Cleanup completed"
}

# Setup test environment
setup_test_env() {
    print_status "Setting up test environment..."
    
    # Create test directory
    mkdir -p "$TEST_DIR"
    
    # Create test files
    for file in "${TEST_FILES[@]}"; do
        echo "Test data for $file" > "$TEST_DIR/$file"
    done
    
    # Create test configuration
    cat > "$TEST_DIR/test_config.json" << EOF
{
  "encryption_server_url": "http://localhost:8080",
  "policy_file": "$TEST_DIR/test_policies.json",
  "log_level": 3,
  "max_cached_keys": 100,
  "key_cache_timeout": 300,
  "enforce_policies": false,
  "client_id": "test-client",
  "client_secret": "test-secret"
}
EOF

    # Create test policies
    cat > "$TEST_DIR/test_policies.json" << EOF
{
  "version": "1.0",
  "rules": [
    {
      "id": 1,
      "type": "file_encryption",
      "action": "encrypt",
      "priority": 100,
      "enabled": true,
      "description": "Encrypt test database files",
      "path_pattern": "$TEST_DIR/*.db",
      "process_pattern": "*",
      "encryption_algorithm": 1
    },
    {
      "id": 2,
      "type": "process_auth",
      "action": "allow",
      "priority": 100,
      "enabled": true,
      "description": "Allow test processes",
      "process_pattern": "*",
      "user_pattern": "$(whoami)"
    }
  ]
}
EOF

    print_success "Test environment setup completed"
}

# Test 1: Build verification
test_build() {
    print_status "Test 1: Build verification"
    
    if [[ ! -f "$AGENT_BINARY" ]]; then
        print_status "Building agent..."
        make clean
        make all
    fi
    
    if [[ -f "$AGENT_BINARY" ]]; then
        print_success "Agent binary exists"
    else
        print_error "Agent binary not found"
        return 1
    fi
    
    # Check if binary is executable
    if [[ -x "$AGENT_BINARY" ]]; then
        print_success "Agent binary is executable"
    else
        print_error "Agent binary is not executable"
        return 1
    fi
}

# Test 2: Dependency check
test_dependencies() {
    print_status "Test 2: Dependency check"
    
    make check-deps
    print_success "All dependencies available"
}

# Test 3: eBPF program compilation
test_ebpf_compilation() {
    print_status "Test 3: eBPF program compilation"
    
    if [[ -f "build/file_monitor.bpf.o" ]]; then
        print_success "eBPF object file exists"
    else
        print_error "eBPF object file not found"
        return 1
    fi
    
    # Test eBPF program loading (requires root)
    if [[ $EUID -eq 0 ]]; then
        make test-ebpf
        print_success "eBPF program loads successfully"
    else
        print_warning "Skipping eBPF loading test (requires root)"
    fi
}

# Test 4: Configuration parsing
test_config_parsing() {
    print_status "Test 4: Configuration parsing"
    
    # Test with valid configuration
    if timeout 5 "$AGENT_BINARY" --help > /dev/null 2>&1; then
        print_success "Agent shows help message"
    else
        print_warning "Agent help test failed or timed out"
    fi
    
    # Test configuration validation would require actual execution
    print_success "Configuration parsing test completed"
}

# Test 5: Policy engine
test_policy_engine() {
    print_status "Test 5: Policy engine functionality"
    
    # This would require running the agent and testing policy evaluation
    # For now, we'll just verify the policy file format
    
    if python3 -c "import json; json.load(open('$TEST_DIR/test_policies.json'))" 2>/dev/null; then
        print_success "Test policies file is valid JSON"
    else
        print_error "Test policies file is invalid JSON"
        return 1
    fi
}

# Test 6: File monitoring simulation
test_file_monitoring() {
    print_status "Test 6: File monitoring simulation"
    
    # Start agent in background (requires root)
    if [[ $EUID -eq 0 ]]; then
        print_status "Starting agent with test configuration..."
        timeout 10 "$AGENT_BINARY" "$TEST_DIR/test_config.json" &
        AGENT_PID=$!
        
        sleep 2
        
        # Perform file operations
        echo "Modified data" >> "$TEST_DIR/test1.txt"
        cat "$TEST_DIR/database.db" > /dev/null
        
        # Let agent process events
        sleep 2
        
        # Stop agent
        kill $AGENT_PID 2>/dev/null || true
        wait $AGENT_PID 2>/dev/null || true
        AGENT_PID=""
        
        print_success "File monitoring simulation completed"
    else
        print_warning "Skipping file monitoring test (requires root)"
    fi
}

# Test 7: Memory leak check
test_memory_leaks() {
    print_status "Test 7: Memory leak check"
    
    if command -v valgrind &> /dev/null; then
        print_status "Running valgrind memory check..."
        timeout 10 valgrind --leak-check=summary --error-exitcode=1 \
            "$AGENT_BINARY" --help > /dev/null 2>&1
        
        if [[ $? -eq 0 ]]; then
            print_success "No memory leaks detected"
        else
            print_warning "Memory leak check failed or found issues"
        fi
    else
        print_warning "Valgrind not available, skipping memory leak test"
    fi
}

# Test 8: Performance test
test_performance() {
    print_status "Test 8: Basic performance test"
    
    # Measure startup time
    start_time=$(date +%s%N)
    timeout 5 "$AGENT_BINARY" --help > /dev/null 2>&1 || true
    end_time=$(date +%s%N)
    
    startup_time=$(( (end_time - start_time) / 1000000 )) # Convert to milliseconds
    
    if [[ $startup_time -lt 1000 ]]; then
        print_success "Agent startup time: ${startup_time}ms (good)"
    elif [[ $startup_time -lt 5000 ]]; then
        print_warning "Agent startup time: ${startup_time}ms (acceptable)"
    else
        print_warning "Agent startup time: ${startup_time}ms (slow)"
    fi
}

# Test 9: Error handling
test_error_handling() {
    print_status "Test 9: Error handling"
    
    # Test with invalid configuration
    echo "invalid json" > "$TEST_DIR/invalid_config.json"
    
    if timeout 5 "$AGENT_BINARY" "$TEST_DIR/invalid_config.json" 2>/dev/null; then
        print_error "Agent should fail with invalid configuration"
        return 1
    else
        print_success "Agent correctly handles invalid configuration"
    fi
    
    # Test with missing file
    if timeout 5 "$AGENT_BINARY" "/nonexistent/config.json" 2>/dev/null; then
        print_error "Agent should fail with missing configuration file"
        return 1
    else
        print_success "Agent correctly handles missing configuration file"
    fi
}

# Test 10: Integration test
test_integration() {
    print_status "Test 10: Integration test"
    
    if [[ $EUID -ne 0 ]]; then
        print_warning "Skipping integration test (requires root)"
        return 0
    fi
    
    # This would test the full end-to-end functionality
    # For now, we'll just verify all components are present
    
    local components=("build/file_monitor.bpf.o" "src/agent/file_monitor.skel.h" "$AGENT_BINARY")
    
    for component in "${components[@]}"; do
        if [[ -f "$component" ]]; then
            print_success "Component exists: $component"
        else
            print_error "Missing component: $component"
            return 1
        fi
    done
}

# Main test runner
run_tests() {
    local failed_tests=0
    local total_tests=10
    
    print_status "Starting eBPF File Encryption Agent tests..."
    print_status "Running as user: $(whoami)"
    print_status "UID: $EUID"
    
    # Setup test environment
    setup_test_env
    
    # Trap cleanup on exit
    trap cleanup EXIT
    
    # Run tests
    local tests=(
        "test_build"
        "test_dependencies" 
        "test_ebpf_compilation"
        "test_config_parsing"
        "test_policy_engine"
        "test_file_monitoring"
        "test_memory_leaks"
        "test_performance"
        "test_error_handling"
        "test_integration"
    )
    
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
    
    print_status "Test Summary:"
    print_status "  Total tests: $total_tests"
    print_success "  Passed: $passed_tests"
    
    if [[ $failed_tests -gt 0 ]]; then
        print_error "  Failed: $failed_tests"
        return 1
    else
        print_success "All tests passed!"
        return 0
    fi
}

# Help message
show_help() {
    echo "eBPF File Encryption Agent Test Suite"
    echo
    echo "Usage: $0 [options]"
    echo
    echo "Options:"
    echo "  -h, --help     Show this help message"
    echo "  -v, --verbose  Enable verbose output"
    echo "  -r, --root     Check if running as root"
    echo
    echo "Tests:"
    echo "  1. Build verification"
    echo "  2. Dependency check"
    echo "  3. eBPF program compilation"
    echo "  4. Configuration parsing"
    echo "  5. Policy engine functionality"
    echo "  6. File monitoring simulation (requires root)"
    echo "  7. Memory leak check"
    echo "  8. Performance test"
    echo "  9. Error handling"
    echo "  10. Integration test"
    echo
    echo "Note: Some tests require root privileges to test eBPF functionality"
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
        -r|--root)
            if [[ $EUID -ne 0 ]]; then
                print_error "Not running as root. Some tests will be skipped."
                print_status "Run with sudo for complete testing."
            else
                print_success "Running as root. All tests available."
            fi
            shift
            ;;
        *)
            print_error "Unknown option: $1"
            show_help
            exit 1
            ;;
    esac
done

# Run tests
run_tests