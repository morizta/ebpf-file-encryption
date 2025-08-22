# eBPF File Encryption Agent Makefile

# Compiler and flags
CC := clang
CFLAGS := -O2 -g -Wall -Wextra -std=c99
LDFLAGS := -lbpf -lelf -lz -lssl -lcrypto -lpthread

# Directories
SRC_DIR := src
BUILD_DIR := build
INCLUDE_DIR := include
EBPF_DIR := $(SRC_DIR)/ebpf
AGENT_DIR := $(SRC_DIR)/agent
CRYPTO_DIR := $(SRC_DIR)/crypto
POLICY_DIR := $(SRC_DIR)/policy

# eBPF specific
BPFTOOL := bpftool
CLANG := clang
LLC := llc

# Kernel headers (adjust path as needed)
KERNEL_HEADERS := /usr/src/linux-headers-$(shell uname -r)
LIBBPF_DIR := /usr/include

# Include paths
INCLUDES := -I$(INCLUDE_DIR) -I$(LIBBPF_DIR) -I$(KERNEL_HEADERS)/include -I$(KERNEL_HEADERS)/include/uapi -I$(KERNEL_HEADERS)/arch/x86/include -I$(KERNEL_HEADERS)/arch/x86/include/uapi

# eBPF CFLAGS
BPF_CFLAGS := -O2 -target bpf -D__BPF_TRACING__ -I/usr/include

# Source files
AGENT_SOURCES := $(AGENT_DIR)/main_standalone.c
CRYPTO_SOURCES := $(CRYPTO_DIR)/crypto_client_standalone.c
POLICY_SOURCES := $(POLICY_DIR)/policy_engine.c

# Object files
AGENT_OBJECTS := $(BUILD_DIR)/main_standalone.o
CRYPTO_OBJECTS := $(BUILD_DIR)/crypto_client_standalone.o
POLICY_OBJECTS := $(BUILD_DIR)/policy_engine.o

# eBPF objects
EBPF_SOURCE := $(EBPF_DIR)/test.bpf.c
EBPF_OBJECT := $(BUILD_DIR)/file_monitor.bpf.o
EBPF_SKEL := $(AGENT_DIR)/file_monitor.skel.h

# Target executable
TARGET := file-encryption-agent

# Test target (simple version without eBPF)
test-agent: $(AGENT_DIR)/test_agent.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $< -o $(BUILD_DIR)/test-agent
	@echo "Test agent built successfully"

# Default target
all: $(TARGET)

# Create build directory
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# Compile eBPF program
$(EBPF_OBJECT): $(EBPF_SOURCE) | $(BUILD_DIR)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# Generate BPF skeleton header
$(EBPF_SKEL): $(EBPF_OBJECT)
	$(BPFTOOL) gen skeleton $< > $@

# Compile agent main
$(AGENT_OBJECTS): $(AGENT_SOURCES) $(EBPF_SKEL) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Compile crypto client
$(CRYPTO_OBJECTS): $(CRYPTO_SOURCES) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Compile policy engine
$(POLICY_OBJECTS): $(POLICY_SOURCES) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

# Link final executable (simplified for standalone testing)
$(TARGET): $(AGENT_OBJECTS) $(EBPF_OBJECT)
	$(CC) $(AGENT_OBJECTS) -o $@ $(LDFLAGS)

# Install target
install: $(TARGET)
	sudo cp $(TARGET) /usr/local/bin/
	sudo chmod +x /usr/local/bin/$(TARGET)
	sudo mkdir -p /etc/file-encryption
	@echo "Installation complete. Configure /etc/file-encryption/config.json before running."

# Uninstall target
uninstall:
	sudo rm -f /usr/local/bin/$(TARGET)
	@echo "Uninstallation complete."

# Clean build artifacts
clean:
	rm -rf $(BUILD_DIR)
	rm -f $(EBPF_SKEL)
	rm -f $(TARGET)

# Clean and rebuild
rebuild: clean all

# Check dependencies
check-deps:
	@echo "Checking dependencies..."
	@which clang > /dev/null || (echo "ERROR: clang not found. Install with: sudo apt install clang" && exit 1)
	@which bpftool > /dev/null || (echo "ERROR: bpftool not found. Install with: sudo apt install linux-tools-generic" && exit 1)
	@pkg-config --exists libbpf || (echo "ERROR: libbpf not found. Install with: sudo apt install libbpf-dev" && exit 1)
	@pkg-config --exists openssl || (echo "ERROR: openssl not found. Install with: sudo apt install libssl-dev" && exit 1)
	@test -d $(KERNEL_HEADERS) || (echo "ERROR: Kernel headers not found. Install with: sudo apt install linux-headers-$(shell uname -r)" && exit 1)
	@echo "All dependencies found."

# Setup development environment
setup-dev:
	sudo apt update
	sudo apt install -y \
		clang \
		llvm \
		libbpf-dev \
		libssl-dev \
		linux-tools-generic \
		linux-headers-$(shell uname -r) \
		build-essential
	@echo "Development environment setup complete."

# Run with sample configuration
run-sample: $(TARGET)
	@if [ ! -f config/config.json ]; then \
		echo "Creating sample configuration..."; \
		mkdir -p config; \
		echo '{}' > config/config.json; \
	fi
	sudo ./$(TARGET) config/config.json

# Test standalone mode (no server required)
test-standalone: $(TARGET)
	@echo "Testing standalone mode..."
	@mkdir -p /tmp/test-encryption
	@echo "Test data" > /tmp/test-encryption/test1.txt
	@echo "Database content" > /tmp/test-encryption/database.db
	sudo timeout 10 ./$(TARGET) config/test_config.json || true
	@echo "Standalone test completed"

# Test eBPF program loading (requires root)
test-ebpf: $(EBPF_OBJECT)
	@echo "Testing eBPF program loading..."
	sudo $(BPFTOOL) prog load $(EBPF_OBJECT) /sys/fs/bpf/file_monitor_test
	sudo $(BPFTOOL) prog show pinned /sys/fs/bpf/file_monitor_test
	sudo rm -f /sys/fs/bpf/file_monitor_test
	@echo "eBPF program test passed."

# Show eBPF program info
show-ebpf-info: $(EBPF_OBJECT)
	$(BPFTOOL) prog dump xlated $(EBPF_OBJECT)

# Format code
format:
	find $(SRC_DIR) $(INCLUDE_DIR) -name "*.c" -o -name "*.h" | xargs clang-format -i

# Static analysis
analyze:
	find $(SRC_DIR) -name "*.c" | xargs clang --analyze $(CFLAGS) $(INCLUDES)

# Generate documentation
docs:
	doxygen Doxyfile

# Package for distribution
package: $(TARGET)
	mkdir -p dist/file-encryption-agent
	cp $(TARGET) dist/file-encryption-agent/
	cp README.md dist/file-encryption-agent/
	cp -r config dist/file-encryption-agent/
	cp -r scripts dist/file-encryption-agent/
	tar -czf dist/file-encryption-agent.tar.gz -C dist file-encryption-agent
	@echo "Package created: dist/file-encryption-agent.tar.gz"

# Development build with debug symbols
debug: CFLAGS += -DDEBUG -g3
debug: $(TARGET)

# Release build with optimizations
release: CFLAGS += -DNDEBUG -O3
release: $(TARGET)

# Help target
help:
	@echo "Available targets:"
	@echo "  all          - Build the file encryption agent (default)"
	@echo "  install      - Install the agent to /usr/local/bin"
	@echo "  uninstall    - Remove the agent from /usr/local/bin"
	@echo "  clean        - Clean build artifacts"
	@echo "  rebuild      - Clean and rebuild"
	@echo "  check-deps   - Check for required dependencies"
	@echo "  setup-dev    - Install development dependencies"
	@echo "  run-sample   - Run with sample configuration"
	@echo "  test-ebpf    - Test eBPF program loading"
	@echo "  show-ebpf-info - Show eBPF program information"
	@echo "  format       - Format code with clang-format"
	@echo "  analyze      - Run static analysis"
	@echo "  docs         - Generate documentation"
	@echo "  package      - Create distribution package"
	@echo "  debug        - Build with debug symbols"
	@echo "  release      - Build optimized release version"
	@echo "  help         - Show this help message"

# Declare phony targets
.PHONY: all install uninstall clean rebuild check-deps setup-dev run-sample test-ebpf show-ebpf-info format analyze docs package debug release help

# Default goal
.DEFAULT_GOAL := all