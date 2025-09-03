# eBPF File Encryption Agent Makefile - Hybrid C/Go Architecture

# Version information
VERSION ?= $(shell git describe --tags --always --dirty)
BUILD_TIME ?= $(shell date -u '+%Y-%m-%d_%H:%M:%S')
GIT_COMMIT ?= $(shell git rev-parse HEAD)

# Go settings
GOCMD = go
GOBUILD = $(GOCMD) build
GOCLEAN = $(GOCMD) clean
GOTEST = $(GOCMD) test
GOGET = $(GOCMD) get
GOMOD = $(GOCMD) mod

# C Compiler settings
CC = clang
CFLAGS = -O2 -g -Wall -Wextra -fPIC
INCLUDES = -I./include -I/usr/include -I/usr/src/linux-headers-$(shell uname -r)/arch/x86/include -I/usr/src/linux-headers-$(shell uname -r)/arch/x86/include/generated

# Libraries
LIBS = -lbpf -lelf -lcrypto -ljson-c -lpthread -lfuse3

# Build flags
GO_LDFLAGS = -ldflags="-X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME) -X main.gitCommit=$(GIT_COMMIT)"
CGO_ENABLED = 1

# Source directories
SRC_DIR = src
EBPF_SRC = $(SRC_DIR)/ebpf
BRIDGE_SRC = internal/ebpf

# Output directories
BUILD_DIR = build
BIN_DIR = $(BUILD_DIR)/bin
OBJ_DIR = $(BUILD_DIR)/obj

# Target files
EBPF_PROGRAM = $(BIN_DIR)/test.bpf.o
EBPF_MONITOR = $(BIN_DIR)/file_monitor.bpf.o
BRIDGE_LIB = $(BIN_DIR)/libebpf_bridge.so
GO_AGENT = $(BIN_DIR)/ebpf-agent
GO_CLI = $(BIN_DIR)/ebpf-cli
GO_KEYGEN = $(BIN_DIR)/ebpf-keygen

# Source files
EBPF_SOURCES = $(wildcard $(EBPF_SRC)/*.c)
BRIDGE_SOURCES = $(BRIDGE_SRC)/bridge.c

# Default target - build Go hybrid version
all: directories $(EBPF_PROGRAM) $(EBPF_MONITOR) $(BRIDGE_LIB) $(GO_AGENT) $(GO_CLI) $(GO_KEYGEN)

# Create directories
directories:
	@mkdir -p $(BUILD_DIR) $(BIN_DIR) $(OBJ_DIR)

# eBPF program compilation (unchanged - keep in C for performance)
$(EBPF_PROGRAM): $(EBPF_SRC)/test.bpf.c
	@echo "🔨 Compiling test eBPF program..."
	$(CC) $(CFLAGS) -target bpf -c $(EBPF_SRC)/test.bpf.c -o $@

# File monitor eBPF program
$(EBPF_MONITOR): $(EBPF_SRC)/file_monitor_simple.bpf.c
	@echo "🔨 Compiling file monitor eBPF program..."
	$(CC) $(CFLAGS) -target bpf -c $(EBPF_SRC)/file_monitor_simple.bpf.c -o $@

# C bridge library for CGO
$(BRIDGE_LIB): $(BRIDGE_SOURCES)
	@echo "🔨 Building C bridge library..."
	$(CC) $(CFLAGS) $(INCLUDES) -shared -o $@ $^ $(LIBS)

# Go agent (main hybrid implementation)
$(GO_AGENT): $(BRIDGE_LIB) mod-download
	@echo "🚀 Building Go agent..."
	CGO_ENABLED=$(CGO_ENABLED) CGO_LDFLAGS="-L$(BIN_DIR) -lebpf_bridge" \
	$(GOBUILD) $(GO_LDFLAGS) -o $@ ./cmd/agent

# Go CLI tool
$(GO_CLI): mod-download
	@echo "🚀 Building Go CLI..."
	CGO_ENABLED=0 $(GOBUILD) $(GO_LDFLAGS) -o $@ ./cmd/cli

# Go key generation tool
$(GO_KEYGEN): mod-download
	@echo "🚀 Building Go key generator..."
	CGO_ENABLED=0 $(GOBUILD) $(GO_LDFLAGS) -o $@ ./cmd/keygen


# Go module management
mod-download:
	@echo "📦 Downloading Go modules..."
	$(GOMOD) download

mod-tidy:
	@echo "📦 Tidying Go modules..."
	$(GOMOD) tidy

mod-vendor:
	@echo "📦 Vendoring Go modules..."
	$(GOMOD) vendor

# Install dependencies
install-deps:
	@echo "📦 Installing system dependencies..."
	sudo apt-get update
	sudo apt-get install -y \
		clang \
		llvm \
		libbpf-dev \
		libelf-dev \
		libssl-dev \
		libjson-c-dev \
		libfuse3-dev \
		fuse3 \
		linux-headers-$(shell uname -r) \
		pkg-config \
		golang-1.23 \
		golangci-lint \
		jq

install-go-deps: mod-download
	@echo "📦 Installing Go tools..."
	go install github.com/securecodewarrior/gosec/v2/cmd/gosec@latest
	go install golang.org/x/vuln/cmd/govulncheck@latest

# Setup development environment
setup: install-deps install-go-deps
	@echo "⚙️  Setting up development environment..."
	sudo mkdir -p /etc/ebpf-agent
	sudo mkdir -p /var/log/ebpf-agent
	sudo mkdir -p /var/lib/ebpf-agent/guardpoints
	sudo mkdir -p /tmp/ebpf-agent
	sudo mkdir -p /tmp/encrypted
	sudo mkdir -p /tmp/encrypted-storage
	sudo chown $(USER):$(USER) /var/log/ebpf-agent /var/lib/ebpf-agent /tmp/ebpf-agent /tmp/encrypted /tmp/encrypted-storage
	cp config/test_users_config.yaml /etc/ebpf-agent/config.yaml || true
	cp config/fuse_config.yaml /etc/ebpf-agent/ || true

# Test targets
test: test-unit test-integration test-benchmark

test-unit:
	@echo "🧪 Running Go unit tests..."
	$(GOTEST) -v -race -timeout=30s ./...

test-integration: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "🧪 Running integration tests..."
	./scripts/test.sh integration

test-benchmark: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "📊 Running performance benchmarks..."
	./scripts/performance_comparison.sh

test-guardpoint: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "🧪 Testing guardpoint functionality..."
	./scripts/guardpoint_demo.sh

test-mariadb: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "🧪 Testing with MariaDB workload..."
	./scripts/mariadb_guardpoint_test.sh

test-user-sets: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "🧪 Testing user sets..."
	./scripts/user_set_test.sh

test-process-sets: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "🧪 Testing process sets..."
	./scripts/process_set_test.sh

# Code quality
lint:
	@echo "🔍 Running linters..."
	golangci-lint run ./...
	
fmt:
	@echo "🎨 Formatting Go code..."
	$(GOCMD) fmt ./...

vet:
	@echo "🔍 Running go vet..."
	$(GOCMD) vet ./...

# Security scanning
security-scan:
	@echo "🛡️  Running security scan..."
	gosec ./...
	
vulns:
	@echo "🛡️  Checking for vulnerabilities..."
	govulncheck ./...

# Development utilities
run: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "🚀 Running hybrid Go agent..."
	sudo LD_LIBRARY_PATH=$(BIN_DIR) $(GO_AGENT) --config config/test_users_config.yaml


# Development mode (with hot reload)
dev: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "🔄 Running in development mode..."
	sudo LD_LIBRARY_PATH=$(BIN_DIR) $(GO_AGENT) --config config/test_users_config.yaml --log-level debug

# Generate configuration
gen-config: $(GO_KEYGEN)
	@echo "⚙️  Generating sample configuration..."
	$(GO_KEYGEN) generate-config --output config/generated_config.yaml

gen-keys: $(GO_KEYGEN)
	@echo "🔑 Generating encryption keys..."
	$(GO_KEYGEN) generate-keys --count 5 --output config/keys/

# Production build
production: CFLAGS += -O3 -DNDEBUG
production: GO_LDFLAGS += -s -w
production: clean all
	@echo "🏭 Production build completed"

# Docker targets
docker-build:
	@echo "🐳 Building Docker image..."
	docker build -t ebpf-file-encryption:$(VERSION) .

docker-run: docker-build
	@echo "🐳 Running Docker container..."
	docker run --rm --privileged --pid host \
		-v /var/log/ebpf-agent:/var/log/ebpf-agent \
		-v /etc/ebpf-agent:/etc/ebpf-agent \
		ebpf-file-encryption:$(VERSION)

# Debug targets
debug: CFLAGS += -DDEBUG -g3 -O0
debug: GO_LDFLAGS = -ldflags="-X main.version=$(VERSION)-debug"
debug: clean all

gdb: debug
	@echo "🐛 Running with GDB..."
	sudo gdb --args $(GO_AGENT) --config config/test_users_config.yaml


# Profiling
profile: $(GO_AGENT) $(EBPF_PROGRAM)
	@echo "📊 Running with profiling..."
	sudo LD_LIBRARY_PATH=$(BIN_DIR) $(GO_AGENT) --config config/test_users_config.yaml --enable-pprof

# Installation
install: $(GO_AGENT) $(GO_CLI) $(GO_KEYGEN) $(EBPF_PROGRAM)
	@echo "📦 Installing agent..."
	sudo install -m 755 $(GO_AGENT) /usr/local/bin/ebpf-agent
	sudo install -m 755 $(GO_CLI) /usr/local/bin/ebpf-cli
	sudo install -m 755 $(GO_KEYGEN) /usr/local/bin/ebpf-keygen
	sudo install -m 644 $(EBPF_PROGRAM) /usr/local/lib/ebpf-agent/
	sudo install -m 755 $(BRIDGE_LIB) /usr/local/lib/
	sudo systemctl daemon-reload || true

uninstall:
	@echo "🗑️  Uninstalling agent..."
	sudo rm -f /usr/local/bin/ebpf-agent
	sudo rm -f /usr/local/bin/ebpf-cli
	sudo rm -f /usr/local/bin/ebpf-keygen
	sudo rm -rf /usr/local/lib/ebpf-agent/
	sudo rm -f /usr/local/lib/libebpf_bridge.so

# Service management
service-install: install
	@echo "🔧 Installing systemd service..."
	sudo cp deployments/systemd/ebpf-agent.service /etc/systemd/system/
	sudo systemctl daemon-reload
	sudo systemctl enable ebpf-agent

service-start:
	@echo "▶️  Starting service..."
	sudo systemctl start ebpf-agent

service-stop:
	@echo "⏹️  Stopping service..."
	sudo systemctl stop ebpf-agent

service-status:
	@echo "📊 Service status:"
	sudo systemctl status ebpf-agent

# Clean targets
clean:
	@echo "🧹 Cleaning build artifacts..."
	rm -rf $(BUILD_DIR)
	rm -f *.o *.so
	$(GOCLEAN)

clean-all: clean clean-logs clean-test
	@echo "🧹 Deep cleaning..."
	$(GOCLEAN) -cache
	$(GOCLEAN) -modcache
	rm -rf vendor/

clean-logs:
	@echo "🧹 Cleaning log files..."
	sudo rm -rf /var/log/ebpf-agent/*.log
	sudo rm -rf /tmp/ebpf-agent/*.log
	rm -f *.log

clean-test:
	@echo "🧹 Cleaning test directories..."
	sudo rm -rf /tmp/encrypted/*
	sudo rm -rf /tmp/encrypted-storage/*
	sudo rm -rf /tmp/manual-crypto-test/
	sudo rm -rf /tmp/testguardpoint*/
	sudo rm -rf /tmp/mariadb_test_guardpoint/

clean-fuse:
	@echo "🧹 Cleaning FUSE mounts and directories..."
	-sudo umount /tmp/encrypted 2>/dev/null || true
	-sudo fusermount3 -u /tmp/encrypted 2>/dev/null || true
	sudo rm -rf /tmp/encrypted/*
	sudo rm -rf /tmp/encrypted-storage/*

# Monitoring
logs:
	@echo "📋 Showing agent logs..."
	sudo journalctl -u ebpf-agent -f

metrics:
	@echo "📊 Showing metrics (requires agent running)..."
	curl -s http://localhost:9090/metrics

health:
	@echo "❤️  Checking health (requires agent running)..."
	curl -s http://localhost:8080/health | jq .

# Documentation
docs:
	@echo "📚 Generating documentation..."
	$(GOCMD) doc -all ./... > docs/api/go-api.md

# Help
help:
	@echo "🚀 eBPF File Encryption Agent - Hybrid C/Go Architecture"
	@echo ""
	@echo "📋 Build Targets:"
	@echo "  all              - Build Go agent (recommended)"
	@echo "  production       - Production optimized build"
	@echo "  debug            - Debug build with symbols"
	@echo ""
	@echo "📦 Dependencies:"
	@echo "  install-deps     - Install system dependencies"
	@echo "  install-go-deps  - Install Go dependencies"
	@echo "  setup            - Complete development setup"
	@echo ""
	@echo "🧪 Testing:"
	@echo "  test             - Run all tests"
	@echo "  test-unit        - Run Go unit tests"
	@echo "  test-integration - Run integration tests"
	@echo "  test-benchmark   - Performance benchmarks"
	@echo "  test-guardpoint  - Test guardpoint functionality"
	@echo "  test-mariadb     - Test with MariaDB workload"
	@echo ""
	@echo "🚀 Running:"
	@echo "  run              - Run Go agent"
	@echo "  dev              - Run in development mode"
	@echo ""
	@echo "🔧 Tools:"
	@echo "  gen-config       - Generate sample configuration"
	@echo "  gen-keys         - Generate encryption keys"
	@echo "  profile          - Run with profiling enabled"
	@echo ""
	@echo "📦 Installation:"
	@echo "  install          - Install to system"
	@echo "  service-install  - Install systemd service"
	@echo "  service-start    - Start service"
	@echo "  service-stop     - Stop service"
	@echo ""
	@echo "🔍 Monitoring:"
	@echo "  logs             - Show agent logs"
	@echo "  metrics          - Show Prometheus metrics"
	@echo "  health           - Check agent health"
	@echo ""
	@echo "🧹 Maintenance:"
	@echo "  clean            - Clean build artifacts"
	@echo "  clean-all        - Deep clean (including Go cache)"
	@echo "  clean-logs       - Clean log files"
	@echo "  clean-test       - Clean test directories"
	@echo "  clean-fuse       - Clean FUSE mounts and directories"

.PHONY: all directories install-deps install-go-deps setup test test-unit test-integration test-benchmark test-guardpoint test-mariadb test-user-sets test-process-sets run dev gen-config gen-keys production debug gdb profile install uninstall service-install service-start service-stop service-status logs metrics health clean clean-all clean-logs clean-test clean-fuse docker-build docker-run docs help