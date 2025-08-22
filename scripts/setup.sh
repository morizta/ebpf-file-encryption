#!/bin/bash

# eBPF File Encryption Agent Setup Script

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        print_error "This script must be run as root (use sudo)"
        exit 1
    fi
}

# Check Linux distribution
check_distribution() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        DISTRO=$ID
        VERSION=$VERSION_ID
    else
        print_error "Cannot determine Linux distribution"
        exit 1
    fi
    
    print_status "Detected distribution: $DISTRO $VERSION"
}

# Install dependencies based on distribution
install_dependencies() {
    print_status "Installing dependencies..."
    
    case $DISTRO in
        ubuntu|debian)
            apt update
            apt install -y \
                clang \
                llvm \
                libbpf-dev \
                libjson-c-dev \
                libcurl4-openssl-dev \
                libssl-dev \
                linux-tools-generic \
                linux-headers-$(uname -r) \
                build-essential \
                pkg-config \
                git
            ;;
        fedora|centos|rhel)
            if command -v dnf &> /dev/null; then
                dnf install -y \
                    clang \
                    llvm \
                    libbpf-devel \
                    json-c-devel \
                    libcurl-devel \
                    openssl-devel \
                    kernel-devel \
                    kernel-headers \
                    make \
                    gcc \
                    pkgconfig
            else
                yum install -y \
                    clang \
                    llvm \
                    libbpf-devel \
                    json-c-devel \
                    libcurl-devel \
                    openssl-devel \
                    kernel-devel \
                    kernel-headers \
                    make \
                    gcc \
                    pkgconfig
            fi
            ;;
        *)
            print_error "Unsupported distribution: $DISTRO"
            print_status "Please install dependencies manually:"
            print_status "  - clang, llvm"
            print_status "  - libbpf development headers"
            print_status "  - json-c development headers"
            print_status "  - libcurl development headers" 
            print_status "  - openssl development headers"
            print_status "  - kernel headers for $(uname -r)"
            exit 1
            ;;
    esac
    
    print_success "Dependencies installed successfully"
}

# Check kernel version and eBPF support
check_kernel() {
    KERNEL_VERSION=$(uname -r | cut -d. -f1-2)
    MAJOR=$(echo $KERNEL_VERSION | cut -d. -f1)
    MINOR=$(echo $KERNEL_VERSION | cut -d. -f2)
    
    print_status "Kernel version: $(uname -r)"
    
    # eBPF requires kernel 4.7+
    if (( MAJOR < 4 || (MAJOR == 4 && MINOR < 7) )); then
        print_error "eBPF requires kernel 4.7 or later"
        print_error "Current kernel: $(uname -r)"
        exit 1
    fi
    
    # Check if eBPF is enabled
    if [[ ! -d /sys/fs/bpf ]]; then
        print_warning "BPF filesystem not mounted"
        print_status "Mounting BPF filesystem..."
        mount -t bpf bpf /sys/fs/bpf || {
            print_error "Failed to mount BPF filesystem"
            exit 1
        }
    fi
    
    # Check if bpftool is available
    if ! command -v bpftool &> /dev/null; then
        print_warning "bpftool not found in PATH"
        # Try common locations
        for path in /usr/sbin/bpftool /usr/local/sbin/bpftool; do
            if [[ -f $path ]]; then
                ln -sf $path /usr/local/bin/bpftool
                print_status "Created symlink for bpftool"
                break
            fi
        done
    fi
    
    print_success "Kernel and eBPF support verified"
}

# Build the project
build_project() {
    print_status "Building file encryption agent..."
    
    # Clean and build
    make clean
    make check-deps
    make all
    
    print_success "Build completed successfully"
}

# Install the agent
install_agent() {
    print_status "Installing file encryption agent..."
    
    # Install binary
    make install
    
    # Create configuration directory
    mkdir -p /etc/file-encryption
    
    # Copy sample configuration if it doesn't exist
    if [[ ! -f /etc/file-encryption/config.json ]]; then
        cp config/config.json /etc/file-encryption/
        print_status "Copied sample configuration to /etc/file-encryption/"
    fi
    
    if [[ ! -f /etc/file-encryption/policies.json ]]; then
        cp config/policies.json /etc/file-encryption/
        print_status "Copied sample policies to /etc/file-encryption/"
    fi
    
    # Create log directory
    mkdir -p /var/log/file-encryption
    
    # Set permissions
    chmod 600 /etc/file-encryption/config.json
    chmod 644 /etc/file-encryption/policies.json
    
    print_success "Installation completed"
}

# Create systemd service
create_service() {
    print_status "Creating systemd service..."
    
    cat > /etc/systemd/system/file-encryption-agent.service << EOF
[Unit]
Description=eBPF File Encryption Agent
After=network.target
Wants=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/file-encryption-agent /etc/file-encryption/config.json
Restart=always
RestartSec=5
User=root
Group=root

# Security settings
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/log/file-encryption /sys/fs/bpf
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    
    print_success "Systemd service created"
    print_status "To enable and start the service:"
    print_status "  systemctl enable file-encryption-agent"
    print_status "  systemctl start file-encryption-agent"
}

# Run tests
run_tests() {
    print_status "Running tests..."
    
    # Test eBPF program loading
    make test-ebpf
    
    print_success "Tests completed successfully"
}

# Main setup function
main() {
    print_status "Starting eBPF File Encryption Agent setup..."
    
    check_root
    check_distribution
    check_kernel
    install_dependencies
    build_project
    install_agent
    create_service
    run_tests
    
    print_success "Setup completed successfully!"
    print_status ""
    print_status "Next steps:"
    print_status "1. Configure your encryption server URL in /etc/file-encryption/config.json"
    print_status "2. Customize policies in /etc/file-encryption/policies.json"
    print_status "3. Enable and start the service:"
    print_status "   systemctl enable file-encryption-agent"
    print_status "   systemctl start file-encryption-agent"
    print_status "4. Monitor logs:"
    print_status "   journalctl -u file-encryption-agent -f"
    print_status "   tail -f /var/log/file-encryption-audit.log"
}

# Run main function
main "$@"