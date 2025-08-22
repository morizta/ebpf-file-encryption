# eBPF File Encryption Agent

A transparent file encryption system using eBPF that integrates with existing encryption servers for key management.

## Features

- **Transparent Encryption**: Files are encrypted/decrypted on-the-fly without application modification
- **Process-based Authorization**: Only authorized processes can access encrypted files
- **eBPF-based Interception**: High-performance file I/O monitoring using eBPF
- **External Key Management**: Integrates with existing encryption server infrastructure
- **Policy Engine**: Flexible rules for file encryption and process authorization

## Architecture

```
Application Process
       ↓
   System Calls (openat, read, write)
       ↓
   eBPF Hook (intercepts calls)
       ↓
   Userspace Agent
       ↓
   Encryption/Decryption Logic ←→ External Encryption Server
       ↓
   Actual File System
```

## Components

1. **eBPF Program** (`src/ebpf/`): Kernel-space code that intercepts file operations
2. **Userspace Agent** (`src/agent/`): Handles encryption logic and policy enforcement
3. **Encryption Interface** (`src/crypto/`): Communication with external encryption server
4. **Policy Engine** (`src/policy/`): Process authorization and file encryption rules

## Build Requirements

- Linux kernel 4.7+ with eBPF support
- libbpf development headers
- clang/LLVM
- libssl-dev (for crypto operations)
- Development headers for your kernel version

## Quick Start

```bash
make
sudo ./file-encryption-agent --config config.json
```

## Configuration

See `config/example.json` for configuration options including:
- Encryption server endpoints
- File path patterns to encrypt
- Process authorization rules
- Encryption algorithms and parameters

## License

[Your License Here]