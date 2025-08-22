#!/bin/bash

# eBPF File Encryption Agent Integration Example
# This script demonstrates how to integrate with your existing encryption server

set -e

# Colors for output
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
NC='\033[0m'

print_section() {
    echo -e "\n${BLUE}=== $1 ===${NC}\n"
}

print_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

# Configuration for your encryption server
ENCRYPTION_SERVER_URL="https://your-encryption-server.com"
CLIENT_ID="file-encryption-agent"
CLIENT_SECRET="your-client-secret"

print_section "eBPF File Encryption Agent Integration Guide"

cat << 'EOF'
This script demonstrates how the eBPF File Encryption Agent integrates 
with your existing encryption server infrastructure.

Key Integration Points:
1. Key Management API calls
2. Authentication with your server
3. Policy synchronization
4. Audit log forwarding
5. Transparent file encryption/decryption

EOF

print_section "1. Encryption Server API Integration"

cat << 'EOF'
The agent communicates with your encryption server using REST APIs:

Key Management Endpoints:
- GET /api/keys?file_path={path}          - Retrieve encryption key
- POST /api/keys                          - Create new encryption key  
- PUT /api/keys/{key_id}                  - Update encryption key
- DELETE /api/keys/{key_id}               - Delete encryption key

Example API Request to your server:
EOF

echo "curl -X POST $ENCRYPTION_SERVER_URL/api/keys \\"
echo "  -H 'Content-Type: application/json' \\"
echo "  -H 'Authorization: Bearer $CLIENT_ID:$CLIENT_SECRET' \\"
echo "  -d '{"
echo "    \"operation\": \"create_key\","
echo "    \"file_path\": \"/var/lib/mysql/database.db\","
echo "    \"process_name\": \"mysqld\","
echo "    \"algorithm\": 1,"
echo "    \"client_id\": \"$CLIENT_ID\","
echo "    \"timestamp\": $(date +%s)"
echo "  }'"

print_section "2. Configuration Integration"

cat << 'EOF'
Update your configuration to point to your encryption server:

/etc/file-encryption/config.json:
EOF

cat << EOF
{
  "encryption_server_url": "$ENCRYPTION_SERVER_URL",
  "client_id": "$CLIENT_ID", 
  "client_secret": "$CLIENT_SECRET",
  "policy_file": "/etc/file-encryption/policies.json",
  "log_level": 2,
  "enforce_policies": true,
  "security": {
    "require_tls": true,
    "verify_certificates": true,
    "key_rotation_interval": 86400
  }
}
EOF

print_section "3. Policy Configuration"

cat << 'EOF'
Configure which files and processes should be encrypted:

/etc/file-encryption/policies.json:
EOF

cat << 'EOF'
{
  "rules": [
    {
      "id": 1,
      "type": "file_encryption",
      "action": "encrypt", 
      "path_pattern": "/var/lib/mysql/*",
      "process_pattern": "mysqld",
      "description": "Encrypt MySQL database files"
    },
    {
      "id": 2,
      "type": "process_auth",
      "action": "allow",
      "process_pattern": "mysqld",
      "user_pattern": "mysql",
      "description": "Allow MySQL process access"
    }
  ]
}
EOF

print_section "4. Integration Architecture"

cat << 'EOF'
Architecture Overview:

┌─────────────────┐    ┌──────────────────┐    ┌─────────────────────┐
│   Application   │    │   eBPF Agent     │    │  Your Encryption    │
│   (e.g. MySQL)  │    │                  │    │      Server         │
└─────────────────┘    └──────────────────┘    └─────────────────────┘
         │                       │                         │
         │ File I/O              │                         │
         ▼                       ▼                         │
┌─────────────────┐    ┌──────────────────┐                │
│   File System   │    │   eBPF Program   │                │
│                 │◄───┤   (Intercepts    │                │
│                 │    │    file ops)     │                │
└─────────────────┘    └──────────────────┘                │
         │                       │                         │
         │                       │ Key Request             │
         │                       ├─────────────────────────┤
         │                       │                         │
         │ Encrypted Data        │ Encryption Key          │
         ▼                       ◄─────────────────────────┤
┌─────────────────┐    ┌──────────────────┐                │
│ Encrypted Files │    │ Crypto Library   │                │
│   (on disk)     │    │ (AES-256-GCM)    │                │
└─────────────────┘    └──────────────────┘                │
                                 │                         │
                                 │ Audit Events            │
                                 └─────────────────────────┘

Process Flow:
1. Application attempts file access
2. eBPF program intercepts system calls  
3. Agent checks authorization policies
4. Agent requests encryption key from your server
5. Agent encrypts/decrypts data transparently
6. Application receives plaintext data
7. Encrypted data is stored on disk
8. Audit events are sent to your server
EOF

print_section "5. Server-Side Integration Requirements"

cat << 'EOF'
Your encryption server needs to implement these endpoints:

1. Key Management API:
   - Support for AES-256-GCM encryption keys
   - Key lifecycle management (create, rotate, delete)
   - Key access control based on process/user authorization

2. Authentication:
   - Client certificate or bearer token authentication
   - Support for the agent's client credentials

3. Policy Management:
   - API to update encryption policies
   - Webhook support for policy changes (optional)

4. Audit Integration:
   - Endpoint to receive audit events from the agent
   - Support for structured logging (JSON format)

Example server response format:
EOF

cat << 'EOF'
{
  "status": 0,
  "key_id": "a1b2c3d4e5f6...",
  "key": "0123456789abcdef...",
  "iv": "fedcba9876543210...",
  "algorithm": 1,
  "expiry": 1640995200
}
EOF

print_section "6. Deployment Steps"

cat << 'EOF'
1. Update Configuration:
   - Modify config.json with your server URL and credentials
   - Customize policies.json for your use case

2. Install Dependencies:
   sudo ./scripts/setup.sh

3. Build and Install:
   make && sudo make install

4. Configure Your Encryption Server:
   - Implement the required API endpoints
   - Configure authentication for the agent
   - Set up audit log ingestion

5. Start the Agent:
   sudo systemctl enable file-encryption-agent
   sudo systemctl start file-encryption-agent

6. Monitor Operation:
   journalctl -u file-encryption-agent -f
   tail -f /var/log/file-encryption-audit.log

7. Test Integration:
   ./scripts/test.sh
EOF

print_section "7. API Examples for Your Server"

cat << 'EOF'
Here are example implementations you can add to your encryption server:

Python Flask Example:
EOF

cat << 'EOF'
from flask import Flask, request, jsonify
import hashlib
import secrets

app = Flask(__name__)

@app.route('/api/keys', methods=['POST'])
def create_key():
    data = request.json
    
    # Generate new encryption key
    key_id = hashlib.sha256(data['file_path'].encode()).hexdigest()
    encryption_key = secrets.token_hex(32)  # 256-bit key
    iv = secrets.token_hex(16)              # 128-bit IV
    
    # Store in your key management system
    store_key(key_id, encryption_key, iv, data['file_path'])
    
    return jsonify({
        'status': 0,
        'key_id': key_id,
        'key': encryption_key,
        'iv': iv,
        'algorithm': 1,
        'expiry': int(time.time()) + 86400
    })

@app.route('/api/keys', methods=['GET'])
def get_key():
    file_path = request.args.get('file_path')
    
    # Retrieve from your key management system
    key_data = retrieve_key_by_path(file_path)
    
    if key_data:
        return jsonify({
            'status': 0,
            'key_id': key_data['key_id'],
            'key': key_data['key'],
            'iv': key_data['iv'],
            'algorithm': 1
        })
    else:
        return jsonify({'status': -4, 'error': 'Key not found'}), 404
EOF

print_section "8. Security Considerations"

cat << 'EOF'
Important security considerations for integration:

1. Network Security:
   - Use HTTPS/TLS for all API communications
   - Implement proper certificate validation
   - Consider using mutual TLS authentication

2. Key Management:
   - Never log encryption keys in plaintext
   - Implement proper key rotation policies
   - Use secure key storage (HSM recommended)

3. Access Control:
   - Validate client authentication for all requests
   - Implement rate limiting on key requests
   - Log all key access attempts

4. Audit and Monitoring:
   - Monitor agent connectivity and health
   - Alert on policy violations or encryption failures
   - Implement comprehensive audit logging

5. High Availability:
   - Design for server redundancy
   - Implement graceful degradation when server unavailable
   - Cache keys locally for short periods to handle outages
EOF

print_section "9. Troubleshooting"

cat << 'EOF'
Common integration issues and solutions:

1. Connection Issues:
   - Check network connectivity to encryption server
   - Verify TLS certificates are valid
   - Confirm firewall rules allow connections

2. Authentication Failures:
   - Verify client credentials in config.json
   - Check server-side authentication implementation
   - Review server access logs

3. Key Retrieval Failures:
   - Ensure your server implements required API endpoints
   - Check API response format matches expected schema
   - Verify key exists for the requested file path

4. Performance Issues:
   - Monitor key request latency
   - Implement key caching with appropriate TTL
   - Consider connection pooling for high-volume environments

Debug Commands:
   sudo journalctl -u file-encryption-agent --since "1 hour ago"
   curl -v $ENCRYPTION_SERVER_URL/api/status
   ./scripts/test.sh -v
EOF

print_success "Integration guide complete!"
print_info "Customize the configuration files and implement the server-side APIs"
print_info "Run './scripts/setup.sh' to install and configure the agent"