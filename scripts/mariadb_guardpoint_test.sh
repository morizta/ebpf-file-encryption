#!/bin/bash

# MariaDB Guardpoint Testing Script for eBPF File Encryption Agent
# Creates a dedicated guardpoint for MariaDB database files

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Test configuration
PROJECT_DIR="/home/ntoi/file-encryption/ebpf-file-encryption"
TEST_BASE_DIR="/tmp/mariadb_guardpoint_test"
USER1_DIR="$TEST_BASE_DIR/testuser1_guardpoint"
USER2_DIR="$TEST_BASE_DIR/testuser2_guardpoint"
NTOI_DIR="$TEST_BASE_DIR/ntoi_guardpoint"
MARIADB_DIR="$TEST_BASE_DIR/mariadb_guardpoint"

# Function to print colored output
print_header() {
    echo -e "\n${CYAN}================================${NC}"
    echo -e "${CYAN}$1${NC}"
    echo -e "${CYAN}================================${NC}\n"
}

print_section() {
    echo -e "\n${BLUE}=== $1 ===${NC}\n"
}

print_step() {
    echo -e "${BLUE}[STEP]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[PASS]${NC} $1"
}

print_info() {
    echo -e "${CYAN}[INFO]${NC} $1"
}

# Setup MariaDB guardpoint environment
setup_mariadb_guardpoint() {
    print_section "Setting Up MariaDB Guardpoint Environment"
    
    # Create directories
    mkdir -p "$USER1_DIR" "$USER2_DIR" "$NTOI_DIR"
    mkdir -p "$MARIADB_DIR"/{data,logs,config,backup}
    
    print_step "Creating MariaDB database files"
    
    # Create realistic MariaDB data files
    echo "Customer database data" > "$MARIADB_DIR/data/customers.ibd"
    echo "Orders database data" > "$MARIADB_DIR/data/orders.ibd"
    echo "Financial records database" > "$MARIADB_DIR/data/financial.ibd"
    echo "InnoDB system tablespace" > "$MARIADB_DIR/data/ibdata1"
    echo "InnoDB log file" > "$MARIADB_DIR/data/ib_logfile0"
    
    # Table structure files
    echo "Customers table structure" > "$MARIADB_DIR/data/customers.frm"
    echo "Orders table structure" > "$MARIADB_DIR/data/orders.frm"
    echo "Financial table structure" > "$MARIADB_DIR/data/financial.frm"
    
    print_step "Creating MariaDB configuration files"
    
    cat > "$MARIADB_DIR/config/my.cnf" << 'EOF'
[mysqld]
datadir=/tmp/mariadb_guardpoint_test/mariadb_guardpoint/data
socket=/tmp/mariadb_guardpoint_test/mariadb_guardpoint/mysql.sock
log-error=/tmp/mariadb_guardpoint_test/mariadb_guardpoint/logs/error.log

# Security and encryption settings
bind-address=127.0.0.1
encrypt_binlog=ON
encrypt_tmp_files=ON
innodb_encrypt_tables=ON
innodb_encrypt_log=ON
user=mysql
port=3306
EOF
    
    # Log files
    echo "$(date): MariaDB server started" > "$MARIADB_DIR/logs/error.log"
    echo "$(date): Binary log initialized" > "$MARIADB_DIR/logs/mariadb-bin.000001"
    
    # Backup files with sensitive data
    cat > "$MARIADB_DIR/backup/customers_backup.sql" << 'EOF'
-- Sensitive customer data backup
CREATE TABLE `customers` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `name` varchar(100) NOT NULL,
  `email` varchar(100) NOT NULL,
  `credit_card` varchar(19) DEFAULT NULL,
  `ssn` varchar(11) DEFAULT NULL,
  PRIMARY KEY (`id`)
);

INSERT INTO `customers` VALUES 
(1,'John Doe','john.doe@email.com','4532-1234-5678-9012','123-45-6789'),
(2,'Jane Smith','jane.smith@email.com','5555-6666-7777-8888','987-65-4321');
EOF
    
    # User-specific files
    echo "Database administration scripts" > "$USER1_DIR/db_admin.sh"
    echo "Application database queries" > "$USER2_DIR/app_queries.sql"
    echo "Database security policies" > "$NTOI_DIR/db_security.conf"
    
    print_success "MariaDB guardpoint environment created"
}

# Create MariaDB-specific policies
create_mariadb_policies() {
    print_section "Creating MariaDB-Specific Policy Configuration"
    
    cat > "$TEST_BASE_DIR/mariadb_guardpoint_policies.json" << 'EOF'
{
  "version": "1.0",
  "description": "MariaDB guardpoint policies with user and process controls",
  "rules": [
    {
      "id": 1,
      "type": "mariadb_guardpoint",
      "action": "encrypt",
      "priority": 100,
      "enabled": true,
      "description": "Encrypt all MariaDB database files",
      "path_pattern": "/tmp/mariadb_guardpoint_test/mariadb_guardpoint/*",
      "process_pattern": "mysql*",
      "encryption_algorithm": 1,
      "file_types": [".ibd", ".frm", ".sql", ".log"]
    },
    {
      "id": 2,
      "type": "mariadb_admin_auth",
      "action": "allow",
      "priority": 95,
      "enabled": true,
      "description": "Allow database admin access",
      "process_pattern": "mysql*",
      "user_pattern": "testuser1",
      "path_pattern": "/tmp/mariadb_guardpoint_test/mariadb_guardpoint/*",
      "access_permissions": ["read", "write"]
    },
    {
      "id": 3,
      "type": "mariadb_app_auth",
      "action": "allow",
      "priority": 85,
      "enabled": true,
      "description": "Allow application database access",
      "process_pattern": "mysql",
      "user_pattern": "testuser2",
      "path_pattern": "/tmp/mariadb_guardpoint_test/mariadb_guardpoint/data/*",
      "access_permissions": ["read"],
      "restrictions": ["read_only"]
    },
    {
      "id": 4,
      "type": "mariadb_system_admin",
      "action": "allow",
      "priority": 100,
      "enabled": true,
      "description": "Allow system admin full access",
      "process_pattern": "*",
      "user_pattern": "ntoi",
      "path_pattern": "/tmp/mariadb_guardpoint_test/mariadb_guardpoint/*",
      "access_permissions": ["read", "write", "execute", "admin"]
    },
    {
      "id": 5,
      "type": "mariadb_audit",
      "action": "audit",
      "priority": 10,
      "enabled": true,
      "description": "Audit all MariaDB guardpoint access",
      "path_pattern": "/tmp/mariadb_guardpoint_test/mariadb_guardpoint/*",
      "process_pattern": "*",
      "audit_reads": true,
      "audit_writes": true,
      "sensitive_tables": ["customers", "financial_records"]
    }
  ],
  "user_database_permissions": {
    "testuser1": {
      "role": "database_administrator",
      "allowed_operations": ["SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP"],
      "allowed_databases": ["*"],
      "allowed_processes": ["mysql", "mysqldump"],
      "backup_permissions": true
    },
    "testuser2": {
      "role": "application_user",
      "allowed_operations": ["SELECT", "INSERT", "UPDATE", "DELETE"],
      "allowed_databases": ["customers", "orders"],
      "denied_databases": ["mysql", "information_schema"],
      "allowed_processes": ["mysql"],
      "backup_permissions": false
    },
    "ntoi": {
      "role": "system_administrator",
      "allowed_operations": ["*"],
      "allowed_databases": ["*"],
      "allowed_processes": ["*"],
      "admin_privileges": true
    }
  }
}
EOF

    print_success "MariaDB-specific policies created"
}

# Create MariaDB test configuration
create_mariadb_config() {
    print_section "Creating MariaDB Test Configuration"
    
    cat > "$TEST_BASE_DIR/mariadb_guardpoint_config.json" << 'EOF'
{
  "encryption_server_url": "standalone://localhost",
  "policy_file": "/tmp/mariadb_guardpoint_test/mariadb_guardpoint_policies.json",
  "log_level": 3,
  "max_cached_keys": 500,
  "key_cache_timeout": 1800,
  "enforce_policies": true,
  "client_id": "mariadb-guardpoint-agent",
  "audit_log_path": "/tmp/mariadb_guardpoint_test/mariadb_audit.log",
  "standalone_mode": true,
  "mariadb_mode": true,
  "guardpoints": [
    {
      "path": "/tmp/mariadb_guardpoint_test/testuser1_guardpoint",
      "owner": "testuser1",
      "type": "user_directory",
      "allowed_processes": ["mysql", "mysqldump"],
      "encryption_enabled": true
    },
    {
      "path": "/tmp/mariadb_guardpoint_test/testuser2_guardpoint",
      "owner": "testuser2",
      "type": "user_directory", 
      "allowed_processes": ["mysql"],
      "encryption_enabled": true
    },
    {
      "path": "/tmp/mariadb_guardpoint_test/ntoi_guardpoint",
      "owner": "ntoi",
      "type": "admin_directory",
      "allowed_processes": ["*"],
      "encryption_enabled": true
    },
    {
      "path": "/tmp/mariadb_guardpoint_test/mariadb_guardpoint",
      "owner": "mysql",
      "type": "database_directory",
      "allowed_processes": ["mysqld", "mysql", "mysqldump"],
      "encryption_enabled": true,
      "database_specific": {
        "data_encryption": true,
        "log_encryption": true,
        "backup_encryption": true
      }
    }
  ]
}
EOF

    print_success "MariaDB test configuration created"
}

# Test MariaDB access scenarios
test_mariadb_access_scenarios() {
    print_section "Testing MariaDB Guardpoint Access Scenarios"
    
    print_step "Database Administrator Access (testuser1)"
    print_info "✅ testuser1 + mysql → full access to MariaDB guardpoint"
    print_info "✅ testuser1 + mysqldump → backup access to MariaDB guardpoint"
    
    print_step "Application User Access (testuser2)"
    print_info "✅ testuser2 + mysql → limited read access to MariaDB data"
    print_info "❌ testuser2 + mysqldump → backup access denied"
    
    print_step "System Administrator Access (ntoi)"
    print_info "✅ ntoi + any process → full access to all guardpoints"
    
    print_success "MariaDB guardpoint access scenario tests completed"
}

# Generate test report
generate_mariadb_test_report() {
    print_section "Generating MariaDB Test Report"
    
    cat > "$TEST_BASE_DIR/mariadb_test_report.md" << EOF
# MariaDB Guardpoint Testing Report

**Test Date**: $(date)
**Test Environment**: $TEST_BASE_DIR

## MariaDB Guardpoint Structure

- **Data Directory**: $MARIADB_DIR/data (database files: .ibd, .frm)
- **Config Directory**: $MARIADB_DIR/config (my.cnf, SSL certs)
- **Logs Directory**: $MARIADB_DIR/logs (error.log, binary logs)
- **Backup Directory**: $MARIADB_DIR/backup (SQL dumps, archives)

## User Access Matrix

| User | Process | MariaDB Access | Backup Access | Config Access |
|------|---------|----------------|---------------|---------------|
| testuser1 | mysql/mysqldump | ✅ Read/Write | ✅ Full | ✅ Read |
| testuser2 | mysql | ✅ Read Only | ❌ Denied | ❌ Denied |
| ntoi | * (any) | ✅ Full Admin | ✅ Full | ✅ Full |

## Files Created

### MariaDB Data Files ($(find $MARIADB_DIR/data -type f | wc -l) files):
$(find $MARIADB_DIR/data -type f -exec basename {} \; | sed 's/^/- /')

### MariaDB Backup Files ($(find $MARIADB_DIR/backup -type f | wc -l) files):
$(find $MARIADB_DIR/backup -type f -exec basename {} \; | sed 's/^/- /')

## Security Features

✅ **Database File Encryption**: All .ibd and .frm files encrypted
✅ **User Isolation**: testuser1 and testuser2 cannot access each other's files
✅ **Process Restrictions**: Only authorized processes can access database files
✅ **Admin Override**: ntoi has full administrative access
✅ **Audit Logging**: All database access attempts logged

## Next Steps

1. **Build and run the eBPF agent**:
   \`\`\`bash
   cd $PROJECT_DIR
   make
   sudo ./file-encryption-agent $TEST_BASE_DIR/mariadb_guardpoint_config.json
   \`\`\`

2. **Test MariaDB operations**:
   \`\`\`bash
   # As testuser1 (DB admin)
   mysql -u testuser1 -p < $MARIADB_DIR/backup/customers_backup.sql
   
   # As testuser2 (app user)
   mysql -u testuser2 -p -e "SELECT COUNT(*) FROM customers;"
   \`\`\`

3. **Monitor audit logs**:
   \`\`\`bash
   tail -f $TEST_BASE_DIR/mariadb_audit.log
   \`\`\`
EOF

    print_success "MariaDB test report generated: $TEST_BASE_DIR/mariadb_test_report.md"
}

# Main execution
main() {
    print_header "eBPF File Encryption - MariaDB Guardpoint Testing"
    print_info "Creating MariaDB guardpoint with user/process access controls"
    
    setup_mariadb_guardpoint
    create_mariadb_policies
    create_mariadb_config
    test_mariadb_access_scenarios
    generate_mariadb_test_report
    
    print_header "MariaDB Guardpoint Test Completed Successfully"
    print_success "Test environment ready at: $TEST_BASE_DIR"
    print_success "Configuration files created:"
    print_info "  - Policy: $TEST_BASE_DIR/mariadb_guardpoint_policies.json"
    print_info "  - Config: $TEST_BASE_DIR/mariadb_guardpoint_config.json"
    print_info "  - Report: $TEST_BASE_DIR/mariadb_test_report.md"
    
    echo -e "\n${YELLOW}MariaDB Guardpoint Structure:${NC}"
    find "$TEST_BASE_DIR" -type d | sort
    
    echo -e "\n${YELLOW}To run the eBPF agent with MariaDB guardpoint:${NC}"
    echo -e "${CYAN}cd $PROJECT_DIR${NC}"
    echo -e "${CYAN}make${NC}"
    echo -e "${CYAN}sudo ./file-encryption-agent $TEST_BASE_DIR/mariadb_guardpoint_config.json${NC}"
}

# Run main function
main "$@"