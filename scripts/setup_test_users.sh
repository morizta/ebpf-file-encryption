#!/bin/bash

# Setup test users for transparent encryption testing
# Creates testuser1 and testuser2 if they don't exist

set -e

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}👥 Setting up test users for transparent encryption${NC}"
echo

# Function to check if user exists
user_exists() {
    id "$1" &>/dev/null
}

# Function to create user if it doesn't exist
create_user() {
    local username=$1
    local description=$2
    
    if user_exists "$username"; then
        echo -e "${GREEN}✅ User $username already exists${NC}"
        id "$username"
    else
        echo -e "${YELLOW}📝 Creating user $username...${NC}"
        sudo useradd -m -s /bin/bash -c "$description" "$username" || {
            echo -e "${RED}❌ Failed to create user $username${NC}"
            return 1
        }
        echo -e "${GREEN}✅ User $username created successfully${NC}"
        id "$username"
    fi
    echo
}

# Check current user
echo -e "${BLUE}🔍 Current user information:${NC}"
echo "Current user: $(whoami)"
echo "UID: $(id -u)"
echo "Groups: $(groups)"
echo

# Check and create test users
echo -e "${BLUE}👤 Checking test users...${NC}"

create_user "testuser1" "Test User 1 for encryption testing"
create_user "testuser2" "Test User 2 for encryption testing"

# Set up user directories for testing
echo -e "${BLUE}📁 Setting up user home directories...${NC}"

for user in testuser1 testuser2; do
    if user_exists "$user"; then
        user_home="/home/$user"
        if [ -d "$user_home" ]; then
            echo -e "${GREEN}✅ Home directory exists: $user_home${NC}"
            
            # Create some test files in user directories
            sudo -u "$user" mkdir -p "$user_home/documents" "$user_home/private"
            sudo -u "$user" touch "$user_home/documents/readme.txt"
            sudo -u "$user" bash -c "echo 'This is $user test document' > $user_home/documents/readme.txt"
            
            echo -e "${GREEN}✅ Test files created for $user${NC}"
        else
            echo -e "${YELLOW}⚠️  Home directory not found: $user_home${NC}"
        fi
    fi
done

# Create shared test directory
echo -e "${BLUE}📁 Setting up shared test directories...${NC}"

SHARED_DIR="/tmp/shared-test"
sudo mkdir -p "$SHARED_DIR"
sudo chmod 755 "$SHARED_DIR"

echo -e "${GREEN}✅ Shared directory created: $SHARED_DIR${NC}"

# Test user switching capability
echo -e "${BLUE}🔧 Testing user switching capability...${NC}"

if command -v sudo >/dev/null; then
    echo -e "${GREEN}✅ sudo available for user switching${NC}"
    
    # Test switching to each user
    for user in testuser1 testuser2; do
        if user_exists "$user"; then
            echo -e "${YELLOW}📝 Testing switch to $user...${NC}"
            sudo -u "$user" whoami 2>/dev/null && echo -e "${GREEN}✅ Can switch to $user${NC}" || echo -e "${YELLOW}⚠️  Cannot switch to $user (may need password setup)${NC}"
        fi
    done
else
    echo -e "${YELLOW}⚠️  sudo not available - user switching tests will be limited${NC}"
fi

# Display user summary
echo -e "${BLUE}📋 User Summary:${NC}"
echo
echo "Available users for testing:"
echo "1. ntoi (admin) - $(id ntoi 2>/dev/null || echo 'Current user')"
if user_exists testuser1; then
    echo "2. testuser1 - $(id testuser1)"
fi
if user_exists testuser2; then
    echo "3. testuser2 - $(id testuser2)"
fi

echo
echo -e "${BLUE}🎯 Test Scenarios Ready:${NC}"
echo "- ntoi: Administrator with full access"
echo "- testuser1: Standard user with limited access"  
echo "- testuser2: Standard user with limited access"
echo
echo "Run the encryption test with:"
echo "./scripts/test_user_encryption.sh"

# Create quick user test functions
echo -e "${BLUE}📝 Creating user test helpers...${NC}"

cat > /tmp/test_as_user.sh << 'EOF'
#!/bin/bash
# Helper script to test commands as different users

test_user_command() {
    local user=$1
    shift
    local command="$@"
    
    echo "Testing as $user: $command"
    if [ "$user" = "$(whoami)" ]; then
        eval "$command"
    else
        sudo -u "$user" bash -c "$command"
    fi
}

# Example usage:
# test_user_command testuser1 "ls -la /tmp/encrypted/shared/"
# test_user_command testuser2 "cat /tmp/encrypted/shared/document.txt"
EOF

chmod +x /tmp/test_as_user.sh
echo -e "${GREEN}✅ User test helper created: /tmp/test_as_user.sh${NC}"

echo
echo -e "${GREEN}🎉 Test user setup completed!${NC}"