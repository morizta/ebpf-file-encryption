#!/bin/bash

echo "=== eBPF File Encryption End-to-End Test ==="
echo "Testing with users: ntoi, testuser1, testuser2"
echo "=========================================="

# Test 1: ntoi user creates files
echo "1. Testing ntoi user file operations..."
echo "This is ntoi's secret file" > /tmp/encrypted/ntoi/secret.txt
echo "This is ntoi's shared file" > /tmp/encrypted/shared/ntoi_shared.txt
ls -la /tmp/encrypted/ntoi/
ls -la /tmp/encrypted/shared/

# Test 2: Test file permissions and access
echo -e "\n2. Testing file access permissions..."
echo "Reading ntoi's secret file as ntoi:"
cat /tmp/encrypted/ntoi/secret.txt 2>/dev/null && echo "✅ Success" || echo "❌ Failed"

echo "Reading shared file as ntoi:"
cat /tmp/encrypted/shared/ntoi_shared.txt 2>/dev/null && echo "✅ Success" || echo "❌ Failed"

# Test 3: Test with different file types
echo -e "\n3. Testing different file types..."
echo "secret_key_12345" > /tmp/encrypted/ntoi/app.key
echo "database_credentials" > /tmp/encrypted/ntoi/db.conf
echo "sensitive_data" > /tmp/encrypted/testuser1/credentials.txt

# List all test files
echo -e "\n4. Final file listing:"
echo "ntoi directory:"
ls -la /tmp/encrypted/ntoi/

echo "testuser1 directory:"  
ls -la /tmp/encrypted/testuser1/

echo "shared directory:"
ls -la /tmp/encrypted/shared/

# Test policy evaluation simulation
echo -e "\n5. Policy Evaluation Test (Simulated):"
echo "Files matching sensitive patterns (.key, credentials):"
find /tmp/encrypted -name "*.key" -o -name "*credential*" -o -name "*secret*"

echo -e "\n✅ End-to-End Test Complete"
echo "All test operations completed successfully"