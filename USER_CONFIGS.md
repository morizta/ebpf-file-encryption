# User Configuration Summary for Test Scripts

Based on `config/test_users_config.yaml`, here's what configuration each user gets:

## 🔧 **ntoi (Admin User - UID 1000)**

### Access Permissions:
- **Admin-only files**: `/tmp/encrypted/admin/` - FULL ACCESS
- **Shared files**: `/tmp/encrypted/shared/` - FULL ACCESS
- **All user directories**: READ/WRITE access (admin override)

### Encryption Keys:
- **admin-key-2024**: For admin-only files
- **shared-key-2024**: For shared directory access
- **Access to all keys**: Can decrypt any encrypted file

### Policy Rules:
```yaml
- Admin can READ/WRITE/CREATE all files with encryption
- All operations audited
- No restrictions on ntoi user
```

### Files Created in Tests:
```
/tmp/encrypted/ntoi/secret.txt          → admin-key-2024
/tmp/encrypted/ntoi/api.key             → admin-key-2024  
/tmp/encrypted/ntoi/confidential.txt    → admin-key-2024
/tmp/encrypted/ntoi/application.key     → admin-key-2024
/tmp/encrypted/ntoi/config.conf         → admin-key-2024
/tmp/encrypted/shared/ntoi_data.txt     → shared-key-2024
```

---

## 🔧 **testuser1 (Test User - UID 1001)**

### Access Permissions:
- **Own directory**: `/tmp/encrypted/testuser1/` - FULL ACCESS
- **Shared files**: `/tmp/encrypted/shared/` - READ/WRITE access
- **Admin files**: DENIED access
- **testuser2 files**: DENIED access

### Encryption Keys:
- **testuser1-key-2024**: For private files only
- **shared-key-2024**: For shared directory access
- **No admin key access**: Cannot decrypt admin files

### Policy Rules:
```yaml
- testuser1 can access own files with encryption
- Can read/write shared directory
- All other access DENIED
- Operations audited
```

### Files Created in Tests:
```
/tmp/encrypted/testuser1/private_info.txt    → testuser1-key-2024
/tmp/encrypted/testuser1/user_creds.txt      → testuser1-key-2024
/tmp/encrypted/testuser1/credentials.txt     → testuser1-key-2024
/tmp/encrypted/shared/testuser1_data.txt     → shared-key-2024
```

---

## 🔧 **testuser2 (Test User - UID 1002)**

### Access Permissions:
- **Own directory**: `/tmp/encrypted/testuser2/` - FULL ACCESS
- **Shared files**: `/tmp/encrypted/shared/` - READ/WRITE access
- **Admin files**: DENIED access
- **testuser1 files**: DENIED access

### Encryption Keys:
- **testuser2-key-2024**: For private files (would be created)
- **shared-key-2024**: For shared directory access
- **No admin key access**: Cannot decrypt admin files

### Policy Rules:
```yaml
- testuser2 can access own files with encryption
- Can read/write shared directory  
- All other access DENIED
- Operations audited
```

### Files Created in Tests:
```
/tmp/encrypted/testuser2/sensitive.txt       → testuser2-key-2024
/tmp/encrypted/testuser2/db.config           → testuser2-key-2024
/tmp/encrypted/shared/testuser2_data.txt     → shared-key-2024
```

---

## 📁 **Directory Access Matrix**

| User      | /admin | /shared | /testuser1 | /testuser2 | /ntoi |
|-----------|--------|---------|------------|------------|-------|
| ntoi      | ✅ FULL | ✅ FULL | ✅ ADMIN   | ✅ ADMIN   | ✅ FULL |
| testuser1 | ❌ DENY | ✅ RW   | ✅ FULL    | ❌ DENY    | ❌ DENY |
| testuser2 | ❌ DENY | ✅ RW   | ❌ DENY    | ✅ FULL    | ❌ DENY |

## 🔐 **Encryption Key Usage**

| Directory        | Encryption Key       | Who Can Access |
|------------------|---------------------|----------------|
| `/admin/`        | admin-key-2024      | ntoi only      |
| `/shared/`       | shared-key-2024     | All users      |
| `/testuser1/`    | testuser1-key-2024  | testuser1 + ntoi |
| `/testuser2/`    | testuser2-key-2024  | testuser2 + ntoi |
| `/ntoi/`         | admin-key-2024      | ntoi only      |

## 📋 **Test Script Configuration**

The test scripts (`test_e2e.sh`, `test_transparent_encryption.sh`, `test_multiuser.sh`) use these settings:

```yaml
mount_point: "/tmp/encrypted"
backing_dir: "/tmp/encrypted-storage"
log_level: "debug"
audit_enabled: true
```

### Key Security Patterns Tested:
- **Sensitive files**: `*.key`, `*secret*`, `*credential*`, `*.config` → Auto-encrypt
- **User isolation**: Cross-user access blocked by policy
- **Shared collaboration**: Common directory for team files
- **Admin override**: ntoi can access all encrypted files
- **Audit logging**: All operations logged for compliance

This configuration provides a realistic multi-user encryption environment with proper access controls and security policies.