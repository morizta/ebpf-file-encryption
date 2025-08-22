# User-Bound Guardpoint Enhancement Design

## Question: Can we expand the capability with functionality to specify user bound in the guard point?

**Answer: YES** - Here's a comprehensive design for user-bound guardpoint functionality.

## Current System vs Enhanced User-Bound System

### Current System (Process-Based Only)
```
Guardpoint: /secure/data/
Authorized Processes: [mysql, apache2, backup-script]
```

### Enhanced System (User + Process Based)
```
Guardpoint: /secure/data/
User Policies:
  - User: alice (uid:1001) → Access: READ_WRITE → Processes: [mysql, vim]
  - User: bob (uid:1002)   → Access: READ_ONLY  → Processes: [mysql]
  - Group: admin (gid:100) → Access: FULL       → Processes: [*]
Process Policies:
  - mysql (any user)       → Access: READ_WRITE
  - backup-script (root)   → Access: READ_ONLY
```

## Technical Implementation

### 1. Enhanced Policy Structure

```c
// Enhanced guardpoint policy with user bindings
struct user_bound_policy {
    // Guardpoint definition
    char guardpoint_path[PATH_MAX];
    uint32_t policy_version;
    uint64_t created_time;
    
    // User-based access control
    struct user_policy {
        uint32_t uid;                    // User ID (0 = any user)
        uint32_t gid;                    // Group ID (0 = any group) 
        uint32_t access_mask;            // READ, WRITE, EXECUTE, ADMIN
        char allowed_processes[10][256]; // Specific processes for this user
        uint32_t time_restrictions;      // Time-based access (future)
        char user_name[64];             // Human-readable username
    } users[64];  // Support up to 64 user policies per guardpoint
    
    // Process-based access control (legacy compatibility)
    struct process_policy {
        char process_name[256];
        char process_path[PATH_MAX];
        uint32_t required_uid;           // Must run as specific user (0 = any)
        uint32_t access_mask;
    } processes[32];
    
    uint32_t user_count;
    uint32_t process_count;
};

// Access permission flags
#define ACCESS_READ     0x01
#define ACCESS_WRITE    0x02
#define ACCESS_EXECUTE  0x04
#define ACCESS_ADMIN    0x08  // Can modify guardpoint policies
#define ACCESS_FULL     0xFF
```

### 2. Enhanced Authorization Engine

```c
// Enhanced authorization check
enum access_result {
    ACCESS_DENIED = 0,
    ACCESS_GRANTED_USER = 1,
    ACCESS_GRANTED_PROCESS = 2,
    ACCESS_GRANTED_BOTH = 3
};

struct access_request {
    char filepath[PATH_MAX];
    uint32_t uid;                // Requesting user ID
    uint32_t gid;                // Requesting group ID
    uint32_t pid;                // Process ID
    char process_name[256];      // Process name
    char process_path[PATH_MAX]; // Full process path
    uint32_t requested_access;   // What access is requested
};

enum access_result check_user_bound_access(
    struct user_bound_policy *policy,
    struct access_request *request
) {
    enum access_result result = ACCESS_DENIED;
    
    // 1. Check user-specific policies first
    for (int i = 0; i < policy->user_count; i++) {
        struct user_policy *up = &policy->users[i];
        
        // Match user ID or group ID
        if (up->uid == request->uid || up->uid == 0 ||
            up->gid == request->gid || up->gid == 0) {
            
            // Check if requested access is allowed
            if ((up->access_mask & request->requested_access) == request->requested_access) {
                
                // Check if process is allowed for this user
                if (is_process_allowed_for_user(up, request->process_name)) {
                    result = ACCESS_GRANTED_USER;
                    
                    // Log successful user-based access
                    log_access_granted("USER", up->user_name, request->process_name, 
                                     request->filepath);
                    
                    // Continue checking for process policies (both can apply)
                    break;
                }
            }
        }
    }
    
    // 2. Check process-specific policies
    for (int i = 0; i < policy->process_count; i++) {
        struct process_policy *pp = &policy->processes[i];
        
        if (strcmp(pp->process_name, request->process_name) == 0 ||
            strcmp(pp->process_path, request->process_path) == 0) {
            
            // Check if process must run as specific user
            if (pp->required_uid == 0 || pp->required_uid == request->uid) {
                
                // Check if requested access is allowed
                if ((pp->access_mask & request->requested_access) == request->requested_access) {
                    
                    if (result == ACCESS_GRANTED_USER) {
                        result = ACCESS_GRANTED_BOTH;
                    } else {
                        result = ACCESS_GRANTED_PROCESS;
                    }
                    
                    log_access_granted("PROCESS", request->process_name, 
                                     "", request->filepath);
                    break;
                }
            }
        }
    }
    
    // 3. Apply most restrictive policy if both apply
    if (result == ACCESS_GRANTED_BOTH) {
        // Both user and process policies allow access - highest privilege
        return result;
    }
    
    return result;
}
```

### 3. Policy Management Interface

```c
// Policy management functions
int guardpoint_add_user_policy(const char *guardpoint_path, 
                               uint32_t uid, uint32_t access_mask,
                               char allowed_processes[][256], int process_count);

int guardpoint_remove_user_policy(const char *guardpoint_path, uint32_t uid);

int guardpoint_modify_user_access(const char *guardpoint_path, 
                                  uint32_t uid, uint32_t new_access_mask);

int guardpoint_list_user_policies(const char *guardpoint_path, 
                                  struct user_policy *policies, int max_policies);

// Group-based policies
int guardpoint_add_group_policy(const char *guardpoint_path,
                                uint32_t gid, uint32_t access_mask);

// Time-based access (future enhancement)
int guardpoint_set_time_restrictions(const char *guardpoint_path,
                                     uint32_t uid, 
                                     uint32_t start_hour, uint32_t end_hour,
                                     uint32_t allowed_days); // Bitmask: Mon=1, Tue=2, etc.
```

## 4. Configuration File Format

```json
{
  "guardpoints": [
    {
      "path": "/secure/financial/",
      "description": "Financial records - high security",
      "user_policies": [
        {
          "user": "alice",
          "uid": 1001,
          "access": ["READ", "WRITE"],
          "allowed_processes": ["mysql", "vim", "cat"],
          "time_restrictions": {
            "hours": "09:00-17:00",
            "days": ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
          }
        },
        {
          "user": "bob", 
          "uid": 1002,
          "access": ["READ"],
          "allowed_processes": ["mysql", "less"],
          "note": "Read-only access for audit"
        }
      ],
      "group_policies": [
        {
          "group": "admin",
          "gid": 100,
          "access": ["READ", "WRITE", "ADMIN"],
          "allowed_processes": ["*"],
          "note": "Full administrative access"
        }
      ],
      "process_policies": [
        {
          "process": "mysql",
          "access": ["READ", "WRITE"],
          "required_user": "any",
          "note": "Database server access"
        },
        {
          "process": "backup-agent",
          "access": ["READ"],
          "required_user": "root",
          "note": "Backup system read-only"
        }
      ]
    }
  ]
}
```

## 5. Enhanced eBPF Hook

```c
// Enhanced eBPF program with user checking
SEC("lsm/file_open")
int file_open_hook(struct file *file) {
    struct access_request request = {0};
    
    // Get current process info
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    request.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    request.gid = bpf_get_current_uid_gid() >> 32;
    request.pid = bpf_get_current_pid_tgid() >> 32;
    
    // Get process name and path
    bpf_get_current_comm(request.process_name, sizeof(request.process_name));
    
    // Get file path
    struct dentry *dentry = file->f_path.dentry;
    // ... extract file path logic ...
    
    // Check if file is in a user-bound guardpoint
    struct user_bound_policy *policy = lookup_guardpoint_policy(request.filepath);
    if (policy) {
        request.requested_access = ACCESS_READ;  // or ACCESS_WRITE based on file flags
        
        enum access_result result = check_user_bound_access(policy, &request);
        
        if (result == ACCESS_DENIED) {
            // Log denial
            struct access_denial denial = {
                .uid = request.uid,
                .pid = request.pid,
                .timestamp = bpf_ktime_get_ns(),
            };
            bpf_strncpy(denial.process_name, request.process_name, 256);
            bpf_strncpy(denial.filepath, request.filepath, PATH_MAX);
            bpf_strncpy(denial.reason, "USER_POLICY_DENIED", 64);
            
            bpf_perf_event_output(ctx, &access_denials, BPF_F_CURRENT_CPU, 
                                 &denial, sizeof(denial));
            
            return -EACCES;  // Access denied
        }
        
        // Access granted - continue with transparent encryption/decryption
    }
    
    return 0;  // Allow access
}
```

## 6. Command-Line Management Tools

```bash
# Add user to guardpoint
cte-admin user add --guardpoint /secure/data --user alice --access rw --processes "mysql,vim"

# List user policies for guardpoint  
cte-admin user list --guardpoint /secure/data

# Remove user from guardpoint
cte-admin user remove --guardpoint /secure/data --user alice

# Add group policy
cte-admin group add --guardpoint /secure/data --group admin --access full

# Set time restrictions
cte-admin user time --guardpoint /secure/data --user alice --hours "09:00-17:00" --days "mon-fri"

# Monitor real-time access
cte-monitor --guardpoint /secure/data --show-denials

# Audit user access
cte-audit --guardpoint /secure/data --user alice --since "2025-01-01"
```

## 7. Benefits of User-Bound Guardpoints

### Security Benefits
- **Principle of Least Privilege**: Users get only necessary access
- **Defense in Depth**: Both user AND process must be authorized
- **Audit Trail**: Complete visibility of who accessed what
- **Time-Based Access**: Restrict access to business hours
- **Group Management**: Easier administration through groups

### Operational Benefits
- **Flexible Access Control**: Mix of users and processes
- **Easy User Management**: Add/remove users without touching processes
- **Compliance**: Meet regulatory requirements for user tracking
- **Emergency Access**: Admins can grant temporary access
- **Reporting**: Detailed access reports for compliance

### Real-World Scenarios

#### Scenario 1: Database Server
```
Guardpoint: /var/lib/mysql/
Users:
  - DBA team (read/write during business hours)
  - Audit team (read-only access)
  - Backup service (read-only, root user only)
Processes:
  - mysqld (any authorized user)
  - backup-agent (root only)
```

#### Scenario 2: Source Code Repository
```
Guardpoint: /opt/source/
Users:
  - Developers (read/write to their projects)
  - QA team (read-only access)
  - Build system (full access)
Processes:
  - git, vim, IDE processes
  - build-agent (automated builds)
```

#### Scenario 3: Financial Records
```
Guardpoint: /finance/records/
Users:
  - Accounting staff (read/write during work hours)
  - Auditors (read-only, time-limited access)
  - CFO (full access)
Processes:
  - accounting-software
  - report-generator
  - backup-system
```

This enhancement provides enterprise-grade access control while maintaining the transparent encryption benefits of the current system.