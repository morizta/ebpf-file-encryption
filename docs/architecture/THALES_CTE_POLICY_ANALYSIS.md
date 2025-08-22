# Thales CTE Policy Analysis: Process-Set vs User-Set Policies

## Question: Why can't process-set policy define users as well?

**Answer**: This is by **technical design and security architecture**, not limitation. Here's the detailed analysis:

## Thales CTE Policy Types Overview

### 1. Process-Set Policies (Process-Centric)
```
Focus: WHAT processes can access data
Security Model: Process-based access control
Authorization: Based on process identity and path
User Consideration: Implicit (any authorized user running the process)
```

### 2. User-Set Policies (User-Centric)  
```
Focus: WHO can access data
Security Model: User-based access control
Authorization: Based on user identity and group membership
Process Consideration: Explicit (specific processes per user)
```

## Technical Reasons for Separation

### 1. **Different Security Models**

#### Process-Set Policy Security Model:
```c
// Process-set policy logic
bool authorize_access(file_path, process_info) {
    // Primary check: Is this process authorized?
    if (!is_authorized_process(process_info.name, process_info.path)) {
        return DENY;
    }
    
    // Secondary check: Is guardpoint active?
    if (!is_guardpoint_active(file_path)) {
        return DENY;
    }
    
    // User is implicit - any user running authorized process gets access
    return ALLOW;
}
```

#### User-Set Policy Security Model:
```c
// User-set policy logic  
bool authorize_access(file_path, user_info, process_info) {
    // Primary check: Is this user authorized?
    if (!is_authorized_user(user_info.uid, user_info.gid)) {
        return DENY;
    }
    
    // Secondary check: Is user allowed to use this process?
    if (!is_process_allowed_for_user(user_info.uid, process_info.name)) {
        return DENY;
    }
    
    // Tertiary check: Is guardpoint active?
    if (!is_guardpoint_active(file_path)) {
        return DENY;  
    }
    
    return ALLOW;
}
```

### 2. **Performance and Complexity Implications**

#### Process-Set: Optimized for Speed
```c
// Fast process lookup (single hash table)
struct process_policy {
    char process_name[256];
    char process_path[PATH_MAX];
    uint32_t access_mask;
    // No user fields = smaller structure, faster lookup
};

// O(1) lookup complexity
bool check_process_access(char* process_name) {
    return hash_lookup(process_table, process_name) != NULL;
}
```

#### User-Set: More Complex Authorization
```c
// Slower multi-step lookup (user table + process cross-reference)
struct user_policy {
    uint32_t uid;
    uint32_t gid;
    uint32_t access_mask;
    char allowed_processes[16][256];  // Additional complexity
};

// O(n*m) lookup complexity in worst case
bool check_user_access(uint32_t uid, char* process_name) {
    struct user_policy* policy = find_user_policy(uid);
    if (!policy) return false;
    
    // Must check each allowed process
    for (int i = 0; i < policy->process_count; i++) {
        if (strcmp(policy->allowed_processes[i], process_name) == 0) {
            return true;
        }
    }
    return false;
}
```

### 3. **Different Use Cases and Deployment Scenarios**

#### Process-Set Policies: Server/Service Environments
```yaml
Scenario: Database Server Environment
Guardpoint: /var/lib/mysql/
Process-Set Policy:
  - mysqld: FULL_ACCESS
  - backup-agent: READ_ONLY
  - mysql-client: READ_WRITE

Rationale: 
  - Database runs as mysql user, but multiple DBAs may need access
  - Focus is on protecting from unauthorized processes
  - User identity less important than process integrity
  - Simpler administration (fewer policies to manage)
```

#### User-Set Policies: Workstation/Multi-User Environments
```yaml
Scenario: Shared Development Workstation
Guardpoint: /secure/source-code/
User-Set Policy:
  - alice: READ_WRITE → [git, vim, gcc]
  - bob: READ_ONLY → [git, less, cat]
  - charlie: NO_ACCESS

Rationale:
  - Multiple users need different access levels
  - Same process (git) should have different permissions per user
  - Focus on user accountability and least privilege
  - More complex but fine-grained control
```

### 4. **Technical Architecture Differences**

#### Process-Set: Simple Enforcement Pipeline
```
File Access Request → Process Check → Guardpoint Check → Allow/Deny
                     ↑
                   Single Decision Point
```

#### User-Set: Multi-Layer Enforcement Pipeline  
```
File Access Request → User Check → Process Check → Cross-Reference → Guardpoint Check → Allow/Deny
                     ↑            ↑               ↑
                   Layer 1      Layer 2        Layer 3
```

### 5. **Administrative Complexity**

#### Process-Set: Simple Policy Management
```bash
# Simple process-based policy
cte-policy create process-set --guardpoint /data --process mysqld --access rw
cte-policy create process-set --guardpoint /data --process backup --access r

# Result: 2 simple policies
```

#### User-Set: Complex Policy Management
```bash  
# Complex user-based policy
cte-policy create user-set --guardpoint /data --user alice --access rw --processes "mysql,vim"
cte-policy create user-set --guardpoint /data --user bob --access r --processes "mysql"
cte-policy create user-set --guardpoint /data --user charlie --access none

# Result: 3 complex policies with cross-references
```

### 6. **Security Philosophy Differences**

#### Process-Set Philosophy: "Trust the Process"
- **Assumption**: If process is authorized, any user running it should have access
- **Security Model**: Process integrity-based security
- **Attack Vector**: Focus on preventing unauthorized processes
- **Use Case**: Service environments where process identity is primary concern

#### User-Set Philosophy: "Trust the User"
- **Assumption**: User identity determines access rights
- **Security Model**: User accountability-based security  
- **Attack Vector**: Focus on preventing unauthorized users
- **Use Case**: Interactive environments where user identity is primary concern

## Why Combining Them Is Technically Problematic

### 1. **Conflicting Authorization Logic**
```c
// What happens when both policies exist?
struct combined_policy {
    // Process says: mysql can access (any user)
    struct process_policy processes[];
    
    // User says: alice can access with mysql, bob cannot use mysql
    struct user_policy users[];
    
    // CONFLICT: What if bob runs mysql?
    // Process policy: ALLOW (mysql is authorized)
    // User policy: DENY (bob not allowed to use mysql)
};
```

### 2. **Performance Impact of Combined Policies**
```c
// Combined authorization requires checking both:
bool combined_authorize(file_path, user_id, process_name) {
    bool process_allowed = check_process_policy(process_name);
    bool user_allowed = check_user_policy(user_id, process_name);
    
    // What logic to use?
    return process_allowed AND user_allowed;  // Most restrictive
    return process_allowed OR user_allowed;   // Most permissive
    
    // Both create security or usability issues
}
```

### 3. **Administrative Complexity Explosion**
```
Process-Only Policies: N policies (N = number of processes)
User-Only Policies: M policies (M = number of users)  
Combined Policies: N × M potential policy interactions

Example:
- 10 processes, 20 users = 200 potential policy combinations to manage
- Policy conflicts become common
- Debugging access issues becomes extremely complex
```

## Recommended Architecture: Hybrid Approach

Instead of combining in single policy, use **layered policies**:

### Layer 1: Guardpoint-Level Policy Type Selection
```c
enum guardpoint_policy_type {
    POLICY_PROCESS_ONLY,    // Traditional CTE approach
    POLICY_USER_ONLY,       // User-centric approach  
    POLICY_HYBRID           // Our enhanced approach
};
```

### Layer 2: Hybrid Implementation (Our Design)
```c
// Our solution: Support both, evaluate in order
enum access_result hybrid_authorize(request) {
    // 1. Check user policies first (if any exist)
    if (guardpoint->user_count > 0) {
        result = check_user_policies(request);
        if (result == DENY) return DENY;
        if (result == ALLOW) user_approved = true;
    }
    
    // 2. Check process policies (if any exist)
    if (guardpoint->process_count > 0) {
        result = check_process_policies(request);
        if (result == DENY && !user_approved) return DENY;
        if (result == ALLOW) process_approved = true;
    }
    
    // 3. Grant access if either approves
    return (user_approved || process_approved) ? ALLOW : DENY;
}
```

## Conclusion

**Answer to Question 4**: Process-set policies don't include user definitions because:

1. **Different Security Models**: Process-focused vs User-focused authorization
2. **Performance**: Process-only checks are faster and simpler
3. **Use Case Separation**: Different deployment scenarios need different approaches
4. **Administrative Simplicity**: Avoiding policy conflict complexity
5. **Technical Architecture**: Different enforcement pipelines optimized for their use cases

**Our enhanced system** provides the best of both worlds by supporting **hybrid policies** where both user and process policies can coexist and complement each other, rather than creating conflicts.