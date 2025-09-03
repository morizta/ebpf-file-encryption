package config

import (
	"time"
)

// Config represents the main configuration structure
type Config struct {
	Version        string         `json:"version" yaml:"version"`
	Agent          AgentConfig    `json:"agent" yaml:"agent"`
	Security       SecurityConfig `json:"security" yaml:"security"`
	KeyManagement  KeyConfig      `json:"key_management" yaml:"key_management"`
	FUSE           FUSEConfig     `json:"fuse" yaml:"fuse"`
	GuardPoints    []GuardPoint   `json:"guard_points" yaml:"guard_points"`
	Policies       []Policy       `json:"policies" yaml:"policies"`
	UserSets       []UserSet      `json:"user_sets" yaml:"user_sets"`
	ProcessSets    []ProcessSet   `json:"process_sets" yaml:"process_sets"`
	ResourceSets   []ResourceSet  `json:"resource_sets" yaml:"resource_sets"`
	LastModified   time.Time      `json:"last_modified" yaml:"last_modified"`
	Checksum       string         `json:"checksum" yaml:"checksum"` // SHA256 of config for integrity
}

// AgentConfig contains agent-specific settings
type AgentConfig struct {
	Name            string        `json:"name" yaml:"name"`
	LogLevel        string        `json:"log_level" yaml:"log_level"`
	LogPath         string        `json:"log_path" yaml:"log_path"`
	WorkerThreads   int           `json:"worker_threads" yaml:"worker_threads"`
	EventBufferSize int           `json:"event_buffer_size" yaml:"event_buffer_size"`
	HeartbeatInterval time.Duration `json:"heartbeat_interval" yaml:"heartbeat_interval"`
}

// SecurityConfig contains security settings
type SecurityConfig struct {
	EnableAudit      bool   `json:"enable_audit" yaml:"enable_audit"`
	AuditPath        string `json:"audit_path" yaml:"audit_path"`
	EncryptConfig    bool   `json:"encrypt_config" yaml:"encrypt_config"`
	ConfigKeyPath    string `json:"config_key_path" yaml:"config_key_path"`
	TLSEnabled       bool   `json:"tls_enabled" yaml:"tls_enabled"`
	TLSCertPath      string `json:"tls_cert_path" yaml:"tls_cert_path"`
	TLSKeyPath       string `json:"tls_key_path" yaml:"tls_key_path"`
	TLSCAPath        string `json:"tls_ca_path" yaml:"tls_ca_path"`
}

// KeyConfig manages encryption key settings
type KeyConfig struct {
	Provider        string        `json:"provider" yaml:"provider"` // "kms", "hsm", "local"
	KMSEndpoint     string        `json:"kms_endpoint" yaml:"kms_endpoint"`
	KMSAuthMethod   string        `json:"kms_auth_method" yaml:"kms_auth_method"`
	KMSCredentials  KMSCreds      `json:"kms_credentials" yaml:"kms_credentials"`
	CacheEnabled    bool          `json:"cache_enabled" yaml:"cache_enabled"`
	CacheSize       int           `json:"cache_size" yaml:"cache_size"`
	CacheTTL        time.Duration `json:"cache_ttl" yaml:"cache_ttl"`
	KeyRotation     bool          `json:"key_rotation" yaml:"key_rotation"`
	RotationInterval time.Duration `json:"rotation_interval" yaml:"rotation_interval"`
	HSMConfig       *HSMConfig    `json:"hsm_config,omitempty" yaml:"hsm_config,omitempty"`
}

// KMSCreds holds KMS authentication credentials
type KMSCreds struct {
	Method      string `json:"method" yaml:"method"` // "token", "cert", "iam"
	TokenPath   string `json:"token_path,omitempty" yaml:"token_path,omitempty"`
	CertPath    string `json:"cert_path,omitempty" yaml:"cert_path,omitempty"`
	KeyPath     string `json:"key_path,omitempty" yaml:"key_path,omitempty"`
	IAMRole     string `json:"iam_role,omitempty" yaml:"iam_role,omitempty"`
}

// HSMConfig for Hardware Security Module integration
type HSMConfig struct {
	Type        string `json:"type" yaml:"type"` // "pkcs11", "cloudhsm"
	LibraryPath string `json:"library_path" yaml:"library_path"`
	SlotID      int    `json:"slot_id" yaml:"slot_id"`
	Pin         string `json:"pin" yaml:"pin"` // Should be encrypted
}

// FUSEConfig contains FUSE filesystem configuration
type FUSEConfig struct {
	Enabled      bool   `json:"enabled" yaml:"enabled"`
	MountPoint   string `json:"mount_point" yaml:"mount_point"`
	BackingDir   string `json:"backing_dir" yaml:"backing_dir"`
	AllowOther   bool   `json:"allow_other" yaml:"allow_other"`
	AllowRoot    bool   `json:"allow_root" yaml:"allow_root"`
	DefaultPerms bool   `json:"default_perms" yaml:"default_perms"`
	DirectIO     bool   `json:"direct_io" yaml:"direct_io"`
	Debug        bool   `json:"debug" yaml:"debug"`
	LogLevel     string `json:"log_level" yaml:"log_level"`
}

// GuardPoint represents a protected directory (like Thales CTE)
type GuardPoint struct {
	ID          string    `json:"id" yaml:"id"`
	Name        string    `json:"name" yaml:"name"`
	Path        string    `json:"path" yaml:"path"`
	PolicyID    string    `json:"policy_id" yaml:"policy_id"`
	Enabled     bool      `json:"enabled" yaml:"enabled"`
	MountType   string    `json:"mount_type" yaml:"mount_type"` // "secfs2", "overlay"
	CreatedAt   time.Time `json:"created_at" yaml:"created_at"`
	Description string    `json:"description" yaml:"description"`
}

// Policy defines access control and encryption rules
type Policy struct {
	ID          string         `json:"id" yaml:"id"`
	Name        string         `json:"name" yaml:"name"`
	Type        PolicyType     `json:"type" yaml:"type"`
	Version     int            `json:"version" yaml:"version"`
	Rules       []SecurityRule `json:"rules" yaml:"rules"`
	KeyID       string         `json:"key_id,omitempty" yaml:"key_id,omitempty"`
	LearnMode   bool           `json:"learn_mode" yaml:"learn_mode"`
	Description string         `json:"description" yaml:"description"`
	CreatedAt   time.Time      `json:"created_at" yaml:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at" yaml:"updated_at"`
}

// PolicyType defines the type of policy
type PolicyType string

const (
	PolicyTypeStandard PolicyType = "standard"
	PolicyTypeLDT      PolicyType = "ldt" // Live Data Transformation
)

// SecurityRule defines a single access control rule
type SecurityRule struct {
	Order          int      `json:"order" yaml:"order"`
	ResourceSetID  string   `json:"resource_set_id" yaml:"resource_set_id"`
	UserSetID      string   `json:"user_set_id,omitempty" yaml:"user_set_id,omitempty"`
	ProcessSetID   string   `json:"process_set_id,omitempty" yaml:"process_set_id,omitempty"`
	Actions        []Action `json:"actions" yaml:"actions"`
	Effect         Effect   `json:"effect" yaml:"effect"`
	AllowBrowsing  bool     `json:"allow_browsing" yaml:"allow_browsing"`
}

// Action represents a granular permission
type Action string

const (
	// File actions
	ActionFileRead       Action = "f_rd"
	ActionFileWrite      Action = "f_wr"
	ActionFileAppend     Action = "f_wr_app"
	ActionFileCreate     Action = "f_cre"
	ActionFileRename     Action = "f_ren"
	ActionFileLink       Action = "f_link"
	ActionFileRemove     Action = "f_rm"
	ActionFileReadAttr   Action = "f_rd_att"
	ActionFileChangeAttr Action = "f_chg_att"
	ActionFileReadSec    Action = "f_rd_sec"
	ActionFileChangeSec  Action = "f_chg_sec"
	
	// Directory actions
	ActionDirRead       Action = "d_rd"
	ActionDirRename     Action = "d_ren"
	ActionDirMkdir      Action = "d_mkdir"
	ActionDirRmdir      Action = "d_rmdir"
	ActionDirReadAttr   Action = "d_rd_att"
	ActionDirChangeAttr Action = "d_chg_att"
	ActionDirReadSec    Action = "d_rd_sec"
	ActionDirChangeSec  Action = "d_chg_sec"
	
	// Special actions
	ActionKeyOp  Action = "key_op"
	ActionAllOps Action = "all_ops"
)

// String returns the string representation of an Action
func (a Action) String() string {
	return string(a)
}

// Effect defines the rule effect
type Effect struct {
	Type      EffectType `json:"type" yaml:"type"`
	ApplyKey  bool       `json:"apply_key" yaml:"apply_key"`
	Audit     bool       `json:"audit" yaml:"audit"`
}

// EffectType represents permit or deny
type EffectType string

const (
	EffectPermit EffectType = "permit"
	EffectDeny   EffectType = "deny"
)

// UserSet defines a group of users
type UserSet struct {
	ID          string     `json:"id" yaml:"id"`
	Name        string     `json:"name" yaml:"name"`
	Description string     `json:"description" yaml:"description"`
	Users       []UserInfo `json:"users" yaml:"users"`
}

// UserInfo contains user details
type UserInfo struct {
	Username string `json:"username" yaml:"username"`
	UID      int    `json:"uid" yaml:"uid"`
	GID      int    `json:"gid" yaml:"gid"`
	Domain   string `json:"domain,omitempty" yaml:"domain,omitempty"`
}

// ProcessSet defines a group of processes/applications
type ProcessSet struct {
	ID          string        `json:"id" yaml:"id"`
	Name        string        `json:"name" yaml:"name"`
	Description string        `json:"description" yaml:"description"`
	Processes   []ProcessInfo `json:"processes" yaml:"processes"`
}

// ProcessInfo contains process details
type ProcessInfo struct {
	Directory           string `json:"directory" yaml:"directory"`
	File                string `json:"file" yaml:"file"`
	Signature           string `json:"signature,omitempty" yaml:"signature,omitempty"`
	RWPExemptedResource string `json:"rwp_exempted_resource,omitempty" yaml:"rwp_exempted_resource,omitempty"`
}

// ResourceSet defines what resources to protect
type ResourceSet struct {
	ID                string         `json:"id" yaml:"id"`
	Name              string         `json:"name" yaml:"name"`
	Description       string         `json:"description" yaml:"description"`
	Resources         []ResourceInfo `json:"resources" yaml:"resources"`
}

// ResourceInfo contains resource details
type ResourceInfo struct {
	Directory        string `json:"directory" yaml:"directory"`
	File             string `json:"file" yaml:"file"` // Can use wildcards
	IncludeSubfolders bool   `json:"include_subfolders" yaml:"include_subfolders"`
	FileSystemType   string `json:"file_system_type" yaml:"file_system_type"` // "local", "nfs", "hdfs"
}