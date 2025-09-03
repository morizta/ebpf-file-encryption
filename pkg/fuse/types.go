package fuse

import (
	"context"
	"time"

	"github.com/hanwen/go-fuse/v2/fuse"
	"github.com/morizta/ebpf-file-encryption/pkg/audit"
	"github.com/morizta/ebpf-file-encryption/pkg/crypto"
	"github.com/morizta/ebpf-file-encryption/pkg/policy"
	"go.uber.org/zap"
)

// Config configures the FUSE daemon
type Config struct {
	// Mount configuration
	MountPoint   string `yaml:"mount_point"`
	BackingDir   string `yaml:"backing_dir"`
	
	// FUSE options
	AllowOther   bool   `yaml:"allow_other"`
	AllowRoot    bool   `yaml:"allow_root"`
	DefaultPerms bool   `yaml:"default_perms"`
	
	// Performance tuning
	DirectIO     bool   `yaml:"direct_io"`
	ReadAhead    int    `yaml:"read_ahead_kb"`
	WriteBuffer  int    `yaml:"write_buffer_kb"`
	
	// Security
	EnableXattr  bool   `yaml:"enable_xattr"`
	EnableAcl    bool   `yaml:"enable_acl"`
	
	// Debugging
	Debug        bool   `yaml:"debug"`
	LogLevel     string `yaml:"log_level"`
}

// Daemon represents the FUSE daemon that provides transparent encryption
type Daemon struct {
	config       *Config
	policyEngine *policy.Engine
	keyStore     *crypto.KeyStore
	auditLogger  *audit.Logger
	logger       *zap.Logger
	
	// FUSE server state  
	server       *fuse.Server
	mounted      bool
	ctx          context.Context
	cancel       context.CancelFunc
	
	// Metrics
	metrics      *Metrics
}

// Metrics tracks FUSE daemon performance
type Metrics struct {
	// Operation counts
	ReadOps     uint64
	WriteOps    uint64
	OpenOps     uint64
	CreateOps   uint64
	
	// Performance metrics
	AvgReadTime  time.Duration
	AvgWriteTime time.Duration
	CacheHits    uint64
	CacheMisses  uint64
	
	// Error counts
	PermissionDenied uint64
	EncryptionErrors uint64
	DecryptionErrors uint64
}

// FileHandle represents an open file in the FUSE filesystem
type FileHandle struct {
	// File metadata
	Inode        uint64
	Path         string
	BackingPath  string
	
	// Encryption metadata
	IsEncrypted  bool
	KeyID        string
	Algorithm    string
	IV           []byte
	
	// Access control
	UserID       uint32
	GroupID      uint32
	ProcessPID   int
	ProcessName  string
	
	// State tracking
	OpenFlags    uint32
	Position     int64
	LastAccess   time.Time
	Dirty        bool
}

// EncryptionHeader represents file encryption metadata
type EncryptionHeader struct {
	Magic        [4]byte   // "ENCR"
	Version      uint32    // Header version
	Algorithm    uint32    // Encryption algorithm
	KeyID        [32]byte  // Key identifier
	IV           [16]byte  // Initialization vector
	FileSize     uint64    // Original file size
	BlockSize    uint32    // Encryption block size
	Checksum     uint32    // Header checksum
	Reserved     [32]byte  // Reserved for future use
}

// Constants for encryption
const (
	EncryptionMagic    = "ENCR"
	HeaderVersion      = 1
	DefaultBlockSize   = 4096
	HeaderSize         = 128
	
	// Algorithms
	AlgorithmAES256GCM = 1
	AlgorithmChaCha20  = 2
)

