package fuse

import (
	"context" 
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"github.com/morizta/ebpf-file-encryption/pkg/audit"
	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"github.com/morizta/ebpf-file-encryption/pkg/crypto"
	"github.com/morizta/ebpf-file-encryption/pkg/policy"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// CryptoFS implements the FUSE filesystem with transparent encryption
type CryptoFS struct {
	fs.Inode

	// Configuration
	backingDir   string
	
	// Integration with existing components
	policyEngine *policy.Engine
	keyStore     *crypto.KeyStore
	auditLogger  *audit.Logger
	logger       *zap.Logger
	
	// File handle tracking
	handles      map[uint64]*FileHandle
	nextHandle   uint64
	
	// Metrics
	metrics      *Metrics
}

// NewCryptoFS creates a new encrypted filesystem
func NewCryptoFS(
	backingDir string,
	policyEngine *policy.Engine,
	keyStore *crypto.KeyStore,
	auditLogger *audit.Logger,
	logger *zap.Logger,
) *CryptoFS {
	return &CryptoFS{
		backingDir:   backingDir,
		policyEngine: policyEngine,
		keyStore:     keyStore,
		auditLogger:  auditLogger,
		logger:       logger.Named("cryptofs"),
		handles:      make(map[uint64]*FileHandle),
		nextHandle:   1,
		metrics:      &Metrics{},
	}
}

// Getattr returns file attributes
func (fs *CryptoFS) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	path := fs.backingPath("")
	
	var st syscall.Stat_t
	err := syscall.Lstat(path, &st)
	if err != nil {
		return fs.toErrno(err)
	}
	
	out.FromStat(&st)
	
	// Adjust size for encrypted files
	if fs.isEncryptedFile(path) {
		// Read actual file size from encryption header
		if size, err := fs.getOriginalFileSize(path); err == nil {
			out.Size = size
		}
	}
	
	return 0
}

// Lookup looks up a child node
func (fs *CryptoFS) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	backingPath := filepath.Join(fs.backingPath(""), name)
	
	var st syscall.Stat_t
	err := syscall.Lstat(backingPath, &st)
	if err != nil {
		return nil, fs.toErrno(err)
	}
	
	out.FromStat(&st)
	
	var child fs.InodeEmbedder
	if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		child = &CryptoFS{
			backingDir:   fs.backingDir,
			policyEngine: fs.policyEngine,
			keyStore:     fs.keyStore,
			auditLogger:  fs.auditLogger,
			logger:       fs.logger,
			handles:      fs.handles,
			metrics:      fs.metrics,
		}
	} else {
		child = &CryptoFile{
			backingPath:  backingPath,
			policyEngine: fs.policyEngine,
			keyStore:     fs.keyStore,
			auditLogger:  fs.auditLogger,
			logger:       fs.logger,
			metrics:      fs.metrics,
		}
	}
	
	return fs.NewInode(ctx, child, fs.StableAttr{
		Mode: st.Mode,
		Ino:  st.Ino,
	}), 0
}

// Readdir reads directory contents
func (fs *CryptoFS) Readdir(ctx context.Context) (fs.DirStream, syscall.Errno) {
	backingPath := fs.backingPath("")
	
	f, err := os.Open(backingPath)
	if err != nil {
		return nil, fs.toErrno(err)
	}
	defer f.Close()
	
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, fs.toErrno(err)
	}
	
	entries := make([]fuse.DirEntry, 0, len(names))
	for _, name := range names {
		childPath := filepath.Join(backingPath, name)
		var st syscall.Stat_t
		if syscall.Lstat(childPath, &st) == nil {
			entries = append(entries, fuse.DirEntry{
				Name: name,
				Ino:  st.Ino,
				Mode: st.Mode,
			})
		}
	}
	
	return fs.NewListDirStream(entries), 0
}

// Mkdir creates a directory
func (fs *CryptoFS) Mkdir(ctx context.Context, name string, mode uint32, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	backingPath := filepath.Join(fs.backingPath(""), name)
	
	err := os.Mkdir(backingPath, os.FileMode(mode))
	if err != nil {
		return nil, fs.toErrno(err)
	}
	
	return fs.Lookup(ctx, name, out)
}

// Rmdir removes a directory  
func (fs *CryptoFS) Rmdir(ctx context.Context, name string) syscall.Errno {
	backingPath := filepath.Join(fs.backingPath(""), name)
	
	err := os.Remove(backingPath)
	if err != nil {
		return fs.toErrno(err)
	}
	
	return 0
}

// Rename renames a file/directory
func (fs *CryptoFS) Rename(ctx context.Context, name string, newParent fs.InodeEmbedder, newName string, flags uint32) syscall.Errno {
	oldPath := filepath.Join(fs.backingPath(""), name)
	
	newParentFS, ok := newParent.(*CryptoFS)
	if !ok {
		return syscall.EINVAL
	}
	
	newPath := filepath.Join(newParentFS.backingPath(""), newName)
	
	err := os.Rename(oldPath, newPath)
	if err != nil {
		return fs.toErrno(err)
	}
	
	return 0
}

// Create creates a new file
func (fs *CryptoFS) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (node *fs.Inode, fh fs.FileHandle, fuseFlags uint32, errno syscall.Errno) {
	backingPath := filepath.Join(fs.backingPath(""), name)
	
	// Check policy for file creation
	if !fs.checkCreatePermission(ctx, backingPath, flags, mode) {
		return nil, nil, 0, syscall.EACCES
	}
	
	// Create the backing file
	f, err := os.OpenFile(backingPath, int(flags)|os.O_CREATE, os.FileMode(mode))
	if err != nil {
		return nil, nil, 0, fs.toErrno(err)
	}
	
	// Create file handle
	handle := &FileHandle{
		Path:        name,
		BackingPath: backingPath,
		OpenFlags:   flags,
		LastAccess:  time.Now(),
	}
	
	// Check if this file should be encrypted
	if fs.shouldEncryptFile(ctx, backingPath) {
		handle.IsEncrypted = true
		if err := fs.initializeEncryption(ctx, handle); err != nil {
			f.Close()
			os.Remove(backingPath)
			fs.logger.Error("Failed to initialize encryption", zap.String("path", backingPath), zap.Error(err))
			return nil, nil, 0, syscall.EIO
		}
	}
	
	// Create FUSE file node
	cryptoFile := &CryptoFile{
		backingPath:  backingPath,
		policyEngine: fs.policyEngine,
		keyStore:     fs.keyStore,
		auditLogger:  fs.auditLogger,
		logger:       fs.logger,
		metrics:      fs.metrics,
		file:         f,
		handle:       handle,
	}
	
	var st syscall.Stat_t
	if syscall.Fstat(int(f.Fd()), &st) != nil {
		f.Close()
		return nil, nil, 0, syscall.EIO
	}
	
	out.FromStat(&st)
	
	node = fs.NewInode(ctx, cryptoFile, fs.StableAttr{
		Mode: st.Mode,
		Ino:  st.Ino,
	})
	
	fs.metrics.CreateOps++
	
	return node, cryptoFile, 0, 0
}

// Helper methods

// backingPath returns the full path in the backing directory
func (fs *CryptoFS) backingPath(relPath string) string {
	if relPath == "" {
		return fs.backingDir
	}
	return filepath.Join(fs.backingDir, relPath)
}

// toErrno converts Go errors to syscall errno
func (fs *CryptoFS) toErrno(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	
	if errno, ok := err.(syscall.Errno); ok {
		return errno
	}
	
	if os.IsNotExist(err) {
		return syscall.ENOENT
	}
	if os.IsPermission(err) {
		return syscall.EACCES
	}
	if os.IsExist(err) {
		return syscall.EEXIST
	}
	
	return syscall.EIO
}

// checkCreatePermission checks if file creation is allowed by policy
func (fs *CryptoFS) checkCreatePermission(ctx context.Context, path string, flags, mode uint32) bool {
	// Get caller context
	caller, ok := fuse.FromContext(ctx)
	if !ok {
		return false
	}
	
	// Create policy evaluation request
	req := &policy.EvaluationRequest{
		FilePath:    path,
		Operation:   config.ActionFileCreate,
		UserID:      int(caller.Uid),
		GroupID:     int(caller.Gid),
		ProcessPID:  int(caller.Pid),
		Timestamp:   time.Now(),
	}
	
	// Evaluate policy
	result, err := fs.policyEngine.Evaluate(ctx, req)
	if err != nil {
		fs.logger.Error("Policy evaluation failed", zap.String("path", path), zap.Error(err))
		return false
	}
	
	// Log audit event if required
	if result.AuditRequired && fs.auditLogger != nil {
		auditEvent := &audit.Event{
			Timestamp:   time.Now(),
			EventType:   audit.EventTypeFileAccess,
			UserID:      int(caller.Uid),
			ProcessPID:  int(caller.Pid),
			FilePath:    path,
			Operation:   "create",
			Decision:    result.Decision.String(),
			PolicyID:    result.PolicyID,
		}
		fs.auditLogger.LogEvent(auditEvent)
	}
	
	return result.Decision == policy.DecisionPermit || result.Decision == policy.DecisionPermitWithEncryption
}

// shouldEncryptFile determines if a file should be encrypted based on policy
func (fs *CryptoFS) shouldEncryptFile(ctx context.Context, path string) bool {
	caller, ok := fuse.FromContext(ctx)
	if !ok {
		return false
	}
	
	req := &policy.EvaluationRequest{
		FilePath:    path,
		Operation:   config.ActionFileCreate,
		UserID:      int(caller.Uid),
		GroupID:     int(caller.Gid),
		ProcessPID:  int(caller.Pid),
		Timestamp:   time.Now(),
	}
	
	result, err := fs.policyEngine.Evaluate(ctx, req)
	if err != nil {
		return false
	}
	
	return result.Decision == policy.DecisionPermitWithEncryption
}

// initializeEncryption sets up encryption for a new file
func (cfs *CryptoFS) initializeEncryption(ctx context.Context, handle *FileHandle) error {
	// Get policy to determine encryption settings
	caller, ok := fuse.FromContext(ctx)
	if !ok {
		return errors.New("no caller context")
	}
	
	req := &policy.EvaluationRequest{
		FilePath:    handle.BackingPath,
		Operation:   config.ActionFileCreate,
		UserID:      int(caller.Uid),
		GroupID:     int(caller.Gid),
		ProcessPID:  int(caller.Pid),
		Timestamp:   time.Now(),
	}
	
	result, err := cfs.policyEngine.Evaluate(ctx, req)
	if err != nil {
		return errors.Wrap(err, "policy evaluation failed")
	}
	
	// Get encryption key
	_, err = cfs.keyStore.GetKey(ctx, result.KeyID)
	if err != nil {
		return errors.Wrap(err, "failed to get encryption key")
	}
	
	// Set up handle encryption metadata
	handle.KeyID = result.KeyID
	handle.Algorithm = "AES256GCM"
	handle.IV = make([]byte, 16)
	
	// Generate random IV
	if _, err := crypto.GenerateRandomBytes(handle.IV); err != nil {
		return errors.Wrap(err, "failed to generate IV")
	}
	
	cfs.logger.Debug("Initialized encryption for file",
		zap.String("path", handle.Path),
		zap.String("key_id", handle.KeyID),
		zap.String("algorithm", handle.Algorithm))
	
	return nil
}

// isEncryptedFile checks if a file has encryption metadata
func (fs *CryptoFS) isEncryptedFile(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	
	header := make([]byte, 4)
	n, err := file.Read(header)
	if err != nil || n < 4 {
		return false
	}
	
	return string(header) == EncryptionMagic
}

// getOriginalFileSize reads the original file size from encryption header
func (fs *CryptoFS) getOriginalFileSize(path string) (uint64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	
	headerBytes := make([]byte, HeaderSize)
	n, err := file.Read(headerBytes)
	if err != nil || n < HeaderSize {
		return 0, errors.New("failed to read encryption header")
	}
	
	header, err := ParseEncryptionHeader(headerBytes)
	if err != nil {
		return 0, err
	}
	
	return header.FileSize, nil
}