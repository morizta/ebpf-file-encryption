package fuse

import (
	"context"
	"fmt"
	"os"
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

// CryptoFile represents an encrypted file in the FUSE filesystem
type CryptoFile struct {
	fs.Inode
	
	// File metadata
	backingPath  string
	
	// Integration with existing components
	policyEngine *policy.Engine
	keyStore     *crypto.KeyStore
	auditLogger  *audit.Logger
	logger       *zap.Logger
	
	// File state
	file         *os.File
	handle       *FileHandle
	
	// Metrics
	metrics      *Metrics
}

// Open opens the file for reading/writing
func (f *CryptoFile) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	// Check permission via policy engine
	if !f.checkOpenPermission(ctx, flags) {
		return nil, 0, syscall.EACCES
	}
	
	// Open the backing file
	file, err := os.OpenFile(f.backingPath, int(flags), 0)
	if err != nil {
		return nil, 0, f.toErrno(err)
	}
	
	// Create file handle
	caller, _ := fuse.FromContext(ctx)
	handle := &FileHandle{
		Path:        f.backingPath,
		BackingPath: f.backingPath,
		OpenFlags:   flags,
		UserID:      caller.Uid,
		GroupID:     caller.Gid,
		ProcessPID:  int(caller.Pid),
		LastAccess:  time.Now(),
	}
	
	// Check if file is encrypted
	if f.isFileEncrypted() {
		if err := f.loadEncryptionMetadata(ctx, handle); err != nil {
			file.Close()
			f.logger.Error("Failed to load encryption metadata", zap.String("path", f.backingPath), zap.Error(err))
			return nil, 0, syscall.EIO
		}
	}
	
	cryptoHandle := &CryptoFileHandle{
		file:         file,
		handle:       handle,
		policyEngine: f.policyEngine,
		keyStore:     f.keyStore,
		auditLogger:  f.auditLogger,
		logger:       f.logger,
		metrics:      f.metrics,
	}
	
	f.metrics.OpenOps++
	
	return cryptoHandle, fuse.FOPEN_DIRECT_IO, 0
}

// Getattr returns file attributes
func (f *CryptoFile) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	var st syscall.Stat_t
	err := syscall.Lstat(f.backingPath, &st)
	if err != nil {
		return f.toErrno(err)
	}
	
	out.FromStat(&st)
	
	// Adjust size for encrypted files
	if f.isFileEncrypted() {
		if size, err := f.getOriginalFileSize(); err == nil {
			out.Size = size
		}
	}
	
	return 0
}

// Helper methods for CryptoFile

// checkOpenPermission checks if file open is allowed by policy
func (f *CryptoFile) checkOpenPermission(ctx context.Context, flags uint32) bool {
	caller, ok := fuse.FromContext(ctx)
	if !ok {
		return false
	}
	
	// Determine operation based on flags
	var operation config.Action
	if flags&syscall.O_WRONLY != 0 || flags&syscall.O_RDWR != 0 {
		operation = config.ActionFileWrite
	} else {
		operation = config.ActionFileRead
	}
	
	req := &policy.EvaluationRequest{
		FilePath:    f.backingPath,
		Operation:   operation,
		UserID:      int(caller.Uid),
		GroupID:     int(caller.Gid),
		ProcessPID:  int(caller.Pid),
		Timestamp:   time.Now(),
	}
	
	result, err := f.policyEngine.Evaluate(ctx, req)
	if err != nil {
		f.logger.Error("Policy evaluation failed", zap.String("path", f.backingPath), zap.Error(err))
		return false
	}
	
	// Log audit event
	if result.AuditRequired && f.auditLogger != nil {
		auditEvent := &audit.Event{
			Timestamp:   time.Now(),
			EventType:   audit.EventTypeFileAccess,
			UserID:      int(caller.Uid),
			ProcessPID:  int(caller.Pid),
			FilePath:    f.backingPath,
			Operation:   operation.String(),
			Decision:    result.Decision.String(),
			PolicyID:    result.PolicyID,
		}
		f.auditLogger.LogEvent(auditEvent)
	}
	
	return result.Decision != policy.DecisionDeny
}

// isFileEncrypted checks if the file is encrypted
func (f *CryptoFile) isFileEncrypted() bool {
	file, err := os.Open(f.backingPath)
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

// loadEncryptionMetadata loads encryption metadata from file header
func (f *CryptoFile) loadEncryptionMetadata(ctx context.Context, handle *FileHandle) error {
	file, err := os.Open(f.backingPath)
	if err != nil {
		return err
	}
	defer file.Close()
	
	headerBytes := make([]byte, HeaderSize)
	n, err := file.Read(headerBytes)
	if err != nil || n < HeaderSize {
		return errors.New("failed to read encryption header")
	}
	
	header, err := ParseEncryptionHeader(headerBytes)
	if err != nil {
		return errors.Wrap(err, "failed to parse encryption header")
	}
	
	handle.IsEncrypted = true
	handle.KeyID = string(header.KeyID[:])
	handle.IV = header.IV[:]
	
	switch header.Algorithm {
	case AlgorithmAES256GCM:
		handle.Algorithm = "AES256GCM"
	case AlgorithmChaCha20:
		handle.Algorithm = "ChaCha20"
	default:
		return fmt.Errorf("unsupported encryption algorithm: %d", header.Algorithm)
	}
	
	return nil
}

// getOriginalFileSize returns the original file size from encryption header
func (f *CryptoFile) getOriginalFileSize() (uint64, error) {
	file, err := os.Open(f.backingPath)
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

// toErrno converts Go errors to syscall errno
func (f *CryptoFile) toErrno(err error) syscall.Errno {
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

// CryptoFileHandle implements fs.FileHandle for encrypted file operations
type CryptoFileHandle struct {
	file         *os.File
	handle       *FileHandle
	
	// Integration components
	policyEngine *policy.Engine
	keyStore     *crypto.KeyStore
	auditLogger  *audit.Logger
	logger       *zap.Logger
	
	// Metrics
	metrics      *Metrics
}

// Read reads data from the file with transparent decryption
func (fh *CryptoFileHandle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	start := time.Now()
	defer func() {
		fh.metrics.AvgReadTime = (fh.metrics.AvgReadTime + time.Since(start)) / 2
		fh.metrics.ReadOps++
	}()
	
	if !fh.handle.IsEncrypted {
		// Plain file - direct read
		n, err := fh.file.ReadAt(dest, off)
		if err != nil && err.Error() != "EOF" {
			return nil, fh.toErrno(err)
		}
		return fuse.ReadResultData(dest[:n]), 0
	}
	
	// Encrypted file - decrypt data
	return fh.readEncrypted(ctx, dest, off)
}

// Write writes data to the file with transparent encryption
func (fh *CryptoFileHandle) Write(ctx context.Context, data []byte, off int64) (written uint32, errno syscall.Errno) {
	start := time.Now()
	defer func() {
		fh.metrics.AvgWriteTime = (fh.metrics.AvgWriteTime + time.Since(start)) / 2
		fh.metrics.WriteOps++
	}()
	
	if !fh.handle.IsEncrypted {
		// Plain file - direct write
		n, err := fh.file.WriteAt(data, off)
		return uint32(n), fh.toErrno(err)
	}
	
	// Encrypted file - encrypt data
	return fh.writeEncrypted(ctx, data, off)
}

// Flush flushes file changes to disk
func (fh *CryptoFileHandle) Flush(ctx context.Context) syscall.Errno {
	err := fh.file.Sync()
	return fh.toErrno(err)
}

// Release closes the file handle
func (fh *CryptoFileHandle) Release(ctx context.Context) syscall.Errno {
	err := fh.file.Close()
	return fh.toErrno(err)
}

// readEncrypted reads and decrypts data from encrypted file
func (fh *CryptoFileHandle) readEncrypted(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	// Get decryption key
	key, err := fh.keyStore.GetKey(ctx, fh.handle.KeyID)
	if err != nil {
		fh.logger.Error("Failed to get decryption key", zap.String("key_id", fh.handle.KeyID), zap.Error(err))
		fh.metrics.DecryptionErrors++
		return nil, syscall.EIO
	}
	
	// Calculate actual offset (skip encryption header)
	actualOffset := off + HeaderSize
	
	// Read encrypted data from file
	encryptedData := make([]byte, len(dest))
	n, err := fh.file.ReadAt(encryptedData, actualOffset)
	if err != nil && err.Error() != "EOF" {
		return nil, fh.toErrno(err)
	}
	
	if n == 0 {
		return fuse.ReadResultData([]byte{}), 0
	}
	
	// Decrypt the data
	plaintext, err := fh.decryptBlock(encryptedData[:n], key, fh.handle.IV, off)
	if err != nil {
		fh.logger.Error("Failed to decrypt data", zap.String("path", fh.handle.Path), zap.Error(err))
		fh.metrics.DecryptionErrors++
		return nil, syscall.EIO
	}
	
	// Copy decrypted data to destination
	copy(dest, plaintext)
	return fuse.ReadResultData(dest[:len(plaintext)]), 0
}

// writeEncrypted encrypts and writes data to encrypted file
func (fh *CryptoFileHandle) writeEncrypted(ctx context.Context, data []byte, off int64) (uint32, syscall.Errno) {
	// Get encryption key
	key, err := fh.keyStore.GetKey(ctx, fh.handle.KeyID)
	if err != nil {
		fh.logger.Error("Failed to get encryption key", zap.String("key_id", fh.handle.KeyID), zap.Error(err))
		fh.metrics.EncryptionErrors++
		return 0, syscall.EIO
	}
	
	// Encrypt the data
	ciphertext, err := fh.encryptBlock(data, key, fh.handle.IV, off)
	if err != nil {
		fh.logger.Error("Failed to encrypt data", zap.String("path", fh.handle.Path), zap.Error(err))
		fh.metrics.EncryptionErrors++
		return 0, syscall.EIO
	}
	
	// Calculate actual offset (skip encryption header)
	actualOffset := off + HeaderSize
	
	// Write encrypted data to file
	_, err = fh.file.WriteAt(ciphertext, actualOffset)
	if err != nil {
		return 0, fh.toErrno(err)
	}
	
	// Update file size in header if needed
	if off+int64(len(data)) > int64(fh.getOriginalFileSize()) {
		fh.updateFileSizeInHeader(off + int64(len(data)))
	}
	
	return uint32(len(data)), 0
}

// Helper methods for encryption/decryption operations
// These will be implemented in crypto.go

// toErrno converts Go errors to syscall errno
func (fh *CryptoFileHandle) toErrno(err error) syscall.Errno {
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

// Methods implemented in crypto.go