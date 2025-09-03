package fuse

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"github.com/morizta/ebpf-file-encryption/pkg/audit"
	"github.com/morizta/ebpf-file-encryption/pkg/crypto"
	"github.com/morizta/ebpf-file-encryption/pkg/policy"
	"go.uber.org/zap"
)

// SimpleDaemon is a minimal FUSE daemon for testing integration
type SimpleDaemon struct {
	config       *Config
	policyEngine *policy.Engine
	keyStore     *crypto.KeyStore
	auditLogger  *audit.Logger
	logger       *zap.Logger
	
	server       *fuse.Server
	mounted      bool
}

// NewSimpleDaemon creates a new simple FUSE daemon
func NewSimpleDaemon(
	config *Config,
	policyEngine *policy.Engine,
	keyStore *crypto.KeyStore,
	auditLogger *audit.Logger,
	logger *zap.Logger,
) *SimpleDaemon {
	return &SimpleDaemon{
		config:       config,
		policyEngine: policyEngine,
		keyStore:     keyStore,
		auditLogger:  auditLogger,
		logger:       logger.Named("simple-fuse"),
	}
}

// Start starts the simple FUSE daemon
func (d *SimpleDaemon) Start(ctx context.Context) error {
	d.logger.Info("Starting simple FUSE daemon for testing",
		zap.String("mount_point", d.config.MountPoint),
		zap.String("backing_dir", d.config.BackingDir))

	// Create directories
	if err := os.MkdirAll(d.config.MountPoint, 0755); err != nil {
		return fmt.Errorf("failed to create mount point: %w", err)
	}
	
	if err := os.MkdirAll(d.config.BackingDir, 0755); err != nil {
		return fmt.Errorf("failed to create backing dir: %w", err)
	}

	// Create simple root filesystem
	root := &SimpleCryptoFS{
		backingDir:   d.config.BackingDir,
		policyEngine: d.policyEngine,
		keyStore:     d.keyStore,
		auditLogger:  d.auditLogger,
		logger:       d.logger.Named("cryptofs"),
	}

	// Mount options
	opts := &fs.Options{
		MountOptions: fuse.MountOptions{
			AllowOther: d.config.AllowOther,
			Debug:      d.config.Debug,
			FsName:     "ebpf-cryptofs",
		},
	}

	// Mount filesystem
	server, err := fs.Mount(d.config.MountPoint, root, opts)
	if err != nil {
		return fmt.Errorf("failed to mount FUSE filesystem: %w", err)
	}

	d.server = server
	d.mounted = true

	d.logger.Info("FUSE filesystem mounted successfully",
		zap.String("mount_point", d.config.MountPoint))

	// Wait for unmount in background
	go func() {
		d.server.Wait()
		d.logger.Info("FUSE server stopped")
	}()

	return nil
}

// Stop stops the FUSE daemon
func (d *SimpleDaemon) Stop() error {
	if !d.mounted || d.server == nil {
		return nil
	}

	d.logger.Info("Stopping FUSE daemon")
	
	if err := d.server.Unmount(); err != nil {
		d.logger.Error("Failed to unmount FUSE filesystem", zap.Error(err))
		return err
	}

	d.mounted = false
	d.logger.Info("FUSE daemon stopped")
	return nil
}

// SimpleCryptoFS is a minimal encrypted filesystem
type SimpleCryptoFS struct {
	fs.Inode
	
	backingDir   string
	policyEngine *policy.Engine
	keyStore     *crypto.KeyStore
	auditLogger  *audit.Logger
	logger       *zap.Logger
}

// Getattr returns file attributes
func (f *SimpleCryptoFS) Getattr(ctx context.Context, fh fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	backingPath := f.getBackingPath("")
	
	var st syscall.Stat_t
	err := syscall.Lstat(backingPath, &st)
	if err != nil {
		return toErrno(err)
	}
	
	out.FromStat(&st)
	return 0
}

// Lookup looks up a child node
func (f *SimpleCryptoFS) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	backingPath := filepath.Join(f.getBackingPath(""), name)
	
	var st syscall.Stat_t
	err := syscall.Lstat(backingPath, &st)
	if err != nil {
		return nil, toErrno(err)
	}
	
	out.FromStat(&st)
	
	var child fs.InodeEmbedder
	if st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
		child = &SimpleCryptoFS{
			backingDir:   f.backingDir,
			policyEngine: f.policyEngine,
			keyStore:     f.keyStore,
			auditLogger:  f.auditLogger,
			logger:       f.logger,
		}
	} else {
		child = &SimpleCryptoFile{
			backingPath:  backingPath,
			policyEngine: f.policyEngine,
			keyStore:     f.keyStore,
			auditLogger:  f.auditLogger,
			logger:       f.logger,
		}
	}
	
	return f.NewInode(ctx, child, fs.StableAttr{
		Mode: st.Mode,
		Ino:  st.Ino,
	}), 0
}

// Create creates a new file
func (f *SimpleCryptoFS) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (node *fs.Inode, fh fs.FileHandle, fuseFlags uint32, errno syscall.Errno) {
	backingPath := filepath.Join(f.getBackingPath(""), name)
	
	// Create backing file
	file, err := os.OpenFile(backingPath, int(flags)|os.O_CREATE, os.FileMode(mode))
	if err != nil {
		return nil, nil, 0, toErrno(err)
	}
	
	var st syscall.Stat_t
	if syscall.Fstat(int(file.Fd()), &st) != nil {
		file.Close()
		return nil, nil, 0, syscall.EIO
	}
	
	out.FromStat(&st)
	
	// Create file node
	fileNode := &SimpleCryptoFile{
		backingPath:  backingPath,
		policyEngine: f.policyEngine,
		keyStore:     f.keyStore,
		auditLogger:  f.auditLogger,
		logger:       f.logger,
	}
	
	node = f.NewInode(ctx, fileNode, fs.StableAttr{
		Mode: st.Mode,
		Ino:  st.Ino,
	})
	
	fh = &SimpleCryptoFileHandle{
		file:   file,
		logger: f.logger,
	}
	
	f.logger.Info("File created", zap.String("path", backingPath))
	return node, fh, 0, 0
}

// getBackingPath returns the backing path
func (f *SimpleCryptoFS) getBackingPath(relPath string) string {
	if relPath == "" {
		return f.backingDir
	}
	return filepath.Join(f.backingDir, relPath)
}

// SimpleCryptoFile represents an encrypted file
type SimpleCryptoFile struct {
	fs.Inode
	
	backingPath  string
	policyEngine *policy.Engine
	keyStore     *crypto.KeyStore
	auditLogger  *audit.Logger
	logger       *zap.Logger
}

// Open opens the file
func (f *SimpleCryptoFile) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	file, err := os.OpenFile(f.backingPath, int(flags), 0)
	if err != nil {
		return nil, 0, toErrno(err)
	}
	
	return &SimpleCryptoFileHandle{
		file:   file,
		logger: f.logger,
	}, fuse.FOPEN_DIRECT_IO, 0
}

// SimpleCryptoFileHandle handles file operations
type SimpleCryptoFileHandle struct {
	file   *os.File
	logger *zap.Logger
}

// Read reads data from file
func (fh *SimpleCryptoFileHandle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	n, err := fh.file.ReadAt(dest, off)
	if err != nil && err.Error() != "EOF" {
		return nil, toErrno(err)
	}
	
	fh.logger.Debug("File read", zap.Int("bytes", n), zap.Int64("offset", off))
	return fuse.ReadResultData(dest[:n]), 0
}

// Write writes data to file
func (fh *SimpleCryptoFileHandle) Write(ctx context.Context, data []byte, off int64) (written uint32, errno syscall.Errno) {
	n, err := fh.file.WriteAt(data, off)
	if err != nil {
		return 0, toErrno(err)
	}
	
	fh.logger.Debug("File write", zap.Int("bytes", n), zap.Int64("offset", off))
	return uint32(n), 0
}

// Flush flushes file data
func (fh *SimpleCryptoFileHandle) Flush(ctx context.Context) syscall.Errno {
	err := fh.file.Sync()
	return toErrno(err)
}

// Release closes the file
func (fh *SimpleCryptoFileHandle) Release(ctx context.Context) syscall.Errno {
	err := fh.file.Close()
	return toErrno(err)
}

// Helper function to convert errors to syscall.Errno
func toErrno(err error) syscall.Errno {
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