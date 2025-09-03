package fuse

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
	"github.com/morizta/ebpf-file-encryption/pkg/audit"
	"github.com/morizta/ebpf-file-encryption/pkg/crypto"
	"github.com/morizta/ebpf-file-encryption/pkg/policy"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// NewDaemon creates a new FUSE daemon with existing components
func NewDaemon(
	config *Config,
	policyEngine *policy.Engine,
	keyStore *crypto.KeyStore,
	auditLogger *audit.Logger,
	logger *zap.Logger,
) *Daemon {
	return &Daemon{
		config:       config,
		policyEngine: policyEngine,
		keyStore:     keyStore,
		auditLogger:  auditLogger,
		logger:       logger.Named("fuse-daemon"),
		metrics:      &Metrics{},
	}
}

// Start starts the FUSE daemon and mounts the filesystem
func (d *Daemon) Start(ctx context.Context) error {
	d.logger.Info("Starting FUSE daemon",
		zap.String("mount_point", d.config.MountPoint),
		zap.String("backing_dir", d.config.BackingDir))
	
	// Create directories if they don't exist
	if err := d.ensureDirectories(); err != nil {
		return errors.Wrap(err, "failed to create directories")
	}
	
	// Create root filesystem
	root := NewCryptoFS(
		d.config.BackingDir,
		d.policyEngine,
		d.keyStore,
		d.auditLogger,
		d.logger,
	)
	
	// Configure FUSE server options
	opts := &fs.Options{
		MountOptions: fuse.MountOptions{
			AllowOther:    d.config.AllowOther,
			Debug:         d.config.Debug,
			FsName:        "crypto-fuse",
			Name:          "crypto-fuse",
			DirectMount:   true,
		},
	}
	
	// Additional FUSE options
	if d.config.AllowRoot {
		opts.MountOptions.Options = append(opts.MountOptions.Options, "allow_root")
	}
	if d.config.DefaultPerms {
		opts.MountOptions.Options = append(opts.MountOptions.Options, "default_permissions")
	}
	
	// Create FUSE server
	server, err := fs.Mount(d.config.MountPoint, root, opts)
	if err != nil {
		return errors.Wrap(err, "failed to mount FUSE filesystem")
	}
	
	d.server = server
	d.mounted = true
	d.ctx, d.cancel = context.WithCancel(ctx)
	
	// Start background goroutines
	go d.metricsLoop()
	go d.healthCheckLoop()
	
	d.logger.Info("FUSE filesystem mounted successfully",
		zap.String("mount_point", d.config.MountPoint))
	
	// Wait for unmount or context cancellation
	go func() {
		select {
		case <-ctx.Done():
			d.Stop()
		default:
			// Server.Wait() blocks until the server is stopped
			d.server.Wait()
			d.logger.Info("FUSE server stopped")
		}
	}()
	
	return nil
}

// Stop stops the FUSE daemon and unmounts the filesystem
func (d *Daemon) Stop() error {
	if !d.mounted {
		return nil
	}
	
	d.logger.Info("Stopping FUSE daemon")
	
	// Cancel context to stop background goroutines
	if d.cancel != nil {
		d.cancel()
	}
	
	// Unmount filesystem
	if d.server != nil {
		err := d.server.Unmount()
		if err != nil {
			d.logger.Error("Error unmounting FUSE filesystem", zap.Error(err))
		}
	}
	
	d.mounted = false
	d.logger.Info("FUSE daemon stopped")
	
	return nil
}

// IsMounted returns whether the filesystem is currently mounted
func (d *Daemon) IsMounted() bool {
	return d.mounted
}

// GetMetrics returns current daemon metrics
func (d *Daemon) GetMetrics() *Metrics {
	return d.metrics
}

// GetStatus returns daemon status information
func (d *Daemon) GetStatus() *Status {
	return &Status{
		Mounted:     d.mounted,
		MountPoint:  d.config.MountPoint,
		BackingDir:  d.config.BackingDir,
		Metrics:     *d.metrics,
		StartTime:   time.Now(), // TODO: Track actual start time
	}
}

// ensureDirectories creates necessary directories
func (d *Daemon) ensureDirectories() error {
	// Create backing directory
	if err := os.MkdirAll(d.config.BackingDir, 0755); err != nil {
		return errors.Wrap(err, "failed to create backing directory")
	}
	
	// Create mount point
	if err := os.MkdirAll(d.config.MountPoint, 0755); err != nil {
		return errors.Wrap(err, "failed to create mount point")
	}
	
	// Verify directories are accessible
	if !d.isDirAccessible(d.config.BackingDir) {
		return fmt.Errorf("backing directory not accessible: %s", d.config.BackingDir)
	}
	
	if !d.isDirAccessible(d.config.MountPoint) {
		return fmt.Errorf("mount point not accessible: %s", d.config.MountPoint)
	}
	
	return nil
}

// isDirAccessible checks if a directory is accessible
func (d *Daemon) isDirAccessible(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.IsDir()
}

// metricsLoop periodically logs metrics
func (d *Daemon) metricsLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.logMetrics()
		}
	}
}

// logMetrics logs current performance metrics
func (d *Daemon) logMetrics() {
	d.logger.Info("FUSE daemon metrics",
		zap.Uint64("read_ops", d.metrics.ReadOps),
		zap.Uint64("write_ops", d.metrics.WriteOps),
		zap.Uint64("open_ops", d.metrics.OpenOps),
		zap.Uint64("create_ops", d.metrics.CreateOps),
		zap.Duration("avg_read_time", d.metrics.AvgReadTime),
		zap.Duration("avg_write_time", d.metrics.AvgWriteTime),
		zap.Uint64("cache_hits", d.metrics.CacheHits),
		zap.Uint64("cache_misses", d.metrics.CacheMisses),
		zap.Uint64("permission_denied", d.metrics.PermissionDenied),
		zap.Uint64("encryption_errors", d.metrics.EncryptionErrors),
		zap.Uint64("decryption_errors", d.metrics.DecryptionErrors))
}

// healthCheckLoop performs periodic health checks
func (d *Daemon) healthCheckLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-ticker.C:
			d.performHealthCheck()
		}
	}
}

// performHealthCheck checks daemon health
func (d *Daemon) performHealthCheck() {
	// Check if mount point is still accessible
	if !d.isDirAccessible(d.config.MountPoint) {
		d.logger.Error("Mount point not accessible", zap.String("mount_point", d.config.MountPoint))
		return
	}
	
	// Check if backing directory is still accessible
	if !d.isDirAccessible(d.config.BackingDir) {
		d.logger.Error("Backing directory not accessible", zap.String("backing_dir", d.config.BackingDir))
		return
	}
	
	// Test basic filesystem operations
	testFile := filepath.Join(d.config.MountPoint, ".health_check")
	
	// Create test file
	file, err := os.Create(testFile)
	if err != nil {
		d.logger.Error("Health check failed: cannot create test file", zap.Error(err))
		return
	}
	
	// Write test data
	testData := []byte("health check")
	_, err = file.Write(testData)
	file.Close()
	
	if err != nil {
		d.logger.Error("Health check failed: cannot write test data", zap.Error(err))
		os.Remove(testFile)
		return
	}
	
	// Read test data back
	readData, err := os.ReadFile(testFile)
	if err != nil {
		d.logger.Error("Health check failed: cannot read test file", zap.Error(err))
		os.Remove(testFile)
		return
	}
	
	// Verify data
	if string(readData) != string(testData) {
		d.logger.Error("Health check failed: data mismatch")
		os.Remove(testFile)
		return
	}
	
	// Clean up
	os.Remove(testFile)
	
	d.logger.Debug("Health check passed")
}

// Server methods


// Status represents daemon status
type Status struct {
	Mounted     bool      `json:"mounted"`
	MountPoint  string    `json:"mount_point"`
	BackingDir  string    `json:"backing_dir"`
	StartTime   time.Time `json:"start_time"`
	Metrics     Metrics   `json:"metrics"`
}

// Integration helpers for policy and keystore connectivity

// PolicyEvaluator provides policy evaluation for FUSE operations
type PolicyEvaluator struct {
	engine *policy.Engine
	logger *zap.Logger
}

// NewPolicyEvaluator creates a policy evaluator for FUSE operations
func NewPolicyEvaluator(engine *policy.Engine, logger *zap.Logger) *PolicyEvaluator {
	return &PolicyEvaluator{
		engine: engine,
		logger: logger,
	}
}

// EvaluateFileAccess evaluates policy for file access
func (pe *PolicyEvaluator) EvaluateFileAccess(ctx context.Context, req *policy.EvaluationRequest) (*policy.EvaluationResult, error) {
	result, err := pe.engine.Evaluate(ctx, req)
	if err != nil {
		pe.logger.Error("Policy evaluation failed",
			zap.String("file", req.FilePath),
			zap.String("operation", req.Operation.String()),
			zap.Int("user_id", req.UserID),
			zap.Error(err))
		return nil, err
	}
	
	pe.logger.Debug("Policy evaluated",
		zap.String("file", req.FilePath),
		zap.String("operation", req.Operation.String()),
		zap.String("decision", result.Decision.String()),
		zap.String("policy_id", result.PolicyID))
	
	return result, nil
}

// KeyManager provides key management for FUSE encryption operations
type KeyManager struct {
	store  *crypto.KeyStore
	logger *zap.Logger
}

// NewKeyManager creates a key manager for FUSE operations
func NewKeyManager(store *crypto.KeyStore, logger *zap.Logger) *KeyManager {
	return &KeyManager{
		store:  store,
		logger: logger,
	}
}

// GetEncryptionKey retrieves an encryption key
func (km *KeyManager) GetEncryptionKey(ctx context.Context, keyID string) ([]byte, error) {
	key, err := km.store.GetKey(ctx, keyID)
	if err != nil {
		km.logger.Error("Failed to get encryption key",
			zap.String("key_id", keyID),
			zap.Error(err))
		return nil, err
	}
	
	km.logger.Debug("Retrieved encryption key",
		zap.String("key_id", keyID),
		zap.Int("key_size", len(key)))
	
	return key, nil
}

// AuditLogger provides audit logging for FUSE operations
type AuditLogger struct {
	logger *audit.Logger
	zapLogger *zap.Logger
}

// NewAuditLogger creates an audit logger for FUSE operations
func NewAuditLogger(logger *audit.Logger, zapLogger *zap.Logger) *AuditLogger {
	return &AuditLogger{
		logger:    logger,
		zapLogger: zapLogger,
	}
}

// LogFileAccess logs file access events
func (al *AuditLogger) LogFileAccess(event *audit.Event) error {
	if al.logger == nil {
		return nil // Audit logging disabled
	}
	
	err := al.logger.LogEvent(event)
	if err != nil {
		al.zapLogger.Error("Failed to log audit event", zap.Error(err))
		return err
	}
	
	return nil
}