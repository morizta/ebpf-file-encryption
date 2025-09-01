package guardpoint

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// Manager manages guard points (protected directories)
type Manager struct {
	mu sync.RWMutex
	
	// Active guard points
	guardPoints map[string]*GuardPoint
	
	// Configuration
	config *ManagerConfig
	
	// Logger
	logger *zap.Logger
	
	// Event handler for guard point events
	eventHandler EventHandler
}

// GuardPoint represents an active guard point
type GuardPoint struct {
	ID           string
	Config       *config.GuardPoint
	MountPath    string
	OverlayPath  string
	WorkDir      string
	UpperDir     string
	LowerDir     string
	Mounted      bool
	Stats        *GuardPointStats
	CreatedAt    time.Time
}

// GuardPointStats tracks guard point metrics
type GuardPointStats struct {
	FileAccesses      uint64
	EncryptedReads    uint64
	EncryptedWrites   uint64
	DecryptedReads    uint64
	DecryptedWrites   uint64
	PolicyViolations  uint64
	LastAccess        time.Time
}

// ManagerConfig configures the guard point manager
type ManagerConfig struct {
	BaseWorkDir       string        `yaml:"base_work_dir"`
	MountTimeout      time.Duration `yaml:"mount_timeout"`
	UnmountTimeout    time.Duration `yaml:"unmount_timeout"`
	EnableOverlayFS   bool          `yaml:"enable_overlay_fs"`
	MonitoringEnabled bool          `yaml:"monitoring_enabled"`
}

// EventHandler handles guard point events
type EventHandler interface {
	OnGuardPointCreated(gp *GuardPoint) error
	OnGuardPointDestroyed(gp *GuardPoint) error
	OnFileAccess(gp *GuardPoint, filePath string, operation string) error
}

// NewManager creates a new guard point manager
func NewManager(config *ManagerConfig, logger *zap.Logger, handler EventHandler) *Manager {
	return &Manager{
		guardPoints:  make(map[string]*GuardPoint),
		config:       config,
		logger:       logger,
		eventHandler: handler,
	}
}

// CreateGuardPoint creates and mounts a new guard point
func (m *Manager) CreateGuardPoint(ctx context.Context, cfg *config.GuardPoint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	// Check if already exists
	if _, exists := m.guardPoints[cfg.ID]; exists {
		return errors.Errorf("guard point %s already exists", cfg.ID)
	}
	
	// Validate path
	if _, err := os.Stat(cfg.Path); err != nil {
		if os.IsNotExist(err) {
			// Create directory if it doesn't exist
			if err := os.MkdirAll(cfg.Path, 0755); err != nil {
				return errors.Wrapf(err, "failed to create guard point directory %s", cfg.Path)
			}
		} else {
			return errors.Wrapf(err, "failed to access guard point path %s", cfg.Path)
		}
	}
	
	// Create guard point structure
	gp := &GuardPoint{
		ID:        cfg.ID,
		Config:    cfg,
		Stats:     &GuardPointStats{},
		CreatedAt: time.Now(),
	}
	
	// Setup overlay filesystem if enabled
	if m.config.EnableOverlayFS {
		if err := m.setupOverlayFS(gp); err != nil {
			return errors.Wrap(err, "failed to setup overlay filesystem")
		}
	}
	
	// Mount the guard point
	if err := m.mountGuardPoint(ctx, gp); err != nil {
		return errors.Wrap(err, "failed to mount guard point")
	}
	
	// Store in active guard points
	m.guardPoints[cfg.ID] = gp
	
	// Notify event handler
	if m.eventHandler != nil {
		if err := m.eventHandler.OnGuardPointCreated(gp); err != nil {
			m.logger.Warn("Event handler failed for guard point creation",
				zap.String("guard_point", cfg.ID),
				zap.Error(err))
		}
	}
	
	m.logger.Info("Created guard point",
		zap.String("id", cfg.ID),
		zap.String("path", cfg.Path),
		zap.String("policy", cfg.PolicyID))
	
	return nil
}

// DestroyGuardPoint unmounts and removes a guard point
func (m *Manager) DestroyGuardPoint(ctx context.Context, guardPointID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	gp, exists := m.guardPoints[guardPointID]
	if !exists {
		return errors.Errorf("guard point %s not found", guardPointID)
	}
	
	// Unmount the guard point
	if err := m.unmountGuardPoint(ctx, gp); err != nil {
		return errors.Wrap(err, "failed to unmount guard point")
	}
	
	// Cleanup overlay filesystem
	if m.config.EnableOverlayFS {
		if err := m.cleanupOverlayFS(gp); err != nil {
			m.logger.Warn("Failed to cleanup overlay filesystem",
				zap.String("guard_point", guardPointID),
				zap.Error(err))
		}
	}
	
	// Remove from active guard points
	delete(m.guardPoints, guardPointID)
	
	// Notify event handler
	if m.eventHandler != nil {
		if err := m.eventHandler.OnGuardPointDestroyed(gp); err != nil {
			m.logger.Warn("Event handler failed for guard point destruction",
				zap.String("guard_point", guardPointID),
				zap.Error(err))
		}
	}
	
	m.logger.Info("Destroyed guard point",
		zap.String("id", guardPointID),
		zap.String("path", gp.Config.Path))
	
	return nil
}

// setupOverlayFS sets up overlay filesystem for a guard point
func (m *Manager) setupOverlayFS(gp *GuardPoint) error {
	// Create work directories
	baseDir := filepath.Join(m.config.BaseWorkDir, gp.ID)
	
	gp.WorkDir = filepath.Join(baseDir, "work")
	gp.UpperDir = filepath.Join(baseDir, "upper")
	gp.LowerDir = gp.Config.Path
	gp.OverlayPath = filepath.Join(baseDir, "merged")
	
	// Create directories
	dirs := []string{gp.WorkDir, gp.UpperDir, gp.OverlayPath}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return errors.Wrapf(err, "failed to create directory %s", dir)
		}
	}
	
	return nil
}

// mountGuardPoint mounts the guard point
func (m *Manager) mountGuardPoint(ctx context.Context, gp *GuardPoint) error {
	if !m.config.EnableOverlayFS {
		// Simple bind mount for basic protection
		return m.bindMount(gp.Config.Path, gp.Config.Path)
	}
	
	// Mount overlay filesystem
	options := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
		gp.LowerDir, gp.UpperDir, gp.WorkDir)
	
	err := syscall.Mount("overlay", gp.OverlayPath, "overlay", 0, options)
	if err != nil {
		return errors.Wrapf(err, "failed to mount overlay at %s", gp.OverlayPath)
	}
	
	gp.Mounted = true
	gp.MountPath = gp.OverlayPath
	
	return nil
}

// unmountGuardPoint unmounts the guard point
func (m *Manager) unmountGuardPoint(ctx context.Context, gp *GuardPoint) error {
	if !gp.Mounted {
		return nil
	}
	
	// Unmount with timeout
	done := make(chan error, 1)
	go func() {
		done <- syscall.Unmount(gp.MountPath, 0)
	}()
	
	select {
	case err := <-done:
		if err != nil {
			// Try force unmount
			if forceErr := syscall.Unmount(gp.MountPath, unix.MNT_FORCE); forceErr != nil {
				return errors.Wrapf(err, "failed to unmount %s (force unmount also failed: %v)", 
					gp.MountPath, forceErr)
			}
		}
	case <-time.After(m.config.UnmountTimeout):
		// Force unmount on timeout
		if err := syscall.Unmount(gp.MountPath, unix.MNT_FORCE); err != nil {
			return errors.Wrapf(err, "failed to force unmount %s after timeout", gp.MountPath)
		}
	}
	
	gp.Mounted = false
	return nil
}

// bindMount creates a bind mount
func (m *Manager) bindMount(source, target string) error {
	return syscall.Mount(source, target, "", syscall.MS_BIND, "")
}

// cleanupOverlayFS removes overlay filesystem directories
func (m *Manager) cleanupOverlayFS(gp *GuardPoint) error {
	baseDir := filepath.Join(m.config.BaseWorkDir, gp.ID)
	return os.RemoveAll(baseDir)
}

// GetGuardPoint returns a guard point by ID
func (m *Manager) GetGuardPoint(id string) (*GuardPoint, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	gp, exists := m.guardPoints[id]
	return gp, exists
}

// ListGuardPoints returns all active guard points
func (m *Manager) ListGuardPoints() []*GuardPoint {
	m.mu.RLock()
	defer m.mu.RUnlock()
	
	result := make([]*GuardPoint, 0, len(m.guardPoints))
	for _, gp := range m.guardPoints {
		result = append(result, gp)
	}
	
	return result
}

// UpdateStats updates guard point statistics
func (m *Manager) UpdateStats(guardPointID string, operation string, encrypted bool) {
	m.mu.RLock()
	gp, exists := m.guardPoints[guardPointID]
	m.mu.RUnlock()
	
	if !exists {
		return
	}
	
	gp.Stats.FileAccesses++
	gp.Stats.LastAccess = time.Now()
	
	switch operation {
	case "read":
		if encrypted {
			gp.Stats.DecryptedReads++
		}
	case "write":
		if encrypted {
			gp.Stats.EncryptedWrites++
		}
	}
}

// Close cleanly shuts down all guard points
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	
	var errors []error
	
	for id, gp := range m.guardPoints {
		if err := m.unmountGuardPoint(context.Background(), gp); err != nil {
			errors = append(errors, fmt.Errorf("failed to unmount guard point %s: %v", id, err))
		}
		
		if m.config.EnableOverlayFS {
			if err := m.cleanupOverlayFS(gp); err != nil {
				errors = append(errors, fmt.Errorf("failed to cleanup overlay for %s: %v", id, err))
			}
		}
	}
	
	m.guardPoints = make(map[string]*GuardPoint)
	
	if len(errors) > 0 {
		return fmt.Errorf("errors during shutdown: %v", errors)
	}
	
	return nil
}