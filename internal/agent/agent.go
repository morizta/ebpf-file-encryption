package agent

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/morizta/ebpf-file-encryption/internal/ebpf"
	"github.com/morizta/ebpf-file-encryption/internal/event"
	"github.com/morizta/ebpf-file-encryption/internal/worker"
	"github.com/morizta/ebpf-file-encryption/pkg/audit"
	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"github.com/morizta/ebpf-file-encryption/pkg/crypto"
	"github.com/morizta/ebpf-file-encryption/pkg/fuse"
	"github.com/morizta/ebpf-file-encryption/pkg/guardpoint"
	"github.com/morizta/ebpf-file-encryption/pkg/monitor"
	"github.com/morizta/ebpf-file-encryption/pkg/policy"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// Agent orchestrates all components of the file encryption system
type Agent struct {
	// Configuration
	config *config.Config
	logger *zap.Logger
	
	// Core components
	ebpfManager     *ebpf.Manager
	policyEngine    *policy.Engine
	keyStore        *crypto.KeyStore
	guardPointMgr   *guardpoint.Manager
	auditLogger     *audit.Logger
	monitor         *monitor.Monitor
	
	// Event processing
	eventProcessor  *event.Processor
	workerPool      *worker.Pool
	
	// FUSE daemon for transparent encryption
	fuseDaemon      *fuse.Daemon
	
	// State management
	mu       sync.RWMutex
	running  bool
	ctx      context.Context
	cancel   context.CancelFunc
	
	// Metrics
	startTime time.Time
	metrics   *AgentMetrics
}

// AgentMetrics tracks overall agent performance
type AgentMetrics struct {
	EventsProcessed   uint64
	FilesEncrypted    uint64
	FilesDecrypted    uint64
	PolicyViolations  uint64
	Uptime           time.Duration
	LastConfigReload time.Time
}

// New creates a new agent instance
func New(cfg *config.Config, logger *zap.Logger) (*Agent, error) {
	logger.Info("Initializing eBPF File Encryption Agent")
	
	// Create policy engine
	policyConfig := &policy.EngineConfig{
		CacheSize:         10000,
		CacheTTL:          1 * time.Hour,
		EvaluationTimeout: 5 * time.Second,
		EnableAudit:       cfg.Security.EnableAudit,
		LearnMode:         false,
	}
	
	policyEngine, err := policy.NewEngine(policyConfig, logger.Named("policy"))
	if err != nil {
		return nil, errors.Wrap(err, "failed to create policy engine")
	}
	
	// Load policy configuration
	if err := policyEngine.LoadConfiguration(cfg); err != nil {
		return nil, errors.Wrap(err, "failed to load policy configuration")
	}
	
	// Create key store
	keyStoreConfig := &crypto.KeyStoreConfig{
		CacheSize:          cfg.KeyManagement.CacheSize,
		CacheTTL:           cfg.KeyManagement.CacheTTL,
		EnableKeyRotation:  cfg.KeyManagement.KeyRotation,
		RotationInterval:   cfg.KeyManagement.RotationInterval,
		KeyDerivationIters: 100000,
		ProviderType:       cfg.KeyManagement.Provider,
		ProviderConfig:     cfg.KeyManagement,
	}
	
	keyStore, err := crypto.NewKeyStore(keyStoreConfig, logger.Named("keystore"))
	if err != nil {
		return nil, errors.Wrap(err, "failed to create key store")
	}
	
	// Create guard point manager
	guardPointConfig := &guardpoint.ManagerConfig{
		BaseWorkDir:       "/var/lib/ebpf-agent/guardpoints",
		MountTimeout:      30 * time.Second,
		UnmountTimeout:    10 * time.Second,
		EnableOverlayFS:   true,
		MonitoringEnabled: true,
	}
	
	guardPointMgr := guardpoint.NewManager(guardPointConfig, logger.Named("guardpoint"), nil)
	
	// Create audit logger
	var auditLogger *audit.Logger
	if cfg.Security.EnableAudit {
		auditConfig := &audit.Config{
			LogPath:     cfg.Security.AuditPath,
			MaxFileSize: 100 * 1024 * 1024, // 100MB
			MaxFiles:    10,
			Compress:    true,
		}
		
		auditLogger, err = audit.NewLogger(auditConfig, logger.Named("audit"))
		if err != nil {
			return nil, errors.Wrap(err, "failed to create audit logger")
		}
	}
	
	// Create monitor
	monitorConfig := &monitor.Config{
		MetricsPort:     9090,
		HealthPort:      8080,
		EnablePprof:     false,
		CollectInterval: 30 * time.Second,
	}
	
	monitor, err := monitor.New(monitorConfig, logger.Named("monitor"))
	if err != nil {
		return nil, errors.Wrap(err, "failed to create monitor")
	}
	
	// Create eBPF manager
	ebpfConfig := &ebpf.ManagerConfig{
		ProgramPath:    "./build/bin/test.bpf.o",
		EventMapName:   "file_events",
		PolicyMapName:  "policy_map",
		PollTimeout:    1 * time.Second,
		EventBufferSize: cfg.Agent.EventBufferSize,
	}
	
	ebpfManager, err := ebpf.NewManager(ebpfConfig, logger.Named("ebpf"))
	if err != nil {
		return nil, errors.Wrap(err, "failed to create eBPF manager")
	}
	
	// Create worker pool
	workerPool := worker.NewPool(cfg.Agent.WorkerThreads, logger.Named("worker"))
	
	// Create event processor
	eventProcessor := event.NewProcessor(policyEngine, keyStore, auditLogger, logger.Named("events"))
	
	// Create FUSE daemon for transparent encryption
	var fuseDaemon *fuse.Daemon
	if cfg.FUSE.Enabled {
		fuseConfig := &fuse.Config{
			MountPoint:   cfg.FUSE.MountPoint,
			BackingDir:   cfg.FUSE.BackingDir,
			AllowOther:   cfg.FUSE.AllowOther,
			AllowRoot:    cfg.FUSE.AllowRoot,
			DefaultPerms: cfg.FUSE.DefaultPerms,
			DirectIO:     cfg.FUSE.DirectIO,
			Debug:        cfg.FUSE.Debug,
			LogLevel:     cfg.FUSE.LogLevel,
		}
		
		fuseDaemon = fuse.NewDaemon(
			fuseConfig,
			policyEngine,
			keyStore,
			auditLogger,
			logger.Named("fuse"),
		)
	}
	
	agent := &Agent{
		config:         cfg,
		logger:         logger,
		ebpfManager:    ebpfManager,
		policyEngine:   policyEngine,
		keyStore:       keyStore,
		guardPointMgr:  guardPointMgr,
		auditLogger:    auditLogger,
		monitor:        monitor,
		eventProcessor: eventProcessor,
		workerPool:     workerPool,
		fuseDaemon:     fuseDaemon,
		metrics:        &AgentMetrics{},
	}
	
	return agent, nil
}

// Start starts the agent
func (a *Agent) Start(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	if a.running {
		return errors.New("agent is already running")
	}
	
	a.ctx, a.cancel = context.WithCancel(ctx)
	a.startTime = time.Now()
	
	a.logger.Info("Starting agent components")
	
	// Start monitor first
	if err := a.monitor.Start(a.ctx); err != nil {
		return errors.Wrap(err, "failed to start monitor")
	}
	
	// Start worker pool
	if err := a.workerPool.Start(a.ctx); err != nil {
		return errors.Wrap(err, "failed to start worker pool")
	}
	
	// Load eBPF program
	if err := a.ebpfManager.LoadProgram(); err != nil {
		return errors.Wrap(err, "failed to load eBPF program")
	}
	
	// Create guard points
	for _, gpConfig := range a.config.GuardPoints {
		if err := a.guardPointMgr.CreateGuardPoint(a.ctx, &gpConfig); err != nil {
			a.logger.Error("Failed to create guard point",
				zap.String("guard_point", gpConfig.ID),
				zap.Error(err))
			// Continue with other guard points
		}
	}
	
	// Start FUSE daemon if enabled
	if a.fuseDaemon != nil {
		if err := a.fuseDaemon.Start(a.ctx); err != nil {
			a.logger.Error("Failed to start FUSE daemon", zap.Error(err))
			// Don't fail agent startup if FUSE fails - continue with eBPF monitoring only
		} else {
			a.logger.Info("FUSE daemon started successfully")
		}
	}
	
	// Start event processing
	go a.eventProcessingLoop()
	
	// Start health monitoring
	go a.healthMonitorLoop()
	
	a.running = true
	a.logger.Info("Agent started successfully")
	
	return nil
}

// Stop stops the agent gracefully
func (a *Agent) Stop(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	if !a.running {
		return nil
	}
	
	a.logger.Info("Stopping agent")
	
	// Cancel context to signal all goroutines
	if a.cancel != nil {
		a.cancel()
	}
	
	// Stop components in reverse order
	if a.fuseDaemon != nil {
		if err := a.fuseDaemon.Stop(); err != nil {
			a.logger.Error("Error stopping FUSE daemon", zap.Error(err))
		}
	}
	
	if err := a.guardPointMgr.Close(); err != nil {
		a.logger.Error("Error stopping guard point manager", zap.Error(err))
	}
	
	if err := a.ebpfManager.Unload(); err != nil {
		a.logger.Error("Error unloading eBPF program", zap.Error(err))
	}
	
	if err := a.workerPool.Stop(); err != nil {
		a.logger.Error("Error stopping worker pool", zap.Error(err))
	}
	
	if err := a.keyStore.Close(); err != nil {
		a.logger.Error("Error closing key store", zap.Error(err))
	}
	
	if a.auditLogger != nil {
		if err := a.auditLogger.Close(); err != nil {
			a.logger.Error("Error closing audit logger", zap.Error(err))
		}
	}
	
	if err := a.monitor.Stop(); err != nil {
		a.logger.Error("Error stopping monitor", zap.Error(err))
	}
	
	a.running = false
	a.logger.Info("Agent stopped")
	
	return nil
}

// eventProcessingLoop processes events from eBPF
func (a *Agent) eventProcessingLoop() {
	a.logger.Info("Starting event processing loop")
	
	for {
		select {
		case <-a.ctx.Done():
			a.logger.Info("Event processing loop stopped")
			return
		default:
			// Poll for events from eBPF
			events, err := a.ebpfManager.PollEvents(a.ctx, 100)
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					a.logger.Error("Failed to poll eBPF events", zap.Error(err))
				}
				continue
			}
			
			// Process each event
			for _, evt := range events {
				// Submit to worker pool for processing
				task := &worker.Task{
					Type: worker.TaskTypeFileEvent,
					Data: evt,
					Handler: func(ctx context.Context, data interface{}) error {
						return a.eventProcessor.ProcessEvent(ctx, data.(*ebpf.FileEvent))
					},
				}
				
				if err := a.workerPool.Submit(task); err != nil {
					a.logger.Warn("Failed to submit event for processing",
						zap.Error(err))
					// Try to process synchronously as fallback
					go func(event *ebpf.FileEvent) {
						if err := a.eventProcessor.ProcessEvent(a.ctx, event); err != nil {
							a.logger.Error("Failed to process event", zap.Error(err))
						}
					}(evt)
				}
				
				a.metrics.EventsProcessed++
			}
		}
	}
}

// healthMonitorLoop monitors agent health
func (a *Agent) healthMonitorLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			a.logHealthMetrics()
		}
	}
}

// logHealthMetrics logs current health metrics
func (a *Agent) logHealthMetrics() {
	a.mu.RLock()
	uptime := time.Since(a.startTime)
	a.mu.RUnlock()
	
	a.metrics.Uptime = uptime
	
	// Get metrics from components
	policyMetrics := a.policyEngine.GetMetrics()
	keyStoreMetrics := a.keyStore.GetMetrics()
	
	a.logger.Info("Agent health metrics",
		zap.Duration("uptime", uptime),
		zap.Uint64("events_processed", a.metrics.EventsProcessed),
		zap.Uint64("files_encrypted", a.metrics.FilesEncrypted),
		zap.Uint64("files_decrypted", a.metrics.FilesDecrypted),
		zap.Uint64("policy_evaluations", policyMetrics.EvaluationCount.Load()),
		zap.Uint64("key_cache_hits", keyStoreMetrics.CacheHits),
		zap.Int("active_guard_points", len(a.guardPointMgr.ListGuardPoints())))
}

// ReloadConfiguration reloads the configuration
func (a *Agent) ReloadConfiguration() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	
	a.logger.Info("Reloading configuration")
	
	// Load new configuration
	cfg, err := config.LoadConfig(a.config.Version) // Use same config file
	if err != nil {
		return errors.Wrap(err, "failed to reload configuration")
	}
	
	// Validate new configuration
	if err := config.ValidateConfig(cfg); err != nil {
		return errors.Wrap(err, "new configuration is invalid")
	}
	
	// Update policy engine
	if err := a.policyEngine.LoadConfiguration(cfg); err != nil {
		return errors.Wrap(err, "failed to update policy engine")
	}
	
	// TODO: Update guard points if needed
	// TODO: Update key store configuration if needed
	
	a.config = cfg
	a.metrics.LastConfigReload = time.Now()
	
	a.logger.Info("Configuration reloaded successfully")
	return nil
}

// GetStatus returns the current agent status
func (a *Agent) GetStatus() *Status {
	a.mu.RLock()
	defer a.mu.RUnlock()
	
	status := &Status{
		Running:         a.running,
		StartTime:       a.startTime,
		Uptime:          time.Since(a.startTime),
		Version:         "1.0.0", // TODO: Get from build
		ConfigVersion:   a.config.Version,
		GuardPoints:     len(a.guardPointMgr.ListGuardPoints()),
		ActivePolicies:  len(a.config.Policies),
		Metrics:         *a.metrics,
	}
	
	// Add FUSE daemon status if enabled
	if a.fuseDaemon != nil {
		fuseStatus := a.fuseDaemon.GetStatus()
		status.FUSEEnabled = true
		status.FUSEMounted = fuseStatus.Mounted
		status.FUSEMountPoint = fuseStatus.MountPoint
		status.FUSEMetrics = fuseStatus.Metrics
	}
	
	return status
}

// Status represents the agent status
type Status struct {
	Running         bool          `json:"running"`
	StartTime       time.Time     `json:"start_time"`
	Uptime          time.Duration `json:"uptime"`
	Version         string        `json:"version"`
	ConfigVersion   string        `json:"config_version"`
	GuardPoints     int           `json:"guard_points"`
	ActivePolicies  int           `json:"active_policies"`
	Metrics         AgentMetrics  `json:"metrics"`
	
	// FUSE daemon status
	FUSEEnabled     bool          `json:"fuse_enabled"`
	FUSEMounted     bool          `json:"fuse_mounted"`
	FUSEMountPoint  string        `json:"fuse_mount_point"`
	FUSEMetrics     fuse.Metrics  `json:"fuse_metrics"`
}