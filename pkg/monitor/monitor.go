package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.uber.org/zap"
)

// Monitor provides health checks and metrics for the agent
type Monitor struct {
	config *Config
	logger *zap.Logger
	
	// HTTP servers
	metricsServer *http.Server
	healthServer  *http.Server
	
	// Prometheus metrics
	registry *prometheus.Registry
	metrics  *Metrics
	
	// Health status
	healthy bool
	ready   bool
}

// Config configures the monitor
type Config struct {
	MetricsPort     int           `yaml:"metrics_port"`
	HealthPort      int           `yaml:"health_port"`
	EnablePprof     bool          `yaml:"enable_pprof"`
	CollectInterval time.Duration `yaml:"collect_interval"`
}

// Metrics holds Prometheus metrics
type Metrics struct {
	// File operation metrics
	FileOperationsTotal   *prometheus.CounterVec
	FileOperationDuration *prometheus.HistogramVec
	FilesEncrypted        prometheus.Counter
	FilesDecrypted        prometheus.Counter
	
	// Policy metrics
	PolicyEvaluationsTotal *prometheus.CounterVec
	PolicyCacheHits        prometheus.Counter
	PolicyCacheMisses      prometheus.Counter
	
	// Key management metrics
	KeyOperationsTotal   *prometheus.CounterVec
	KeyCacheHits         prometheus.Counter
	KeyCacheMisses       prometheus.Counter
	KeyRotations         prometheus.Counter
	
	// Guard point metrics
	ActiveGuardPoints    prometheus.Gauge
	GuardPointOperations *prometheus.CounterVec
	
	// Worker pool metrics
	WorkerPoolTasks      *prometheus.CounterVec
	WorkerPoolLatency    prometheus.Histogram
	ActiveWorkers        prometheus.Gauge
	QueueDepth          prometheus.Gauge
	
	// System metrics
	ProcessCPUUsage     prometheus.Gauge
	ProcessMemoryUsage  prometheus.Gauge
	ProcessUptime       prometheus.Gauge
}

// HealthStatus represents the health status
type HealthStatus struct {
	Status     string            `json:"status"`
	Timestamp  time.Time         `json:"timestamp"`
	Version    string            `json:"version"`
	Uptime     time.Duration     `json:"uptime"`
	Components map[string]string `json:"components"`
}

// NewMonitor creates a new monitor
func NewMonitor(config *Config, logger *zap.Logger) (*Monitor, error) {
	// Create Prometheus registry
	registry := prometheus.NewRegistry()
	
	// Create metrics
	metrics := &Metrics{
		FileOperationsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ebpf_file_operations_total",
				Help: "Total number of file operations",
			},
			[]string{"operation", "decision"},
		),
		FileOperationDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name: "ebpf_file_operation_duration_seconds",
				Help: "Duration of file operations",
				Buckets: prometheus.ExponentialBuckets(0.001, 2, 10),
			},
			[]string{"operation"},
		),
		FilesEncrypted: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "ebpf_files_encrypted_total",
				Help: "Total number of files encrypted",
			},
		),
		FilesDecrypted: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "ebpf_files_decrypted_total",
				Help: "Total number of files decrypted",
			},
		),
		PolicyEvaluationsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ebpf_policy_evaluations_total",
				Help: "Total number of policy evaluations",
			},
			[]string{"policy_id", "decision"},
		),
		PolicyCacheHits: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "ebpf_policy_cache_hits_total",
				Help: "Total number of policy cache hits",
			},
		),
		PolicyCacheMisses: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "ebpf_policy_cache_misses_total",
				Help: "Total number of policy cache misses",
			},
		),
		KeyOperationsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ebpf_key_operations_total",
				Help: "Total number of key operations",
			},
			[]string{"operation", "provider"},
		),
		KeyCacheHits: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "ebpf_key_cache_hits_total",
				Help: "Total number of key cache hits",
			},
		),
		KeyCacheMisses: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "ebpf_key_cache_misses_total",
				Help: "Total number of key cache misses",
			},
		),
		KeyRotations: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "ebpf_key_rotations_total",
				Help: "Total number of key rotations",
			},
		),
		ActiveGuardPoints: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ebpf_active_guard_points",
				Help: "Number of active guard points",
			},
		),
		GuardPointOperations: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ebpf_guard_point_operations_total",
				Help: "Total number of guard point operations",
			},
			[]string{"guard_point", "operation"},
		),
		WorkerPoolTasks: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "ebpf_worker_pool_tasks_total",
				Help: "Total number of worker pool tasks",
			},
			[]string{"type", "status"},
		),
		WorkerPoolLatency: prometheus.NewHistogram(
			prometheus.HistogramOpts{
				Name: "ebpf_worker_pool_latency_seconds",
				Help: "Worker pool task latency",
				Buckets: prometheus.ExponentialBuckets(0.0001, 2, 15),
			},
		),
		ActiveWorkers: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ebpf_active_workers",
				Help: "Number of active workers",
			},
		),
		QueueDepth: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ebpf_queue_depth",
				Help: "Current queue depth",
			},
		),
		ProcessCPUUsage: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ebpf_process_cpu_usage",
				Help: "Process CPU usage percentage",
			},
		),
		ProcessMemoryUsage: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ebpf_process_memory_usage_bytes",
				Help: "Process memory usage in bytes",
			},
		),
		ProcessUptime: prometheus.NewGauge(
			prometheus.GaugeOpts{
				Name: "ebpf_process_uptime_seconds",
				Help: "Process uptime in seconds",
			},
		),
	}
	
	// Register metrics
	registry.MustRegister(
		metrics.FileOperationsTotal,
		metrics.FileOperationDuration,
		metrics.FilesEncrypted,
		metrics.FilesDecrypted,
		metrics.PolicyEvaluationsTotal,
		metrics.PolicyCacheHits,
		metrics.PolicyCacheMisses,
		metrics.KeyOperationsTotal,
		metrics.KeyCacheHits,
		metrics.KeyCacheMisses,
		metrics.KeyRotations,
		metrics.ActiveGuardPoints,
		metrics.GuardPointOperations,
		metrics.WorkerPoolTasks,
		metrics.WorkerPoolLatency,
		metrics.ActiveWorkers,
		metrics.QueueDepth,
		metrics.ProcessCPUUsage,
		metrics.ProcessMemoryUsage,
		metrics.ProcessUptime,
	)
	
	return &Monitor{
		config:   config,
		logger:   logger,
		registry: registry,
		metrics:  metrics,
		healthy:  true,
		ready:    false,
	}, nil
}

// Start starts the monitoring services
func (m *Monitor) Start(ctx context.Context) error {
	// Create metrics server
	metricsRouter := mux.NewRouter()
	metricsRouter.Handle("/metrics", promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{}))
	
	m.metricsServer = &http.Server{
		Addr:    fmt.Sprintf(":%d", m.config.MetricsPort),
		Handler: metricsRouter,
	}
	
	// Create health server
	healthRouter := mux.NewRouter()
	healthRouter.HandleFunc("/health", m.healthHandler).Methods("GET")
	healthRouter.HandleFunc("/ready", m.readyHandler).Methods("GET")
	healthRouter.HandleFunc("/status", m.statusHandler).Methods("GET")
	
	m.healthServer = &http.Server{
		Addr:    fmt.Sprintf(":%d", m.config.HealthPort),
		Handler: healthRouter,
	}
	
	// Start servers
	go func() {
		m.logger.Info("Starting metrics server", zap.Int("port", m.config.MetricsPort))
		if err := m.metricsServer.ListenAndServe(); err != http.ErrServerClosed {
			m.logger.Error("Metrics server error", zap.Error(err))
		}
	}()
	
	go func() {
		m.logger.Info("Starting health server", zap.Int("port", m.config.HealthPort))
		if err := m.healthServer.ListenAndServe(); err != http.ErrServerClosed {
			m.logger.Error("Health server error", zap.Error(err))
		}
	}()
	
	// Start metrics collection
	go m.collectMetrics(ctx)
	
	m.ready = true
	m.logger.Info("Monitor started successfully")
	
	return nil
}

// Stop stops the monitoring services
func (m *Monitor) Stop() error {
	m.logger.Info("Stopping monitor")
	
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	
	// Stop servers
	if m.metricsServer != nil {
		m.metricsServer.Shutdown(ctx)
	}
	
	if m.healthServer != nil {
		m.healthServer.Shutdown(ctx)
	}
	
	m.ready = false
	m.logger.Info("Monitor stopped")
	
	return nil
}

// healthHandler handles health check requests
func (m *Monitor) healthHandler(w http.ResponseWriter, r *http.Request) {
	status := &HealthStatus{
		Status:    "healthy",
		Timestamp: time.Now(),
		Version:   "1.0.0", // TODO: Get from build
		Components: map[string]string{
			"policy_engine":   "healthy",
			"key_store":      "healthy",
			"guard_points":   "healthy",
			"worker_pool":    "healthy",
			"ebpf_program":   "healthy",
		},
	}
	
	if !m.healthy {
		status.Status = "unhealthy"
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// readyHandler handles readiness check requests
func (m *Monitor) readyHandler(w http.ResponseWriter, r *http.Request) {
	if !m.ready {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("Not ready"))
		return
	}
	
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("Ready"))
}

// statusHandler provides detailed status information
func (m *Monitor) statusHandler(w http.ResponseWriter, r *http.Request) {
	status := map[string]interface{}{
		"healthy": m.healthy,
		"ready":   m.ready,
		"timestamp": time.Now(),
		"metrics": map[string]interface{}{
			// TODO: Collect actual metrics from components
		},
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// collectMetrics periodically collects system metrics
func (m *Monitor) collectMetrics(ctx context.Context) {
	ticker := time.NewTicker(m.config.CollectInterval)
	defer ticker.Stop()
	
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.updateSystemMetrics()
		}
	}
}

// updateSystemMetrics updates system-level metrics
func (m *Monitor) updateSystemMetrics() {
	// TODO: Implement actual system metrics collection
	// This would collect CPU, memory, and other system metrics
	
	// Placeholder implementation
	m.metrics.ProcessCPUUsage.Set(25.0)        // 25% CPU
	m.metrics.ProcessMemoryUsage.Set(50000000) // 50MB memory
	m.metrics.ProcessUptime.Set(time.Since(time.Now().Add(-1*time.Hour)).Seconds())
}

// SetHealthy sets the health status
func (m *Monitor) SetHealthy(healthy bool) {
	m.healthy = healthy
}

// SetReady sets the readiness status
func (m *Monitor) SetReady(ready bool) {
	m.ready = ready
}

// GetMetrics returns the Prometheus metrics
func (m *Monitor) GetMetrics() *Metrics {
	return m.metrics
}