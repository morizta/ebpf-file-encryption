package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"go.uber.org/zap"
)

// Server handles API requests for the eBPF agent
type Server struct {
	configManager *config.ConfigManager
	router        *mux.Router
	logger        *zap.Logger
}

// NewServer creates a new API server
func NewServer(configManager *config.ConfigManager, logger *zap.Logger) *Server {
	s := &Server{
		configManager: configManager,
		router:        mux.NewRouter(),
		logger:        logger,
	}
	
	s.setupRoutes()
	return s
}

// setupRoutes configures API routes
func (s *Server) setupRoutes() {
	// Health check endpoint
	s.router.HandleFunc("/health", s.handleHealth).Methods("GET")
	
	// Configuration endpoints (for receiving pushed configs)
	api := s.router.PathPrefix("/api/v1").Subrouter()
	
	// Receive pushed configuration updates from central manager
	api.HandleFunc("/config/update", s.handleConfigUpdate).Methods("POST")
	
	// Status endpoints
	api.HandleFunc("/status", s.handleStatus).Methods("GET")
	api.HandleFunc("/metrics", s.handleMetrics).Methods("GET")
	
	// Configuration viewing (for debugging)
	api.HandleFunc("/config", s.handleGetConfig).Methods("GET")
	api.HandleFunc("/config/version", s.handleGetConfigVersion).Methods("GET")
}

// handleHealth returns agent health status
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	health := map[string]interface{}{
		"status":    "healthy",
		"timestamp": time.Now(),
		"version":   s.configManager.GetConfigVersion(),
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(health)
}

// handleConfigUpdate receives pushed configuration updates
func (s *Server) handleConfigUpdate(w http.ResponseWriter, r *http.Request) {
	// Parse the pushed configuration update
	var update config.ConfigUpdate
	if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
		s.logger.Error("Failed to decode configuration update", zap.Error(err))
		http.Error(w, "Invalid configuration format", http.StatusBadRequest)
		return
	}
	
	// Validate the update
	if update.Version == "" {
		http.Error(w, "Version is required", http.StatusBadRequest)
		return
	}
	
	if update.UpdateType == "" {
		update.UpdateType = "full" // Default to full update
	}
	
	// Process the configuration update
	if err := s.configManager.HandlePushedUpdate(&update); err != nil {
		s.logger.Error("Failed to handle pushed configuration",
			zap.String("version", update.Version),
			zap.Error(err))
		http.Error(w, "Failed to apply configuration", http.StatusInternalServerError)
		return
	}
	
	s.logger.Info("Successfully received pushed configuration",
		zap.String("version", update.Version),
		zap.String("type", update.UpdateType))
	
	// Respond with success
	response := map[string]interface{}{
		"status":  "success",
		"version": update.Version,
		"applied_at": time.Now(),
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// handleStatus returns detailed agent status
func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	currentConfig := s.configManager.GetCurrentConfig()
	
	status := config.AgentStatus{
		AgentID:         "agent-001", // TODO: Get from config
		Version:         "1.0.0",
		ConfigVersion:   s.configManager.GetConfigVersion(),
		Status:          "running",
		LastConfigUpdate: time.Now(), // TODO: Get actual last update time
		GuardPointCount: len(currentConfig.GuardPoints),
		PolicyCount:     len(currentConfig.Policies),
		EventsProcessed: 0, // TODO: Get from event processor metrics
		EncryptedFiles:  0, // TODO: Get from event processor metrics
		DecryptedFiles:  0, // TODO: Get from event processor metrics
		Timestamp:       time.Now(),
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// handleMetrics returns Prometheus-style metrics
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	// TODO: Implement proper Prometheus metrics
	metrics := `# HELP ebpf_agent_config_version Current configuration version
# TYPE ebpf_agent_config_version gauge
ebpf_agent_config_version{version="` + s.configManager.GetConfigVersion() + `"} 1

# HELP ebpf_agent_guard_points Number of configured guard points
# TYPE ebpf_agent_guard_points gauge
ebpf_agent_guard_points ` + fmt.Sprintf("%d", len(s.configManager.GetCurrentConfig().GuardPoints)) + `

# HELP ebpf_agent_policies Number of configured policies
# TYPE ebpf_agent_policies gauge
ebpf_agent_policies ` + fmt.Sprintf("%d", len(s.configManager.GetCurrentConfig().Policies)) + `
`
	
	w.Header().Set("Content-Type", "text/plain")
	w.Write([]byte(metrics))
}

// handleGetConfig returns current configuration (for debugging)
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	config := s.configManager.GetCurrentConfig()
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(config)
}

// handleGetConfigVersion returns current configuration version
func (s *Server) handleGetConfigVersion(w http.ResponseWriter, r *http.Request) {
	version := map[string]string{
		"version": s.configManager.GetConfigVersion(),
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(version)
}

// Start starts the API server
func (s *Server) Start(address string) error {
	s.logger.Info("Starting API server", zap.String("address", address))
	
	srv := &http.Server{
		Addr:         address,
		Handler:      s.router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	
	return srv.ListenAndServe()
}