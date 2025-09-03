package config

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// ConfigManager handles configuration updates using push-primary/pull-backup model like Thales CTE
type ConfigManager struct {
	mu sync.RWMutex
	
	// Current configuration
	config *Config
	version string
	lastUpdated time.Time
	
	// Central Manager settings
	managerEndpoint string
	agentID         string
	apiKey          string
	
	// Update channels
	configUpdates chan *ConfigUpdate
	shutdown      chan struct{}
	
	// Polling settings
	pollInterval time.Duration
	pullTimeout  time.Duration
	
	// Logger
	logger *zap.Logger
}

// ConfigUpdate represents a configuration update
type ConfigUpdate struct {
	Version      string                 `json:"version"`
	Timestamp    time.Time             `json:"timestamp"`
	UpdateType   string                `json:"update_type"` // "full", "delta", "key_rotation"
	GuardPoints  []GuardPoint          `json:"guard_points,omitempty"`
	Policies     []Policy              `json:"policies,omitempty"`
	UserSets     []UserSet             `json:"user_sets,omitempty"`
	ProcessSets  []ProcessSet          `json:"process_sets,omitempty"`
	ResourceSets []ResourceSet         `json:"resource_sets,omitempty"`
	Keys         map[string]string     `json:"keys,omitempty"` // keyID -> encrypted key data
	Removed      *RemovedItems         `json:"removed,omitempty"`
}

// RemovedItems tracks what should be removed in delta updates
type RemovedItems struct {
	GuardPointNames  []string `json:"guard_point_names,omitempty"`
	PolicyNames      []string `json:"policy_names,omitempty"`
	UserSetNames     []string `json:"user_set_names,omitempty"`
	ProcessSetNames  []string `json:"process_set_names,omitempty"`
	ResourceSetNames []string `json:"resource_set_names,omitempty"`
	KeyIDs           []string `json:"key_ids,omitempty"`
}

// ManagerConfig configures the configuration manager
type ManagerConfig struct {
	ManagerEndpoint string        `yaml:"manager_endpoint"`
	AgentID         string        `yaml:"agent_id"`
	APIKey          string        `yaml:"api_key"`
	PollInterval    time.Duration `yaml:"poll_interval"`
	PullTimeout     time.Duration `yaml:"pull_timeout"`
}

// NewConfigManager creates a new configuration manager
func NewConfigManager(config *ManagerConfig, initialConfig *Config, logger *zap.Logger) *ConfigManager {
	return &ConfigManager{
		config:          initialConfig,
		version:         "0",
		lastUpdated:     time.Now(),
		managerEndpoint: config.ManagerEndpoint,
		agentID:         config.AgentID,
		apiKey:          config.APIKey,
		configUpdates:   make(chan *ConfigUpdate, 100),
		shutdown:        make(chan struct{}),
		pollInterval:    config.PollInterval,
		pullTimeout:     config.PullTimeout,
		logger:          logger,
	}
}

// Start begins the configuration management process
func (cm *ConfigManager) Start(ctx context.Context) error {
	cm.logger.Info("Starting configuration manager",
		zap.String("manager_endpoint", cm.managerEndpoint),
		zap.String("agent_id", cm.agentID),
		zap.Duration("poll_interval", cm.pollInterval))
	
	// Start background polling (backup mechanism)
	go cm.pollLoop(ctx)
	
	// Process configuration updates
	go cm.processUpdates(ctx)
	
	return nil
}

// Stop stops the configuration manager
func (cm *ConfigManager) Stop() {
	close(cm.shutdown)
}

// GetCurrentConfig returns the current configuration
func (cm *ConfigManager) GetCurrentConfig() *Config {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.config
}

// GetConfigVersion returns the current configuration version
func (cm *ConfigManager) GetConfigVersion() string {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	return cm.version
}

// HandlePushedUpdate handles configuration pushed from central manager
func (cm *ConfigManager) HandlePushedUpdate(update *ConfigUpdate) error {
	cm.logger.Info("Received pushed configuration update",
		zap.String("version", update.Version),
		zap.String("type", update.UpdateType))
	
	select {
	case cm.configUpdates <- update:
		return nil
	default:
		return errors.New("configuration update queue full")
	}
}

// pollLoop periodically checks for configuration updates (backup mechanism)
func (cm *ConfigManager) pollLoop(ctx context.Context) {
	ticker := time.NewTicker(cm.pollInterval)
	defer ticker.Stop()
	
	for {
		select {
		case <-ctx.Done():
			return
		case <-cm.shutdown:
			return
		case <-ticker.C:
			if err := cm.checkForUpdates(ctx); err != nil {
				cm.logger.Error("Failed to check for configuration updates",
					zap.Error(err))
			}
		}
	}
}

// checkForUpdates checks if newer configuration is available
func (cm *ConfigManager) checkForUpdates(ctx context.Context) error {
	// Check version with central manager
	req, err := http.NewRequestWithContext(ctx, "GET",
		fmt.Sprintf("%s/api/v1/agents/%s/config/version", cm.managerEndpoint, cm.agentID), nil)
	if err != nil {
		return err
	}
	
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", cm.apiKey))
	
	client := &http.Client{Timeout: cm.pullTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return errors.Wrap(err, "failed to check version")
	}
	defer resp.Body.Close()
	
	var versionResp struct {
		Version   string    `json:"version"`
		UpdatedAt time.Time `json:"updated_at"`
	}
	
	if err := json.NewDecoder(resp.Body).Decode(&versionResp); err != nil {
		return errors.Wrap(err, "failed to decode version response")
	}
	
	// If newer version available, pull it
	cm.mu.RLock()
	currentVersion := cm.version
	cm.mu.RUnlock()
	
	if versionResp.Version != currentVersion {
		cm.logger.Info("Newer configuration available, pulling update",
			zap.String("current_version", currentVersion),
			zap.String("new_version", versionResp.Version))
		
		return cm.pullFullConfiguration(ctx)
	}
	
	return nil
}

// pullFullConfiguration pulls complete configuration from central manager
func (cm *ConfigManager) pullFullConfiguration(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "GET",
		fmt.Sprintf("%s/api/v1/agents/%s/config/full", cm.managerEndpoint, cm.agentID), nil)
	if err != nil {
		return err
	}
	
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", cm.apiKey))
	
	client := &http.Client{Timeout: cm.pullTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return errors.Wrap(err, "failed to pull configuration")
	}
	defer resp.Body.Close()
	
	var update ConfigUpdate
	if err := json.NewDecoder(resp.Body).Decode(&update); err != nil {
		return errors.Wrap(err, "failed to decode configuration")
	}
	
	// Queue the pulled update for processing
	select {
	case cm.configUpdates <- &update:
		cm.logger.Info("Successfully pulled configuration update",
			zap.String("version", update.Version))
		return nil
	default:
		return errors.New("configuration update queue full")
	}
}

// processUpdates processes configuration updates from either push or pull
func (cm *ConfigManager) processUpdates(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-cm.shutdown:
			return
		case update := <-cm.configUpdates:
			if err := cm.applyUpdate(update); err != nil {
				cm.logger.Error("Failed to apply configuration update",
					zap.String("version", update.Version),
					zap.Error(err))
			}
		}
	}
}

// applyUpdate applies a configuration update
func (cm *ConfigManager) applyUpdate(update *ConfigUpdate) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	
	cm.logger.Info("Applying configuration update",
		zap.String("version", update.Version),
		zap.String("type", update.UpdateType))
	
	switch update.UpdateType {
	case "full":
		// Replace entire configuration
		newConfig := &Config{
			Version:      update.Version,
			GuardPoints:  update.GuardPoints,
			Policies:     update.Policies,
			UserSets:     update.UserSets,
			ProcessSets:  update.ProcessSets,
			ResourceSets: update.ResourceSets,
		}
		
		// Preserve local agent settings
		if cm.config != nil {
			newConfig.Agent = cm.config.Agent
			newConfig.Security = cm.config.Security
			newConfig.KeyManagement = cm.config.KeyManagement
		}
		
		cm.config = newConfig
		
	case "delta":
		// Apply incremental changes
		if err := cm.applyDeltaUpdate(update); err != nil {
			return errors.Wrap(err, "failed to apply delta update")
		}
		
	case "key_rotation":
		// Update keys only
		if err := cm.updateKeys(update.Keys); err != nil {
			return errors.Wrap(err, "failed to update keys")
		}
		
	default:
		return fmt.Errorf("unknown update type: %s", update.UpdateType)
	}
	
	cm.version = update.Version
	cm.lastUpdated = update.Timestamp
	
	cm.logger.Info("Configuration update applied successfully",
		zap.String("new_version", update.Version))
	
	return nil
}

// applyDeltaUpdate applies incremental configuration changes
func (cm *ConfigManager) applyDeltaUpdate(update *ConfigUpdate) error {
	// Add/update guard points
	for _, gp := range update.GuardPoints {
		cm.upsertGuardPoint(gp)
	}
	
	// Add/update policies
	for _, policy := range update.Policies {
		cm.upsertPolicy(policy)
	}
	
	// Add/update sets
	for _, us := range update.UserSets {
		cm.upsertUserSet(us)
	}
	for _, ps := range update.ProcessSets {
		cm.upsertProcessSet(ps)
	}
	for _, rs := range update.ResourceSets {
		cm.upsertResourceSet(rs)
	}
	
	// Remove items if specified
	if update.Removed != nil {
		cm.removeItems(update.Removed)
	}
	
	return nil
}

// Helper methods for delta updates
func (cm *ConfigManager) upsertGuardPoint(gp GuardPoint) {
	for i, existing := range cm.config.GuardPoints {
		if existing.Name == gp.Name {
			cm.config.GuardPoints[i] = gp
			return
		}
	}
	cm.config.GuardPoints = append(cm.config.GuardPoints, gp)
}

func (cm *ConfigManager) upsertPolicy(policy Policy) {
	for i, existing := range cm.config.Policies {
		if existing.Name == policy.Name {
			cm.config.Policies[i] = policy
			return
		}
	}
	cm.config.Policies = append(cm.config.Policies, policy)
}

func (cm *ConfigManager) upsertUserSet(us UserSet) {
	for i, existing := range cm.config.UserSets {
		if existing.Name == us.Name {
			cm.config.UserSets[i] = us
			return
		}
	}
	cm.config.UserSets = append(cm.config.UserSets, us)
}

func (cm *ConfigManager) upsertProcessSet(ps ProcessSet) {
	for i, existing := range cm.config.ProcessSets {
		if existing.Name == ps.Name {
			cm.config.ProcessSets[i] = ps
			return
		}
	}
	cm.config.ProcessSets = append(cm.config.ProcessSets, ps)
}

func (cm *ConfigManager) upsertResourceSet(rs ResourceSet) {
	for i, existing := range cm.config.ResourceSets {
		if existing.Name == rs.Name {
			cm.config.ResourceSets[i] = rs
			return
		}
	}
	cm.config.ResourceSets = append(cm.config.ResourceSets, rs)
}

// removeItems removes specified items from configuration
func (cm *ConfigManager) removeItems(removed *RemovedItems) {
	// Remove guard points
	for _, name := range removed.GuardPointNames {
		cm.removeGuardPoint(name)
	}
	
	// Remove policies
	for _, name := range removed.PolicyNames {
		cm.removePolicy(name)
	}
	
	// Remove sets
	for _, name := range removed.UserSetNames {
		cm.removeUserSet(name)
	}
	for _, name := range removed.ProcessSetNames {
		cm.removeProcessSet(name)
	}
	for _, name := range removed.ResourceSetNames {
		cm.removeResourceSet(name)
	}
}

func (cm *ConfigManager) removeGuardPoint(name string) {
	for i, gp := range cm.config.GuardPoints {
		if gp.Name == name {
			cm.config.GuardPoints = append(cm.config.GuardPoints[:i], cm.config.GuardPoints[i+1:]...)
			break
		}
	}
}

func (cm *ConfigManager) removePolicy(name string) {
	for i, policy := range cm.config.Policies {
		if policy.Name == name {
			cm.config.Policies = append(cm.config.Policies[:i], cm.config.Policies[i+1:]...)
			break
		}
	}
}

func (cm *ConfigManager) removeUserSet(name string) {
	for i, us := range cm.config.UserSets {
		if us.Name == name {
			cm.config.UserSets = append(cm.config.UserSets[:i], cm.config.UserSets[i+1:]...)
			break
		}
	}
}

func (cm *ConfigManager) removeProcessSet(name string) {
	for i, ps := range cm.config.ProcessSets {
		if ps.Name == name {
			cm.config.ProcessSets = append(cm.config.ProcessSets[:i], cm.config.ProcessSets[i+1:]...)
			break
		}
	}
}

func (cm *ConfigManager) removeResourceSet(name string) {
	for i, rs := range cm.config.ResourceSets {
		if rs.Name == name {
			cm.config.ResourceSets = append(cm.config.ResourceSets[:i], cm.config.ResourceSets[i+1:]...)
			break
		}
	}
}

// updateKeys updates encryption keys
func (cm *ConfigManager) updateKeys(keys map[string]string) error {
	// TODO: Update keys in keystore
	// This would coordinate with the crypto.KeyStore to update keys
	cm.logger.Info("Updated encryption keys",
		zap.Int("key_count", len(keys)))
	return nil
}

// RegisterWithManager registers this agent with the central manager
func (cm *ConfigManager) RegisterWithManager(ctx context.Context, registrationToken string) error {
	regData := struct {
		AgentID     string `json:"agent_id"`
		Token       string `json:"token"`
		Hostname    string `json:"hostname"`
		IPAddress   string `json:"ip_address"`
		Platform    string `json:"platform"`
		Version     string `json:"version"`
	}{
		AgentID:   cm.agentID,
		Token:     registrationToken,
		Hostname:  getHostname(),
		IPAddress: getLocalIP(),
		Platform:  "linux",
		Version:   "1.0.0",
	}
	
	reqBody, err := json.Marshal(regData)
	if err != nil {
		return errors.Wrap(err, "failed to marshal registration data")
	}
	
	req, err := http.NewRequestWithContext(ctx, "POST",
		fmt.Sprintf("%s/api/v1/agents/register", cm.managerEndpoint),
		bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	
	req.Header.Set("Content-Type", "application/json")
	
	client := &http.Client{Timeout: cm.pullTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return errors.Wrap(err, "failed to register with manager")
	}
	defer resp.Body.Close()
	
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registration failed with status %d", resp.StatusCode)
	}
	
	var regResp struct {
		AgentID string `json:"agent_id"`
		APIKey  string `json:"api_key"`
		Status  string `json:"status"`
	}
	
	if err := json.NewDecoder(resp.Body).Decode(&regResp); err != nil {
		return errors.Wrap(err, "failed to decode registration response")
	}
	
	cm.apiKey = regResp.APIKey
	
	cm.logger.Info("Successfully registered with manager",
		zap.String("agent_id", regResp.AgentID),
		zap.String("status", regResp.Status))
	
	return nil
}

// ReportStatus reports agent status to central manager
func (cm *ConfigManager) ReportStatus(ctx context.Context, status *AgentStatus) error {
	statusData, err := json.Marshal(status)
	if err != nil {
		return errors.Wrap(err, "failed to marshal status data")
	}
	
	req, err := http.NewRequestWithContext(ctx, "POST",
		fmt.Sprintf("%s/api/v1/agents/%s/status", cm.managerEndpoint, cm.agentID),
		bytes.NewReader(statusData))
	if err != nil {
		return err
	}
	
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", cm.apiKey))
	req.Header.Set("Content-Type", "application/json")
	
	client := &http.Client{Timeout: cm.pullTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return errors.Wrap(err, "failed to report status")
	}
	defer resp.Body.Close()
	
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status report failed with status %d", resp.StatusCode)
	}
	
	return nil
}

// AgentStatus represents agent status information
type AgentStatus struct {
	AgentID         string                 `json:"agent_id"`
	Version         string                 `json:"version"`
	ConfigVersion   string                 `json:"config_version"`
	Status          string                 `json:"status"`
	LastConfigUpdate time.Time             `json:"last_config_update"`
	GuardPointCount int                    `json:"guard_point_count"`
	PolicyCount     int                    `json:"policy_count"`
	EventsProcessed uint64                 `json:"events_processed"`
	EncryptedFiles  uint64                 `json:"encrypted_files"`
	DecryptedFiles  uint64                 `json:"decrypted_files"`
	Errors          []string               `json:"errors,omitempty"`
	Metrics         map[string]interface{} `json:"metrics,omitempty"`
	Timestamp       time.Time              `json:"timestamp"`
}

// Helper functions
func getHostname() string {
	hostname, _ := os.Hostname()
	return hostname
}

func getLocalIP() string {
	// TODO: Implement getting local IP address
	return "127.0.0.1"
}