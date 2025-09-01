package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/pkg/errors"
	"gopkg.in/yaml.v3"
	"golang.org/x/crypto/pbkdf2"
)

// LoadConfig loads configuration from file with optional encryption
func LoadConfig(configPath string) (*Config, error) {
	if configPath == "" {
		return nil, errors.New("config path is required")
	}
	
	// Check if file exists
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil, errors.Errorf("config file does not exist: %s", configPath)
	}
	
	// Read file content
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, errors.Wrapf(err, "failed to read config file %s", configPath)
	}
	
	// Check if config is encrypted (by magic header)
	if len(data) > 16 && string(data[:16]) == "ENCRYPTED_CONFIG" {
		// Decrypt config
		decrypted, err := decryptConfig(data[16:])
		if err != nil {
			return nil, errors.Wrap(err, "failed to decrypt config")
		}
		data = decrypted
	}
	
	// Parse YAML
	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, errors.Wrap(err, "failed to parse config YAML")
	}
	
	// Generate checksum for integrity verification
	hash := sha256.Sum256(data)
	config.Checksum = hex.EncodeToString(hash[:])
	config.LastModified = time.Now()
	
	return &config, nil
}

// SaveConfig saves configuration to file with optional encryption
func SaveConfig(config *Config, configPath string, encrypt bool) error {
	// Update metadata
	config.LastModified = time.Now()
	
	// Marshal to YAML
	data, err := yaml.Marshal(config)
	if err != nil {
		return errors.Wrap(err, "failed to marshal config to YAML")
	}
	
	// Calculate checksum
	hash := sha256.Sum256(data)
	config.Checksum = hex.EncodeToString(hash[:])
	
	// Re-marshal with updated checksum
	data, err = yaml.Marshal(config)
	if err != nil {
		return errors.Wrap(err, "failed to marshal config with checksum")
	}
	
	// Encrypt if requested
	if encrypt {
		encrypted, err := encryptConfig(data)
		if err != nil {
			return errors.Wrap(err, "failed to encrypt config")
		}
		
		// Add magic header
		data = append([]byte("ENCRYPTED_CONFIG"), encrypted...)
	}
	
	// Create backup of existing config
	if _, err := os.Stat(configPath); err == nil {
		backupPath := configPath + ".backup." + time.Now().Format("20060102_150405")
		if err := copyFile(configPath, backupPath); err != nil {
			return errors.Wrap(err, "failed to create config backup")
		}
	}
	
	// Write new config
	tmpPath := configPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return errors.Wrapf(err, "failed to write config to %s", tmpPath)
	}
	
	// Atomic move
	if err := os.Rename(tmpPath, configPath); err != nil {
		os.Remove(tmpPath) // Cleanup
		return errors.Wrap(err, "failed to move config file")
	}
	
	return nil
}

// ValidateConfig validates configuration structure and values
func ValidateConfig(config *Config) error {
	if config == nil {
		return errors.New("config is nil")
	}
	
	// Validate agent config
	if config.Agent.WorkerThreads <= 0 {
		return errors.New("agent.worker_threads must be positive")
	}
	if config.Agent.EventBufferSize <= 0 {
		return errors.New("agent.event_buffer_size must be positive")
	}
	
	// Validate guard points
	guardPointPaths := make(map[string]bool)
	for i, gp := range config.GuardPoints {
		if gp.ID == "" {
			return errors.Errorf("guard_points[%d].id is required", i)
		}
		if gp.Path == "" {
			return errors.Errorf("guard_points[%d].path is required", i)
		}
		if gp.PolicyID == "" {
			return errors.Errorf("guard_points[%d].policy_id is required", i)
		}
		
		// Check for duplicate paths
		if guardPointPaths[gp.Path] {
			return errors.Errorf("duplicate guard point path: %s", gp.Path)
		}
		guardPointPaths[gp.Path] = true
		
		// Validate path exists or can be created
		if !filepath.IsAbs(gp.Path) {
			return errors.Errorf("guard point path must be absolute: %s", gp.Path)
		}
	}
	
	// Validate policies
	policyIDs := make(map[string]bool)
	for i, policy := range config.Policies {
		if policy.ID == "" {
			return errors.Errorf("policies[%d].id is required", i)
		}
		if policy.Name == "" {
			return errors.Errorf("policies[%d].name is required", i)
		}
		
		// Check for duplicate IDs
		if policyIDs[policy.ID] {
			return errors.Errorf("duplicate policy ID: %s", policy.ID)
		}
		policyIDs[policy.ID] = true
		
		// Validate rules
		for j, rule := range policy.Rules {
			if rule.ResourceSetID == "" {
				return errors.Errorf("policies[%d].rules[%d].resource_set_id is required", i, j)
			}
			if len(rule.Actions) == 0 {
				return errors.Errorf("policies[%d].rules[%d].actions cannot be empty", i, j)
			}
		}
	}
	
	// Validate referenced sets exist
	userSetIDs := make(map[string]bool)
	for _, us := range config.UserSets {
		userSetIDs[us.ID] = true
	}
	
	processSetIDs := make(map[string]bool)
	for _, ps := range config.ProcessSets {
		processSetIDs[ps.ID] = true
	}
	
	resourceSetIDs := make(map[string]bool)
	for _, rs := range config.ResourceSets {
		resourceSetIDs[rs.ID] = true
	}
	
	// Check guard point policy references
	for _, gp := range config.GuardPoints {
		if !policyIDs[gp.PolicyID] {
			return errors.Errorf("guard point %s references non-existent policy %s", gp.ID, gp.PolicyID)
		}
	}
	
	// Check policy rule set references
	for _, policy := range config.Policies {
		for j, rule := range policy.Rules {
			if !resourceSetIDs[rule.ResourceSetID] {
				return errors.Errorf("policy %s rule %d references non-existent resource set %s", 
					policy.ID, j, rule.ResourceSetID)
			}
			
			if rule.UserSetID != "" && !userSetIDs[rule.UserSetID] {
				return errors.Errorf("policy %s rule %d references non-existent user set %s", 
					policy.ID, j, rule.UserSetID)
			}
			
			if rule.ProcessSetID != "" && !processSetIDs[rule.ProcessSetID] {
				return errors.Errorf("policy %s rule %d references non-existent process set %s", 
					policy.ID, j, rule.ProcessSetID)
			}
		}
	}
	
	return nil
}

// encryptConfig encrypts configuration data
func encryptConfig(data []byte) ([]byte, error) {
	// Get encryption key from environment or generate one
	key, err := getConfigEncryptionKey()
	if err != nil {
		return nil, err
	}
	
	// Create cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	
	// Generate nonce
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	
	// Encrypt
	ciphertext := gcm.Seal(nonce, nonce, data, nil)
	return ciphertext, nil
}

// decryptConfig decrypts configuration data
func decryptConfig(data []byte) ([]byte, error) {
	// Get decryption key
	key, err := getConfigEncryptionKey()
	if err != nil {
		return nil, err
	}
	
	// Create cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	
	// Extract nonce
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, errors.New("encrypted config too short")
	}
	
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	
	// Decrypt
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.Wrap(err, "failed to decrypt config")
	}
	
	return plaintext, nil
}

// getConfigEncryptionKey gets the config encryption key
func getConfigEncryptionKey() ([]byte, error) {
	// Try to get key from environment
	if keyHex := os.Getenv("EBPF_CONFIG_KEY"); keyHex != "" {
		key, err := hex.DecodeString(keyHex)
		if err != nil {
			return nil, errors.Wrap(err, "invalid config key in environment")
		}
		if len(key) != 32 {
			return nil, errors.New("config key must be 32 bytes")
		}
		return key, nil
	}
	
	// Derive key from passphrase (less secure, but better than plaintext)
	passphrase := os.Getenv("EBPF_CONFIG_PASSPHRASE")
	if passphrase == "" {
		passphrase = "default-config-passphrase" // TODO: Require explicit passphrase
	}
	
	salt := []byte("ebpf-config-salt")
	key := pbkdf2.Key([]byte(passphrase), salt, 100000, 32, sha256.New)
	
	return key, nil
}

// copyFile copies a file
func copyFile(src, dst string) error {
	sourceFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer sourceFile.Close()
	
	destFile, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer destFile.Close()
	
	_, err = io.Copy(destFile, sourceFile)
	return err
}