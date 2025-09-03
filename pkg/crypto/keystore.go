package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"golang.org/x/crypto/pbkdf2"
)

// KeyStore manages encryption keys similar to Thales CipherTrust Manager
type KeyStore struct {
	mu sync.RWMutex
	
	// Master Key Encryption Key (KEK) - encrypts Data Encryption Keys (DEKs)
	kek []byte
	
	// Key cache with LRU eviction
	cache *lru.Cache[string, *CachedKey]
	
	// Key provider interface (KMS, Vault, etc.)
	provider KeyProvider
	
	// Configuration
	config *KeyStoreConfig
	
	// Logger
	logger *zap.Logger
	
	// Metrics
	metrics *KeyStoreMetrics
}

// KeyStoreConfig configures the key store
type KeyStoreConfig struct {
	// Cache settings
	CacheSize       int           `yaml:"cache_size"`
	CacheTTL        time.Duration `yaml:"cache_ttl"`
	
	// Security settings
	EnableKeyRotation   bool          `yaml:"enable_key_rotation"`
	RotationInterval    time.Duration `yaml:"rotation_interval"`
	KeyDerivationIters  int           `yaml:"key_derivation_iters"`
	
	// Provider settings
	ProviderType    string        `yaml:"provider_type"` // "kms", "vault", "local"
	ProviderConfig  interface{}   `yaml:"provider_config"`
}

// CachedKey represents a key in the cache
type CachedKey struct {
	KeyID       string
	DEK         []byte    // Data Encryption Key (encrypted)
	PlainDEK    []byte    // Decrypted DEK (in secure memory)
	Version     uint32
	Algorithm   string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	LastUsed    time.Time
	RefCount    int32
	Metadata    map[string]string
}

// KeyProvider interface for different key sources
type KeyProvider interface {
	// GetKey retrieves a key from the provider
	GetKey(ctx context.Context, keyID string) (*Key, error)
	
	// CreateKey creates a new key
	CreateKey(ctx context.Context, req *CreateKeyRequest) (*Key, error)
	
	// RotateKey rotates an existing key
	RotateKey(ctx context.Context, keyID string) (*Key, error)
	
	// DeleteKey marks a key for deletion
	DeleteKey(ctx context.Context, keyID string) error
	
	// ListKeys lists available keys
	ListKeys(ctx context.Context, filter *KeyFilter) ([]*KeyMetadata, error)
}

// Key represents an encryption key
type Key struct {
	ID          string
	Version     uint32
	Algorithm   string
	Key         []byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Metadata    map[string]string
}

// CreateKeyRequest for creating new keys
type CreateKeyRequest struct {
	Name        string
	Algorithm   string
	KeySize     int
	Expiration  time.Duration
	Metadata    map[string]string
}

// KeyFilter for listing keys
type KeyFilter struct {
	NamePrefix  string
	Algorithm   string
	CreatedAfter time.Time
	Active      bool
}

// KeyMetadata contains key information without the actual key material
type KeyMetadata struct {
	ID          string
	Name        string
	Version     uint32
	Algorithm   string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Active      bool
}

// KeyStoreMetrics tracks key store performance
type KeyStoreMetrics struct {
	CacheHits       uint64
	CacheMisses     uint64
	KeyRotations    uint64
	EncryptOps      uint64
	DecryptOps      uint64
	Errors          uint64
}

// NewKeyStore creates a new key store
func NewKeyStore(config *KeyStoreConfig, logger *zap.Logger) (*KeyStore, error) {
	// Initialize cache
	cache, err := lru.New[string, *CachedKey](config.CacheSize)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create LRU cache")
	}
	
	// Create key provider based on type
	provider, err := createKeyProvider(config.ProviderType, config.ProviderConfig)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create key provider")
	}
	
	// Generate or load KEK (Key Encryption Key)
	kek, err := generateOrLoadKEK(config)
	if err != nil {
		return nil, errors.Wrap(err, "failed to initialize KEK")
	}
	
	ks := &KeyStore{
		kek:      kek,
		cache:    cache,
		provider: provider,
		config:   config,
		logger:   logger,
		metrics:  &KeyStoreMetrics{},
	}
	
	// Start key rotation if enabled
	if config.EnableKeyRotation {
		go ks.keyRotationLoop()
	}
	
	// Start cache cleanup
	go ks.cacheCleanupLoop()
	
	return ks, nil
}

// GetKey retrieves a key for encryption/decryption
func (ks *KeyStore) GetKey(ctx context.Context, keyID string) ([]byte, error) {
	ks.mu.RLock()
	
	// Check cache first
	if cached, ok := ks.cache.Get(keyID); ok {
		if time.Now().Before(cached.ExpiresAt) {
			cached.LastUsed = time.Now()
			ks.metrics.CacheHits++
			ks.mu.RUnlock()
			return cached.PlainDEK, nil
		}
		// Key expired, remove from cache
		ks.cache.Remove(keyID)
	}
	ks.mu.RUnlock()
	
	// Cache miss - fetch from provider
	ks.metrics.CacheMisses++
	
	key, err := ks.provider.GetKey(ctx, keyID)
	if err != nil {
		ks.metrics.Errors++
		return nil, errors.Wrapf(err, "failed to get key %s from provider", keyID)
	}
	
	// Decrypt DEK using KEK
	plainDEK, err := ks.decryptDEK(key.Key)
	if err != nil {
		ks.metrics.Errors++
		return nil, errors.Wrap(err, "failed to decrypt DEK")
	}
	
	// Cache the key
	ks.mu.Lock()
	defer ks.mu.Unlock()
	
	cached := &CachedKey{
		KeyID:      key.ID,
		DEK:        key.Key,
		PlainDEK:   plainDEK,
		Version:    key.Version,
		Algorithm:  key.Algorithm,
		CreatedAt:  key.CreatedAt,
		ExpiresAt:  key.ExpiresAt,
		LastUsed:   time.Now(),
		Metadata:   key.Metadata,
	}
	
	ks.cache.Add(keyID, cached)
	
	return plainDEK, nil
}

// CreateKey creates a new encryption key
func (ks *KeyStore) CreateKey(ctx context.Context, name string, algorithm string) (string, error) {
	req := &CreateKeyRequest{
		Name:      name,
		Algorithm: algorithm,
		KeySize:   32, // 256-bit keys
		Metadata: map[string]string{
			"created_by": "ebpf-agent",
			"purpose":    "file_encryption",
		},
	}
	
	key, err := ks.provider.CreateKey(ctx, req)
	if err != nil {
		ks.metrics.Errors++
		return "", errors.Wrap(err, "failed to create key")
	}
	
	ks.logger.Info("Created new encryption key",
		zap.String("key_id", key.ID),
		zap.String("algorithm", algorithm))
	
	return key.ID, nil
}

// RotateKey rotates an existing key (creates new version)
func (ks *KeyStore) RotateKey(ctx context.Context, keyID string) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	
	// Remove old version from cache
	ks.cache.Remove(keyID)
	
	// Rotate in provider
	_, err := ks.provider.RotateKey(ctx, keyID)
	if err != nil {
		ks.metrics.Errors++
		return errors.Wrapf(err, "failed to rotate key %s", keyID)
	}
	
	ks.metrics.KeyRotations++
	ks.logger.Info("Rotated encryption key", zap.String("key_id", keyID))
	
	return nil
}

// Encrypt encrypts data using the specified key
func (ks *KeyStore) Encrypt(ctx context.Context, keyID string, plaintext []byte) ([]byte, error) {
	key, err := ks.GetKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	
	// Generate random nonce
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, errors.Wrap(err, "failed to generate nonce")
	}
	
	// Create cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}
	
	// Encrypt data
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	
	ks.metrics.EncryptOps++
	return ciphertext, nil
}

// Decrypt decrypts data using the specified key
func (ks *KeyStore) Decrypt(ctx context.Context, keyID string, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < 12 {
		return nil, errors.New("ciphertext too short")
	}
	
	key, err := ks.GetKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	
	// Extract nonce
	nonce := ciphertext[:12]
	ciphertext = ciphertext[12:]
	
	// Create cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cipher")
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create GCM")
	}
	
	// Decrypt data
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		ks.metrics.Errors++
		return nil, errors.Wrap(err, "failed to decrypt")
	}
	
	ks.metrics.DecryptOps++
	return plaintext, nil
}

// encryptDEK encrypts a Data Encryption Key using the KEK
func (ks *KeyStore) encryptDEK(dek []byte) ([]byte, error) {
	block, err := aes.NewCipher(ks.kek)
	if err != nil {
		return nil, err
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	
	return gcm.Seal(nonce, nonce, dek, nil), nil
}

// decryptDEK decrypts a Data Encryption Key using the KEK
func (ks *KeyStore) decryptDEK(encryptedDEK []byte) ([]byte, error) {
	block, err := aes.NewCipher(ks.kek)
	if err != nil {
		return nil, err
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	
	nonceSize := gcm.NonceSize()
	if len(encryptedDEK) < nonceSize {
		return nil, errors.New("encrypted DEK too short")
	}
	
	nonce, ciphertext := encryptedDEK[:nonceSize], encryptedDEK[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// keyRotationLoop handles automatic key rotation
func (ks *KeyStore) keyRotationLoop() {
	ticker := time.NewTicker(ks.config.RotationInterval)
	defer ticker.Stop()
	
	for range ticker.C {
		ks.logger.Info("Starting key rotation cycle")
		
		// Get list of keys to rotate
		keys, err := ks.provider.ListKeys(context.Background(), &KeyFilter{
			Active: true,
			CreatedAfter: time.Now().Add(-ks.config.RotationInterval),
		})
		if err != nil {
			ks.logger.Error("Failed to list keys for rotation", zap.Error(err))
			continue
		}
		
		// Rotate eligible keys
		for _, key := range keys {
			if err := ks.RotateKey(context.Background(), key.ID); err != nil {
				ks.logger.Error("Failed to rotate key",
					zap.String("key_id", key.ID),
					zap.Error(err))
			}
		}
	}
}

// cacheCleanupLoop removes expired keys from cache
func (ks *KeyStore) cacheCleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	
	for range ticker.C {
		ks.mu.Lock()
		now := time.Now()
		
		// Get all cached keys
		keys := ks.cache.Keys()
		for _, keyID := range keys {
			if cached, ok := ks.cache.Get(keyID); ok {
				// Remove expired keys
				if now.After(cached.ExpiresAt) {
					ks.cache.Remove(keyID)
					// Securely wipe the key from memory
					secureWipe(cached.PlainDEK)
				}
			}
		}
		ks.mu.Unlock()
	}
}

// generateOrLoadKEK generates or loads the Key Encryption Key
func generateOrLoadKEK(config *KeyStoreConfig) ([]byte, error) {
	// Try multiple secure sources in order of preference
	
	// 1. Environment variable (for container deployments)
	if envPassphrase := os.Getenv("EBPF_KEK_PASSPHRASE"); envPassphrase != "" {
		salt := []byte("ebpf-file-encryption-salt")
		kek := pbkdf2.Key([]byte(envPassphrase), salt, config.KeyDerivationIters, 32, sha256.New)
		return kek, nil
	}
	
	// 2. File-based passphrase (for secure file systems)
	if passphraseFile := os.Getenv("EBPF_KEK_FILE"); passphraseFile != "" {
		data, err := os.ReadFile(passphraseFile)
		if err == nil {
			// Remove trailing newline if present
			passphrase := data
			if len(passphrase) > 0 && passphrase[len(passphrase)-1] == '\n' {
				passphrase = passphrase[:len(passphrase)-1]
			}
			salt := []byte("ebpf-file-encryption-salt")
			kek := pbkdf2.Key(passphrase, salt, config.KeyDerivationIters, 32, sha256.New)
			secureWipe(data) // Clear file data from memory
			return kek, nil
		}
	}
	
	// 3. HSM or KMS (when available)
	if config.ProviderType != "local" {
		// This would integrate with external key management systems
		// For now, return an error to force secure configuration
		return nil, fmt.Errorf("external key provider '%s' not yet implemented - use EBPF_KEK_PASSPHRASE or EBPF_KEK_FILE", config.ProviderType)
	}
	
	// 4. Fallback for development only
	if os.Getenv("EBPF_DEV_MODE") == "true" {
		fmt.Fprintf(os.Stderr, "⚠️  WARNING: Using development KEK - NOT FOR PRODUCTION\n")
		passphrase := []byte("development-kek-passphrase-not-secure")
		salt := []byte("ebpf-file-encryption-salt")
		kek := pbkdf2.Key(passphrase, salt, config.KeyDerivationIters, 32, sha256.New)
		return kek, nil
	}
	
	return nil, fmt.Errorf("no secure KEK source configured - set EBPF_KEK_PASSPHRASE, EBPF_KEK_FILE, or EBPF_DEV_MODE=true")
}

// secureWipe overwrites sensitive data in memory
func secureWipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}

// createKeyProvider creates a key provider based on type
func createKeyProvider(providerType string, config interface{}) (KeyProvider, error) {
	switch providerType {
	case "vault":
		return NewVaultProvider(config)
	case "kms":
		return NewKMSProvider(config)
	case "local":
		return NewLocalProvider(config)
	default:
		return nil, fmt.Errorf("unknown provider type: %s", providerType)
	}
}

// GetMetrics returns current metrics
func (ks *KeyStore) GetMetrics() KeyStoreMetrics {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return *ks.metrics
}

// Close cleanly shuts down the key store
func (ks *KeyStore) Close() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	
	// Clear cache and wipe keys
	keys := ks.cache.Keys()
	for _, keyID := range keys {
		if cached, ok := ks.cache.Get(keyID); ok {
			secureWipe(cached.PlainDEK)
			secureWipe(cached.DEK)
		}
	}
	ks.cache.Purge()
	
	// Wipe KEK
	secureWipe(ks.kek)
	
	ks.logger.Info("Key store closed")
	return nil
}

// Provider implementations (placeholder implementations for now)

// NewVaultProvider creates a HashiCorp Vault key provider
func NewVaultProvider(config interface{}) (KeyProvider, error) {
	// TODO: Implement Vault provider
	return nil, fmt.Errorf("Vault provider not yet implemented")
}

// NewKMSProvider creates a cloud KMS key provider 
func NewKMSProvider(config interface{}) (KeyProvider, error) {
	// TODO: Implement KMS provider
	return nil, fmt.Errorf("KMS provider not yet implemented")
}

// NewLocalProvider creates a local file-based key provider
func NewLocalProvider(config interface{}) (KeyProvider, error) {
	// TODO: Implement local file provider
	return nil, fmt.Errorf("Local file provider not yet implemented")
}