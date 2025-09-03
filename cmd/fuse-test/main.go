package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/morizta/ebpf-file-encryption/pkg/audit"
	"github.com/morizta/ebpf-file-encryption/pkg/crypto"
	"github.com/morizta/ebpf-file-encryption/pkg/fuse"
	"github.com/morizta/ebpf-file-encryption/pkg/policy"
	"go.uber.org/zap"
)

func main() {
	fmt.Println("🚀 FUSE Transparent Encryption Test")
	
	// Create logger
	logger, err := zap.NewDevelopment()
	if err != nil {
		log.Fatal("Failed to create logger:", err)
	}
	defer logger.Sync()
	
	// Create test directories
	testDir := "/tmp/ebpf-crypto-test"
	mountPoint := filepath.Join(testDir, "encrypted")
	backingDir := filepath.Join(testDir, "backing")
	
	if err := os.MkdirAll(mountPoint, 0755); err != nil {
		logger.Fatal("Failed to create mount point", zap.Error(err))
	}
	
	if err := os.MkdirAll(backingDir, 0755); err != nil {
		logger.Fatal("Failed to create backing directory", zap.Error(err))
	}
	
	logger.Info("Test directories created",
		zap.String("mount_point", mountPoint),
		zap.String("backing_dir", backingDir))
	
	// Create mock components
	
	// 1. Policy Engine
	policyConfig := &policy.EngineConfig{
		CacheSize:         1000,
		CacheTTL:          time.Hour,
		EvaluationTimeout: 5 * time.Second,
		EnableAudit:       true,
		LearnMode:         false,
	}
	
	policyEngine, err := policy.NewEngine(policyConfig, logger.Named("policy"))
	if err != nil {
		logger.Fatal("Failed to create policy engine", zap.Error(err))
	}
	
	// 2. Key Store
	keyStoreConfig := &crypto.KeyStoreConfig{
		CacheSize:         1000,
		CacheTTL:          time.Hour,
		EnableKeyRotation: false,
		ProviderType:      "local",
	}
	
	keyStore, err := crypto.NewKeyStore(keyStoreConfig, logger.Named("keystore"))
	if err != nil {
		logger.Fatal("Failed to create key store", zap.Error(err))
	}
	
	// 3. Audit Logger
	auditConfig := &audit.Config{
		LogPath:     filepath.Join(testDir, "audit.log"),
		MaxFileSize: 10 * 1024 * 1024, // 10MB
		MaxFiles:    3,
		Compress:    false,
	}
	
	auditLogger, err := audit.NewLogger(auditConfig, logger.Named("audit"))
	if err != nil {
		logger.Fatal("Failed to create audit logger", zap.Error(err))
	}
	
	// 4. FUSE Daemon
	fuseConfig := &fuse.Config{
		MountPoint:   mountPoint,
		BackingDir:   backingDir,
		AllowOther:   false, // Don't require root for testing
		AllowRoot:    false,
		DefaultPerms: true,
		DirectIO:     false,
		Debug:        true,
		LogLevel:     "debug",
	}
	
	fuseDaemon := fuse.NewDaemon(
		fuseConfig,
		policyEngine,
		keyStore,
		auditLogger,
		logger.Named("fuse"),
	)
	
	// Start FUSE daemon
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	
	logger.Info("Starting FUSE daemon...")
	if err := fuseDaemon.Start(ctx); err != nil {
		logger.Fatal("Failed to start FUSE daemon", zap.Error(err))
	}
	
	logger.Info("✅ FUSE daemon started successfully!")
	logger.Info("🔧 Test the encryption by:",
		zap.String("mount_point", mountPoint),
		zap.String("example", fmt.Sprintf("echo 'test data' > %s/test.txt", mountPoint)))
	
	// Wait for interrupt signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	
	<-sigCh
	logger.Info("Received shutdown signal")
	
	// Stop FUSE daemon
	if err := fuseDaemon.Stop(); err != nil {
		logger.Error("Error stopping FUSE daemon", zap.Error(err))
	}
	
	// Cleanup
	auditLogger.Close()
	keyStore.Close()
	
	logger.Info("🏁 FUSE test completed")
}