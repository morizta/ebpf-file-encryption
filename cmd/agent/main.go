package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/morizta/ebpf-file-encryption/internal/agent"
	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var (
	cfgFile    string
	logLevel   string
	version    = "dev"
	buildTime  = "unknown"
	gitCommit  = "unknown"
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "ebpf-agent",
	Short: "eBPF Transparent File Encryption Agent",
	Long: `A high-performance transparent file encryption agent using eBPF technology.
	
This agent provides Thales CTE-like functionality with:
- Transparent file encryption/decryption
- Policy-based access control
- Guard point management
- Performance monitoring
- Audit logging`,
	RunE: runAgent,
}

func init() {
	cobra.OnInitialize(initConfig)
	
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", 
		"config file (default is /etc/ebpf-agent/config.yaml)")
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", 
		"log level (debug, info, warn, error)")
	
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(validateCmd)
	rootCmd.AddCommand(statusCmd)
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print version information",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("eBPF File Encryption Agent\n")
		fmt.Printf("Version: %s\n", version)
		fmt.Printf("Build Time: %s\n", buildTime)
		fmt.Printf("Git Commit: %s\n", gitCommit)
	},
}

var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate configuration file",
	RunE: func(cmd *cobra.Command, args []string) error {
		logger := createLogger("info")
		defer logger.Sync()
		
		cfg, err := config.LoadConfig(viper.ConfigFileUsed())
		if err != nil {
			return fmt.Errorf("configuration validation failed: %w", err)
		}
		
		if err := config.ValidateConfig(cfg); err != nil {
			return fmt.Errorf("configuration is invalid: %w", err)
		}
		
		logger.Info("Configuration is valid",
			zap.String("config_file", viper.ConfigFileUsed()),
			zap.Int("policies", len(cfg.Policies)),
			zap.Int("guard_points", len(cfg.GuardPoints)))
		
		return nil
	},
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show agent status",
	RunE: func(cmd *cobra.Command, args []string) error {
		// TODO: Connect to running agent and get status
		fmt.Println("Agent status: Not implemented yet")
		return nil
	},
}

func runAgent(cmd *cobra.Command, args []string) error {
	// Create logger
	logger := createLogger(logLevel)
	defer logger.Sync()
	
	logger.Info("Starting eBPF File Encryption Agent",
		zap.String("version", version),
		zap.String("build_time", buildTime),
		zap.String("git_commit", gitCommit))
	
	// Load configuration
	cfg, err := config.LoadConfig(viper.ConfigFileUsed())
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	
	// Validate configuration
	if err := config.ValidateConfig(cfg); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	
	logger.Info("Configuration loaded",
		zap.String("config_file", viper.ConfigFileUsed()),
		zap.Int("policies", len(cfg.Policies)),
		zap.Int("guard_points", len(cfg.GuardPoints)),
		zap.Int("user_sets", len(cfg.UserSets)),
		zap.Int("process_sets", len(cfg.ProcessSets)),
		zap.Int("resource_sets", len(cfg.ResourceSets)))
	
	// Create and start agent
	agentInstance, err := agent.New(cfg, logger)
	if err != nil {
		return fmt.Errorf("failed to create agent: %w", err)
	}
	
	// Setup graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	
	// Start agent
	if err := agentInstance.Start(ctx); err != nil {
		return fmt.Errorf("failed to start agent: %w", err)
	}
	
	logger.Info("Agent started successfully")
	
	// Wait for shutdown signal
	<-sigChan
	logger.Info("Received shutdown signal, gracefully stopping...")
	
	// Stop agent with timeout
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer stopCancel()
	
	if err := agentInstance.Stop(stopCtx); err != nil {
		logger.Error("Error during agent shutdown", zap.Error(err))
		return err
	}
	
	logger.Info("Agent stopped successfully")
	return nil
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		viper.AddConfigPath("/etc/ebpf-agent/")
		viper.AddConfigPath("$HOME/.ebpf-agent")
		viper.AddConfigPath(".")
		viper.SetConfigName("config")
		viper.SetConfigType("yaml")
	}
	
	viper.AutomaticEnv()
	
	if err := viper.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); ok {
			// Config file not found, use defaults
			setupDefaults()
		} else {
			fmt.Fprintf(os.Stderr, "Error reading config file: %v\n", err)
			os.Exit(1)
		}
	}
}

func setupDefaults() {
	viper.SetDefault("agent.name", "ebpf-agent")
	viper.SetDefault("agent.log_level", "info")
	viper.SetDefault("agent.worker_threads", 64)
	viper.SetDefault("agent.event_buffer_size", 10000)
	viper.SetDefault("agent.heartbeat_interval", "30s")
	
	viper.SetDefault("security.enable_audit", true)
	viper.SetDefault("security.audit_path", "/var/log/ebpf-agent/audit.log")
	
	viper.SetDefault("key_management.provider", "local")
	viper.SetDefault("key_management.cache_enabled", true)
	viper.SetDefault("key_management.cache_size", 1000)
	viper.SetDefault("key_management.cache_ttl", "1h")
	viper.SetDefault("key_management.key_rotation", false)
}

func createLogger(level string) *zap.Logger {
	var zapLevel zapcore.Level
	switch level {
	case "debug":
		zapLevel = zapcore.DebugLevel
	case "info":
		zapLevel = zapcore.InfoLevel
	case "warn":
		zapLevel = zapcore.WarnLevel
	case "error":
		zapLevel = zapcore.ErrorLevel
	default:
		zapLevel = zapcore.InfoLevel
	}
	
	config := zap.Config{
		Level:       zap.NewAtomicLevelAt(zapLevel),
		Development: false,
		Sampling: &zap.SamplingConfig{
			Initial:    100,
			Thereafter: 100,
		},
		Encoding:         "json",
		EncoderConfig:    zap.NewProductionEncoderConfig(),
		OutputPaths:      []string{"stdout"},
		ErrorOutputPaths: []string{"stderr"},
	}
	
	config.EncoderConfig.TimeKey = "timestamp"
	config.EncoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder
	
	logger, _ := config.Build()
	return logger
}