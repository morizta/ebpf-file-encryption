package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"github.com/morizta/ebpf-file-encryption/pkg/crypto"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var (
	outputDir string
	keyCount  int
	keySize   int
)

func main() {
	var rootCmd = &cobra.Command{
		Use:   "ebpf-keygen",
		Short: "eBPF File Encryption Key Generator",
		Long:  "Generate encryption keys and configuration for eBPF file encryption",
	}

	// Generate keys command
	var generateKeysCmd = &cobra.Command{
		Use:   "generate-keys",
		Short: "Generate encryption keys",
		RunE:  generateKeys,
	}

	generateKeysCmd.Flags().StringVarP(&outputDir, "output", "o", "config/keys", "Output directory for keys")
	generateKeysCmd.Flags().IntVarP(&keyCount, "count", "c", 5, "Number of keys to generate")
	generateKeysCmd.Flags().IntVarP(&keySize, "size", "s", 32, "Key size in bytes")

	// Generate config command
	var generateConfigCmd = &cobra.Command{
		Use:   "generate-config",
		Short: "Generate sample configuration",
		RunE:  generateConfig,
	}

	generateConfigCmd.Flags().StringVarP(&outputDir, "output", "o", "config/generated_config.yaml", "Output file for configuration")

	rootCmd.AddCommand(generateKeysCmd)
	rootCmd.AddCommand(generateConfigCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func generateKeys(cmd *cobra.Command, args []string) error {
	fmt.Printf("🔑 Generating %d encryption keys (%d bytes each)...\n", keyCount, keySize)
	
	// Create output directory
	if err := os.MkdirAll(outputDir, 0700); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}
	
	keys := make([]GeneratedKey, keyCount)
	
	for i := 0; i < keyCount; i++ {
		// Generate random key
		keyData := make([]byte, keySize)
		if _, err := rand.Read(keyData); err != nil {
			return fmt.Errorf("failed to generate key %d: %w", i+1, err)
		}
		
		keyID := fmt.Sprintf("key_%03d", i+1)
		keyHex := hex.EncodeToString(keyData)
		
		// Save individual key file
		keyFile := filepath.Join(outputDir, fmt.Sprintf("%s.key", keyID))
		if err := os.WriteFile(keyFile, []byte(keyHex), 0600); err != nil {
			return fmt.Errorf("failed to write key file %s: %w", keyFile, err)
		}
		
		keys[i] = GeneratedKey{
			ID:   keyID,
			Data: keyHex,
			Size: keySize,
			File: keyFile,
		}
		
		fmt.Printf("   ✅ Generated key: %s\n", keyID)
	}
	
	// Generate master key index
	keyIndex := KeyIndex{
		Version: "1.0",
		Keys:    keys,
	}
	
	indexFile := filepath.Join(outputDir, "key_index.yaml")
	indexData, err := yaml.Marshal(keyIndex)
	if err != nil {
		return fmt.Errorf("failed to marshal key index: %w", err)
	}
	
	if err := os.WriteFile(indexFile, indexData, 0600); err != nil {
		return fmt.Errorf("failed to write key index: %w", err)
	}
	
	fmt.Printf("\n📋 Key index saved: %s\n", indexFile)
	fmt.Printf("🔒 Keys saved in: %s\n", outputDir)
	fmt.Printf("⚠️  Secure these files - they contain encryption keys!\n")
	
	return nil
}

func generateConfig(cmd *cobra.Command, args []string) error {
	fmt.Println("⚙️ Generating sample configuration...")
	
	// Create sample configuration based on Thales CTE patterns
	cfg := &config.Config{
		Version: "1.0",
		Agent: config.AgentConfig{
			ListenAddress: "127.0.0.1:8080",
			LogLevel:      "info",
			LogFormat:     "json",
			EnablePProf:   false,
		},
		Security: config.SecurityConfig{
			TLS: config.TLSConfig{
				Enabled:  false,
				CertFile: "/etc/ebpf-agent/tls/cert.pem",
				KeyFile:  "/etc/ebpf-agent/tls/key.pem",
			},
			EnableAudit: true,
		},
		KeyManagement: config.KeyConfig{
			Provider: "local",
			Settings: map[string]interface{}{
				"key_file": "/etc/ebpf-agent/keys/master.key",
			},
		},
		GuardPoints: []config.GuardPoint{
			{
				Name:        "sensitive_data_gp",
				Path:        "/data/sensitive",
				PolicyName:  "sensitive_data_policy",
				State:       "enabled",
				Description: "Guard point for sensitive data directory",
			},
			{
				Name:        "database_gp",
				Path:        "/var/lib/mysql",
				PolicyName:  "database_policy",
				State:       "enabled",
				Description: "Guard point for database files",
			},
		},
		Policies: []config.Policy{
			{
				Name:               "sensitive_data_policy",
				Type:               "standard",
				Action:             config.ActionFileRead,
				Effect:             config.EffectPermit,
				EncryptionRequired: true,
				KeyID:              "sensitive_data_key",
				UserSets:           []string{"data_admins", "developers"},
				ProcessSets:        []string{"trusted_apps"},
				ResourceSets:       []string{"sensitive_files"},
				Description:        "Policy for sensitive data access with encryption",
			},
			{
				Name:               "database_policy",
				Type:               "ldt",
				Action:             config.ActionFileWrite,
				Effect:             config.EffectPermit,
				EncryptionRequired: true,
				KeyID:              "database_key",
				UserSets:           []string{"db_admins"},
				ProcessSets:        []string{"mysql_processes"},
				ResourceSets:       []string{"database_files"},
				Description:        "Live Data Transformation policy for database files",
			},
		},
		UserSets: []config.UserSet{
			{
				Name:        "data_admins",
				Users:       []string{"admin", "dataadmin"},
				Description: "Data administrators with full access",
			},
			{
				Name:        "developers",
				Users:       []string{"dev1", "dev2", "developer"},
				Description: "Development team with read access",
			},
			{
				Name:        "db_admins",
				Users:       []string{"mysql", "dbadmin"},
				Description: "Database administrators",
			},
		},
		ProcessSets: []config.ProcessSet{
			{
				Name:        "trusted_apps",
				Processes:   []string{"/usr/bin/cat", "/usr/bin/less", "/opt/myapp/bin/reader"},
				Signatures:  []string{},
				Description: "Trusted applications for data access",
			},
			{
				Name:        "mysql_processes",
				Processes:   []string{"/usr/sbin/mysqld", "/usr/bin/mysql"},
				Signatures:  []string{},
				Description: "MySQL database processes",
			},
		},
		ResourceSets: []config.ResourceSet{
			{
				Name:        "sensitive_files",
				Patterns:    []string{"*.sensitive", "*.confidential", "secrets/*"},
				Description: "Sensitive file patterns requiring encryption",
			},
			{
				Name:        "database_files",
				Patterns:    []string{"*.ibd", "*.frm", "ibdata*", "ib_logfile*"},
				Description: "MySQL database file patterns",
			},
		},
	}
	
	// Create output directory if needed
	if outputDir != "config/generated_config.yaml" {
		if err := os.MkdirAll(filepath.Dir(outputDir), 0755); err != nil {
			return fmt.Errorf("failed to create output directory: %w", err)
		}
	}
	
	// Write configuration
	configData, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to marshal configuration: %w", err)
	}
	
	if err := os.WriteFile(outputDir, configData, 0644); err != nil {
		return fmt.Errorf("failed to write configuration: %w", err)
	}
	
	fmt.Printf("✅ Sample configuration generated: %s\n", outputDir)
	fmt.Println("\n📋 Configuration includes:")
	fmt.Printf("   - %d Guard Points\n", len(cfg.GuardPoints))
	fmt.Printf("   - %d Policies\n", len(cfg.Policies))
	fmt.Printf("   - %d User Sets\n", len(cfg.UserSets))
	fmt.Printf("   - %d Process Sets\n", len(cfg.ProcessSets))
	fmt.Printf("   - %d Resource Sets\n", len(cfg.ResourceSets))
	
	return nil
}

// Data structures for key generation
type GeneratedKey struct {
	ID   string `yaml:"id"`
	Data string `yaml:"data"`
	Size int    `yaml:"size"`
	File string `yaml:"file"`
}

type KeyIndex struct {
	Version string         `yaml:"version"`
	Keys    []GeneratedKey `yaml:"keys"`
}