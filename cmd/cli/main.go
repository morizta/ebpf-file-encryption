package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

var (
	configPath string
	outputFormat string
)

func main() {
	var rootCmd = &cobra.Command{
		Use:   "ebpf-cli",
		Short: "eBPF File Encryption CLI Tool",
		Long:  "Command line interface for managing eBPF file encryption guard points, policies, and sets",
	}

	rootCmd.PersistentFlags().StringVarP(&configPath, "config", "c", "/etc/ebpf-agent/config.yaml", "Path to configuration file")
	rootCmd.PersistentFlags().StringVarP(&outputFormat, "output", "o", "yaml", "Output format (yaml|json)")

	// Guard point commands
	var guardpointCmd = &cobra.Command{
		Use:   "guardpoint",
		Short: "Manage guard points",
	}

	guardpointCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all guard points",
		RunE:  listGuardPoints,
	})

	guardpointCmd.AddCommand(&cobra.Command{
		Use:   "create <path> <policy>",
		Short: "Create a new guard point",
		Args:  cobra.ExactArgs(2),
		RunE:  createGuardPoint,
	})

	guardpointCmd.AddCommand(&cobra.Command{
		Use:   "delete <path>",
		Short: "Delete a guard point",
		Args:  cobra.ExactArgs(1),
		RunE:  deleteGuardPoint,
	})

	// Policy commands
	var policyCmd = &cobra.Command{
		Use:   "policy",
		Short: "Manage policies",
	}

	policyCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all policies",
		RunE:  listPolicies,
	})

	policyCmd.AddCommand(&cobra.Command{
		Use:   "show <name>",
		Short: "Show policy details",
		Args:  cobra.ExactArgs(1),
		RunE:  showPolicy,
	})

	// User set commands
	var usersetCmd = &cobra.Command{
		Use:   "userset",
		Short: "Manage user sets",
	}

	usersetCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all user sets",
		RunE:  listUserSets,
	})

	usersetCmd.AddCommand(&cobra.Command{
		Use:   "create <name> <users>",
		Short: "Create a new user set",
		Args:  cobra.MinimumNArgs(2),
		RunE:  createUserSet,
	})

	// Process set commands
	var processsetCmd = &cobra.Command{
		Use:   "processset",
		Short: "Manage process sets",
	}

	processsetCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all process sets",
		RunE:  listProcessSets,
	})

	// Resource set commands
	var resourcesetCmd = &cobra.Command{
		Use:   "resourceset",
		Short: "Manage resource sets",
	}

	resourcesetCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all resource sets",
		RunE:  listResourceSets,
	})

	// Status command
	var statusCmd = &cobra.Command{
		Use:   "status",
		Short: "Show agent status",
		RunE:  showStatus,
	}

	rootCmd.AddCommand(guardpointCmd)
	rootCmd.AddCommand(policyCmd)
	rootCmd.AddCommand(usersetCmd)
	rootCmd.AddCommand(processsetCmd)
	rootCmd.AddCommand(resourcesetCmd)
	rootCmd.AddCommand(statusCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

// Load configuration
func loadConfig() (*config.Config, error) {
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load config: %w", err)
	}
	return cfg, nil
}

// Output helper
func outputResult(data interface{}) error {
	switch outputFormat {
	case "json":
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(data)
	case "yaml":
		encoder := yaml.NewEncoder(os.Stdout)
		defer encoder.Close()
		return encoder.Encode(data)
	default:
		return fmt.Errorf("unsupported output format: %s", outputFormat)
	}
}

// Guard point commands
func listGuardPoints(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	fmt.Printf("Guard Points (%d total):\n\n", len(cfg.GuardPoints))
	
	for _, gp := range cfg.GuardPoints {
		fmt.Printf("📁 %s\n", gp.Path)
		fmt.Printf("   Policy: %s\n", gp.PolicyName)
		fmt.Printf("   State: %s\n", gp.State)
		if gp.Description != "" {
			fmt.Printf("   Description: %s\n", gp.Description)
		}
		fmt.Println()
	}
	
	return nil
}

func createGuardPoint(cmd *cobra.Command, args []string) error {
	path := args[0]
	policyName := args[1]
	
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	// Check if guard point already exists
	for _, gp := range cfg.GuardPoints {
		if gp.Path == path {
			return fmt.Errorf("guard point already exists at path: %s", path)
		}
	}
	
	// Check if policy exists
	policyExists := false
	for _, policy := range cfg.Policies {
		if policy.Name == policyName {
			policyExists = true
			break
		}
	}
	
	if !policyExists {
		return fmt.Errorf("policy '%s' does not exist", policyName)
	}
	
	// Add new guard point
	newGP := config.GuardPoint{
		Name:        fmt.Sprintf("gp_%s", filepath.Base(path)),
		Path:        path,
		PolicyName:  policyName,
		State:       "enabled",
		Description: fmt.Sprintf("Guard point for %s", path),
	}
	
	cfg.GuardPoints = append(cfg.GuardPoints, newGP)
	
	// Save configuration
	if err := config.SaveConfig(cfg, configPath); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	
	fmt.Printf("✅ Guard point created successfully:\n")
	fmt.Printf("   Path: %s\n", path)
	fmt.Printf("   Policy: %s\n", policyName)
	
	return nil
}

func deleteGuardPoint(cmd *cobra.Command, args []string) error {
	path := args[0]
	
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	// Find and remove guard point
	found := false
	for i, gp := range cfg.GuardPoints {
		if gp.Path == path {
			cfg.GuardPoints = append(cfg.GuardPoints[:i], cfg.GuardPoints[i+1:]...)
			found = true
			break
		}
	}
	
	if !found {
		return fmt.Errorf("guard point not found at path: %s", path)
	}
	
	// Save configuration
	if err := config.SaveConfig(cfg, configPath); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	
	fmt.Printf("✅ Guard point deleted: %s\n", path)
	return nil
}

// Policy commands
func listPolicies(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	fmt.Printf("Policies (%d total):\n\n", len(cfg.Policies))
	
	for _, policy := range cfg.Policies {
		fmt.Printf("📋 %s\n", policy.Name)
		fmt.Printf("   Type: %s\n", policy.Type)
		fmt.Printf("   Action: %s\n", policy.Action)
		fmt.Printf("   Encryption: %t\n", policy.EncryptionRequired)
		if policy.Description != "" {
			fmt.Printf("   Description: %s\n", policy.Description)
		}
		fmt.Println()
	}
	
	return nil
}

func showPolicy(cmd *cobra.Command, args []string) error {
	policyName := args[0]
	
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	for _, policy := range cfg.Policies {
		if policy.Name == policyName {
			return outputResult(policy)
		}
	}
	
	return fmt.Errorf("policy not found: %s", policyName)
}

// User set commands
func listUserSets(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	fmt.Printf("User Sets (%d total):\n\n", len(cfg.UserSets))
	
	for _, us := range cfg.UserSets {
		fmt.Printf("👥 %s\n", us.Name)
		fmt.Printf("   Users: %v\n", us.Users)
		if us.Description != "" {
			fmt.Printf("   Description: %s\n", us.Description)
		}
		fmt.Println()
	}
	
	return nil
}

func createUserSet(cmd *cobra.Command, args []string) error {
	name := args[0]
	users := args[1:]
	
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	// Check if user set already exists
	for _, us := range cfg.UserSets {
		if us.Name == name {
			return fmt.Errorf("user set already exists: %s", name)
		}
	}
	
	// Add new user set
	newUS := config.UserSet{
		Name:        name,
		Users:       users,
		Description: fmt.Sprintf("User set containing: %v", users),
	}
	
	cfg.UserSets = append(cfg.UserSets, newUS)
	
	// Save configuration
	if err := config.SaveConfig(cfg, configPath); err != nil {
		return fmt.Errorf("failed to save config: %w", err)
	}
	
	fmt.Printf("✅ User set created: %s with users %v\n", name, users)
	return nil
}

// Process set commands
func listProcessSets(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	fmt.Printf("Process Sets (%d total):\n\n", len(cfg.ProcessSets))
	
	for _, ps := range cfg.ProcessSets {
		fmt.Printf("⚙️ %s\n", ps.Name)
		fmt.Printf("   Processes: %v\n", ps.Processes)
		if ps.Description != "" {
			fmt.Printf("   Description: %s\n", ps.Description)
		}
		fmt.Println()
	}
	
	return nil
}

// Resource set commands
func listResourceSets(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	
	fmt.Printf("Resource Sets (%d total):\n\n", len(cfg.ResourceSets))
	
	for _, rs := range cfg.ResourceSets {
		fmt.Printf("📄 %s\n", rs.Name)
		fmt.Printf("   Patterns: %v\n", rs.Patterns)
		if rs.Description != "" {
			fmt.Printf("   Description: %s\n", rs.Description)
		}
		fmt.Println()
	}
	
	return nil
}

// Status command
func showStatus(cmd *cobra.Command, args []string) error {
	// TODO: Connect to agent API to get real status
	fmt.Println("🚀 eBPF File Encryption Agent Status")
	fmt.Println()
	fmt.Println("Agent: Unknown (implement API connection)")
	fmt.Println("Version: Unknown")
	fmt.Println("Guard Points: Unknown")
	fmt.Println("Active Policies: Unknown")
	fmt.Println()
	fmt.Println("Note: Connect to agent API at http://localhost:8080/health for real status")
	
	return nil
}