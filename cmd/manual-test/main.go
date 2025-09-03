package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
)

func main() {
	fmt.Println("🧪 Manual Transparent Encryption Test")
	fmt.Println("====================================")
	
	// Test directories
	testDir := "/tmp/manual-crypto-test"
	mountPoint := filepath.Join(testDir, "encrypted")
	backingDir := filepath.Join(testDir, "backing")
	
	// Create test structure
	fmt.Printf("📁 Creating test directories...\n")
	
	if err := os.MkdirAll(mountPoint, 0755); err != nil {
		log.Fatal("Failed to create mount point:", err)
	}
	
	if err := os.MkdirAll(backingDir, 0755); err != nil {
		log.Fatal("Failed to create backing directory:", err)
	}
	
	// Create guard point directories
	guardPoints := []string{"admin", "shared", "testuser1"}
	for _, gp := range guardPoints {
		mountPath := filepath.Join(mountPoint, gp)
		backingPath := filepath.Join(backingDir, gp)
		
		if err := os.MkdirAll(mountPath, 0755); err != nil {
			log.Printf("Warning: Failed to create %s: %v", mountPath, err)
		}
		
		if err := os.MkdirAll(backingPath, 0755); err != nil {
			log.Printf("Warning: Failed to create %s: %v", backingPath, err)
		}
	}
	
	fmt.Printf("✅ Test structure created:\n")
	fmt.Printf("   Mount point: %s\n", mountPoint)
	fmt.Printf("   Backing dir: %s\n", backingDir)
	
	// Test file operations (simulated FUSE behavior)
	fmt.Printf("\n🔧 Testing file operations...\n")
	
	// Test 1: Admin file
	adminFile := filepath.Join(mountPoint, "admin", "secret.txt")
	fmt.Printf("📝 Creating admin file: %s\n", adminFile)
	
	if err := os.WriteFile(adminFile, []byte("Top Secret Admin Data"), 0644); err != nil {
		log.Printf("Error writing admin file: %v", err)
	} else {
		fmt.Printf("✅ Admin file created successfully\n")
	}
	
	// Test 2: Shared file
	sharedFile := filepath.Join(mountPoint, "shared", "document.txt")
	fmt.Printf("📝 Creating shared file: %s\n", sharedFile)
	
	if err := os.WriteFile(sharedFile, []byte("Shared team document"), 0644); err != nil {
		log.Printf("Error writing shared file: %v", err)
	} else {
		fmt.Printf("✅ Shared file created successfully\n")
	}
	
	// Test 3: User file
	userFile := filepath.Join(mountPoint, "testuser1", "private.txt")
	fmt.Printf("📝 Creating user file: %s\n", userFile)
	
	if err := os.WriteFile(userFile, []byte("Private user data"), 0644); err != nil {
		log.Printf("Error writing user file: %v", err)
	} else {
		fmt.Printf("✅ User file created successfully\n")
	}
	
	// Simulate reading files
	fmt.Printf("\n📖 Reading files back...\n")
	
	files := []string{adminFile, sharedFile, userFile}
	for _, file := range files {
		if data, err := os.ReadFile(file); err != nil {
			fmt.Printf("❌ Error reading %s: %v\n", file, err)
		} else {
			fmt.Printf("✅ %s: %s\n", filepath.Base(file), string(data))
		}
	}
	
	// Show directory structure
	fmt.Printf("\n📋 Directory structure:\n")
	
	err := filepath.Walk(testDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		
		rel, _ := filepath.Rel(testDir, path)
		indent := ""
		depth := len(filepath.SplitList(filepath.Dir(rel))) - 1
		if depth > 0 {
			for i := 0; i < depth; i++ {
				indent += "  "
			}
		}
		
		if info.IsDir() {
			fmt.Printf("%s📁 %s/\n", indent, info.Name())
		} else {
			fmt.Printf("%s📄 %s (%d bytes)\n", indent, info.Name(), info.Size())
		}
		
		return nil
	})
	
	if err != nil {
		log.Printf("Error walking directory: %v", err)
	}
	
	// Test encryption simulation
	fmt.Printf("\n🔐 Simulating encryption process...\n")
	
	for _, file := range files {
		// Read original data
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		
		// Simulate encryption header
		header := []byte("ENCR") // Magic number
		encrypted := append(header, data...) // In real implementation, this would be AES-256-GCM
		
		// Create backing file
		backingFile := filepath.Join(backingDir, filepath.Base(filepath.Dir(file)), filepath.Base(file))
		
		if err := os.WriteFile(backingFile, encrypted, 0644); err != nil {
			fmt.Printf("❌ Error creating backing file %s: %v\n", backingFile, err)
		} else {
			fmt.Printf("✅ Encrypted %s -> %s\n", filepath.Base(file), backingFile)
		}
	}
	
	// Verify encryption
	fmt.Printf("\n🔍 Verifying encryption...\n")
	
	backingFiles := []string{
		filepath.Join(backingDir, "admin", "secret.txt"),
		filepath.Join(backingDir, "shared", "document.txt"),
		filepath.Join(backingDir, "testuser1", "private.txt"),
	}
	
	for _, backingFile := range backingFiles {
		data, err := os.ReadFile(backingFile)
		if err != nil {
			fmt.Printf("❌ Error reading backing file %s: %v\n", backingFile, err)
			continue
		}
		
		// Check for encryption header
		if len(data) >= 4 && string(data[0:4]) == "ENCR" {
			fmt.Printf("✅ %s has encryption header\n", filepath.Base(backingFile))
			fmt.Printf("   Raw data: %x...\n", data[0:16])
		} else {
			fmt.Printf("❌ %s missing encryption header\n", filepath.Base(backingFile))
		}
	}
	
	// User access simulation
	fmt.Printf("\n👥 Simulating user access control...\n")
	
	users := map[string][]string{
		"ntoi":      {"admin", "shared", "testuser1"}, // Admin access all
		"testuser1": {"shared", "testuser1"},           // Own + shared
		"testuser2": {"shared"},                        // Shared only
	}
	
	for user, allowedPaths := range users {
		fmt.Printf("🧑 User: %s\n", user)
		
		for _, guardPoint := range guardPoints {
			allowed := false
			for _, allowedPath := range allowedPaths {
				if guardPoint == allowedPath {
					allowed = true
					break
				}
			}
			
			if allowed {
				fmt.Printf("   ✅ %s: ALLOW\n", guardPoint)
			} else {
				fmt.Printf("   ❌ %s: DENY\n", guardPoint)
			}
		}
		fmt.Println()
	}
	
	// Cleanup option
	fmt.Printf("🧹 Test completed!\n")
	fmt.Printf("   Test directory: %s\n", testDir)
	fmt.Printf("   To clean up: rm -rf %s\n", testDir)
	
	fmt.Printf("\n🎯 Next Steps for Full Testing:\n")
	fmt.Printf("1. Build the full system: make all\n")
	fmt.Printf("2. Start FUSE daemon: sudo ./build/bin/ebpf-agent --config config/test_users_config.yaml\n")
	fmt.Printf("3. Test with real encryption: echo 'secret' > /tmp/encrypted/admin/test.txt\n")
	fmt.Printf("4. Verify encryption: hexdump -C /tmp/encrypted-storage/admin/test.txt\n")
	
	fmt.Printf("\n✅ Manual test simulation completed!\n")
}