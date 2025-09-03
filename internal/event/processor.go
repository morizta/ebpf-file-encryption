package event

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/morizta/ebpf-file-encryption/internal/ebpf"
	"github.com/morizta/ebpf-file-encryption/pkg/audit"
	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"github.com/morizta/ebpf-file-encryption/pkg/crypto"
	"github.com/morizta/ebpf-file-encryption/pkg/policy"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// Processor handles file events from eBPF
type Processor struct {
	policyEngine *policy.Engine
	keyStore     *crypto.KeyStore
	auditLogger  *audit.Logger
	logger       *zap.Logger
	
	// Metrics
	processedEvents uint64
	encryptedFiles  uint64
	decryptedFiles  uint64
	deniedAccess    uint64
}

// NewProcessor creates a new event processor
func NewProcessor(
	policyEngine *policy.Engine,
	keyStore *crypto.KeyStore,
	auditLogger *audit.Logger,
	logger *zap.Logger,
) *Processor {
	return &Processor{
		policyEngine: policyEngine,
		keyStore:     keyStore,
		auditLogger:  auditLogger,
		logger:       logger,
	}
}

// ProcessEvent processes a single file event
func (p *Processor) ProcessEvent(ctx context.Context, event *ebpf.FileEvent) error {
	start := time.Now()
	defer func() {
		p.processedEvents++
		duration := time.Since(start)
		
		if duration > 10*time.Millisecond {
			p.logger.Warn("Slow event processing",
				zap.Duration("duration", duration),
				zap.String("file", event.FileName),
				zap.String("operation", event.Operation.String()))
		}
	}()
	
	// Create policy evaluation request
	req := &policy.EvaluationRequest{
		FilePath:    event.FileName,
		Operation:   mapOperation(event.Operation),
		UserID:      int(event.UID),
		Username:    getUserName(int(event.UID)), // TODO: Implement user lookup
		GroupID:     int(event.GID),
		ProcessPath: event.ProcessPath,
		ProcessName: event.ProcessName,
		ProcessPID:  int(event.PID),
		Timestamp:   event.Timestamp,
	}
	
	// Evaluate policy
	result, err := p.policyEngine.Evaluate(ctx, req)
	if err != nil {
		p.logger.Error("Policy evaluation failed",
			zap.String("file", event.FileName),
			zap.Uint32("pid", event.PID),
			zap.Error(err))
		return errors.Wrap(err, "policy evaluation failed")
	}
	
	// Handle decision
	switch result.Decision {
	case policy.DecisionDeny:
		p.deniedAccess++
		if err := p.handleDeny(ctx, event, result); err != nil {
			return errors.Wrap(err, "failed to handle deny decision")
		}
		
	case policy.DecisionPermit:
		if err := p.handlePermit(ctx, event, result); err != nil {
			return errors.Wrap(err, "failed to handle permit decision")
		}
		
	case policy.DecisionPermitWithEncryption:
		if err := p.handlePermitWithEncryption(ctx, event, result); err != nil {
			return errors.Wrap(err, "failed to handle permit with encryption")
		}
	}
	
	// Audit if required
	if result.AuditRequired && p.auditLogger != nil {
		auditEvent := &audit.Event{
			Timestamp:   event.Timestamp,
			EventType:   audit.EventTypeFileAccess,
			UserID:      int(event.UID),
			ProcessPID:  int(event.PID),
			ProcessName: event.ProcessName,
			FilePath:    event.FileName,
			Operation:   event.Operation.String(),
			Decision:    result.Decision.String(),
			PolicyID:    result.PolicyID,
			KeyID:       result.KeyID,
		}
		
		if err := p.auditLogger.LogEvent(auditEvent); err != nil {
			p.logger.Error("Failed to log audit event", zap.Error(err))
		}
	}
	
	return nil
}

// handleDeny handles deny decisions
func (p *Processor) handleDeny(ctx context.Context, event *ebpf.FileEvent, result *policy.EvaluationResult) error {
	p.logger.Debug("Access denied",
		zap.String("file", event.FileName),
		zap.String("process", event.ProcessName),
		zap.Uint32("pid", event.PID),
		zap.String("operation", event.Operation.String()),
		zap.String("policy", result.PolicyID))
	
	// TODO: Communicate denial back to eBPF program
	// This would involve updating a map that the eBPF program checks
	
	return nil
}

// handlePermit handles permit decisions (no encryption)
func (p *Processor) handlePermit(ctx context.Context, event *ebpf.FileEvent, result *policy.EvaluationResult) error {
	p.logger.Debug("Access permitted",
		zap.String("file", event.FileName),
		zap.String("process", event.ProcessName),
		zap.Uint32("pid", event.PID),
		zap.String("operation", event.Operation.String()))
	
	// Allow access - no additional processing needed
	return nil
}

// handlePermitWithEncryption handles permit with encryption decisions
func (p *Processor) handlePermitWithEncryption(ctx context.Context, event *ebpf.FileEvent, result *policy.EvaluationResult) error {
	p.logger.Debug("Access permitted with encryption",
		zap.String("file", event.FileName),
		zap.String("process", event.ProcessName),
		zap.Uint32("pid", event.PID),
		zap.String("operation", event.Operation.String()),
		zap.String("key_id", result.KeyID))
	
	// Handle different operations
	switch event.Operation {
	case ebpf.OpRead:
		return p.handleDecryption(ctx, event, result)
	case ebpf.OpWrite, ebpf.OpCreate:
		return p.handleEncryption(ctx, event, result)
	default:
		// No crypto needed for other operations
		return nil
	}
}

// handleEncryption handles file encryption
func (p *Processor) handleEncryption(ctx context.Context, event *ebpf.FileEvent, result *policy.EvaluationResult) error {
	// Get encryption key
	_, err := p.keyStore.GetKey(ctx, result.KeyID)
	if err != nil {
		p.logger.Error("Failed to get encryption key",
			zap.String("key_id", result.KeyID),
			zap.Error(err))
		return errors.Wrap(err, "failed to get encryption key")
	}
	
	// Get file path and check if it needs encryption
	filePath := event.FileName
	if !shouldEncryptFile(filePath) {
		return nil
	}
	
	// For transparent encryption:
	// 1. Check if file is already encrypted
	// 2. If not encrypted and this is a write/create, mark for encryption
	// 3. If encrypted, ensure we use the correct key
	
	isEncrypted, err := p.isFileEncrypted(filePath)
	if err != nil {
		p.logger.Error("Failed to check file encryption status",
			zap.String("file", filePath),
			zap.Error(err))
		return errors.Wrap(err, "failed to check encryption status")
	}
	
	if !isEncrypted {
		// First time encryption - add metadata header
		if err := p.addEncryptionHeader(filePath, result.KeyID); err != nil {
			p.logger.Error("Failed to add encryption header",
				zap.String("file", filePath),
				zap.Error(err))
			return errors.Wrap(err, "failed to add encryption header")
		}
	}
	
	p.encryptedFiles++
	
	p.logger.Debug("File encryption handled",
		zap.String("file", event.FileName),
		zap.String("key_id", result.KeyID),
		zap.Uint64("file_size", event.FileSize),
		zap.Bool("was_encrypted", isEncrypted))
	
	return nil
}

// handleDecryption handles file decryption
func (p *Processor) handleDecryption(ctx context.Context, event *ebpf.FileEvent, result *policy.EvaluationResult) error {
	// Get decryption key
	key, err := p.keyStore.GetKey(ctx, result.KeyID)
	if err != nil {
		p.logger.Error("Failed to get decryption key",
			zap.String("key_id", result.KeyID),
			zap.Error(err))
		return errors.Wrap(err, "failed to get decryption key")
	}
	
	// Check if file is encrypted
	filePath := event.FileName
	isEncrypted, err := p.isFileEncrypted(filePath)
	if err != nil {
		p.logger.Error("Failed to check file encryption status",
			zap.String("file", filePath),
			zap.Error(err))
		return errors.Wrap(err, "failed to check encryption status")
	}
	
	// If file is not encrypted, no decryption needed
	if !isEncrypted {
		p.logger.Debug("File not encrypted, skipping decryption",
			zap.String("file", filePath))
		return nil
	}
	
	// Validate encryption header and key compatibility
	header, err := p.getEncryptionHeader(filePath)
	if err != nil {
		p.logger.Error("Failed to read encryption header",
			zap.String("file", filePath),
			zap.Error(err))
		return errors.Wrap(err, "failed to read encryption header")
	}
	
	// Verify the key matches the file's encryption
	if !p.keyMatches(key, header.KeyID) {
		p.logger.Error("Key mismatch for encrypted file",
			zap.String("file", filePath),
			zap.String("expected_key", result.KeyID))
		return errors.New("key mismatch for encrypted file")
	}
	
	p.decryptedFiles++
	
	p.logger.Debug("File decryption handled",
		zap.String("file", event.FileName),
		zap.String("key_id", result.KeyID),
		zap.Uint64("file_size", event.FileSize),
		zap.Uint32("algorithm", header.Algorithm))
	
	return nil
}

// mapOperation maps eBPF operation to policy action
func mapOperation(op ebpf.Operation) config.Action {
	switch op {
	case ebpf.OpRead:
		return config.ActionFileRead
	case ebpf.OpWrite:
		return config.ActionFileWrite
	case ebpf.OpCreate:
		return config.ActionFileCreate
	case ebpf.OpDelete:
		return config.ActionFileRemove
	case ebpf.OpRename:
		return config.ActionFileRename
	default:
		return config.ActionFileRead // Default fallback
	}
}

// getUserName looks up username by UID
func getUserName(uid int) string {
	// Try to lookup user from /etc/passwd
	if user, err := lookupUserByUID(uid); err == nil {
		return user
	}
	
	// Fallback to UID string if lookup fails
	return fmt.Sprintf("uid_%d", uid)
}

// lookupUserByUID reads /etc/passwd to find username by UID
func lookupUserByUID(uid int) (string, error) {
	file, err := os.Open("/etc/passwd")
	if err != nil {
		return "", err
	}
	defer file.Close()
	
	uidStr := fmt.Sprintf(":%d:", uid)
	
	// Read file line by line looking for UID
	buffer := make([]byte, 4096)
	var leftover []byte
	
	for {
		n, err := file.Read(buffer)
		if n == 0 {
			break
		}
		
		// Process data with any leftover from previous read
		data := append(leftover, buffer[:n]...)
		lines := splitLines(data)
		
		// Keep incomplete line for next iteration
		if len(lines) > 0 && data[len(data)-1] != '\n' {
			leftover = []byte(lines[len(lines)-1])
			lines = lines[:len(lines)-1]
		} else {
			leftover = nil
		}
		
		// Search through complete lines
		for _, line := range lines {
			if len(line) > 0 && containsUID(line, uidStr) {
				// Parse username from passwd format: username:x:uid:gid:...
				fields := splitFields(line, ':')
				if len(fields) > 0 {
					return fields[0], nil
				}
			}
		}
		
		if err != nil {
			break
		}
	}
	
	return "", fmt.Errorf("user not found for UID %d", uid)
}

// containsUID checks if a line contains the UID pattern
func containsUID(line, uidPattern string) bool {
	for i := 0; i <= len(line)-len(uidPattern); i++ {
		if line[i:i+len(uidPattern)] == uidPattern {
			return true
		}
	}
	return false
}

// splitLines splits data into lines
func splitLines(data []byte) []string {
	var lines []string
	start := 0
	
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, string(data[start:i]))
			start = i + 1
		}
	}
	
	// Add remaining data if not ending with newline
	if start < len(data) {
		lines = append(lines, string(data[start:]))
	}
	
	return lines
}

// splitFields splits a string by delimiter
func splitFields(s string, delimiter byte) []string {
	var fields []string
	start := 0
	
	for i := 0; i < len(s); i++ {
		if s[i] == delimiter {
			fields = append(fields, s[start:i])
			start = i + 1
		}
	}
	
	// Add remaining field
	if start < len(s) {
		fields = append(fields, s[start:])
	}
	
	return fields
}

// GetMetrics returns processor metrics
func (p *Processor) GetMetrics() ProcessorMetrics {
	return ProcessorMetrics{
		ProcessedEvents: p.processedEvents,
		EncryptedFiles:  p.encryptedFiles,
		DecryptedFiles:  p.decryptedFiles,
		DeniedAccess:    p.deniedAccess,
	}
}

// EncryptionHeader represents the file encryption metadata
type EncryptionHeader struct {
	Magic       uint32
	Version     uint32
	Algorithm   uint32
	Mode        uint32
	OriginalSize uint64
	EncryptedSize uint64
	KeyID       [32]byte
	IV          [16]byte
	BlockSize   uint32
	Checksum    uint32
}

// ProcessorMetrics tracks event processor performance
type ProcessorMetrics struct {
	ProcessedEvents uint64
	EncryptedFiles  uint64
	DecryptedFiles  uint64
	DeniedAccess    uint64
}

// Helper functions for encryption operations

// shouldEncryptFile determines if a file should be encrypted based on extension and content
func shouldEncryptFile(filePath string) bool {
	ext := filepath.Ext(filePath)
	// Skip certain file types that shouldn't be encrypted
	skipExtensions := []string{".log", ".tmp", ".sock", ".pid", ".lock"}
	for _, skipExt := range skipExtensions {
		if ext == skipExt {
			return false
		}
	}
	return true
}

// isFileEncrypted checks if a file has encryption metadata
func (p *Processor) isFileEncrypted(filePath string) (bool, error) {
	file, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil // New file, not encrypted
		}
		return false, err
	}
	defer file.Close()
	
	// Read potential header
	headerSize := 128 // Size of EncryptionHeader
	buffer := make([]byte, headerSize)
	n, err := file.Read(buffer)
	if err != nil || n < headerSize {
		return false, nil // File too small to have header
	}
	
	// Check magic number ("ENCR" = 0x454E4352)
	magic := uint32(buffer[0]) | uint32(buffer[1])<<8 | uint32(buffer[2])<<16 | uint32(buffer[3])<<24
	return magic == 0x454E4352, nil
}

// getEncryptionHeader reads encryption metadata from file
func (p *Processor) getEncryptionHeader(filePath string) (*EncryptionHeader, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	
	headerSize := 128
	buffer := make([]byte, headerSize)
	n, err := file.Read(buffer)
	if err != nil || n < headerSize {
		return nil, errors.New("failed to read encryption header")
	}
	
	header := &EncryptionHeader{}
	header.Magic = uint32(buffer[0]) | uint32(buffer[1])<<8 | uint32(buffer[2])<<16 | uint32(buffer[3])<<24
	header.Version = uint32(buffer[4]) | uint32(buffer[5])<<8 | uint32(buffer[6])<<16 | uint32(buffer[7])<<24
	header.Algorithm = uint32(buffer[8]) | uint32(buffer[9])<<8 | uint32(buffer[10])<<16 | uint32(buffer[11])<<24
	copy(header.KeyID[:], buffer[32:64])
	copy(header.IV[:], buffer[64:80])
	
	return header, nil
}

// addEncryptionHeader adds encryption metadata to a new file
func (p *Processor) addEncryptionHeader(filePath, keyID string) error {
	// Create header
	header := &EncryptionHeader{
		Magic:     0x454E4352, // "ENCR"
		Version:   1,
		Algorithm: 1, // AES-256-GCM
		Mode:      1, // Transparent
		BlockSize: 4096,
	}
	
	// Set key ID
	copy(header.KeyID[:], []byte(keyID))
	
	// Generate random IV
	if _, err := rand.Read(header.IV[:]); err != nil {
		return errors.Wrap(err, "failed to generate IV")
	}
	
	// For now, just log the header creation
	// In a full implementation, this would write the header to the file
	p.logger.Debug("Encryption header prepared",
		zap.String("file", filePath),
		zap.String("key_id", keyID),
		zap.Uint32("algorithm", header.Algorithm))
	
	return nil
}

// keyMatches checks if the provided key matches the file's key ID
func (p *Processor) keyMatches(key []byte, fileKeyID [32]byte) bool {
	// Simple comparison - in practice you'd compare key IDs or hashes
	if len(key) < 32 {
		return false
	}
	for i := 0; i < 32; i++ {
		if i < len(key) && key[i] != fileKeyID[i] {
			return false
		}
	}
	return true
}