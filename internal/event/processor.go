package event

import (
	"context"
	"fmt"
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
	// For encryption, we would:
	// 1. Intercept the write operation
	// 2. Encrypt the data using the key
	// 3. Write the encrypted data
	
	// TODO: Implement actual encryption logic
	// This would involve coordinating with the eBPF program to:
	// - Read the data being written
	// - Encrypt it using the key from keyStore
	// - Replace the original write with encrypted data
	
	p.encryptedFiles++
	
	p.logger.Debug("File encryption handled",
		zap.String("file", event.FileName),
		zap.String("key_id", result.KeyID),
		zap.Uint64("file_size", event.FileSize))
	
	return nil
}

// handleDecryption handles file decryption
func (p *Processor) handleDecryption(ctx context.Context, event *ebpf.FileEvent, result *policy.EvaluationResult) error {
	// For decryption, we would:
	// 1. Intercept the read operation
	// 2. Read the encrypted data
	// 3. Decrypt it using the key
	// 4. Return the decrypted data to the process
	
	// TODO: Implement actual decryption logic
	// This would involve coordinating with the eBPF program to:
	// - Read the encrypted file data
	// - Decrypt it using the key from keyStore
	// - Provide decrypted data to the reading process
	
	p.decryptedFiles++
	
	p.logger.Debug("File decryption handled",
		zap.String("file", event.FileName),
		zap.String("key_id", result.KeyID),
		zap.Uint64("file_size", event.FileSize))
	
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
	// TODO: Implement user lookup from /etc/passwd or system calls
	return fmt.Sprintf("uid_%d", uid)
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

// ProcessorMetrics tracks event processor performance
type ProcessorMetrics struct {
	ProcessedEvents uint64
	EncryptedFiles  uint64
	DecryptedFiles  uint64
	DeniedAccess    uint64
}