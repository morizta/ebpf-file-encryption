package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// Logger handles security audit logging
type Logger struct {
	config *Config
	logger *zap.Logger
	
	// File management
	mu          sync.Mutex
	currentFile *os.File
	currentSize int64
	fileIndex   int
	
	// Buffering
	buffer      chan *Event
	flushTimer  *time.Timer
	
	// State
	closed bool
}

// Config configures the audit logger
type Config struct {
	LogPath     string `yaml:"log_path"`
	MaxFileSize int64  `yaml:"max_file_size"`
	MaxFiles    int    `yaml:"max_files"`
	Compress    bool   `yaml:"compress"`
	BufferSize  int    `yaml:"buffer_size"`
	FlushInterval time.Duration `yaml:"flush_interval"`
}

// Event represents a security audit event
type Event struct {
	Timestamp   time.Time `json:"timestamp"`
	EventType   EventType `json:"event_type"`
	UserID      int       `json:"user_id"`
	Username    string    `json:"username,omitempty"`
	ProcessPID  int       `json:"process_pid"`
	ProcessName string    `json:"process_name"`
	ProcessPath string    `json:"process_path"`
	FilePath    string    `json:"file_path"`
	Operation   string    `json:"operation"`
	Decision    string    `json:"decision"`
	PolicyID    string    `json:"policy_id"`
	KeyID       string    `json:"key_id,omitempty"`
	SourceIP    string    `json:"source_ip,omitempty"`
	Details     map[string]interface{} `json:"details,omitempty"`
}

// EventType defines types of audit events
type EventType string

const (
	EventTypeFileAccess     EventType = "file_access"
	EventTypePolicyViolation EventType = "policy_violation"
	EventTypeKeyOperation   EventType = "key_operation"
	EventTypeConfigChange   EventType = "config_change"
	EventTypeAgentStart     EventType = "agent_start"
	EventTypeAgentStop      EventType = "agent_stop"
	EventTypeError          EventType = "error"
)

// NewLogger creates a new audit logger
func NewLogger(config *Config, logger *zap.Logger) (*Logger, error) {
	// Ensure log directory exists
	logDir := filepath.Dir(config.LogPath)
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return nil, errors.Wrapf(err, "failed to create log directory %s", logDir)
	}
	
	// Set defaults
	if config.BufferSize == 0 {
		config.BufferSize = 1000
	}
	if config.FlushInterval == 0 {
		config.FlushInterval = 5 * time.Second
	}
	if config.MaxFileSize == 0 {
		config.MaxFileSize = 100 * 1024 * 1024 // 100MB
	}
	if config.MaxFiles == 0 {
		config.MaxFiles = 10
	}
	
	auditLogger := &Logger{
		config: config,
		logger: logger,
		buffer: make(chan *Event, config.BufferSize),
	}
	
	// Open initial log file
	if err := auditLogger.openLogFile(); err != nil {
		return nil, errors.Wrap(err, "failed to open initial log file")
	}
	
	// Start background processing
	go auditLogger.processEvents()
	
	return auditLogger, nil
}

// LogEvent logs an audit event
func (l *Logger) LogEvent(event *Event) error {
	if l.closed {
		return errors.New("audit logger is closed")
	}
	
	event.Timestamp = time.Now()
	
	select {
	case l.buffer <- event:
		return nil
	default:
		// Buffer full - log directly (blocking)
		l.logger.Warn("Audit buffer full, logging directly")
		return l.writeEvent(event)
	}
}

// LogFileAccess logs a file access event
func (l *Logger) LogFileAccess(
	userID int, username string,
	processName, processPath string,
	filePath, operation, decision string,
	policyID, keyID string,
) error {
	event := &Event{
		EventType:   EventTypeFileAccess,
		UserID:      userID,
		Username:    username,
		ProcessName: processName,
		ProcessPath: processPath,
		FilePath:    filePath,
		Operation:   operation,
		Decision:    decision,
		PolicyID:    policyID,
		KeyID:       keyID,
	}
	
	return l.LogEvent(event)
}

// LogPolicyViolation logs a policy violation
func (l *Logger) LogPolicyViolation(
	userID int, processName, filePath string,
	violation string, details map[string]interface{},
) error {
	event := &Event{
		EventType:   EventTypePolicyViolation,
		UserID:      userID,
		ProcessName: processName,
		FilePath:    filePath,
		Decision:    "DENY",
		Details:     details,
	}
	
	if details == nil {
		event.Details = make(map[string]interface{})
	}
	event.Details["violation"] = violation
	
	return l.LogEvent(event)
}

// LogKeyOperation logs key management operations
func (l *Logger) LogKeyOperation(operation, keyID string, details map[string]interface{}) error {
	event := &Event{
		EventType: EventTypeKeyOperation,
		KeyID:     keyID,
		Operation: operation,
		Details:   details,
	}
	
	return l.LogEvent(event)
}

// processEvents processes events from the buffer
func (l *Logger) processEvents() {
	l.flushTimer = time.NewTimer(l.config.FlushInterval)
	defer l.flushTimer.Stop()
	
	events := make([]*Event, 0, 100)
	
	for {
		select {
		case event, ok := <-l.buffer:
			if !ok {
				// Channel closed, flush remaining events
				l.flushEvents(events)
				return
			}
			
			events = append(events, event)
			
			// Flush if buffer is getting full
			if len(events) >= 100 {
				l.flushEvents(events)
				events = events[:0] // Reset slice
				l.resetFlushTimer()
			}
			
		case <-l.flushTimer.C:
			// Flush on timer
			if len(events) > 0 {
				l.flushEvents(events)
				events = events[:0] // Reset slice
			}
			l.resetFlushTimer()
		}
	}
}

// flushEvents writes events to the log file
func (l *Logger) flushEvents(events []*Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	
	for _, event := range events {
		if err := l.writeEvent(event); err != nil {
			l.logger.Error("Failed to write audit event", zap.Error(err))
		}
	}
	
	// Sync to disk
	if l.currentFile != nil {
		l.currentFile.Sync()
	}
}

// writeEvent writes a single event to the current log file
func (l *Logger) writeEvent(event *Event) error {
	// Check if we need to rotate the log file
	if l.currentSize >= l.config.MaxFileSize {
		if err := l.rotateLogFile(); err != nil {
			return errors.Wrap(err, "failed to rotate log file")
		}
	}
	
	// Serialize event to JSON
	data, err := json.Marshal(event)
	if err != nil {
		return errors.Wrap(err, "failed to marshal audit event")
	}
	
	// Write to file
	line := fmt.Sprintf("%s\n", data)
	n, err := l.currentFile.WriteString(line)
	if err != nil {
		return errors.Wrap(err, "failed to write audit event")
	}
	
	l.currentSize += int64(n)
	return nil
}

// openLogFile opens a new log file
func (l *Logger) openLogFile() error {
	// Close current file if open
	if l.currentFile != nil {
		l.currentFile.Close()
	}
	
	// Generate filename with timestamp
	timestamp := time.Now().Format("20060102_150405")
	filename := fmt.Sprintf("%s.%s.%d.log", 
		l.config.LogPath, timestamp, l.fileIndex)
	
	// Open new file
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return errors.Wrapf(err, "failed to open log file %s", filename)
	}
	
	l.currentFile = file
	l.currentSize = 0
	
	l.logger.Info("Opened new audit log file", zap.String("file", filename))
	return nil
}

// rotateLogFile rotates the current log file
func (l *Logger) rotateLogFile() error {
	l.logger.Info("Rotating audit log file")
	
	// Close current file
	if l.currentFile != nil {
		l.currentFile.Close()
		l.currentFile = nil
	}
	
	// Increment file index
	l.fileIndex++
	
	// Open new file
	if err := l.openLogFile(); err != nil {
		return err
	}
	
	// Clean up old files if needed
	go l.cleanupOldFiles()
	
	return nil
}

// cleanupOldFiles removes old log files beyond MaxFiles limit
func (l *Logger) cleanupOldFiles() {
	logDir := filepath.Dir(l.config.LogPath)
	baseName := filepath.Base(l.config.LogPath)
	
	pattern := baseName + ".*"
	matches, err := filepath.Glob(filepath.Join(logDir, pattern))
	if err != nil {
		l.logger.Error("Failed to find old log files", zap.Error(err))
		return
	}
	
	if len(matches) <= l.config.MaxFiles {
		return // No cleanup needed
	}
	
	// Remove oldest files
	filesToRemove := len(matches) - l.config.MaxFiles
	for i := 0; i < filesToRemove; i++ {
		if err := os.Remove(matches[i]); err != nil {
			l.logger.Warn("Failed to remove old log file",
				zap.String("file", matches[i]),
				zap.Error(err))
		} else {
			l.logger.Debug("Removed old audit log file", zap.String("file", matches[i]))
		}
	}
}

// resetFlushTimer resets the flush timer
func (l *Logger) resetFlushTimer() {
	if !l.flushTimer.Stop() {
		select {
		case <-l.flushTimer.C:
		default:
		}
	}
	l.flushTimer.Reset(l.config.FlushInterval)
}

// Close closes the audit logger
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	
	if l.closed {
		return nil
	}
	
	l.closed = true
	
	// Close buffer
	close(l.buffer)
	
	// Close current file
	if l.currentFile != nil {
		l.currentFile.Close()
		l.currentFile = nil
	}
	
	l.logger.Info("Audit logger closed")
	return nil
}