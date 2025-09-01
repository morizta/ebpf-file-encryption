package ebpf

/*
#cgo LDFLAGS: -lbpf -lelf
#include <stdlib.h>
#include <stdint.h>
#include <time.h>

// File event structure matching the C eBPF program
struct file_event {
    uint64_t timestamp;
    uint32_t pid;
    uint32_t uid;
    uint32_t gid;
    uint32_t operation;
    uint64_t file_size;
    char filename[256];
    char process_name[64];
    char process_path[256];
};

// C bridge functions (implemented in bridge.c)
extern int load_ebpf_program(const char* program_path);
extern int unload_ebpf_program(void);
extern int poll_file_events(struct file_event* events, int max_events, int timeout_ms);
extern int update_policy_map(uint32_t key, uint32_t value);
extern int get_map_fd(const char* map_name);
*/
import "C"

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// Manager manages eBPF programs and maps
type Manager struct {
	config *ManagerConfig
	logger *zap.Logger
	
	// Program state
	programLoaded bool
	programPath   string
	
	// Map file descriptors
	eventMapFD  int
	policyMapFD int
}

// ManagerConfig configures the eBPF manager
type ManagerConfig struct {
	ProgramPath     string        `yaml:"program_path"`
	EventMapName    string        `yaml:"event_map_name"`
	PolicyMapName   string        `yaml:"policy_map_name"`
	PollTimeout     time.Duration `yaml:"poll_timeout"`
	EventBufferSize int           `yaml:"event_buffer_size"`
}

// FileEvent represents a file operation event from eBPF
type FileEvent struct {
	Timestamp   time.Time
	PID         uint32
	UID         uint32
	GID         uint32
	Operation   Operation
	FileSize    uint64
	FileName    string
	ProcessName string
	ProcessPath string
}

// Operation represents file operations
type Operation uint32

const (
	OpOpen Operation = iota
	OpRead
	OpWrite
	OpCreate
	OpDelete
	OpRename
	OpClose
)

// NewManager creates a new eBPF manager
func NewManager(config *ManagerConfig, logger *zap.Logger) (*Manager, error) {
	return &Manager{
		config: config,
		logger: logger,
	}, nil
}

// LoadProgram loads the eBPF program
func (m *Manager) LoadProgram() error {
	m.logger.Info("Loading eBPF program", zap.String("path", m.config.ProgramPath))
	
	cPath := C.CString(m.config.ProgramPath)
	defer C.free(unsafe.Pointer(cPath))
	
	result := C.load_ebpf_program(cPath)
	if result != 0 {
		return errors.Errorf("failed to load eBPF program: %d", result)
	}
	
	// Get map file descriptors
	eventMapName := C.CString(m.config.EventMapName)
	defer C.free(unsafe.Pointer(eventMapName))
	
	policyMapName := C.CString(m.config.PolicyMapName)
	defer C.free(unsafe.Pointer(policyMapName))
	
	m.eventMapFD = int(C.get_map_fd(eventMapName))
	m.policyMapFD = int(C.get_map_fd(policyMapName))
	
	if m.eventMapFD < 0 || m.policyMapFD < 0 {
		return errors.New("failed to get eBPF map file descriptors")
	}
	
	m.programLoaded = true
	m.programPath = m.config.ProgramPath
	
	m.logger.Info("eBPF program loaded successfully",
		zap.Int("event_map_fd", m.eventMapFD),
		zap.Int("policy_map_fd", m.policyMapFD))
	
	return nil
}

// Unload unloads the eBPF program
func (m *Manager) Unload() error {
	if !m.programLoaded {
		return nil
	}
	
	m.logger.Info("Unloading eBPF program")
	
	result := C.unload_ebpf_program()
	if result != 0 {
		return errors.Errorf("failed to unload eBPF program: %d", result)
	}
	
	m.programLoaded = false
	m.programPath = ""
	m.eventMapFD = -1
	m.policyMapFD = -1
	
	m.logger.Info("eBPF program unloaded successfully")
	return nil
}

// PollEvents polls for file events from eBPF
func (m *Manager) PollEvents(ctx context.Context, maxEvents int) ([]*FileEvent, error) {
	if !m.programLoaded {
		return nil, errors.New("eBPF program not loaded")
	}
	
	// Allocate C array for events
	cEvents := (*C.struct_file_event)(C.malloc(C.size_t(maxEvents) * C.sizeof_struct_file_event))
	defer C.free(unsafe.Pointer(cEvents))
	
	// Poll events with timeout
	timeoutMs := int(m.config.PollTimeout.Milliseconds())
	numEvents := int(C.poll_file_events(cEvents, C.int(maxEvents), C.int(timeoutMs)))
	
	if numEvents < 0 {
		return nil, errors.Errorf("failed to poll events: %d", numEvents)
	}
	
	if numEvents == 0 {
		return nil, nil // No events
	}
	
	// Convert C events to Go events
	events := make([]*FileEvent, numEvents)
	cEventSlice := unsafe.Slice(cEvents, numEvents)
	
	for i := 0; i < numEvents; i++ {
		cEvent := &cEventSlice[i]
		
		events[i] = &FileEvent{
			Timestamp:   time.Unix(int64(cEvent.timestamp/1000000000), int64(cEvent.timestamp%1000000000)),
			PID:         uint32(cEvent.pid),
			UID:         uint32(cEvent.uid),
			GID:         uint32(cEvent.gid),
			Operation:   Operation(cEvent.operation),
			FileSize:    uint64(cEvent.file_size),
			FileName:    C.GoString(&cEvent.filename[0]),
			ProcessName: C.GoString(&cEvent.process_name[0]),
			ProcessPath: C.GoString(&cEvent.process_path[0]),
		}
	}
	
	return events, nil
}

// UpdatePolicyMap updates the eBPF policy map
func (m *Manager) UpdatePolicyMap(key uint32, value uint32) error {
	if !m.programLoaded {
		return errors.New("eBPF program not loaded")
	}
	
	result := C.update_policy_map(C.uint32_t(key), C.uint32_t(value))
	if result != 0 {
		return errors.Errorf("failed to update policy map: %d", result)
	}
	
	return nil
}

// IsLoaded returns whether the eBPF program is loaded
func (m *Manager) IsLoaded() bool {
	return m.programLoaded
}

// GetMapFDs returns the map file descriptors
func (m *Manager) GetMapFDs() (eventMapFD, policyMapFD int) {
	return m.eventMapFD, m.policyMapFD
}

// String returns string representation of Operation
func (op Operation) String() string {
	switch op {
	case OpOpen:
		return "open"
	case OpRead:
		return "read"
	case OpWrite:
		return "write"
	case OpCreate:
		return "create"
	case OpDelete:
		return "delete"
	case OpRename:
		return "rename"
	case OpClose:
		return "close"
	default:
		return fmt.Sprintf("unknown(%d)", op)
	}
}