package policy

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2"
	"github.com/morizta/ebpf-file-encryption/pkg/config"
	"github.com/pkg/errors"
	"go.uber.org/zap"
)

// Engine evaluates policies for file access decisions (similar to Thales CTE)
type Engine struct {
	mu sync.RWMutex
	
	// Policy storage
	policies     map[string]*config.Policy
	guardPoints  map[string]*config.GuardPoint
	userSets     map[string]*config.UserSet
	processSets  map[string]*config.ProcessSet
	resourceSets map[string]*config.ResourceSet
	
	// Policy evaluation cache
	cache *lru.Cache[string, *EvaluationResult]
	
	// Configuration
	engineConfig *EngineConfig
	
	// Logger
	logger *zap.Logger
	
	// Metrics
	metrics *EngineMetrics
	
	// Policy version for cache invalidation
	version atomic.Uint64
}

// EngineConfig configures the policy engine
type EngineConfig struct {
	CacheSize         int           `yaml:"cache_size"`
	CacheTTL          time.Duration `yaml:"cache_ttl"`
	EvaluationTimeout time.Duration `yaml:"evaluation_timeout"`
	EnableAudit       bool          `yaml:"enable_audit"`
	LearnMode         bool          `yaml:"learn_mode"`
}

// EvaluationRequest contains all information needed for policy evaluation
type EvaluationRequest struct {
	// File information
	FilePath      string
	Operation     config.Action
	
	// User information
	UserID        int
	Username      string
	GroupID       int
	
	// Process information
	ProcessPath   string
	ProcessName   string
	ProcessPID    int
	
	// Additional context
	Timestamp     time.Time
	SourceIP      string
}

// EvaluationResult contains the policy decision
type EvaluationResult struct {
	Decision      Decision
	PolicyID      string
	RuleIndex     int
	KeyID         string
	AuditRequired bool
	CacheKey      string
	Timestamp     time.Time
	TTL           time.Duration
}

// Decision represents the policy decision
type Decision int

const (
	DecisionDeny Decision = iota
	DecisionPermit
	DecisionPermitWithEncryption
)

// EngineMetrics tracks policy engine performance
type EngineMetrics struct {
	EvaluationCount   atomic.Uint64
	CacheHits         atomic.Uint64
	CacheMisses       atomic.Uint64
	DenyCount         atomic.Uint64
	PermitCount       atomic.Uint64
	EncryptCount      atomic.Uint64
	AuditCount        atomic.Uint64
	EvaluationTimeMs  atomic.Uint64
}

// NewEngine creates a new policy engine
func NewEngine(engineConfig *EngineConfig, logger *zap.Logger) (*Engine, error) {
	cache, err := lru.New[string, *EvaluationResult](engineConfig.CacheSize)
	if err != nil {
		return nil, errors.Wrap(err, "failed to create cache")
	}
	
	engine := &Engine{
		policies:     make(map[string]*config.Policy),
		guardPoints:  make(map[string]*config.GuardPoint),
		userSets:     make(map[string]*config.UserSet),
		processSets:  make(map[string]*config.ProcessSet),
		resourceSets: make(map[string]*config.ResourceSet),
		cache:        cache,
		engineConfig: engineConfig,
		logger:       logger,
		metrics:      &EngineMetrics{},
	}
	
	// Start cache cleanup
	go engine.cacheCleanupLoop()
	
	return engine, nil
}

// LoadConfiguration loads all policy configuration
func (e *Engine) LoadConfiguration(cfg *config.Config) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	
	// Clear existing configuration
	e.policies = make(map[string]*config.Policy)
	e.guardPoints = make(map[string]*config.GuardPoint)
	e.userSets = make(map[string]*config.UserSet)
	e.processSets = make(map[string]*config.ProcessSet)
	e.resourceSets = make(map[string]*config.ResourceSet)
	
	// Load user sets
	for i := range cfg.UserSets {
		us := &cfg.UserSets[i]
		e.userSets[us.ID] = us
	}
	
	// Load process sets
	for i := range cfg.ProcessSets {
		ps := &cfg.ProcessSets[i]
		e.processSets[ps.ID] = ps
	}
	
	// Load resource sets
	for i := range cfg.ResourceSets {
		rs := &cfg.ResourceSets[i]
		e.resourceSets[rs.ID] = rs
	}
	
	// Load policies
	for i := range cfg.Policies {
		p := &cfg.Policies[i]
		e.policies[p.ID] = p
	}
	
	// Load guard points
	for i := range cfg.GuardPoints {
		gp := &cfg.GuardPoints[i]
		e.guardPoints[gp.ID] = gp
	}
	
	// Increment version to invalidate cache
	e.version.Add(1)
	e.cache.Purge()
	
	e.logger.Info("Loaded policy configuration",
		zap.Int("policies", len(e.policies)),
		zap.Int("guard_points", len(e.guardPoints)),
		zap.Int("user_sets", len(e.userSets)),
		zap.Int("process_sets", len(e.processSets)),
		zap.Int("resource_sets", len(e.resourceSets)))
	
	return nil
}

// Evaluate evaluates policies for a file access request
func (e *Engine) Evaluate(ctx context.Context, req *EvaluationRequest) (*EvaluationResult, error) {
	start := time.Now()
	defer func() {
		e.metrics.EvaluationTimeMs.Add(uint64(time.Since(start).Milliseconds()))
		e.metrics.EvaluationCount.Add(1)
	}()
	
	// Generate cache key
	cacheKey := e.generateCacheKey(req)
	
	// Check cache
	e.mu.RLock()
	if cached, ok := e.cache.Get(cacheKey); ok {
		if time.Since(cached.Timestamp) < cached.TTL {
			e.metrics.CacheHits.Add(1)
			e.mu.RUnlock()
			return cached, nil
		}
		e.cache.Remove(cacheKey)
	}
	e.mu.RUnlock()
	
	e.metrics.CacheMisses.Add(1)
	
	// Find applicable guard point
	guardPoint := e.findGuardPoint(req.FilePath)
	if guardPoint == nil {
		// No guard point - allow access without encryption
		return &EvaluationResult{
			Decision:  DecisionPermit,
			CacheKey:  cacheKey,
			Timestamp: time.Now(),
			TTL:       e.engineConfig.CacheTTL,
		}, nil
	}
	
	// Get associated policy
	e.mu.RLock()
	policy, exists := e.policies[guardPoint.PolicyID]
	e.mu.RUnlock()
	
	if !exists {
		return nil, errors.Errorf("policy %s not found for guard point %s", 
			guardPoint.PolicyID, guardPoint.ID)
	}
	
	// Evaluate policy rules
	result, err := e.evaluatePolicy(ctx, policy, req)
	if err != nil {
		return nil, errors.Wrap(err, "policy evaluation failed")
	}
	
	result.CacheKey = cacheKey
	result.Timestamp = time.Now()
	result.TTL = e.engineConfig.CacheTTL
	
	// Update metrics
	switch result.Decision {
	case DecisionDeny:
		e.metrics.DenyCount.Add(1)
	case DecisionPermit:
		e.metrics.PermitCount.Add(1)
	case DecisionPermitWithEncryption:
		e.metrics.EncryptCount.Add(1)
	}
	
	if result.AuditRequired {
		e.metrics.AuditCount.Add(1)
	}
	
	// Cache result
	e.mu.Lock()
	e.cache.Add(cacheKey, result)
	e.mu.Unlock()
	
	return result, nil
}

// evaluatePolicy evaluates a specific policy
func (e *Engine) evaluatePolicy(ctx context.Context, policy *config.Policy, req *EvaluationRequest) (*EvaluationResult, error) {
	// In learn mode, always permit but log
	if policy.LearnMode {
		e.logger.Info("Learn mode access",
			zap.String("policy", policy.Name),
			zap.String("file", req.FilePath),
			zap.String("user", req.Username),
			zap.String("process", req.ProcessName),
			zap.String("operation", string(req.Operation)))
		
		return &EvaluationResult{
			Decision:      DecisionPermit,
			PolicyID:      policy.ID,
			AuditRequired: true,
		}, nil
	}
	
	// Evaluate rules in order (first match wins)
	for i, rule := range policy.Rules {
		matches, err := e.evaluateRule(ctx, &rule, req)
		if err != nil {
			return nil, errors.Wrapf(err, "failed to evaluate rule %d", i)
		}
		
		if matches {
			// Rule matched - apply effect
			decision := DecisionDeny
			if rule.Effect.Type == config.EffectPermit {
				if rule.Effect.ApplyKey && policy.Type == config.PolicyTypeLDT {
					decision = DecisionPermitWithEncryption
				} else {
					decision = DecisionPermit
				}
			}
			
			return &EvaluationResult{
				Decision:      decision,
				PolicyID:      policy.ID,
				RuleIndex:     i,
				KeyID:         policy.KeyID,
				AuditRequired: rule.Effect.Audit,
			}, nil
		}
	}
	
	// No rules matched - default deny
	return &EvaluationResult{
		Decision:      DecisionDeny,
		PolicyID:      policy.ID,
		RuleIndex:     -1,
		AuditRequired: true,
	}, nil
}

// evaluateRule checks if a rule matches the request
func (e *Engine) evaluateRule(ctx context.Context, rule *config.SecurityRule, req *EvaluationRequest) (bool, error) {
	// Check resource set
	resourceMatches, err := e.checkResourceSet(rule.ResourceSetID, req.FilePath)
	if err != nil {
		return false, err
	}
	if !resourceMatches {
		return false, nil
	}
	
	// Check user set (if specified)
	if rule.UserSetID != "" {
		userMatches, err := e.checkUserSet(rule.UserSetID, req.UserID, req.Username)
		if err != nil {
			return false, err
		}
		if !userMatches {
			return false, nil
		}
	}
	
	// Check process set (if specified)
	if rule.ProcessSetID != "" {
		processMatches, err := e.checkProcessSet(rule.ProcessSetID, req.ProcessPath, req.ProcessName)
		if err != nil {
			return false, err
		}
		if !processMatches {
			return false, nil
		}
	}
	
	// Check if action is allowed
	actionAllowed := false
	for _, action := range rule.Actions {
		if action == config.ActionAllOps || action == req.Operation {
			actionAllowed = true
			break
		}
	}
	
	return actionAllowed, nil
}

// checkResourceSet checks if a file matches a resource set
func (e *Engine) checkResourceSet(setID string, filePath string) (bool, error) {
	e.mu.RLock()
	resourceSet, exists := e.resourceSets[setID]
	e.mu.RUnlock()
	
	if !exists {
		return false, errors.Errorf("resource set %s not found", setID)
	}
	
	for _, resource := range resourceSet.Resources {
		// Check directory match
		if !filepath.HasPrefix(filePath, resource.Directory) {
			continue
		}
		
		// Check file pattern
		if resource.File == "*" {
			return true, nil
		}
		
		matched, err := filepath.Match(resource.File, filepath.Base(filePath))
		if err != nil {
			return false, errors.Wrap(err, "invalid file pattern")
		}
		
		if matched {
			// Check subfolder inclusion
			relPath, _ := filepath.Rel(resource.Directory, filePath)
			hasSubfolders := filepath.Dir(relPath) != "."
			
			if !hasSubfolders || resource.IncludeSubfolders {
				return true, nil
			}
		}
	}
	
	return false, nil
}

// checkUserSet checks if a user is in a user set
func (e *Engine) checkUserSet(setID string, userID int, username string) (bool, error) {
	e.mu.RLock()
	userSet, exists := e.userSets[setID]
	e.mu.RUnlock()
	
	if !exists {
		return false, errors.Errorf("user set %s not found", setID)
	}
	
	for _, user := range userSet.Users {
		if user.UID == userID || user.Username == username {
			return true, nil
		}
	}
	
	return false, nil
}

// checkProcessSet checks if a process is in a process set
func (e *Engine) checkProcessSet(setID string, processPath string, processName string) (bool, error) {
	e.mu.RLock()
	processSet, exists := e.processSets[setID]
	e.mu.RUnlock()
	
	if !exists {
		return false, errors.Errorf("process set %s not found", setID)
	}
	
	for _, process := range processSet.Processes {
		// Check directory and file
		expectedPath := filepath.Join(process.Directory, process.File)
		if processPath == expectedPath || filepath.Base(processPath) == process.File {
			// TODO: Verify signature if specified
			return true, nil
		}
	}
	
	return false, nil
}

// findGuardPoint finds the guard point for a file path
func (e *Engine) findGuardPoint(filePath string) *config.GuardPoint {
	e.mu.RLock()
	defer e.mu.RUnlock()
	
	var bestMatch *config.GuardPoint
	bestMatchLen := 0
	
	for _, gp := range e.guardPoints {
		if !gp.Enabled {
			continue
		}
		
		if filepath.HasPrefix(filePath, gp.Path) {
			pathLen := len(gp.Path)
			if pathLen > bestMatchLen {
				bestMatch = gp
				bestMatchLen = pathLen
			}
		}
	}
	
	return bestMatch
}

// generateCacheKey generates a cache key for the request
func (e *Engine) generateCacheKey(req *EvaluationRequest) string {
	return fmt.Sprintf("%s:%s:%d:%s:%s:%d",
		req.FilePath,
		req.Operation,
		req.UserID,
		req.ProcessPath,
		e.version.Load(),
		req.Timestamp.Unix()/60) // 1-minute buckets
}

// cacheCleanupLoop periodically removes expired cache entries
func (e *Engine) cacheCleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	
	for range ticker.C {
		e.mu.Lock()
		now := time.Now()
		
		keys := e.cache.Keys()
		for _, key := range keys {
			if result, ok := e.cache.Get(key); ok {
				if now.Sub(result.Timestamp) > result.TTL {
					e.cache.Remove(key)
				}
			}
		}
		e.mu.Unlock()
	}
}

// GetMetrics returns current metrics
func (e *Engine) GetMetrics() EngineMetrics {
	return EngineMetrics{
		EvaluationCount:  atomic.Uint64{},
		CacheHits:        atomic.Uint64{},
		CacheMisses:      atomic.Uint64{},
		DenyCount:        atomic.Uint64{},
		PermitCount:      atomic.Uint64{},
		EncryptCount:     atomic.Uint64{},
		AuditCount:       atomic.Uint64{},
		EvaluationTimeMs: atomic.Uint64{},
	}
}

// String returns string representation of Decision
func (d Decision) String() string {
	switch d {
	case DecisionDeny:
		return "DENY"
	case DecisionPermit:
		return "PERMIT"
	case DecisionPermitWithEncryption:
		return "PERMIT_WITH_ENCRYPTION"
	default:
		return "UNKNOWN"
	}
}