package worker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
)

// Pool manages a pool of worker goroutines for concurrent task processing
type Pool struct {
	// Configuration
	workerCount int
	logger      *zap.Logger
	
	// Task management
	taskQueue   chan *Task
	workers     []*Worker
	
	// State management
	mu       sync.RWMutex
	running  bool
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	
	// Metrics
	metrics *PoolMetrics
}

// Worker represents a single worker goroutine
type Worker struct {
	id       int
	pool     *Pool
	taskChan chan *Task
	logger   *zap.Logger
}

// Task represents a unit of work
type Task struct {
	Type     TaskType
	Data     interface{}
	Handler  TaskHandler
	Priority Priority
	
	// Execution tracking
	SubmittedAt time.Time
	StartedAt   time.Time
	CompletedAt time.Time
}

// TaskType defines the type of task
type TaskType string

const (
	TaskTypeFileEvent     TaskType = "file_event"
	TaskTypePolicyUpdate  TaskType = "policy_update"
	TaskTypeKeyRotation   TaskType = "key_rotation"
	TaskTypeAuditFlush    TaskType = "audit_flush"
	TaskTypeHealthCheck   TaskType = "health_check"
)

// TaskHandler is a function that processes a task
type TaskHandler func(ctx context.Context, data interface{}) error

// Priority defines task priority
type Priority int

const (
	PriorityLow Priority = iota
	PriorityNormal
	PriorityHigh
	PriorityCritical
)

// PoolMetrics tracks worker pool performance (internal atomic counters)
type PoolMetrics struct {
	TasksSubmitted   atomic.Uint64
	TasksCompleted   atomic.Uint64
	TasksFailed      atomic.Uint64
	TasksQueued      atomic.Uint64
	ActiveWorkers    atomic.Int32
	AverageLatency   atomic.Uint64 // in microseconds
	QueueDepth       atomic.Int32
}

// PoolMetricsSnapshot for external consumption
type PoolMetricsSnapshot struct {
	TasksSubmitted uint64
	TasksCompleted uint64
	TasksFailed    uint64
	TasksQueued    uint64
	ActiveWorkers  int32
	AverageLatency uint64
	QueueDepth     int32
}

// NewPool creates a new worker pool
func NewPool(workerCount int, logger *zap.Logger) *Pool {
	return &Pool{
		workerCount: workerCount,
		logger:      logger,
		taskQueue:   make(chan *Task, workerCount*10), // Buffer for 10 tasks per worker
		workers:     make([]*Worker, workerCount),
		metrics:     &PoolMetrics{},
	}
}

// Start starts the worker pool
func (p *Pool) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	
	if p.running {
		return errors.New("worker pool is already running")
	}
	
	p.ctx, p.cancel = context.WithCancel(ctx)
	
	// Start workers
	for i := 0; i < p.workerCount; i++ {
		worker := &Worker{
			id:       i,
			pool:     p,
			taskChan: make(chan *Task, 1),
			logger:   p.logger.Named(fmt.Sprintf("worker-%d", i)),
		}
		
		p.workers[i] = worker
		p.wg.Add(1)
		go worker.run()
	}
	
	// Start task dispatcher
	p.wg.Add(1)
	go p.dispatchTasks()
	
	// Start metrics collector
	p.wg.Add(1)
	go p.metricsLoop()
	
	p.running = true
	p.logger.Info("Worker pool started", zap.Int("workers", p.workerCount))
	
	return nil
}

// Stop stops the worker pool gracefully
func (p *Pool) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	
	if !p.running {
		return nil
	}
	
	p.logger.Info("Stopping worker pool")
	
	// Cancel context to signal all goroutines
	if p.cancel != nil {
		p.cancel()
	}
	
	// Close task queue
	close(p.taskQueue)
	
	// Wait for all workers to finish
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	
	// Wait for graceful shutdown or timeout
	select {
	case <-done:
		p.logger.Info("All workers stopped gracefully")
	case <-time.After(10 * time.Second):
		p.logger.Warn("Worker pool shutdown timeout")
	}
	
	p.running = false
	return nil
}

// Submit submits a task to the worker pool
func (p *Pool) Submit(task *Task) error {
	if !p.running {
		return errors.New("worker pool is not running")
	}
	
	task.SubmittedAt = time.Now()
	p.metrics.TasksSubmitted.Add(1)
	
	select {
	case p.taskQueue <- task:
		p.metrics.QueueDepth.Add(1)
		return nil
	case <-p.ctx.Done():
		return errors.New("worker pool is shutting down")
	default:
		// Queue is full
		p.metrics.TasksFailed.Add(1)
		return errors.New("task queue is full")
	}
}

// dispatchTasks distributes tasks to available workers
func (p *Pool) dispatchTasks() {
	defer p.wg.Done()
	
	for {
		select {
		case <-p.ctx.Done():
			return
		case task, ok := <-p.taskQueue:
			if !ok {
				return // Queue closed
			}
			
			p.metrics.QueueDepth.Add(-1)
			
			// Find available worker
			workerFound := false
			for _, worker := range p.workers {
				select {
				case worker.taskChan <- task:
					workerFound = true
				default:
					// Worker busy, try next
					continue
				}
				break
			}
			
			if !workerFound {
				// All workers busy, handle in new goroutine
				go p.handleTaskDirect(task)
			}
		}
	}
}

// handleTaskDirect handles a task directly when all workers are busy
func (p *Pool) handleTaskDirect(task *Task) {
	task.StartedAt = time.Now()
	
	err := task.Handler(p.ctx, task.Data)
	
	task.CompletedAt = time.Now()
	
	if err != nil {
		p.metrics.TasksFailed.Add(1)
		p.logger.Error("Task failed",
			zap.String("type", string(task.Type)),
			zap.Error(err))
	} else {
		p.metrics.TasksCompleted.Add(1)
		
		// Update latency metrics
		latency := task.CompletedAt.Sub(task.SubmittedAt)
		p.metrics.AverageLatency.Store(uint64(latency.Microseconds()))
	}
}

// run runs a single worker
func (w *Worker) run() {
	defer w.pool.wg.Done()
	
	w.logger.Debug("Worker started")
	w.pool.metrics.ActiveWorkers.Add(1)
	defer w.pool.metrics.ActiveWorkers.Add(-1)
	
	for {
		select {
		case <-w.pool.ctx.Done():
			w.logger.Debug("Worker stopped")
			return
		case task, ok := <-w.taskChan:
			if !ok {
				w.logger.Debug("Worker channel closed")
				return
			}
			
			w.processTask(task)
		}
	}
}

// processTask processes a single task
func (w *Worker) processTask(task *Task) {
	task.StartedAt = time.Now()
	
	defer func() {
		if r := recover(); r != nil {
			w.logger.Error("Task panicked",
				zap.String("type", string(task.Type)),
				zap.Any("panic", r))
			w.pool.metrics.TasksFailed.Add(1)
		}
	}()
	
	// Execute task handler
	err := task.Handler(w.pool.ctx, task.Data)
	
	task.CompletedAt = time.Now()
	
	if err != nil {
		w.pool.metrics.TasksFailed.Add(1)
		w.logger.Error("Task failed",
			zap.Int("worker_id", w.id),
			zap.String("type", string(task.Type)),
			zap.Error(err))
	} else {
		w.pool.metrics.TasksCompleted.Add(1)
		
		// Update latency metrics
		latency := task.CompletedAt.Sub(task.SubmittedAt)
		w.pool.metrics.AverageLatency.Store(uint64(latency.Microseconds()))
		
		w.logger.Debug("Task completed",
			zap.Int("worker_id", w.id),
			zap.String("type", string(task.Type)),
			zap.Duration("latency", latency))
	}
}

// metricsLoop periodically logs worker pool metrics
func (p *Pool) metricsLoop() {
	defer p.wg.Done()
	
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			p.logMetrics()
		}
	}
}

// logMetrics logs current metrics
func (p *Pool) logMetrics() {
	p.logger.Info("Worker pool metrics",
		zap.Uint64("submitted", p.metrics.TasksSubmitted.Load()),
		zap.Uint64("completed", p.metrics.TasksCompleted.Load()),
		zap.Uint64("failed", p.metrics.TasksFailed.Load()),
		zap.Int32("active_workers", p.metrics.ActiveWorkers.Load()),
		zap.Int32("queue_depth", p.metrics.QueueDepth.Load()),
		zap.Uint64("avg_latency_us", p.metrics.AverageLatency.Load()))
}

// GetMetrics returns current pool metrics
func (p *Pool) GetMetrics() PoolMetricsSnapshot {
	return PoolMetricsSnapshot{
		TasksSubmitted: p.metrics.TasksSubmitted.Load(),
		TasksCompleted: p.metrics.TasksCompleted.Load(),
		TasksFailed:    p.metrics.TasksFailed.Load(),
		TasksQueued:    p.metrics.TasksQueued.Load(),
		ActiveWorkers:  p.metrics.ActiveWorkers.Load(),
		AverageLatency: p.metrics.AverageLatency.Load(),
		QueueDepth:     p.metrics.QueueDepth.Load(),
	}
}