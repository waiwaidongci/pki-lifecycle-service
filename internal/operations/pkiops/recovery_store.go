package pkiops

import (
	"context"
	"sync"
)

type MemoryRecoveryStore struct {
	mu    sync.RWMutex
	tasks map[string]RecoveryTask
}

func NewMemoryRecoveryStore() *MemoryRecoveryStore {
	return &MemoryRecoveryStore{tasks: make(map[string]RecoveryTask)}
}

func (s *MemoryRecoveryStore) Create(_ context.Context, task RecoveryTask) (RecoveryTask, error) {
	if err := task.Validate(); err != nil {
		return RecoveryTask{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.tasks[task.ID]; exists {
		return RecoveryTask{}, conflict("create recovery", task.ID, "identifier already exists")
	}
	task.State = RecoveryPending
	task.Version = 1
	s.tasks[task.ID] = task.Clone()
	return task.Clone(), nil
}

func (s *MemoryRecoveryStore) Get(_ context.Context, id string) (RecoveryTask, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	task, exists := s.tasks[id]
	if !exists {
		return RecoveryTask{}, wrapOperation("get recovery", id, ErrNotFound)
	}
	return task.Clone(), nil
}

func (s *MemoryRecoveryStore) Update(_ context.Context, task RecoveryTask, expectedVersion uint64) (RecoveryTask, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, exists := s.tasks[task.ID]
	if !exists {
		return RecoveryTask{}, wrapOperation("update recovery", task.ID, ErrNotFound)
	}
	if current.Version != expectedVersion {
		return RecoveryTask{}, conflict("update recovery", task.ID, "version changed")
	}
	task.Version = expectedVersion + 1
	s.tasks[task.ID] = task.Clone()
	return task.Clone(), nil
}
