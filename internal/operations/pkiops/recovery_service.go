package pkiops

import (
	"context"
	"fmt"
	"strings"
)

type RecoveryService struct {
	store     *MemoryRecoveryStore
	collector *RecoveryCollector
	events    EventSink
	clock     Clock
}

func NewRecoveryService(store *MemoryRecoveryStore, collector *RecoveryCollector, events EventSink, clock Clock) *RecoveryService {
	return &RecoveryService{store: store, collector: collector, events: events, clock: useClock(clock)}
}

func (s *RecoveryService) Open(ctx context.Context, task RecoveryTask) (RecoveryTask, error) {
	if s == nil || s.store == nil {
		return RecoveryTask{}, fmt.Errorf("recovery store is required")
	}
	now := s.clock.Now()
	task.CreatedAt = now
	task.UpdatedAt = now
	return s.store.Create(ctx, task)
}

func (s *RecoveryService) Run(ctx context.Context, id string) (RecoveryTask, error) {
	task, err := s.store.Get(ctx, id)
	if err != nil {
		return RecoveryTask{}, err
	}
	if task.State != RecoveryPending && task.State != RecoveryRunning {
		return RecoveryTask{}, wrapOperation("run recovery", id, ErrInvalidTransition)
	}
	expected := task.Version
	task.State = RecoveryRunning
	task.UpdatedAt = s.clock.Now()
	updated, updateErr := s.store.Update(ctx, task, expected)
	if updateErr == nil {
		task = updated
	}

	shares, collectErr := s.collector.Collect(ctx, task.Clone())
	expected = task.Version
	task.UpdatedAt = s.clock.Now()
	if collectErr != nil {
		task.State = RecoveryFailed
		task.FailureReason = collectErr.Error()
		updated, updateErr = s.store.Update(ctx, task, expected)
		if updateErr == nil {
			task = updated
		}
		return task, fmt.Errorf("collect recovery shares: %w", collectErr)
	}
	task.State = RecoveryCompleted
	task.Shares = shares
	task.FailureReason = ""
	updated, updateErr = s.store.Update(ctx, task, expected)
	if updateErr == nil {
		task = updated
	}
	if s.events != nil {
		_ = s.events.Append(ctx, Event{
			ID: fmt.Sprintf("%s-%d", task.ID, task.Version), Kind: "recovery.completed",
			ResourceID: task.ID, Actor: "recovery-service", OccurredAt: s.clock.Now(),
			Attributes: map[string]string{"key_id": task.KeyID, "custodians": strings.Join(task.Custodians, ",")},
		})
	}
	return task.Clone(), nil
}
