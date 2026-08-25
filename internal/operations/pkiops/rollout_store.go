package pkiops

import (
	"context"
	"fmt"
	"sort"
	"sync"
)

type RolloutStore interface {
	CreateRollout(context.Context, TrustRollout) error
	LoadRollout(context.Context, string) (TrustRollout, error)
	UpdateRollout(context.Context, TrustRollout, uint64) error
	ListRollouts(context.Context, RolloutState) ([]TrustRollout, error)
}

type MemoryRolloutStore struct {
	mu       sync.RWMutex
	rollouts map[string]TrustRollout
}

func NewMemoryRolloutStore() *MemoryRolloutStore {
	return &MemoryRolloutStore{rollouts: map[string]TrustRollout{}}
}

func (s *MemoryRolloutStore) CreateRollout(_ context.Context, rollout TrustRollout) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.rollouts[rollout.ID]; exists {
		return conflict("create rollout", rollout.ID, "identifier already exists")
	}
	rollout.Version = 1
	s.rollouts[rollout.ID] = rollout.Clone()
	return nil
}

func (s *MemoryRolloutStore) LoadRollout(_ context.Context, id string) (TrustRollout, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rollout, ok := s.rollouts[id]
	if !ok {
		return TrustRollout{}, wrapOperation("load rollout", id, ErrNotFound)
	}
	return rollout.Clone(), nil
}

func (s *MemoryRolloutStore) UpdateRollout(_ context.Context, rollout TrustRollout, expected uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.rollouts[rollout.ID]
	if !ok {
		return wrapOperation("update rollout", rollout.ID, ErrNotFound)
	}
	if current.Version != expected {
		return conflict("update rollout", rollout.ID, fmt.Sprintf("version is %d, expected %d", current.Version, expected))
	}
	rollout.Version = expected + 1
	s.rollouts[rollout.ID] = rollout.Clone()
	return nil
}

func (s *MemoryRolloutStore) ListRollouts(_ context.Context, state RolloutState) ([]TrustRollout, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]TrustRollout, 0, len(s.rollouts))
	for _, rollout := range s.rollouts {
		if state == "" || rollout.State == state {
			result = append(result, rollout.Clone())
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].CreatedAt.Before(result[j].CreatedAt) })
	return result, nil
}
