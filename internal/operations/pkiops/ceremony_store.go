package pkiops

import (
	"context"
	"fmt"
	"sort"
	"sync"
)

type CeremonyStore interface {
	CreateCeremony(context.Context, KeyCeremony) error
	LoadCeremony(context.Context, string) (KeyCeremony, error)
	UpdateCeremony(context.Context, KeyCeremony, uint64) error
	ListCeremonies(context.Context, CeremonyState) ([]KeyCeremony, error)
}

type MemoryCeremonyStore struct {
	mu         sync.RWMutex
	ceremonies map[string]KeyCeremony
}

func NewMemoryCeremonyStore() *MemoryCeremonyStore {
	return &MemoryCeremonyStore{ceremonies: map[string]KeyCeremony{}}
}

func (s *MemoryCeremonyStore) CreateCeremony(_ context.Context, ceremony KeyCeremony) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.ceremonies[ceremony.ID]; exists {
		return conflict("create ceremony", ceremony.ID, "identifier already exists")
	}
	ceremony.Version = 1
	s.ceremonies[ceremony.ID] = ceremony.Clone()
	return nil
}

func (s *MemoryCeremonyStore) LoadCeremony(_ context.Context, id string) (KeyCeremony, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ceremony, ok := s.ceremonies[id]
	if !ok {
		return KeyCeremony{}, wrapOperation("load ceremony", id, ErrNotFound)
	}
	return ceremony.Clone(), nil
}

func (s *MemoryCeremonyStore) UpdateCeremony(_ context.Context, ceremony KeyCeremony, expected uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.ceremonies[ceremony.ID]
	if !ok {
		return wrapOperation("update ceremony", ceremony.ID, ErrNotFound)
	}
	if current.Version != expected {
		return conflict("update ceremony", ceremony.ID, fmt.Sprintf("version is %d, expected %d", current.Version, expected))
	}
	ceremony.Version = expected + 1
	s.ceremonies[ceremony.ID] = ceremony.Clone()
	return nil
}

func (s *MemoryCeremonyStore) ListCeremonies(_ context.Context, state CeremonyState) ([]KeyCeremony, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]KeyCeremony, 0, len(s.ceremonies))
	for _, ceremony := range s.ceremonies {
		if state == "" || ceremony.State == state {
			result = append(result, ceremony.Clone())
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].CreatedAt.Before(result[j].CreatedAt) })
	return result, nil
}
