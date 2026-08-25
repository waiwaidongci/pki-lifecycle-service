package pkiops

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

type TransparencyStore interface {
	CreateTransparencyEntry(context.Context, TransparencyEntry) error
	LoadTransparencyEntry(context.Context, string) (TransparencyEntry, error)
	UpdateTransparencyEntry(context.Context, TransparencyEntry, uint64) error
	DueTransparencyEntries(context.Context, time.Time, int) ([]TransparencyEntry, error)
}

type MemoryTransparencyStore struct {
	mu      sync.RWMutex
	entries map[string]TransparencyEntry
}

func NewMemoryTransparencyStore() *MemoryTransparencyStore {
	return &MemoryTransparencyStore{entries: map[string]TransparencyEntry{}}
}

func (s *MemoryTransparencyStore) CreateTransparencyEntry(_ context.Context, entry TransparencyEntry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.entries[entry.ID]; exists {
		return conflict("create transparency entry", entry.ID, "identifier already exists")
	}
	entry.Version = 1
	s.entries[entry.ID] = entry.Clone()
	return nil
}

func (s *MemoryTransparencyStore) LoadTransparencyEntry(_ context.Context, id string) (TransparencyEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.entries[id]
	if !ok {
		return TransparencyEntry{}, wrapOperation("load transparency entry", id, ErrNotFound)
	}
	return entry.Clone(), nil
}

func (s *MemoryTransparencyStore) UpdateTransparencyEntry(_ context.Context, entry TransparencyEntry, expected uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.entries[entry.ID]
	if !ok {
		return wrapOperation("update transparency entry", entry.ID, ErrNotFound)
	}
	if current.Version != expected {
		return conflict("update transparency entry", entry.ID, fmt.Sprintf("version is %d, expected %d", current.Version, expected))
	}
	entry.Version = expected + 1
	s.entries[entry.ID] = entry.Clone()
	return nil
}

func (s *MemoryTransparencyStore) DueTransparencyEntries(_ context.Context, now time.Time, limit int) ([]TransparencyEntry, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit < 1 {
		limit = len(s.entries)
	}
	result := make([]TransparencyEntry, 0, limit)
	for _, entry := range s.entries {
		if entry.State == TransparencySubmitted && !entry.NextCheckAt.After(now) {
			result = append(result, entry.Clone())
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].NextCheckAt.Before(result[j].NextCheckAt) })
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}
