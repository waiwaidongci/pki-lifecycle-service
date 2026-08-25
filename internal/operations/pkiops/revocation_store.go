package pkiops

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

type RevocationStore interface {
	CreateRevocationJob(context.Context, RevocationJob) error
	LoadRevocationJob(context.Context, string) (RevocationJob, error)
	UpdateRevocationJob(context.Context, RevocationJob, uint64) error
	DueRevocationJobs(context.Context, time.Time, int) ([]RevocationJob, error)
}

type MemoryRevocationStore struct {
	mu   sync.RWMutex
	jobs map[string]RevocationJob
}

func NewMemoryRevocationStore() *MemoryRevocationStore {
	return &MemoryRevocationStore{jobs: map[string]RevocationJob{}}
}

func (s *MemoryRevocationStore) CreateRevocationJob(_ context.Context, job RevocationJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.jobs[job.ID]; exists {
		return conflict("create revocation job", job.ID, "identifier already exists")
	}
	job.Version = 1
	s.jobs[job.ID] = job.Clone()
	return nil
}

func (s *MemoryRevocationStore) LoadRevocationJob(_ context.Context, id string) (RevocationJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	job, ok := s.jobs[id]
	if !ok {
		return RevocationJob{}, wrapOperation("load revocation job", id, ErrNotFound)
	}
	return job.Clone(), nil
}

func (s *MemoryRevocationStore) UpdateRevocationJob(_ context.Context, job RevocationJob, expected uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.jobs[job.ID]
	if !ok {
		return wrapOperation("update revocation job", job.ID, ErrNotFound)
	}
	if current.Version != expected {
		return conflict("update revocation job", job.ID, fmt.Sprintf("version is %d, expected %d", current.Version, expected))
	}
	job.Version = expected + 1
	s.jobs[job.ID] = job.Clone()
	return nil
}

func (s *MemoryRevocationStore) DueRevocationJobs(_ context.Context, now time.Time, limit int) ([]RevocationJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 {
		limit = len(s.jobs)
	}
	result := make([]RevocationJob, 0, limit)
	for _, job := range s.jobs {
		if job.State != RevocationPublished && !job.NextAttemptAt.After(now) {
			result = append(result, job.Clone())
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].NextAttemptAt.Before(result[j].NextAttemptAt) })
	if len(result) > limit {
		result = result[:limit]
	}
	return result, nil
}
