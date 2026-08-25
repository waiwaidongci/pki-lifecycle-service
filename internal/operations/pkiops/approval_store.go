package pkiops

import (
	"context"
	"fmt"
	"sort"
	"sync"
)

type ApprovalStore interface {
	CreateApproval(context.Context, ApprovalRequest) error
	LoadApproval(context.Context, string) (ApprovalRequest, error)
	UpdateApproval(context.Context, ApprovalRequest, uint64) error
	ListApprovals(context.Context, string, ApprovalState) ([]ApprovalRequest, error)
}

type MemoryApprovalStore struct {
	mu       sync.RWMutex
	requests map[string]ApprovalRequest
}

func NewMemoryApprovalStore() *MemoryApprovalStore {
	return &MemoryApprovalStore{requests: map[string]ApprovalRequest{}}
}

func (s *MemoryApprovalStore) CreateApproval(_ context.Context, request ApprovalRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.requests[request.ID]; exists {
		return conflict("create approval", request.ID, "identifier already exists")
	}
	request.Version = 1
	s.requests[request.ID] = request.Clone()
	return nil
}

func (s *MemoryApprovalStore) LoadApproval(_ context.Context, id string) (ApprovalRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	request, ok := s.requests[id]
	if !ok {
		return ApprovalRequest{}, wrapOperation("load approval", id, ErrNotFound)
	}
	return request.Clone(), nil
}

func (s *MemoryApprovalStore) UpdateApproval(_ context.Context, request ApprovalRequest, expected uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.requests[request.ID]
	if !ok {
		return wrapOperation("update approval", request.ID, ErrNotFound)
	}
	if current.Version != expected {
		return conflict("update approval", request.ID, fmt.Sprintf("version is %d, expected %d", current.Version, expected))
	}
	request.Version = expected + 1
	s.requests[request.ID] = request.Clone()
	return nil
}

func (s *MemoryApprovalStore) ListApprovals(_ context.Context, tenant string, state ApprovalState) ([]ApprovalRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]ApprovalRequest, 0, len(s.requests))
	for _, request := range s.requests {
		if (tenant == "" || request.TenantID == tenant) && (state == "" || request.State == state) {
			result = append(result, request.Clone())
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].CreatedAt.Before(result[j].CreatedAt) })
	return result, nil
}
