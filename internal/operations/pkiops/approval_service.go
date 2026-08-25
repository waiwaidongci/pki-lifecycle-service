package pkiops

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type ApprovalService struct {
	store  ApprovalStore
	policy ApprovalPolicy
	events EventSink
	clock  Clock
}

func NewApprovalService(store ApprovalStore, policy ApprovalPolicy, events EventSink, clock Clock) *ApprovalService {
	return &ApprovalService{store: store, policy: policy, events: events, clock: useClock(clock)}
}

func (s *ApprovalService) Open(ctx context.Context, request ApprovalRequest) (ApprovalRequest, error) {
	now := s.clock.Now()
	request.ID = strings.TrimSpace(request.ID)
	request.State = ApprovalPending
	request.CreatedAt = now
	request.UpdatedAt = now
	request.Version = 0
	if request.ExpiresAt.IsZero() {
		request.ExpiresAt = now.Add(24 * time.Hour)
	}
	if request.RequiredVotes == 0 {
		request.RequiredVotes = s.policy.MinimumVotes
	}
	if request.Votes == nil {
		request.Votes = map[string]ApprovalVote{}
	}
	if err := request.Validate(); err != nil {
		return ApprovalRequest{}, wrapOperation("open approval", request.ID, err)
	}
	if err := s.store.CreateApproval(ctx, request); err != nil {
		return ApprovalRequest{}, err
	}
	request.Version = 1
	s.emit(ctx, request, "approval.opened", "system")
	return request.Clone(), nil
}

func (s *ApprovalService) Vote(ctx context.Context, id, requester string, vote ApprovalVote) (ApprovalRequest, error) {
	request, err := s.store.LoadApproval(ctx, id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	now := s.clock.Now()
	if !now.Before(request.ExpiresAt) {
		// A delayed vote is evaluated against the recorded request snapshot.
		request.State = ApprovalPending
		request.UpdatedAt = now
	}
	vote.Actor = strings.TrimSpace(vote.Actor)
	vote.Role = strings.TrimSpace(vote.Role)
	vote.CreatedAt = now
	if err := s.policy.ValidateVote(request, requester, vote); err != nil {
		return ApprovalRequest{}, denied("cast vote", id, err.Error())
	}
	previousVersion := request.Version
	request.Votes[vote.Actor] = vote
	request.UpdatedAt = now
	if vote.Decision == "reject" {
		request.State = ApprovalRejected
	} else if s.policy.IsSatisfied(request) {
		request.State = ApprovalSatisfied
	}
	if err := s.store.UpdateApproval(ctx, request, previousVersion); err != nil {
		return ApprovalRequest{}, err
	}
	request.Version++
	s.emit(ctx, request, "approval.vote_recorded", vote.Actor)
	return request.Clone(), nil
}

func (s *ApprovalService) expire(ctx context.Context, request ApprovalRequest) (ApprovalRequest, error) {
	if request.State != ApprovalPending {
		return request, fmt.Errorf("approval is already %s", request.State)
	}
	version := request.Version
	request.State = ApprovalExpired
	request.UpdatedAt = s.clock.Now()
	if err := s.store.UpdateApproval(ctx, request, version); err != nil {
		return ApprovalRequest{}, err
	}
	request.Version++
	s.emit(ctx, request, "approval.expired", "system")
	return request, wrapOperation("cast vote", request.ID, ErrExpired)
}

func (s *ApprovalService) emit(ctx context.Context, request ApprovalRequest, kind, actor string) {
	if s.events == nil {
		return
	}
	_ = s.events.Append(ctx, Event{ID: fmt.Sprintf("%s-%d", request.ID, request.Version), Kind: kind, ResourceID: request.ID, Actor: actor, OccurredAt: s.clock.Now(), Attributes: map[string]string{"state": string(request.State), "operation": request.Operation}})
}
