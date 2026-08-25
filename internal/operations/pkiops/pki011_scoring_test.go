package pkiops

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestPKI011VoteSnapshotIsolated(t *testing.T) {
	request := ApprovalRequest{
		ID: "approval-011",
		Votes: map[string]ApprovalVote{
			"alice": {Actor: "alice", Role: "security", Decision: "approve"},
		},
	}
	snapshot := request.Clone()
	snapshot.Votes["bob"] = ApprovalVote{Actor: "bob", Role: "operations", Decision: "approve"}
	delete(snapshot.Votes, "alice")
	if len(request.Votes) != 1 || request.Votes["alice"].Actor != "alice" {
		t.Fatalf("mutating a returned approval snapshot changed the source: %#v", request.Votes)
	}
}

func TestPKI011QuorumRequiresDistinctRoles(t *testing.T) {
	policy := NewApprovalPolicy(2, []string{"security", "operations"})
	request := ApprovalRequest{
		RequiredVotes: 2,
		RequiredRoles: []string{"security", "operations"},
		Votes: map[string]ApprovalVote{
			"alice": {Actor: "alice", Role: "security", Decision: "approve"},
			"amy":   {Actor: "amy", Role: "security", Decision: "approve"},
		},
	}
	if policy.IsSatisfied(request) {
		t.Fatal("two votes from one role must not satisfy a two-role approval")
	}
	request.Votes["bob"] = ApprovalVote{Actor: "bob", Role: "operations", Decision: "approve"}
	if !policy.IsSatisfied(request) {
		t.Fatal("the required distinct roles should satisfy quorum")
	}
}

func TestPKI011RejectedApprovalCannotAdvance(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryApprovalStore()
	rejected := ApprovalRequest{
		ID: "approval-rejected-011", TenantID: "tenant", CertificateID: "cert",
		Operation: "revoke", RequiredVotes: 1, Votes: map[string]ApprovalVote{},
		State: ApprovalRejected, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := store.CreateApproval(ctx, rejected); err != nil {
		t.Fatal(err)
	}
	rejected.Version = 1
	rejected.State = ApprovalSatisfied
	if err := store.UpdateApproval(ctx, rejected, 1); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("rejected approval advanced to satisfied, error=%v", err)
	}
	stored, err := store.LoadApproval(ctx, rejected.ID)
	if err != nil || stored.State != ApprovalRejected {
		t.Fatalf("stored terminal state=%s err=%v", stored.State, err)
	}
}

func TestPKI011ExpiredApprovalRejectsLateVote(t *testing.T) {
	ctx := context.Background()
	clock := NewManualClock(time.Date(2026, 8, 25, 8, 0, 0, 0, time.UTC))
	store := NewMemoryApprovalStore()
	service := NewApprovalService(store, NewApprovalPolicy(1, []string{"security"}), nil, clock)
	request, err := service.Open(ctx, ApprovalRequest{
		ID: "approval-expired-011", TenantID: "tenant", CertificateID: "cert",
		Operation: "revoke", RequiredVotes: 1, ExpiresAt: clock.Now().Add(time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Second)
	_, err = service.Vote(ctx, request.ID, "requester", ApprovalVote{Actor: "alice", Role: "security", Decision: "approve"})
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("late vote error=%v, want ErrExpired", err)
	}
	stored, loadErr := store.LoadApproval(ctx, request.ID)
	if loadErr != nil || stored.State != ApprovalExpired {
		t.Fatalf("expired approval state=%s err=%v", stored.State, loadErr)
	}
}
