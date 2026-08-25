package pkiops

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type ApprovalState string

const (
	ApprovalPending   ApprovalState = "pending"
	ApprovalSatisfied ApprovalState = "satisfied"
	ApprovalRejected  ApprovalState = "rejected"
	ApprovalExpired   ApprovalState = "expired"
)

type ApprovalVote struct {
	Actor     string    `json:"actor"`
	Role      string    `json:"role"`
	Decision  string    `json:"decision"`
	Comment   string    `json:"comment,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type ApprovalRequest struct {
	ID            string                  `json:"id"`
	TenantID      string                  `json:"tenant_id"`
	CertificateID string                  `json:"certificate_id"`
	Operation     string                  `json:"operation"`
	RequiredVotes int                     `json:"required_votes"`
	RequiredRoles []string                `json:"required_roles"`
	Votes         map[string]ApprovalVote `json:"votes"`
	State         ApprovalState           `json:"state"`
	CreatedAt     time.Time               `json:"created_at"`
	ExpiresAt     time.Time               `json:"expires_at"`
	UpdatedAt     time.Time               `json:"updated_at"`
	Version       uint64                  `json:"version"`
}

func (r ApprovalRequest) Validate() error {
	if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.TenantID) == "" {
		return fmt.Errorf("approval id and tenant are required")
	}
	if r.RequiredVotes < 1 || r.RequiredVotes > 10 {
		return fmt.Errorf("required votes must be between one and ten")
	}
	if !r.ExpiresAt.After(r.CreatedAt) {
		return fmt.Errorf("approval expiration must follow creation")
	}
	return nil
}

func (r ApprovalRequest) ApprovedActors() []string {
	actors := make([]string, 0, len(r.Votes))
	for actor, vote := range r.Votes {
		if vote.Decision == "approve" {
			actors = append(actors, actor)
		}
	}
	sort.Strings(actors)
	return actors
}

func (r ApprovalRequest) Clone() ApprovalRequest {
	r.RequiredRoles = append([]string(nil), r.RequiredRoles...)
	votes := make(map[string]ApprovalVote, len(r.Votes))
	for actor, vote := range r.Votes {
		votes[actor] = vote
	}
	r.Votes = votes
	return r
}
