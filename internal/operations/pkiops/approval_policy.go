package pkiops

import (
	"fmt"
	"sort"
	"strings"
)

type ApprovalPolicy struct {
	MinimumVotes    int
	AllowedRoles    map[string]struct{}
	SeparationRoles map[string]string
	AllowSelfVote   bool
}

func NewApprovalPolicy(minimum int, roles []string) ApprovalPolicy {
	allowed := make(map[string]struct{}, len(roles))
	for _, role := range roles {
		role = strings.TrimSpace(role)
		if role != "" {
			allowed[role] = struct{}{}
		}
	}
	return ApprovalPolicy{MinimumVotes: minimum, AllowedRoles: allowed, SeparationRoles: map[string]string{}}
}

func (p ApprovalPolicy) ValidateVote(request ApprovalRequest, requester string, vote ApprovalVote) error {
	if request.State != ApprovalPending {
		return fmt.Errorf("%w: approval is %s", ErrInvalidTransition, request.State)
	}
	if vote.Decision != "approve" && vote.Decision != "reject" {
		return fmt.Errorf("decision must be approve or reject")
	}
	if !p.AllowSelfVote && vote.Actor == requester {
		return fmt.Errorf("requester cannot vote on own operation")
	}
	if len(p.AllowedRoles) > 0 {
		if _, ok := p.AllowedRoles[vote.Role]; !ok {
			return fmt.Errorf("role %s is not allowed to vote", vote.Role)
		}
	}
	for actor, previous := range request.Votes {
		if actor == vote.Actor {
			return fmt.Errorf("actor already voted")
		}
		if separated, ok := p.SeparationRoles[previous.Role]; ok && separated == vote.Role {
			return fmt.Errorf("roles %s and %s cannot satisfy the same approval", previous.Role, vote.Role)
		}
	}
	return nil
}

func (p ApprovalPolicy) IsSatisfied(request ApprovalRequest) bool {
	minimum := p.MinimumVotes
	if request.RequiredVotes > minimum {
		minimum = request.RequiredVotes
	}
	roles := map[string]struct{}{}
	count := 0
	for _, vote := range request.Votes {
		if vote.Decision == "approve" {
			count++
			roles[vote.Role] = struct{}{}
		}
	}
	for _, role := range request.RequiredRoles {
		if _, ok := roles[role]; !ok {
			return false
		}
	}
	return count >= minimum
}

func (p ApprovalPolicy) Roles() []string {
	roles := make([]string, 0, len(p.AllowedRoles))
	for role := range p.AllowedRoles {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	return roles
}
