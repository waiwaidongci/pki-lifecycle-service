package pkiops

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type CeremonyState string

const (
	CeremonyDraft      CeremonyState = "draft"
	CeremonyCollecting CeremonyState = "collecting"
	CeremonyReady      CeremonyState = "ready"
	CeremonyExecuting  CeremonyState = "executing"
	CeremonyCompleted  CeremonyState = "completed"
	CeremonyAborted    CeremonyState = "aborted"
)

type CustodianPresence struct {
	CustodianID string    `json:"custodian_id"`
	Role        string    `json:"role"`
	TokenDigest string    `json:"token_digest"`
	CheckedInAt time.Time `json:"checked_in_at"`
}

type KeyCeremony struct {
	ID              string                       `json:"id"`
	AuthorityID     string                       `json:"authority_id"`
	Purpose         string                       `json:"purpose"`
	State           CeremonyState                `json:"state"`
	RequiredRoles   []string                     `json:"required_roles"`
	Presence        map[string]CustodianPresence `json:"presence"`
	ArtifactDigests []string                     `json:"artifact_digests,omitempty"`
	CreatedAt       time.Time                    `json:"created_at"`
	UpdatedAt       time.Time                    `json:"updated_at"`
	ExpiresAt       time.Time                    `json:"expires_at"`
	Version         uint64                       `json:"version"`
}

func (c KeyCeremony) Validate() error {
	if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.AuthorityID) == "" {
		return fmt.Errorf("ceremony id and authority are required")
	}
	if len(c.RequiredRoles) < 2 {
		return fmt.Errorf("ceremony requires at least two roles")
	}
	if !c.ExpiresAt.After(c.CreatedAt) {
		return fmt.Errorf("ceremony expiration must follow creation")
	}
	return nil
}

func (c KeyCeremony) PresentRoles() []string {
	set := map[string]struct{}{}
	for _, presence := range c.Presence {
		set[presence.Role] = struct{}{}
	}
	roles := make([]string, 0, len(set))
	for role := range set {
		roles = append(roles, role)
	}
	sort.Strings(roles)
	return roles
}

func (c KeyCeremony) Clone() KeyCeremony {
	c.RequiredRoles = append([]string(nil), c.RequiredRoles...)
	c.ArtifactDigests = append([]string(nil), c.ArtifactDigests...)
	presenceByID := make(map[string]CustodianPresence, len(c.Presence))
	for id, presence := range c.Presence {
		presenceByID[id] = presence
	}
	c.Presence = presenceByID
	return c
}
