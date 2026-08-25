package pkiops

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

type EnrollmentState string

const (
	EnrollmentPending    EnrollmentState = "pending"
	EnrollmentAuthorized EnrollmentState = "authorized"
	EnrollmentIssued     EnrollmentState = "issued"
	EnrollmentDenied     EnrollmentState = "denied"
	EnrollmentExpired    EnrollmentState = "expired"
)

type EnrollmentChallenge struct {
	Type       string    `json:"type"`
	Identifier string    `json:"identifier"`
	Token      string    `json:"token"`
	Completed  bool      `json:"completed"`
	CheckedAt  time.Time `json:"checked_at,omitempty"`
}

type Enrollment struct {
	ID              string                         `json:"id"`
	TenantID        string                         `json:"tenant_id"`
	ProfileID       string                         `json:"profile_id"`
	CommonName      string                         `json:"common_name"`
	SANs            []string                       `json:"sans"`
	PublicKeyDigest string                         `json:"public_key_digest"`
	State           EnrollmentState                `json:"state"`
	Challenges      map[string]EnrollmentChallenge `json:"challenges"`
	CertificateID   string                         `json:"certificate_id,omitempty"`
	DenialReason    string                         `json:"denial_reason,omitempty"`
	CreatedAt       time.Time                      `json:"created_at"`
	UpdatedAt       time.Time                      `json:"updated_at"`
	ExpiresAt       time.Time                      `json:"expires_at"`
	Version         uint64                         `json:"version"`
	operationCtx    context.Context
}

func (e Enrollment) Validate() error {
	if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.TenantID) == "" || strings.TrimSpace(e.ProfileID) == "" {
		return fmt.Errorf("enrollment identity fields are required")
	}
	if strings.TrimSpace(e.CommonName) == "" || strings.TrimSpace(e.PublicKeyDigest) == "" {
		return fmt.Errorf("common name and public key digest are required")
	}
	if !e.ExpiresAt.After(e.CreatedAt) {
		return fmt.Errorf("enrollment expiration must follow creation")
	}
	for _, san := range e.SANs {
		if strings.Contains(san, "/") {
			if _, _, err := net.ParseCIDR(san); err != nil {
				return fmt.Errorf("invalid SAN %q: %w", san, err)
			}
		}
	}
	return nil
}

func (e Enrollment) ChallengesComplete() bool {
	if len(e.Challenges) == 0 {
		return false
	}
	for _, challenge := range e.Challenges {
		if !challenge.Completed {
			return false
		}
	}
	return true
}

func (e Enrollment) Clone() Enrollment {
	e.SANs = append([]string(nil), e.SANs...)
	sort.Strings(e.SANs)
	challenges := make(map[string]EnrollmentChallenge, len(e.Challenges))
	for key, challenge := range e.Challenges {
		challenges[key] = challenge
	}
	e.Challenges = challenges
	return e
}
