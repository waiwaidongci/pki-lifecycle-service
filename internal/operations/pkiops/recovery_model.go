package pkiops

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type RecoveryState string

const (
	RecoveryPending   RecoveryState = "pending"
	RecoveryRunning   RecoveryState = "running"
	RecoveryCompleted RecoveryState = "completed"
	RecoveryFailed    RecoveryState = "failed"
)

type RecoveryTask struct {
	ID            string            `json:"id"`
	KeyID         string            `json:"key_id"`
	Custodians    []string          `json:"custodians"`
	Shares        map[string]string `json:"shares,omitempty"`
	State         RecoveryState     `json:"state"`
	FailureReason string            `json:"failure_reason,omitempty"`
	Version       uint64            `json:"version"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

func (t RecoveryTask) Validate() error {
	if strings.TrimSpace(t.ID) == "" || strings.TrimSpace(t.KeyID) == "" {
		return fmt.Errorf("recovery task identity is required")
	}
	if len(t.Custodians) < 2 {
		return fmt.Errorf("recovery requires at least two custodians")
	}
	seen := make(map[string]struct{}, len(t.Custodians))
	for _, custodian := range t.Custodians {
		custodian = strings.TrimSpace(custodian)
		if custodian == "" {
			return fmt.Errorf("recovery custodian is required")
		}
		if _, exists := seen[custodian]; exists {
			return fmt.Errorf("recovery custodian %s is duplicated", custodian)
		}
		seen[custodian] = struct{}{}
	}
	return nil
}

func (t RecoveryTask) Clone() RecoveryTask {
	t.Custodians = append([]string(nil), t.Custodians...)
	sort.Strings(t.Custodians)
	shares := make(map[string]string, len(t.Shares))
	for custodian, share := range t.Shares {
		shares[custodian] = share
	}
	t.Shares = shares
	return t
}
