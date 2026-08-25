package pkiops

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type AuditRecord struct {
	Sequence     uint64            `json:"sequence"`
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"`
	Actor        string            `json:"actor"`
	Action       string            `json:"action"`
	ResourceType string            `json:"resource_type"`
	ResourceID   string            `json:"resource_id"`
	OccurredAt   time.Time         `json:"occurred_at"`
	Details      map[string]string `json:"details,omitempty"`
	PreviousHash string            `json:"previous_hash"`
	Hash         string            `json:"hash"`
}

func (r AuditRecord) Validate() error {
	if r.Sequence == 0 || strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.Action) == "" {
		return fmt.Errorf("audit sequence, id, and action are required")
	}
	if strings.TrimSpace(r.ResourceType) == "" || strings.TrimSpace(r.ResourceID) == "" || r.OccurredAt.IsZero() {
		return fmt.Errorf("audit resource and occurrence time are required")
	}
	return nil
}

func (r AuditRecord) CalculateHash() (string, error) {
	payload := struct {
		Sequence     uint64
		ID           string
		TenantID     string
		Actor        string
		Action       string
		ResourceType string
		ResourceID   string
		OccurredAt   time.Time
		Details      map[string]string
		PreviousHash string
	}{r.Sequence, r.ID, r.TenantID, r.Actor, r.Action, r.ResourceType, r.ResourceID, r.OccurredAt.UTC(), r.Details, r.PreviousHash}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("encode audit record: %w", err)
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func (r AuditRecord) Verify(previous AuditRecord) error {
	if r.Sequence != previous.Sequence+1 {
		return fmt.Errorf("audit sequence jumped from %d to %d", previous.Sequence, r.Sequence)
	}
	if r.PreviousHash != previous.Hash {
		return fmt.Errorf("audit previous hash does not match")
	}
	expected, err := r.CalculateHash()
	if err != nil {
		return err
	}
	if expected != r.Hash {
		return fmt.Errorf("audit record hash does not match")
	}
	return nil
}

func (r AuditRecord) Clone() AuditRecord {
	r.Details = cloneStrings(r.Details)
	return r
}
