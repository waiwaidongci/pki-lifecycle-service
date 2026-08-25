package pkiops

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

type TransparencyState string

const (
	TransparencyPending   TransparencyState = "pending"
	TransparencySubmitted TransparencyState = "submitted"
	TransparencyIncluded  TransparencyState = "included"
	TransparencyRejected  TransparencyState = "rejected"
)

type TransparencyEntry struct {
	ID              string            `json:"id"`
	CertificateID   string            `json:"certificate_id"`
	LogID           string            `json:"log_id"`
	LeafDigest      string            `json:"leaf_digest"`
	State           TransparencyState `json:"state"`
	SignedTimestamp string            `json:"signed_timestamp,omitempty"`
	TreeSize        uint64            `json:"tree_size,omitempty"`
	LeafIndex       uint64            `json:"leaf_index,omitempty"`
	InclusionProof  []string          `json:"inclusion_proof,omitempty"`
	LastError       string            `json:"last_error,omitempty"`
	SubmittedAt     time.Time         `json:"submitted_at,omitempty"`
	IncludedAt      time.Time         `json:"included_at,omitempty"`
	NextCheckAt     time.Time         `json:"next_check_at,omitempty"`
	Version         uint64            `json:"version"`
}

func NewTransparencyEntry(id, certificateID, logID string, certificateDER []byte) (TransparencyEntry, error) {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(certificateID) == "" || strings.TrimSpace(logID) == "" {
		return TransparencyEntry{}, fmt.Errorf("entry, certificate, and log identifiers are required")
	}
	if len(certificateDER) == 0 {
		return TransparencyEntry{}, fmt.Errorf("certificate bytes are required")
	}
	digest := sha256.Sum256(certificateDER)
	return TransparencyEntry{ID: id, CertificateID: certificateID, LogID: logID, LeafDigest: hex.EncodeToString(digest[:]), State: TransparencyPending}, nil
}

func (e TransparencyEntry) Validate() error {
	if e.ID == "" || e.CertificateID == "" || e.LogID == "" || e.LeafDigest == "" {
		return fmt.Errorf("transparency entry identity is incomplete")
	}
	if _, err := hex.DecodeString(e.LeafDigest); err != nil {
		return fmt.Errorf("leaf digest is invalid: %w", err)
	}
	return nil
}

func (e TransparencyEntry) Clone() TransparencyEntry {
	e.InclusionProof = append([]string(nil), e.InclusionProof...)
	return e
}
