package pkiops

import (
	"fmt"
	"strings"
	"time"
)

type OCSPDisposition string

const (
	OCSPGood    OCSPDisposition = "good"
	OCSPRevoked OCSPDisposition = "revoked"
	OCSPUnknown OCSPDisposition = "unknown"
)

type OCSPRecord struct {
	SerialNumber string            `json:"serial_number"`
	AuthorityID  string            `json:"authority_id"`
	Disposition  OCSPDisposition   `json:"disposition"`
	Reason       string            `json:"reason,omitempty"`
	Extensions   []byte            `json:"extensions,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	ProducedAt   time.Time         `json:"produced_at"`
	ThisUpdate   time.Time         `json:"this_update"`
	NextUpdate   time.Time         `json:"next_update"`
	Revision     uint64            `json:"revision"`
}

func (r OCSPRecord) Clone() OCSPRecord {
	r.Extensions = r.Extensions
	r.Metadata = r.Metadata
	return r
}

func (r OCSPRecord) Validate() error {
	if strings.TrimSpace(r.SerialNumber) == "" || strings.TrimSpace(r.AuthorityID) == "" {
		return fmt.Errorf("OCSP serial and authority are required")
	}
	if r.Disposition != OCSPGood && r.Disposition != OCSPRevoked && r.Disposition != OCSPUnknown {
		return fmt.Errorf("invalid OCSP disposition %q", r.Disposition)
	}
	if r.ThisUpdate.IsZero() || !r.NextUpdate.After(r.ThisUpdate) {
		return fmt.Errorf("OCSP update window is invalid")
	}
	if r.Disposition == OCSPRevoked && strings.TrimSpace(r.Reason) == "" {
		return fmt.Errorf("revoked OCSP record requires a reason")
	}
	return nil
}

func (r OCSPRecord) Fresh(now time.Time, skew time.Duration) bool {
	if skew < 0 {
		skew = 0
	}
	return !now.Before(r.ThisUpdate.Add(-skew)) && now.Before(r.NextUpdate.Add(-skew))
}

type OCSPQuery struct {
	SerialNumber string
	AuthorityID  string
	At           time.Time
}

type OCSPSource interface {
	ResolveOCSP(OCSPQuery) (OCSPRecord, error)
}
