package pki

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"time"
)

type CAStatus string

const (
	CAActive  CAStatus = "active"
	CARetired CAStatus = "retired"
)

type RequestStatus string

const (
	RequestPending  RequestStatus = "pending"
	RequestApproved RequestStatus = "approved"
	RequestIssued   RequestStatus = "issued"
	RequestRejected RequestStatus = "rejected"
)

type CertificateStatus string

const (
	CertValid   CertificateStatus = "valid"
	CertRevoked CertificateStatus = "revoked"
	CertExpired CertificateStatus = "expired"
)

type CertificateAuthority struct {
	ID, Name, Subject, Algorithm string
	Status                       CAStatus
	NotBefore, NotAfter          time.Time
	Serial                       uint64
	CreatedAt                    time.Time
}

func (c CertificateAuthority) Validate(now time.Time) error {
	if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("ca id and name are required")
	}
	if c.NotAfter.Before(c.NotBefore) || c.NotAfter.Before(now) {
		return fmt.Errorf("invalid ca validity")
	}
	if c.Algorithm != "RSA" && c.Algorithm != "ECDSA" {
		return fmt.Errorf("unsupported algorithm %q", c.Algorithm)
	}
	return nil
}

type CertificateTemplate struct {
	ID, Name, KeyAlgorithm string
	Validity               time.Duration
	AllowedSANTypes        []string
	EKUs                   []string
	MaxRenewals            int
	Version                int
	Active                 bool
	CreatedAt, UpdatedAt   time.Time
}

func (t CertificateTemplate) Validate() error {
	if t.ID == "" || t.Name == "" {
		return fmt.Errorf("template id and name are required")
	}
	if t.Validity <= 0 || t.Validity > 8760*time.Hour {
		return fmt.Errorf("validity must be between 1h and 1y")
	}
	if t.KeyAlgorithm != "RSA" && t.KeyAlgorithm != "ECDSA" {
		return fmt.Errorf("invalid key algorithm")
	}
	return nil
}

type CertificateRequest struct {
	ID, TenantID, CAID, TemplateID, CommonName, CSRPEM, IdempotencyKey, RejectionReason string
	SANs                                                                                []string
	Status                                                                              RequestStatus
	CreatedAt, UpdatedAt                                                                time.Time
	ApprovedAt                                                                          *time.Time
}

func (r CertificateRequest) Validate() error {
	if r.ID == "" || r.TenantID == "" || r.CAID == "" || r.TemplateID == "" {
		return fmt.Errorf("request identity fields are required")
	}
	if r.CommonName == "" {
		return fmt.Errorf("common name is required")
	}
	if len(r.SANs) > 50 {
		return fmt.Errorf("too many SANs")
	}
	for _, s := range r.SANs {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("empty SAN")
		}
		if strings.Contains(s, "/") {
			if _, _, e := net.ParseCIDR(s); e != nil {
				return fmt.Errorf("invalid IP SAN %q: %w", s, e)
			}
		}
	}
	return nil
}
func (r *CertificateRequest) Approve(now time.Time) error {
	if r.Status != RequestPending {
		return fmt.Errorf("request cannot be approved from %s", r.Status)
	}
	r.Status = RequestApproved
	r.ApprovedAt = &now
	r.UpdatedAt = now
	return nil
}
func (r *CertificateRequest) Reject(reason string, now time.Time) error {
	if r.Status != RequestPending {
		return fmt.Errorf("request cannot be rejected from %s", r.Status)
	}
	if strings.TrimSpace(reason) == "" {
		return fmt.Errorf("rejection reason required")
	}
	r.Status = RequestRejected
	r.RejectionReason = reason
	r.UpdatedAt = now
	return nil
}

type Certificate struct {
	ID, RequestID, CAID, SerialNumber, Subject, PublicKeyAlgorithm string
	SANs                                                           []string
	PEM                                                            string
	Status                                                         CertificateStatus
	NotBefore, NotAfter, RevokedAt                                 time.Time
	RevocationReason                                               string
	RenewalOf                                                      string
	CreatedAt                                                      time.Time
}

func (c Certificate) Parse() (*x509.Certificate, error) {
	b, _ := pem.Decode([]byte(c.PEM))
	if b == nil {
		return nil, fmt.Errorf("certificate PEM is invalid")
	}
	x, e := x509.ParseCertificate(b.Bytes)
	if e != nil {
		return nil, fmt.Errorf("parse certificate: %w", e)
	}
	return x, nil
}
func (c Certificate) Active(now time.Time) bool {
	return c.Status == CertValid && now.Before(c.NotAfter)
}

type Revocation struct {
	ID, CertificateID, Reason, Actor string
	CreatedAt                        time.Time
}
type OCSPStatus struct {
	SerialNumber           string
	Status                 CertificateStatus
	ThisUpdate, NextUpdate time.Time
}
type KeyRotation struct {
	ID, CAID, OldAlgorithm, NewAlgorithm, State string
	CreatedAt, CompletedAt                      time.Time
}
type TrustPolicy struct {
	ID, TenantID         string
	AllowedCAs           []string
	RequireSAN           bool
	MaxValidity          time.Duration
	CreatedAt, UpdatedAt time.Time
}

func ValidateCSRPEM(raw string) error {
	b, _ := pem.Decode([]byte(raw))
	if b == nil {
		return fmt.Errorf("CSR must be PEM encoded")
	}
	req, e := x509.ParseCertificateRequest(b.Bytes)
	if e != nil {
		return fmt.Errorf("parse CSR: %w", e)
	}
	if e = req.CheckSignature(); e != nil {
		return fmt.Errorf("CSR signature invalid: %w", e)
	}
	if req.Subject.CommonName == "" {
		return fmt.Errorf("CSR common name required")
	}
	return nil
}
