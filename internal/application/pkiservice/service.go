package pkiservice

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
)

type Repository interface {
	SaveCA(context.Context, pki.CertificateAuthority) error
	ListCAs(context.Context) ([]pki.CertificateAuthority, error)
	SaveTemplate(context.Context, pki.CertificateTemplate) error
	ListTemplates(context.Context) ([]pki.CertificateTemplate, error)
	SaveRequest(context.Context, pki.CertificateRequest) error
	GetRequest(context.Context, string) (pki.CertificateRequest, error)
	ListRequests(context.Context) ([]pki.CertificateRequest, error)
	SaveCertificate(context.Context, pki.Certificate) error
	GetCertificate(context.Context, string) (pki.Certificate, error)
	ListCertificates(context.Context) ([]pki.Certificate, error)
	SaveRevocation(context.Context, pki.Revocation) error
}
type Service struct {
	repo Repository
	mu   sync.Mutex
	now  func() time.Time
}

func New(repo Repository) *Service { return &Service{repo: repo, now: time.Now} }
func (s *Service) CreateCA(ctx context.Context, ca pki.CertificateAuthority) (pki.CertificateAuthority, error) {
	if ca.ID == "" {
		ca.ID = fmt.Sprintf("ca-%d", s.now().UnixNano())
	}
	if ca.CreatedAt.IsZero() {
		ca.CreatedAt = s.now()
	}
	if ca.Status == "" {
		ca.Status = pki.CAActive
	}
	if ca.NotBefore.IsZero() {
		ca.NotBefore = s.now()
	}
	if ca.NotAfter.IsZero() {
		ca.NotAfter = ca.NotBefore.AddDate(1, 0, 0)
	}
	if err := ca.Validate(s.now()); err != nil {
		return ca, err
	}
	return ca, s.repo.SaveCA(ctx, ca)
}
func (s *Service) ListCAs(ctx context.Context) ([]pki.CertificateAuthority, error) {
	return s.repo.ListCAs(ctx)
}
func (s *Service) CreateTemplate(ctx context.Context, t pki.CertificateTemplate) (pki.CertificateTemplate, error) {
	if t.ID == "" {
		t.ID = fmt.Sprintf("tpl-%d", s.now().UnixNano())
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = s.now()
	}
	t.UpdatedAt = s.now()
	if t.Version == 0 {
		t.Version = 1
	}
	if !t.Active {
		t.Active = true
	}
	if err := t.Validate(); err != nil {
		return t, err
	}
	return t, s.repo.SaveTemplate(ctx, t)
}
func (s *Service) ListTemplates(ctx context.Context) ([]pki.CertificateTemplate, error) {
	return s.repo.ListTemplates(ctx)
}
func (s *Service) Submit(ctx context.Context, r pki.CertificateRequest) (pki.CertificateRequest, error) {
	if r.ID == "" {
		r.ID = fmt.Sprintf("req-%d", s.now().UnixNano())
	}
	if r.Status == "" {
		r.Status = pki.RequestPending
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = s.now()
	}
	r.UpdatedAt = r.CreatedAt
	if err := r.Validate(); err != nil {
		return r, err
	}
	return r, s.repo.SaveRequest(ctx, r)
}
func (s *Service) Requests(ctx context.Context) ([]pki.CertificateRequest, error) {
	return s.repo.ListRequests(ctx)
}
func (s *Service) Approve(ctx context.Context, id string) (pki.CertificateRequest, error) {
	r, e := s.repo.GetRequest(ctx, id)
	if e != nil {
		return r, e
	}
	if e = r.Approve(s.now()); e != nil {
		return r, e
	}
	return r, s.repo.SaveRequest(ctx, r)
}
func (s *Service) Reject(ctx context.Context, id, reason string) (pki.CertificateRequest, error) {
	r, e := s.repo.GetRequest(ctx, id)
	if e != nil {
		return r, e
	}
	if e = r.Reject(reason, s.now()); e != nil {
		return r, e
	}
	return r, s.repo.SaveRequest(ctx, r)
}
func (s *Service) Issue(ctx context.Context, id string) (pki.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, e := s.repo.GetRequest(ctx, id)
	if e != nil {
		return pki.Certificate{}, e
	}
	if r.Status != pki.RequestApproved {
		return pki.Certificate{}, fmt.Errorf("request %s is not approved", id)
	}
	now := s.now()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := pkix.Name{CommonName: r.CommonName}
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial, Subject: tmpl, NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour), DNSNames: r.SANs}, &x509.Certificate{SerialNumber: serial, Subject: tmpl, NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour)}, &key.PublicKey, key)
	cert := pki.Certificate{ID: fmt.Sprintf("crt-%d", now.UnixNano()), RequestID: r.ID, CAID: r.CAID, SerialNumber: serial.String(), Subject: r.CommonName, SANs: r.SANs, PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Status: pki.CertValid, NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour), CreatedAt: now, PublicKeyAlgorithm: "RSA"}
	r.Status = pki.RequestIssued
	r.UpdatedAt = now
	if e = s.repo.SaveRequest(ctx, r); e != nil {
		return cert, fmt.Errorf("update request: %w", e)
	}
	if e = s.repo.SaveCertificate(ctx, cert); e != nil {
		return cert, fmt.Errorf("save certificate: %w", e)
	}
	return cert, nil
}
func (s *Service) Certificates(ctx context.Context) ([]pki.Certificate, error) {
	return s.repo.ListCertificates(ctx)
}
func (s *Service) Revoke(ctx context.Context, id, reason, actor string) (pki.Certificate, error) {
	c, e := s.repo.GetCertificate(ctx, id)
	if e != nil {
		return c, e
	}
	if !c.Active(s.now()) {
		return c, fmt.Errorf("certificate is not active")
	}
	c.Status = pki.CertRevoked
	c.RevocationReason = strings.TrimSpace(reason)
	c.RevokedAt = s.now()
	if c.RevocationReason == "" {
		c.RevocationReason = "unspecified"
	}
	if e = s.repo.SaveCertificate(ctx, c); e != nil {
		return c, fmt.Errorf("save revoked certificate: %w", e)
	}
	if e = s.repo.SaveRevocation(ctx, pki.Revocation{ID: fmt.Sprintf("rev-%d", s.now().UnixNano()), CertificateID: id, Reason: c.RevocationReason, Actor: actor, CreatedAt: s.now()}); e != nil {
		return c, fmt.Errorf("save revocation: %w", e)
	}
	return c, nil
}
func (s *Service) OCSP(ctx context.Context, serial string) (pki.OCSPStatus, error) {
	cs, e := s.repo.ListCertificates(ctx)
	if e != nil {
		return pki.OCSPStatus{}, e
	}
	for _, c := range cs {
		if c.SerialNumber == serial {
			return pki.OCSPStatus{SerialNumber: serial, Status: c.Status, ThisUpdate: s.now(), NextUpdate: s.now().Add(5 * time.Minute)}, nil
		}
	}
	return pki.OCSPStatus{SerialNumber: serial, Status: pki.CertExpired, ThisUpdate: s.now()}, fmt.Errorf("serial %s not found", serial)
}
