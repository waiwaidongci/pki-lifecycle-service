package pkimemory

import (
	"context"
	"fmt"
	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
	"sync"
)

type Store struct {
	mu          sync.RWMutex
	cas         map[string]pki.CertificateAuthority
	templates   map[string]pki.CertificateTemplate
	requests    map[string]pki.CertificateRequest
	certs       map[string]pki.Certificate
	revocations map[string]pki.Revocation
}

func New() *Store {
	return &Store{cas: map[string]pki.CertificateAuthority{}, templates: map[string]pki.CertificateTemplate{}, requests: map[string]pki.CertificateRequest{}, certs: map[string]pki.Certificate{}, revocations: map[string]pki.Revocation{}}
}
func (s *Store) SaveCA(_ context.Context, x pki.CertificateAuthority) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cas[x.ID] = x
	return nil
}
func (s *Store) ListCAs(_ context.Context) ([]pki.CertificateAuthority, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o := make([]pki.CertificateAuthority, 0, len(s.cas))
	for _, x := range s.cas {
		o = append(o, x)
	}
	return o, nil
}
func (s *Store) SaveTemplate(_ context.Context, x pki.CertificateTemplate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.templates[x.ID] = x
	return nil
}
func (s *Store) ListTemplates(_ context.Context) ([]pki.CertificateTemplate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o := make([]pki.CertificateTemplate, 0, len(s.templates))
	for _, x := range s.templates {
		o = append(o, x)
	}
	return o, nil
}
func (s *Store) SaveRequest(_ context.Context, x pki.CertificateRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x.IdempotencyKey != "" {
		for _, v := range s.requests {
			if v.IdempotencyKey == x.IdempotencyKey && v.ID != x.ID {
				return fmt.Errorf("idempotency key already belongs to request %s", v.ID)
			}
		}
	}
	s.requests[x.ID] = x
	return nil
}
func (s *Store) GetRequest(_ context.Context, id string) (pki.CertificateRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	x, ok := s.requests[id]
	if !ok {
		return x, fmt.Errorf("request %s not found", id)
	}
	return x, nil
}
func (s *Store) ListRequests(_ context.Context) ([]pki.CertificateRequest, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o := make([]pki.CertificateRequest, 0, len(s.requests))
	for _, x := range s.requests {
		o = append(o, x)
	}
	return o, nil
}
func (s *Store) SaveCertificate(_ context.Context, x pki.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certs[x.ID] = x
	return nil
}
func (s *Store) GetCertificate(_ context.Context, id string) (pki.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	x, ok := s.certs[id]
	if !ok {
		return x, fmt.Errorf("certificate %s not found", id)
	}
	return x, nil
}
func (s *Store) ListCertificates(_ context.Context) ([]pki.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o := make([]pki.Certificate, 0, len(s.certs))
	for _, x := range s.certs {
		o = append(o, x)
	}
	return o, nil
}
func (s *Store) SaveRevocation(_ context.Context, x pki.Revocation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revocations[x.ID] = x
	return nil
}
