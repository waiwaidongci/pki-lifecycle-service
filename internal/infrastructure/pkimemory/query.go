package pkimemory

import (
	"context"
	"time"

	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
)

func (s *Store) FindCertificates(_ context.Context, filter pki.CertificateFilter, offset, limit int) ([]pki.Certificate, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]pki.Certificate, 0, len(s.certs))
	for _, cert := range s.certs {
		items = append(items, cert)
	}
	return pki.PageCertificates(pki.FilterCertificates(items, filter), offset, limit)
}

func (s *Store) ExpiringCertificates(_ context.Context, now time.Time, within time.Duration) []pki.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if within <= 0 {
		within = 30 * 24 * time.Hour
	}
	items := make([]pki.Certificate, 0)
	for _, cert := range s.certs {
		if cert.Status == pki.CertValid && cert.NotAfter.After(now) && cert.NotAfter.Before(now.Add(within)) {
			items = append(items, cert)
		}
	}
	return pki.FilterCertificates(items, pki.CertificateFilter{})
}
