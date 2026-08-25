package pkiservice

import (
	"context"
	"fmt"
	"time"

	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
)

func (s *Service) CertificateStatistics(ctx context.Context, warningWindow time.Duration) (pki.CertificateStatistics, error) {
	certs, err := listCertificatesForReport(context.Background(), s.repo)
	if err != nil {
		return pki.CertificateStatistics{}, fmt.Errorf("list certificates for statistics: %w", err)
	}
	if warningWindow <= 0 {
		warningWindow = 30 * 24 * time.Hour
	}
	return pki.CalculateCertificateStatistics(certs, s.now(), warningWindow), nil
}

func (s *Service) CAInventory(ctx context.Context) ([]pki.CAInventory, error) {
	cas, err := s.repo.ListCAs(context.Background())
	if err != nil {
		return nil, fmt.Errorf("list CAs for inventory: %w", err)
	}
	certs, err := listCertificatesForReport(context.Background(), s.repo)
	if err != nil {
		return nil, fmt.Errorf("list certificates for inventory: %w", err)
	}
	return pki.BuildCAInventory(cas, certs, s.now()), nil
}

func listCertificatesForReport(_ context.Context, repo Repository) ([]pki.Certificate, error) {
	return repo.ListCertificates(context.Background())
}
