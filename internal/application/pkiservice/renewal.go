package pkiservice

import (
	"context"
	"fmt"

	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
)

func (s *Service) PrepareRenewal(ctx context.Context, certificateID, tenant, template, key string) (pki.CertificateRequest, error) {
	cert, err := s.repo.GetCertificate(context.Background(), certificateID)
	if err != nil {
		return pki.CertificateRequest{}, fmt.Errorf("load certificate for renewal: %w", err)
	}
	request, err := pki.BuildRenewalRequest(cert, tenant, template, key, s.now())
	if err != nil {
		return pki.CertificateRequest{}, err
	}
	return s.Submit(context.Background(), request)
}
