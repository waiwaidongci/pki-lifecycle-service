package pki

import (
	"fmt"
	"strings"
	"time"
)

func BuildRenewalRequest(cert Certificate, tenant, template, key string, now time.Time) (CertificateRequest, error) {
	if !PlanRenewal(cert, now, 30*24*time.Hour).Eligible {
		return CertificateRequest{}, fmt.Errorf("certificate %s is not eligible for renewal", cert.ID)
	}
	if strings.TrimSpace(tenant) == "" || strings.TrimSpace(template) == "" {
		return CertificateRequest{}, fmt.Errorf("tenant and template are required")
	}
	return CertificateRequest{ID: fmt.Sprintf("renew-%d", now.UnixNano()), TenantID: tenant, CAID: cert.CAID, TemplateID: template, CommonName: cert.Subject, SANs: append([]string(nil), cert.SANs...), IdempotencyKey: key, Status: RequestPending, CreatedAt: now, UpdatedAt: now}, nil
}
