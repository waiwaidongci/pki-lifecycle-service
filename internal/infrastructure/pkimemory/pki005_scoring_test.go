package pkimemory

import (
	"context"
	"testing"
	"time"

	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
)

func TestPKI005StoreSnapshot(t *testing.T) {
	s := New()
	cert := pki.Certificate{ID: "c1", SANs: []string{"one.internal"}, CreatedAt: time.Now()}
	if err := s.SaveCertificate(context.Background(), cert); err != nil {
		t.Fatal(err)
	}
	items, _ := s.FindCertificates(context.Background(), pki.CertificateFilter{}, 0, 10)
	items[0].SANs[0] = "changed.internal"
	again, _ := s.GetCertificate(context.Background(), "c1")
	if again.SANs[0] != "one.internal" {
		t.Fatalf("store polluted: %v", again.SANs)
	}
}

func TestPKI005FilterOwnership(t *testing.T) {
	s := New()
	cert := pki.Certificate{ID: "c2", SANs: []string{"stable.internal"}, CreatedAt: time.Now()}
	_ = s.SaveCertificate(context.Background(), cert)
	items, _ := s.FindCertificates(context.Background(), pki.CertificateFilter{}, 0, 10)
	items[0].SANs[0] = "changed.internal"
	again, _ := s.GetCertificate(context.Background(), "c2")
	if again.SANs[0] != "stable.internal" {
		t.Fatal("filter result shares SAN backing array")
	}
}

func TestPKI005PageOwnership(t *testing.T) {
	s := New()
	now := time.Now()
	_ = s.SaveCertificate(context.Background(), pki.Certificate{ID: "expiring", SANs: []string{"stable"}, Status: pki.CertValid, NotAfter: now.Add(time.Hour), CreatedAt: now})
	page := s.ExpiringCertificates(context.Background(), now, 2*time.Hour)
	page[0].SANs[0] = "mutated"
	again := s.ExpiringCertificates(context.Background(), now, 2*time.Hour)
	if again[0].SANs[0] == "mutated" {
		t.Fatal("expiring page changed source")
	}
}

func TestPKI005RenewalOwnership(t *testing.T) {
	cert := pki.Certificate{ID: "c3", Subject: "renew", CAID: "ca", SANs: []string{"renew.internal"}, Status: pki.CertValid, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	r, err := pki.BuildRenewalRequest(cert, "tenant", "template", "key", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r.SANs[0] = "changed"
	if cert.SANs[0] == "changed" {
		t.Fatal("renewal request aliases certificate SANs")
	}
}
