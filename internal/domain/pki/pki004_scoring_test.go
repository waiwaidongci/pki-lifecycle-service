package pki

import (
	"encoding/json"
	"testing"
	"time"
)

func TestPKI004EmptyPageSafe(t *testing.T) {
	page, total := PageCertificates(nil, 0, 20)
	if page == nil || len(page) != 0 || total != 0 {
		t.Fatalf("page=%#v total=%d", page, total)
	}
}
func TestPKI004ZeroLimitSafe(t *testing.T) {
	page := FilterCertificates(nil, CertificateFilter{})
	if page == nil {
		t.Fatal("empty filter returned nil page")
	}
}
func TestPKI004EmptyJSONArray(t *testing.T) {
	page, _ := PageCertificates(nil, 0, 20)
	b, err := json.Marshal(page)
	if err != nil || string(b) != "[]" {
		t.Fatalf("json=%s err=%v", b, err)
	}
}
func TestPKI004EmptyStatsMaps(t *testing.T) {
	s := CalculateCertificateStatistics(nil, time.Now(), time.Hour)
	if s.ByCA == nil || s.ByAlgorithm == nil {
		t.Fatal("empty statistics maps are nil")
	}
	if report := ComplianceReport(nil, TrustPolicy{}, time.Now()); report == nil {
		t.Fatal("empty compliance report is nil")
	}
}
