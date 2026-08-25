package pki

import (
	"sort"
	"time"
)

type CertificateStatistics struct {
	Total           int            `json:"total"`
	Valid           int            `json:"valid"`
	Revoked         int            `json:"revoked"`
	Expired         int            `json:"expired"`
	ExpiringSoon    int            `json:"expiring_soon"`
	ByCA            map[string]int `json:"by_ca"`
	ByAlgorithm     map[string]int `json:"by_algorithm"`
	AverageLifetime time.Duration  `json:"average_lifetime"`
}

func CalculateCertificateStatistics(certs []Certificate, now time.Time, warningWindow time.Duration) CertificateStatistics {
	stats := CertificateStatistics{Total: len(certs), ByCA: map[string]int{}, ByAlgorithm: map[string]int{}}
	var lifetime time.Duration
	for _, cert := range certs {
		stats.ByCA[cert.CAID]++
		stats.ByAlgorithm[cert.PublicKeyAlgorithm]++
		lifetime += cert.NotAfter.Sub(cert.NotBefore)
		switch {
		case cert.Status == CertRevoked:
			stats.Revoked++
		case !cert.NotAfter.After(now):
			stats.Expired++
		case cert.Status == CertValid:
			stats.Valid++
			if cert.NotAfter.Before(now.Add(warningWindow)) {
				stats.ExpiringSoon++
			}
		}
	}
	if stats.Total > 0 {
		stats.AverageLifetime = lifetime / time.Duration(stats.Total)
	}
	return stats
}

type CAInventory struct {
	CA                  CertificateAuthority `json:"ca"`
	ActiveCertificates  int                  `json:"active_certificates"`
	RevokedCertificates int                  `json:"revoked_certificates"`
	EarliestExpiry      time.Time            `json:"earliest_expiry"`
	LatestExpiry        time.Time            `json:"latest_expiry"`
}

func BuildCAInventory(cas []CertificateAuthority, certs []Certificate, now time.Time) []CAInventory {
	by := map[string]*CAInventory{}
	for _, ca := range cas {
		item := CAInventory{CA: ca}
		by[ca.ID] = &item
	}
	for _, cert := range certs {
		item := by[cert.CAID]
		if item == nil {
			continue
		}
		if cert.Status == CertRevoked {
			item.RevokedCertificates++
		} else if cert.Active(now) {
			item.ActiveCertificates++
		}
		if item.EarliestExpiry.IsZero() || cert.NotAfter.Before(item.EarliestExpiry) {
			item.EarliestExpiry = cert.NotAfter
		}
		if cert.NotAfter.After(item.LatestExpiry) {
			item.LatestExpiry = cert.NotAfter
		}
	}
	out := make([]CAInventory, 0, len(by))
	for _, item := range by {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CA.Name < out[j].CA.Name })
	return out
}

type ComplianceFinding struct {
	Code          string `json:"code"`
	CertificateID string `json:"certificate_id"`
	Severity      string `json:"severity"`
	Detail        string `json:"detail"`
}

func CheckCompliance(cert Certificate, policy TrustPolicy, now time.Time) []ComplianceFinding {
	out := make([]ComplianceFinding, 0)
	decision := EvaluateTrust(policy, cert, now)
	for _, reason := range decision.Reasons {
		out = append(out, ComplianceFinding{Code: "trust_policy", CertificateID: cert.ID, Severity: "error", Detail: reason})
	}
	if cert.PublicKeyAlgorithm != "RSA" && cert.PublicKeyAlgorithm != "ECDSA" {
		out = append(out, ComplianceFinding{Code: "key_algorithm", CertificateID: cert.ID, Severity: "error", Detail: "unsupported key algorithm"})
	}
	if cert.NotAfter.Sub(now) < 7*24*time.Hour && cert.Status == CertValid {
		out = append(out, ComplianceFinding{Code: "expiry", CertificateID: cert.ID, Severity: "warning", Detail: "certificate expires within seven days"})
	}
	return out
}

func ComplianceReport(certs []Certificate, policy TrustPolicy, now time.Time) []ComplianceFinding {
	out := make([]ComplianceFinding, 0)
	for _, cert := range certs {
		out = append(out, CheckCompliance(cert, policy, now)...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity < out[j].Severity
		}
		return out[i].CertificateID < out[j].CertificateID
	})
	return out
}
