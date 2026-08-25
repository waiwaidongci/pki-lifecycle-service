package pki

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"time"
)

type ChainInput struct {
	LeafPEM         string
	IntermediatePEM []string
	RootPEM         []string
	DNSName         string
	At              time.Time
}

type ChainResult struct {
	Valid     bool
	Subjects  []string
	Root      string
	ExpiresAt time.Time
	Warnings  []string
	Error     string
}

func VerifyChain(in ChainInput) ChainResult {
	result := ChainResult{}
	leaf, err := parseCertificatePEM(in.LeafPEM)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	roots := x509.NewCertPool()
	for _, raw := range in.RootPEM {
		cert, parseErr := parseCertificatePEM(raw)
		if parseErr != nil {
			result.Error = parseErr.Error()
			return result
		}
		roots.AddCert(cert)
	}
	intermediates := x509.NewCertPool()
	for _, raw := range in.IntermediatePEM {
		cert, parseErr := parseCertificatePEM(raw)
		if parseErr != nil {
			result.Error = parseErr.Error()
			return result
		}
		intermediates.AddCert(cert)
	}
	at := in.At
	if at.IsZero() {
		at = time.Now()
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: in.DNSName, CurrentTime: at})
	if err != nil {
		result.Error = fmt.Errorf("verify certificate chain: %w", err).Error()
		return result
	}
	result.Valid = true
	result.ExpiresAt = leaf.NotAfter
	if leaf.NotAfter.Sub(at) < 30*24*time.Hour {
		result.Warnings = append(result.Warnings, "leaf certificate expires within 30 days")
	}
	if len(chains) > 0 {
		for _, cert := range chains[0] {
			result.Subjects = append(result.Subjects, cert.Subject.String())
		}
		result.Root = chains[0][len(chains[0])-1].Subject.String()
	}
	return result
}

func WrapVerificationError(err error) error { return fmt.Errorf("verification failed: %v", err) }

func parseCertificatePEM(raw string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("certificate PEM block required")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}

type TrustDecision struct {
	Allowed  bool
	Reasons  []string
	PolicyID string
}

func EvaluateTrust(policy TrustPolicy, cert Certificate, now time.Time) TrustDecision {
	d := TrustDecision{Allowed: true, PolicyID: policy.ID}
	if cert.Status != CertValid {
		d.Allowed = false
		d.Reasons = append(d.Reasons, "certificate status is not valid")
	}
	if !now.Before(cert.NotAfter) || now.Before(cert.NotBefore) {
		d.Allowed = false
		d.Reasons = append(d.Reasons, "certificate is outside validity window")
	}
	if len(policy.AllowedCAs) > 0 && !containsString(policy.AllowedCAs, cert.CAID) {
		d.Allowed = false
		d.Reasons = append(d.Reasons, "issuing CA is not trusted")
	}
	if policy.RequireSAN && len(cert.SANs) == 0 {
		d.Allowed = false
		d.Reasons = append(d.Reasons, "subject alternative name is required")
	}
	if policy.MaxValidity > 0 && cert.NotAfter.Sub(cert.NotBefore) > policy.MaxValidity {
		d.Allowed = false
		d.Reasons = append(d.Reasons, "certificate validity exceeds policy")
	}
	sort.Strings(d.Reasons)
	return d
}

type RenewalDecision struct {
	Eligible  bool
	Reason    string
	RenewAt   time.Time
	Remaining time.Duration
}

func PlanRenewal(cert Certificate, now time.Time, before time.Duration) RenewalDecision {
	d := RenewalDecision{Remaining: cert.NotAfter.Sub(now), RenewAt: cert.NotAfter.Add(-before)}
	switch {
	case cert.Status != CertValid:
		d.Reason = "certificate is not valid"
	case cert.NotAfter.Before(now):
		d.Reason = "certificate has expired"
	case before <= 0:
		d.Reason = "renewal window must be positive"
	case !now.Before(d.RenewAt):
		d.Eligible = true
		d.Reason = "renewal window is open"
	default:
		d.Reason = "renewal window has not opened"
	}
	return d
}

func CertificatesExpiring(certs []Certificate, now time.Time, within time.Duration) []Certificate {
	out := make([]Certificate, 0)
	deadline := now.Add(within)
	for _, cert := range certs {
		if cert.Status == CertValid && cert.NotAfter.After(now) && !cert.NotAfter.After(deadline) {
			out = append(out, cert)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotAfter.Before(out[j].NotAfter) })
	return out
}

func MatchSubject(cert Certificate, commonName string, sans []string) bool {
	if commonName != "" && !strings.EqualFold(cert.Subject, commonName) {
		return false
	}
	available := map[string]bool{}
	for _, name := range NormalizeDNSNames(cert.SANs) {
		available[name] = true
	}
	for _, required := range NormalizeDNSNames(sans) {
		if !available[required] {
			return false
		}
	}
	return true
}
