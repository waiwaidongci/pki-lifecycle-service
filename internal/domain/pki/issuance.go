package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strings"
	"time"
)

type CertificateSpec struct {
	CommonName        string
	DNSNames          []string
	IPAddresses       []net.IP
	Organizations     []string
	Validity          time.Duration
	IsCA              bool
	KeyUsages         []string
	ExtendedKeyUsages []string
}

func (s CertificateSpec) Validate() error {
	if strings.TrimSpace(s.CommonName) == "" {
		return fmt.Errorf("common name required")
	}
	if s.Validity <= 0 {
		return fmt.Errorf("validity must be positive")
	}
	if s.Validity > 10*365*24*time.Hour {
		return fmt.Errorf("validity exceeds ten years")
	}
	if len(s.DNSNames)+len(s.IPAddresses) > 100 {
		return fmt.Errorf("too many SANs")
	}
	for _, ip := range s.IPAddresses {
		if ip == nil {
			return fmt.Errorf("invalid IP SAN")
		}
	}
	return nil
}

func BuildCertificateTemplate(spec CertificateSpec, serial *big.Int, now time.Time) (*x509.Certificate, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if serial == nil || serial.Sign() <= 0 {
		return nil, fmt.Errorf("positive serial required")
	}
	keyUsage, err := parseKeyUsages(spec.KeyUsages)
	if err != nil {
		return nil, err
	}
	extUsage, err := parseExtendedUsages(spec.ExtendedKeyUsages)
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{SerialNumber: new(big.Int).Set(serial), Subject: pkix.Name{CommonName: spec.CommonName, Organization: append([]string(nil), spec.Organizations...)}, DNSNames: NormalizeDNSNames(spec.DNSNames), IPAddresses: cloneIPs(spec.IPAddresses), NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(spec.Validity), BasicConstraintsValid: true, IsCA: spec.IsCA, KeyUsage: keyUsage, ExtKeyUsage: extUsage}, nil
}
func parseKeyUsages(items []string) (x509.KeyUsage, error) {
	var usage x509.KeyUsage
	if len(items) == 0 {
		return x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, nil
	}
	for _, item := range items {
		switch strings.ToLower(item) {
		case "digital_signature":
			usage |= x509.KeyUsageDigitalSignature
		case "key_encipherment":
			usage |= x509.KeyUsageKeyEncipherment
		case "key_agreement":
			usage |= x509.KeyUsageKeyAgreement
		case "cert_sign":
			usage |= x509.KeyUsageCertSign
		case "crl_sign":
			usage |= x509.KeyUsageCRLSign
		default:
			return 0, fmt.Errorf("unknown key usage %q", item)
		}
	}
	return usage, nil
}
func parseExtendedUsages(items []string) ([]x509.ExtKeyUsage, error) {
	out := make([]x509.ExtKeyUsage, 0, len(items))
	for _, item := range items {
		switch strings.ToLower(item) {
		case "server_auth":
			out = append(out, x509.ExtKeyUsageServerAuth)
		case "client_auth":
			out = append(out, x509.ExtKeyUsageClientAuth)
		case "code_signing":
			out = append(out, x509.ExtKeyUsageCodeSigning)
		case "email_protection":
			out = append(out, x509.ExtKeyUsageEmailProtection)
		case "ocsp_signing":
			out = append(out, x509.ExtKeyUsageOCSPSigning)
		default:
			return nil, fmt.Errorf("unknown extended key usage %q", item)
		}
	}
	return out, nil
}
func cloneIPs(items []net.IP) []net.IP {
	out := make([]net.IP, len(items))
	for i, ip := range items {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}

type SelfSignedCA struct {
	CertificatePEM string
	PrivateKeyPEM  string
	Certificate    *x509.Certificate
}

func GenerateSelfSignedCA(spec CertificateSpec, bits int, now time.Time) (SelfSignedCA, error) {
	spec.IsCA = true
	if bits < 2048 {
		return SelfSignedCA{}, fmt.Errorf("RSA key must be at least 2048 bits")
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return SelfSignedCA{}, fmt.Errorf("generate RSA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return SelfSignedCA{}, fmt.Errorf("generate serial: %w", err)
	}
	template, err := BuildCertificateTemplate(spec, serial, now)
	if err != nil {
		return SelfSignedCA{}, err
	}
	template.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return SelfSignedCA{}, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return SelfSignedCA{}, fmt.Errorf("parse generated CA: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return SelfSignedCA{CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM), Certificate: cert}, nil
}

type TemplateCompatibility struct {
	Compatible bool
	Breaking   []string
	Warnings   []string
}

func CompareTemplates(old, next CertificateTemplate) TemplateCompatibility {
	r := TemplateCompatibility{Compatible: true}
	if old.KeyAlgorithm != next.KeyAlgorithm {
		r.Compatible = false
		r.Breaking = append(r.Breaking, "key algorithm changed")
	}
	if next.Validity > old.Validity {
		r.Warnings = append(r.Warnings, "validity increased")
	}
	if next.MaxRenewals < old.MaxRenewals {
		r.Compatible = false
		r.Breaking = append(r.Breaking, "maximum renewals reduced")
	}
	removed := difference(old.AllowedSANTypes, next.AllowedSANTypes)
	for _, x := range removed {
		r.Compatible = false
		r.Breaking = append(r.Breaking, "SAN type removed: "+x)
	}
	for _, x := range difference(old.EKUs, next.EKUs) {
		r.Compatible = false
		r.Breaking = append(r.Breaking, "EKU removed: "+x)
	}
	sort.Strings(r.Breaking)
	sort.Strings(r.Warnings)
	return r
}
func difference(a, b []string) []string {
	set := map[string]bool{}
	for _, x := range b {
		set[strings.ToLower(x)] = true
	}
	var out []string
	for _, x := range a {
		if !set[strings.ToLower(x)] {
			out = append(out, x)
		}
	}
	return out
}

type RequestBatchSummary struct {
	Pending       int
	Approved      int
	Issued        int
	Rejected      int
	ByTenant      map[string]int
	OldestPending time.Time
}

func SummarizeRequests(items []CertificateRequest) RequestBatchSummary {
	out := RequestBatchSummary{ByTenant: map[string]int{}}
	for _, r := range items {
		out.ByTenant[r.TenantID]++
		switch r.Status {
		case RequestPending:
			out.Pending++
			if out.OldestPending.IsZero() || r.CreatedAt.Before(out.OldestPending) {
				out.OldestPending = r.CreatedAt
			}
		case RequestApproved:
			out.Approved++
		case RequestIssued:
			out.Issued++
		case RequestRejected:
			out.Rejected++
		}
	}
	return out
}
func SortRequests(items []CertificateRequest) []CertificateRequest {
	out := append([]CertificateRequest(nil), items...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Status != out[j].Status {
			return out[i].Status < out[j].Status
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}
func DedupeRequests(items []CertificateRequest) []CertificateRequest {
	seen := map[string]bool{}
	var out []CertificateRequest
	for _, r := range items {
		key := r.IdempotencyKey
		if key == "" {
			key = r.ID
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, r)
		}
	}
	return out
}
func ValidateCertificateAgainstRequest(cert Certificate, request CertificateRequest) error {
	if cert.RequestID != request.ID {
		return fmt.Errorf("certificate request mismatch")
	}
	if !strings.EqualFold(cert.Subject, request.CommonName) {
		return fmt.Errorf("certificate subject mismatch")
	}
	expected := NormalizeDNSNames(request.SANs)
	actual := NormalizeDNSNames(cert.SANs)
	if len(expected) != len(actual) {
		return fmt.Errorf("certificate SAN count mismatch")
	}
	for i := range expected {
		if expected[i] != actual[i] {
			return fmt.Errorf("certificate SAN mismatch")
		}
	}
	if cert.NotAfter.Before(cert.NotBefore) {
		return fmt.Errorf("certificate validity invalid")
	}
	return nil
}
