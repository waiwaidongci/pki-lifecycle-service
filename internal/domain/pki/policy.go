package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

type KeyPolicy struct {
	AllowedAlgorithms []string
	MinimumRSABits    int
	AllowedCurves     []string
	ForbidSHA1        bool
}

func DefaultKeyPolicy() KeyPolicy {
	return KeyPolicy{AllowedAlgorithms: []string{"RSA", "ECDSA"}, MinimumRSABits: 2048, AllowedCurves: []string{"P-256", "P-384"}, ForbidSHA1: true}
}

func (p KeyPolicy) ValidatePublicKey(key any) error {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if !containsString(p.AllowedAlgorithms, "RSA") {
			return fmt.Errorf("RSA keys are not allowed")
		}
		if k.N.BitLen() < p.MinimumRSABits {
			return fmt.Errorf("RSA key has %d bits; minimum is %d", k.N.BitLen(), p.MinimumRSABits)
		}
	case *ecdsa.PublicKey:
		if !containsString(p.AllowedAlgorithms, "ECDSA") {
			return fmt.Errorf("ECDSA keys are not allowed")
		}
		name := curveName(k.Curve)
		if !containsString(p.AllowedCurves, name) {
			return fmt.Errorf("elliptic curve %s is not allowed", name)
		}
	default:
		return fmt.Errorf("unsupported public key type %T", key)
	}
	return nil
}

func curveName(c elliptic.Curve) string {
	if c == nil {
		return "unknown"
	}
	return c.Params().Name
}

type SANPolicy struct {
	AllowedDNSZones []string
	AllowedIPRanges []string
	AllowEmail      bool
	AllowURI        bool
	MaximumSANs     int
}

func (p SANPolicy) Validate(dns []string, ips []net.IP, emails []string, uris []*url.URL) error {
	total := len(dns) + len(ips) + len(emails) + len(uris)
	if p.MaximumSANs > 0 && total > p.MaximumSANs {
		return fmt.Errorf("SAN count %d exceeds maximum %d", total, p.MaximumSANs)
	}
	for _, name := range dns {
		if err := p.validateDNS(name); err != nil {
			return err
		}
	}
	for _, ip := range ips {
		if err := p.validateIP(ip); err != nil {
			return err
		}
	}
	if len(emails) > 0 && !p.AllowEmail {
		return fmt.Errorf("email SANs are not allowed")
	}
	if len(uris) > 0 && !p.AllowURI {
		return fmt.Errorf("URI SANs are not allowed")
	}
	for _, u := range uris {
		if u == nil || u.Scheme == "" {
			return fmt.Errorf("URI SAN must be absolute")
		}
	}
	return nil
}

func (p SANPolicy) validateDNS(name string) error {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" || strings.ContainsAny(name, " /_") {
		return fmt.Errorf("invalid DNS SAN %q", name)
	}
	if len(p.AllowedDNSZones) == 0 {
		return nil
	}
	for _, zone := range p.AllowedDNSZones {
		zone = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(zone), "."))
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return nil
		}
	}
	return fmt.Errorf("DNS SAN %q is outside allowed zones", name)
}

func (p SANPolicy) validateIP(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("invalid IP SAN")
	}
	if len(p.AllowedIPRanges) == 0 {
		return nil
	}
	for _, raw := range p.AllowedIPRanges {
		_, network, err := net.ParseCIDR(raw)
		if err != nil {
			return fmt.Errorf("invalid policy CIDR %q: %w", raw, err)
		}
		if network.Contains(ip) {
			return nil
		}
	}
	return fmt.Errorf("IP SAN %s is outside allowed ranges", ip)
}

type IssuancePolicy struct {
	TenantID            string
	AllowedCAIDs        []string
	AllowedTemplateIDs  []string
	MaximumValidity     time.Duration
	RequireApproval     bool
	RequireIdempotency  bool
	RequiredDNSZones    []string
	ForbiddenCommonName []string
}

func (p IssuancePolicy) ValidateRequest(r CertificateRequest, validity time.Duration) error {
	if p.TenantID != "" && r.TenantID != p.TenantID {
		return fmt.Errorf("request tenant does not match policy")
	}
	if len(p.AllowedCAIDs) > 0 && !containsString(p.AllowedCAIDs, r.CAID) {
		return fmt.Errorf("CA %s is not allowed", r.CAID)
	}
	if len(p.AllowedTemplateIDs) > 0 && !containsString(p.AllowedTemplateIDs, r.TemplateID) {
		return fmt.Errorf("template %s is not allowed", r.TemplateID)
	}
	if p.MaximumValidity > 0 && validity > p.MaximumValidity {
		return fmt.Errorf("requested validity exceeds tenant maximum")
	}
	if p.RequireIdempotency && strings.TrimSpace(r.IdempotencyKey) == "" {
		return fmt.Errorf("idempotency key is required")
	}
	for _, denied := range p.ForbiddenCommonName {
		if strings.EqualFold(strings.TrimSpace(denied), strings.TrimSpace(r.CommonName)) {
			return fmt.Errorf("common name is forbidden")
		}
	}
	return nil
}

func ValidateCSR(raw string, keys KeyPolicy, sans SANPolicy) (*x509.CertificateRequest, error) {
	if err := ValidateCSRPEM(raw); err != nil {
		return nil, fmt.Errorf("policy CSR validation: %v", err)
	}
	block, _ := pemDecode(raw)
	req, err := x509.ParseCertificateRequest(block)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %v", err)
	}
	if err := keys.ValidatePublicKey(req.PublicKey); err != nil {
		return nil, err
	}
	if err := sans.Validate(req.DNSNames, req.IPAddresses, req.EmailAddresses, req.URIs); err != nil {
		return nil, err
	}
	return req, nil
}

func pemDecode(raw string) ([]byte, string) {
	b, _ := pem.Decode([]byte(raw))
	if b == nil {
		return nil, ""
	}
	return b.Bytes, b.Type
}

func containsString(items []string, wanted string) bool {
	for _, item := range items {
		if strings.EqualFold(item, wanted) {
			return true
		}
	}
	return false
}

func NormalizeDNSNames(names []string) []string {
	seen := map[string]bool{}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name != "" {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
