package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

var revocationReasons = map[string]int{"unspecified": 0, "key_compromise": 1, "ca_compromise": 2, "affiliation_changed": 3, "superseded": 4, "cessation_of_operation": 5, "certificate_hold": 6, "privilege_withdrawn": 9}

func NormalizeRevocationReason(reason string) (string, error) {
	reason = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(reason), " ", "_"))
	if reason == "" {
		reason = "unspecified"
	}
	if _, ok := revocationReasons[reason]; !ok {
		return "", fmt.Errorf("unsupported revocation reason %q", reason)
	}
	return reason, nil
}

type RevocationList struct {
	Number     int64
	Issuer     string
	ThisUpdate time.Time
	NextUpdate time.Time
	Entries    []x509.RevocationListEntry
}

func BuildRevocationList(number int64, issuer string, revocations []Revocation, certificates []Certificate, now time.Time, validity time.Duration) (RevocationList, error) {
	if number < 1 {
		return RevocationList{}, fmt.Errorf("CRL number must be positive")
	}
	if strings.TrimSpace(issuer) == "" {
		return RevocationList{}, fmt.Errorf("CRL issuer is required")
	}
	if validity <= 0 {
		return RevocationList{}, fmt.Errorf("CRL validity must be positive")
	}
	byID := map[string]Certificate{}
	for _, cert := range certificates {
		byID[cert.ID] = cert
	}
	list := RevocationList{Number: number, Issuer: issuer, ThisUpdate: now, NextUpdate: now.Add(validity)}
	for _, rev := range revocations {
		cert, ok := byID[rev.CertificateID]
		if !ok {
			return RevocationList{}, fmt.Errorf("certificate %s referenced by revocation is missing", rev.CertificateID)
		}
		serial, ok := new(big.Int).SetString(cert.SerialNumber, 10)
		if !ok {
			return RevocationList{}, fmt.Errorf("certificate %s has invalid serial", cert.ID)
		}
		reason, err := NormalizeRevocationReason(rev.Reason)
		if err != nil {
			return RevocationList{}, err
		}
		list.Entries = append(list.Entries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: rev.CreatedAt, ReasonCode: revocationReasons[reason]})
	}
	sort.Slice(list.Entries, func(i, j int) bool { return list.Entries[i].SerialNumber.Cmp(list.Entries[j].SerialNumber) < 0 })
	return list, nil
}

func (l RevocationList) Sign(issuer *x509.Certificate, key crypto.Signer) ([]byte, error) {
	if issuer == nil || key == nil {
		return nil, fmt.Errorf("issuer certificate and signer are required")
	}
	template := &x509.RevocationList{SignatureAlgorithm: issuer.SignatureAlgorithm, RevokedCertificateEntries: l.Entries, Number: big.NewInt(l.Number), ThisUpdate: l.ThisUpdate, NextUpdate: l.NextUpdate}
	der, err := x509.CreateRevocationList(rand.Reader, template, issuer, key)
	if err != nil {
		return nil, fmt.Errorf("create CRL: %w", err)
	}
	return der, nil
}

type OCSPCacheEntry struct {
	Status    OCSPStatus
	ExpiresAt time.Time
}

func OCSPLookupError(serial string) error { return fmt.Errorf("ocsp serial %s unavailable", serial) }

func (e OCSPCacheEntry) Fresh(now time.Time) bool {
	return e.Status.SerialNumber != "" && now.Before(e.ExpiresAt) && now.Before(e.Status.NextUpdate)
}

type RotationPlan struct {
	CAID       string
	From       string
	To         string
	StartAt    time.Time
	CompleteBy time.Time
	Affected   int
	Steps      []string
}

func PlanKeyRotation(ca CertificateAuthority, certs []Certificate, target string, now time.Time, overlap time.Duration) (RotationPlan, error) {
	if target != "RSA" && target != "ECDSA" {
		return RotationPlan{}, fmt.Errorf("unsupported target algorithm")
	}
	if target == ca.Algorithm {
		return RotationPlan{}, fmt.Errorf("target algorithm equals current algorithm")
	}
	if overlap < 24*time.Hour {
		return RotationPlan{}, fmt.Errorf("rotation overlap must be at least 24h")
	}
	affected := 0
	for _, cert := range certs {
		if cert.CAID == ca.ID && cert.Active(now) {
			affected++
		}
	}
	return RotationPlan{CAID: ca.ID, From: ca.Algorithm, To: target, StartAt: now, CompleteBy: now.Add(overlap), Affected: affected, Steps: []string{"generate key in HSM", "create cross-signed CA", "publish trust bundle", "reissue active certificates", "retire old key"}}, nil
}
