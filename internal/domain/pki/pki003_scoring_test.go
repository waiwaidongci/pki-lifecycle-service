package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"testing"
)

func malformedCSR() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte("broken-der")}))
}
func signedCSR(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "api.internal"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}
func requireStage(t *testing.T, err error, stage string) *ParseError {
	t.Helper()
	var target *ParseError
	if !errors.As(err, &target) || target.Stage != stage || target.Unwrap() == nil {
		t.Fatalf("error=%v stage=%q", err, stage)
	}
	return target
}
func TestPKI003PEMErrorIdentity(t *testing.T) { requireStage(t, ValidateCSRPEM(malformedCSR()), "csr") }
func TestPKI003SignatureErrorIdentity(t *testing.T) {
	raw := signedCSR(t)
	block, _ := pem.Decode([]byte(raw))
	block.Bytes[len(block.Bytes)-1] ^= 1
	requireStage(t, ValidateCSRPEM(string(pem.EncodeToMemory(block))), "signature")
}
func TestPKI003SubjectErrorIdentity(t *testing.T) {
	_, err := ValidateCSR(malformedCSR(), DefaultKeyPolicy(), SANPolicy{})
	outer := requireStage(t, err, "policy")
	requireStage(t, outer.Unwrap(), "csr")
}
func TestPKI003ErrorChain(t *testing.T) {
	c := Certificate{PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("broken")}))}
	_, err := c.Parse()
	requireStage(t, err, "certificate")
}
