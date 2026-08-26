package pkiservice

import (
	"context"
	"testing"
	"time"

	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
	"github.com/ali/go-0821/pki-lifecycle-service/internal/infrastructure/pkimemory"
)

func TestApprovalIssueAndRevocationLifecycle(t *testing.T) {
	ctx := context.Background()
	svc := New(pkimemory.New())
	now := time.Now()
	ca, _ := svc.CreateCA(ctx, pki.CertificateAuthority{Name: "root", Subject: "CN=root", Algorithm: "RSA", NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour)})
	tpl, _ := svc.CreateTemplate(ctx, pki.CertificateTemplate{Name: "server", KeyAlgorithm: "RSA", Validity: 24 * time.Hour})
	req, e := svc.Submit(ctx, pki.CertificateRequest{TenantID: "tenant", CAID: ca.ID, TemplateID: tpl.ID, CommonName: "api.example", IdempotencyKey: "key-1"})
	if e != nil {
		t.Fatal(e)
	}
	req, e = svc.Approve(ctx, req.ID)
	if e != nil || req.Status != pki.RequestApproved {
		t.Fatalf("approve=%s err=%v", req.Status, e)
	}
	cert, e := svc.Issue(ctx, req.ID)
	if e != nil {
		t.Fatal(e)
	}
	cert, e = svc.Revoke(ctx, cert.ID, "key_compromise", "security")
	if e != nil || cert.Status != pki.CertRevoked {
		t.Fatalf("revoke=%s err=%v", cert.Status, e)
	}
}
func TestIdempotencyKeyCannotMoveBetweenRequests(t *testing.T) {
	ctx := context.Background()
	store := pkimemory.New()
	one := pki.CertificateRequest{ID: "one", IdempotencyKey: "same"}
	two := pki.CertificateRequest{ID: "two", IdempotencyKey: "same"}
	if e := store.SaveRequest(ctx, one); e != nil {
		t.Fatal(e)
	}
	if e := store.SaveRequest(ctx, two); e == nil {
		t.Fatal("expected duplicate idempotency key error")
	}
	one.Status = pki.RequestApproved
	if e := store.SaveRequest(ctx, one); e != nil {
		t.Fatal("same request update must succeed")
	}
}
