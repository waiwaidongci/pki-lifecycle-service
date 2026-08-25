package pkiops

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestApprovalRequiresDistinctRoles(t *testing.T) {
	ctx := context.Background()
	clock := NewManualClock(time.Date(2026, 8, 25, 8, 0, 0, 0, time.UTC))
	policy := NewApprovalPolicy(2, []string{"security", "operations"})
	service := NewApprovalService(NewMemoryApprovalStore(), policy, &MemoryEventSink{}, clock)
	request, err := service.Open(ctx, ApprovalRequest{ID: "approval-1", TenantID: "tenant-a", CertificateID: "cert-1", Operation: "revoke", RequiredRoles: []string{"security", "operations"}})
	if err != nil {
		t.Fatal(err)
	}
	request, err = service.Vote(ctx, request.ID, "requester", ApprovalVote{Actor: "alice", Role: "security", Decision: "approve"})
	if err != nil || request.State != ApprovalPending {
		t.Fatalf("first vote state=%s err=%v", request.State, err)
	}
	request, err = service.Vote(ctx, request.ID, "requester", ApprovalVote{Actor: "bob", Role: "operations", Decision: "approve"})
	if err != nil || request.State != ApprovalSatisfied {
		t.Fatalf("second vote state=%s err=%v", request.State, err)
	}
}

type fixedCeremonyExecutor struct{ digests []string }

func (e fixedCeremonyExecutor) Generate(context.Context, KeyCeremony) ([]string, error) {
	return append([]string(nil), e.digests...), nil
}

func TestCeremonyCompletesAfterRequiredCustodians(t *testing.T) {
	ctx := context.Background()
	clock := NewManualClock(time.Date(2026, 8, 25, 9, 0, 0, 0, time.UTC))
	registry := StaticCustodianRegistry{Roles: map[string]string{"alice": "security", "bob": "operations"}, Tokens: map[string][]byte{"alice": []byte("a-token"), "bob": []byte("b-token")}}
	service := NewCeremonyService(NewMemoryCeremonyStore(), CeremonyPolicy{Registry: registry}, fixedCeremonyExecutor{digests: []string{"artifact-sha256"}}, nil, clock)
	ceremony, err := service.Schedule(ctx, KeyCeremony{ID: "ceremony-1", AuthorityID: "ca-1", Purpose: "rotate", RequiredRoles: []string{"security", "operations"}})
	if err != nil {
		t.Fatal(err)
	}
	if ceremony, err = service.CheckIn(ctx, ceremony.ID, "alice", "a-token"); err != nil || ceremony.State != CeremonyCollecting {
		t.Fatalf("alice check-in state=%s err=%v", ceremony.State, err)
	}
	if ceremony, err = service.CheckIn(ctx, ceremony.ID, "bob", "b-token"); err != nil || ceremony.State != CeremonyReady {
		t.Fatalf("bob check-in state=%s err=%v", ceremony.State, err)
	}
	ceremony, err = service.Execute(ctx, ceremony.ID, "operator")
	if err != nil || ceremony.State != CeremonyCompleted || len(ceremony.ArtifactDigests) != 1 {
		t.Fatalf("execute state=%s artifacts=%v err=%v", ceremony.State, ceremony.ArtifactDigests, err)
	}
}

func TestRevocationPublicationRetriesOnlyFailedTarget(t *testing.T) {
	ctx := context.Background()
	clock := NewManualClock(time.Date(2026, 8, 25, 10, 0, 0, 0, time.UTC))
	registry := NewPublicationRegistry()
	crl := &RecordingPublisher{}
	ocsp := &RecordingPublisher{Fail: errors.New("OCSP signer offline")}
	if err := registry.Register("crl", crl); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register("ocsp", ocsp); err != nil {
		t.Fatal(err)
	}
	service := NewRevocationService(NewMemoryRevocationStore(), registry, nil, clock)
	job, err := service.Queue(ctx, RevocationJob{ID: "revoke-1", CertificateID: "cert-1", SerialNumber: "42", Reason: "key_compromise", Targets: map[string]RevocationTarget{"crl": {Required: true}, "ocsp": {Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	job, err = service.Publish(ctx, job.ID)
	if err == nil || job.State != RevocationFailed || len(crl.Snapshot()) != 1 {
		t.Fatalf("first publish state=%s crl=%v err=%v", job.State, crl.Snapshot(), err)
	}
	ocsp.Fail = nil
	clock.Advance(2 * time.Second)
	job, err = service.Publish(ctx, job.ID)
	if err != nil || job.State != RevocationPublished || len(crl.Snapshot()) != 1 || len(ocsp.Snapshot()) != 1 {
		t.Fatalf("retry state=%s crl=%v ocsp=%v err=%v", job.State, crl.Snapshot(), ocsp.Snapshot(), err)
	}
}

type countingOCSPResolver struct{ calls int }

func (r *countingOCSPResolver) Resolve(_ context.Context, query OCSPQuery) (OCSPRecord, error) {
	r.calls++
	return OCSPRecord{AuthorityID: query.AuthorityID, SerialNumber: query.SerialNumber, Disposition: OCSPGood, ProducedAt: query.At, ThisUpdate: query.At, NextUpdate: query.At.Add(time.Minute), Revision: uint64(r.calls)}, nil
}

func TestOCSPRefresherUsesFreshCache(t *testing.T) {
	ctx := context.Background()
	clock := NewManualClock(time.Date(2026, 8, 25, 11, 0, 0, 0, time.UTC))
	resolver := &countingOCSPResolver{}
	refresher := NewOCSPRefresher(NewOCSPCache(10), resolver, clock)
	first, err := refresher.Lookup(ctx, "ca-1", "77", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	second, err := refresher.Lookup(ctx, "ca-1", "77", 5*time.Second)
	if err != nil || resolver.calls != 1 || second.Revision != first.Revision {
		t.Fatalf("calls=%d first=%d second=%d err=%v", resolver.calls, first.Revision, second.Revision, err)
	}
}

type fakeEnrollmentIssuer struct{}

func (fakeEnrollmentIssuer) IssueEnrollment(_ context.Context, enrollment Enrollment, _ EnrollmentProfile) (string, error) {
	return "certificate-for-" + enrollment.ID, nil
}

func TestEnrollmentChallengesGateIssuance(t *testing.T) {
	ctx := context.Background()
	clock := NewManualClock(time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC))
	service, err := NewEnrollmentService([]EnrollmentProfile{{ID: "server", AllowedDNSSuffixes: []string{"example.internal"}, MaximumSANs: 5, Validity: 24 * time.Hour, ChallengeTypes: []string{"dns"}}}, fakeEnrollmentIssuer{}, nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := service.Open(ctx, Enrollment{ID: "enroll-1", TenantID: "tenant-a", ProfileID: "server", CommonName: "api.example.internal", SANs: []string{"api.example.internal"}, PublicKeyDigest: "digest"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Issue(ctx, enrollment.ID); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("expected transition error, got %v", err)
	}
	for key, challenge := range enrollment.Challenges {
		enrollment, err = service.CompleteChallenge(ctx, enrollment.ID, key, challenge.Token)
		if err != nil {
			t.Fatal(err)
		}
	}
	enrollment, err = service.Issue(ctx, enrollment.ID)
	if err != nil || enrollment.State != EnrollmentIssued || enrollment.CertificateID == "" {
		t.Fatalf("issue state=%s certificate=%s err=%v", enrollment.State, enrollment.CertificateID, err)
	}
}

func TestAuditJournalDetectsAndExportsChain(t *testing.T) {
	ctx := context.Background()
	journal := NewAuditJournal()
	now := time.Date(2026, 8, 25, 13, 0, 0, 0, time.UTC)
	for index, action := range []string{"request.opened", "request.approved", "certificate.issued"} {
		_, err := journal.Append(ctx, AuditRecord{ID: "audit-" + action, TenantID: "tenant-a", Actor: "operator", Action: action, ResourceType: "certificate_request", ResourceID: "request-1", OccurredAt: now.Add(time.Duration(index) * time.Second)})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.VerifyChain(); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	written, err := NewAuditExporter(journal).WriteJSONLines(ctx, &output, AuditExportFilter{TenantID: "tenant-a"}, 2)
	if err != nil || written != 3 || strings.Count(output.String(), "\n") != 3 {
		t.Fatalf("written=%d output=%q err=%v", written, output.String(), err)
	}
}
