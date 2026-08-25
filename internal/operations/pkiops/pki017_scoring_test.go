package pkiops

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

func TestPKI017EventAttributesAreSnapshots(t *testing.T) {
	ctx := context.Background()
	sink := &MemoryEventSink{}
	event := Event{
		ID: "event-017", Kind: "certificate.issued", ResourceID: "cert-017",
		OccurredAt: time.Now(), Attributes: map[string]string{"state": "issued"},
	}
	if err := sink.Append(ctx, event); err != nil {
		t.Fatal(err)
	}
	event.Attributes["state"] = "revoked"
	first := sink.List(event.ResourceID)
	if len(first) != 1 || first[0].Attributes["state"] != "issued" {
		t.Fatalf("event sink retained caller attributes: %#v", first)
	}
	first[0].Attributes["state"] = "expired"
	second := sink.List(event.ResourceID)
	if second[0].Attributes["state"] != "issued" {
		t.Fatalf("event list exposed stored attributes: %#v", second)
	}
}

func TestPKI017AuditRecordCloneOwnsDetails(t *testing.T) {
	record := AuditRecord{ID: "audit-clone-017", Details: map[string]string{"result": "accepted"}}
	clone := record.Clone()
	clone.Details["result"] = "changed"
	if record.Details["result"] != "accepted" {
		t.Fatalf("audit clone changed source details: %v", record.Details)
	}
}

func TestPKI017JournalOwnsInputAndOutput(t *testing.T) {
	ctx := context.Background()
	journal := NewAuditJournal()
	record := AuditRecord{
		ID: "audit-journal-017", TenantID: "tenant", Actor: "operator",
		Action: "certificate.issued", ResourceType: "certificate", ResourceID: "cert-017",
		OccurredAt: time.Now(), Details: map[string]string{"result": "accepted"},
	}
	if _, err := journal.Append(ctx, record); err != nil {
		t.Fatal(err)
	}
	record.Details["result"] = "input-mutated"
	page := journal.Range(ctx, 0, 10)
	if page[0].Details["result"] != "accepted" {
		t.Fatalf("journal retained caller input: %#v", page[0])
	}
	page[0].Details["result"] = "output-mutated"
	again := journal.Range(ctx, 0, 10)
	if again[0].Details["result"] != "accepted" {
		t.Fatalf("journal exposed stored output: %#v", again[0])
	}
	if err := journal.VerifyChain(); err != nil {
		t.Fatalf("snapshot mutation invalidated hash chain: %v", err)
	}
}

type failingWriter017 struct {
	err error
}

func (w failingWriter017) Write([]byte) (int, error) {
	return 0, w.err
}

func TestPKI017FlushErrorIsReturned(t *testing.T) {
	ctx := context.Background()
	journal := NewAuditJournal()
	_, err := journal.Append(ctx, AuditRecord{
		ID: "audit-export-017", TenantID: "tenant", Actor: "operator",
		Action: "certificate.issued", ResourceType: "certificate", ResourceID: "cert-017",
		OccurredAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	writeErr := errors.New("export destination unavailable")
	written, err := NewAuditExporter(journal).WriteJSONLines(ctx, failingWriter017{err: writeErr}, AuditExportFilter{}, 1)
	if written != 1 || !errors.Is(err, writeErr) {
		t.Fatalf("written=%d error=%v, want underlying flush error", written, err)
	}
	var output bytes.Buffer
	if _, err := NewAuditExporter(journal).WriteJSONLines(ctx, &output, AuditExportFilter{}, 1); err != nil {
		t.Fatalf("healthy export failed: %v", err)
	}
}
