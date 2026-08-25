package pkiops

import (
	"context"
	"fmt"
	"time"
)

type TransparencyReceipt struct {
	SignedTimestamp string
	SubmittedAt     time.Time
}

type TransparencyProof struct {
	TreeSize  uint64
	LeafIndex uint64
	RootHash  string
	Path      []string
}

type TransparencyClient interface {
	Submit(context.Context, TransparencyEntry) (TransparencyReceipt, error)
	Proof(context.Context, TransparencyEntry) (TransparencyProof, error)
}

type TransparencyService struct {
	store  TransparencyStore
	client TransparencyClient
	events EventSink
	clock  Clock
}

func NewTransparencyService(store TransparencyStore, client TransparencyClient, events EventSink, clock Clock) *TransparencyService {
	return &TransparencyService{store: store, client: client, events: events, clock: useClock(clock)}
}

func (s *TransparencyService) Queue(ctx context.Context, entry TransparencyEntry) (TransparencyEntry, error) {
	if err := entry.Validate(); err != nil {
		return TransparencyEntry{}, wrapOperation("queue transparency entry", entry.ID, err)
	}
	entry.State = TransparencyPending
	entry.Version = 0
	if err := s.store.CreateTransparencyEntry(ctx, entry); err != nil {
		return TransparencyEntry{}, err
	}
	entry.Version = 1
	return entry, nil
}

func (s *TransparencyService) Submit(ctx context.Context, id string) (TransparencyEntry, error) {
	entry, err := s.store.LoadTransparencyEntry(ctx, id)
	if err != nil {
		return TransparencyEntry{}, err
	}
	if entry.State != TransparencyPending && entry.State != TransparencyRejected {
		return TransparencyEntry{}, wrapOperation("submit transparency entry", id, ErrInvalidTransition)
	}
	receipt, err := s.client.Submit(ctx, entry.Clone())
	if err != nil {
		return s.reject(ctx, entry, "submit failed: "+err.Error())
	}
	version := entry.Version
	entry.State = TransparencySubmitted
	entry.SignedTimestamp = receipt.SignedTimestamp
	entry.SubmittedAt = receipt.SubmittedAt
	entry.NextCheckAt = s.clock.Now().Add(30 * time.Second)
	entry.LastError = ""
	if err := s.store.UpdateTransparencyEntry(ctx, entry, version); err != nil {
		return TransparencyEntry{}, err
	}
	entry.Version++
	s.emit(ctx, entry, "transparency.submitted")
	return entry.Clone(), nil
}

func (s *TransparencyService) CheckInclusion(ctx context.Context, id string) (TransparencyEntry, error) {
	entry, err := s.store.LoadTransparencyEntry(ctx, id)
	if err != nil {
		return TransparencyEntry{}, err
	}
	if entry.State != TransparencySubmitted {
		return TransparencyEntry{}, wrapOperation("check transparency inclusion", id, ErrInvalidTransition)
	}
	proof, err := s.client.Proof(ctx, entry.Clone())
	if err != nil {
		return s.deferCheck(ctx, entry, err)
	}
	if err := VerifyInclusion(entry.LeafDigest, proof.LeafIndex, proof.TreeSize, proof.Path, proof.RootHash); err != nil {
		return s.reject(ctx, entry, "invalid inclusion proof: "+err.Error())
	}
	version := entry.Version
	entry.State = TransparencyIncluded
	entry.TreeSize = proof.TreeSize
	entry.LeafIndex = proof.LeafIndex
	entry.InclusionProof = append([]string(nil), proof.Path...)
	entry.IncludedAt = s.clock.Now()
	entry.LastError = ""
	if err := s.store.UpdateTransparencyEntry(ctx, entry, version); err != nil {
		return TransparencyEntry{}, err
	}
	entry.Version++
	s.emit(ctx, entry, "transparency.included")
	return entry.Clone(), nil
}

func (s *TransparencyService) deferCheck(ctx context.Context, entry TransparencyEntry, cause error) (TransparencyEntry, error) {
	version := entry.Version
	entry.LastError = cause.Error()
	entry.NextCheckAt = s.clock.Now().Add(time.Minute)
	if err := s.store.UpdateTransparencyEntry(ctx, entry, version); err != nil {
		return TransparencyEntry{}, err
	}
	entry.Version++
	return entry.Clone(), wrapOperation("check transparency inclusion", entry.ID, cause)
}

func (s *TransparencyService) reject(ctx context.Context, entry TransparencyEntry, detail string) (TransparencyEntry, error) {
	version := entry.Version
	entry.State = TransparencyRejected
	entry.LastError = detail
	if err := s.store.UpdateTransparencyEntry(ctx, entry, version); err != nil {
		return TransparencyEntry{}, err
	}
	entry.Version++
	s.emit(ctx, entry, "transparency.rejected")
	return entry.Clone(), fmt.Errorf("transparency entry rejected: %s", detail)
}

func (s *TransparencyService) emit(ctx context.Context, entry TransparencyEntry, kind string) {
	if s.events != nil {
		_ = s.events.Append(ctx, Event{ID: fmt.Sprintf("%s-%d", entry.ID, entry.Version), Kind: kind, ResourceID: entry.ID, Actor: "transparency-worker", OccurredAt: s.clock.Now(), Attributes: map[string]string{"state": string(entry.State), "log_id": entry.LogID}})
	}
}
