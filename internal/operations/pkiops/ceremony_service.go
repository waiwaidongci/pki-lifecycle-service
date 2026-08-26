package pkiops

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type CeremonyExecutor interface {
	Generate(context.Context, KeyCeremony) ([]string, error)
}

type CeremonyService struct {
	store    CeremonyStore
	policy   CeremonyPolicy
	executor CeremonyExecutor
	events   EventSink
	clock    Clock
}

func NewCeremonyService(store CeremonyStore, policy CeremonyPolicy, executor CeremonyExecutor, events EventSink, clock Clock) *CeremonyService {
	return &CeremonyService{store: store, policy: policy, executor: executor, events: events, clock: useClock(clock)}
}

func (s *CeremonyService) Schedule(ctx context.Context, ceremony KeyCeremony) (KeyCeremony, error) {
	if s == nil || s.store == nil {
		return KeyCeremony{}, fmt.Errorf("ceremony store is required")
	}
	now := s.clock.Now()
	ceremony.ID = strings.TrimSpace(ceremony.ID)
	ceremony.State = CeremonyCollecting
	ceremony.CreatedAt = now
	ceremony.UpdatedAt = now
	ceremony.Version = 0
	if ceremony.Presence == nil {
		ceremony.Presence = map[string]CustodianPresence{}
	}
	if ceremony.ExpiresAt.IsZero() {
		ceremony.ExpiresAt = now.Add(2 * time.Hour)
	}
	if err := ceremony.Validate(); err != nil {
		return KeyCeremony{}, wrapOperation("schedule ceremony", ceremony.ID, err)
	}
	if err := s.store.CreateCeremony(ctx, ceremony); err != nil {
		return KeyCeremony{}, err
	}
	ceremony.Version = 1
	s.emit(ctx, ceremony, "ceremony.scheduled", "system")
	return ceremony.Clone(), nil
}

func (s *CeremonyService) CheckIn(ctx context.Context, id, custodianID, token string) (KeyCeremony, error) {
	ceremony, err := s.store.LoadCeremony(ctx, id)
	if err != nil {
		return KeyCeremony{}, err
	}
	if ceremony.State != CeremonyCollecting && ceremony.State != CeremonyReady {
		return KeyCeremony{}, wrapOperation("check in custodian", id, ErrInvalidTransition)
	}
	if !s.clock.Now().Before(ceremony.ExpiresAt) {
		return KeyCeremony{}, wrapOperation("check in custodian", id, ErrExpired)
	}
	presence, err := s.policy.Authenticate(custodianID, token)
	if err != nil {
		return KeyCeremony{}, denied("check in custodian", id, err.Error())
	}
	if ceremony.Presence == nil {
		ceremony.Presence = map[string]CustodianPresence{}
	}
	if _, exists := ceremony.Presence[presence.CustodianID]; exists {
		return KeyCeremony{}, conflict("check in custodian", id, "custodian already present")
	}
	version := ceremony.Version
	presence.CheckedInAt = s.clock.Now()
	ceremony.Presence[presence.CustodianID] = presence
	ceremony.UpdatedAt = presence.CheckedInAt
	if s.policy.Ready(ceremony) {
		ceremony.State = CeremonyReady
	}
	if err := s.store.UpdateCeremony(ctx, ceremony, version); err != nil {
		return KeyCeremony{}, err
	}
	ceremony.Version++
	s.emit(ctx, ceremony, "ceremony.custodian_checked_in", custodianID)
	return ceremony.Clone(), nil
}

func (s *CeremonyService) Execute(ctx context.Context, id, actor string) (KeyCeremony, error) {
	ceremony, err := s.store.LoadCeremony(ctx, id)
	if err != nil {
		return KeyCeremony{}, err
	}
	if ceremony.State != CeremonyReady {
		return KeyCeremony{}, wrapOperation("execute ceremony", id, ErrInvalidTransition)
	}
	if s.executor == nil {
		return KeyCeremony{}, wrapOperation("execute ceremony", id, fmt.Errorf("ceremony executor is not configured"))
	}
	version := ceremony.Version
	ceremony.State = CeremonyExecuting
	ceremony.UpdatedAt = s.clock.Now()
	if err := s.store.UpdateCeremony(ctx, ceremony, version); err != nil {
		return KeyCeremony{}, err
	}
	ceremony.Version++
	digests, err := s.executor.Generate(ctx, ceremony.Clone())
	if err != nil {
		return s.abort(ctx, ceremony, actor, err)
	}
	version = ceremony.Version
	ceremony.ArtifactDigests = append([]string(nil), digests...)
	ceremony.State = CeremonyCompleted
	ceremony.UpdatedAt = s.clock.Now()
	if err := s.store.UpdateCeremony(ctx, ceremony, version); err != nil {
		return KeyCeremony{}, err
	}
	ceremony.Version++
	s.emit(ctx, ceremony, "ceremony.completed", actor)
	return ceremony.Clone(), nil
}

func (s *CeremonyService) abort(ctx context.Context, ceremony KeyCeremony, actor string, cause error) (KeyCeremony, error) {
	version := ceremony.Version
	ceremony.State = CeremonyAborted
	ceremony.UpdatedAt = s.clock.Now()
	if err := s.store.UpdateCeremony(ctx, ceremony, version); err != nil {
		return KeyCeremony{}, err
	}
	ceremony.Version++
	s.emit(ctx, ceremony, "ceremony.aborted", actor)
	return ceremony, wrapOperation("execute ceremony", ceremony.ID, fmt.Errorf("executor failed: %w", cause))
}

func (s *CeremonyService) emit(ctx context.Context, ceremony KeyCeremony, kind, actor string) {
	if s.events == nil {
		return
	}
	_ = s.events.Append(ctx, Event{ID: fmt.Sprintf("%s-%d", ceremony.ID, ceremony.Version), Kind: kind, ResourceID: ceremony.ID, Actor: actor, OccurredAt: s.clock.Now(), Attributes: map[string]string{"state": string(ceremony.State), "authority_id": ceremony.AuthorityID}})
}
