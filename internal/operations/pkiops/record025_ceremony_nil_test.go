package pkiops

import (
	"context"
	"testing"
	"time"
)

type ceremonyStore025 struct {
	ceremony KeyCeremony
	updates  int
}

func (s *ceremonyStore025) CreateCeremony(_ context.Context, ceremony KeyCeremony) error {
	s.ceremony = ceremony.Clone()
	return nil
}

func (s *ceremonyStore025) LoadCeremony(context.Context, string) (KeyCeremony, error) {
	return s.ceremony, nil
}

func (s *ceremonyStore025) UpdateCeremony(_ context.Context, ceremony KeyCeremony, _ uint64) error {
	s.updates++
	s.ceremony = ceremony.Clone()
	return nil
}

func (s *ceremonyStore025) ListCeremonies(context.Context, CeremonyState) ([]KeyCeremony, error) {
	return []KeyCeremony{s.ceremony.Clone()}, nil
}

func TestPKI025NilRegistryReturnsError(t *testing.T) {
	policy := CeremonyPolicy{}
	if _, err := policy.Authenticate("custodian-a", "token-a"); err == nil {
		t.Fatal("expected nil registry to return an error")
	}
}

func TestPKI025NilStoreReturnsError(t *testing.T) {
	service := NewCeremonyService(nil, CeremonyPolicy{}, nil, nil, nil)
	_, err := service.Schedule(context.Background(), KeyCeremony{
		ID:            "ceremony-a",
		AuthorityID:   "authority-a",
		RequiredRoles: []string{"operator", "auditor"},
	})
	if err == nil {
		t.Fatal("expected nil store to return an error")
	}
}

func TestPKI025NilPresenceIsInitialized(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	store := &ceremonyStore025{ceremony: KeyCeremony{
		ID:            "ceremony-b",
		AuthorityID:   "authority-a",
		State:         CeremonyCollecting,
		RequiredRoles: []string{"operator", "auditor"},
		ExpiresAt:     now.Add(time.Hour),
		Version:       1,
	}}
	policy := CeremonyPolicy{Registry: StaticCustodianRegistry{
		Roles:  map[string]string{"custodian-a": "operator"},
		Tokens: map[string][]byte{"custodian-a": []byte("token-a")},
	}}
	service := NewCeremonyService(store, policy, nil, nil, NewManualClock(now))

	result, err := service.CheckIn(context.Background(), "ceremony-b", "custodian-a", "token-a")
	if err != nil {
		t.Fatalf("check in with nil presence map: %v", err)
	}
	if _, ok := result.Presence["custodian-a"]; !ok {
		t.Fatal("custodian presence was not recorded")
	}
}

func TestPKI025NilExecutorDoesNotCommitExecutingState(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	store := &ceremonyStore025{ceremony: KeyCeremony{
		ID:          "ceremony-c",
		AuthorityID: "authority-a",
		State:       CeremonyReady,
		Version:     1,
	}}
	service := NewCeremonyService(store, CeremonyPolicy{}, nil, nil, NewManualClock(now))

	if _, err := service.Execute(context.Background(), "ceremony-c", "operator-a"); err == nil {
		t.Fatal("expected nil executor to return an error")
	}
	if store.updates != 0 {
		t.Fatalf("nil executor committed %d state updates", store.updates)
	}
	if store.ceremony.State != CeremonyReady {
		t.Fatalf("nil executor changed state to %q", store.ceremony.State)
	}
}
