package pkiops

import (
	"context"
	"testing"
	"time"
)

type staticRecoveryProvider struct{}

func (staticRecoveryProvider) FetchRecoveryShare(_ context.Context, keyID, custodian string) (string, error) {
	return keyID + "-" + custodian, nil
}

func TestRecoveryServiceCompletesCollection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	clock := NewManualClock(time.Date(2026, 8, 26, 1, 0, 0, 0, time.UTC))
	store := NewMemoryRecoveryStore()
	service := NewRecoveryService(store, NewRecoveryCollector(staticRecoveryProvider{}), nil, clock)
	task, err := service.Open(ctx, RecoveryTask{ID: "recovery-1", KeyID: "key-1", Custodians: []string{"alice", "bob"}})
	if err != nil {
		t.Fatal(err)
	}
	task, err = service.Run(ctx, task.ID)
	if err != nil || task.State != RecoveryCompleted || len(task.Shares) != 2 {
		t.Fatalf("state=%s shares=%v err=%v", task.State, task.Shares, err)
	}
}
