package pkiservice

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
)

type AuditLog struct {
	mu    sync.RWMutex
	items []pki.Operation
}

func NewAuditLog() *AuditLog { return &AuditLog{} }

func (l *AuditLog) Record(_ context.Context, op pki.Operation) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if op.At.IsZero() {
		op.At = time.Now()
	}
	var err error
	l.items, err = pki.AppendOperation(l.items, op)
	if err != nil {
		return fmt.Errorf("append audit operation: %w", err)
	}
	return nil
}

func (l *AuditLog) List(_ context.Context, tenant, entity string, since time.Time) []pki.Operation {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return pki.FilterOperations(l.items, tenant, entity, since)
}

func (l *AuditLog) Verify(_ context.Context) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return pki.VerifyOperations(l.items)
}
