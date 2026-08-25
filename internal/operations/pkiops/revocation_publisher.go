package pkiops

import (
	"context"
	"fmt"
	"sync"
)

type RevocationPublisher interface {
	Publish(context.Context, RevocationJob, RevocationTarget) error
}

type PublicationRegistry struct {
	mu         sync.RWMutex
	publishers map[string]RevocationPublisher
}

func NewPublicationRegistry() *PublicationRegistry {
	return &PublicationRegistry{publishers: map[string]RevocationPublisher{}}
}

func (r *PublicationRegistry) Register(name string, publisher RevocationPublisher) error {
	if name == "" || publisher == nil {
		return fmt.Errorf("publisher name and implementation are required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.publishers[name]; exists {
		return conflict("register publisher", name, "publisher already exists")
	}
	r.publishers[name] = publisher
	return nil
}

func (r *PublicationRegistry) Publisher(name string) (RevocationPublisher, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	publisher, ok := r.publishers[name]
	if !ok {
		return nil, wrapOperation("load publisher", name, ErrNotFound)
	}
	return publisher, nil
}

type RecordingPublisher struct {
	mu      sync.Mutex
	Records []string
	Fail    error
}

func (p *RecordingPublisher) Publish(ctx context.Context, job RevocationJob, target RevocationTarget) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Fail != nil {
		return p.Fail
	}
	p.Records = append(p.Records, fmt.Sprintf("%s:%s:%s", target.Name, job.SerialNumber, job.Reason))
	return nil
}

func (p *RecordingPublisher) Snapshot() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.Records...)
}
