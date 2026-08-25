package pkiops

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

type nonceRecord struct {
	ExpiresAt time.Time
	Used      bool
}

type NonceStore struct {
	mu     sync.Mutex
	nonces map[string]nonceRecord
	clock  Clock
	ttl    time.Duration
}

func NewNonceStore(clock Clock, ttl time.Duration) *NonceStore {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &NonceStore{nonces: map[string]nonceRecord{}, clock: useClock(clock), ttl: ttl}
}

func (s *NonceStore) Issue() (string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate enrollment nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nonces[nonce] = nonceRecord{ExpiresAt: s.clock.Now().Add(s.ttl)}
	return nonce, nil
}

func (s *NonceStore) Consume(ctx context.Context, nonce string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.nonces[nonce]
	if !ok {
		return wrapOperation("consume enrollment nonce", nonce, ErrNotFound)
	}
	if record.Used {
		return conflict("consume enrollment nonce", nonce, "nonce was already used")
	}
	if !s.clock.Now().Before(record.ExpiresAt) {
		delete(s.nonces, nonce)
		return wrapOperation("consume enrollment nonce", nonce, ErrExpired)
	}
	record.Used = true
	s.nonces[nonce] = record
	return nil
}

func (s *NonceStore) Purge() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	now := s.clock.Now()
	for nonce, record := range s.nonces {
		if record.Used || !now.Before(record.ExpiresAt) {
			delete(s.nonces, nonce)
			removed++
		}
	}
	return removed
}
