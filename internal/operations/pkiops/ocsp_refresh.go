package pkiops

import (
	"context"
	"fmt"
	"sync"
	"time"
)

type OCSPResolver interface {
	Resolve(context.Context, OCSPQuery) (OCSPRecord, error)
}

type OCSPRefresher struct {
	cache      *OCSPCache
	resolver   OCSPResolver
	clock      Clock
	refreshing map[string]*refreshCall
	mu         sync.Mutex
}

type refreshCall struct {
	done   chan struct{}
	record OCSPRecord
	err    error
}

func NewOCSPRefresher(cache *OCSPCache, resolver OCSPResolver, clock Clock) *OCSPRefresher {
	return &OCSPRefresher{cache: cache, resolver: resolver, clock: useClock(clock), refreshing: map[string]*refreshCall{}}
}

func (r *OCSPRefresher) Lookup(ctx context.Context, authorityID, serial string, skew time.Duration) (OCSPRecord, error) {
	if record, ok := r.cache.Get(authorityID, serial); ok && record.Fresh(r.clock.Now(), skew) {
		return record, nil
	}
	return r.refresh(ctx, authorityID, serial)
}

func (r *OCSPRefresher) refresh(ctx context.Context, authorityID, serial string) (OCSPRecord, error) {
	key := ocspKey(authorityID, serial)
	r.mu.Lock()
	if existing, ok := r.refreshing[key]; ok {
		r.mu.Unlock()
		select {
		case <-existing.done:
			return existing.record, existing.err
		case <-ctx.Done():
			return OCSPRecord{}, ctx.Err()
		}
	}
	call := &refreshCall{done: make(chan struct{})}
	r.refreshing[key] = call
	r.mu.Unlock()

	call.record, call.err = r.resolver.Resolve(ctx, OCSPQuery{AuthorityID: authorityID, SerialNumber: serial, At: r.clock.Now()})
	if call.err == nil {
		call.err = r.cache.Put(call.record)
	}
	if call.err != nil {
		call.err = wrapOperation("refresh OCSP", key, call.err)
	}
	r.mu.Lock()
	delete(r.refreshing, key)
	r.mu.Unlock()
	close(call.done)
	return call.record, call.err
}

func (r *OCSPRefresher) Warm(ctx context.Context, queries []OCSPQuery, workers int) error {
	if workers < 1 {
		workers = 1
	}
	if workers > len(queries) && len(queries) > 0 {
		workers = len(queries)
	}
	jobs := make(chan OCSPQuery)
	errs := make(chan error, len(queries))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for query := range jobs {
				if _, err := r.refresh(ctx, query.AuthorityID, query.SerialNumber); err != nil {
					errs <- err
				}
			}
		}()
	}
	for _, query := range queries {
		select {
		case jobs <- query:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return ctx.Err()
		}
	}
	close(jobs)
	wg.Wait()
	close(errs)
	for err := range errs {
		return fmt.Errorf("warm OCSP cache: %w", err)
	}
	return nil
}
