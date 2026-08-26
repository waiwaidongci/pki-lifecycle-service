package pkiops

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPKI021CacheConcurrentAccessIsSynchronized(t *testing.T) {
	cache := NewOCSPCache(8)
	now := time.Date(2026, 8, 26, 2, 0, 0, 0, time.UTC)
	record := validOCSPRecord021(now)
	if err := cache.Put(record); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	for worker := 0; worker < 6; worker++ {
		wg.Add(1)
		go func(writer bool) {
			defer wg.Done()
			<-start
			for attempt := 0; attempt < 200; attempt++ {
				if writer {
					_ = cache.Put(record)
				} else {
					_, _ = cache.Get(record.AuthorityID, record.SerialNumber)
				}
			}
		}(worker%2 == 0)
	}
	close(start)
	wg.Wait()
}

func TestPKI021ConcurrentLookupSharesOneRefresh(t *testing.T) {
	now := time.Date(2026, 8, 26, 2, 5, 0, 0, time.UTC)
	resolver := &blockingOCSPResolver021{
		started: make(chan struct{}, 2),
		release: make(chan struct{}),
		now:     now,
	}
	refresher := NewOCSPRefresher(NewOCSPCache(8), resolver, NewManualClock(now))
	start := make(chan struct{})
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			<-start
			_, err := refresher.Lookup(context.Background(), "authority-021", "serial-021", 0)
			errs <- err
		}()
	}
	close(start)
	select {
	case <-resolver.started:
	case <-time.After(time.Second):
		t.Fatal("resolver did not start")
	}
	select {
	case <-resolver.started:
	case <-time.After(75 * time.Millisecond):
	}
	close(resolver.release)
	for i := 0; i < 2; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if calls := resolver.calls.Load(); calls != 1 {
		t.Fatalf("resolver calls=%d, want one shared refresh", calls)
	}
}

func TestPKI021WarmWaitsForAllResolvers(t *testing.T) {
	now := time.Date(2026, 8, 26, 2, 10, 0, 0, time.UTC)
	resolver := immediateOCSPResolver021{now: now}
	refresher := NewOCSPRefresher(NewOCSPCache(8), resolver, NewManualClock(now))
	done := make(chan error, 1)
	go func() {
		done <- refresher.Warm(context.Background(), []OCSPQuery{
			{AuthorityID: "authority-021", SerialNumber: "serial-a"},
			{AuthorityID: "authority-021", SerialNumber: "serial-b"},
		}, 2)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("warm did not finish after all resolver calls completed")
	}
}

func TestPKI021ResponderCountsConcurrentResponses(t *testing.T) {
	now := time.Date(2026, 8, 26, 2, 15, 0, 0, time.UTC)
	cache := NewOCSPCache(8)
	if err := cache.Put(validOCSPRecord021(now)); err != nil {
		t.Fatal(err)
	}
	refresher := NewOCSPRefresher(cache, immediateOCSPResolver021{now: now}, NewManualClock(now))
	responder := NewOCSPResponder(refresher, DigestOCSPSigner{Key: []byte("key-021")})
	start := make(chan struct{})
	stopReader := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		for {
			select {
			case <-stopReader:
				return
			default:
				_ = responder.Served("authority-021", "serial-021")
			}
		}
	}()
	const responses = 32
	for i := 0; i < responses; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := responder.Respond(context.Background(), "authority-021", "serial-021"); err != nil {
				t.Errorf("respond: %v", err)
			}
		}()
	}
	close(start)
	time.Sleep(25 * time.Millisecond)
	close(stopReader)
	wg.Wait()
	if got := responder.Served("authority-021", "serial-021"); got != responses {
		t.Fatalf("served=%d, want %d", got, responses)
	}
}

type blockingOCSPResolver021 struct {
	started chan struct{}
	release chan struct{}
	now     time.Time
	calls   atomic.Int32
}

func (r *blockingOCSPResolver021) Resolve(context.Context, OCSPQuery) (OCSPRecord, error) {
	r.calls.Add(1)
	r.started <- struct{}{}
	<-r.release
	return validOCSPRecord021(r.now), nil
}

type immediateOCSPResolver021 struct {
	now time.Time
}

func (r immediateOCSPResolver021) Resolve(_ context.Context, query OCSPQuery) (OCSPRecord, error) {
	record := validOCSPRecord021(r.now)
	record.AuthorityID = query.AuthorityID
	record.SerialNumber = query.SerialNumber
	return record, nil
}

func validOCSPRecord021(now time.Time) OCSPRecord {
	return OCSPRecord{
		AuthorityID:  "authority-021",
		SerialNumber: "serial-021",
		Disposition:  OCSPGood,
		ProducedAt:   now,
		ThisUpdate:   now.Add(-time.Minute),
		NextUpdate:   now.Add(time.Minute),
		Revision:     1,
	}
}
