package pkiservice

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ali/go-0821/pki-lifecycle-service/internal/domain/pki"
)

type LifecycleReport struct {
	Checked     int       `json:"checked"`
	Expiring    []string  `json:"expiring"`
	Expired     []string  `json:"expired"`
	Renewable   []string  `json:"renewable"`
	GeneratedAt time.Time `json:"generated_at"`
}

func (s *Service) InspectLifecycle(ctx context.Context, within, renewBefore time.Duration) (LifecycleReport, error) {
	certs, err := s.repo.ListCertificates(ctx)
	if err != nil {
		return LifecycleReport{}, fmt.Errorf("list certificates: %w", err)
	}
	now := s.now()
	report := LifecycleReport{Checked: len(certs), GeneratedAt: now, Expiring: []string{}, Expired: []string{}, Renewable: []string{}}
	for _, cert := range certs {
		if !cert.NotAfter.After(now) {
			report.Expired = append(report.Expired, cert.ID)
			continue
		}
		if cert.NotAfter.Before(now.Add(within)) {
			report.Expiring = append(report.Expiring, cert.ID)
		}
		if pki.PlanRenewal(cert, now, renewBefore).Eligible {
			report.Renewable = append(report.Renewable, cert.ID)
		}
	}
	sort.Strings(report.Expired)
	sort.Strings(report.Expiring)
	sort.Strings(report.Renewable)
	return report, nil
}

type BatchIssueResult struct {
	Issued []pki.Certificate `json:"issued"`
	Failed map[string]string `json:"failed"`
}

func (s *Service) IssueApproved(ctx context.Context, requestIDs []string, concurrency int) BatchIssueResult {
	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > 16 {
		concurrency = 16
	}
	jobs := make(chan string)
	type result struct {
		cert pki.Certificate
		id   string
		err  error
	}
	results := make(chan result, len(requestIDs))
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				cert, err := s.Issue(ctx, id)
				results <- result{cert: cert, id: id, err: err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, id := range requestIDs {
			select {
			case jobs <- id:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()
	out := BatchIssueResult{Issued: []pki.Certificate{}, Failed: map[string]string{}}
	for item := range results {
		if item.err != nil {
			out.Failed[item.id] = item.err.Error()
		} else {
			out.Issued = append(out.Issued, item.cert)
		}
	}
	return out
}

type RetryPolicy struct {
	Maximum      int
	Initial      time.Duration
	MaximumDelay time.Duration
}

func (p RetryPolicy) Delay(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := p.Initial
	if delay <= 0 {
		delay = 100 * time.Millisecond
	}
	for i := 1; i < attempt; i++ {
		delay *= 2
		if p.MaximumDelay > 0 && delay >= p.MaximumDelay {
			return p.MaximumDelay
		}
	}
	return delay
}
func (p RetryPolicy) CanRetry(attempt int, err error) bool { return err != nil && attempt < p.Maximum }

type LifecycleWorker struct {
	service     *Service
	interval    time.Duration
	renewBefore time.Duration
	stop        chan struct{}
	done        chan struct{}
}

func NewLifecycleWorker(service *Service, interval, renewBefore time.Duration) *LifecycleWorker {
	if interval <= 0 {
		interval = time.Hour
	}
	return &LifecycleWorker{service: service, interval: interval, renewBefore: renewBefore, stop: make(chan struct{}), done: make(chan struct{})}
}
func (w *LifecycleWorker) Start(ctx context.Context) {
	go func() {
		defer close(w.done)
		ticker := time.NewTicker(w.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-w.stop:
				return
			case <-ticker.C:
				_, _ = w.service.InspectLifecycle(ctx, 30*24*time.Hour, w.renewBefore)
			}
		}
	}()
}
func (w *LifecycleWorker) Stop() { close(w.stop); <-w.done }
