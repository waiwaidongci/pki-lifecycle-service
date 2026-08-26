package pkiops

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
)

type RecoveryShareProvider interface {
	FetchRecoveryShare(context.Context, string, string) (string, error)
}

type recoveryResult struct {
	custodian string
	share     string
	err       error
}

type RecoveryCollector struct {
	provider RecoveryShareProvider
}

func NewRecoveryCollector(provider RecoveryShareProvider) *RecoveryCollector {
	return &RecoveryCollector{provider: provider}
}

func (c *RecoveryCollector) Collect(ctx context.Context, task RecoveryTask) (map[string]string, error) {
	if c == nil || c.provider == nil {
		return nil, fmt.Errorf("recovery share provider is required")
	}
	results := make(chan recoveryResult, len(task.Custodians))
	var wg sync.WaitGroup
	wg.Add(len(task.Custodians))
	for _, custodian := range task.Custodians {
		custodian := custodian
		go func() {
			defer wg.Done()
			share, err := c.provider.FetchRecoveryShare(ctx, task.KeyID, custodian)
			select {
			case results <- recoveryResult{custodian: custodian, share: share, err: err}:
			case <-ctx.Done():
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	shares := make(map[string]string, len(task.Custodians))
	var failures []error
	for {
		select {
		case result, open := <-results:
			if !open {
				if len(failures) > 0 {
					return nil, errors.Join(failures...)
				}
				return shares, nil
			}
			if result.err != nil {
				failures = append(failures, fmt.Errorf("fetch share from %s: %w", result.custodian, result.err))
				continue
			}
			shares[result.custodian] = result.share
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func OrderedRecoveryShares(shares map[string]string) []string {
	custodians := make([]string, 0, len(shares))
	for custodian := range shares {
		custodians = append(custodians, custodian)
	}
	sort.Strings(custodians)
	ordered := make([]string, 0, len(custodians))
	for _, custodian := range custodians {
		ordered = append(ordered, shares[custodian])
	}
	return ordered
}
