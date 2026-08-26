package pkiops

import (
	"context"
	"fmt"
	"sort"
	"sync"
)

type AuditJournal struct {
	mu      sync.RWMutex
	records []AuditRecord
	byID    map[string]uint64
}

func NewAuditJournal() *AuditJournal {
	return &AuditJournal{byID: map[string]uint64{}}
}

func (j *AuditJournal) Append(_ context.Context, record AuditRecord) (AuditRecord, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, exists := j.byID[record.ID]; exists {
		return AuditRecord{}, conflict("append audit record", record.ID, "identifier already exists")
	}
	record.Sequence = uint64(len(j.records) + 1)
	if len(j.records) > 0 {
		record.PreviousHash = j.records[len(j.records)-1].Hash
	}
	if err := record.Validate(); err != nil {
		return AuditRecord{}, err
	}
	hash, err := record.CalculateHash()
	if err != nil {
		return AuditRecord{}, err
	}
	record.Hash = hash
	j.records = append(j.records, record.Clone())
	j.byID[record.ID] = record.Sequence
	return record.Clone(), nil
}

func (j *AuditJournal) Get(_ context.Context, id string) (AuditRecord, error) {
	j.mu.RLock()
	defer j.mu.RUnlock()
	sequence, ok := j.byID[id]
	if !ok || sequence == 0 || sequence > uint64(len(j.records)) {
		return AuditRecord{}, wrapOperation("load audit record", id, ErrNotFound)
	}
	return j.records[sequence-1].Clone(), nil
}

func (j *AuditJournal) Range(_ context.Context, after uint64, limit int) []AuditRecord {
	j.mu.RLock()
	defer j.mu.RUnlock()
	if limit < 1 {
		limit = 100
	}
	result := make([]AuditRecord, 0, limit)
	for _, record := range j.records {
		if record.Sequence > after {
			result = append(result, record.Clone())
			if len(result) == limit {
				break
			}
		}
	}
	sort.Slice(result, func(i, k int) bool { return result[i].Sequence < result[k].Sequence })
	return result
}

func (j *AuditJournal) VerifyChain() error {
	j.mu.RLock()
	defer j.mu.RUnlock()
	for index, record := range j.records {
		expected, err := record.CalculateHash()
		if err != nil {
			return err
		}
		if expected != record.Hash {
			return fmt.Errorf("audit record %d hash does not match", record.Sequence)
		}
		if index > 0 {
			if err := record.Verify(j.records[index-1]); err != nil {
				return fmt.Errorf("audit chain at sequence %d: %w", record.Sequence, err)
			}
		}
	}
	return nil
}

func (j *AuditJournal) Size() int {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return len(j.records)
}
