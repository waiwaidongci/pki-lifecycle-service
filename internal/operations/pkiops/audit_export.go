package pkiops

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

type AuditExportFilter struct {
	TenantID     string
	ResourceType string
	From         time.Time
	Until        time.Time
}

func (f AuditExportFilter) Match(record AuditRecord) bool {
	if f.TenantID != "" && record.TenantID != f.TenantID {
		return false
	}
	if f.ResourceType != "" && record.ResourceType != f.ResourceType {
		return false
	}
	if !f.From.IsZero() && record.OccurredAt.Before(f.From) {
		return false
	}
	if !f.Until.IsZero() && !record.OccurredAt.Before(f.Until) {
		return false
	}
	return true
}

type AuditExporter struct {
	journal *AuditJournal
}

func NewAuditExporter(journal *AuditJournal) *AuditExporter {
	return &AuditExporter{journal: journal}
}

func (e *AuditExporter) WriteJSONLines(ctx context.Context, output io.Writer, filter AuditExportFilter, pageSize int) (int, error) {
	if pageSize < 1 {
		pageSize = 100
	}
	writer := bufio.NewWriter(output)
	defer writer.Flush()
	after := uint64(0)
	written := 0
	for {
		select {
		case <-ctx.Done():
			return written, ctx.Err()
		default:
		}
		page := e.journal.Range(ctx, after, pageSize)
		if len(page) == 0 {
			break
		}
		for _, record := range page {
			after = record.Sequence
			if !filter.Match(record) {
				continue
			}
			raw, err := json.Marshal(record)
			if err != nil {
				return written, fmt.Errorf("encode audit sequence %d: %w", record.Sequence, err)
			}
			if _, err := writer.Write(append(raw, '\n')); err != nil {
				return written, fmt.Errorf("write audit sequence %d: %w", record.Sequence, err)
			}
			written++
		}
		if len(page) < pageSize {
			break
		}
	}
	if err := writer.Flush(); err != nil {
		return written, fmt.Errorf("flush audit export: %w", err)
	}
	return written, nil
}
