package pki

import (
	"sort"
	"strings"
	"time"
)

type CertificateFilter struct {
	TenantID      string
	CAID          string
	Status        CertificateStatus
	Subject       string
	ExpiresBefore time.Time
}

func FilterCertificates(items []Certificate, filter CertificateFilter) []Certificate {
	out := make([]Certificate, 0, len(items))
	for _, c := range items {
		if filter.CAID != "" && c.CAID != filter.CAID {
			continue
		}
		if filter.Status != "" && c.Status != filter.Status {
			continue
		}
		if filter.Subject != "" && !strings.Contains(strings.ToLower(c.Subject), strings.ToLower(filter.Subject)) {
			continue
		}
		if !filter.ExpiresBefore.IsZero() && !c.NotAfter.Before(filter.ExpiresBefore) {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}
func PageCertificates(items []Certificate, offset, limit int) ([]Certificate, int) {
	total := len(items)
	if offset < 0 {
		offset = 0
	}
	if limit < 1 {
		limit = 20
	}
	if limit > 200 {
		limit = 200
	}
	if offset >= total {
		return []Certificate{}, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return append([]Certificate{}, items[offset:end]...), total
}
func CertificateBySerial(items []Certificate, serial string) (Certificate, bool) {
	for _, c := range items {
		if c.SerialNumber == serial {
			return c, true
		}
	}
	return Certificate{}, false
}
func RequestByIdempotencyKey(items []CertificateRequest, key string) (CertificateRequest, bool) {
	if key == "" {
		return CertificateRequest{}, false
	}
	for _, r := range items {
		if r.IdempotencyKey == key {
			return r, true
		}
	}
	return CertificateRequest{}, false
}
