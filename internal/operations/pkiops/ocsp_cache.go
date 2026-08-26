package pkiops

import (
	"fmt"
	"sync"
	"time"
)

type OCSPCache struct {
	mu      sync.RWMutex
	records map[string]OCSPRecord
	limit   int
}

func NewOCSPCache(limit int) *OCSPCache {
	if limit < 1 {
		limit = 1024
	}
	return &OCSPCache{records: map[string]OCSPRecord{}, limit: limit}
}

func ocspKey(authorityID, serial string) string {
	return authorityID + ":" + serial
}

func (c *OCSPCache) Put(record OCSPRecord) error {
	if err := record.Validate(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := ocspKey(record.AuthorityID, record.SerialNumber)
	if current, exists := c.records[key]; exists && current.Revision > record.Revision {
		return conflict("cache OCSP", key, fmt.Sprintf("incoming revision %d is older than %d", record.Revision, current.Revision))
	}
	if _, exists := c.records[key]; !exists && len(c.records) >= c.limit {
		c.evictOldestLocked()
	}
	c.records[key] = record
	return nil
}

func (c *OCSPCache) Get(authorityID, serial string) (OCSPRecord, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	record, ok := c.records[ocspKey(authorityID, serial)]
	return record, ok
}

func (c *OCSPCache) Remove(authorityID, serial string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.records, ocspKey(authorityID, serial))
}

func (c *OCSPCache) PurgeExpired(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	for key, record := range c.records {
		if !now.Before(record.NextUpdate) {
			delete(c.records, key)
			removed++
		}
	}
	return removed
}

func (c *OCSPCache) evictOldestLocked() {
	var oldestKey string
	var oldest time.Time
	for key, record := range c.records {
		if oldestKey == "" || record.ProducedAt.Before(oldest) {
			oldestKey = key
			oldest = record.ProducedAt
		}
	}
	delete(c.records, oldestKey)
}

func (c *OCSPCache) Size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.records)
}
