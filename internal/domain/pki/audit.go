package pki

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

type Operation struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenant_id"`
	EntityType   string            `json:"entity_type"`
	EntityID     string            `json:"entity_id"`
	Action       string            `json:"action"`
	Actor        string            `json:"actor"`
	RequestID    string            `json:"request_id"`
	Fields       map[string]string `json:"fields"`
	At           time.Time         `json:"at"`
	PreviousHash string            `json:"previous_hash"`
	Hash         string            `json:"hash"`
}

func (o Operation) ComputeHash() string {
	copy := o
	copy.Hash = ""
	b, _ := json.Marshal(copy)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func AppendOperation(chain []Operation, next Operation) ([]Operation, error) {
	if next.ID == "" || next.Action == "" || next.Actor == "" {
		return chain, fmt.Errorf("operation identity, action and actor are required")
	}
	if len(chain) > 0 {
		previous := chain[len(chain)-1]
		if previous.Hash != previous.ComputeHash() {
			return chain, fmt.Errorf("operation chain is corrupt")
		}
		next.PreviousHash = previous.Hash
	}
	next.Hash = next.ComputeHash()
	return append(chain, next), nil
}

func VerifyOperations(chain []Operation) error {
	previous := ""
	for i, operation := range chain {
		if operation.PreviousHash != previous {
			return fmt.Errorf("operation %d previous hash mismatch", i)
		}
		if operation.Hash != operation.ComputeHash() {
			return fmt.Errorf("operation %d hash mismatch", i)
		}
		previous = operation.Hash
	}
	return nil
}

func FilterOperations(chain []Operation, tenant, entity string, since time.Time) []Operation {
	out := make([]Operation, 0)
	for _, operation := range chain {
		if tenant != "" && operation.TenantID != tenant {
			continue
		}
		if entity != "" && operation.EntityID != entity {
			continue
		}
		if !since.IsZero() && operation.At.Before(since) {
			continue
		}
		out = append(out, operation)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}
