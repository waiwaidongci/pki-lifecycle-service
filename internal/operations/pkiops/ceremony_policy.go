package pkiops

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

type CustodianRegistry interface {
	RoleFor(custodianID string) (string, bool)
	TokenFor(custodianID string) ([]byte, bool)
}

type StaticCustodianRegistry struct {
	Roles  map[string]string
	Tokens map[string][]byte
}

func (r StaticCustodianRegistry) RoleFor(id string) (string, bool) {
	role, ok := r.Roles[id]
	return role, ok
}

func (r StaticCustodianRegistry) TokenFor(id string) ([]byte, bool) {
	token, ok := r.Tokens[id]
	return append([]byte(nil), token...), ok
}

type CeremonyPolicy struct {
	Registry CustodianRegistry
}

func (p CeremonyPolicy) Authenticate(custodianID, token string) (CustodianPresence, error) {
	custodianID = strings.TrimSpace(custodianID)
	if custodianID == "" || token == "" {
		return CustodianPresence{}, fmt.Errorf("custodian and token are required")
	}
	if p.Registry == nil {
		return CustodianPresence{}, fmt.Errorf("custodian registry is not configured")
	}
	role, ok := p.Registry.RoleFor(custodianID)
	if !ok {
		return CustodianPresence{}, fmt.Errorf("custodian is not registered")
	}
	expected, ok := p.Registry.TokenFor(custodianID)
	if !ok {
		return CustodianPresence{}, fmt.Errorf("custodian has no active token")
	}
	digest := sha256.Sum256([]byte(token))
	expectedDigest := sha256.Sum256(expected)
	if digest != expectedDigest {
		return CustodianPresence{}, fmt.Errorf("custodian token does not match")
	}
	return CustodianPresence{CustodianID: custodianID, Role: role, TokenDigest: hex.EncodeToString(digest[:])}, nil
}

func (p CeremonyPolicy) Ready(ceremony KeyCeremony) bool {
	present := map[string]struct{}{}
	for _, presence := range ceremony.Presence {
		present[presence.Role] = struct{}{}
	}
	for _, role := range ceremony.RequiredRoles {
		if _, ok := present[role]; !ok {
			return false
		}
	}
	return true
}
