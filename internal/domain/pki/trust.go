package pki

import (
	"fmt"
	"strings"
)

func ValidateTrustPolicy(policy TrustPolicy) error {
	if strings.TrimSpace(policy.ID) == "" || strings.TrimSpace(policy.TenantID) == "" {
		return fmt.Errorf("trust policy identity is required")
	}
	if policy.MaxValidity < 0 {
		return fmt.Errorf("max validity cannot be negative")
	}
	return nil
}
