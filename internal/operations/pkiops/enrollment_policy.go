package pkiops

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type EnrollmentProfile struct {
	ID                 string
	AllowedDNSSuffixes []string
	MaximumSANs        int
	Validity           time.Duration
	ChallengeTypes     []string
	AllowWildcards     bool
}

func (p EnrollmentProfile) Validate() error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("enrollment profile id is required")
	}
	if p.MaximumSANs < 1 || p.MaximumSANs > 100 {
		return fmt.Errorf("maximum SAN count must be between one and one hundred")
	}
	if p.Validity <= 0 || p.Validity > 397*24*time.Hour {
		return fmt.Errorf("enrollment validity is outside policy")
	}
	if len(p.ChallengeTypes) == 0 {
		return fmt.Errorf("at least one challenge type is required")
	}
	return nil
}

func (p EnrollmentProfile) Authorize(ctx context.Context, enrollment Enrollment) error {
	if len(enrollment.SANs) > p.MaximumSANs {
		return fmt.Errorf("requested %d SANs exceeds profile maximum %d", len(enrollment.SANs), p.MaximumSANs)
	}
	for _, san := range enrollment.SANs {
		if strings.HasPrefix(san, "*.") && !p.AllowWildcards {
			return fmt.Errorf("wildcard SAN %s is not permitted", san)
		}
		if len(p.AllowedDNSSuffixes) > 0 && !matchesSuffix(san, p.AllowedDNSSuffixes) {
			return fmt.Errorf("SAN %s is outside allowed namespaces", san)
		}
	}
	return nil
}

func matchesSuffix(name string, suffixes []string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(name, "*.") {
		name = strings.TrimPrefix(name, "*.")
	}
	for _, suffix := range suffixes {
		suffix = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(suffix), "."))
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return true
		}
	}
	return false
}

func (p EnrollmentProfile) BuildChallenges(enrollment Enrollment, token func() string) map[string]EnrollmentChallenge {
	challenges := map[string]EnrollmentChallenge{}
	identifiers := append([]string(nil), enrollment.SANs...)
	if len(identifiers) == 0 {
		identifiers = []string{enrollment.CommonName}
	}
	sort.Strings(identifiers)
	for _, challengeType := range p.ChallengeTypes {
		for _, identifier := range identifiers {
			key := filepath.Clean(challengeType + "/" + identifier)
			challenges[key] = EnrollmentChallenge{Type: challengeType, Identifier: identifier, Token: token()}
		}
	}
	return challenges
}
