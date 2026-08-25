package pkiops

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type RevocationState string

const (
	RevocationQueued     RevocationState = "queued"
	RevocationPublishing RevocationState = "publishing"
	RevocationPublished  RevocationState = "published"
	RevocationFailed     RevocationState = "failed"
)

type RevocationTarget struct {
	Name        string    `json:"name"`
	Required    bool      `json:"required"`
	Attempts    int       `json:"attempts"`
	LastError   string    `json:"last_error,omitempty"`
	PublishedAt time.Time `json:"published_at,omitempty"`
}

type RevocationJob struct {
	ID            string                      `json:"id"`
	CertificateID string                      `json:"certificate_id"`
	SerialNumber  string                      `json:"serial_number"`
	Reason        string                      `json:"reason"`
	State         RevocationState             `json:"state"`
	Targets       map[string]RevocationTarget `json:"targets"`
	CreatedAt     time.Time                   `json:"created_at"`
	UpdatedAt     time.Time                   `json:"updated_at"`
	NextAttemptAt time.Time                   `json:"next_attempt_at"`
	Version       uint64                      `json:"version"`
}

func (j RevocationJob) Validate() error {
	if strings.TrimSpace(j.ID) == "" || strings.TrimSpace(j.CertificateID) == "" {
		return fmt.Errorf("revocation job id and certificate are required")
	}
	if strings.TrimSpace(j.SerialNumber) == "" || strings.TrimSpace(j.Reason) == "" {
		return fmt.Errorf("serial number and reason are required")
	}
	if len(j.Targets) == 0 {
		return fmt.Errorf("at least one publication target is required")
	}
	return nil
}

func (j RevocationJob) Complete() bool {
	for _, target := range j.Targets {
		if target.Required && target.PublishedAt.IsZero() {
			return false
		}
	}
	return true
}

func (j RevocationJob) PendingTargets() []string {
	result := make([]string, 0, len(j.Targets))
	for name, target := range j.Targets {
		if target.PublishedAt.IsZero() {
			result = append(result, name)
		}
	}
	sort.Strings(result)
	return result
}

func (j RevocationJob) Clone() RevocationJob {
	targets := make(map[string]RevocationTarget, len(j.Targets))
	for name, target := range j.Targets {
		targets[name] = target
	}
	j.Targets = targets
	return j
}
