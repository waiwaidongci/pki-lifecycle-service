package pkiops

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type RolloutState string

const (
	RolloutPlanned    RolloutState = "planned"
	RolloutRunning    RolloutState = "running"
	RolloutPaused     RolloutState = "paused"
	RolloutCompleted  RolloutState = "completed"
	RolloutRolledBack RolloutState = "rolled_back"
)

type RolloutStage struct {
	Name             string        `json:"name"`
	TargetGroups     []string      `json:"target_groups"`
	MinimumHealthy   float64       `json:"minimum_healthy"`
	ObservationDelay time.Duration `json:"observation_delay"`
	StartedAt        time.Time     `json:"started_at,omitempty"`
	CompletedAt      time.Time     `json:"completed_at,omitempty"`
	Healthy          int           `json:"healthy"`
	Unhealthy        int           `json:"unhealthy"`
}

type TrustRollout struct {
	ID             string         `json:"id"`
	BundleID       string         `json:"bundle_id"`
	PreviousBundle string         `json:"previous_bundle"`
	State          RolloutState   `json:"state"`
	Stages         []RolloutStage `json:"stages"`
	CurrentStage   int            `json:"current_stage"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	Version        uint64         `json:"version"`
}

func (r TrustRollout) Validate() error {
	if strings.TrimSpace(r.ID) == "" || strings.TrimSpace(r.BundleID) == "" {
		return fmt.Errorf("rollout id and bundle are required")
	}
	if len(r.Stages) == 0 {
		return fmt.Errorf("rollout requires at least one stage")
	}
	seen := map[string]struct{}{}
	for _, stage := range r.Stages {
		if strings.TrimSpace(stage.Name) == "" || len(stage.TargetGroups) == 0 {
			return fmt.Errorf("rollout stage name and targets are required")
		}
		if stage.MinimumHealthy <= 0 || stage.MinimumHealthy > 1 {
			return fmt.Errorf("stage healthy threshold must be in (0,1]")
		}
		if _, exists := seen[stage.Name]; exists {
			return fmt.Errorf("rollout stage %s is duplicated", stage.Name)
		}
		seen[stage.Name] = struct{}{}
	}
	return nil
}

func (r TrustRollout) Current() (RolloutStage, bool) {
	if r.CurrentStage < 0 || r.CurrentStage >= len(r.Stages) {
		return RolloutStage{}, false
	}
	return r.Stages[r.CurrentStage], true
}

func (r TrustRollout) Clone() TrustRollout {
	r.Stages = append([]RolloutStage(nil), r.Stages...)
	for index := range r.Stages {
		r.Stages[index].TargetGroups = append([]string(nil), r.Stages[index].TargetGroups...)
		sort.Strings(r.Stages[index].TargetGroups)
	}
	return r
}
