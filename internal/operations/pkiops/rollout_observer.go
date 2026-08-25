package pkiops

import (
	"context"
	"fmt"
	"sync"
)

type StageObservation struct {
	Healthy   int
	Unhealthy int
	Pending   int
}

func (o StageObservation) Ratio() float64 {
	total := o.Healthy + o.Unhealthy
	if total == 0 {
		return 0
	}
	return float64(o.Healthy) / float64(total)
}

type RolloutObserver interface {
	Observe(context.Context, TrustRollout, RolloutStage) (StageObservation, error)
}

type MemoryRolloutObserver struct {
	mu           sync.RWMutex
	Observations map[string]StageObservation
	Failures     map[string]error
}

func NewMemoryRolloutObserver() *MemoryRolloutObserver {
	return &MemoryRolloutObserver{Observations: map[string]StageObservation{}, Failures: map[string]error{}}
}

func observationKey(rolloutID, stage string) string {
	return rolloutID + ":" + stage
}

func (o *MemoryRolloutObserver) Set(rolloutID, stage string, observation StageObservation) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.Observations[observationKey(rolloutID, stage)] = observation
}

func (o *MemoryRolloutObserver) SetFailure(rolloutID, stage string, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.Failures[observationKey(rolloutID, stage)] = err
}

func (o *MemoryRolloutObserver) Observe(ctx context.Context, rollout TrustRollout, stage RolloutStage) (StageObservation, error) {
	select {
	case <-ctx.Done():
		return StageObservation{}, ctx.Err()
	default:
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	key := observationKey(rollout.ID, stage.Name)
	if err := o.Failures[key]; err != nil {
		return StageObservation{}, err
	}
	observation, ok := o.Observations[key]
	if !ok {
		return StageObservation{}, fmt.Errorf("stage observation is not available")
	}
	return observation, nil
}
