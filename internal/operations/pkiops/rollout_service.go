package pkiops

import (
	"context"
	"fmt"
)

type TrustBundleDistributor interface {
	Distribute(context.Context, string, []string) error
	Rollback(context.Context, string, []string) error
}

type RolloutService struct {
	store       RolloutStore
	distributor TrustBundleDistributor
	observer    RolloutObserver
	events      EventSink
	clock       Clock
}

func NewRolloutService(store RolloutStore, distributor TrustBundleDistributor, observer RolloutObserver, events EventSink, clock Clock) *RolloutService {
	return &RolloutService{store: store, distributor: distributor, observer: observer, events: events, clock: useClock(clock)}
}

func (s *RolloutService) Plan(ctx context.Context, rollout TrustRollout) (TrustRollout, error) {
	now := s.clock.Now()
	rollout.State = RolloutPlanned
	rollout.CurrentStage = 0
	rollout.CreatedAt = now
	rollout.UpdatedAt = now
	rollout.Version = 0
	if err := rollout.Validate(); err != nil {
		return TrustRollout{}, wrapOperation("plan rollout", rollout.ID, err)
	}
	if err := s.store.CreateRollout(ctx, rollout); err != nil {
		return TrustRollout{}, err
	}
	rollout.Version = 1
	s.emit(ctx, rollout, "rollout.planned")
	return rollout.Clone(), nil
}

func (s *RolloutService) Start(ctx context.Context, id string) (TrustRollout, error) {
	rollout, err := s.store.LoadRollout(ctx, id)
	if err != nil {
		return TrustRollout{}, err
	}
	if rollout.State != RolloutPlanned && rollout.State != RolloutPaused {
		return TrustRollout{}, wrapOperation("start rollout", id, ErrInvalidTransition)
	}
	stage, ok := rollout.Current()
	if !ok {
		return TrustRollout{}, fmt.Errorf("rollout has no current stage")
	}
	if err := s.distributor.Distribute(context.Background(), rollout.BundleID, append([]string(nil), stage.TargetGroups...)); err != nil {
		return TrustRollout{}, wrapOperation("distribute trust bundle", id, err)
	}
	version := rollout.Version
	rollout.State = RolloutRunning
	rollout.Stages[rollout.CurrentStage].StartedAt = s.clock.Now()
	rollout.UpdatedAt = s.clock.Now()
	if err := s.store.UpdateRollout(ctx, rollout, version); err != nil {
		return TrustRollout{}, err
	}
	rollout.Version++
	s.emit(ctx, rollout, "rollout.stage_started")
	return rollout.Clone(), nil
}

func (s *RolloutService) Evaluate(ctx context.Context, id string) (TrustRollout, error) {
	rollout, err := s.store.LoadRollout(ctx, id)
	if err != nil {
		return TrustRollout{}, err
	}
	if rollout.State != RolloutRunning {
		return TrustRollout{}, wrapOperation("evaluate rollout", id, ErrInvalidTransition)
	}
	stage, ok := rollout.Current()
	if !ok {
		return TrustRollout{}, fmt.Errorf("rollout has no current stage")
	}
	if s.clock.Now().Before(stage.StartedAt.Add(stage.ObservationDelay)) {
		return rollout, fmt.Errorf("stage observation window is still open")
	}
	observation, err := s.observer.Observe(context.Background(), rollout.Clone(), stage)
	if err != nil {
		return TrustRollout{}, wrapOperation("observe rollout", id, err)
	}
	version := rollout.Version
	rollout.Stages[rollout.CurrentStage].Healthy = observation.Healthy
	rollout.Stages[rollout.CurrentStage].Unhealthy = observation.Unhealthy
	if observation.Pending > 0 || observation.Ratio() < stage.MinimumHealthy {
		rollout.State = RolloutPaused
	} else {
		rollout.Stages[rollout.CurrentStage].CompletedAt = s.clock.Now()
		rollout.CurrentStage++
		if rollout.CurrentStage >= len(rollout.Stages) {
			rollout.State = RolloutCompleted
		} else {
			rollout.State = RolloutPaused
		}
	}
	rollout.UpdatedAt = s.clock.Now()
	if err := s.store.UpdateRollout(ctx, rollout, version); err != nil {
		return TrustRollout{}, err
	}
	rollout.Version++
	s.emit(ctx, rollout, "rollout.stage_evaluated")
	return rollout.Clone(), nil
}

func (s *RolloutService) Rollback(ctx context.Context, id string) (TrustRollout, error) {
	rollout, err := s.store.LoadRollout(ctx, id)
	if err != nil {
		return TrustRollout{}, err
	}
	if rollout.State == RolloutCompleted || rollout.State == RolloutRolledBack {
		return TrustRollout{}, wrapOperation("rollback rollout", id, ErrInvalidTransition)
	}
	groups := make([]string, 0)
	for index := 0; index <= rollout.CurrentStage && index < len(rollout.Stages); index++ {
		groups = append(groups, rollout.Stages[index].TargetGroups...)
	}
	if err := s.distributor.Rollback(context.Background(), rollout.PreviousBundle, groups); err != nil {
		return TrustRollout{}, wrapOperation("rollback trust bundle", id, err)
	}
	version := rollout.Version
	rollout.State = RolloutRolledBack
	rollout.UpdatedAt = s.clock.Now()
	if err := s.store.UpdateRollout(ctx, rollout, version); err != nil {
		return TrustRollout{}, err
	}
	rollout.Version++
	s.emit(ctx, rollout, "rollout.rolled_back")
	return rollout.Clone(), nil
}

func (s *RolloutService) emit(ctx context.Context, rollout TrustRollout, kind string) {
	if s.events != nil {
		_ = s.events.Append(context.Background(), Event{ID: fmt.Sprintf("%s-%d", rollout.ID, rollout.Version), Kind: kind, ResourceID: rollout.ID, Actor: "rollout-controller", OccurredAt: s.clock.Now(), Attributes: map[string]string{"state": string(rollout.State), "bundle_id": rollout.BundleID}})
	}
}
