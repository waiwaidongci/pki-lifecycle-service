package pkiops

import (
	"context"
	"fmt"
	"strings"
	"time"
)

type RevocationService struct {
	store     RevocationStore
	registry  *PublicationRegistry
	events    EventSink
	clock     Clock
	baseDelay time.Duration
}

func NewRevocationService(store RevocationStore, registry *PublicationRegistry, events EventSink, clock Clock) *RevocationService {
	return &RevocationService{store: store, registry: registry, events: events, clock: useClock(clock), baseDelay: time.Second}
}

func (s *RevocationService) Queue(ctx context.Context, job RevocationJob) (RevocationJob, error) {
	now := s.clock.Now()
	job.ID = strings.TrimSpace(job.ID)
	job.State = RevocationQueued
	job.CreatedAt = now
	job.UpdatedAt = now
	job.NextAttemptAt = now
	job.Version = 0
	for name, target := range job.Targets {
		target.Name = name
		job.Targets[name] = target
	}
	if err := job.Validate(); err != nil {
		return RevocationJob{}, wrapOperation("queue revocation", job.ID, err)
	}
	if err := s.store.CreateRevocationJob(ctx, job); err != nil {
		return RevocationJob{}, err
	}
	job.Version = 1
	s.emit(ctx, job, "revocation.queued")
	return job.Clone(), nil
}

func (s *RevocationService) Publish(ctx context.Context, id string) (RevocationJob, error) {
	job, err := s.store.LoadRevocationJob(ctx, id)
	if err != nil {
		return RevocationJob{}, err
	}
	if job.State == RevocationPublished {
		return job, nil
	}
	version := job.Version
	job.State = RevocationPublishing
	job.UpdatedAt = s.clock.Now()
	if err := s.store.UpdateRevocationJob(ctx, job, version); err != nil {
		return RevocationJob{}, err
	}
	job.Version++
	var requiredFailures int
	for _, name := range job.PendingTargets() {
		target := job.Targets[name]
		target.Attempts++
		publisher, loadErr := s.registry.Publisher(name)
		if loadErr == nil {
			loadErr = publisher.Publish(ctx, job.Clone(), target)
		}
		if loadErr != nil {
			target.LastError = loadErr.Error()
			if target.Required {
				requiredFailures++
			}
		} else {
			target.LastError = ""
			target.PublishedAt = s.clock.Now()
		}
		job.Targets[name] = target
	}
	version = job.Version
	job.UpdatedAt = s.clock.Now()
	if requiredFailures == 0 && job.Complete() {
		job.State = RevocationPublished
		job.NextAttemptAt = time.Time{}
	} else {
		job.State = RevocationFailed
		job.NextAttemptAt = job.UpdatedAt.Add(s.retryDelay(job))
	}
	if err := s.store.UpdateRevocationJob(ctx, job, version); err != nil {
		return RevocationJob{}, err
	}
	job.Version++
	s.emit(ctx, job, "revocation.publication_finished")
	if requiredFailures > 0 {
		return job.Clone(), wrapOperation("publish revocation", id, fmt.Errorf("%d required targets failed", requiredFailures))
	}
	return job.Clone(), nil
}

func (s *RevocationService) retryDelay(job RevocationJob) time.Duration {
	maximum := 1
	for _, target := range job.Targets {
		if target.Attempts > maximum {
			maximum = target.Attempts
		}
	}
	delay := s.baseDelay
	for attempt := 1; attempt < maximum && delay < time.Hour; attempt++ {
		delay *= 2
	}
	if delay > time.Hour {
		return time.Hour
	}
	return delay
}

func (s *RevocationService) emit(ctx context.Context, job RevocationJob, kind string) {
	if s.events == nil {
		return
	}
	_ = s.events.Append(ctx, Event{ID: fmt.Sprintf("%s-%d", job.ID, job.Version), Kind: kind, ResourceID: job.ID, Actor: "revocation-worker", OccurredAt: s.clock.Now(), Attributes: map[string]string{"state": string(job.State), "certificate_id": job.CertificateID}})
}
