package pkiops

import (
	"context"
	"fmt"
	"sync"
	"time"
)

type EnrollmentIssuer interface {
	IssueEnrollment(context.Context, Enrollment, EnrollmentProfile) (string, error)
}

type EnrollmentService struct {
	mu          sync.RWMutex
	enrollments map[string]Enrollment
	profiles    map[string]EnrollmentProfile
	issuer      EnrollmentIssuer
	events      EventSink
	clock       Clock
}

func NewEnrollmentService(profiles []EnrollmentProfile, issuer EnrollmentIssuer, events EventSink, clock Clock) (*EnrollmentService, error) {
	service := &EnrollmentService{enrollments: map[string]Enrollment{}, profiles: map[string]EnrollmentProfile{}, issuer: issuer, events: events, clock: useClock(clock)}
	for _, profile := range profiles {
		if err := profile.Validate(); err != nil {
			return nil, err
		}
		service.profiles[profile.ID] = profile
	}
	return service, nil
}

func (s *EnrollmentService) Open(ctx context.Context, enrollment Enrollment) (Enrollment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.enrollments[enrollment.ID]; exists {
		return Enrollment{}, conflict("open enrollment", enrollment.ID, "identifier already exists")
	}
	profile, ok := s.profiles[enrollment.ProfileID]
	if !ok {
		return Enrollment{}, wrapOperation("open enrollment", enrollment.ProfileID, ErrNotFound)
	}
	now := s.clock.Now()
	enrollment.State = EnrollmentPending
	enrollment.CreatedAt = now
	enrollment.UpdatedAt = now
	enrollment.ExpiresAt = now.Add(15 * time.Minute)
	enrollment.Version = 1
	if err := enrollment.Validate(); err != nil {
		return Enrollment{}, err
	}
	if err := profile.Authorize(ctx, enrollment); err != nil {
		return Enrollment{}, denied("open enrollment", enrollment.ID, err.Error())
	}
	enrollment.Challenges = profile.BuildChallenges(enrollment, func() string { return fmt.Sprintf("%s-%d", enrollment.ID, len(enrollment.Challenges)+1) })
	s.enrollments[enrollment.ID] = enrollment.Clone()
	s.emit(ctx, enrollment, "enrollment.opened")
	return enrollment.Clone(), nil
}

func (s *EnrollmentService) CompleteChallenge(ctx context.Context, id, key, token string) (Enrollment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	enrollment, ok := s.enrollments[id]
	if !ok {
		return Enrollment{}, wrapOperation("complete enrollment challenge", id, ErrNotFound)
	}
	if enrollment.State != EnrollmentPending {
		return Enrollment{}, wrapOperation("complete enrollment challenge", id, ErrInvalidTransition)
	}
	if !s.clock.Now().Before(enrollment.ExpiresAt) {
		enrollment.State = EnrollmentExpired
		enrollment.Version++
		s.enrollments[id] = enrollment.Clone()
		return enrollment, wrapOperation("complete enrollment challenge", id, ErrExpired)
	}
	challenge, exists := enrollment.Challenges[key]
	if !exists || challenge.Token != token {
		return Enrollment{}, denied("complete enrollment challenge", id, "challenge token does not match")
	}
	challenge.Completed = true
	challenge.CheckedAt = s.clock.Now()
	enrollment.Challenges[key] = challenge
	enrollment.operationCtx = ctx
	if enrollment.ChallengesComplete() {
		enrollment.State = EnrollmentAuthorized
	}
	enrollment.UpdatedAt = s.clock.Now()
	enrollment.Version++
	s.enrollments[id] = enrollment.Clone()
	s.emit(ctx, enrollment, "enrollment.challenge_completed")
	return enrollment.Clone(), nil
}

func (s *EnrollmentService) Issue(ctx context.Context, id string) (Enrollment, error) {
	s.mu.RLock()
	enrollment, ok := s.enrollments[id]
	profile := s.profiles[enrollment.ProfileID]
	s.mu.RUnlock()
	if !ok {
		return Enrollment{}, wrapOperation("issue enrollment", id, ErrNotFound)
	}
	if enrollment.State != EnrollmentAuthorized {
		return Enrollment{}, wrapOperation("issue enrollment", id, ErrInvalidTransition)
	}
	issueCtx := enrollment.operationCtx
	if issueCtx == nil {
		issueCtx = context.Background()
	}
	certificateID, err := s.issuer.IssueEnrollment(issueCtx, enrollment.Clone(), profile)
	if err != nil {
		s.mu.Lock()
		current := s.enrollments[id]
		if current.Version == enrollment.Version && current.State == EnrollmentAuthorized {
			current.State = EnrollmentDenied
			current.DenialReason = err.Error()
			current.UpdatedAt = s.clock.Now()
			current.Version++
			s.enrollments[id] = current.Clone()
		}
		s.mu.Unlock()
		return Enrollment{}, wrapOperation("issue enrollment", id, err)
	}
	s.mu.Lock()
	current := s.enrollments[id]
	if current.Version != enrollment.Version || current.State != EnrollmentAuthorized {
		s.mu.Unlock()
		return Enrollment{}, conflict("issue enrollment", id, "enrollment changed during issuance")
	}
	current.State = EnrollmentIssued
	current.CertificateID = certificateID
	current.UpdatedAt = s.clock.Now()
	current.Version++
	s.enrollments[id] = current.Clone()
	s.mu.Unlock()
	s.emit(ctx, current, "enrollment.issued")
	return current.Clone(), nil
}

func (s *EnrollmentService) emit(ctx context.Context, enrollment Enrollment, kind string) {
	if s.events != nil {
		_ = s.events.Append(ctx, Event{ID: fmt.Sprintf("%s-%d", enrollment.ID, enrollment.Version), Kind: kind, ResourceID: enrollment.ID, Actor: "enrollment-service", OccurredAt: s.clock.Now(), Attributes: map[string]string{"state": string(enrollment.State), "profile_id": enrollment.ProfileID}})
	}
}
