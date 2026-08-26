package pkiops

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

type Event struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	ResourceID string            `json:"resource_id"`
	Actor      string            `json:"actor"`
	OccurredAt time.Time         `json:"occurred_at"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

func (e Event) Validate() error {
	if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.Kind) == "" {
		return fmt.Errorf("event id and kind are required")
	}
	if strings.TrimSpace(e.ResourceID) == "" || e.OccurredAt.IsZero() {
		return fmt.Errorf("event resource and occurrence time are required")
	}
	return nil
}

type EventSink interface {
	Append(context.Context, Event) error
}

type MemoryEventSink struct {
	mu     sync.RWMutex
	events []Event
}

func (s *MemoryEventSink) Append(_ context.Context, event Event) error {
	if err := event.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	copyEvent := event
	copyEvent.Attributes = cloneStrings(event.Attributes)
	s.events = append(s.events, copyEvent)
	return nil
}

func (s *MemoryEventSink) List(resourceID string) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make([]Event, 0, len(s.events))
	for _, event := range s.events {
		if resourceID == "" || event.ResourceID == resourceID {
			event.Attributes = cloneStrings(event.Attributes)
			result = append(result, event)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].OccurredAt.Before(result[j].OccurredAt) })
	return result
}

func cloneStrings(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}
