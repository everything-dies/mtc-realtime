package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/everything-dies/mechanization-takes-command/platform"
)

// Event is a tenant-scoped message delivered to subscribers.
type Event struct {
	ID         string          `json:"id"`
	Topic      string          `json:"topic"`
	Tenant     string          `json:"tenant"`
	Type       string          `json:"type"`
	TraceID    string          `json:"traceId,omitempty"`
	OccurredAt time.Time       `json:"occurredAt"`
	Data       json.RawMessage `json:"data"`
}

// EventBus propagates events across replicas
// (for example via PostgreSQL LISTEN/NOTIFY, mtc-pubsub, or Redis).
type EventBus interface {
	PublishEvent(ctx context.Context, event Event) error
}

// CancelBus propagates stream cancellation signals across replicas
// (for example via PostgreSQL LISTEN/NOTIFY, mtc-pubsub, or Redis).
type CancelBus interface {
	PublishCancel(ctx context.Context, tenant, topic string) error
}

// HubConfig controls the size of connection queues, per-tenant history, and cross-replica cancel behavior.
// A zero HistorySize disables replay.
type HubConfig struct {
	BufferSize          int
	HistorySize         int
	MaxStreamsPerTenant int
	MaxGlobalStreams    int
	EventBus            EventBus
	CancelBus           CancelBus
	CancelTTL           time.Duration
	Now                 func() time.Time
}

type streamKey struct{ tenant, topic string }

// Subscription represents an active topic subscription on a Hub.
type Subscription struct {
	tenant       string
	subject      string
	sessionID    string
	topics       map[string]bool
	events       chan Event
	done         chan struct{}
	reason       string
	unsubscribed bool
}

// Events returns the channel receiving delivered events.
func (s *Subscription) Events() <-chan Event { return s.events }

// Done returns a channel closed when the subscription terminates.
func (s *Subscription) Done() <-chan struct{} { return s.done }

// Subject returns the optional subject identifier associated with the subscription.
func (s *Subscription) Subject() string { return s.subject }

// SessionID returns the optional session identifier associated with the subscription.
func (s *Subscription) SessionID() string { return s.sessionID }

// Reason returns the termination reason; callers must wait for Done() to close before reading it.
func (s *Subscription) Reason() string { return s.reason }

type cancelWatcher struct {
	cancel context.CancelCauseFunc
}

// Hub routes events without waiting for slow subscribers.
type Hub struct {
	mu            sync.Mutex
	config        HubConfig
	subscribers   map[*Subscription]struct{}
	tenantStreams map[string]int
	totalStreams  int
	history       map[streamKey][]Event
	watchers      map[streamKey]map[*cancelWatcher]struct{}
	tombstones    map[streamKey]time.Time
	closed        bool
	wg            sync.WaitGroup
}

var (
	ErrClosed            = errors.New("realtime hub closed")
	ErrStreamCanceled    = errors.New("realtime stream canceled")
	ErrTenantStreamLimit = errors.New("tenant concurrent stream limit exceeded")
	ErrGlobalStreamLimit = errors.New("global concurrent stream limit exceeded")
)

func NewHub(config HubConfig) *Hub {
	if config.BufferSize <= 0 {
		config.BufferSize = 64
	}
	if config.HistorySize < 0 {
		config.HistorySize = 0
	}
	if config.CancelTTL <= 0 {
		config.CancelTTL = 30 * time.Second
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return &Hub{
		config:        config,
		subscribers:   make(map[*Subscription]struct{}),
		tenantStreams: make(map[string]int),
		history:       make(map[streamKey][]Event),
		watchers:      make(map[streamKey]map[*cancelWatcher]struct{}),
		tombstones:    make(map[streamKey]time.Time),
	}
}

// PublishLocal validates and delivers the event to local subscribers and history.
// It never publishes to EventBus, preventing broadcast loops when invoked by a bus consumer.
func (h *Hub) PublishLocal(ctx context.Context, event Event) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if event.Tenant == "" || event.Topic == "" || strings.ContainsAny(event.ID+event.Type, "\r\n\x00") || !json.Valid(event.Data) {
		return errors.New("event requires tenant, topic, and valid JSON data")
	}
	event.Data = append(json.RawMessage(nil), event.Data...)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrClosed
	}
	if h.config.HistorySize > 0 {
		k := streamKey{event.Tenant, event.Topic}
		history := append(h.history[k], event)
		if len(history) > h.config.HistorySize {
			history = append([]Event(nil), history[len(history)-h.config.HistorySize:]...)
		}
		h.history[k] = history
	}
	for s := range h.subscribers {
		if s.tenant != event.Tenant || !s.topics[event.Topic] {
			continue
		}
		select {
		case s.events <- event:
		default:
			h.stopLocked(s, "slow")
			log.Printf("realtime: dropped slow subscriber")
		}
	}
	return nil
}

// Publish copies the payload and delivers it to matching tenant and topic subscriptions.
// If HubConfig.EventBus is configured, it synchronously propagates the event to peer replicas.
func (h *Hub) Publish(ctx context.Context, event Event) error {
	if err := h.PublishLocal(ctx, event); err != nil {
		return err
	}
	if h.config.EventBus != nil {
		return h.config.EventBus.PublishEvent(ctx, event)
	}
	return nil
}

func (h *Hub) stopLocked(s *Subscription, reason string) {
	if _, ok := h.subscribers[s]; !ok {
		return
	}
	delete(h.subscribers, s)
	s.reason = reason
	close(s.done)
}

func (h *Hub) subscribe(tenant string, topics []string, lastID string) (*Subscription, []Event, error) {
	return h.subscribeWithIdentity(tenant, "", "", topics, lastID)
}

// Subscribe registers a tenant-scoped subscription for topics, optionally replaying events after lastID.
func (h *Hub) Subscribe(tenant string, topics []string, lastID string) (*Subscription, []Event, error) {
	return h.subscribe(tenant, topics, lastID)
}

// SubscribeWithIdentity registers a tenant-scoped subscription attributed to an optional subject and sessionID.
func (h *Hub) SubscribeWithIdentity(tenant, subject, sessionID string, topics []string) (*Subscription, []Event, error) {
	return h.subscribeWithIdentity(tenant, subject, sessionID, topics, "")
}

func (h *Hub) subscribeWithIdentity(tenant, subject, sessionID string, topics []string, lastID string) (*Subscription, []Event, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, nil, ErrClosed
	}
	if h.config.MaxGlobalStreams > 0 && h.totalStreams >= h.config.MaxGlobalStreams {
		return nil, nil, ErrGlobalStreamLimit
	}
	if h.config.MaxStreamsPerTenant > 0 && h.tenantStreams[tenant] >= h.config.MaxStreamsPerTenant {
		return nil, nil, ErrTenantStreamLimit
	}
	now := h.config.Now()
	h.pruneTombstonesLocked(now)
	for _, topic := range topics {
		if h.isTombstonedLocked(streamKey{tenant, topic}, now) {
			return nil, nil, ErrStreamCanceled
		}
	}
	s := &Subscription{
		tenant:    tenant,
		subject:   subject,
		sessionID: sessionID,
		topics:    make(map[string]bool),
		events:    make(chan Event, h.config.BufferSize),
		done:      make(chan struct{}),
	}
	for _, topic := range topics {
		s.topics[topic] = true
	}
	var replay []Event
	if lastID != "" {
		// The ID identifies a position in one topic; other topics start with live events.
		for _, topic := range topics {
			history := h.history[streamKey{tenant, topic}]
			for i := len(history) - 1; i >= 0; i-- {
				if history[i].ID == lastID {
					replay = append(replay, history[i+1:]...)
					break
				}
			}
		}
	}
	h.subscribers[s] = struct{}{}
	h.tenantStreams[tenant]++
	h.totalStreams++
	h.wg.Add(1)
	return s, replay, nil
}

// Unsubscribe detaches a subscription and releases its tenant and global stream counters.
func (h *Hub) Unsubscribe(s *Subscription) {
	h.unsubscribe(s)
}

func (h *Hub) unsubscribe(s *Subscription) {
	if s == nil {
		return
	}
	h.mu.Lock()
	if s.unsubscribed {
		h.mu.Unlock()
		return
	}
	s.unsubscribed = true
	h.stopLocked(s, "closed")
	h.tenantStreams[s.tenant]--
	if h.tenantStreams[s.tenant] <= 0 {
		delete(h.tenantStreams, s.tenant)
	}
	h.totalStreams--
	h.mu.Unlock()
	h.wg.Done()
}

// RevokeSubject immediately terminates active subscriptions matching (tenant, subject),
// sending a non-blocking terminal revocation event when buffer space permits.
// It returns the number of active streams revoked.
func (h *Hub) RevokeSubject(tenant, subject string) int {
	if tenant == "" || subject == "" {
		return 0
	}
	return h.revokeWhere(tenant, func(s *Subscription) bool {
		return s.subject == subject
	})
}

// RevokeSession immediately terminates active subscriptions matching (tenant, sessionID),
// sending a non-blocking terminal revocation event when buffer space permits.
// It returns the number of active streams revoked.
func (h *Hub) RevokeSession(tenant, sessionID string) int {
	if tenant == "" || sessionID == "" {
		return 0
	}
	return h.revokeWhere(tenant, func(s *Subscription) bool {
		return s.sessionID == sessionID
	})
}

func (h *Hub) revokeWhere(tenant string, match func(*Subscription) bool) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0
	}
	revokedEvent := Event{
		Topic:      "system.revoked",
		Tenant:     tenant,
		Type:       "system.revoked",
		OccurredAt: h.config.Now(),
		Data:       json.RawMessage(`{"code":"token_revoked"}`),
	}
	revoked := 0
	for s := range h.subscribers {
		if s.tenant != tenant || !match(s) {
			continue
		}
		select {
		case s.events <- revokedEvent:
		default:
		}
		h.stopLocked(s, "revoked")
		revoked++
	}
	return revoked
}

func (h *Hub) ActiveStreams(tenant string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.tenantStreams[tenant]
}

func (h *Hub) TotalActiveStreams() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.totalStreams
}
func (h *Hub) addTopic(s *Subscription, topic string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subscribers[s]; !ok {
		return false
	}
	now := h.config.Now()
	h.pruneTombstonesLocked(now)
	if h.isTombstonedLocked(streamKey{s.tenant, topic}, now) {
		return false
	}
	s.topics[topic] = true
	return true
}

// Close stops accepting events and waits for active transport handlers to exit.
func (h *Hub) Close(ctx context.Context) error {
	h.mu.Lock()
	h.closed = true
	for s := range h.subscribers {
		h.stopLocked(s, "shutdown")
	}
	for key, group := range h.watchers {
		for w := range group {
			w.cancel(ErrClosed)
		}
		delete(h.watchers, key)
	}
	h.mu.Unlock()
	done := make(chan struct{})
	go func() { h.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type sink struct {
	hub   *Hub
	topic string
}

// SinkAdapter returns an outbox sink which routes outbound events to topic.
func (h *Hub) SinkAdapter(topic string) platform.Sink { return sink{h, topic} }
func (s sink) Send(ctx context.Context, event platform.Outbound, _ platform.Delivery) error {
	return s.hub.Publish(ctx, Event{ID: event.ID, Topic: s.topic, Tenant: event.Tenant, Type: event.Topic, TraceID: event.TraceID, OccurredAt: event.CreatedAt, Data: event.Body})
}
