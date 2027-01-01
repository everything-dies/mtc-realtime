package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/everything-dies/mechanization-takes-command/platform/fake"
)

// peerCancelBus simulates a cross-replica pub/sub bus (e.g. PostgreSQL LISTEN/NOTIFY)
// connecting multiple Hub instances without re-broadcasting back through Cancel().
type peerCancelBus struct {
	mu        sync.Mutex
	peers     []*Hub
	publishes atomic.Int64
}

func (b *peerCancelBus) PublishCancel(ctx context.Context, tenant, topic string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.publishes.Add(1)
	b.mu.Lock()
	peers := append([]*Hub(nil), b.peers...)
	b.mu.Unlock()
	for _, peer := range peers {
		peer.CancelLocal(tenant, topic)
	}
	return nil
}

func TestCrossReplicaCancelPropagatesWithoutLoop(t *testing.T) {
	bus := &peerCancelBus{}
	podA := NewHub(HubConfig{CancelBus: bus})
	podB := NewHub(HubConfig{CancelBus: bus})
	bus.peers = []*Hub{podA, podB}
	defer func() {
		_ = podA.Close(context.Background())
		_ = podB.Close(context.Background())
	}()

	// Pod B holds both an active producer context (e.g. LLM stream) and an SSE/WS subscriber.
	streamCtxB, releaseB := podB.WatchCancel(context.Background(), "tenant-a", "gen-42")
	defer releaseB()
	subB, _, err := podB.subscribe("tenant-a", []string{"gen-42"}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer podB.unsubscribe(subB)

	// Unrelated tenant on Pod B with the exact same topic must remain untouched.
	otherCtxB, releaseOther := podB.WatchCancel(context.Background(), "tenant-b", "gen-42")
	defer releaseOther()
	otherSubB, _, err := podB.subscribe("tenant-b", []string{"gen-42"}, "")
	if err != nil {
		t.Fatal(err)
	}
	defer podB.unsubscribe(otherSubB)

	// Stop request hits Pod A -> must cancel Pod B's stream and subscriber with exactly 1 bus publish (no loop).
	if err := podA.Cancel(context.Background(), "tenant-a", "gen-42"); err != nil {
		t.Fatal(err)
	}

	select {
	case <-streamCtxB.Done():
	case <-time.After(time.Second):
		t.Fatal("pod B producer context was not canceled")
	}
	if !errors.Is(context.Cause(streamCtxB), ErrStreamCanceled) {
		t.Fatalf("expected ErrStreamCanceled cause, got %v", context.Cause(streamCtxB))
	}
	select {
	case <-subB.done:
	case <-time.After(time.Second):
		t.Fatal("pod B subscriber was not closed")
	}
	if subB.reason != "canceled" {
		t.Fatalf("subB.reason = %q, want canceled", subB.reason)
	}
	if bus.publishes.Load() != 1 {
		t.Fatalf("expected exactly 1 bus publish (no loop), got %d", bus.publishes.Load())
	}

	// Verify strict tenant isolation.
	select {
	case <-otherCtxB.Done():
		t.Fatal("tenant-b producer context was canceled by tenant-a")
	default:
	}
	select {
	case <-otherSubB.done:
		t.Fatal("tenant-b subscriber was closed by tenant-a")
	default:
	}
}

func TestEarlyCancelTombstoneAndTTLExpiry(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	hub := NewHub(HubConfig{CancelTTL: 10 * time.Second, Now: clock})
	defer func() { _ = hub.Close(context.Background()) }()

	// Cancel arrives BEFORE producer or subscriber registers.
	if err := hub.Cancel(context.Background(), "t1", "stream-1"); err != nil {
		t.Fatal(err)
	}

	// Late WatchCancel immediately sees ErrStreamCanceled.
	ctx, release := hub.WatchCancel(context.Background(), "t1", "stream-1")
	defer release()
	if !errors.Is(context.Cause(ctx), ErrStreamCanceled) {
		t.Fatalf("late WatchCancel expected ErrStreamCanceled, got %v", context.Cause(ctx))
	}

	// Late subscribe also fails immediately with ErrStreamCanceled.
	if _, _, err := hub.subscribe("t1", []string{"stream-1"}, ""); !errors.Is(err, ErrStreamCanceled) {
		t.Fatalf("late subscribe expected ErrStreamCanceled, got %v", err)
	}

	// Advance clock past CancelTTL -> tombstone expires and stream ID can be used again cleanly.
	mu.Lock()
	now = now.Add(11 * time.Second)
	mu.Unlock()

	ctx2, release2 := hub.WatchCancel(context.Background(), "t1", "stream-1")
	defer release2()
	select {
	case <-ctx2.Done():
		t.Fatal("expected stream-1 usable after tombstone TTL expiry")
	default:
	}
}

func TestGatewayCancelEndpointAuthAndFanout(t *testing.T) {
	bus := &peerCancelBus{}
	podA := NewHub(HubConfig{CancelBus: bus})
	podB := NewHub(HubConfig{CancelBus: bus})
	bus.peers = []*Hub{podA, podB}
	defer func() {
		_ = podA.Close(context.Background())
		_ = podB.Close(context.Background())
	}()

	tokens := fake.Tokens{
		"tok-a": {UserID: "u1", Tenant: "tenant-a", Grants: map[string][]string{"tenant-a": {"read"}}},
		"tok-b": {UserID: "u2", Tenant: "tenant-b", Grants: map[string][]string{"tenant-b": {"read"}}},
	}
	gwA := NewGateway(GatewayConfig{
		Tokens:     tokens,
		Hub:        podA,
		CancelPath: "/realtime/cancel",
	})
	handler := gwA.Wrap(http.NotFoundHandler())

	streamB, releaseB := podB.WatchCancel(context.Background(), "tenant-a", "chat-9")
	defer releaseB()

	// Unauthenticated -> 401.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/realtime/cancel?topic=chat-9", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Tenant B cannot cancel Tenant A's stream.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/realtime/cancel?topic=chat-9", nil)
	req.Header.Set("Authorization", "Bearer tok-b")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for tenant-b own scope, got %d", rec.Code)
	}
	select {
	case <-streamB.Done():
		t.Fatal("tenant-b canceled tenant-a stream")
	default:
	}

	// Tenant A cancels its own stream on Pod A -> cancels Pod B stream.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/realtime/cancel?topic=chat-9", nil)
	req.Header.Set("Authorization", "Bearer tok-a")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d", rec.Code)
	}
	select {
	case <-streamB.Done():
	case <-time.After(time.Second):
		t.Fatal("tenant-a cancel did not propagate to pod B")
	}
}

func TestCancelConcurrentPublishSubscribeRace(t *testing.T) {
	hub := NewHub(HubConfig{BufferSize: 32, CancelTTL: 50 * time.Millisecond})
	defer func() { _ = hub.Close(context.Background()) }()

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range 40 {
				_ = hub.Publish(context.Background(), Event{
					ID:     "e",
					Topic:  "stream",
					Tenant: "t1",
					Type:   "chunk",
					Data:   json.RawMessage(`{"n":1}`),
				})
				if id%2 == 0 {
					_, release := hub.WatchCancel(context.Background(), "t1", "stream")
					release()
				} else {
					_ = hub.Cancel(context.Background(), "t1", "stream")
				}
			}
		}(i)
	}
	wg.Wait()
}

type mockEventBus struct {
	events []Event
	mu     sync.Mutex
}

func (m *mockEventBus) PublishEvent(ctx context.Context, event Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, event)
	return nil
}

func TestPublishEventBusAndLocal(t *testing.T) {
	bus := &mockEventBus{}
	hub := NewHub(HubConfig{EventBus: bus})
	defer func() { _ = hub.Close(context.Background()) }()

	event1 := Event{
		ID:     "1",
		Topic:  "topic-a",
		Tenant: "tenant-a",
		Type:   "msg",
		Data:   json.RawMessage(`{"hello": 1}`),
	}

	if err := hub.Publish(context.Background(), event1); err != nil {
		t.Fatal(err)
	}

	bus.mu.Lock()
	if len(bus.events) != 1 {
		t.Fatalf("expected 1 event published to bus, got %d", len(bus.events))
	}
	bus.mu.Unlock()

	event2 := Event{
		ID:     "2",
		Topic:  "topic-a",
		Tenant: "tenant-a",
		Type:   "msg",
		Data:   json.RawMessage(`{"hello": 2}`),
	}

	if err := hub.PublishLocal(context.Background(), event2); err != nil {
		t.Fatal(err)
	}

	bus.mu.Lock()
	if len(bus.events) != 1 {
		t.Fatalf("expected still 1 event published to bus, got %d", len(bus.events))
	}
	bus.mu.Unlock()
}
