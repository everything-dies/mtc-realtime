package pgbus

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/everything-dies/mechanization-takes-command/platform"
	"github.com/everything-dies/mtc-realtime"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestChannelValidation(t *testing.T) {
	tests := []struct {
		channel string
		valid   bool
	}{
		{"", true}, // defaults to mtc_realtime_bus
		{"valid_channel", true},
		{"a123", true},
		{"1invalid", false},
		{"invalid-channel", false},
		{"UPPERCASE", false},
		{"a" + strings.Repeat("b", 62), true},
		{"a" + strings.Repeat("b", 63), false}, // 64 chars total
	}

	for _, tt := range tests {
		cfg := Config{Channel: tt.channel}
		_, err := NewBus(nil, cfg)
		if tt.valid && err != nil {
			t.Errorf("expected valid channel %q, got err: %v", tt.channel, err)
		}
		if !tt.valid && !errors.Is(err, ErrInvalidChannel) {
			t.Errorf("expected ErrInvalidChannel for %q, got: %v", tt.channel, err)
		}
	}
}

func TestPayloadSizeLimit(t *testing.T) {
	bus, err := NewBus(nil, Config{Origin: "test"})
	if err != nil {
		t.Fatal(err)
	}

	largeData := make([]byte, 7600)
	for i := range largeData {
		largeData[i] = 'a'
	}

	err = bus.PublishEvent(context.Background(), realtime.Event{
		ID:     "1",
		Topic:  "topic",
		Tenant: "tenant",
		Type:   "msg",
		Data:   json.RawMessage(`"` + string(largeData) + `"`),
	})
	if !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}

	smallData := json.RawMessage(`{"hello": 1}`)
	func() {
		defer func() { _ = recover() }()
		_ = bus.PublishEvent(context.Background(), realtime.Event{
			ID:     "1",
			Topic:  "topic",
			Tenant: "tenant",
			Type:   "msg",
			Data:   smallData,
		})
	}()
}

type mockTokens struct{}

func (m mockTokens) Verify(ctx context.Context, token string) (platform.Identity, error) {
	if token == "tok-a" {
		return platform.Identity{UserID: "u1", Tenant: "tenant-a", Grants: map[string][]string{"tenant-a": {"read"}}}, nil
	}
	if token == "tok-b" {
		return platform.Identity{UserID: "u2", Tenant: "tenant-b", Grants: map[string][]string{"tenant-b": {"read"}}}, nil
	}
	return platform.Identity{}, errors.New("invalid token")
}

func TestEnvelopeEncodeDecodeAndSelfEchoSuppression(t *testing.T) {
	bus, err := NewBus(nil, Config{Origin: "my-origin"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bus.Close(context.Background()) }()

	hub := realtime.NewHub(realtime.HubConfig{})
	defer func() { _ = hub.Close(context.Background()) }()

	watchSelf, releaseSelf := hub.WatchCancel(context.Background(), "tenant-a", "topic-self")
	defer releaseSelf()
	watchPeer, releasePeer := hub.WatchCancel(context.Background(), "tenant-a", "topic-peer")
	defer releasePeer()

	selfBytes, err := json.Marshal(envelope{Origin: "my-origin", Kind: "cancel", Tenant: "tenant-a", Topic: "topic-self"})
	if err != nil {
		t.Fatal(err)
	}
	peerBytes, err := json.Marshal(envelope{Origin: "peer-origin", Kind: "cancel", Tenant: "tenant-a", Topic: "topic-peer"})
	if err != nil {
		t.Fatal(err)
	}

	bus.dispatch(hub, string(selfBytes))
	bus.dispatch(hub, string(peerBytes))

	select {
	case <-watchSelf.Done():
		t.Fatal("self-origin notification should have been suppressed")
	default:
	}

	select {
	case <-watchPeer.Done():
		if !errors.Is(context.Cause(watchPeer), realtime.ErrStreamCanceled) {
			t.Fatalf("expected ErrStreamCanceled, got %v", context.Cause(watchPeer))
		}
	default:
		t.Fatal("peer-origin cancel notification should have canceled watcher")
	}
}

func TestPGBusCrossReplicaEventAndCancelPG17(t *testing.T) {
	dbURL := os.Getenv("STORETEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("STORETEST_DATABASE_URL unset")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	busA, err := NewBus(pool, Config{Origin: "replicaA"})
	if err != nil {
		t.Fatal(err)
	}
	hubA := realtime.NewHub(realtime.HubConfig{
		EventBus:  busA,
		CancelBus: busA,
	})
	defer func() { _ = hubA.Close(context.Background()) }()
	if errA := busA.Start(ctx, hubA); errA != nil {
		t.Fatal(errA)
	}
	defer busA.Close(context.Background())

	busB, err := NewBus(pool, Config{Origin: "replicaB"})
	if err != nil {
		t.Fatal(err)
	}
	hubB := realtime.NewHub(realtime.HubConfig{
		EventBus:  busB,
		CancelBus: busB,
	})
	if errB := busB.Start(ctx, hubB); errB != nil {
		t.Fatal(errB)
	}
	defer func() { _ = busB.Close(context.Background()) }()

	// Spin up Gateway for Hub B to observe events
	gwB := realtime.NewGateway(realtime.GatewayConfig{
		Tokens:  mockTokens{},
		Hub:     hubB,
		SSEPath: "/events",
	})
	serverB := httptest.NewServer(gwB.Wrap(http.NotFoundHandler()))
	defer serverB.Close()
	// Close hubB before serverB.Close() so open SSE handlers exit deterministically.
	defer func() { _ = hubB.Close(context.Background()) }()

	// Connect SSE client to serverB
	req, _ := http.NewRequest("GET", serverB.URL+"/events?topic=gen-1", nil)
	req.Header.Set("Authorization", "Bearer tok-a")

	client := serverB.Client()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// Give subscriber a moment to register
	time.Sleep(100 * time.Millisecond)

	// Publish on Hub A
	event := realtime.Event{
		ID:     "msg-1",
		Topic:  "gen-1",
		Tenant: "tenant-a",
		Type:   "chat",
		Data:   json.RawMessage(`{"text":"hello cross replica"}`),
	}
	if err := hubA.Publish(ctx, event); err != nil {
		t.Fatal(err)
	}

	// Read from SSE body
	errCh := make(chan error, 1)
	outputCh := make(chan string, 1)
	go func() {
		buf := make([]byte, 1024)
		n, err := resp.Body.Read(buf)
		if err != nil {
			errCh <- err
			return
		}
		outputCh <- string(buf[:n])
	}()
	var output string
	select {
	case err := <-errCh:
		t.Fatalf("failed to read SSE: %v", err)
	case output = <-outputCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timeout reading SSE")
	}
	if !strings.Contains(output, "hello cross replica") {
		t.Fatalf("expected event data in SSE, got: %s", output)
	}

	// Test (b) Cancel propagation
	// WatchCancel on Hub A
	watchCtx, release := hubA.WatchCancel(context.Background(), "tenant-a", "gen-1")
	defer release()

	watchCtxB, releaseB := hubA.WatchCancel(context.Background(), "tenant-b", "gen-1")
	defer releaseB()

	// Cancel on Hub B
	if err := hubB.Cancel(ctx, "tenant-a", "gen-1"); err != nil {
		t.Fatal(err)
	}

	select {
	case <-watchCtx.Done():
		if !errors.Is(context.Cause(watchCtx), realtime.ErrStreamCanceled) {
			t.Fatalf("expected ErrStreamCanceled, got %v", context.Cause(watchCtx))
		}
	case <-time.After(time.Second):
		t.Fatal("tenant-a stream not canceled on hub A")
	}

	select {
	case <-watchCtxB.Done():
		t.Fatal("tenant-b stream incorrectly canceled on hub A")
	default:
	}

	// Clean close happens via defers
}
