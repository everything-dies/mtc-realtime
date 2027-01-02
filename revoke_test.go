package realtime

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func newTrackedRevokeServer(t *testing.T, cfg GatewayConfig) (*Hub, *httptest.Server, <-chan chan struct{}) {
	t.Helper()
	hub := NewHub(HubConfig{BufferSize: 8, HistorySize: 8})
	cfg.Hub = hub
	started := make(chan chan struct{}, 32)
	handler := NewGateway(cfg).Wrap(http.NotFoundHandler())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		done := make(chan struct{})
		started <- done
		defer close(done)
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hub.Close(ctx)
		srv.Close()
	})
	return hub, srv, started
}

func awaitDone(t *testing.T, ch <-chan struct{}, desc string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", desc)
	}
}

func awaitHandler(t *testing.T, started <-chan chan struct{}) chan struct{} {
	t.Helper()
	select {
	case done := <-started:
		return done
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for handler start")
		return nil
	}
}

func openSSEWithHeaders(t *testing.T, ctx context.Context, server, token string, headers map[string]string) (*http.Response, *bufio.Reader) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"/realtime/events?topic=updates", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("SSE status %d", resp.StatusCode)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp, bufio.NewReader(resp.Body)
}

func dialWSWithHeaders(t *testing.T, ctx context.Context, server, token string, headers map[string]string) *websocket.Conn {
	t.Helper()
	hdr := http.Header{
		"Authorization": {"Bearer " + token},
		"Origin":        {server},
	}
	for k, v := range headers {
		hdr.Set(k, v)
	}
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server, "http")+"/realtime/ws?topic=updates", &websocket.DialOptions{
		HTTPHeader: hdr,
	})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	return c
}

func assertRevokedPayload(t *testing.T, ev Event, wantTenant string) {
	t.Helper()
	if ev.Topic != "system.revoked" {
		t.Fatalf("event topic = %q, want system.revoked", ev.Topic)
	}
	if ev.Tenant != wantTenant {
		t.Fatalf("event tenant = %q, want %q", ev.Tenant, wantTenant)
	}
	var payload struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(ev.Data, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.Code != "token_revoked" {
		t.Fatalf("revoked code = %q, want token_revoked", payload.Code)
	}
}

func parseSSEDataEvent(t *testing.T, frame string) Event {
	t.Helper()
	for _, line := range strings.Split(frame, "\n") {
		if strings.HasPrefix(line, "data: ") {
			var ev Event
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err != nil {
				t.Fatalf("unmarshal SSE event: %v (%s)", err, frame)
			}
			return ev
		}
	}
	t.Fatalf("missing data line in SSE frame: %q", frame)
	return Event{}
}

func TestSSERevokeSubjectAndSession(t *testing.T) {
	t.Run("revoke by subject", func(t *testing.T) {
		toks := tokens{
			"alice-tok": {
				UserID:      "alice",
				Tenant:      "tenant-a",
				SessionID:   "sess-alice-1",
				Grants:      map[string][]string{"tenant-a": {"read"}},
				AuthMethods: []string{"mfa"},
			},
		}
		hub, srv, started := newTrackedRevokeServer(t, GatewayConfig{Tokens: toks})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		resp, reader := openSSEWithHeaders(t, ctx, srv.URL, "alice-tok", nil)
		defer func() { _ = resp.Body.Close() }()
		handlerDone := awaitHandler(t, started)

		if got := hub.RevokeSubject("tenant-a", "alice"); got != 1 {
			t.Fatalf("RevokeSubject = %d, want 1", got)
		}

		frame := readSSE(t, reader)
		if !strings.Contains(frame, "event: system.revoked\n") {
			t.Fatalf("expected system.revoked SSE event, got %q", frame)
		}
		assertRevokedPayload(t, parseSSEDataEvent(t, frame), "tenant-a")

		if _, readErr := reader.ReadString('\n'); !errors.Is(readErr, io.EOF) {
			t.Fatalf("expected EOF after revocation, got %v", readErr)
		}
		awaitDone(t, handlerDone, "SSE handler exit")

		if got := hub.ActiveStreams("tenant-a"); got != 0 {
			t.Fatalf("ActiveStreams = %d, want 0", got)
		}
		if got := hub.TotalActiveStreams(); got != 0 {
			t.Fatalf("TotalActiveStreams = %d, want 0", got)
		}
	})

	t.Run("revoke by SessionIDFunc and Identity SessionID", func(t *testing.T) {
		toks := tokens{
			"alice-tok": {
				UserID:      "alice",
				Tenant:      "tenant-a",
				SessionID:   "identity-sess",
				Grants:      map[string][]string{"tenant-a": {"read"}},
				AuthMethods: []string{"mfa"},
			},
		}
		hub, srv, started := newTrackedRevokeServer(t, GatewayConfig{
			Tokens: toks,
			SessionIDFunc: func(r *http.Request) string {
				return r.Header.Get("X-Session-ID")
			},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		// Stream 1 uses SessionIDFunc header override; Stream 2 falls back to Identity.SessionID.
		resp1, reader1 := openSSEWithHeaders(t, ctx, srv.URL, "alice-tok", map[string]string{"X-Session-ID": "header-sess-99"})
		defer func() { _ = resp1.Body.Close() }()
		done1 := awaitHandler(t, started)

		resp2, reader2 := openSSEWithHeaders(t, ctx, srv.URL, "alice-tok", nil)
		defer func() { _ = resp2.Body.Close() }()
		done2 := awaitHandler(t, started)

		if got := hub.RevokeSession("tenant-a", "header-sess-99"); got != 1 {
			t.Fatalf("RevokeSession(header-sess-99) = %d, want 1", got)
		}
		assertRevokedPayload(t, parseSSEDataEvent(t, readSSE(t, reader1)), "tenant-a")
		if _, readErr := reader1.ReadString('\n'); !errors.Is(readErr, io.EOF) {
			t.Fatalf("expected EOF on stream 1, got %v", readErr)
		}
		awaitDone(t, done1, "SSE stream 1 exit")

		if got := hub.ActiveStreams("tenant-a"); got != 1 {
			t.Fatalf("ActiveStreams = %d, want 1", got)
		}

		if got := hub.RevokeSession("tenant-a", "identity-sess"); got != 1 {
			t.Fatalf("RevokeSession(identity-sess) = %d, want 1", got)
		}
		assertRevokedPayload(t, parseSSEDataEvent(t, readSSE(t, reader2)), "tenant-a")
		if _, readErr := reader2.ReadString('\n'); !errors.Is(readErr, io.EOF) {
			t.Fatalf("expected EOF on stream 2, got %v", readErr)
		}
		awaitDone(t, done2, "SSE stream 2 exit")

		if got := hub.ActiveStreams("tenant-a"); got != 0 {
			t.Fatalf("ActiveStreams = %d, want 0", got)
		}
		if got := hub.TotalActiveStreams(); got != 0 {
			t.Fatalf("TotalActiveStreams = %d, want 0", got)
		}
	})
}

func TestWebSocketRevokeDisconnectsAndReleasesCounters(t *testing.T) {
	toks := tokens{
		"alice-tok": {
			UserID:      "alice",
			Tenant:      "tenant-a",
			SessionID:   "ws-sess-1",
			Grants:      map[string][]string{"tenant-a": {"read"}},
			AuthMethods: []string{"mfa"},
		},
	}

	for _, tc := range []struct {
		name   string
		revoke func(*Hub) int
	}{
		{
			name: "by subject",
			revoke: func(h *Hub) int {
				return h.RevokeSubject("tenant-a", "alice")
			},
		},
		{
			name: "by session",
			revoke: func(h *Hub) int {
				return h.RevokeSession("tenant-a", "ws-sess-1")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub, srv, started := newTrackedRevokeServer(t, GatewayConfig{Tokens: toks})

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			c := dialWSWithHeaders(t, ctx, srv.URL, "alice-tok", nil)
			handlerDone := awaitHandler(t, started)

			if got := hub.ActiveStreams("tenant-a"); got != 1 {
				t.Fatalf("ActiveStreams = %d, want 1", got)
			}
			if got := hub.TotalActiveStreams(); got != 1 {
				t.Fatalf("TotalActiveStreams = %d, want 1", got)
			}

			if got := tc.revoke(hub); got != 1 {
				t.Fatalf("revoke count = %d, want 1", got)
			}

			_, data, readErr := c.Read(ctx)
			if readErr != nil {
				t.Fatalf("expected terminal revocation frame, got err: %v", readErr)
			}
			var ev Event
			if unmarshalErr := json.Unmarshal(data, &ev); unmarshalErr != nil {
				t.Fatalf("unmarshal ws event: %v", unmarshalErr)
			}
			assertRevokedPayload(t, ev, "tenant-a")

			_, _, closeErr := c.Read(ctx)
			if status := websocket.CloseStatus(closeErr); status != websocket.StatusPolicyViolation {
				t.Fatalf("close status = %v (err=%v), want StatusPolicyViolation", status, closeErr)
			}

			awaitDone(t, handlerDone, "WebSocket handler exit")

			if got := hub.ActiveStreams("tenant-a"); got != 0 {
				t.Fatalf("ActiveStreams = %d, want 0", got)
			}
			if got := hub.TotalActiveStreams(); got != 0 {
				t.Fatalf("TotalActiveStreams = %d, want 0", got)
			}
		})
	}
}

func TestRevokeCrossTenantIsolation(t *testing.T) {
	toks := tokens{
		"a-alice": {
			UserID:      "alice",
			Tenant:      "tenant-a",
			SessionID:   "shared-sess",
			Grants:      map[string][]string{"tenant-a": {"read"}},
			AuthMethods: []string{"mfa"},
		},
		"b-alice": {
			UserID:      "alice",
			Tenant:      "tenant-b",
			SessionID:   "shared-sess",
			Grants:      map[string][]string{"tenant-b": {"read"}},
			AuthMethods: []string{"mfa"},
		},
	}
	hub, srv, started := newTrackedRevokeServer(t, GatewayConfig{Tokens: toks})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	sseA, readerA := openSSEWithHeaders(t, ctx, srv.URL, "a-alice", nil)
	defer func() { _ = sseA.Body.Close() }()
	doneSSEA := awaitHandler(t, started)

	wsA := dialWSWithHeaders(t, ctx, srv.URL, "a-alice", nil)
	doneWSA := awaitHandler(t, started)

	sseB, readerB := openSSEWithHeaders(t, ctx, srv.URL, "b-alice", nil)
	defer func() { _ = sseB.Body.Close() }()
	doneSSEB := awaitHandler(t, started)

	wsB := dialWSWithHeaders(t, ctx, srv.URL, "b-alice", nil)
	doneWSB := awaitHandler(t, started)

	if got := hub.TotalActiveStreams(); got != 4 {
		t.Fatalf("TotalActiveStreams = %d, want 4", got)
	}

	// Revoke tenant-a alice only.
	if got := hub.RevokeSubject("tenant-a", "alice"); got != 2 {
		t.Fatalf("RevokeSubject(tenant-a, alice) = %d, want 2", got)
	}

	assertRevokedPayload(t, parseSSEDataEvent(t, readSSE(t, readerA)), "tenant-a")
	if _, readErr := readerA.ReadString('\n'); !errors.Is(readErr, io.EOF) {
		t.Fatalf("expected EOF for tenant-a SSE, got %v", readErr)
	}
	awaitDone(t, doneSSEA, "tenant-a SSE exit")

	_, wsDataA, err := wsA.Read(ctx)
	if err != nil {
		t.Fatalf("expected revocation event on tenant-a WS, got %v", err)
	}
	var evA Event
	if err = json.Unmarshal(wsDataA, &evA); err != nil {
		t.Fatal(err)
	}
	assertRevokedPayload(t, evA, "tenant-a")
	_, _, closeErrA := wsA.Read(ctx)
	if websocket.CloseStatus(closeErrA) != websocket.StatusPolicyViolation {
		t.Fatalf("tenant-a WS close status = %v, want StatusPolicyViolation", closeErrA)
	}
	awaitDone(t, doneWSA, "tenant-a WS exit")

	if got := hub.ActiveStreams("tenant-a"); got != 0 {
		t.Fatalf("tenant-a ActiveStreams = %d, want 0", got)
	}
	if got := hub.ActiveStreams("tenant-b"); got != 2 {
		t.Fatalf("tenant-b ActiveStreams = %d, want 2", got)
	}

	// Verify tenant-b streams continue receiving published events unaffected.
	if err = hub.Publish(ctx, event("tenant-b", "b-live-1")); err != nil {
		t.Fatal(err)
	}
	if msg := readSSE(t, readerB); !strings.Contains(msg, `"id":"b-live-1"`) {
		t.Fatalf("tenant-b SSE did not receive live event: %q", msg)
	}
	_, wsDataB, err := wsB.Read(ctx)
	if err != nil {
		t.Fatalf("tenant-b WS read failed: %v", err)
	}
	var evB Event
	if err = json.Unmarshal(wsDataB, &evB); err != nil || evB.ID != "b-live-1" {
		t.Fatalf("tenant-b WS unexpected event: %s (%v)", wsDataB, err)
	}

	// Also prove RevokeSession is strictly tenant-scoped on a fresh tenant-a stream with the same sessionID.
	sseA2, readerA2 := openSSEWithHeaders(t, ctx, srv.URL, "a-alice", nil)
	defer func() { _ = sseA2.Body.Close() }()
	doneSSEA2 := awaitHandler(t, started)

	if got := hub.RevokeSession("tenant-a", "shared-sess"); got != 1 {
		t.Fatalf("RevokeSession(tenant-a, shared-sess) = %d, want 1", got)
	}
	assertRevokedPayload(t, parseSSEDataEvent(t, readSSE(t, readerA2)), "tenant-a")
	awaitDone(t, doneSSEA2, "tenant-a second SSE exit")

	if err = hub.Publish(ctx, event("tenant-b", "b-live-2")); err != nil {
		t.Fatal(err)
	}
	if msg := readSSE(t, readerB); !strings.Contains(msg, `"id":"b-live-2"`) {
		t.Fatalf("tenant-b SSE interrupted after tenant-a RevokeSession: %q", msg)
	}
	_, wsDataB2, err := wsB.Read(ctx)
	if err != nil {
		t.Fatalf("tenant-b WS read failed after tenant-a RevokeSession: %v", err)
	}
	var evB2 Event
	if err = json.Unmarshal(wsDataB2, &evB2); err != nil || evB2.ID != "b-live-2" {
		t.Fatalf("tenant-b WS unexpected event: %s (%v)", wsDataB2, err)
	}

	// Clean up tenant-b streams via Hub.Close.
	wsBCloseErr := make(chan error, 1)
	go func() {
		_, _, readErr := wsB.Read(ctx)
		wsBCloseErr <- readErr
	}()
	if err = hub.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if closeErrB := <-wsBCloseErr; websocket.CloseStatus(closeErrB) != websocket.StatusGoingAway {
		t.Fatalf("tenant-b WS close = %v, want StatusGoingAway", closeErrB)
	}
	awaitDone(t, doneSSEB, "tenant-b SSE exit")
	awaitDone(t, doneWSB, "tenant-b WS exit")
	if got := hub.TotalActiveStreams(); got != 0 {
		t.Fatalf("TotalActiveStreams after close = %d, want 0", got)
	}
}

func TestRevokeIdempotencyEmptyInputsAndNoGoroutineLeaks(t *testing.T) {
	toks := tokens{
		"alice-tok": {
			UserID:      "alice",
			Tenant:      "tenant-a",
			SessionID:   "sess-1",
			Grants:      map[string][]string{"tenant-a": {"read"}},
			AuthMethods: []string{"mfa"},
		},
	}
	hub, srv, started := newTrackedRevokeServer(t, GatewayConfig{Tokens: toks})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Legacy Subscribe without subject/sessionID must remain unaffected.
	legacySub, _, err := hub.Subscribe("tenant-a", []string{"updates"}, "")
	if err != nil {
		t.Fatal(err)
	}

	sseResp, reader := openSSEWithHeaders(t, ctx, srv.URL, "alice-tok", nil)
	defer func() { _ = sseResp.Body.Close() }()
	doneSSE := awaitHandler(t, started)

	wsConn := dialWSWithHeaders(t, ctx, srv.URL, "alice-tok", nil)
	doneWS := awaitHandler(t, started)

	// Empty inputs must be safe no-ops and return 0.
	if got := hub.RevokeSubject("tenant-a", ""); got != 0 {
		t.Fatalf("empty subject returned %d, want 0", got)
	}
	if got := hub.RevokeSubject("", "alice"); got != 0 {
		t.Fatalf("empty tenant returned %d, want 0", got)
	}
	if got := hub.RevokeSession("tenant-a", ""); got != 0 {
		t.Fatalf("empty session returned %d, want 0", got)
	}
	if got := hub.RevokeSession("", "sess-1"); got != 0 {
		t.Fatalf("empty tenant session returned %d, want 0", got)
	}
	if got := hub.ActiveStreams("tenant-a"); got != 3 {
		t.Fatalf("ActiveStreams = %d, want 3", got)
	}

	// First revocation terminates the two attributed streams.
	if got := hub.RevokeSubject("tenant-a", "alice"); got != 2 {
		t.Fatalf("first RevokeSubject = %d, want 2", got)
	}
	// Immediate idempotent repeats return 0.
	if got := hub.RevokeSubject("tenant-a", "alice"); got != 0 {
		t.Fatalf("repeat RevokeSubject = %d, want 0", got)
	}
	if got := hub.RevokeSession("tenant-a", "sess-1"); got != 0 {
		t.Fatalf("repeat RevokeSession = %d, want 0", got)
	}

	assertRevokedPayload(t, parseSSEDataEvent(t, readSSE(t, reader)), "tenant-a")
	if _, readErr := reader.ReadString('\n'); !errors.Is(readErr, io.EOF) {
		t.Fatalf("expected EOF, got %v", readErr)
	}
	awaitDone(t, doneSSE, "SSE exit")

	_, wsData, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ev Event
	if err = json.Unmarshal(wsData, &ev); err != nil {
		t.Fatal(err)
	}
	assertRevokedPayload(t, ev, "tenant-a")
	_, _, closeErr := wsConn.Read(ctx)
	if websocket.CloseStatus(closeErr) != websocket.StatusPolicyViolation {
		t.Fatalf("WS close status = %v, want StatusPolicyViolation", closeErr)
	}
	awaitDone(t, doneWS, "WS exit")

	// Legacy stream must remain active until explicitly unsubscribed.
	select {
	case <-legacySub.Done():
		t.Fatal("legacy stream was unexpectedly revoked")
	default:
	}
	hub.Unsubscribe(legacySub)
	hub.Unsubscribe(legacySub) // idempotent

	if got := hub.ActiveStreams("tenant-a"); got != 0 {
		t.Fatalf("ActiveStreams = %d, want 0", got)
	}
	if got := hub.TotalActiveStreams(); got != 0 {
		t.Fatalf("TotalActiveStreams = %d, want 0", got)
	}

	// Hub.Close waits for all tracked stream handlers via h.wg; completing within ctx proves zero leaks.
	if err = hub.Close(ctx); err != nil {
		t.Fatalf("hub.Close failed: %v", err)
	}
	if got := hub.RevokeSubject("tenant-a", "alice"); got != 0 {
		t.Fatalf("RevokeSubject after Close = %d, want 0", got)
	}
	if got := hub.RevokeSession("tenant-a", "sess-1"); got != 0 {
		t.Fatalf("RevokeSession after Close = %d, want 0", got)
	}
}

func TestRevokeNonBlockingWhenBufferFull(t *testing.T) {
	hub := NewHub(HubConfig{BufferSize: 1})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = hub.Close(ctx)
	}()

	sub, _, err := hub.SubscribeWithIdentity("tenant-a", "alice", "sess-full", []string{"updates"})
	if err != nil {
		t.Fatal(err)
	}
	if sub.Subject() != "alice" || sub.SessionID() != "sess-full" {
		t.Fatalf("unexpected metadata: subject=%q session=%q", sub.Subject(), sub.SessionID())
	}

	// Fill the single-slot buffer without reading.
	if err = hub.PublishLocal(context.Background(), event("tenant-a", "e1")); err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() {
		done <- hub.RevokeSession("tenant-a", "sess-full")
	}()

	select {
	case got := <-done:
		if got != 1 {
			t.Fatalf("RevokeSession = %d, want 1", got)
		}
	case <-time.After(time.Second):
		t.Fatal("RevokeSession blocked on full subscriber buffer")
	}

	awaitDone(t, sub.Done(), "sub.Done")
	if sub.Reason() != "revoked" {
		t.Fatalf("sub.Reason = %q, want revoked", sub.Reason())
	}

	hub.Unsubscribe(sub)
	if got := hub.ActiveStreams("tenant-a"); got != 0 {
		t.Fatalf("ActiveStreams = %d, want 0", got)
	}
	if got := hub.TotalActiveStreams(); got != 0 {
		t.Fatalf("TotalActiveStreams = %d, want 0", got)
	}
}

func TestRevokeConcurrentPublishAndSubscribeRace(t *testing.T) {
	hub := NewHub(HubConfig{BufferSize: 8})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = hub.Close(ctx)
	}()

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for range 25 {
				sub, _, subErr := hub.SubscribeWithIdentity("tenant-a", "alice", "sess-race", []string{"updates"})
				if subErr == nil {
					_ = hub.PublishLocal(context.Background(), event("tenant-a", "e"))
					if worker%2 == 0 {
						_ = hub.RevokeSubject("tenant-a", "alice")
					} else {
						_ = hub.RevokeSession("tenant-a", "sess-race")
					}
					hub.Unsubscribe(sub)
				}
			}
		}(i)
	}
	wg.Wait()

	if got := hub.ActiveStreams("tenant-a"); got != 0 {
		t.Fatalf("ActiveStreams = %d, want 0", got)
	}
	if got := hub.TotalActiveStreams(); got != 0 {
		t.Fatalf("TotalActiveStreams = %d, want 0", got)
	}
}
