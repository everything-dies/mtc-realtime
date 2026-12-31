package realtime

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/everything-dies/mechanization-takes-command/platform"
)

type tokens map[string]platform.Identity

func (t tokens) Verify(_ context.Context, token string) (platform.Identity, error) {
	if id, ok := t[token]; ok {
		return id, nil
	}
	return platform.Identity{}, fmt.Errorf("invalid token")
}
func identity(tenant string) platform.Identity {
	return platform.Identity{Tenant: tenant, Grants: map[string][]string{tenant: {"read"}}, AuthMethods: []string{"mfa"}}
}
func testGateway(t *testing.T, cfg GatewayConfig) (*Hub, *httptest.Server) {
	t.Helper()
	h := NewHub(HubConfig{BufferSize: 8, HistorySize: 8})
	cfg.Hub = h
	cfg.Tokens = tokens{"a": identity("a"), "b": identity("b"), "no-mfa": {Tenant: "a", Grants: map[string][]string{"a": {"read"}}}}
	server := httptest.NewServer(NewGateway(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = h.Close(ctx)
		server.Close()
	})
	return h, server
}
func event(tenant, id string) Event {
	return Event{ID: id, Tenant: tenant, Topic: "updates", Type: "changed", Data: json.RawMessage(`{"ok":true}`)}
}
func wsDial(t *testing.T, server, token, topic string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server, "http")+"/realtime/ws?topic="+topic, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + token}, "Origin": {server}}})
	if err != nil {
		t.Fatalf("dial: %v (%v)", err, resp)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}
func sseConnect(t *testing.T, server, token, last string) (*http.Response, *bufio.Reader) {
	t.Helper()
	req, _ := http.NewRequest("GET", server+"/realtime/events?topic=updates", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if last != "" {
		req.Header.Set("Last-Event-ID", last)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("SSE status %d", resp.StatusCode)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp, bufio.NewReader(resp.Body)
}
func readSSE(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	var result strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\n" {
			return result.String()
		}
		result.WriteString(line)
	}
}
func TestDeliveryIsolationReplayAndDrain(t *testing.T) {
	h, srv := testGateway(t, GatewayConfig{})
	c := wsDial(t, srv.URL, "a", "updates")
	resp, reader := sseConnect(t, srv.URL, "b", "")
	if err := h.Publish(context.Background(), event("b", "b1")); err != nil {
		t.Fatal(err)
	}
	if err := h.Publish(context.Background(), event("a", "a1")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, data, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got Event
	if json.Unmarshal(data, &got) != nil || got.ID != "a1" || got.Tenant != "a" {
		t.Fatalf("websocket event %s", data)
	}
	if msg := readSSE(t, reader); !strings.Contains(msg, "id: b1\n") || strings.Contains(msg, "a1") {
		t.Fatalf("SSE event %s", msg)
	}
	resp.Body.Close()
	h.Publish(context.Background(), event("b", "b2"))
	_, replay := sseConnect(t, srv.URL, "b", "b1")
	if msg := readSSE(t, replay); !strings.Contains(msg, "id: b2\n") {
		t.Fatalf("replay %s", msg)
	}
	readClose := make(chan error, 1)
	go func() { _, _, err := c.Read(context.Background()); readClose <- err }()
	if err := h.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-readClose; websocket.CloseStatus(err) != websocket.StatusGoingAway {
		t.Fatalf("close: %v", err)
	}
	if _, err := replay.ReadString('\n'); err == nil {
		t.Fatal("SSE did not close")
	}
}
func TestAuthorizationAndOrigin(t *testing.T) {
	_, srv := testGateway(t, GatewayConfig{RequireMFA: true, AuthorizeTopic: func(_ context.Context, _ platform.Identity, topic string) error {
		if topic == "secret" {
			return fmt.Errorf("denied")
		}
		return nil
	}})
	for _, tc := range []struct {
		token, topic, origin string
		status               int
	}{{"a", "secret", srv.URL, 403}, {"no-mfa", "updates", srv.URL, 403}, {"a", "updates", "https://evil.example", 403}} {
		req, _ := http.NewRequest("GET", srv.URL+"/realtime/ws?topic="+tc.topic, nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		req.Header.Set("Origin", tc.origin)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
}
func TestBackpressureAndSink(t *testing.T) {
	h := NewHub(HubConfig{BufferSize: 1})
	slow, _, _ := h.subscribe("a", []string{"updates"}, "")
	healthy, _, _ := h.subscribe("a", []string{"updates"}, "")
	defer h.unsubscribe(slow)
	defer h.unsubscribe(healthy)
	out := platform.Outbound{ID: "1", Topic: "kind", Tenant: "a", Body: []byte(`{"x":1}`)}
	if err := h.SinkAdapter("updates").Send(context.Background(), out, platform.Delivery{}); err != nil {
		t.Fatal(err)
	}
	if e := <-healthy.events; e.ID != "1" || e.Type != "kind" {
		t.Fatalf("event: %+v", e)
	}
	out.ID = "2"
	if err := h.SinkAdapter("updates").Send(context.Background(), out, platform.Delivery{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-slow.done:
		if slow.reason != "slow" {
			t.Fatal(slow.reason)
		}
	default:
		t.Fatal("slow subscriber was not evicted")
	}
	if e := <-healthy.events; e.ID != "2" {
		t.Fatal(e)
	}
}
func TestDynamicSubscriptionAuthorization(t *testing.T) {
	h, srv := testGateway(t, GatewayConfig{AuthorizeTopic: func(_ context.Context, _ platform.Identity, topic string) error {
		if topic == "secret" {
			return fmt.Errorf("denied")
		}
		return nil
	}})
	c := wsDial(t, srv.URL, "a", "updates")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"action":"subscribe","topic":"secret"}`)); err != nil {
		t.Fatal(err)
	}
	_, _, err := c.Read(ctx)
	if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("denial: %v", err)
	}
	_ = h
}

func TestDynamicSubscriptionDelivery(t *testing.T) {
	h, srv := testGateway(t, GatewayConfig{})
	c := wsDial(t, srv.URL, "a", "updates")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.Write(ctx, websocket.MessageText, []byte(`{"action":"subscribe","topic":"other"}`)); err != nil {
		t.Fatal(err)
	}
	for {
		h.mu.Lock()
		subscribed := false
		for s := range h.subscribers {
			subscribed = subscribed || s.topics["other"]
		}
		h.mu.Unlock()
		if subscribed {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("subscription not registered")
		case <-time.After(time.Millisecond):
		}
	}
	e := event("a", "dynamic")
	e.Topic = "other"
	if err := h.Publish(ctx, e); err != nil {
		t.Fatal(err)
	}
	_, data, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got Event
	if json.Unmarshal(data, &got) != nil || got.ID != "dynamic" {
		t.Fatalf("event: %s", data)
	}
}
