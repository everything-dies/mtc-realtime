package realtime

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/everything-dies/mechanization-takes-command/platform"
)

type dummyTokens map[string]platform.Identity

func (t dummyTokens) Verify(_ context.Context, token string) (platform.Identity, error) {
	if id, ok := t[token]; ok {
		return id, nil
	}
	return platform.Identity{}, fmt.Errorf("invalid token")
}

func testIdentity(tenant string) platform.Identity {
	return platform.Identity{Tenant: tenant, Grants: map[string][]string{tenant: {"read"}}, AuthMethods: []string{"mfa"}}
}

func TestHubAndGatewayTenantStreamCap(t *testing.T) {
	hub := NewHub(HubConfig{MaxStreamsPerTenant: 2})
	gw := NewGateway(GatewayConfig{
		Hub:    hub,
		Tokens: dummyTokens{"valid": testIdentity("acme")},
	})
	ts := httptest.NewServer(gw.Wrap(http.NotFoundHandler()))
	defer ts.Close()

	req1, _ := http.NewRequest("GET", ts.URL+"/realtime/events?topic=x", nil)
	req1.Header.Set("Authorization", "Bearer valid")
	resp1, err := ts.Client().Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %v %v", resp1.StatusCode, err)
	}
	defer resp1.Body.Close()

	req2, _ := http.NewRequest("GET", ts.URL+"/realtime/events?topic=x", nil)
	req2.Header.Set("Authorization", "Bearer valid")
	resp2, err := ts.Client().Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %v", resp2.StatusCode)
	}
	defer resp2.Body.Close()

	if active := hub.ActiveStreams("acme"); active != 2 {
		t.Fatalf("expected 2 active, got %d", active)
	}

	req3, _ := http.NewRequest("GET", ts.URL+"/realtime/events?topic=x", nil)
	req3.Header.Set("Authorization", "Bearer valid")
	resp3, err := ts.Client().Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()

	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %v", resp3.StatusCode)
	}
	if retry := resp3.Header.Get("Retry-After"); retry != "5" {
		t.Fatalf("expected Retry-After: 5, got %q", retry)
	}

	gwOther := NewGateway(GatewayConfig{
		Hub:    hub,
		Tokens: dummyTokens{"valid": testIdentity("globex")},
	})
	tsOther := httptest.NewServer(gwOther.Wrap(http.NotFoundHandler()))
	defer tsOther.Close()

	reqOther, _ := http.NewRequest("GET", tsOther.URL+"/realtime/events?topic=x", nil)
	reqOther.Header.Set("Authorization", "Bearer valid")
	respOther, err := tsOther.Client().Do(reqOther)
	if err != nil || respOther.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for other tenant, got %v", respOther.StatusCode)
	}
	defer respOther.Body.Close()

	resp1.Body.Close()
	// wait for unsubscribe
	for i := 0; i < 50; i++ {
		if hub.ActiveStreams("acme") == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if active := hub.ActiveStreams("acme"); active != 1 {
		t.Fatalf("expected 1 active, got %d", active)
	}

	req4, _ := http.NewRequest("GET", ts.URL+"/realtime/events?topic=x", nil)
	req4.Header.Set("Authorization", "Bearer valid")
	resp4, err := ts.Client().Do(req4)
	if err != nil || resp4.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after closing one, got %v", resp4.StatusCode)
	}
	defer resp4.Body.Close()
}

func TestHubAndGatewayGlobalStreamCap(t *testing.T) {
	hub := NewHub(HubConfig{MaxGlobalStreams: 2})

	gwAcme := NewGateway(GatewayConfig{
		Hub:    hub,
		Tokens: dummyTokens{"valid": testIdentity("acme")},
	})
	tsAcme := httptest.NewServer(gwAcme.Wrap(http.NotFoundHandler()))
	defer tsAcme.Close()

	req1, _ := http.NewRequest("GET", tsAcme.URL+"/realtime/events?topic=x", nil)
	req1.Header.Set("Authorization", "Bearer valid")
	resp1, err := tsAcme.Client().Do(req1)
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %v", resp1.StatusCode)
	}
	defer resp1.Body.Close()

	gwGlobex := NewGateway(GatewayConfig{
		Hub:    hub,
		Tokens: dummyTokens{"valid": testIdentity("globex")},
	})
	tsGlobex := httptest.NewServer(gwGlobex.Wrap(http.NotFoundHandler()))
	defer tsGlobex.Close()

	req2, _ := http.NewRequest("GET", tsGlobex.URL+"/realtime/events?topic=x", nil)
	req2.Header.Set("Authorization", "Bearer valid")
	resp2, err := tsGlobex.Client().Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %v", resp2.StatusCode)
	}
	defer resp2.Body.Close()

	if active := hub.TotalActiveStreams(); active != 2 {
		t.Fatalf("expected 2 total active, got %d", active)
	}

	req3, _ := http.NewRequest("GET", tsGlobex.URL+"/realtime/events?topic=x", nil)
	req3.Header.Set("Authorization", "Bearer valid")
	resp3, err := tsGlobex.Client().Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()

	if resp3.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %v", resp3.StatusCode)
	}
	if retry := resp3.Header.Get("Retry-After"); retry != "5" {
		t.Fatalf("expected Retry-After: 5, got %q", retry)
	}
}

func TestGatewaySSEIdleTimeout(t *testing.T) {
	hub := NewHub(HubConfig{})
	gw := NewGateway(GatewayConfig{
		Hub:         hub,
		Tokens:      dummyTokens{"valid": testIdentity("acme")},
		IdleTimeout: 60 * time.Millisecond,
	})
	ts := httptest.NewServer(gw.Wrap(http.NotFoundHandler()))
	defer ts.Close()

	req, _ := http.NewRequest("GET", ts.URL+"/realtime/events?topic=x", nil)
	req.Header.Set("Authorization", "Bearer valid")

	start := time.Now()
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %v", resp.StatusCode)
	}

	// Read until EOF
	buf := make([]byte, 1024)
	for {
		_, err = resp.Body.Read(buf)
		if err != nil {
			break
		}
	}
	resp.Body.Close()

	dur := time.Since(start)
	if dur > 120*time.Millisecond || dur < 50*time.Millisecond {
		t.Fatalf("expected idle timeout around 60ms, took %v", dur)
	}

	// Now with events keeping it alive
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		for i := 0; i < 6; i++ {
			time.Sleep(25 * time.Millisecond)
			hub.PublishLocal(context.Background(), Event{
				ID: "1", Topic: "x", Tenant: "acme", Type: "test", Data: []byte(`{}`),
			})
		}
	}()

	start2 := time.Now()
	req2, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/realtime/events?topic=x", nil)
	req2.Header.Set("Authorization", "Bearer valid")
	resp2, err := ts.Client().Do(req2)
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %v", resp2.StatusCode)
	}

	for {
		_, err2 := resp2.Body.Read(buf)
		if err2 != nil {
			break
		}
	}
	resp2.Body.Close()

	dur2 := time.Since(start2)
	if dur2 < 120*time.Millisecond {
		t.Fatalf("expected stream to live past 120ms due to events, but closed in %v", dur2)
	}
}

func TestGatewaySSEMaxStreamDuration(t *testing.T) {
	hub := NewHub(HubConfig{})
	gw := NewGateway(GatewayConfig{
		Hub:               hub,
		Tokens:            dummyTokens{"valid": testIdentity("acme")},
		MaxStreamDuration: 80 * time.Millisecond,
	})
	ts := httptest.NewServer(gw.Wrap(http.NotFoundHandler()))
	defer ts.Close()

	go func() {
		for i := 0; i < 10; i++ {
			time.Sleep(20 * time.Millisecond)
			hub.PublishLocal(context.Background(), Event{
				ID: "1", Topic: "x", Tenant: "acme", Type: "test", Data: []byte(`{}`),
			})
		}
	}()

	req, _ := http.NewRequest("GET", ts.URL+"/realtime/events?topic=x", nil)
	req.Header.Set("Authorization", "Bearer valid")

	start := time.Now()
	resp, err := ts.Client().Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %v", resp.StatusCode)
	}

	buf := make([]byte, 1024)
	for {
		_, err = resp.Body.Read(buf)
		if err != nil {
			break
		}
	}
	resp.Body.Close()

	dur := time.Since(start)
	if dur > 150*time.Millisecond || dur < 70*time.Millisecond {
		t.Fatalf("expected max stream duration around 80ms, took %v", dur)
	}
}

func TestGatewayWebSocketIdleAndMaxDuration(t *testing.T) {
	hub := NewHub(HubConfig{})
	gw := NewGateway(GatewayConfig{
		Hub:               hub,
		Tokens:            dummyTokens{"valid": testIdentity("acme")},
		IdleTimeout:       50 * time.Millisecond,
		MaxStreamDuration: 150 * time.Millisecond,
	})
	ts := httptest.NewServer(gw.Wrap(http.NotFoundHandler()))
	defer ts.Close()

	// Test Idle Timeout
	start := time.Now()
	wsURL := "ws" + ts.URL[4:] + "/realtime/ws?topic=x"
	c, _, err := websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer valid"}, "Origin": []string{ts.URL}},
	})
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = c.Read(context.Background())
	dur := time.Since(start)

	if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("expected normal closure on idle, got %v", err)
	}
	if dur > 120*time.Millisecond || dur < 40*time.Millisecond {
		t.Fatalf("expected idle timeout around 50ms, took %v", dur)
	}

	// Test Max Duration (keep alive to hit max)
	start = time.Now()
	c, _, err = websocket.Dial(context.Background(), wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer valid"}, "Origin": []string{ts.URL}},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		for i := 0; i < 10; i++ {
			time.Sleep(20 * time.Millisecond)
			hub.PublishLocal(context.Background(), Event{
				ID: "1", Topic: "x", Tenant: "acme", Type: "test", Data: []byte(`{}`),
			})
		}
	}()

	for {
		_, _, err = c.Read(ctx)
		if err != nil {
			break
		}
	}
	dur = time.Since(start)

	if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("expected normal closure on max duration, got %v", err)
	}
	if dur > 250*time.Millisecond || dur < 130*time.Millisecond {
		t.Fatalf("expected max duration around 150ms, took %v", dur)
	}
}
