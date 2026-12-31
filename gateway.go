package realtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/everything-dies/mechanization-takes-command/platform"
)

// GatewayConfig configures authentication, authorization, and transport endpoints.
type GatewayConfig struct {
	Tokens                 platform.Tokens
	Hub                    *Hub
	WSPath, SSEPath        string
	CancelPath             string // Optional POST endpoint (e.g. "/realtime/cancel") for authenticated stream cancellation.
	AllowedOrigins         []string
	AuthorizeTopic         func(context.Context, platform.Identity, string) error
	HeartbeatInterval      time.Duration
	DenyAgents, RequireMFA bool
	MaxAuthAge             time.Duration
}
type Gateway struct{ config GatewayConfig }

func NewGateway(config GatewayConfig) *Gateway {
	if config.WSPath == "" {
		config.WSPath = "/realtime/ws"
	}
	if config.SSEPath == "" {
		config.SSEPath = "/realtime/events"
	}
	if config.HeartbeatInterval <= 0 {
		config.HeartbeatInterval = 25 * time.Second
	}
	return &Gateway{config: config}
}

// Wrap mounts the gateway alongside the application's handler.
func (g *Gateway) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == g.config.WSPath:
			g.serve(w, r, true)
		case r.URL.Path == g.config.SSEPath:
			g.serve(w, r, false)
		case g.config.CancelPath != "" && r.URL.Path == g.config.CancelPath:
			g.serveCancel(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}
func (g *Gateway) originAllowed(r *http.Request) bool {
	raw := r.Header.Get("Origin")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if strings.EqualFold(u.Scheme, scheme) && strings.EqualFold(u.Host, r.Host) {
		return true
	}
	for _, origin := range g.config.AllowedOrigins {
		if strings.EqualFold(raw, origin) {
			return true
		}
	}
	return false
}
func (g *Gateway) authorize(ctx context.Context, caller platform.Identity, topic string) error {
	if topic == "" {
		return fmt.Errorf("empty topic")
	}
	if g.config.AuthorizeTopic != nil {
		return g.config.AuthorizeTopic(ctx, caller, topic)
	}
	return nil
}
func (g *Gateway) serve(w http.ResponseWriter, r *http.Request, ws bool) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if g.config.Hub == nil || g.config.Tokens == nil {
		http.Error(w, "gateway unavailable", http.StatusServiceUnavailable)
		return
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	caller, err := g.config.Tokens.Verify(r.Context(), parts[1])
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller.Tenant == "" || !caller.Can(caller.Tenant, "read") || (g.config.DenyAgents && caller.IsAgent()) || (g.config.RequireMFA && !caller.HasMFA()) || !caller.AuthFresh(time.Now(), g.config.MaxAuthAge) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	topics := r.URL.Query()["topic"]
	if len(topics) == 0 {
		http.Error(w, "topic required", http.StatusBadRequest)
		return
	}
	for _, topic := range topics {
		if g.authorize(r.Context(), caller, topic) != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	if ws && !g.originAllowed(r) {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	lastID := ""
	if !ws {
		lastID = r.Header.Get("Last-Event-ID")
	}
	sub, replay, err := g.config.Hub.subscribe(caller.Tenant, topics, lastID)
	if err != nil {
		if err == ErrStreamCanceled {
			http.Error(w, "stream canceled", http.StatusGone)
			return
		}
		http.Error(w, "hub closed", http.StatusServiceUnavailable)
		return
	}
	defer g.config.Hub.unsubscribe(sub)
	if ws {
		g.websocket(w, r, caller, sub)
		return
	}
	g.sse(w, r, sub, replay)
}

func (g *Gateway) serveCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if g.config.Hub == nil || g.config.Tokens == nil {
		http.Error(w, "gateway unavailable", http.StatusServiceUnavailable)
		return
	}
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	caller, err := g.config.Tokens.Verify(r.Context(), parts[1])
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller.Tenant == "" || !caller.Can(caller.Tenant, "read") || (g.config.DenyAgents && caller.IsAgent()) || (g.config.RequireMFA && !caller.HasMFA()) || !caller.AuthFresh(time.Now(), g.config.MaxAuthAge) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	topic := strings.TrimSpace(r.URL.Query().Get("topic"))
	if topic == "" {
		http.Error(w, "topic required", http.StatusBadRequest)
		return
	}
	if g.authorize(r.Context(), caller, topic) != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := g.config.Hub.Cancel(r.Context(), caller.Tenant, topic); err != nil {
		http.Error(w, "cancel propagation failed", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
func (g *Gateway) sse(w http.ResponseWriter, r *http.Request, s *subscription, replay []Event) {
	controller := http.NewResponseController(w)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-s.done:
			_ = controller.SetWriteDeadline(time.Now())
		case <-finished:
		}
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	if err := controller.Flush(); err != nil {
		return
	}
	send := func(e Event) error {
		data, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", e.ID, e.Type, data); err != nil {
			return err
		}
		return controller.Flush()
	}
	for _, event := range replay {
		select {
		case <-s.done:
			return
		case <-r.Context().Done():
			return
		default:
		}
		if send(event) != nil {
			return
		}
	}
	ticker := time.NewTicker(g.config.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-r.Context().Done():
			return
		case e := <-s.events:
			if send(e) != nil {
				return
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				return
			}
			if controller.Flush() != nil {
				return
			}
		}
	}
}
func (g *Gateway) websocket(w http.ResponseWriter, r *http.Request, caller platform.Identity, s *subscription) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(4096)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-s.done:
			status, reason := websocket.StatusGoingAway, "server shutting down"
			switch s.reason {
			case "slow":
				status, reason = websocket.StatusPolicyViolation, "slow consumer"
			case "canceled":
				status, reason = websocket.StatusNormalClosure, "stream canceled"
			}
			_ = c.Close(status, reason)
		case <-finished:
		}
	}()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			var msg struct {
				Action string `json:"action"`
				Topic  string `json:"topic"`
			}
			if json.Unmarshal(data, &msg) != nil || msg.Action != "subscribe" || g.authorize(ctx, caller, msg.Topic) != nil {
				c.Close(websocket.StatusPolicyViolation, "subscription denied")
				return
			}
			if !g.config.Hub.addTopic(s, msg.Topic) {
				return
			}
		}
	}()
	ticker := time.NewTicker(g.config.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			// Let the close handshake send its status before the connection is released.
			select {
			case <-readDone:
			case <-time.After(5 * time.Second):
			}
			return
		case <-readDone:
			return
		case <-ctx.Done():
			return
		case e := <-s.events:
			data, err := json.Marshal(e)
			if err != nil {
				return
			}
			if c.Write(ctx, websocket.MessageText, data) != nil {
				return
			}
		case <-ticker.C:
			pingCtx, stop := context.WithTimeout(ctx, g.config.HeartbeatInterval)
			err := c.Ping(pingCtx)
			stop()
			if err != nil {
				return
			}
		}
	}
}
