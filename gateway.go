package realtime

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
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
	SessionIDFunc          func(*http.Request) string
	HeartbeatInterval      time.Duration
	IdleTimeout            time.Duration
	MaxStreamDuration      time.Duration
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
	subject := caller.Principal()
	sessionID := caller.SessionID
	if g.config.SessionIDFunc != nil {
		if sid := g.config.SessionIDFunc(r); sid != "" {
			sessionID = sid
		}
	}
	sub, replay, err := g.config.Hub.subscribeWithIdentity(caller.Tenant, subject, sessionID, topics, lastID)
	if err != nil {
		if err == ErrTenantStreamLimit {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "tenant concurrent stream limit exceeded", http.StatusTooManyRequests)
			return
		}
		if err == ErrGlobalStreamLimit {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "global concurrent stream limit exceeded", http.StatusServiceUnavailable)
			return
		}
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
func (g *Gateway) sse(w http.ResponseWriter, r *http.Request, s *Subscription, replay []Event) {
	ctx := r.Context()
	if g.config.MaxStreamDuration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, g.config.MaxStreamDuration)
		defer cancel()
	}

	var idleTimerC <-chan time.Time
	var idleTimer *time.Timer
	if g.config.IdleTimeout > 0 {
		idleTimer = time.NewTimer(g.config.IdleTimeout)
		defer idleTimer.Stop()
		idleTimerC = idleTimer.C
	}

	controller := http.NewResponseController(w)
	finished := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-s.done:
			if s.reason == "revoked" {
				// Allow bounded time for the handler to flush the terminal revocation event
				// before forcing the write deadline to unblock a stalled writer.
				select {
				case <-finished:
					return
				case <-time.After(time.Second):
				}
			}
			_ = controller.SetWriteDeadline(time.Now())
		case <-finished:
		}
	}()
	defer func() {
		close(finished)
		<-watcherDone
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
	drainRevoked := func() {
		if s.reason != "revoked" {
			return
		}
		for {
			select {
			case e := <-s.events:
				if send(e) != nil {
					return
				}
			default:
				return
			}
		}
	}
	for _, event := range replay {
		select {
		case <-s.done:
			drainRevoked()
			return
		case <-ctx.Done():
			return
		case <-idleTimerC:
			return
		default:
		}
		if send(event) != nil {
			return
		}
		if idleTimer != nil {
			idleTimer.Reset(g.config.IdleTimeout)
		}
	}
	ticker := time.NewTicker(g.config.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			drainRevoked()
			return
		case <-ctx.Done():
			return
		case <-idleTimerC:
			return
		case e := <-s.events:
			if send(e) != nil {
				return
			}
			if idleTimer != nil {
				idleTimer.Reset(g.config.IdleTimeout)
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

func websocketCloseStatus(reason string) (websocket.StatusCode, string) {
	switch reason {
	case "slow":
		return websocket.StatusPolicyViolation, "slow consumer"
	case "canceled":
		return websocket.StatusNormalClosure, "stream canceled"
	case "revoked":
		return websocket.StatusPolicyViolation, "token revoked"
	default:
		return websocket.StatusGoingAway, "server shutting down"
	}
}

func (g *Gateway) websocket(w http.ResponseWriter, r *http.Request, caller platform.Identity, s *Subscription) {
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	c.SetReadLimit(4096)
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			status, reason := websocketCloseStatus(s.reason)
			_ = c.Close(status, reason)
		})
	}
	finished := make(chan struct{})
	watcherDone := make(chan struct{})
	readDone := make(chan struct{})
	defer func() {
		close(finished)
		_ = c.CloseNow()
		<-watcherDone
		<-readDone
	}()
	go func() {
		defer close(watcherDone)
		select {
		case <-s.done:
			if s.reason == "revoked" {
				// Allow bounded time for the handler to send the terminal revocation frame
				// before closing the connection.
				select {
				case <-finished:
					return
				case <-time.After(time.Second):
				}
			}
			closeConn()
		case <-finished:
		}
	}()
	ctx := r.Context()

	var maxTimerC <-chan time.Time
	var maxTimer *time.Timer
	if g.config.MaxStreamDuration > 0 {
		maxTimer = time.NewTimer(g.config.MaxStreamDuration)
		defer maxTimer.Stop()
		maxTimerC = maxTimer.C
	}

	var idleTimerC <-chan time.Time
	var idleTimer *time.Timer
	if g.config.IdleTimeout > 0 {
		idleTimer = time.NewTimer(g.config.IdleTimeout)
		defer idleTimer.Stop()
		idleTimerC = idleTimer.C
	}

	go func() {
		defer close(readDone)
		for {
			_, data, readErr := c.Read(ctx)
			if readErr != nil {
				return
			}
			var msg struct {
				Action string `json:"action"`
				Topic  string `json:"topic"`
			}
			if json.Unmarshal(data, &msg) != nil || msg.Action != "subscribe" || g.authorize(ctx, caller, msg.Topic) != nil {
				_ = c.Close(websocket.StatusPolicyViolation, "subscription denied")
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
			if s.reason == "revoked" {
				for draining := true; draining; {
					select {
					case e := <-s.events:
						data, marshalErr := json.Marshal(e)
						if marshalErr != nil {
							draining = false
							continue
						}
						writeCtx, writeCancel := context.WithTimeout(ctx, time.Second)
						writeErr := c.Write(writeCtx, websocket.MessageText, data)
						writeCancel()
						if writeErr != nil {
							draining = false
						}
					default:
						draining = false
					}
				}
				closeConn()
			}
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
		case <-maxTimerC:
			_ = c.Close(websocket.StatusNormalClosure, "max stream duration reached")
			select {
			case <-readDone:
			case <-time.After(5 * time.Second):
			}
			return
		case <-idleTimerC:
			_ = c.Close(websocket.StatusNormalClosure, "idle timeout reached")
			select {
			case <-readDone:
			case <-time.After(5 * time.Second):
			}
			return
		case e := <-s.events:
			data, marshalErr := json.Marshal(e)
			if marshalErr != nil {
				return
			}
			if c.Write(ctx, websocket.MessageText, data) != nil {
				return
			}
			if idleTimer != nil {
				idleTimer.Reset(g.config.IdleTimeout)
			}
		case <-ticker.C:
			pingCtx, stop := context.WithTimeout(ctx, g.config.HeartbeatInterval)
			pingErr := c.Ping(pingCtx)
			stop()
			if pingErr != nil {
				return
			}
		}
	}
}
