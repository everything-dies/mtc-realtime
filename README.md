# mtc-realtime

Tenant-scoped WebSocket and server-sent event delivery for mechanization-takes-command.

```go
import (
    "context"
    "net/http"
    "time"

    realtime "github.com/everything-dies/mtc-realtime"
    "github.com/everything-dies/mechanization-takes-command/platform"
    "github.com/everything-dies/mechanization-takes-command/platform/host"
)

func configure(tokens platform.Tokens) (host.Settings, *realtime.Hub) {
    hub := realtime.NewHub(realtime.HubConfig{BufferSize: 64, HistorySize: 100})
    gateway := realtime.NewGateway(realtime.GatewayConfig{
        Tokens: tokens,
        Hub: hub,
        AllowedOrigins: []string{"https://app.example.com"},
        AuthorizeTopic: func(ctx context.Context, caller platform.Identity, topic string) error {
            return checkTopicAccess(ctx, caller, topic)
        },
        HeartbeatInterval: 25 * time.Second,
    })
    return host.Settings{WrapHandler: func(next http.Handler) http.Handler {
        return gateway.Wrap(next)
    }}, hub
}
```

The example's `checkTopicAccess` is application-specific; implement it for your authorization rules. A nil `AuthorizeTopic` allows every topic to callers with a tenant read grant. Every request must carry an `Authorization: Bearer` header; use an `mtc-auth` BFF to inject it for browser requests. Never put tokens in WebSocket query parameters or browser local storage. WebSocket requests require an `Origin` matching the request's scheme and host or an exact entry in `AllowedOrigins`; configure the external origin explicitly behind a TLS-terminating proxy.

Connect to `/realtime/ws?topic=updates` or `/realtime/events?topic=updates`. Repeat `topic` for multiple topics. WebSocket clients can add a topic by sending `{"action":"subscribe","topic":"updates"}`; each addition is authorized. Events are JSON envelopes. SSE sends the envelope as JSON in `data`, with the event ID and type in the corresponding SSE fields.

A positive `HistorySize` retains that many events per tenant and topic in memory. SSE clients can send `Last-Event-ID` to replay subsequent retained events from the topic containing that ID, followed by live events. IDs must uniquely identify events within the requested topics. Missing or expired IDs start with live events; history is neither durable nor shared across instances. Bound the number of tenant/topic pairs and event sizes in the application when enabling history.

Register `hub.SinkAdapter("updates")` as an outbox sink. It implements the published `platform.Sink.Send` interface: `Outbound.ID`, `Tenant`, `Topic`, `TraceID`, `CreatedAt`, and `Body` become the event ID, tenant, type, trace ID, timestamp, and JSON data. The adapter's argument selects the subscription topic. Payloads must be valid JSON. Delivery retries may produce duplicate events, so consumers should use event IDs for deduplication.

Call `hub.Close(ctx)` during shutdown before stopping the HTTP server. It stops publishing and subscriptions, signals SSE streams and sends WebSocket going-away close frames. `Close` waits for handlers until its context expires; a blocked HTTP writer that does not support write deadlines can delay draining. Slow subscribers are evicted and logged when their bounded queue fills.

## Cross-Replica Stream Cancellation (`v0.1.1`)

Long-running token streams or exports can bind their producer context with `streamCtx, release := hub.WatchCancel(ctx, tenant, topic)`. Calling `hub.Cancel(ctx, tenant, topic)` (or enabling the opt-in authenticated `POST` endpoint via `GatewayConfig.CancelPath`) cancels matching local `WatchCancel` contexts with `ErrStreamCanceled`, closes matching SSE/WebSocket streams, records a short-lived TTL tombstone (`HubConfig.CancelTTL`, default `30s`) so late registrations observe an early stop, and synchronously propagates the signal through an optional `HubConfig.CancelBus` (e.g. PostgreSQL `LISTEN/NOTIFY`, `mtc-pubsub`, or Redis). Peer replicas invoke `hub.CancelLocal(tenant, topic)` on bus ingress to avoid broadcast loops. Every cancellation key is scoped to `(tenant, topic)` so tenants can never cancel each other's streams.
