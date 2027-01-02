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

## Connection Fences & Capacity Limits (`v0.3.0`)

To protect the server from resource exhaustion and unbounded connections, `mtc-realtime` allows defining strict limits:
- **`HubConfig.MaxStreamsPerTenant`**: Caps concurrent active streams for a single tenant, responding with HTTP `429 Too Many Requests` (and `Retry-After: 5`) when exceeded.
- **`HubConfig.MaxGlobalStreams`**: A hard ceiling on total concurrent streams across the entire node, returning HTTP `503 Service Unavailable` when reached.
- **`GatewayConfig.IdleTimeout`**: Closes SSE/WebSocket connections cleanly if no events are published to the client for the specified duration (e.g., `30s`). Note that heartbeats do not reset the idle timer; only actual data events keep it alive.
- **`GatewayConfig.MaxStreamDuration`**: A hard wall-clock timeout bounding the lifespan of any connection (e.g. `2h`), enforcing fresh reconnects and mitigating stale/dangling sockets.

Both cap limits emit standard sentinels (`ErrTenantStreamLimit` and `ErrGlobalStreamLimit`) from `hub.subscribe`. When undefined or `0`, these limits are unbounded.

## Cross-Replica Stream Cancellation (`v0.1.1`)

Long-running token streams or exports can bind their producer context with `streamCtx, release := hub.WatchCancel(ctx, tenant, topic)`. Calling `hub.Cancel(ctx, tenant, topic)` (or enabling the opt-in authenticated `POST` endpoint via `GatewayConfig.CancelPath`) cancels matching local `WatchCancel` contexts with `ErrStreamCanceled`, closes matching SSE/WebSocket streams, records a short-lived TTL tombstone (`HubConfig.CancelTTL`, default `30s`) so late registrations observe an early stop, and synchronously propagates the signal through an optional `HubConfig.CancelBus` (e.g. PostgreSQL `LISTEN/NOTIFY`, `mtc-pubsub`, or Redis). Peer replicas invoke `hub.CancelLocal(tenant, topic)` on bus ingress to avoid broadcast loops. Every cancellation key is scoped to `(tenant, topic)` so tenants can never cancel each other's streams.

## Multi-Replica `pgbus` PostgreSQL 17 Event & Cancel Bus (`v0.2.0`)

To broadcast events and cancellation signals across multiple replicas using PostgreSQL 17's `LISTEN/NOTIFY`, use the `pgbus` subpackage. It implements both `realtime.EventBus` and `realtime.CancelBus` on top of `pgxpool`, enabling horizontal scaling without requiring Redis.

```go
import (
    realtime "github.com/everything-dies/mtc-realtime"
    "github.com/everything-dies/mtc-realtime/pgbus"
    "github.com/jackc/pgx/v5/pgxpool"
)

bus, _ := pgbus.NewBus(pool, pgbus.Config{})
hub := realtime.NewHub(realtime.HubConfig{
    EventBus:  bus,
    CancelBus: bus,
})
bus.Start(ctx, hub)
defer bus.Close(ctx)
```

The `pgbus` automatically suppresses self-echos and provides resilient reconnection logic. Due to PostgreSQL's strict 8000-byte `NOTIFY` payload limit, `pgbus` enforces an honest 7.5 KB threshold for the entire JSON envelope (`ErrPayloadTooLarge`). For larger payloads or fanout throughput exceeding ~10k msgs/sec, use `mtc-pubsub` or a dedicated message broker like Redis.
