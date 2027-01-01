package pgbus

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/everything-dies/mtc-realtime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrPayloadTooLarge = errors.New("payload exceeds 7500 bytes")
	ErrInvalidChannel  = errors.New("invalid channel name")
)

var channelRx = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

type Config struct {
	Channel        string
	Origin         string
	ReconnectDelay time.Duration
}

type Bus struct {
	pool   *pgxpool.Pool
	config Config

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	done    chan struct{}
	wg      sync.WaitGroup
	loopCtx context.Context
}

type envelope struct {
	Origin string          `json:"origin"`
	Kind   string          `json:"kind"` // "event" or "cancel"
	Event  *realtime.Event `json:"event,omitempty"`
	Tenant string          `json:"tenant,omitempty"`
	Topic  string          `json:"topic,omitempty"`
}

func NewBus(pool *pgxpool.Pool, cfg Config) (*Bus, error) {
	if cfg.Channel == "" {
		cfg.Channel = "mtc_realtime_bus"
	}
	if !channelRx.MatchString(cfg.Channel) {
		return nil, ErrInvalidChannel
	}
	if cfg.Origin == "" {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		cfg.Origin = hex.EncodeToString(b)
	}
	if cfg.ReconnectDelay <= 0 {
		cfg.ReconnectDelay = 250 * time.Millisecond
	}

	return &Bus{
		pool:   pool,
		config: cfg,
		done:   make(chan struct{}),
	}, nil
}

func (b *Bus) PublishEvent(ctx context.Context, event realtime.Event) error {
	env := envelope{
		Origin: b.config.Origin,
		Kind:   "event",
		Event:  &event,
	}
	return b.publish(ctx, env)
}

func (b *Bus) PublishCancel(ctx context.Context, tenant, topic string) error {
	env := envelope{
		Origin: b.config.Origin,
		Kind:   "cancel",
		Tenant: tenant,
		Topic:  topic,
	}
	return b.publish(ctx, env)
}

func (b *Bus) publish(ctx context.Context, env envelope) error {
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if len(data) > 7500 {
		return ErrPayloadTooLarge
	}
	_, err = b.pool.Exec(ctx, `SELECT pg_notify($1, $2)`, b.config.Channel, string(data))
	return err
}

func (b *Bus) dispatch(hub *realtime.Hub, payload string) {
	var env envelope
	if err := json.Unmarshal([]byte(payload), &env); err != nil {
		return
	}
	if env.Origin == b.config.Origin {
		return
	}
	if env.Kind == "event" && env.Event != nil {
		_ = hub.PublishLocal(context.Background(), *env.Event)
	} else if env.Kind == "cancel" {
		hub.CancelLocal(env.Tenant, env.Topic)
	}
}

func (b *Bus) Start(ctx context.Context, hub *realtime.Hub) error {
	b.mu.Lock()
	if b.started {
		b.mu.Unlock()
		return errors.New("pgbus: already started")
	}
	b.loopCtx, b.cancel = context.WithCancel(ctx)
	b.mu.Unlock()

	// Acquire a dedicated connection for LISTEN
	conn, err := b.pool.Acquire(ctx)
	if err != nil {
		b.cancel()
		return err
	}

	listenStmt := fmt.Sprintf("LISTEN %s", pgx.Identifier{b.config.Channel}.Sanitize())
	if _, err := conn.Exec(ctx, listenStmt); err != nil {
		conn.Release()
		b.cancel()
		return err
	}

	b.mu.Lock()
	b.started = true
	b.mu.Unlock()

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		defer close(b.done)

		var backoff time.Duration

		for {
			for {
				notification, err := conn.Conn().WaitForNotification(b.loopCtx)
				if err != nil {
					// Wait error or loopCtx canceled
					break
				}
				backoff = 0
				b.dispatch(hub, notification.Payload)
			}

			if b.loopCtx.Err() != nil {
				conn.Release()
				return
			}

			// We lost the connection, release the broken one
			conn.Release()

			if backoff == 0 {
				backoff = b.config.ReconnectDelay
			} else {
				backoff *= 2
				if backoff > 5*time.Second {
					backoff = 5 * time.Second
				}
			}

			select {
			case <-b.loopCtx.Done():
				return
			case <-time.After(backoff):
			}

			for {
				if b.loopCtx.Err() != nil {
					return
				}
				newConn, err := b.pool.Acquire(b.loopCtx)
				if err != nil {
					select {
					case <-b.loopCtx.Done():
						return
					case <-time.After(backoff):
						continue
					}
				}
				if _, err := newConn.Exec(b.loopCtx, listenStmt); err != nil {
					newConn.Release()
					select {
					case <-b.loopCtx.Done():
						return
					case <-time.After(backoff):
						continue
					}
				}
				conn = newConn
				backoff = 0
				break
			}
		}
	}()

	return nil
}

func (b *Bus) Close(ctx context.Context) error {
	b.mu.Lock()
	started := b.started
	cancel := b.cancel
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if !started {
		return nil
	}
	select {
	case <-b.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
