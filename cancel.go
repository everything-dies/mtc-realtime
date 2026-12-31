package realtime

import (
	"context"
	"errors"
	"time"
)

// WatchCancel returns a context tied to (tenant, topic) that cancels with ErrStreamCanceled
// whenever Cancel or CancelLocal is invoked for that exact tenant and topic — including when
// a cancel signal arrived shortly before WatchCancel was called (within HubConfig.CancelTTL).
// Call the returned release function when work finishes to free watcher state.
func (h *Hub) WatchCancel(parent context.Context, tenant, topic string) (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	if tenant == "" || topic == "" {
		return ctx, func() { cancel(nil) }
	}
	key := streamKey{tenant: tenant, topic: topic}
	w := &cancelWatcher{cancel: cancel}

	h.mu.Lock()
	now := h.config.Now()
	h.pruneTombstonesLocked(now)
	switch {
	case h.closed:
		h.mu.Unlock()
		cancel(ErrClosed)
		return ctx, func() {}
	case h.isTombstonedLocked(key, now):
		h.mu.Unlock()
		cancel(ErrStreamCanceled)
		return ctx, func() {}
	default:
		group := h.watchers[key]
		if group == nil {
			group = make(map[*cancelWatcher]struct{})
			h.watchers[key] = group
		}
		group[w] = struct{}{}
	}
	h.mu.Unlock()

	var release func()
	release = func() {
		h.mu.Lock()
		if group := h.watchers[key]; group != nil {
			delete(group, w)
			if len(group) == 0 {
				delete(h.watchers, key)
			}
		}
		h.mu.Unlock()
		cancel(nil)
	}
	return ctx, release
}

// CancelLocal cancels all local WatchCancel contexts and active SSE/WebSocket subscriptions
// for (tenant, topic) and records a TTL tombstone so late registrations observe cancellation.
// It never publishes to CancelBus, preventing broadcast loops when invoked by a bus consumer.
func (h *Hub) CancelLocal(tenant, topic string) int {
	if tenant == "" || topic == "" {
		return 0
	}
	key := streamKey{tenant: tenant, topic: topic}

	h.mu.Lock()
	now := h.config.Now()
	h.pruneTombstonesLocked(now)
	h.tombstones[key] = now.Add(h.config.CancelTTL)

	var toCancel []context.CancelCauseFunc
	if group := h.watchers[key]; group != nil {
		toCancel = make([]context.CancelCauseFunc, 0, len(group))
		for w := range group {
			toCancel = append(toCancel, w.cancel)
		}
		delete(h.watchers, key)
	}

	stopped := 0
	for s := range h.subscribers {
		if s.tenant != tenant || !s.topics[topic] {
			continue
		}
		h.stopLocked(s, "canceled")
		stopped++
	}
	h.mu.Unlock()

	for _, fn := range toCancel {
		fn(ErrStreamCanceled)
	}
	return stopped + len(toCancel)
}

// Cancel cancels local streams for (tenant, topic) and, when HubConfig.CancelBus is configured,
// synchronously propagates the cancel signal to peer replicas.
func (h *Hub) Cancel(ctx context.Context, tenant, topic string) error {
	if tenant == "" || topic == "" {
		return errors.New("cancel requires tenant and topic")
	}
	h.CancelLocal(tenant, topic)
	if h.config.CancelBus != nil {
		return h.config.CancelBus.PublishCancel(ctx, tenant, topic)
	}
	return nil
}

func (h *Hub) isTombstonedLocked(key streamKey, now time.Time) bool {
	exp, ok := h.tombstones[key]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(h.tombstones, key)
		return false
	}
	return true
}

func (h *Hub) pruneTombstonesLocked(now time.Time) {
	for k, exp := range h.tombstones {
		if !now.Before(exp) {
			delete(h.tombstones, k)
		}
	}
}
