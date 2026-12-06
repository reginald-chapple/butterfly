// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package realtime provides Butterfly's auth-aware Server-Sent Events (SSE)
// and RFC 6455 WebSocket pub/sub hub with per-user and channel topics, CSWSH
// Origin validation, connection quotas, and clean disconnect lifecycle.
package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"butterfly/auth/identity"
)

// Sentinel errors returned by the realtime Hub and topic validation.
var (
	ErrHubClosed        = errors.New("realtime: hub is closed")
	ErrInvalidTopic     = errors.New("realtime: invalid topic name")
	ErrTopicDenied      = errors.New("realtime: topic subscription denied")
	ErrTooManyConns     = errors.New("realtime: maximum concurrent connections per user exceeded")
	ErrTooManyTopics    = errors.New("realtime: maximum topics per connection exceeded")
	ErrInvalidEventName = errors.New("realtime: invalid event name")
)

const (
	defaultSubscriberBuffer      = 64
	defaultMaxConnectionsPerUser = 16
	defaultMaxTopicsPerConn      = 32
	defaultHistorySize           = 32
	defaultHeartbeatInterval     = 25 * time.Second
	defaultMaxWSMessageBytes     = 64 * 1024 // 64 KiB
	defaultWSInboundRatePerSec   = 20.0
	defaultWSInboundBurst        = 40
)

var (
	validTopicRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$`)
	validEventRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,63}$`)
)

// UserTopic returns the canonical private topic name for a user identity ID.
func UserTopic(userID string) string {
	return "user:" + strings.TrimSpace(userID)
}

// ValidateTopic checks that topic uses safe characters and bounded length.
func ValidateTopic(topic string) error {
	if !validTopicRe.MatchString(topic) {
		return fmt.Errorf("%w: %q", ErrInvalidTopic, topic)
	}
	return nil
}

// ValidateEventName checks that an SSE/WS event name contains no control characters.
func ValidateEventName(name string) error {
	if !validEventRe.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidEventName, name)
	}
	return nil
}

// Event is a real-time message published on a topic and delivered over SSE or WebSocket.
type Event struct {
	ID        string          `json:"id"`
	Topic     string          `json:"topic"`
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data"`
	Timestamp time.Time       `json:"timestamp"`
}

// TopicAuthorizer decides whether actor is allowed to subscribe to topic.
// A user's own private topic ("user:<actor.ID>") is always permitted automatically
// for active authenticated identities; TopicAuthorizer governs all other topics.
type TopicAuthorizer func(ctx context.Context, actor *identity.Identity, topic string) bool

// HubConfig configures a realtime.Hub.
type HubConfig struct {
	SubscriberBuffer      int
	MaxConnectionsPerUser int
	MaxTopicsPerConn      int
	HistorySize           int
	HeartbeatInterval     time.Duration
	AllowedOrigins        []string
	TopicAuthorizer       TopicAuthorizer
	MaxWSMessageBytes     int64
	WSInboundRatePerSec   float64
	WSInboundBurst        int
}

// DefaultHubConfig returns secure defaults for Butterfly's realtime Hub.
func DefaultHubConfig() HubConfig {
	return HubConfig{
		SubscriberBuffer:      defaultSubscriberBuffer,
		MaxConnectionsPerUser: defaultMaxConnectionsPerUser,
		MaxTopicsPerConn:      defaultMaxTopicsPerConn,
		HistorySize:           defaultHistorySize,
		HeartbeatInterval:     defaultHeartbeatInterval,
		MaxWSMessageBytes:     defaultMaxWSMessageBytes,
		WSInboundRatePerSec:   defaultWSInboundRatePerSec,
		WSInboundBurst:        defaultWSInboundBurst,
	}
}

// Subscription represents a single active SSE or WebSocket client subscribed to
// one or more topics on a Hub.
type Subscription struct {
	id     uint64
	userID string
	hub    *Hub
	events chan Event
	done   chan struct{}

	mu     sync.Mutex
	topics map[string]struct{}
	closed bool
}

// Events returns the buffered channel of published events for this subscriber.
func (s *Subscription) Events() <-chan Event { return s.events }

// Done is closed when this subscription is unsubscribed or the Hub shuts down.
func (s *Subscription) Done() <-chan struct{} { return s.done }

// Topics returns a sorted snapshot of topics this subscription is listening on.
func (s *Subscription) Topics() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.topics))
	for t := range s.topics {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

// AddTopic subscribes an active connection to an additional topic.
func (s *Subscription) AddTopic(topic string) error {
	if err := ValidateTopic(topic); err != nil {
		return err
	}
	return s.hub.addTopicToSub(s, topic)
}

// RemoveTopic unsubscribes an active connection from topic.
func (s *Subscription) RemoveTopic(topic string) {
	s.hub.removeTopicFromSub(s, topic)
}

// Close removes this subscription from the Hub and closes Done(). Idempotent.
func (s *Subscription) Close() {
	s.hub.unsubscribe(s)
}

func (s *Subscription) markClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.closed = true
	close(s.done)
	return true
}

func (s *Subscription) trySend(ev Event) bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	select {
	case s.events <- ev:
		s.mu.Unlock()
		return true
	default:
		// Slow consumer: never block Publish for other subscribers.
		s.mu.Unlock()
		return false
	}
}

// Hub is Butterfly's concurrency-safe in-process pub/sub broker backing both
// Server-Sent Events (SSE) and WebSocket connections.
type Hub struct {
	cfg HubConfig

	nextSubID   atomic.Uint64
	nextEventID atomic.Uint64

	mu      sync.RWMutex
	closed  bool
	subs    map[uint64]*Subscription
	byTopic map[string]map[uint64]*Subscription
	byUser  map[string]map[uint64]*Subscription
	history map[string][]Event
}

// NewHub constructs a new realtime Hub with cfg.
func NewHub(cfg HubConfig) *Hub {
	defaults := DefaultHubConfig()
	if cfg.SubscriberBuffer <= 0 {
		cfg.SubscriberBuffer = defaults.SubscriberBuffer
	}
	if cfg.MaxConnectionsPerUser <= 0 {
		cfg.MaxConnectionsPerUser = defaults.MaxConnectionsPerUser
	}
	if cfg.MaxTopicsPerConn <= 0 {
		cfg.MaxTopicsPerConn = defaults.MaxTopicsPerConn
	}
	if cfg.HistorySize < 0 {
		cfg.HistorySize = 0
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaults.HeartbeatInterval
	}
	if cfg.MaxWSMessageBytes <= 0 {
		cfg.MaxWSMessageBytes = defaults.MaxWSMessageBytes
	}
	if cfg.WSInboundRatePerSec <= 0 {
		cfg.WSInboundRatePerSec = defaults.WSInboundRatePerSec
	}
	if cfg.WSInboundBurst <= 0 {
		cfg.WSInboundBurst = defaults.WSInboundBurst
	}
	cfg.AllowedOrigins = slices.Clone(cfg.AllowedOrigins)

	return &Hub{
		cfg:     cfg,
		subs:    make(map[uint64]*Subscription),
		byTopic: make(map[string]map[uint64]*Subscription),
		byUser:  make(map[string]map[uint64]*Subscription),
		history: make(map[string][]Event),
	}
}

// AllowedOrigins returns a copy of configured allowed WebSocket origins.
func (h *Hub) AllowedOrigins() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return slices.Clone(h.cfg.AllowedOrigins)
}

// SetAllowedOrigins updates the allowed WebSocket origins list.
func (h *Hub) SetAllowedOrigins(origins []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cfg.AllowedOrigins = slices.Clone(origins)
}

// AuthorizeTopic reports whether actor is authorized to subscribe to topic.
func (h *Hub) AuthorizeTopic(ctx context.Context, actor *identity.Identity, topic string) bool {
	if actor == nil || !actor.IsActive() {
		return false
	}
	if ValidateTopic(topic) != nil {
		return false
	}
	if topic == UserTopic(actor.ID) {
		return true
	}
	if h.cfg.TopicAuthorizer != nil {
		return h.cfg.TopicAuthorizer(ctx, actor, topic)
	}
	return false
}

// Subscribe registers a new subscriber for userID on the given topics.
func (h *Hub) Subscribe(userID string, topics []string) (*Subscription, error) {
	if len(topics) > h.cfg.MaxTopicsPerConn {
		return nil, ErrTooManyTopics
	}
	dedup := make(map[string]struct{}, len(topics))
	for _, t := range topics {
		if err := ValidateTopic(t); err != nil {
			return nil, err
		}
		dedup[t] = struct{}{}
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return nil, ErrHubClosed
	}
	if userID != "" && len(h.byUser[userID]) >= h.cfg.MaxConnectionsPerUser {
		return nil, ErrTooManyConns
	}

	sub := &Subscription{
		id:     h.nextSubID.Add(1),
		userID: userID,
		hub:    h,
		events: make(chan Event, h.cfg.SubscriberBuffer),
		done:   make(chan struct{}),
		topics: dedup,
	}

	h.subs[sub.id] = sub
	if userID != "" {
		if h.byUser[userID] == nil {
			h.byUser[userID] = make(map[uint64]*Subscription)
		}
		h.byUser[userID][sub.id] = sub
	}
	for t := range dedup {
		if h.byTopic[t] == nil {
			h.byTopic[t] = make(map[uint64]*Subscription)
		}
		h.byTopic[t][sub.id] = sub
	}
	return sub, nil
}

// Publish marshals payload as JSON and fans out an Event to all subscribers on topic.
// Returns the published Event and the number of subscribers that received it.
func (h *Hub) Publish(_ context.Context, topic, eventName string, payload any) (Event, int, error) {
	if err := ValidateTopic(topic); err != nil {
		return Event{}, 0, err
	}
	if eventName == "" {
		eventName = "message"
	}
	if err := ValidateEventName(eventName); err != nil {
		return Event{}, 0, err
	}

	var raw json.RawMessage
	switch v := payload.(type) {
	case nil:
		raw = json.RawMessage(`null`)
	case json.RawMessage:
		raw = slices.Clone(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return Event{}, 0, fmt.Errorf("realtime: marshaling event payload: %w", err)
		}
		raw = b
	}

	ev := Event{
		ID:        strconv.FormatUint(h.nextEventID.Add(1), 10),
		Topic:     topic,
		Event:     eventName,
		Data:      raw,
		Timestamp: time.Now().UTC(),
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return Event{}, 0, ErrHubClosed
	}
	if h.cfg.HistorySize > 0 {
		ring := append(h.history[topic], ev)
		if len(ring) > h.cfg.HistorySize {
			ring = ring[len(ring)-h.cfg.HistorySize:]
		}
		h.history[topic] = ring
	}
	targets := make([]*Subscription, 0, len(h.byTopic[topic]))
	for _, sub := range h.byTopic[topic] {
		targets = append(targets, sub)
	}
	h.mu.Unlock()

	delivered := 0
	for _, sub := range targets {
		if sub.trySend(ev) {
			delivered++
		}
	}
	return ev, delivered, nil
}

// PublishToUser publishes an Event to a user's private topic ("user:<userID>").
func (h *Hub) PublishToUser(ctx context.Context, userID, eventName string, payload any) (Event, int, error) {
	return h.Publish(ctx, UserTopic(userID), eventName, payload)
}

// ReplaySince returns buffered events on topic strictly newer than lastEventID.
func (h *Hub) ReplaySince(topic, lastEventID string) []Event {
	lastEventID = strings.TrimSpace(lastEventID)
	if lastEventID == "" {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()

	ring := h.history[topic]
	if len(ring) == 0 {
		return nil
	}
	for i, ev := range ring {
		if ev.ID == lastEventID {
			if i+1 >= len(ring) {
				return nil
			}
			return slices.Clone(ring[i+1:])
		}
	}
	return nil
}

// SubscriberCount returns the total number of active subscriptions across the Hub.
func (h *Hub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}

// TopicSubscriberCount returns the number of active subscribers on topic.
func (h *Hub) TopicSubscriberCount(topic string) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.byTopic[topic])
}

// UserConnectionCount returns the number of active connections held by userID.
func (h *Hub) UserConnectionCount(userID string) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.byUser[userID])
}

// Close shuts down the Hub and disconnects all active subscribers gracefully.
func (h *Hub) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	active := make([]*Subscription, 0, len(h.subs))
	for _, sub := range h.subs {
		active = append(active, sub)
	}
	clear(h.subs)
	clear(h.byTopic)
	clear(h.byUser)
	h.mu.Unlock()

	for _, sub := range active {
		sub.markClosed()
	}
	return nil
}

func (h *Hub) addTopicToSub(sub *Subscription, topic string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrHubClosed
	}
	if _, active := h.subs[sub.id]; !active {
		return ErrHubClosed
	}

	sub.mu.Lock()
	if sub.closed {
		sub.mu.Unlock()
		return ErrHubClosed
	}
	if _, exists := sub.topics[topic]; exists {
		sub.mu.Unlock()
		return nil
	}
	if len(sub.topics) >= h.cfg.MaxTopicsPerConn {
		sub.mu.Unlock()
		return ErrTooManyTopics
	}
	sub.topics[topic] = struct{}{}
	sub.mu.Unlock()

	if h.byTopic[topic] == nil {
		h.byTopic[topic] = make(map[uint64]*Subscription)
	}
	h.byTopic[topic][sub.id] = sub
	return nil
}

func (h *Hub) removeTopicFromSub(sub *Subscription, topic string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	sub.mu.Lock()
	delete(sub.topics, topic)
	sub.mu.Unlock()

	if m := h.byTopic[topic]; m != nil {
		delete(m, sub.id)
		if len(m) == 0 {
			delete(h.byTopic, topic)
		}
	}
}

func (h *Hub) unsubscribe(sub *Subscription) {
	if sub == nil {
		return
	}
	if !sub.markClosed() {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	delete(h.subs, sub.id)
	if sub.userID != "" {
		if um := h.byUser[sub.userID]; um != nil {
			delete(um, sub.id)
			if len(um) == 0 {
				delete(h.byUser, sub.userID)
			}
		}
	}
	sub.mu.Lock()
	for t := range sub.topics {
		if tm := h.byTopic[t]; tm != nil {
			delete(tm, sub.id)
			if len(tm) == 0 {
				delete(h.byTopic, t)
			}
		}
	}
	clear(sub.topics)
	sub.mu.Unlock()
}
