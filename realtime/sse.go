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

package realtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"butterfly/api"
	"butterfly/auth/identity"
	"butterfly/auth/session"
)

// SSEHandler returns an auth-aware Server-Sent Events http.Handler.
//
// Clients connect via GET /realtime/events?topic=room:1&topic=alerts (the
// authenticated user's private topic "user:<id>" is subscribed automatically
// unless ?include_user=false is passed). Unauthenticated requests receive RFC
// 9457 401; unauthorized topics receive 403; quota violations receive 429.
// Subscribers are cleaned up immediately on client disconnect or Hub.Close().
func (h *Hub) SSEHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			api.WriteProblem(w, r, api.MethodNotAllowed("SSE endpoint only accepts GET"))
			return
		}

		actor, topics, prob := h.authorizeConnect(r)
		if prob != nil {
			api.WriteProblem(w, r, prob)
			return
		}

		sub, err := h.Subscribe(actor.ID, topics)
		if err != nil {
			api.WriteProblem(w, r, mapSubscribeError(err))
			return
		}
		defer sub.Close()

		rc := http.NewResponseController(w)
		// Clear any server WriteTimeout so long-lived SSE streams are not terminated early.
		_ = rc.SetWriteDeadline(time.Time{})

		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache, no-transform")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)

		if _, err := io.WriteString(w, "retry: 3000\n: connected\n\n"); err != nil {
			return
		}
		if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			return
		}

		// Replay missed events if the client reconnected with Last-Event-ID.
		if lastID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); lastID != "" {
			for _, topic := range topics {
				for _, ev := range h.ReplaySince(topic, lastID) {
					if err := writeSSEEvent(w, ev); err != nil {
						return
					}
					if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
						return
					}
				}
			}
		}

		heartbeat := time.NewTicker(h.cfg.HeartbeatInterval)
		defer heartbeat.Stop()

		ctxDone := r.Context().Done()
		for {
			select {
			case <-ctxDone:
				return
			case <-sub.Done():
				return
			case ev := <-sub.Events():
				if err := writeSSEEvent(w, ev); err != nil {
					return
				}
				if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
					return
				}
			case <-heartbeat.C:
				if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
					return
				}
				if err := rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
					return
				}
			}
		}
	})
}

func (h *Hub) authorizeConnect(r *http.Request) (*identity.Identity, []string, *api.Problem) {
	actor, ok := session.IdentityFromContext(r.Context())
	if !ok || actor == nil {
		return nil, nil, api.Unauthorized("authentication is required for realtime streams").
			WithType("https://butterfly.dev/problems/unauthenticated")
	}
	if !actor.IsActive() {
		return nil, nil, api.Forbidden("account is inactive").
			WithType("https://butterfly.dev/problems/forbidden")
	}

	q := r.URL.Query()
	includeUser := !strings.EqualFold(strings.TrimSpace(q.Get("include_user")), "false")

	seen := make(map[string]struct{})
	var topics []string
	if includeUser {
		ut := UserTopic(actor.ID)
		seen[ut] = struct{}{}
		topics = append(topics, ut)
	}

	for _, raw := range q["topic"] {
		for part := range strings.SplitSeq(raw, ",") {
			topic := strings.TrimSpace(part)
			if topic == "" {
				continue
			}
			if err := ValidateTopic(topic); err != nil {
				return nil, nil, api.BadRequest(fmt.Sprintf("invalid topic %q", topic))
			}
			if !h.AuthorizeTopic(r.Context(), actor, topic) {
				return nil, nil, api.Forbidden(fmt.Sprintf("not authorized to subscribe to topic %q", topic)).
					WithType("https://butterfly.dev/problems/permission-denied")
			}
			if _, dup := seen[topic]; !dup {
				seen[topic] = struct{}{}
				topics = append(topics, topic)
			}
		}
	}

	if len(topics) == 0 {
		return nil, nil, api.BadRequest("at least one topic is required")
	}
	if len(topics) > h.cfg.MaxTopicsPerConn {
		return nil, nil, api.BadRequest(fmt.Sprintf("cannot subscribe to more than %d topics per connection", h.cfg.MaxTopicsPerConn))
	}
	return actor, topics, nil
}

func mapSubscribeError(err error) *api.Problem {
	switch {
	case errors.Is(err, ErrTooManyConns):
		return api.TooManyRequests("maximum concurrent realtime connections reached").
			WithType("https://butterfly.dev/problems/too-many-connections")
	case errors.Is(err, ErrTooManyTopics), errors.Is(err, ErrInvalidTopic):
		return api.BadRequest(err.Error())
	case errors.Is(err, ErrHubClosed):
		return api.NewProblem(http.StatusServiceUnavailable, "realtime service is shutting down")
	default:
		return api.InternalServerError()
	}
}

type sseEnvelope struct {
	ID        string          `json:"id"`
	Topic     string          `json:"topic"`
	Event     string          `json:"event"`
	Data      json.RawMessage `json:"data"`
	Timestamp time.Time       `json:"timestamp"`
}

func writeSSEEvent(w io.Writer, ev Event) error {
	payload, err := json.Marshal(sseEnvelope(ev))
	if err != nil {
		return err
	}

	id := sanitizeSSEField(ev.ID)
	eventName := sanitizeSSEField(ev.Event)
	if eventName == "" {
		eventName = "message"
	}

	var b strings.Builder
	if id != "" {
		b.WriteString("id: ")
		b.WriteString(id)
		b.WriteByte('\n')
	}
	b.WriteString("event: ")
	b.WriteString(eventName)
	b.WriteByte('\n')
	for line := range strings.SplitSeq(string(payload), "\n") {
		b.WriteString("data: ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')

	_, err = io.WriteString(w, b.String())
	return err
}

func sanitizeSSEField(s string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}
