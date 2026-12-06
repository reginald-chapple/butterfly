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
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"butterfly/api"
	"butterfly/auth/identity"
	"butterfly/auth/session"
	"butterfly/middleware/ratelimit"
)

const (
	wsGUID = "258EAFA5-E914-47FA-95CA-C5AB0DC85B11"

	wsOpContinuation byte = 0x0
	wsOpText         byte = 0x1
	wsOpBinary       byte = 0x2
	wsOpClose        byte = 0x8
	wsOpPing         byte = 0x9
	wsOpPong         byte = 0xA

	wsCloseNormal          uint16 = 1000
	wsCloseGoingAway       uint16 = 1001
	wsCloseProtocolError   uint16 = 1002
	wsClosePolicyViolation uint16 = 1008
	wsCloseMessageTooBig   uint16 = 1009
)

type wsClientCommand struct {
	Action string `json:"action"`
	Topic  string `json:"topic,omitempty"`
}

type wsServerMessage struct {
	Type      string          `json:"type"`
	ID        string          `json:"id,omitempty"`
	Topic     string          `json:"topic,omitempty"`
	Event     string          `json:"event,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp *time.Time      `json:"timestamp,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// WSHandler returns an auth-aware RFC 6455 WebSocket http.Handler with strict
// Cross-Site WebSocket Hijacking (CSWSH) Origin validation, per-topic RBAC
// authorization, frame size limits, and per-connection inbound message rate limiting.
func (h *Hub) WSHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			api.WriteProblem(w, r, api.MethodNotAllowed("WebSocket upgrade requires GET"))
			return
		}

		// 1. Validate WebSocket upgrade handshake headers.
		wsKey, prob := validateWSHandshake(r)
		if prob != nil {
			api.WriteProblem(w, r, prob)
			return
		}

		// 2. Enforce strict Origin validation (CSWSH defense) BEFORE authentication or hijack.
		if prob := h.validateWSOrigin(r); prob != nil {
			api.WriteProblem(w, r, prob)
			return
		}

		// 3. Enforce authentication & topic authorization BEFORE hijack.
		actor, topics, prob := h.authorizeConnect(r)
		if prob != nil {
			api.WriteProblem(w, r, prob)
			return
		}

		// 4. Register subscriber (enforcing per-user connection limits).
		sub, err := h.Subscribe(actor.ID, topics)
		if err != nil {
			api.WriteProblem(w, r, mapSubscribeError(err))
			return
		}

		// 5. Hijack underlying TCP connection via ResponseController (works through Unwrap middleware).
		rc := http.NewResponseController(w)
		conn, rw, err := rc.Hijack()
		if err != nil {
			sub.Close()
			api.WriteProblem(w, r, api.InternalServerError())
			return
		}

		// Clear any residual server deadlines on the hijacked socket.
		_ = conn.SetDeadline(time.Time{})

		accept := computeWSAccept(wsKey)
		handshakeResp := fmt.Sprintf(
			"HTTP/1.1 101 Switching Protocols\r\n"+
				"Upgrade: websocket\r\n"+
				"Connection: Upgrade\r\n"+
				"Sec-WebSocket-Accept: %s\r\n\r\n",
			accept,
		)
		if _, err := rw.WriteString(handshakeResp); err != nil {
			sub.Close()
			_ = conn.Close()
			return
		}
		if err := rw.Flush(); err != nil {
			sub.Close()
			_ = conn.Close()
			return
		}

		h.serveWSConn(r.Context(), conn, rw, actor, sub)
	})
}

func (h *Hub) serveWSConn(ctx context.Context, conn net.Conn, rw *bufio.ReadWriter, actor *identity.Identity, sub *Subscription) {
	defer func() {
		sub.Close()
		_ = conn.Close()
	}()

	var writeMu sync.Mutex
	writeFrame := func(opcode byte, payload []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if err := writeWSFrame(rw.Writer, opcode, payload); err != nil {
			return err
		}
		return rw.Flush()
	}
	writeJSON := func(msg wsServerMessage) error {
		b, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		return writeFrame(wsOpText, b)
	}
	writeClose := func(code uint16, reason string) {
		payload := make([]byte, 2+len(reason))
		binary.BigEndian.PutUint16(payload[:2], code)
		copy(payload[2:], reason)
		_ = writeFrame(wsOpClose, payload)
	}

	// Per-connection token bucket preventing WebSocket message-flooding DoS.
	inLimiter := ratelimit.NewMemoryStore(ratelimit.MemoryConfig{CleanupInterval: 0})
	defer func() { _ = inLimiter.Close() }()

	doneCh := make(chan struct{})
	var closeDone sync.Once
	signalDone := func() { closeDone.Do(func() { close(doneCh) }) }

	// Outbound writer goroutine: pushes Hub events and periodic Ping heartbeats.
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(h.cfg.HeartbeatInterval)
		defer ticker.Stop()

		for {
			select {
			case <-doneCh:
				return
			case <-sub.Done():
				writeClose(wsCloseGoingAway, "server shutting down")
				_ = conn.Close()
				return
			case ev := <-sub.Events():
				ts := ev.Timestamp
				if err := writeJSON(wsServerMessage{
					Type:      "event",
					ID:        ev.ID,
					Topic:     ev.Topic,
					Event:     ev.Event,
					Data:      ev.Data,
					Timestamp: &ts,
				}); err != nil {
					signalDone()
					_ = conn.Close()
					return
				}
			case <-ticker.C:
				if err := writeFrame(wsOpPing, []byte("hb")); err != nil {
					signalDone()
					_ = conn.Close()
					return
				}
			}
		}
	})

	// Inbound reader loop: enforces RFC 6455 masking, MaxWSMessageBytes, and rate limits.
	readTimeout := max(h.cfg.HeartbeatInterval*2+10*time.Second, 30*time.Second)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
		opcode, payload, err := readWSMessage(rw.Reader, h.cfg.MaxWSMessageBytes)
		if err != nil {
			if errors.Is(err, errWSMessageTooBig) {
				writeClose(wsCloseMessageTooBig, "message too large")
			} else if errors.Is(err, errWSProtocolError) {
				writeClose(wsCloseProtocolError, "protocol error")
			}
			break
		}

		switch opcode {
		case wsOpClose:
			writeClose(wsCloseNormal, "")
			signalDone()
			wg.Wait()
			return
		case wsOpPing:
			if err := writeFrame(wsOpPong, payload); err != nil {
				signalDone()
				wg.Wait()
				return
			}
		case wsOpPong:
			// Keepalive acknowledged.
		case wsOpText:
			dec, rlErr := inLimiter.Allow(ctx, "ws", h.cfg.WSInboundRatePerSec, h.cfg.WSInboundBurst)
			if rlErr != nil || !dec.Allowed {
				writeClose(wsClosePolicyViolation, "message rate limit exceeded")
				signalDone()
				wg.Wait()
				return
			}
			if err := h.handleWSCommand(ctx, actor, sub, payload, writeJSON); err != nil {
				signalDone()
				wg.Wait()
				return
			}
		case wsOpBinary:
			_ = writeJSON(wsServerMessage{Type: "error", Error: "binary frames are not supported; send JSON text commands"})
		}
	}

	signalDone()
	wg.Wait()
}

func (h *Hub) handleWSCommand(
	ctx context.Context,
	actor *identity.Identity,
	sub *Subscription,
	payload []byte,
	writeJSON func(wsServerMessage) error,
) error {
	var cmd wsClientCommand
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cmd); err != nil {
		return writeJSON(wsServerMessage{Type: "error", Error: "invalid command payload"})
	}

	switch strings.ToLower(strings.TrimSpace(cmd.Action)) {
	case "ping":
		return writeJSON(wsServerMessage{Type: "pong"})
	case "subscribe":
		topic := strings.TrimSpace(cmd.Topic)
		if err := ValidateTopic(topic); err != nil {
			return writeJSON(wsServerMessage{Type: "error", Topic: topic, Error: "invalid topic name"})
		}
		if !h.AuthorizeTopic(ctx, actor, topic) {
			return writeJSON(wsServerMessage{Type: "error", Topic: topic, Error: "topic subscription denied"})
		}
		if err := sub.AddTopic(topic); err != nil {
			return writeJSON(wsServerMessage{Type: "error", Topic: topic, Error: "unable to subscribe to topic"})
		}
		return writeJSON(wsServerMessage{Type: "subscribed", Topic: topic})
	case "unsubscribe":
		topic := strings.TrimSpace(cmd.Topic)
		sub.RemoveTopic(topic)
		return writeJSON(wsServerMessage{Type: "unsubscribed", Topic: topic})
	default:
		return writeJSON(wsServerMessage{Type: "error", Error: "unsupported action"})
	}
}

func validateWSHandshake(r *http.Request) (string, *api.Problem) {
	if !headerContainsToken(r.Header.Get("Connection"), "upgrade") ||
		!strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return "", api.BadRequest("missing WebSocket Upgrade headers")
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		return "", api.NewProblem(http.StatusUpgradeRequired, "Sec-WebSocket-Version must be 13")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 16 {
		return "", api.BadRequest("invalid Sec-WebSocket-Key header")
	}
	return key, nil
}

func (h *Hub) validateWSOrigin(r *http.Request) *api.Problem {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if strings.EqualFold(origin, "null") {
		return api.Forbidden("WebSocket Origin 'null' is not allowed").
			WithType("https://butterfly.dev/problems/cswsh-origin-rejected")
	}

	allowed := h.AllowedOrigins()
	meta, _ := session.RequestMetaFromContext(r.Context())
	usedCookie := meta != nil && meta.UsedCookie

	if origin == "" {
		// Cookie-authenticated browser requests MUST send an Origin header to prevent CSWSH.
		if usedCookie {
			return api.Forbidden("Origin header is required for cookie-authenticated WebSocket connections").
				WithType("https://butterfly.dev/problems/cswsh-origin-rejected")
		}
		// Non-browser native clients (e.g. Flutter) authenticating with Bearer token may omit Origin.
		return nil
	}

	parsedOrigin, err := url.Parse(origin)
	if err != nil || parsedOrigin.Host == "" || (parsedOrigin.Scheme != "http" && parsedOrigin.Scheme != "https") {
		return api.Forbidden("malformed WebSocket Origin header").
			WithType("https://butterfly.dev/problems/cswsh-origin-rejected")
	}

	if len(allowed) > 0 {
		// Never permit wildcard "*" for authenticated WebSocket connections.
		for _, a := range allowed {
			if strings.EqualFold(strings.TrimSpace(a), origin) && a != "*" {
				return nil
			}
		}
		return api.Forbidden("WebSocket Origin is not in allowed_origins").
			WithType("https://butterfly.dev/problems/cswsh-origin-rejected")
	}

	// Default strict same-origin policy when AllowedOrigins is empty.
	if !strings.EqualFold(parsedOrigin.Host, r.Host) {
		return api.Forbidden("cross-origin WebSocket connection rejected").
			WithType("https://butterfly.dev/problems/cswsh-origin-rejected")
	}
	return nil
}

func computeWSAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func headerContainsToken(header, token string) bool {
	for part := range strings.SplitSeq(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

var (
	errWSProtocolError = errors.New("websocket protocol error")
	errWSMessageTooBig = errors.New("websocket message too big")
)

func readWSMessage(r *bufio.Reader, maxBytes int64) (byte, []byte, error) {
	var (
		msgOpcode byte
		buf       []byte
	)

	for {
		fin, opcode, payload, err := readWSFrame(r, maxBytes-int64(len(buf)))
		if err != nil {
			return 0, nil, err
		}

		// Control frames (0x8..0xF) must not be fragmented and have payload <= 125.
		if opcode >= 0x8 {
			if !fin || len(payload) > 125 {
				return 0, nil, errWSProtocolError
			}
			return opcode, payload, nil
		}

		if msgOpcode == 0 {
			if opcode == wsOpContinuation {
				return 0, nil, errWSProtocolError
			}
			msgOpcode = opcode
		} else if opcode != wsOpContinuation {
			return 0, nil, errWSProtocolError
		}

		buf = append(buf, payload...)
		if int64(len(buf)) > maxBytes {
			return 0, nil, errWSMessageTooBig
		}
		if fin {
			return msgOpcode, buf, nil
		}
	}
}

func readWSFrame(r *bufio.Reader, remainingBudget int64) (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return false, 0, nil, err
	}

	// RFC 6455 §5.2: RSV1-3 MUST be 0 when no extensions are negotiated.
	if hdr[0]&0x70 != 0 {
		return false, 0, nil, errWSProtocolError
	}
	fin = hdr[0]&0x80 != 0
	opcode = hdr[0] & 0x0F

	// RFC 6455 §5.1: All frames sent from client to server MUST be masked.
	masked := hdr[1]&0x80 != 0
	if !masked {
		return false, 0, nil, errWSProtocolError
	}

	length := uint64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(r, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
		if length&(1<<63) != 0 {
			return false, 0, nil, errWSProtocolError
		}
	}

	if remainingBudget < 0 || length > uint64(remainingBudget) {
		return false, 0, nil, errWSMessageTooBig
	}

	var maskKey [4]byte
	if _, err = io.ReadFull(r, maskKey[:]); err != nil {
		return false, 0, nil, err
	}

	payload = make([]byte, int(length))
	if length > 0 {
		if _, err = io.ReadFull(r, payload); err != nil {
			return false, 0, nil, err
		}
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return fin, opcode, payload, nil
}

func writeWSFrame(w *bufio.Writer, opcode byte, payload []byte) error {
	// Server-to-client frames are unmasked with FIN=1.
	if err := w.WriteByte(0x80 | (opcode & 0x0F)); err != nil {
		return err
	}
	n := len(payload)
	switch {
	case n < 126:
		if err := w.WriteByte(byte(n)); err != nil {
			return err
		}
	case n <= 65535:
		if err := w.WriteByte(126); err != nil {
			return err
		}
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		if _, err := w.Write(ext[:]); err != nil {
			return err
		}
	default:
		if err := w.WriteByte(127); err != nil {
			return err
		}
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		if _, err := w.Write(ext[:]); err != nil {
			return err
		}
	}
	if n > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// containsWildcardOrigin reports whether origins contains "*".
func containsWildcardOrigin(origins []string) bool {
	return slices.Contains(origins, "*")
}
