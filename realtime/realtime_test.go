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

package realtime_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/app"
	"butterfly/auth"
	"butterfly/auth/flow"
	"butterfly/auth/identity"
	"butterfly/config"
	"butterfly/realtime"
	"butterfly/testkit"
)

func setupRealtimeServer(t *testing.T, rtOpts ...realtime.AppOption) (*testkit.TestApp, *httptest.Server, *realtime.Hub, string, string) {
	t.Helper()

	opts := append([]realtime.AppOption{
		realtime.WithTopicAuthorizer(func(_ context.Context, _ *identity.Identity, topic string) bool {
			return strings.HasPrefix(topic, "room:public-") || topic == "room:team1"
		}),
	}, rtOpts...)

	ta := testkit.NewTestApp(t,
		testkit.WithConfig(func(c *config.Config) {
			c.Security.AllowedOrigins = []string{"https://app.example.com"}
			c.Security.AllowCredentials = true
		}),
		testkit.WithApps(
			auth.NewApp(auth.WithRateLimitDisabled()),
			realtime.NewApp(opts...),
		),
	)

	// Register a real user and obtain an API Bearer session token.
	regResp, httpResp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/register", map[string]any{
		"email":    "alice@example.com",
		"password": "CorrectHorseBattery99!",
	})
	httpResp.RequireStatus(t, http.StatusCreated)

	srv := httptest.NewServer(ta.Router())
	t.Cleanup(srv.Close)

	hub := app.MustResolve[*realtime.Hub](ta.Engine())
	return ta, srv, hub, regResp.Identity.ID, regResp.SessionToken
}

func TestSSE_AuthenticatedDeliveryReplayAndCleanupOnDisconnect(t *testing.T) {
	t.Parallel()

	_, srv, hub, userID, token := setupRealtimeServer(t)

	// 1. Unauthenticated request rejected with 401 RFC 9457 Problem.
	unauthResp, err := http.Get(srv.URL + "/realtime/events")
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, unauthResp.StatusCode)
	assert.Contains(t, unauthResp.Header.Get("Content-Type"), "application/problem+json")
	_ = unauthResp.Body.Close()

	// 2. Unauthorized channel topic rejected with 403.
	req403, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/realtime/events?topic=room:secret", nil)
	require.NoError(t, err)
	req403.Header.Set("Authorization", "Bearer "+token)
	resp403, err := http.DefaultClient.Do(req403)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, resp403.StatusCode)
	_ = resp403.Body.Close()

	// 3. Authenticated SSE connection (even with Accept-Encoding: gzip — Compress must bypass SSE!).
	streamCtx, cancelStream := context.WithCancel(t.Context())
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, srv.URL+"/realtime/events?topic=room:team1", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Content-Type"), "text/event-stream")
	assert.Empty(t, resp.Header.Get("Content-Encoding"), "SSE must bypass gzip compression")

	reader := bufio.NewReader(resp.Body)

	// Wait for initial retry & connected comment.
	line1, err := reader.ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, "retry: 3000\n", line1)
	line2, err := reader.ReadString('\n')
	require.NoError(t, err)
	assert.Equal(t, ": connected\n", line2)
	_, err = reader.ReadString('\n') // blank line
	require.NoError(t, err)

	assert.Equal(t, 1, hub.SubscriberCount())
	assert.Equal(t, 1, hub.TopicSubscriberCount(realtime.UserTopic(userID)))
	assert.Equal(t, 1, hub.TopicSubscriberCount("room:team1"))

	// Publish to private user topic and shared authorized channel topic.
	ev1, delivered1, err := hub.PublishToUser(t.Context(), userID, "note.created", map[string]string{"id": "n-1"})
	require.NoError(t, err)
	assert.Equal(t, 1, delivered1)

	ev2, delivered2, err := hub.Publish(t.Context(), "room:team1", "chat.message", map[string]string{"text": "hello team"})
	require.NoError(t, err)
	assert.Equal(t, 1, delivered2)

	got1 := readSSEFrame(t, reader)
	assert.Equal(t, ev1.ID, got1["id"])
	assert.Equal(t, "note.created", got1["event"])
	assert.Contains(t, got1["data"], `"id":"n-1"`)

	got2 := readSSEFrame(t, reader)
	assert.Equal(t, ev2.ID, got2["id"])
	assert.Equal(t, "chat.message", got2["event"])
	assert.Contains(t, got2["data"], `"text":"hello team"`)

	// Disconnect client and verify Hub cleans up immediately.
	cancelStream()
	_ = resp.Body.Close()

	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == 0 && hub.TopicSubscriberCount("room:team1") == 0
	}, 2*time.Second, 10*time.Millisecond, "SSE subscriber must be cleaned up on disconnect")

	// 4. Publish an event while disconnected, then reconnect with Last-Event-ID and verify replay!
	ev3, _, err := hub.PublishToUser(t.Context(), userID, "note.updated", map[string]string{"id": "n-1", "v": "2"})
	require.NoError(t, err)

	replayCtx, cancelReplay := context.WithCancel(t.Context())
	defer cancelReplay()
	replayReq, err := http.NewRequestWithContext(replayCtx, http.MethodGet, srv.URL+"/realtime/events", nil)
	require.NoError(t, err)
	replayReq.Header.Set("Authorization", "Bearer "+token)
	replayReq.Header.Set("Last-Event-ID", ev1.ID)

	replayResp, err := http.DefaultClient.Do(replayReq)
	require.NoError(t, err)
	defer func() { _ = replayResp.Body.Close() }()
	require.Equal(t, http.StatusOK, replayResp.StatusCode)

	rReader := bufio.NewReader(replayResp.Body)
	for range 3 {
		_, _ = rReader.ReadString('\n') // skip retry + connected + blank
	}
	replayed := readSSEFrame(t, rReader)
	assert.Equal(t, ev3.ID, replayed["id"])
	assert.Equal(t, "note.updated", replayed["event"])
	assert.Contains(t, replayed["data"], `"v":"2"`)
}

func TestWebSocket_CSWSHAuthPubSubAndDoSDefenses(t *testing.T) {
	t.Parallel()

	_, srv, hub, userID, token := setupRealtimeServer(t, realtime.WithHubConfig(realtime.HubConfig{
		AllowedOrigins:      []string{"https://app.example.com"},
		MaxWSMessageBytes:   512,
		WSInboundRatePerSec: 2,
		WSInboundBurst:      3,
		HeartbeatInterval:   10 * time.Second,
	}))

	// 1. Unauthenticated WebSocket upgrade rejected with 401.
	status, _ := rawWSHandshake(t, srv.URL+"/realtime/ws", map[string]string{
		"Origin": "https://app.example.com",
	})
	assert.Equal(t, http.StatusUnauthorized, status)

	// 2. CSWSH Origin defense: evil origin, null origin, subdomain spoof all rejected with 403.
	for _, badOrigin := range []string{
		"https://evil.com",
		"null",
		"https://app.example.com.evil.com",
	} {
		status, _ := rawWSHandshake(t, srv.URL+"/realtime/ws", map[string]string{
			"Origin":        badOrigin,
			"Authorization": "Bearer " + token,
		})
		assert.Equal(t, http.StatusForbidden, status, "origin %q must be rejected", badOrigin)
	}

	// 3. Authenticated upgrade with allowed Origin succeeds (101 Switching Protocols).
	conn, br, bw := dialTestWS(t, srv.URL+"/realtime/ws", map[string]string{
		"Origin":        "https://app.example.com",
		"Authorization": "Bearer " + token,
	})
	defer func() { _ = conn.Close() }()

	// Server pushes event on user topic -> client receives JSON frame.
	_, delivered, err := hub.PublishToUser(t.Context(), userID, "welcome", map[string]string{"msg": "hi ws"})
	require.NoError(t, err)
	assert.Equal(t, 1, delivered)

	op, payload := readServerWSFrame(t, br)
	assert.Equal(t, byte(0x1), op)
	var msg map[string]any
	require.NoError(t, json.Unmarshal(payload, &msg))
	assert.Equal(t, "event", msg["type"])
	assert.Equal(t, "welcome", msg["event"])

	// Dynamic subscribe to authorized topic succeeds and receives events.
	writeMaskedClientFrame(t, bw, 0x1, []byte(`{"action":"subscribe","topic":"room:team1"}`))
	op, payload = readServerWSFrame(t, br)
	assert.Equal(t, byte(0x1), op)
	assert.Contains(t, string(payload), `"type":"subscribed"`)

	_, delivered, err = hub.Publish(t.Context(), "room:team1", "ping.room", map[string]int{"n": 7})
	require.NoError(t, err)
	assert.Equal(t, 1, delivered)
	_, payload = readServerWSFrame(t, br)
	assert.Contains(t, string(payload), `"event":"ping.room"`)

	// Dynamic subscribe to unauthorized topic is rejected with error frame.
	writeMaskedClientFrame(t, bw, 0x1, []byte(`{"action":"subscribe","topic":"room:forbidden"}`))
	_, payload = readServerWSFrame(t, br)
	assert.Contains(t, string(payload), `"topic subscription denied"`)

	// Graceful close cleans up subscriber.
	closePayload := make([]byte, 2)
	binary.BigEndian.PutUint16(closePayload, 1000)
	writeMaskedClientFrame(t, bw, 0x8, closePayload)
	_ = conn.Close()

	require.Eventually(t, func() bool {
		return hub.SubscriberCount() == 0
	}, 2*time.Second, 10*time.Millisecond)

	// 4. Oversized frame DoS defense -> server responds with Close 1009 (Message Too Big).
	connBig, brBig, bwBig := dialTestWS(t, srv.URL+"/realtime/ws", map[string]string{
		"Origin":        "https://app.example.com",
		"Authorization": "Bearer " + token,
	})
	defer func() { _ = connBig.Close() }()
	oversized := `{"action":"ping","pad":"` + strings.Repeat("A", 600) + `"}`
	writeMaskedClientFrame(t, bwBig, 0x1, []byte(oversized))
	closeOp, closeBody := readServerWSFrame(t, brBig)
	assert.Equal(t, byte(0x8), closeOp)
	require.GreaterOrEqual(t, len(closeBody), 2)
	assert.Equal(t, uint16(1009), binary.BigEndian.Uint16(closeBody[:2]))

	// 5. Message flooding DoS defense -> burst=3, 4th message triggers Close 1008 (Policy Violation).
	connFlood, brFlood, bwFlood := dialTestWS(t, srv.URL+"/realtime/ws", map[string]string{
		"Origin":        "https://app.example.com",
		"Authorization": "Bearer " + token,
	})
	defer func() { _ = connFlood.Close() }()
	for range 4 {
		writeMaskedClientFrame(t, bwFlood, 0x1, []byte(`{"action":"ping"}`))
	}
	var gotPolicyClose bool
	for range 5 {
		op, body := readServerWSFrame(t, brFlood)
		if op == 0x8 && len(body) >= 2 && binary.BigEndian.Uint16(body[:2]) == 1008 {
			gotPolicyClose = true
			break
		}
	}
	assert.True(t, gotPolicyClose, "expected Close 1008 on WebSocket message flood")
}

func TestHub_ConcurrentPubSubRaceSafetyAndConnectionLimit(t *testing.T) {
	t.Parallel()

	hub := realtime.NewHub(realtime.HubConfig{
		MaxConnectionsPerUser: 2,
		SubscriberBuffer:      8,
	})
	defer func() { _ = hub.Close() }()

	s1, err := hub.Subscribe("u1", []string{"user:u1"})
	require.NoError(t, err)
	s2, err := hub.Subscribe("u1", []string{"user:u1"})
	require.NoError(t, err)
	_, err = hub.Subscribe("u1", []string{"user:u1"})
	require.ErrorIs(t, err, realtime.ErrTooManyConns)
	s1.Close()
	s2.Close()

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			sub, err := hub.Subscribe(fmt.Sprintf("user-%d", i), []string{"room:race"})
			if err != nil {
				return
			}
			defer sub.Close()
			for j := range 20 {
				_, _, _ = hub.Publish(t.Context(), "room:race", "tick", map[string]int{"i": i, "j": j})
			}
		})
	}
	wg.Wait()
	assert.Equal(t, 0, hub.SubscriberCount())
}

func readSSEFrame(t *testing.T, r *bufio.Reader) map[string]string {
	t.Helper()
	fields := make(map[string]string)
	for {
		line, err := r.ReadString('\n')
		require.NoError(t, err)
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(fields) > 0 {
				return fields
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			fields[k] = strings.TrimPrefix(v, " ")
		}
	}
}

func rawWSHandshake(t *testing.T, rawURL string, headers map[string]string) (int, http.Header) {
	t.Helper()
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = conn.Close() }()

	var keyRaw [16]byte
	_, _ = rand.Read(keyRaw[:])
	wsKey := base64.StdEncoding.EncodeToString(keyRaw[:])

	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n",
		u.RequestURI(), u.Host, wsKey)
	for k, v := range headers {
		fmt.Fprintf(&req, "%s: %s\r\n", k, v)
	}
	req.WriteString("\r\n")

	_, err = io.WriteString(conn, req.String())
	require.NoError(t, err)

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, resp.Header
}

func dialTestWS(t *testing.T, rawURL string, headers map[string]string) (net.Conn, *bufio.Reader, *bufio.Writer) {
	t.Helper()
	u, err := url.Parse(rawURL)
	require.NoError(t, err)
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	require.NoError(t, err)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var keyRaw [16]byte
	_, _ = rand.Read(keyRaw[:])
	wsKey := base64.StdEncoding.EncodeToString(keyRaw[:])

	bw := bufio.NewWriter(conn)
	br := bufio.NewReader(conn)

	fmt.Fprintf(bw, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n",
		u.RequestURI(), u.Host, wsKey)
	for k, v := range headers {
		fmt.Fprintf(bw, "%s: %s\r\n", k, v)
	}
	_, _ = bw.WriteString("\r\n")
	require.NoError(t, bw.Flush())

	statusLine, err := br.ReadString('\n')
	require.NoError(t, err)
	require.Contains(t, statusLine, "101 Switching Protocols")
	for {
		line, err := br.ReadString('\n')
		require.NoError(t, err)
		if line == "\r\n" {
			break
		}
	}
	return conn, br, bw
}

func writeMaskedClientFrame(t *testing.T, bw *bufio.Writer, opcode byte, payload []byte) {
	t.Helper()
	require.NoError(t, bw.WriteByte(0x80|opcode))
	n := len(payload)
	switch {
	case n < 126:
		require.NoError(t, bw.WriteByte(0x80|byte(n)))
	case n <= 65535:
		require.NoError(t, bw.WriteByte(0x80|126))
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		_, err := bw.Write(ext[:])
		require.NoError(t, err)
	default:
		require.NoError(t, bw.WriteByte(0x80|127))
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		_, err := bw.Write(ext[:])
		require.NoError(t, err)
	}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	_, err := bw.Write(mask[:])
	require.NoError(t, err)
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	_, err = bw.Write(masked)
	require.NoError(t, err)
	require.NoError(t, bw.Flush())
}

func readServerWSFrame(t *testing.T, br *bufio.Reader) (byte, []byte) {
	t.Helper()
	var hdr [2]byte
	_, err := io.ReadFull(br, hdr[:])
	require.NoError(t, err)
	opcode := hdr[0] & 0x0F
	length := uint64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		_, err := io.ReadFull(br, ext[:])
		require.NoError(t, err)
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		_, err := io.ReadFull(br, ext[:])
		require.NoError(t, err)
		length = binary.BigEndian.Uint64(ext[:])
	}
	payload := make([]byte, int(length))
	_, err = io.ReadFull(br, payload)
	require.NoError(t, err)
	return opcode, payload
}
