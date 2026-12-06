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

package testkit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"butterfly/api"
)

// APIClient dispatches in-process HTTP requests against an http.Handler (such
// as *api.Router) via httptest.ResponseRecorder with zero socket overhead.
// Builder methods (WithHeader, WithBearerToken, WithCookie, WithContext) return
// cloned clients so concurrent subtests never share mutable request state.
type APIClient struct {
	handler http.Handler
	ctx     context.Context
	headers http.Header
	cookies []*http.Cookie
}

// NewAPIClient creates an APIClient targeting handler.
func NewAPIClient(handler http.Handler) *APIClient {
	return &APIClient{
		handler: handler,
		headers: make(http.Header),
	}
}

func (c *APIClient) clone() *APIClient {
	return &APIClient{
		handler: c.handler,
		ctx:     c.ctx,
		headers: c.headers.Clone(),
		cookies: slices.Clone(c.cookies),
	}
}

// WithContext returns a copy of c that attaches ctx to every outgoing request
// (useful with TestApp.BeginRollbackTx so HTTP handlers run inside a test tx).
func (c *APIClient) WithContext(ctx context.Context) *APIClient {
	cp := c.clone()
	cp.ctx = ctx
	return cp
}

// WithHeader returns a copy of c with header key set to value.
func (c *APIClient) WithHeader(key, value string) *APIClient {
	cp := c.clone()
	cp.headers.Set(key, value)
	return cp
}

// WithBearerToken returns a copy of c sending an Authorization: Bearer header.
func (c *APIClient) WithBearerToken(token string) *APIClient {
	return c.WithHeader("Authorization", "Bearer "+token)
}

// WithCookie returns a copy of c attaching cookie to every request.
func (c *APIClient) WithCookie(cookie *http.Cookie) *APIClient {
	cp := c.clone()
	if cookie != nil {
		cp.cookies = append(cp.cookies, cookie)
	}
	return cp
}

// Do executes an HTTP request against the handler. When body is non-nil:
//   - io.Reader is streamed directly
//   - []byte or string is sent as raw bytes
//   - any other value is JSON-marshaled with Content-Type: application/json
func (c *APIClient) Do(t testing.TB, method, target string, body any) *Response {
	t.Helper()

	var (
		reader       io.Reader
		isJSONObject bool
	)

	switch v := body.(type) {
	case nil:
	case io.Reader:
		reader = v
	case []byte:
		reader = bytes.NewReader(v)
	case string:
		reader = strings.NewReader(v)
	default:
		encoded, err := json.Marshal(v)
		require.NoError(t, err, "testkit: marshaling request body")
		reader = bytes.NewReader(encoded)
		isJSONObject = true
	}

	req := httptest.NewRequest(method, target, reader)
	if c.ctx != nil {
		req = req.WithContext(c.ctx)
	} else {
		req = req.WithContext(t.Context())
	}

	for k, vals := range c.headers {
		for _, val := range vals {
			req.Header.Add(k, val)
		}
	}
	if isJSONObject && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}

	rec := httptest.NewRecorder()
	c.handler.ServeHTTP(rec, req)
	res := rec.Result()
	defer func() { _ = res.Body.Close() }()

	respBody, err := io.ReadAll(res.Body)
	require.NoError(t, err, "testkit: reading response body")

	return &Response{
		StatusCode: res.StatusCode,
		Header:     res.Header.Clone(),
		Body:       respBody,
		cookies:    res.Cookies(),
	}
}

// Get sends an HTTP GET request to target.
func (c *APIClient) Get(t testing.TB, target string) *Response {
	t.Helper()
	return c.Do(t, http.MethodGet, target, nil)
}

// Post sends an HTTP POST request with optional body to target.
func (c *APIClient) Post(t testing.TB, target string, body any) *Response {
	t.Helper()
	return c.Do(t, http.MethodPost, target, body)
}

// Put sends an HTTP PUT request with optional body to target.
func (c *APIClient) Put(t testing.TB, target string, body any) *Response {
	t.Helper()
	return c.Do(t, http.MethodPut, target, body)
}

// Patch sends an HTTP PATCH request with optional body to target.
func (c *APIClient) Patch(t testing.TB, target string, body any) *Response {
	t.Helper()
	return c.Do(t, http.MethodPatch, target, body)
}

// Delete sends an HTTP DELETE request to target.
func (c *APIClient) Delete(t testing.TB, target string) *Response {
	t.Helper()
	return c.Do(t, http.MethodDelete, target, nil)
}

// Response wraps the captured HTTP response from APIClient.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	cookies    []*http.Cookie
}

// Cookies returns cookies set by the server via Set-Cookie headers.
func (r *Response) Cookies() []*http.Cookie {
	return slices.Clone(r.cookies)
}

// String returns the raw response body as a string.
func (r *Response) String() string {
	return string(r.Body)
}

// RequireStatus asserts that the response has HTTP status expected and returns r.
func (r *Response) RequireStatus(t testing.TB, expected int) *Response {
	t.Helper()
	require.Equal(t, expected, r.StatusCode, "unexpected status %d (body: %s)", r.StatusCode, string(r.Body))
	return r
}

// Problem asserts that the response carries an RFC 9457 application/problem+json
// Content-Type and decodes it into api.Problem.
func (r *Response) Problem(t testing.TB) api.Problem {
	t.Helper()
	require.Contains(t, r.Header.Get("Content-Type"), "application/problem+json", "expected RFC 9457 problem+json response")
	var p api.Problem
	require.NoError(t, json.Unmarshal(r.Body, &p), "decoding RFC 9457 problem body: %s", string(r.Body))
	return p
}

// Decode unmarshals resp.Body as JSON into T.
func Decode[T any](t testing.TB, resp *Response) T {
	t.Helper()
	var out T
	require.NoError(t, json.Unmarshal(resp.Body, &out), "decoding JSON response (status=%d, body=%s)", resp.StatusCode, string(resp.Body))
	return out
}

// Get sends a GET request and decodes the JSON response into Resp.
func Get[Resp any](t testing.TB, client *APIClient, target string) (Resp, *Response) {
	t.Helper()
	resp := client.Get(t, target)
	return Decode[Resp](t, resp), resp
}

// Post sends a POST request with body and decodes the JSON response into Resp.
func Post[Resp any](t testing.TB, client *APIClient, target string, body any) (Resp, *Response) {
	t.Helper()
	resp := client.Post(t, target, body)
	return Decode[Resp](t, resp), resp
}

// Put sends a PUT request with body and decodes the JSON response into Resp.
func Put[Resp any](t testing.TB, client *APIClient, target string, body any) (Resp, *Response) {
	t.Helper()
	resp := client.Put(t, target, body)
	return Decode[Resp](t, resp), resp
}

// Patch sends a PATCH request with body and decodes the JSON response into Resp.
func Patch[Resp any](t testing.TB, client *APIClient, target string, body any) (Resp, *Response) {
	t.Helper()
	resp := client.Patch(t, target, body)
	return Decode[Resp](t, resp), resp
}

// Delete sends a DELETE request and decodes the JSON response into Resp.
func Delete[Resp any](t testing.TB, client *APIClient, target string) (Resp, *Response) {
	t.Helper()
	resp := client.Delete(t, target)
	return Decode[Resp](t, resp), resp
}
