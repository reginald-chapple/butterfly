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

// Package mail provides Butterfly's pluggable email delivery layer
// (ConsoleBackend, MemoryBackend, SMTPBackend), strict CRLF/header-injection
// defense, RFC 5322/MIME formatting, async dispatch via tasks/, and automatic
// wiring into auth/flow verification and password recovery flows.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"butterfly/tasks"
)

// SendTaskName is the registered background task name for async email delivery.
const SendTaskName = "mail.send"

// Sentinel errors returned by mail validation and backends.
var (
	ErrNoRecipients     = errors.New("mail: at least one recipient (to, cc, or bcc) is required")
	ErrMissingFrom      = errors.New("mail: sender address (from) is required")
	ErrInvalidAddress   = errors.New("mail: invalid email address")
	ErrHeaderInjection  = errors.New("mail: header or address contains illegal control characters")
	ErrInvalidHeader    = errors.New("mail: invalid or reserved header name")
	ErrEmptyBody        = errors.New("mail: text_body or html_body is required")
	ErrNoBackend        = errors.New("mail: backend must not be nil")
	ErrMissingSMTPHost  = errors.New("mail: smtp host is required")
	ErrInsecureSMTPAuth = errors.New("mail: refusing to send SMTP credentials over unencrypted connection")
)

var reservedHeaders = map[string]struct{}{
	"from":                      {},
	"to":                        {},
	"cc":                        {},
	"bcc":                       {},
	"reply-to":                  {},
	"subject":                   {},
	"date":                      {},
	"mime-version":              {},
	"content-type":              {},
	"content-transfer-encoding": {},
	"message-id":                {},
}

// Attachment represents a file attached to an outgoing email message.
type Attachment struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type,omitempty"`
	Content     []byte `json:"content"`
}

// Message represents a single outgoing email message.
type Message struct {
	From        string            `json:"from,omitempty"`
	To          []string          `json:"to"`
	CC          []string          `json:"cc,omitempty"`
	BCC         []string          `json:"bcc,omitempty"`
	ReplyTo     string            `json:"reply_to,omitempty"`
	Subject     string            `json:"subject"`
	TextBody    string            `json:"text_body,omitempty"`
	HTMLBody    string            `json:"html_body,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Attachments []Attachment      `json:"attachments,omitempty"`
}

// EnvelopeRecipients returns all deduplicated bare email addresses from To, CC,
// and BCC suitable for SMTP RCPT TO commands.
func (m Message) EnvelopeRecipients() ([]string, error) {
	all := make([]string, 0, len(m.To)+len(m.CC)+len(m.BCC))
	seen := make(map[string]struct{}, len(m.To)+len(m.CC)+len(m.BCC))
	for _, list := range [][]string{m.To, m.CC, m.BCC} {
		for _, raw := range list {
			addr, err := parseStrictAddress(raw)
			if err != nil {
				return nil, err
			}
			key := strings.ToLower(addr.Address)
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				all = append(all, addr.Address)
			}
		}
	}
	return all, nil
}

// Validate checks every address, header, subject, and attachment for RFC 5322
// validity and CRLF/NUL header-injection attacks.
func (m Message) Validate() error {
	if strings.TrimSpace(m.From) == "" {
		return ErrMissingFrom
	}
	if _, err := parseStrictAddress(m.From); err != nil {
		return fmt.Errorf("from: %w", err)
	}
	if len(m.To) == 0 && len(m.CC) == 0 && len(m.BCC) == 0 {
		return ErrNoRecipients
	}
	for _, field := range []struct {
		name  string
		addrs []string
	}{
		{"to", m.To},
		{"cc", m.CC},
		{"bcc", m.BCC},
	} {
		for _, raw := range field.addrs {
			if _, err := parseStrictAddress(raw); err != nil {
				return fmt.Errorf("%s: %w", field.name, err)
			}
		}
	}
	if strings.TrimSpace(m.ReplyTo) != "" {
		if _, err := parseStrictAddress(m.ReplyTo); err != nil {
			return fmt.Errorf("reply_to: %w", err)
		}
	}
	if hasControlChars(m.Subject) {
		return fmt.Errorf("subject: %w", ErrHeaderInjection)
	}
	if strings.TrimSpace(m.TextBody) == "" && strings.TrimSpace(m.HTMLBody) == "" {
		return ErrEmptyBody
	}
	for k, v := range m.Headers {
		if err := validateHeader(k, v); err != nil {
			return err
		}
	}
	for _, att := range m.Attachments {
		if strings.TrimSpace(att.Filename) == "" || hasControlChars(att.Filename) || strings.ContainsAny(att.Filename, `"/\`) {
			return fmt.Errorf("attachment filename %q: %w", att.Filename, ErrHeaderInjection)
		}
		if hasControlChars(att.ContentType) {
			return fmt.Errorf("attachment content_type: %w", ErrHeaderInjection)
		}
	}
	return nil
}

// BuildMIME validates m and renders a standards-compliant RFC 5322 / MIME byte
// stream. BCC recipients are intentionally omitted from all rendered headers.
func (m Message) BuildMIME(now time.Time) ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	fromAddr, err := parseStrictAddress(m.From)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	writeHeader := func(name, value string) {
		buf.WriteString(name)
		buf.WriteString(": ")
		buf.WriteString(value)
		buf.WriteString("\r\n")
	}

	writeHeader("From", fromAddr.String())
	if len(m.To) > 0 {
		formatted, err := formatAddressList(m.To)
		if err != nil {
			return nil, err
		}
		writeHeader("To", formatted)
	}
	if len(m.CC) > 0 {
		formatted, err := formatAddressList(m.CC)
		if err != nil {
			return nil, err
		}
		writeHeader("Cc", formatted)
	}
	if strings.TrimSpace(m.ReplyTo) != "" {
		rtAddr, err := parseStrictAddress(m.ReplyTo)
		if err != nil {
			return nil, err
		}
		writeHeader("Reply-To", rtAddr.String())
	}
	writeHeader("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	writeHeader("Date", now.UTC().Format(time.RFC1123Z))
	writeHeader("MIME-Version", "1.0")

	// Emit custom headers in deterministic alphabetical order.
	if len(m.Headers) > 0 {
		keys := make([]string, 0, len(m.Headers))
		for k := range m.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeHeader(k, m.Headers[k])
		}
	}

	hasText := strings.TrimSpace(m.TextBody) != ""
	hasHTML := strings.TrimSpace(m.HTMLBody) != ""
	hasAttachments := len(m.Attachments) > 0

	if !hasAttachments {
		if hasText && hasHTML {
			altBoundary := randomBoundary()
			writeHeader("Content-Type", fmt.Sprintf(`multipart/alternative; boundary="%s"`, altBoundary))
			buf.WriteString("\r\n")
			writeAlternativeParts(&buf, altBoundary, m.TextBody, m.HTMLBody)
		} else if hasHTML {
			writeHeader("Content-Type", `text/html; charset="UTF-8"`)
			writeHeader("Content-Transfer-Encoding", "base64")
			buf.WriteString("\r\n")
			writeBase64Body(&buf, []byte(m.HTMLBody))
		} else {
			writeHeader("Content-Type", `text/plain; charset="UTF-8"`)
			writeHeader("Content-Transfer-Encoding", "base64")
			buf.WriteString("\r\n")
			writeBase64Body(&buf, []byte(m.TextBody))
		}
		return buf.Bytes(), nil
	}

	mixedBoundary := randomBoundary()
	writeHeader("Content-Type", fmt.Sprintf(`multipart/mixed; boundary="%s"`, mixedBoundary))
	buf.WriteString("\r\n")

	fmt.Fprintf(&buf, "--%s\r\n", mixedBoundary)
	if hasText && hasHTML {
		altBoundary := randomBoundary()
		fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", altBoundary)
		writeAlternativeParts(&buf, altBoundary, m.TextBody, m.HTMLBody)
	} else if hasHTML {
		buf.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Body(&buf, []byte(m.HTMLBody))
	} else {
		buf.WriteString("Content-Type: text/plain; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Body(&buf, []byte(m.TextBody))
	}

	for _, att := range m.Attachments {
		ct := strings.TrimSpace(att.ContentType)
		if ct == "" {
			ct = "application/octet-stream"
		}
		fmt.Fprintf(&buf, "--%s\r\n", mixedBoundary)
		fmt.Fprintf(&buf, "Content-Type: %s; name=\"%s\"\r\n", ct, att.Filename)
		fmt.Fprintf(&buf, "Content-Disposition: attachment; filename=\"%s\"\r\n", att.Filename)
		buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Body(&buf, att.Content)
	}
	fmt.Fprintf(&buf, "--%s--\r\n", mixedBoundary)
	return buf.Bytes(), nil
}

// Backend delivers validated email messages.
type Backend interface {
	Send(ctx context.Context, msgs ...Message) error
}

// ConsoleBackend writes formatted emails to an io.Writer (default os.Stdout)
// for zero-config local development. Safe for concurrent use.
type ConsoleBackend struct {
	mu  sync.Mutex
	out io.Writer
}

// NewConsoleBackend constructs a ConsoleBackend writing to out (or os.Stdout if nil).
func NewConsoleBackend(out io.Writer) *ConsoleBackend {
	if out == nil {
		out = os.Stdout
	}
	return &ConsoleBackend{out: out}
}

// Send formats and writes each message to the configured writer.
func (b *ConsoleBackend) Send(ctx context.Context, msgs ...Message) error {
	for _, msg := range msgs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := msg.Validate(); err != nil {
			return err
		}
		b.mu.Lock()
		_, err := fmt.Fprintf(b.out,
			"----- BUTTERFLY MAIL -----\nFrom: %s\nTo: %s\nSubject: %s\n\n%s\n--------------------------\n",
			msg.From,
			strings.Join(msg.To, ", "),
			msg.Subject,
			firstNonEmpty(msg.TextBody, msg.HTMLBody),
		)
		b.mu.Unlock()
		if err != nil {
			return fmt.Errorf("writing console email: %w", err)
		}
	}
	return nil
}

// MemoryBackend captures sent emails in memory so tests can assert exact
// recipients, subjects, headers, and verification/recovery tokens.
// Safe for concurrent use.
type MemoryBackend struct {
	mu       sync.Mutex
	messages []Message
}

// NewMemoryBackend creates an empty in-memory email backend for testing.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{}
}

// Send validates and appends msgs to the in-memory outbox.
func (b *MemoryBackend) Send(ctx context.Context, msgs ...Message) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cloned := make([]Message, len(msgs))
	for i, msg := range msgs {
		if err := msg.Validate(); err != nil {
			return err
		}
		cloned[i] = cloneMessage(msg)
	}

	b.mu.Lock()
	b.messages = append(b.messages, cloned...)
	b.mu.Unlock()
	return nil
}

// Messages returns a defensive copy of all captured messages.
func (b *MemoryBackend) Messages() []Message {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Message, len(b.messages))
	for i, m := range b.messages {
		out[i] = cloneMessage(m)
	}
	return out
}

// Len returns the number of captured messages.
func (b *MemoryBackend) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.messages)
}

// Last returns the most recently sent message.
func (b *MemoryBackend) Last() (Message, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.messages) == 0 {
		return Message{}, false
	}
	return cloneMessage(b.messages[len(b.messages)-1]), true
}

// LastTo returns the most recent message addressed to email (matching To, CC, or BCC).
func (b *MemoryBackend) LastTo(email string) (Message, bool) {
	target := strings.ToLower(strings.TrimSpace(email))
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.messages) - 1; i >= 0; i-- {
		m := b.messages[i]
		for _, list := range [][]string{m.To, m.CC, m.BCC} {
			for _, raw := range list {
				if addr, err := mail.ParseAddress(raw); err == nil && strings.EqualFold(addr.Address, target) {
					return cloneMessage(m), true
				}
				if strings.EqualFold(strings.TrimSpace(raw), target) {
					return cloneMessage(m), true
				}
			}
		}
	}
	return Message{}, false
}

// Reset clears all captured messages.
func (b *MemoryBackend) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.messages = nil
}

// Mailer provides high-level synchronous and async (via tasks/) email sending
// with a default From address.
type Mailer struct {
	mu          sync.RWMutex
	backend     Backend
	defaultFrom string
	taskMgr     *tasks.Manager
	taskQueue   string
}

// MailerOption configures a Mailer.
type MailerOption func(*Mailer)

// WithDefaultFrom sets the fallback From address when Message.From is empty.
func WithDefaultFrom(from string) MailerOption {
	return func(m *Mailer) { m.defaultFrom = strings.TrimSpace(from) }
}

// WithTaskManager wires a *tasks.Manager so SendAsync enqueues emails through
// Butterfly's transactional outbox.
func WithTaskManager(mgr *tasks.Manager) MailerOption {
	return func(m *Mailer) { m.taskMgr = mgr }
}

// WithTaskQueue overrides the queue name used for async email tasks (default "default").
func WithTaskQueue(queue string) MailerOption {
	return func(m *Mailer) { m.taskQueue = strings.TrimSpace(queue) }
}

// NewMailer constructs a Mailer backed by backend.
func NewMailer(backend Backend, opts ...MailerOption) (*Mailer, error) {
	if backend == nil {
		return nil, ErrNoBackend
	}
	m := &Mailer{
		backend:   backend,
		taskQueue: tasks.DefaultQueue,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	if m.taskQueue == "" {
		m.taskQueue = tasks.DefaultQueue
	}
	return m, nil
}

// Backend returns the underlying mail Backend.
func (m *Mailer) Backend() Backend { return m.backend }

// SetTaskManager attaches a *tasks.Manager to m after construction (used by mail.App).
func (m *Mailer) SetTaskManager(mgr *tasks.Manager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.taskMgr = mgr
}

// SendTaskDefinition returns the typed tasks.Definition[Message] ("mail.send")
// that delivers enqueued emails via m.Send.
func (m *Mailer) SendTaskDefinition() tasks.Definition[Message] {
	return tasks.Define(SendTaskName, func(ctx context.Context, msg Message) error {
		return m.Send(ctx, msg)
	}, tasks.WithDefaultQueue(m.taskQueue))
}

// Send fills DefaultFrom when missing, validates every message, and delivers
// them synchronously through the configured Backend.
func (m *Mailer) Send(ctx context.Context, msgs ...Message) error {
	prepared := make([]Message, len(msgs))
	for i, msg := range msgs {
		msg = m.prepare(msg)
		if err := msg.Validate(); err != nil {
			return err
		}
		prepared[i] = msg
	}
	return m.backend.Send(ctx, prepared...)
}

// SendAsync validates msg upfront and enqueues it onto the configured
// *tasks.Manager (automatically honoring db.OnCommit inside transactions).
// If no *tasks.Manager is attached, SendAsync falls back to synchronous Send.
func (m *Mailer) SendAsync(ctx context.Context, msg Message, opts ...tasks.EnqueueOption) (*tasks.Record, error) {
	msg = m.prepare(msg)
	if err := msg.Validate(); err != nil {
		return nil, err
	}

	m.mu.RLock()
	mgr := m.taskMgr
	m.mu.RUnlock()

	if mgr == nil {
		if err := m.backend.Send(ctx, msg); err != nil {
			return nil, err
		}
		return nil, nil
	}
	return tasks.Enqueue(ctx, mgr, m.SendTaskDefinition(), msg, opts...)
}

func (m *Mailer) prepare(msg Message) Message {
	if strings.TrimSpace(msg.From) == "" && m.defaultFrom != "" {
		msg.From = m.defaultFrom
	}
	return msg
}

func parseStrictAddress(raw string) (*mail.Address, error) {
	if hasControlChars(raw) {
		return nil, ErrHeaderInjection
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrInvalidAddress
	}
	// Reject multiple addresses smuggled via comma in a single address field.
	list, err := mail.ParseAddressList(trimmed)
	if err != nil || len(list) != 1 {
		return nil, fmt.Errorf("%w: %q", ErrInvalidAddress, trimmed)
	}
	addr := list[0]
	if addr.Address == "" || hasControlChars(addr.Address) || hasControlChars(addr.Name) {
		return nil, ErrHeaderInjection
	}
	if !strings.Contains(addr.Address, "@") {
		return nil, fmt.Errorf("%w: %q", ErrInvalidAddress, trimmed)
	}
	return addr, nil
}

func formatAddressList(raws []string) (string, error) {
	parts := make([]string, 0, len(raws))
	for _, raw := range raws {
		addr, err := parseStrictAddress(raw)
		if err != nil {
			return "", err
		}
		parts = append(parts, addr.String())
	}
	return strings.Join(parts, ", "), nil
}

func validateHeader(name, value string) error {
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" || hasControlChars(name) || hasControlChars(value) {
		return ErrHeaderInjection
	}
	for i := 0; i < len(trimmedName); i++ {
		c := trimmedName[i]
		// RFC 5322 field-name: printable US-ASCII except ':'.
		if c < 33 || c > 126 || c == ':' {
			return fmt.Errorf("%w: %q", ErrInvalidHeader, name)
		}
	}
	if _, reserved := reservedHeaders[strings.ToLower(trimmedName)]; reserved {
		return fmt.Errorf("%w: %q is reserved", ErrInvalidHeader, name)
	}
	return nil
}

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func writeAlternativeParts(buf *bytes.Buffer, boundary, textBody, htmlBody string) {
	fmt.Fprintf(buf, "--%s\r\n", boundary)
	buf.WriteString("Content-Type: text/plain; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	writeBase64Body(buf, []byte(textBody))

	fmt.Fprintf(buf, "--%s\r\n", boundary)
	buf.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	writeBase64Body(buf, []byte(htmlBody))

	fmt.Fprintf(buf, "--%s--\r\n", boundary)
}

func writeBase64Body(buf *bytes.Buffer, data []byte) {
	encoded := base64.StdEncoding.EncodeToString(data)
	const lineLen = 76
	for i := 0; i < len(encoded); i += lineLen {
		end := min(i+lineLen, len(encoded))
		buf.WriteString(encoded[i:end])
		buf.WriteString("\r\n")
	}
}

func randomBoundary() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "bf_" + hex.EncodeToString(b[:])
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func cloneMessage(m Message) Message {
	cp := m
	cp.To = slices.Clone(m.To)
	cp.CC = slices.Clone(m.CC)
	cp.BCC = slices.Clone(m.BCC)
	if m.Headers != nil {
		cp.Headers = make(map[string]string, len(m.Headers))
		for k, v := range m.Headers {
			cp.Headers[k] = v
		}
	}
	if len(m.Attachments) > 0 {
		cp.Attachments = make([]Attachment, len(m.Attachments))
		for i, att := range m.Attachments {
			att.Content = slices.Clone(att.Content)
			cp.Attachments[i] = att
		}
	}
	return cp
}
