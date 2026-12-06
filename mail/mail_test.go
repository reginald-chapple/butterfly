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

package mail_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/app"
	"butterfly/auth"
	"butterfly/auth/flow"
	"butterfly/auth/hash"
	"butterfly/checks"
	"butterfly/mail"
	"butterfly/tasks"
	"butterfly/testkit"
)

func TestHeaderInjectionDefense(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	mem := mail.NewMemoryBackend()

	cases := []struct {
		name string
		msg  mail.Message
	}{
		{
			name: "CRLF in To",
			msg: mail.Message{
				From:     "noreply@example.com",
				To:       []string{"victim@example.com\r\nBcc: evil@attacker.com"},
				Subject:  "Hello",
				TextBody: "Body",
			},
		},
		{
			name: "LF in From",
			msg: mail.Message{
				From:     "noreply@example.com\nReply-To: evil@attacker.com",
				To:       []string{"user@example.com"},
				Subject:  "Hello",
				TextBody: "Body",
			},
		},
		{
			name: "CRLF in Subject",
			msg: mail.Message{
				From:     "noreply@example.com",
				To:       []string{"user@example.com"},
				Subject:  "Reset\r\nBcc: spy@attacker.com",
				TextBody: "Body",
			},
		},
		{
			name: "NUL in ReplyTo",
			msg: mail.Message{
				From:     "noreply@example.com",
				To:       []string{"user@example.com"},
				ReplyTo:  "help@example.com\x00evil",
				Subject:  "Hello",
				TextBody: "Body",
			},
		},
		{
			name: "CRLF in custom header value",
			msg: mail.Message{
				From:     "noreply@example.com",
				To:       []string{"user@example.com"},
				Subject:  "Hello",
				TextBody: "Body",
				Headers:  map[string]string{"X-Tag": "ok\r\nBcc: evil@attacker.com"},
			},
		},
		{
			name: "Reserved header override rejected",
			msg: mail.Message{
				From:     "noreply@example.com",
				To:       []string{"user@example.com"},
				Subject:  "Hello",
				TextBody: "Body",
				Headers:  map[string]string{"Bcc": "evil@attacker.com"},
			},
		},
		{
			name: "Multiple addresses smuggled in single To slot",
			msg: mail.Message{
				From:     "noreply@example.com",
				To:       []string{"user@example.com, evil@attacker.com"},
				Subject:  "Hello",
				TextBody: "Body",
			},
		},
		{
			name: "Header injection in attachment filename",
			msg: mail.Message{
				From:     "noreply@example.com",
				To:       []string{"user@example.com"},
				Subject:  "Invoice",
				TextBody: "Attached",
				Attachments: []mail.Attachment{
					{Filename: "a.pdf\"\r\nBcc: evil@attacker.com", Content: []byte("pdf")},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mem.Send(ctx, tc.msg)
			require.Error(t, err)
			assert.Equal(t, 0, mem.Len())
		})
	}
}

func TestConsoleAndMemoryBackendsAndMIME(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	var buf bytes.Buffer
	console := mail.NewConsoleBackend(&buf)

	msg := mail.Message{
		From:     "Butterfly <noreply@example.com>",
		To:       []string{"alice@example.com"},
		CC:       []string{"bob@example.com"},
		BCC:      []string{"secret-audit@example.com"},
		Subject:  "Welcome!",
		TextBody: "Hello Alice",
		HTMLBody: "<p>Hello Alice</p>",
		Headers:  map[string]string{"X-Env": "test"},
		Attachments: []mail.Attachment{
			{Filename: "welcome.txt", ContentType: "text/plain", Content: []byte("attached content")},
		},
	}

	require.NoError(t, console.Send(ctx, msg))
	assert.Contains(t, buf.String(), "alice@example.com")
	assert.Contains(t, buf.String(), "Welcome!")

	rawMIME, err := msg.BuildMIME(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	require.NoError(t, err)
	mimeStr := string(rawMIME)
	assert.Contains(t, mimeStr, "From: \"Butterfly\" <noreply@example.com>")
	assert.Contains(t, mimeStr, "To: <alice@example.com>")
	assert.Contains(t, mimeStr, "Cc: <bob@example.com>")
	assert.Contains(t, mimeStr, "X-Env: test")
	assert.Contains(t, mimeStr, "multipart/mixed")
	assert.Contains(t, mimeStr, "multipart/alternative")
	assert.Contains(t, mimeStr, `filename="welcome.txt"`)
	// BCC must NEVER leak into MIME headers.
	assert.NotContains(t, mimeStr, "secret-audit@example.com")
	assert.NotContains(t, strings.ToLower(mimeStr), "bcc:")
}

func TestSMTPBackend_MockServerDeliveryAndRefusesPlaintextAuth(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// Spin up a minimal in-process SMTP server to verify wire protocol.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	var (
		mu       sync.Mutex
		mailFrom string
		rcptTos  []string
		dataBuf  string
		doneCh   = make(chan struct{})
	)

	go func() {
		defer close(doneCh)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()

		rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		writeLine := func(s string) {
			_, _ = rw.WriteString(s + "\r\n")
			_ = rw.Flush()
		}

		writeLine("220 localhost ESMTP mock")
		inData := false
		var body strings.Builder

		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if inData {
				if trimmed == "." {
					inData = false
					mu.Lock()
					dataBuf = body.String()
					mu.Unlock()
					writeLine("250 OK queued")
					continue
				}
				body.WriteString(line)
				continue
			}

			upper := strings.ToUpper(trimmed)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				writeLine("250-localhost")
				writeLine("250 OK")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				mu.Lock()
				mailFrom = strings.TrimSpace(trimmed[len("MAIL FROM:"):])
				mu.Unlock()
				writeLine("250 OK")
			case strings.HasPrefix(upper, "RCPT TO:"):
				mu.Lock()
				rcptTos = append(rcptTos, strings.TrimSpace(trimmed[len("RCPT TO:"):]))
				mu.Unlock()
				writeLine("250 OK")
			case upper == "DATA":
				inData = true
				writeLine("354 Start mail input")
			case upper == "QUIT":
				writeLine("221 Bye")
				return
			default:
				writeLine("250 OK")
			}
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)

	// 1. Plaintext auth without AllowInsecureAuth must be refused before sending creds.
	badSMTP, err := mail.NewSMTPBackend(mail.SMTPConfig{
		Host:     host,
		Port:     port,
		Username: "user",
		Password: "secret",
		TLSMode:  mail.TLSModeNone,
	})
	require.NoError(t, err)
	err = badSMTP.Send(ctx, mail.Message{
		From:     "noreply@example.com",
		To:       []string{"alice@example.com"},
		Subject:  "Should fail",
		TextBody: "Body",
	})
	require.ErrorIs(t, err, mail.ErrInsecureSMTPAuth)
	<-doneCh

	// 2. Unauthenticated local SMTP relay succeeds and includes BCC only in RCPT TO.
	// Re-open listener since badSMTP dialed and closed the first accept.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln2.Close() }()

	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		conn, err := ln2.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
		writeLine := func(s string) {
			_, _ = rw.WriteString(s + "\r\n")
			_ = rw.Flush()
		}
		writeLine("220 localhost ESMTP mock")
		inData := false
		var body strings.Builder
		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if inData {
				if trimmed == "." {
					inData = false
					mu.Lock()
					dataBuf = body.String()
					mu.Unlock()
					writeLine("250 OK")
					continue
				}
				body.WriteString(line)
				continue
			}
			upper := strings.ToUpper(trimmed)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				writeLine("250 OK")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				mu.Lock()
				mailFrom = strings.TrimSpace(trimmed[len("MAIL FROM:"):])
				mu.Unlock()
				writeLine("250 OK")
			case strings.HasPrefix(upper, "RCPT TO:"):
				mu.Lock()
				rcptTos = append(rcptTos, strings.TrimSpace(trimmed[len("RCPT TO:"):]))
				mu.Unlock()
				writeLine("250 OK")
			case upper == "DATA":
				inData = true
				writeLine("354 Go ahead")
			case upper == "QUIT":
				writeLine("221 Bye")
				return
			default:
				writeLine("250 OK")
			}
		}
	}()

	host2, portStr2, err := net.SplitHostPort(ln2.Addr().String())
	require.NoError(t, err)
	port2, err := strconv.Atoi(portStr2)
	require.NoError(t, err)

	goodSMTP, err := mail.NewSMTPBackend(mail.SMTPConfig{
		Host:    host2,
		Port:    port2,
		TLSMode: mail.TLSModeNone,
	})
	require.NoError(t, err)

	require.NoError(t, goodSMTP.Send(ctx, mail.Message{
		From:     "noreply@example.com",
		To:       []string{"alice@example.com"},
		BCC:      []string{"bcc@example.com"},
		Subject:  "SMTP Wire Test",
		TextBody: "Hello over SMTP!",
	}))

	<-done2
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, "<noreply@example.com>", mailFrom)
	assert.ElementsMatch(t, []string{"<alice@example.com>", "<bcc@example.com>"}, rcptTos)
	assert.Contains(t, dataBuf, "Subject: SMTP Wire Test")
	assert.NotContains(t, dataBuf, "bcc@example.com")
}

func TestAuthFlowVerificationAndRecoveryEmailsCapturedViaTasksAndMemoryBackend(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	memMail := mail.NewMemoryBackend()
	tasksApp := tasks.NewApp(
		tasks.WithAutoStartWorkers(false),
	)
	mailApp := mail.NewApp(
		mail.WithBackend(memMail),
		mail.WithFrom("Butterfly <no-reply@butterfly.test>"),
		mail.WithAuthBridgeOptions(
			mail.WithAuthAppName("Butterfly Test"),
			mail.WithAuthBaseURL("https://app.butterfly.test"),
		),
	)
	authApp := auth.NewApp(
		auth.WithArgon2Config(hash.TestArgon2Config()),
	)

	// Register in any order: auth, mail, tasks -> Ready auto-wires auth/flow -> mail -> tasks DBBackend!
	ta := testkit.NewTestApp(t, testkit.WithApps(authApp, mailApp, tasksApp))

	// 1. Register user -> enqueues verification email in butterfly_tasks (not sent yet until worker drains!).
	reg, regResp := testkit.Post[flow.AuthResponse](t, ta.Client(), "/auth/register", map[string]any{
		"email":    "alice@example.com",
		"password": "StrongPassword123!",
	})
	regResp.RequireStatus(t, http.StatusCreated)
	assert.Equal(t, 0, memMail.Len(), "email should be queued in tasks DBBackend until worker processes it")

	// Drain tasks via worker -> delivers email to mail.MemoryBackend!
	worker := tasksApp.Manager().NewWorker(tasks.WorkerConfig{Concurrency: 1})
	processed, err := worker.Drain(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, processed)

	verifyMsg, ok := memMail.LastTo("alice@example.com")
	require.True(t, ok, "verification email should be captured in mail.MemoryBackend")
	assert.Equal(t, string(flow.PurposeVerifyEmail), verifyMsg.Headers[mail.AuthEmailHeaderPurpose])
	assert.Contains(t, verifyMsg.Subject, "Verify your Butterfly Test email")
	assert.Contains(t, verifyMsg.TextBody, "https://app.butterfly.test/verify?token=")

	verifyToken := extractToken(t, verifyMsg.TextBody)
	ta.Client().Post(t, "/auth/verify/confirm", map[string]any{
		"token": verifyToken,
	}).RequireStatus(t, http.StatusOK)

	// Confirm email is now verified in identity store.
	updated, err := authApp.IdentityStore().Get(ctx, reg.Identity.ID)
	require.NoError(t, err)
	assert.True(t, updated.HasVerifiedEmail())

	// 2. Password recovery flow also dispatches via tasks -> mail.MemoryBackend.
	ta.Client().Post(t, "/auth/recovery/request", map[string]any{
		"email": "alice@example.com",
	}).RequireStatus(t, http.StatusAccepted)

	processed, err = worker.Drain(ctx)
	require.NoError(t, err)
	assert.Equal(t, 1, processed)

	recMsg, ok := memMail.LastTo("alice@example.com")
	require.True(t, ok)
	assert.Equal(t, string(flow.PurposePasswordReset), recMsg.Headers[mail.AuthEmailHeaderPurpose])
	recToken := extractToken(t, recMsg.TextBody)

	ta.Client().Post(t, "/auth/recovery/confirm", map[string]any{
		"token":        recToken,
		"new_password": "NewStrongPassword456!",
	}).RequireStatus(t, http.StatusOK)

	// Login with new password succeeds.
	ta.Client().Post(t, "/auth/login", map[string]any{
		"email":    "alice@example.com",
		"password": "NewStrongPassword456!",
	}).RequireStatus(t, http.StatusOK)

	// 3. Rolled-back transaction suppresses SendAsync email!
	beforeCount := memMail.Len()
	_ = ta.DB().Atomic(ctx, func(txCtx context.Context) error {
		_, err := mailApp.Mailer().SendAsync(txCtx, mail.Message{
			To:       []string{"ghost@example.com"},
			Subject:  "Should never send",
			TextBody: "rolled back",
		})
		require.NoError(t, err)
		return errors.New("rollback")
	})
	processed, err = worker.Drain(ctx)
	require.NoError(t, err)
	assert.Equal(t, 0, processed)
	assert.Equal(t, beforeCount, memMail.Len())

	// 4. Deploy check warns about MemoryBackend in deployment.
	checkReg, ok := app.Resolve[*checks.Registry](ta.Engine())
	require.True(t, ok)
	report := checkReg.Run(ctx, ta.Engine(), checks.RunOptions{
		Deploy: true,
		Tags:   []string{checks.TagMail},
	})
	require.Len(t, report.Messages, 1)
	assert.Equal(t, mail.CheckIDDeployBackend, report.Messages[0].ID)
}

var tokenRe = regexp.MustCompile(`Token:\s+(\S+)`)

func extractToken(t *testing.T, body string) string {
	t.Helper()
	m := tokenRe.FindStringSubmatch(body)
	require.Len(t, m, 2, "failed to extract token from email body: %s", body)
	return m[1]
}
