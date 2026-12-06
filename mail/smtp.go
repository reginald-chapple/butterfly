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

package mail

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// TLSMode controls transport security when connecting to an SMTP server.
type TLSMode string

const (
	// TLSModeStartTLS connects over TCP and upgrades via STARTTLS (default, port 587).
	TLSModeStartTLS TLSMode = "starttls"
	// TLSModeImplicit establishes TLS immediately on connect (SMTPS, port 465).
	TLSModeImplicit TLSMode = "implicit"
	// TLSModeNone disables TLS (only appropriate for local dev catchers like Mailpit).
	TLSModeNone TLSMode = "none"
)

const (
	defaultSMTPPort        = 587
	defaultSMTPDialTimeout = 10 * time.Second
	defaultSMTPSendTimeout = 30 * time.Second
)

// SMTPConfig configures SMTPBackend.
type SMTPConfig struct {
	Host              string
	Port              int
	Username          string
	Password          string
	TLSMode           TLSMode
	TLSConfig         *tls.Config
	DialTimeout       time.Duration
	SendTimeout       time.Duration
	LocalName         string
	AllowInsecureAuth bool
}

// SMTPBackend delivers emails over SMTP with TLS >= 1.2, context deadline
// enforcement, and strict header/envelope separation.
type SMTPBackend struct {
	cfg SMTPConfig
}

// NewSMTPBackend validates cfg and constructs an SMTPBackend.
func NewSMTPBackend(cfg SMTPConfig) (*SMTPBackend, error) {
	cfg.Host = strings.TrimSpace(cfg.Host)
	if cfg.Host == "" {
		return nil, ErrMissingSMTPHost
	}
	if cfg.Port <= 0 {
		cfg.Port = defaultSMTPPort
	}
	if cfg.TLSMode == "" {
		cfg.TLSMode = TLSModeStartTLS
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = defaultSMTPDialTimeout
	}
	if cfg.SendTimeout <= 0 {
		cfg.SendTimeout = defaultSMTPSendTimeout
	}
	return &SMTPBackend{cfg: cfg}, nil
}

// Send delivers msgs via SMTP.
func (b *SMTPBackend) Send(ctx context.Context, msgs ...Message) error {
	if len(msgs) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	for _, msg := range msgs {
		if err := b.sendOne(ctx, msg); err != nil {
			return err
		}
	}
	return nil
}

func (b *SMTPBackend) sendOne(ctx context.Context, msg Message) error {
	rawMIME, err := msg.BuildMIME(time.Now().UTC())
	if err != nil {
		return err
	}
	fromAddr, err := parseStrictAddress(msg.From)
	if err != nil {
		return err
	}
	recipients, err := msg.EnvelopeRecipients()
	if err != nil {
		return err
	}
	if len(recipients) == 0 {
		return ErrNoRecipients
	}

	addr := net.JoinHostPort(b.cfg.Host, strconv.Itoa(b.cfg.Port))
	tlsCfg := b.effectiveTLSConfig()

	dialCtx, dialCancel := context.WithTimeout(ctx, b.cfg.DialTimeout)
	defer dialCancel()

	var (
		conn      net.Conn
		encrypted bool
	)
	if b.cfg.TLSMode == TLSModeImplicit {
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: b.cfg.DialTimeout},
			Config:    tlsCfg,
		}
		conn, err = dialer.DialContext(dialCtx, "tcp", addr)
		encrypted = true
	} else {
		dialer := &net.Dialer{Timeout: b.cfg.DialTimeout}
		conn, err = dialer.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("dialing smtp %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()

	// Bound the overall SMTP session by ctx deadline or SendTimeout.
	deadline := time.Now().Add(b.cfg.SendTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	client, err := smtp.NewClient(conn, b.cfg.Host)
	if err != nil {
		return fmt.Errorf("initializing smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()

	if b.cfg.LocalName != "" {
		if err := client.Hello(b.cfg.LocalName); err != nil {
			return fmt.Errorf("smtp EHLO: %w", err)
		}
	}

	if b.cfg.TLSMode == TLSModeStartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp server %s does not advertise STARTTLS", addr)
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp STARTTLS: %w", err)
		}
		encrypted = true
	}

	if b.cfg.Username != "" {
		if !encrypted && !b.cfg.AllowInsecureAuth {
			return ErrInsecureSMTPAuth
		}
		auth := smtp.PlainAuth("", b.cfg.Username, b.cfg.Password, b.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp AUTH: %w", err)
		}
	}

	if err := client.Mail(fromAddr.Address); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %w", err)
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp RCPT TO %q: %w", rcpt, err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %w", err)
	}
	if _, err := w.Write(rawMIME); err != nil {
		_ = w.Close()
		return fmt.Errorf("writing smtp DATA: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("closing smtp DATA: %w", err)
	}

	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp QUIT: %w", err)
	}
	return nil
}

func (b *SMTPBackend) effectiveTLSConfig() *tls.Config {
	var cfg *tls.Config
	if b.cfg.TLSConfig != nil {
		cfg = b.cfg.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = b.cfg.Host
	}
	if cfg.MinVersion < tls.VersionTLS12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}
