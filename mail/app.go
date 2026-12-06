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
	"errors"
	"fmt"
	"strings"

	"butterfly/app"
	"butterfly/auth/flow"
	"butterfly/checks"
	"butterfly/config"
	"butterfly/tasks"
)

// AppName is the canonical registry name for Butterfly's built-in mail app.
const AppName = "mail"

// Canonical system check IDs for the mail subsystem.
const (
	CheckIDSMTPConfig    = "mail.E001"
	CheckIDDeployBackend = "mail.W001"
	CheckIDSMTPPlaintext = "mail.W002"
)

// AppOption customizes mail.App.
type AppOption func(*App)

// WithBackend injects an explicit mail Backend (e.g. NewMemoryBackend() in tests).
func WithBackend(backend Backend) AppOption {
	return func(a *App) { a.backend = backend }
}

// WithFrom overrides cfg.Mail.From as the default sender address.
func WithFrom(from string) AppOption {
	return func(a *App) { a.fromOverride = strings.TrimSpace(from) }
}

// WithQueue overrides the background task queue used for async emails.
func WithQueue(queue string) AppOption {
	return func(a *App) { a.queue = strings.TrimSpace(queue) }
}

// WithAuthBridgeOptions customizes the automatic auth/flow CodeSender wiring.
func WithAuthBridgeOptions(opts ...AuthCodeSenderOption) AppOption {
	return func(a *App) { a.authOpts = append(a.authOpts, opts...) }
}

// WithAutoWireAuth controls whether Ready automatically wires *Mailer into
// *flow.Service when no explicit CodeSender was configured (default true).
func WithAutoWireAuth(enabled bool) AppOption {
	return func(a *App) { a.autoWireAuth = enabled }
}

// App integrates Butterfly's pluggable Mailer, async task registration,
// automatic auth/flow email wiring, and system checks into app.Engine.
type App struct {
	backend      Backend
	fromOverride string
	queue        string
	authOpts     []AuthCodeSenderOption
	autoWireAuth bool

	engine    *app.Engine
	mailer    *Mailer
	taskBound bool
}

var (
	_ app.App          = (*App)(nil)
	_ app.Initializer  = (*App)(nil)
	_ app.Readier      = (*App)(nil)
	_ tasks.Registrar  = (*App)(nil)
	_ checks.Registrar = (*App)(nil)
)

// NewApp constructs a pluggable mail.App ready to register on *app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{
		queue:        tasks.DefaultQueue,
		autoWireAuth: true,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns "mail".
func (a *App) Name() string { return AppName }

// Mailer returns the wired *Mailer after Init.
func (a *App) Mailer() *Mailer { return a.mailer }

// Backend returns the wired Backend after Init.
func (a *App) Backend() Backend { return a.backend }

// Init constructs the mail Backend and *Mailer and provides them on Engine.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	a.engine = e
	mcfg := e.Config().Mail

	backend := a.backend
	if backend == nil {
		switch strings.ToLower(strings.TrimSpace(mcfg.Backend)) {
		case config.MailBackendMemory:
			backend = NewMemoryBackend()
		case config.MailBackendSMTP:
			var err error
			backend, err = NewSMTPBackend(SMTPConfig{
				Host:     mcfg.SMTPHost,
				Port:     mcfg.SMTPPort,
				Username: mcfg.SMTPUsername,
				Password: mcfg.SMTPPassword,
				TLSMode:  TLSMode(strings.ToLower(strings.TrimSpace(mcfg.SMTPTLSMode))),
			})
			if err != nil {
				return fmt.Errorf("initializing smtp backend: %w", err)
			}
		default:
			backend = NewConsoleBackend(nil)
		}
		a.backend = backend
	}

	from := mcfg.From
	if a.fromOverride != "" {
		from = a.fromOverride
	}

	mailer, err := NewMailer(backend, WithDefaultFrom(from), WithTaskQueue(a.queue))
	if err != nil {
		return fmt.Errorf("initializing mailer: %w", err)
	}
	a.mailer = mailer

	if err := app.Provide(e, a.mailer); err != nil {
		return fmt.Errorf("providing mailer: %w", err)
	}
	if err := app.Provide[Backend](e, a.backend); err != nil {
		return fmt.Errorf("providing mail backend: %w", err)
	}
	return nil
}

// RegisterTasks registers the "mail.send" background task definition on mgr
// and binds mgr to this app's *Mailer for async transactional dispatch.
func (a *App) RegisterTasks(mgr *tasks.Manager) error {
	if a.mailer == nil || mgr == nil {
		return nil
	}
	a.mailer.SetTaskManager(mgr)
	if a.taskBound {
		return nil
	}
	if err := tasks.Register(mgr, a.mailer.SendTaskDefinition()); err != nil && !errors.Is(err, tasks.ErrDuplicateTask) {
		return err
	}
	a.taskBound = true
	return nil
}

// Ready ensures *tasks.Manager (if present) is bound and automatically wires
// *Mailer into *flow.Service for email verification & recovery unless an
// explicit CodeSender was already configured.
func (a *App) Ready(_ context.Context) error {
	if a.engine == nil || a.mailer == nil {
		return nil
	}
	if mgr, ok := app.Resolve[*tasks.Manager](a.engine); ok {
		if err := a.RegisterTasks(mgr); err != nil {
			return err
		}
	}
	if a.autoWireAuth {
		if flowSvc, ok := app.Resolve[*flow.Service](a.engine); ok && !flowSvc.HasCodeSender() {
			flowSvc.SetCodeSender(NewAuthCodeSender(a.mailer, a.authOpts...))
		}
	}
	return nil
}

// RegisterChecks registers mail subsystem checks (mail.E001, mail.W001, mail.W002).
func (a *App) RegisterChecks(r *checks.Registry) error {
	return r.Register(
		checks.Check{
			Name:       "mail.config",
			Tags:       []string{checks.TagMail},
			DeployOnly: false,
			Fn:         a.checkConfig,
		},
		checks.Check{
			Name:       "mail.deploy",
			Tags:       []string{checks.TagMail, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkDeploy,
		},
	)
}

func (a *App) checkConfig(_ context.Context, e *app.Engine) []checks.Message {
	if e == nil {
		return nil
	}
	mcfg := e.Config().Mail
	if strings.EqualFold(mcfg.Backend, config.MailBackendSMTP) && strings.TrimSpace(mcfg.SMTPHost) == "" && a.backend == nil {
		return []checks.Message{
			checks.Error(
				CheckIDSMTPConfig,
				"mail.backend is 'smtp' but mail.smtp_host is empty.",
				"Set BUTTERFLY_MAIL_SMTP_HOST to your SMTP relay hostname.",
			).WithObject("mail.smtp").WithTag(checks.TagMail),
		}
	}
	return nil
}

func (a *App) checkDeploy(_ context.Context, e *app.Engine) []checks.Message {
	var msgs []checks.Message
	switch b := a.backend.(type) {
	case *ConsoleBackend, *MemoryBackend:
		msgs = append(msgs, checks.Warning(
			CheckIDDeployBackend,
			"mail app uses a non-delivery backend (console/memory) in deployment; outbound emails will not reach users.",
			"Configure mail.backend=smtp (or inject a production mail.Backend) for deployed environments.",
		).WithObject("mail.backend").WithTag(checks.TagMail))
	case *SMTPBackend:
		if b.cfg.TLSMode == TLSModeNone {
			msgs = append(msgs, checks.Warning(
				CheckIDSMTPPlaintext,
				"SMTP backend is configured with TLSModeNone in deployment; email traffic is unencrypted.",
				"Use STARTTLS (default) or implicit TLS for production SMTP delivery.",
			).WithObject("mail.smtp").WithTag(checks.TagMail))
		}
	}
	if e != nil && strings.EqualFold(e.Config().Mail.Backend, config.MailBackendSMTP) &&
		strings.EqualFold(e.Config().Mail.SMTPTLSMode, string(TLSModeNone)) && a.backend == nil {
		msgs = append(msgs, checks.Warning(
			CheckIDSMTPPlaintext,
			"mail.smtp_tls_mode is 'none' in deployment.",
			"Set mail.smtp_tls_mode to 'starttls' or 'implicit'.",
		).WithObject("mail.smtp").WithTag(checks.TagMail))
	}
	return msgs
}
