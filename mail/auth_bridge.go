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
	"fmt"
	"html"
	"net/url"
	"strings"

	"butterfly/auth/flow"
)

// AuthEmailHeaderPurpose is the custom header attached to auth verification and
// recovery emails so tests and mail processors can classify messages cleanly.
const AuthEmailHeaderPurpose = "X-Butterfly-Auth-Purpose"

// AuthEmailRenderer converts an auth flow.CodeEvent into an outgoing mail.Message.
type AuthEmailRenderer func(event flow.CodeEvent) (Message, error)

// AuthCodeSenderOption customizes AuthCodeSender.
type AuthCodeSenderOption func(*AuthCodeSender)

// WithAuthAppName sets the application display name used in verification and
// password recovery email subjects and bodies.
func WithAuthAppName(name string) AuthCodeSenderOption {
	return func(s *AuthCodeSender) {
		if strings.TrimSpace(name) != "" {
			s.appName = strings.TrimSpace(name)
		}
	}
}

// WithAuthBaseURL configures an optional frontend base URL (e.g. "https://app.example.com")
// used to render clickable verification and recovery links alongside the raw token.
func WithAuthBaseURL(baseURL string) AuthCodeSenderOption {
	return func(s *AuthCodeSender) {
		s.baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
}

// WithAuthEmailRenderer overrides the default verification/recovery email templates.
func WithAuthEmailRenderer(fn AuthEmailRenderer) AuthCodeSenderOption {
	return func(s *AuthCodeSender) {
		s.renderer = fn
	}
}

// AuthCodeSender adapts *Mailer (and its *tasks.Manager transactional outbox)
// to auth/flow's flow.CodeSender interface so email verification and password
// recovery codes are automatically dispatched through tasks/ and mail/.
type AuthCodeSender struct {
	mailer   *Mailer
	appName  string
	baseURL  string
	renderer AuthEmailRenderer
}

var _ flow.CodeSender = (*AuthCodeSender)(nil)

// NewAuthCodeSender creates a flow.CodeSender backed by mailer.
func NewAuthCodeSender(mailer *Mailer, opts ...AuthCodeSenderOption) *AuthCodeSender {
	s := &AuthCodeSender{
		mailer:  mailer,
		appName: "Butterfly",
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// SendCode renders the verification or password recovery email for event and
// dispatches it via Mailer.SendAsync (using tasks/ when wired).
func (s *AuthCodeSender) SendCode(ctx context.Context, event flow.CodeEvent) error {
	if s == nil || s.mailer == nil {
		return ErrNoBackend
	}

	var (
		msg Message
		err error
	)
	if s.renderer != nil {
		msg, err = s.renderer(event)
	} else {
		msg = s.defaultRender(event)
	}
	if err != nil {
		return err
	}

	_, err = s.mailer.SendAsync(ctx, msg)
	return err
}

func (s *AuthCodeSender) defaultRender(event flow.CodeEvent) Message {
	var (
		subject   string
		headline  string
		actionURL string
	)
	escapedToken := url.QueryEscape(event.Token)

	switch event.Purpose {
	case flow.PurposeVerifyEmail:
		subject = fmt.Sprintf("Verify your %s email address", s.appName)
		headline = "Verify your email address"
		if s.baseURL != "" {
			actionURL = fmt.Sprintf("%s/verify?token=%s", s.baseURL, escapedToken)
		}
	case flow.PurposePasswordReset:
		subject = fmt.Sprintf("Reset your %s password", s.appName)
		headline = "Reset your password"
		if s.baseURL != "" {
			actionURL = fmt.Sprintf("%s/reset-password?token=%s", s.baseURL, escapedToken)
		}
	default:
		subject = fmt.Sprintf("Your %s security code", s.appName)
		headline = "Security code"
	}

	var textBuilder strings.Builder
	fmt.Fprintf(&textBuilder, "%s\n\nToken: %s\n", headline, event.Token)
	if actionURL != "" {
		fmt.Fprintf(&textBuilder, "Link: %s\n", actionURL)
	}
	if !event.ExpiresAt.IsZero() {
		fmt.Fprintf(&textBuilder, "Expires at: %s\n", event.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC"))
	}

	var htmlBuilder strings.Builder
	fmt.Fprintf(&htmlBuilder, "<h1>%s</h1><p>Your token is: <code>%s</code></p>",
		html.EscapeString(headline),
		html.EscapeString(event.Token),
	)
	if actionURL != "" {
		fmt.Fprintf(&htmlBuilder, `<p><a href="%s">Continue</a></p>`, html.EscapeString(actionURL))
	}

	return Message{
		To:       []string{event.Email},
		Subject:  subject,
		TextBody: textBuilder.String(),
		HTMLBody: htmlBuilder.String(),
		Headers: map[string]string{
			AuthEmailHeaderPurpose: string(event.Purpose),
		},
	}
}
