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

package checks

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"butterfly/app"
	"butterfly/config"
)

const (
	// MinSecretKeyLength is the minimum accepted secret key length in deployment.
	MinSecretKeyLength = 32
	// MinSecretKeyUniqueChars is the minimum distinct runes required in a deployment secret key.
	MinSecretKeyUniqueChars = 8
)

var insecureSecretPrefixes = []string{
	"butterfly-insecure-",
	"django-insecure-",
	"changeme",
	"dev-secret",
	"test-secret",
}

var insecureSecretLiterals = []string{
	"secret",
	"password",
	"changeme",
	"default",
}

// RegisterDefaultSecurityChecks registers Butterfly's built-in security checks
// (both always-on and deploy-only checks) into r.
func RegisterDefaultSecurityChecks(r *Registry) error {
	return r.Register(
		Check{
			Name:       "security.cors",
			Tags:       []string{TagSecurity},
			DeployOnly: false,
			Fn:         checkCORS,
		},
		Check{
			Name:       "security.secret_key",
			Tags:       []string{TagSecurity},
			DeployOnly: true,
			Fn:         checkSecretKeyDeploy,
		},
		Check{
			Name:       "security.debug",
			Tags:       []string{TagSecurity},
			DeployOnly: true,
			Fn:         checkDebugDeploy,
		},
		Check{
			Name:       "security.cookies",
			Tags:       []string{TagSecurity},
			DeployOnly: true,
			Fn:         checkCookieSecureDeploy,
		},
		Check{
			Name:       "security.cors_deploy",
			Tags:       []string{TagSecurity},
			DeployOnly: true,
			Fn:         checkCORSDeploy,
		},
		Check{
			Name:       "security.logging",
			Tags:       []string{TagSecurity},
			DeployOnly: true,
			Fn:         checkLogFormatDeploy,
		},
		Check{
			Name:       "security.environment",
			Tags:       []string{TagSecurity},
			DeployOnly: true,
			Fn:         checkEnvironmentDeploy,
		},
	)
}

func checkCORS(_ context.Context, e *app.Engine) []Message {
	if e == nil {
		return nil
	}
	sec := e.Config().Security
	var msgs []Message

	if sec.AllowCredentials && slices.Contains(sec.AllowedOrigins, "*") {
		msgs = append(msgs, Error(
			"security.E001",
			"CORS wildcard origin '*' cannot be combined with allow_credentials=true.",
			"Specify explicit trusted origins (e.g. 'https://app.example.com') in security.allowed_origins.",
		).WithObject("config.security"))
	}

	for _, origin := range sec.AllowedOrigins {
		trimmed := strings.TrimSpace(origin)
		if trimmed == "*" {
			continue
		}
		if strings.EqualFold(trimmed, "null") {
			msgs = append(msgs, Error(
				"security.E002",
				"CORS allowed_origins must not include the 'null' origin.",
				"Remove 'null' from security.allowed_origins; sandboxed frames and local files can forge Origin: null.",
			).WithObject("config.security"))
			continue
		}
		if !isValidOrigin(trimmed) {
			msgs = append(msgs, Error(
				"security.E002",
				fmt.Sprintf("CORS allowed origin %q is invalid.", origin),
				"Use scheme + host (+ optional port) with no path or trailing slash, e.g. 'https://app.example.com'.",
			).WithObject("config.security"))
		}
	}

	return msgs
}

func checkSecretKeyDeploy(_ context.Context, e *app.Engine) []Message {
	if e == nil {
		return nil
	}
	key := e.Config().Security.SecretKey
	if isWeakSecretKey(key) {
		return []Message{
			Error(
				"security.E003",
				fmt.Sprintf(
					"security.secret_key is missing, uses an insecure placeholder, is shorter than %d bytes, or has fewer than %d unique characters.",
					MinSecretKeyLength, MinSecretKeyUniqueChars,
				),
				"Generate a cryptographically random secret key of at least 32 bytes (e.g. `openssl rand -base64 48`) and set BUTTERFLY_SECURITY_SECRET_KEY.",
			).WithObject("config.security"),
		}
	}
	return nil
}

func checkDebugDeploy(_ context.Context, e *app.Engine) []Message {
	if e == nil {
		return nil
	}
	if e.Config().Debug {
		return []Message{
			Error(
				"security.E004",
				"debug mode must not be enabled in deployment.",
				"Set BUTTERFLY_DEBUG=false for staging and production deployments.",
			).WithObject("config.debug"),
		}
	}
	return nil
}

func checkCookieSecureDeploy(_ context.Context, e *app.Engine) []Message {
	if e == nil {
		return nil
	}
	if !e.Config().Security.CookieSecure {
		return []Message{
			Warning(
				"security.W001",
				"security.cookie_secure is false; session cookies may be transmitted over plain HTTP.",
				"Set BUTTERFLY_SECURITY_COOKIE_SECURE=true when serving over HTTPS.",
			).WithObject("config.security"),
		}
	}
	return nil
}

func checkCORSDeploy(_ context.Context, e *app.Engine) []Message {
	if e == nil {
		return nil
	}
	if slices.Contains(e.Config().Security.AllowedOrigins, "*") {
		return []Message{
			Warning(
				"security.W002",
				"security.allowed_origins contains wildcard '*' in deployment.",
				"Restrict security.allowed_origins to explicit front-end origins in production.",
			).WithObject("config.security"),
		}
	}
	return nil
}

func checkLogFormatDeploy(_ context.Context, e *app.Engine) []Message {
	if e == nil {
		return nil
	}
	if e.Config().EffectiveLogFormat() != config.LogFormatJSON {
		return []Message{
			Warning(
				"security.W003",
				fmt.Sprintf("effective log format is %q rather than structured JSON in deployment.", e.Config().EffectiveLogFormat()),
				"Set log.format to 'json' or 'auto' with env='production' for structured log aggregation.",
			).WithObject("config.log"),
		}
	}
	return nil
}

func checkEnvironmentDeploy(_ context.Context, e *app.Engine) []Message {
	if e == nil {
		return nil
	}
	cfg := e.Config()
	if cfg.IsDevelopment() || cfg.IsTest() {
		return []Message{
			Warning(
				"security.W004",
				fmt.Sprintf("env is %q while running deployment checks.", cfg.Env),
				"Set BUTTERFLY_ENV=production (or staging) for deployed environments.",
			).WithObject("config.env"),
		}
	}
	return nil
}

func isValidOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Host == "" || u.User != nil {
		return false
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return true
}

func isWeakSecretKey(key string) bool {
	if len(key) < MinSecretKeyLength {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, prefix := range insecureSecretPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	if slices.Contains(insecureSecretLiterals, lower) {
		return true
	}

	unique := make(map[rune]struct{}, len(key))
	for _, r := range key {
		unique[r] = struct{}{}
		if len(unique) >= MinSecretKeyUniqueChars {
			return false
		}
	}
	return true
}
