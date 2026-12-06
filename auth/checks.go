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

package auth

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"butterfly/app"
	authcrypto "butterfly/auth/crypto"
	"butterfly/auth/hash"
	"butterfly/checks"
)

// Canonical auth system check IDs (auth.E001–auth.W003).
const (
	CheckIDCipherKey      = "auth.E001"
	CheckIDCookieSecurity = "auth.E002"
	CheckIDTTLConfig      = "auth.E003"
	CheckIDJWTTTLWarn     = "auth.W001"
	CheckIDSessionTTLWarn = "auth.W002"
	CheckIDHasherStrength = "auth.W003"
)

const (
	maxRecommendedJWTTTL     = time.Hour
	maxRecommendedSessionTTL = 30 * 24 * time.Hour
	minDeployArgon2MemoryKiB = 16 * 1024 // 16 MiB
	minDeployArgon2Iters     = 2
)

// RegisterChecks registers Butterfly's built-in authentication system checks
// (auth.E001–auth.W003) covering cipher keys, cookie security, JWT/session TTLs,
// and password hasher strength.
func (a *App) RegisterChecks(r *checks.Registry) error {
	return r.Register(
		checks.Check{
			Name:       "auth.cipher_keys",
			Tags:       []string{checks.TagAuth, checks.TagSecurity},
			DeployOnly: false,
			Fn:         a.checkCipherKeysAlways,
		},
		checks.Check{
			Name:       "auth.cipher_keys_deploy",
			Tags:       []string{checks.TagAuth, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkCipherKeysDeploy,
		},
		checks.Check{
			Name:       "auth.cookie_security",
			Tags:       []string{checks.TagAuth, checks.TagSecurity},
			DeployOnly: false,
			Fn:         a.checkCookieSameSiteAlways,
		},
		checks.Check{
			Name:       "auth.cookie_security_deploy",
			Tags:       []string{checks.TagAuth, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkCookieSecureDeploy,
		},
		checks.Check{
			Name:       "auth.ttl_config",
			Tags:       []string{checks.TagAuth},
			DeployOnly: false,
			Fn:         a.checkTTLConfig,
		},
		checks.Check{
			Name:       "auth.jwt_ttl_deploy",
			Tags:       []string{checks.TagAuth, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkJWTTTLDeploy,
		},
		checks.Check{
			Name:       "auth.session_ttl_deploy",
			Tags:       []string{checks.TagAuth, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkSessionTTLDeploy,
		},
		checks.Check{
			Name:       "auth.hasher_strength_deploy",
			Tags:       []string{checks.TagAuth, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkHasherStrengthDeploy,
		},
	)
}

func (a *App) checkCipherKeysAlways(_ context.Context, _ *app.Engine) []checks.Message {
	var msgs []checks.Message
	for i, k := range a.cfg.EncryptionKeys {
		if len(k) != authcrypto.KeySize {
			msgs = append(msgs, checks.Error(
				CheckIDCipherKey,
				fmt.Sprintf("auth encryption key [%d] has length %d bytes; AEAD requires exactly %d bytes.", i, len(k), authcrypto.KeySize),
				"Provide 32-byte encryption keys via auth.WithEncryptionKeys or set a >=32-byte security.secret_key.",
			).WithObject("auth.crypto").WithTag(checks.TagAuth))
		}
	}
	return msgs
}

func (a *App) checkCipherKeysDeploy(_ context.Context, e *app.Engine) []checks.Message {
	if len(a.cfg.EncryptionKeys) > 0 {
		return nil
	}
	var secret string
	if e != nil {
		secret = e.Config().Security.SecretKey
	}
	if len(strings.TrimSpace(secret)) < authcrypto.KeySize {
		return []checks.Message{
			checks.Error(
				CheckIDCipherKey,
				"no dedicated 32-byte auth cipher key or strong security.secret_key is configured for deployment.",
				"Configure auth.WithEncryptionKeys(...) or set BUTTERFLY_SECURITY_SECRET_KEY to at least 32 random bytes.",
			).WithObject("auth.crypto").WithTag(checks.TagAuth),
		}
	}
	return nil
}

func (a *App) checkCookieSameSiteAlways(_ context.Context, e *app.Engine) []checks.Message {
	cookieSecure := a.effectiveCookieSecure(e)
	if a.cfg.Session.CookieSameSite == http.SameSiteNoneMode && !cookieSecure {
		return []checks.Message{
			checks.Error(
				CheckIDCookieSecurity,
				"auth session cookies use SameSite=None without Secure=true; modern browsers reject insecure SameSite=None cookies.",
				"Enable security.cookie_secure=true (HTTPS) or use SameSite=Lax/Strict.",
			).WithObject("auth.session").WithTag(checks.TagAuth),
		}
	}
	return nil
}

func (a *App) checkCookieSecureDeploy(_ context.Context, e *app.Engine) []checks.Message {
	if !a.effectiveCookieSecure(e) {
		return []checks.Message{
			checks.Error(
				CheckIDCookieSecurity,
				"auth session cookies have Secure=false in deployment; session cookies could be leaked over plain HTTP.",
				"Set BUTTERFLY_SECURITY_COOKIE_SECURE=true (or auth.WithCookieSecure(true)) for deployed environments.",
			).WithObject("auth.session").WithTag(checks.TagAuth),
		}
	}
	return nil
}

func (a *App) checkTTLConfig(_ context.Context, _ *app.Engine) []checks.Message {
	var msgs []checks.Message
	if a.cfg.Session.SessionTTL <= 0 {
		msgs = append(msgs, checks.Error(
			CheckIDTTLConfig,
			"auth session TTL must be positive.",
			"Set auth SessionTTL to a positive duration such as 24h.",
		).WithObject("auth.session").WithTag(checks.TagAuth))
	}
	if a.cfg.Session.JWTTTL <= 0 {
		msgs = append(msgs, checks.Error(
			CheckIDTTLConfig,
			"auth JWT TTL must be positive.",
			"Set auth JWTTTL to a short duration such as 15m.",
		).WithObject("auth.session").WithTag(checks.TagAuth))
	}
	if !a.cfg.KeyAlgorithm.Valid() {
		msgs = append(msgs, checks.Error(
			CheckIDTTLConfig,
			fmt.Sprintf("unsupported auth JWK algorithm %q.", a.cfg.KeyAlgorithm),
			"Use EdDSA (default), ES256, or RS256.",
		).WithObject("auth.jwk").WithTag(checks.TagAuth))
	}
	return msgs
}

func (a *App) checkJWTTTLDeploy(_ context.Context, _ *app.Engine) []checks.Message {
	var msgs []checks.Message
	if a.cfg.Session.JWTTTL > maxRecommendedJWTTTL {
		msgs = append(msgs, checks.Warning(
			CheckIDJWTTTLWarn,
			fmt.Sprintf("auth session JWT TTL (%s) exceeds the recommended 1h maximum.", a.cfg.Session.JWTTTL),
			"Use short-lived JWTs (e.g. 15m) paired with rotating sessions or OAuth2 refresh tokens.",
		).WithObject("auth.session").WithTag(checks.TagAuth))
	}
	if a.cfg.OAuth2.AccessTokenTTL > maxRecommendedJWTTTL {
		msgs = append(msgs, checks.Warning(
			CheckIDJWTTTLWarn,
			fmt.Sprintf("OAuth2 access token TTL (%s) exceeds the recommended 1h maximum.", a.cfg.OAuth2.AccessTokenTTL),
			"Keep OAuth2 access tokens short-lived (e.g. 15m) and rely on rotating refresh tokens.",
		).WithObject("auth.oauth2").WithTag(checks.TagAuth))
	}
	return msgs
}

func (a *App) checkSessionTTLDeploy(_ context.Context, _ *app.Engine) []checks.Message {
	if a.cfg.Session.SessionTTL > maxRecommendedSessionTTL {
		return []checks.Message{
			checks.Warning(
				CheckIDSessionTTLWarn,
				fmt.Sprintf("auth session TTL (%s) exceeds 30 days.", a.cfg.Session.SessionTTL),
				"Reduce SessionTTL to 30 days or less to limit the impact of stolen session cookies.",
			).WithObject("auth.session").WithTag(checks.TagAuth),
		}
	}
	return nil
}

func (a *App) checkHasherStrengthDeploy(_ context.Context, _ *app.Engine) []checks.Message {
	var argonCfg *hash.Argon2Config
	if a.cfg.Argon2Config != nil {
		argonCfg = a.cfg.Argon2Config
	} else if a.hasher != nil {
		if ag, ok := a.hasher.(*hash.Argon2); ok {
			c := ag.Config()
			argonCfg = &c
		}
	}
	if argonCfg != nil && (argonCfg.Memory < minDeployArgon2MemoryKiB || argonCfg.Iterations < minDeployArgon2Iters) {
		return []checks.Message{
			checks.Warning(
				CheckIDHasherStrength,
				fmt.Sprintf("Argon2id parameters (memory=%d KiB, iterations=%d) are below deployment recommendations.", argonCfg.Memory, argonCfg.Iterations),
				"Use hash.DefaultArgon2Config() (64 MiB memory, 3 iterations) outside of unit tests.",
			).WithObject("auth.hash").WithTag(checks.TagAuth),
		}
	}
	return nil
}
