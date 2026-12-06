// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra
// (https://github.com/ory/hydra/oauth2), Copyright © Ory Corp.
// Modifications: Registered as Butterfly typed api.HandlerFunc endpoints for
// automatic OpenAPI 3.1 generation, supporting both RFC 6749 form-urlencoded
// (+ HTTP Basic client auth) and JSON headless clients.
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

package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"butterfly/api"
	"butterfly/auth/session"
)

// AuthorizeRequest is the payload for POST /oauth2/authorize.
type AuthorizeRequest struct {
	ClientID            string `json:"client_id" validate:"required"`
	RedirectURI         string `json:"redirect_uri" validate:"required"`
	ResponseType        string `json:"response_type" validate:"required,oneof=code"`
	Scope               string `json:"scope,omitempty"`
	State               string `json:"state,omitempty"`
	CodeChallenge       string `json:"code_challenge" validate:"required"`
	CodeChallengeMethod string `json:"code_challenge_method" validate:"required"`
	Nonce               string `json:"nonce,omitempty"`
}

// TokenRequest is the payload for POST /oauth2/token (supports both JSON and
// RFC 6749 application/x-www-form-urlencoded + HTTP Basic client auth).
type TokenRequest struct {
	GrantType    string `json:"grant_type" validate:"required"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"`
	Code         string `json:"code,omitempty"`
	RedirectURI  string `json:"redirect_uri,omitempty"`
	CodeVerifier string `json:"code_verifier,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// RevokeRequest is the payload for POST /oauth2/revoke (RFC 7009).
type RevokeRequest struct {
	Token         string `json:"token" validate:"required"`
	TokenTypeHint string `json:"token_type_hint,omitempty"`
	ClientID      string `json:"client_id,omitempty"`
	ClientSecret  string `json:"client_secret,omitempty"`
}

// RevokeResponse confirms RFC 7009 revocation.
type RevokeResponse struct {
	Revoked bool `json:"revoked"`
}

type routeOptions struct {
	groupMiddleware    []api.Middleware
	endpointMiddleware map[string][]api.Middleware
}

// RouteOption customizes /oauth2/* route registration (e.g. rate limiting).
type RouteOption func(*routeOptions)

// WithGroupMiddleware attaches middleware to all /oauth2/* routes.
func WithGroupMiddleware(mws ...api.Middleware) RouteOption {
	return func(o *routeOptions) {
		o.groupMiddleware = append(o.groupMiddleware, mws...)
	}
}

// WithEndpointMiddleware attaches middleware to a specific named /oauth2/* route
// (e.g. "oauth2.token", "oauth2.revoke").
func WithEndpointMiddleware(routeName string, mws ...api.Middleware) RouteOption {
	return func(o *routeOptions) {
		if o.endpointMiddleware == nil {
			o.endpointMiddleware = make(map[string][]api.Middleware)
		}
		o.endpointMiddleware[routeName] = append(o.endpointMiddleware[routeName], mws...)
	}
}

// RegisterRoutes mounts /oauth2/authorize, /oauth2/token, and /oauth2/revoke on r.
func RegisterRoutes(r *api.Router, svc *Service, opts ...RouteOption) error {
	var ro routeOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&ro)
		}
	}

	group := r.Group("/oauth2", ro.groupMiddleware...)

	epMW := func(name string, base ...api.Middleware) api.RouteOption {
		combined := make([]api.Middleware, 0, len(ro.endpointMiddleware[name])+len(base))
		combined = append(combined, ro.endpointMiddleware[name]...)
		combined = append(combined, base...)
		return api.WithRouteMiddleware(combined...)
	}

	if err := api.Post(group, "/authorize", svc.handleAuthorize,
		api.WithName("oauth2.authorize"),
		api.WithSummary("Issue an OAuth 2.1 PKCE (S256) authorization code"),
		api.WithTags("oauth2"),
		epMW("oauth2.authorize", session.RequireAuth()),
	); err != nil {
		return err
	}

	if err := api.Post(group, "/token", svc.handleToken,
		api.WithName("oauth2.token"),
		api.WithSummary("Exchange an authorization code or rotate a refresh token"),
		api.WithDescription("Supports authorization_code with PKCE S256 and rotating refresh_token with family-wide reuse detection."),
		api.WithTags("oauth2"),
		epMW("oauth2.token", noStoreHeaders(), formToJSONMiddleware()),
	); err != nil {
		return err
	}

	if err := api.Post(group, "/revoke", svc.handleRevoke,
		api.WithName("oauth2.revoke"),
		api.WithSummary("Revoke an OAuth2 refresh or access token (RFC 7009)"),
		api.WithTags("oauth2"),
		epMW("oauth2.revoke", noStoreHeaders(), formToJSONMiddleware()),
	); err != nil {
		return err
	}

	return nil
}

func (s *Service) handleAuthorize(ctx context.Context, req AuthorizeRequest) (*AuthorizeOutput, error) {
	actor, ok := session.IdentityFromContext(ctx)
	if !ok {
		return nil, api.Unauthorized("authentication is required")
	}

	out, err := s.Authorize(ctx, actor, AuthorizeInput{
		ClientID:            req.ClientID,
		RedirectURI:         req.RedirectURI,
		ResponseType:        req.ResponseType,
		Scope:               req.Scope,
		State:               req.State,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		Nonce:               req.Nonce,
	})
	if err != nil {
		return nil, mapOAuth2Error(err)
	}
	return out, nil
}

func (s *Service) handleToken(ctx context.Context, req TokenRequest) (*TokenOutput, error) {
	clientID, clientSecret := extractClientCredentials(ctx, req.ClientID, req.ClientSecret)

	out, err := s.ExchangeToken(ctx, TokenInput{
		GrantType:    req.GrantType,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Code:         req.Code,
		RedirectURI:  req.RedirectURI,
		CodeVerifier: req.CodeVerifier,
		RefreshToken: req.RefreshToken,
		Scope:        req.Scope,
	})
	if err != nil {
		return nil, mapOAuth2Error(err)
	}
	return out, nil
}

func (s *Service) handleRevoke(ctx context.Context, req RevokeRequest) (RevokeResponse, error) {
	clientID, clientSecret := extractClientCredentials(ctx, req.ClientID, req.ClientSecret)
	if err := s.RevokeToken(ctx, clientID, clientSecret, req.Token); err != nil {
		return RevokeResponse{}, mapOAuth2Error(err)
	}
	return RevokeResponse{Revoked: true}, nil
}

func extractClientCredentials(ctx context.Context, bodyID, bodySecret string) (string, string) {
	if meta, ok := session.RequestMetaFromContext(ctx); ok && meta.Request != nil {
		if user, pass, hasBasic := meta.Request.BasicAuth(); hasBasic {
			if bodyID == "" {
				bodyID = user
			}
			if bodySecret == "" {
				bodySecret = pass
			}
		}
	}
	return bodyID, bodySecret
}

// noStoreHeaders sets RFC 6749 §5.1 Cache-Control: no-store and Pragma: no-cache
// on token endpoints so tokens are never cached by intermediaries.
func noStoreHeaders() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			next.ServeHTTP(w, r)
		})
	}
}

// formToJSONMiddleware transparently adapts RFC 6749 application/x-www-form-urlencoded
// requests into JSON so Butterfly's typed api.Post handlers serve both standard
// OAuth2 clients and headless JSON clients with full OpenAPI 3.1 metadata.
func formToJSONMiddleware() api.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ct := strings.TrimSpace(r.Header.Get("Content-Type"))
			if ct != "" {
				if mediaType, _, err := mime.ParseMediaType(ct); err == nil && mediaType == "application/x-www-form-urlencoded" {
					raw, err := io.ReadAll(r.Body)
					if err != nil {
						api.WriteError(w, r, err)
						return
					}
					vals, err := url.ParseQuery(string(raw))
					if err != nil {
						api.WriteProblem(w, r, api.BadRequest("malformed form-urlencoded body"))
						return
					}
					flat := make(map[string]string, len(vals))
					for k, v := range vals {
						if len(v) > 0 {
							flat[k] = v[0]
						}
					}
					jsonBytes, err := json.Marshal(flat)
					if err != nil {
						api.WriteError(w, r, err)
						return
					}
					r2 := r.Clone(r.Context())
					r2.Body = io.NopCloser(bytes.NewReader(jsonBytes))
					r2.ContentLength = int64(len(jsonBytes))
					r2.Header = r.Header.Clone()
					r2.Header.Set("Content-Type", "application/json")
					next.ServeHTTP(w, r2)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func mapOAuth2Error(err error) error {
	switch {
	case errors.Is(err, ErrInvalidClient):
		return api.Unauthorized("invalid client credentials").
			WithType("https://butterfly.dev/problems/oauth2/invalid_client")
	case errors.Is(err, ErrInvalidRedirectURI):
		return api.BadRequest("redirect_uri is not registered for this client").
			WithType("https://butterfly.dev/problems/oauth2/invalid_redirect_uri")
	case errors.Is(err, ErrInvalidScope):
		return api.BadRequest(err.Error()).
			WithType("https://butterfly.dev/problems/oauth2/invalid_scope")
	case errors.Is(err, ErrInvalidPKCE):
		return api.BadRequest(err.Error()).
			WithType("https://butterfly.dev/problems/oauth2/invalid_request")
	case errors.Is(err, ErrRefreshTokenReused):
		return api.BadRequest("refresh token reuse detected; token family has been revoked").
			WithType("https://butterfly.dev/problems/oauth2/invalid_grant")
	case errors.Is(err, ErrInvalidGrant):
		return api.BadRequest("grant is invalid, expired, or revoked").
			WithType("https://butterfly.dev/problems/oauth2/invalid_grant")
	case errors.Is(err, ErrUnsupportedGrantType):
		return api.BadRequest("unsupported grant_type").
			WithType("https://butterfly.dev/problems/oauth2/unsupported_grant_type")
	case errors.Is(err, ErrUnsupportedResponse):
		return api.BadRequest("unsupported response_type").
			WithType("https://butterfly.dev/problems/oauth2/unsupported_response_type")
	case errors.Is(err, ErrInvalidRequest):
		return api.BadRequest(err.Error()).
			WithType("https://butterfly.dev/problems/oauth2/invalid_request")
	default:
		return err
	}
}
