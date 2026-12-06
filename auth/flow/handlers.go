// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos/selfservice/flow), Copyright © Ory Corp.
// Modifications: Registered as Butterfly typed api.HandlerFunc endpoints for
// automatic OpenAPI 3.1 schema generation, RFC 9457 error formatting, and
// dual-mode (Angular browser cookie+CSRF / Flutter API Bearer+JWT) responses.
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

package flow

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"butterfly/api"
	"butterfly/auth/identity"
	"butterfly/auth/session"
)

// RegisterRequest is the JSON payload for POST /auth/register.
type RegisterRequest struct {
	Email      string             `json:"email" validate:"required,email"`
	Password   string             `json:"password" validate:"required,min=8,max=128"`
	Traits     map[string]any     `json:"traits,omitempty"`
	ClientType session.ClientMode `json:"client_type,omitempty" validate:"oneof=api browser"`
	Tokenize   bool               `json:"tokenize,omitempty"`
	ReturnTo   string             `json:"return_to,omitempty"`
}

// LoginRequest is the JSON payload for POST /auth/login.
type LoginRequest struct {
	Email      string             `json:"email" validate:"required,email"`
	Password   string             `json:"password" validate:"required"`
	ClientType session.ClientMode `json:"client_type,omitempty" validate:"oneof=api browser"`
	Tokenize   bool               `json:"tokenize,omitempty"`
	ReturnTo   string             `json:"return_to,omitempty"`
}

// AuthResponse is the unified JSON response for registration, login, and TOTP step-up.
// In "browser" mode, HttpOnly session and CSRF cookies are set on the response and
// SessionToken is omitted; in "api" mode, SessionToken (and optional Tokenized JWT) are returned.
type AuthResponse struct {
	Identity     *identity.Identity `json:"identity"`
	Session      *session.Session   `json:"session"`
	SessionToken string             `json:"session_token,omitempty"`
	Tokenized    string             `json:"tokenized,omitempty"`
	CSRFToken    string             `json:"csrf_token,omitempty"`
	MFARequired  bool               `json:"mfa_required,omitempty"`
	ReturnTo     string             `json:"return_to,omitempty"`
}

// LogoutRequest is the JSON payload for POST /auth/logout.
type LogoutRequest struct {
	AllDevices bool `json:"all_devices,omitempty"`
}

// LogoutResponse is the JSON response for POST /auth/logout.
type LogoutResponse struct {
	LoggedOut bool `json:"logged_out"`
}

// WhoAmIRequest holds optional query parameters for GET /auth/whoami.
type WhoAmIRequest struct {
	Tokenize bool `query:"tokenize"`
}

// VerifyRequestPayload is the JSON payload for POST /auth/verify/request.
type VerifyRequestPayload struct {
	Email string `json:"email" validate:"required,email"`
}

// VerifyConfirmPayload is the JSON payload for POST /auth/verify/confirm.
type VerifyConfirmPayload struct {
	Token string `json:"token" validate:"required"`
}

// RecoveryRequestPayload is the JSON payload for POST /auth/recovery/request.
type RecoveryRequestPayload struct {
	Email string `json:"email" validate:"required,email"`
}

// RecoveryConfirmPayload is the JSON payload for POST /auth/recovery/confirm.
type RecoveryConfirmPayload struct {
	Token       string `json:"token" validate:"required"`
	NewPassword string `json:"new_password" validate:"required,min=8,max=128"`
}

// StatusResponse is a generic confirmation payload for verification/recovery flows.
type StatusResponse struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// TOTPVerifyRequest is the JSON payload for POST /auth/mfa/totp/verify.
type TOTPVerifyRequest struct {
	Code       string             `json:"code" validate:"required,min=6,max=6"`
	ClientType session.ClientMode `json:"client_type,omitempty" validate:"oneof=api browser"`
	Tokenize   bool               `json:"tokenize,omitempty"`
}

type routeOptions struct {
	groupMiddleware    []api.Middleware
	endpointMiddleware map[string][]api.Middleware
}

// RouteOption customizes route registration for /auth/* self-service endpoints
// (for example attaching rate-limiting middleware to login/register/recovery).
type RouteOption func(*routeOptions)

// WithGroupMiddleware attaches middleware to all /auth/* routes.
func WithGroupMiddleware(mws ...api.Middleware) RouteOption {
	return func(o *routeOptions) {
		o.groupMiddleware = append(o.groupMiddleware, mws...)
	}
}

// WithEndpointMiddleware attaches middleware to a specific named /auth/* route
// (e.g. "auth.login", "auth.register", "auth.recovery.request").
func WithEndpointMiddleware(routeName string, mws ...api.Middleware) RouteOption {
	return func(o *routeOptions) {
		if o.endpointMiddleware == nil {
			o.endpointMiddleware = make(map[string][]api.Middleware)
		}
		o.endpointMiddleware[routeName] = append(o.endpointMiddleware[routeName], mws...)
	}
}

// RegisterRoutes mounts all Wave 3 Slice 3.3 headless JSON auth endpoints on r
// under /auth/* with full OpenAPI 3.1 metadata.
func RegisterRoutes(r *api.Router, svc *Service, opts ...RouteOption) error {
	var ro routeOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&ro)
		}
	}

	authGroup := r.Group("/auth", ro.groupMiddleware...)

	epMW := func(name string, base ...api.Middleware) api.RouteOption {
		combined := make([]api.Middleware, 0, len(ro.endpointMiddleware[name])+len(base))
		combined = append(combined, ro.endpointMiddleware[name]...)
		combined = append(combined, base...)
		return api.WithRouteMiddleware(combined...)
	}

	if err := api.Post(authGroup, "/register", svc.handleRegister,
		api.WithName("auth.register"),
		api.WithSummary("Register a new user identity"),
		api.WithDescription("Creates a new identity with an Argon2id password credential and issues a session."),
		api.WithTags("auth"),
		api.WithStatus(http.StatusCreated),
		epMW("auth.register"),
	); err != nil {
		return err
	}

	if err := api.Post(authGroup, "/login", svc.handleLogin,
		api.WithName("auth.login"),
		api.WithSummary("Authenticate with email and password"),
		api.WithDescription("Issues a browser HttpOnly cookie + CSRF session or an API Bearer/JWT session."),
		api.WithTags("auth"),
		epMW("auth.login"),
	); err != nil {
		return err
	}

	if err := api.Post(authGroup, "/logout", svc.handleLogout,
		api.WithName("auth.logout"),
		api.WithSummary("Revoke the current session (or all devices)"),
		api.WithTags("auth"),
		epMW("auth.logout", session.RequireAuth()),
	); err != nil {
		return err
	}

	if err := api.Get(authGroup, "/whoami", svc.handleWhoAmI,
		api.WithName("auth.whoami"),
		api.WithSummary("Inspect the current authenticated session"),
		api.WithDescription("Returns active session metadata and identity; pass ?tokenize=true for a signed JWT."),
		api.WithTags("auth"),
		epMW("auth.whoami", session.RequireAuth()),
	); err != nil {
		return err
	}

	if err := api.Post(authGroup, "/verify/request", svc.handleVerifyRequest,
		api.WithName("auth.verify.request"),
		api.WithSummary("Request an email verification token"),
		api.WithTags("auth"),
		api.WithStatus(http.StatusAccepted),
		epMW("auth.verify.request"),
	); err != nil {
		return err
	}

	if err := api.Post(authGroup, "/verify/confirm", svc.handleVerifyConfirm,
		api.WithName("auth.verify.confirm"),
		api.WithSummary("Confirm email ownership with a verification token"),
		api.WithTags("auth"),
		epMW("auth.verify.confirm"),
	); err != nil {
		return err
	}

	if err := api.Post(authGroup, "/recovery/request", svc.handleRecoveryRequest,
		api.WithName("auth.recovery.request"),
		api.WithSummary("Request a password recovery token"),
		api.WithTags("auth"),
		api.WithStatus(http.StatusAccepted),
		epMW("auth.recovery.request"),
	); err != nil {
		return err
	}

	if err := api.Post(authGroup, "/recovery/confirm", svc.handleRecoveryConfirm,
		api.WithName("auth.recovery.confirm"),
		api.WithSummary("Reset password using a recovery token"),
		api.WithTags("auth"),
		epMW("auth.recovery.confirm"),
	); err != nil {
		return err
	}

	if err := api.Post(authGroup, "/mfa/totp/setup", svc.handleTOTPSetup,
		api.WithName("auth.mfa.totp.setup"),
		api.WithSummary("Enroll TOTP multi-factor authentication"),
		api.WithDescription("Generates an encrypted 160-bit TOTP seed and otpauth:// provisioning URI."),
		api.WithTags("auth", "mfa"),
		epMW("auth.mfa.totp.setup", session.RequireAuth()),
	); err != nil {
		return err
	}

	if err := api.Post(authGroup, "/mfa/totp/verify", svc.handleTOTPVerify,
		api.WithName("auth.mfa.totp.verify"),
		api.WithSummary("Verify a TOTP code and step up the session to AAL2"),
		api.WithTags("auth", "mfa"),
		epMW("auth.mfa.totp.verify", session.RequireAuth()),
	); err != nil {
		return err
	}

	return nil
}

func (s *Service) handleRegister(ctx context.Context, req RegisterRequest) (AuthResponse, error) {
	if err := ValidateReturnTo(req.ReturnTo, s.cfg.AllowedReturnToOrigins); err != nil {
		return AuthResponse{}, api.BadRequest("return_to URL is not permitted").
			WithType("https://butterfly.dev/problems/unsafe-redirect")
	}

	meta, _ := session.RequestMetaFromContext(ctx)
	issueOpts := issueOptsFromMeta(meta)

	res, err := s.Register(ctx, req.Email, req.Password, req.Traits, req.Tokenize, issueOpts)
	if err != nil {
		return AuthResponse{}, mapFlowError(err)
	}

	return s.buildAuthResponse(meta, req.ClientType, req.ReturnTo, res), nil
}

func (s *Service) handleLogin(ctx context.Context, req LoginRequest) (AuthResponse, error) {
	if err := ValidateReturnTo(req.ReturnTo, s.cfg.AllowedReturnToOrigins); err != nil {
		return AuthResponse{}, api.BadRequest("return_to URL is not permitted").
			WithType("https://butterfly.dev/problems/unsafe-redirect")
	}

	meta, _ := session.RequestMetaFromContext(ctx)
	issueOpts := issueOptsFromMeta(meta)

	res, err := s.Login(ctx, req.Email, req.Password, req.Tokenize, issueOpts)
	if err != nil {
		return AuthResponse{}, mapFlowError(err)
	}

	return s.buildAuthResponse(meta, req.ClientType, req.ReturnTo, res), nil
}

func (s *Service) handleLogout(ctx context.Context, req LogoutRequest) (LogoutResponse, error) {
	sess, ok := session.SessionFromContext(ctx)
	if !ok {
		return LogoutResponse{}, api.Unauthorized("authentication required")
	}

	if err := s.Logout(ctx, sess, req.AllDevices); err != nil {
		return LogoutResponse{}, mapFlowError(err)
	}

	if meta, ok := session.RequestMetaFromContext(ctx); ok && meta.Writer != nil && meta.UsedCookie {
		s.sessions.ClearBrowserCookies(meta.Writer)
	}

	return LogoutResponse{LoggedOut: true}, nil
}

func (s *Service) handleWhoAmI(ctx context.Context, req WhoAmIRequest) (*session.Session, error) {
	sess, ok := session.SessionFromContext(ctx)
	if !ok {
		return nil, api.Unauthorized("authentication required")
	}
	cp := *sess
	if req.Tokenize {
		if _, err := s.sessions.Tokenize(ctx, &cp); err != nil {
			return nil, mapFlowError(err)
		}
	}
	return &cp, nil
}

func (s *Service) handleVerifyRequest(ctx context.Context, req VerifyRequestPayload) (StatusResponse, error) {
	if err := s.RequestVerification(ctx, req.Email); err != nil {
		return StatusResponse{}, mapFlowError(err)
	}
	return StatusResponse{
		Status:  "sent",
		Message: "If an account with that email exists, a verification message has been sent.",
	}, nil
}

func (s *Service) handleVerifyConfirm(ctx context.Context, req VerifyConfirmPayload) (StatusResponse, error) {
	if _, err := s.ConfirmVerification(ctx, req.Token); err != nil {
		return StatusResponse{}, mapFlowError(err)
	}
	return StatusResponse{
		Status:  "verified",
		Message: "Email address verified successfully.",
	}, nil
}

func (s *Service) handleRecoveryRequest(ctx context.Context, req RecoveryRequestPayload) (StatusResponse, error) {
	if err := s.RequestRecovery(ctx, req.Email); err != nil {
		return StatusResponse{}, mapFlowError(err)
	}
	return StatusResponse{
		Status:  "sent",
		Message: "If an account with that email exists, password recovery instructions have been sent.",
	}, nil
}

func (s *Service) handleRecoveryConfirm(ctx context.Context, req RecoveryConfirmPayload) (StatusResponse, error) {
	if err := s.ConfirmRecovery(ctx, req.Token, req.NewPassword); err != nil {
		return StatusResponse{}, mapFlowError(err)
	}
	return StatusResponse{
		Status:  "recovered",
		Message: "Password updated and all previous sessions revoked.",
	}, nil
}

func (s *Service) handleTOTPSetup(ctx context.Context, _ api.Empty) (*TOTPSetupResult, error) {
	user, ok := session.IdentityFromContext(ctx)
	if !ok {
		return nil, api.Unauthorized("authentication required")
	}
	res, err := s.SetupTOTP(ctx, user)
	if err != nil {
		return nil, mapFlowError(err)
	}
	return res, nil
}

func (s *Service) handleTOTPVerify(ctx context.Context, req TOTPVerifyRequest) (AuthResponse, error) {
	sess, ok := session.SessionFromContext(ctx)
	if !ok {
		return AuthResponse{}, api.Unauthorized("authentication required")
	}
	res, err := s.VerifyTOTP(ctx, sess, req.Code, req.Tokenize)
	if err != nil {
		return AuthResponse{}, mapFlowError(err)
	}

	meta, _ := session.RequestMetaFromContext(ctx)
	clientType := req.ClientType
	if clientType == "" && meta != nil && meta.UsedCookie {
		clientType = session.ClientModeBrowser
	}
	return s.buildAuthResponse(meta, clientType, "", res), nil
}

func (s *Service) buildAuthResponse(meta *session.RequestMeta, clientType session.ClientMode, returnTo string, res *AuthResult) AuthResponse {
	mode := resolveClientMode(meta, clientType)
	out := AuthResponse{
		Identity:    res.Identity,
		Session:     res.Session,
		Tokenized:   res.Tokenized,
		MFARequired: res.MFARequired,
		ReturnTo:    returnTo,
	}

	if mode == session.ClientModeBrowser {
		if meta != nil && meta.Writer != nil {
			s.sessions.SetBrowserCookies(meta.Writer, res.Session)
		}
		out.CSRFToken = res.Session.CSRFToken
	} else {
		out.SessionToken = res.Session.Token
	}
	return out
}

func resolveClientMode(meta *session.RequestMeta, explicit session.ClientMode) session.ClientMode {
	if explicit == session.ClientModeBrowser || explicit == session.ClientModeAPI {
		return explicit
	}
	if meta != nil && meta.Request != nil {
		if strings.EqualFold(strings.TrimSpace(meta.Request.Header.Get("X-Client-Type")), string(session.ClientModeBrowser)) {
			return session.ClientModeBrowser
		}
		if meta.UsedCookie {
			return session.ClientModeBrowser
		}
	}
	return session.ClientModeAPI
}

func issueOptsFromMeta(meta *session.RequestMeta) session.IssueOptions {
	if meta == nil {
		return session.IssueOptions{}
	}
	return session.IssueOptions{
		IPAddress: meta.IPAddress,
		UserAgent: meta.UserAgent,
	}
}

func mapFlowError(err error) error {
	switch {
	case errors.Is(err, identity.ErrDuplicateIdentifier):
		return api.Conflict("an account with this email already exists").
			WithType("https://butterfly.dev/problems/duplicate-identity")
	case errors.Is(err, identity.ErrInvalidIdentifier), errors.Is(err, ErrEmailHeaderInjected):
		return api.BadRequest("invalid email or input characters")
	case errors.Is(err, ErrWeakPassword):
		fe := api.NewFieldErrors()
		fe.Add("password", err.Error())
		return fe
	case errors.Is(err, ErrInvalidCredentials):
		return api.Unauthorized("invalid email or password").
			WithType("https://butterfly.dev/problems/invalid-credentials")
	case errors.Is(err, ErrIdentityDisabled), errors.Is(err, session.ErrIdentityInactive):
		return api.Forbidden("this account is disabled").
			WithType("https://butterfly.dev/problems/identity-disabled")
	case errors.Is(err, ErrInvalidFlowToken):
		return api.BadRequest("token is invalid, expired, or has already been used").
			WithType("https://butterfly.dev/problems/invalid-flow-token")
	case errors.Is(err, ErrTOTPNotConfigured):
		return api.BadRequest("TOTP MFA is not configured for this account").
			WithType("https://butterfly.dev/problems/totp-not-configured")
	case errors.Is(err, ErrTOTPAlreadyConfigured):
		return api.Forbidden("multi-factor authentication (AAL2) is required to reconfigure TOTP").
			WithType("https://butterfly.dev/problems/aal2-required")
	case errors.Is(err, ErrInvalidTOTPCode):
		return api.Unauthorized("invalid or already-used TOTP verification code").
			WithType("https://butterfly.dev/problems/invalid-totp-code")
	case errors.Is(err, ErrUnsafeReturnTo):
		return api.BadRequest("return_to URL is not permitted").
			WithType("https://butterfly.dev/problems/unsafe-redirect")
	case errors.Is(err, session.ErrUnauthenticated):
		return api.Unauthorized("authentication required")
	default:
		return err
	}
}
