# Butterfly Implementation Plan

**Butterfly** is a single-binary, headless, batteries-included Go API framework (`go 1.27.4`) built for modern front-end clients such as **Flutter** and **Angular**. It pairs **Django 6.1's** developer experience (pluggable apps, migrations, system checks, management CLI, tasks, storage, cache, test harness) with **Ory Kratos & Hydra's** battle-tested headless authentication architecture, licensed under **Apache 2.0** with full attribution.

---

## Architectural Principles & Guardrails

1. **SQLite-First, PostgreSQL-Ready:** Zero-config local development and single-binary deployment using pure-Go SQLite (`modernc.org/sqlite` with WAL mode, `PRAGMA foreign_keys = ON`, `busy_timeout`, and write-pool serialization), with a first-class PostgreSQL (`pgx/v5`) dialect option toggled via config (`DATABASE_URL`).
2. **Headless & Client-First (Flutter + Angular):**
   * Native OpenAPI 3.1 generation from Go handler types (enabling zero-drift Dart & TypeScript SDK generation).
   * RFC 9457 (`application/problem+json`) structured errors with field-level validation details.
   * Dual-mode auth flows: HttpOnly cookies + CSRF for Angular (`browser`), Bearer/Session tokens + JWT tokenization for Flutter (`api`).
3. **Idiomatic Go (No Hidden Global State):** Explicit `context.Context` everywhere, dependency injection through the app container, zero metaclass/reflection ORM magic.
4. **Heavy, Explicit Attribution (Apache 2.0):** Every file adapted from `refs/kratos` or `refs/hydra` retains Ory Corp's copyright header, Apache 2.0 notice, and a clear modification note, backed by the root [NOTICE](../NOTICE).
5. **Sequential Vertical Slices:** Every slice ships with unit/integration tests and leaves the repository green and runnable.

```mermaid
flowchart LR
    W0["Wave 0: Foundation"] --> W1["Wave 1: Kernel, HTTP & OpenAPI"]
    W1 --> W2["Wave 2: SQLite/PG DB & Migrations"]
    W2 --> W3["Wave 3: Ory-Inspired Auth"]
    W3 --> W4["Wave 4: Django Batteries"]
    W4 --> W5["Wave 5: Headless Admin & Starter"]
```

---

## Cross-Cutting Baseline Skills (`.agents/skills`)

Apply these baseline skills across **every wave and slice**:
* **Go Engineering:** `golang-code-style`, `golang-naming`, `golang-safety`, `golang-error-handling`, `golang-context`, `golang-modernize`
* **Testing & Quality:** `golang-testing`, `golang-stretchr-testify`, `golang-lint`, `golang-documentation`, `golang-dependency-management`

---

## Wave 0 — Project Foundation & Engineering Standards

### Slice 0.1: Repo Skeleton, Config & Logging
* **Skills:** `golang-project-layout`, `golang-spf13-viper`, `golang-samber-slog`, `golang-observability`, `golang-continuous-integration`, `golang-popular-libraries` | *Security/CI:* `implementing-secrets-scanning-in-ci-cd`, `integrating-sast-into-github-actions-pipeline`, `securing-github-actions-workflows`
* **Goal:** Establish clean Go package conventions, typed configuration, structured logging, and attribution templates.
* **Deliverables:**
  * `config/` — Typed config structs loaded from defaults -> config file -> env vars (`BUTTERFLY_*`), with validation.
  * `log/` — `log/slog` setup (pretty console in dev, structured JSON in prod, request-scoped logger in `context.Context`).
  * `docs/ATTRIBUTION_HEADER.txt` — Standard Apache 2.0 + Ory Corp attribution header template for adapted files.
  * `Makefile` — `test`, `test-race`, `vet`, `lint`, `test-postgres` targets.
* **Exit Criteria:** `go test -race ./...` passes; config loading and env overrides verified with unit tests.

---

## Wave 1 — Core Application Kernel, HTTP API & System Checks

### Slice 1.1: Pluggable App Registry & Lifecycle (`app/`)
* **Skills:** `golang-structs-interfaces`, `golang-design-patterns`, `golang-dependency-injection`, `golang-concurrency`
* **Reference:** `refs/django/django/apps`
* **Goal:** Allow framework batteries and user features to plug in as self-contained apps.
* **Deliverables:**
  * `app.App` interface (`Name() string`, optional hooks: `RegisterRoutes`, `RegisterMigrations`, `RegisterChecks`, `RegisterCommands`, `Ready(ctx)`, `Shutdown(ctx)`).
  * `app.Engine` container managing ordered startup, graceful shutdown (`SIGINT`/`SIGTERM`), and dependency wiring.
* **Exit Criteria:** Test app registers lifecycle hooks, boots in deterministic order, and shuts down cleanly.

### Slice 1.2: System Check Framework (`checks/`)
* **Skills:** `golang-structs-interfaces`, `golang-error-handling`, `golang-security` | *Security Audit:* `performing-security-headers-audit`, `testing-cors-misconfiguration`, `testing-for-sensitive-data-exposure`
* **Reference:** `refs/django/django/core/checks`
* **Goal:** Catch misconfigurations before traffic is served (startup and `--deploy` mode).
* **Deliverables:**
  * `checks.Registry` with severity levels (`Info`, `Warning`, `Error`, `Critical`), check IDs (e.g., `security.E001`), tags (`security`, `database`, `auth`), and `DeployOnly` flag.
  * Built-in baseline checks (secret key entropy, debug mode in prod, permissive CORS wildcard with credentials).
* **Exit Criteria:** Failing `Error`/`Critical` checks abort startup; `--deploy` runs production-only checks.

### Slice 1.3: HTTP Router, Typed Handlers, RFC 9457 Errors & Middleware (`api/`, `middleware/`)
* **Skills:** `golang-structs-interfaces`, `golang-error-handling`, `golang-samber-slog`, `golang-security` | *Security Verification:* `performing-security-headers-audit`, `testing-cors-misconfiguration`, `testing-for-host-header-injection`, `testing-api-for-mass-assignment-vulnerability`, `testing-api-security-with-owasp-top-10`, `testing-for-sensitive-data-exposure`
* **Reference:** `refs/django/django/middleware`, `refs/django/django/core/validators.py`, Ory `herodot` patterns
* **Goal:** Ergonomic, type-safe JSON APIs with consistent validation errors for Flutter/Angular.
* **Deliverables:**
  * `api.Router` built on Go's `net/http` `ServeMux` with route groups, URL prefixing/versioning (`/api/v1`), and reverse route lookup by name.
  * Generic typed handler wrapper (`api.Handle[Req, Resp]`) that decodes path/query/JSON body, runs struct/custom validation, and encodes JSON responses.
  * `api.Problem` (RFC 9457 `application/problem+json`) with field-level `errors` map.
  * Core middleware stack: Request ID, Structured Access Log, Panic Recovery, Security Headers, CORS (configurable origins/credentials for Angular), Compression, and Max Body Size.
* **Exit Criteria:** End-to-end HTTP tests verify typed decoding, RFC 9457 validation payloads, CORS preflight, and panic recovery.

### Slice 1.4: First-Class OpenAPI 3.1 & Management CLI (`openapi/`, `cli/`)
* **Skills:** `golang-cli`, `golang-spf13-cobra`, `golang-spf13-viper`, `golang-swagger`, `golang-documentation`
* **Reference:** `refs/django/django/core/management`
* **Goal:** Single unified CLI and automatic OpenAPI 3.1 schema generation from registered routes.
* **Deliverables:**
  * `openapi/` — Reflects registered `api.Handle[Req, Resp]` types into a valid OpenAPI 3.1 JSON document served at `/openapi.json` (configurable).
  * `cli/` — `spf13/cobra`-based CLI where apps register subcommands, shipping with `serve`, `check [--deploy]`, `routes`, and `openapi export`.
* **Exit Criteria:** `butterfly openapi export` produces a valid OpenAPI 3.1 spec matching all registered routes; `butterfly routes` prints the route table.

---

## Wave 2 — SQLite-First Database Layer & Migrations (with Postgres Option)

### Slice 2.1: Dialect-Aware DB Core & Transactions (`db/`)
* **Skills:** `golang-database`, `golang-context`, `golang-concurrency`, `golang-error-handling`, `golang-performance` | *Security Verification:* `exploiting-sql-injection-vulnerabilities`, `exploiting-race-condition-vulnerabilities`
* **Reference:** `refs/django/django/db/transaction.py`
* **Goal:** Seamless SQLite default + PostgreSQL option behind one clean Go interface.
* **Deliverables:**
  * `db.Dialect` (`SQLite`, `Postgres`) with placeholder rebinding (`?` <-> `$1`) and driver setup:
    * **SQLite (default):** `modernc.org/sqlite` (pure Go, no CGO), auto-enabling `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=5000`, `PRAGMA synchronous=NORMAL`, and separate read/write pool tuning to avoid `SQLITE_BUSY`.
    * **PostgreSQL (option):** `github.com/jackc/pgx/v5/stdlib` activated via `postgres://` DSN.
  * `db.Atomic(ctx, fn)` with nested savepoint support and `db.OnCommit(ctx, fn)` hooks that fire **only** after the outermost transaction commits.
* **Exit Criteria:** Unit tests prove `Atomic` rollback, nested savepoints, `OnCommit` firing/suppression, and concurrent SQLite writes without `SQLITE_BUSY`.

### Slice 2.2: Migration Engine & CLI (`db/migrate/`)
* **Skills:** `golang-database`, `golang-cli`, `golang-spf13-cobra`, `golang-data-structures`
* **Reference:** `refs/django/django/db/migrations`
* **Goal:** Django-style app-scoped migration graph that works cleanly on both SQLite and Postgres.
* **Deliverables:**
  * `migrate.Migration` struct (`App`, `ID`, `Dependencies`, `UpSQL`/`DownSQL` per dialect or shared SQL, or Go `UpFn`/`DownFn`).
  * Topological dependency resolver + `butterfly_migrations` tracking table.
  * CLI subcommands: `migrate`, `migrate --rollback <n>`, `migrate --status`.
  * System check (`database.E001`) warning/erroring on unapplied migrations.
* **Exit Criteria:** Multi-app dependent migrations apply and roll back cleanly on SQLite (and Postgres when `TEST_POSTGRES_URL` is set).

### Slice 2.3: Pagination, Filtering & Test Harness (`api/pagination/`, `testkit/`)
* **Skills:** `golang-database`, `golang-testing`, `golang-stretchr-testify`, `golang-data-structures` | *Security Verification:* `exploiting-sql-injection-vulnerabilities`
* **Reference:** `refs/django/django/core/paginator.py`, `refs/django/django/test`
* **Goal:** Standardized list endpoints for Flutter/Angular and fast, isolated API tests.
* **Deliverables:**
  * Cursor-based pagination (opaque base64 cursors for mobile infinite scroll) and offset-based pagination envelopes.
  * Safe whitelist-based sorting/filtering helper.
  * `testkit.NewTestApp(t)` spinning up an isolated in-memory SQLite DB with migrations applied, `testkit.APIClient` (`GET`/`POST`/etc. with typed decode), and per-test rollback helpers.
* **Exit Criteria:** Integration tests run in milliseconds on in-memory SQLite with full isolation.

---

## Wave 3 — Built-In Ory-Inspired Auth Layer (Single Binary)

> **Attribution Note:** All packages in Wave 3 adapted from `refs/kratos` and `refs/hydra` will carry Ory Corp's Apache 2.0 copyright headers, modification notes, and attribution in [NOTICE](../NOTICE).

### Slice 3.1: Cryptographic Primitives (`auth/hash/`, `auth/crypto/`, `auth/jwk/`)
* **Skills:** `golang-security`, `implementing-aes-encryption-for-data-at-rest`, `implementing-jwt-signing-and-verification` | *Security Verification:* `performing-cryptographic-audit-of-application`, `testing-jwt-token-security`
* **Reference & Credit:** `refs/kratos/hash`, `refs/kratos/cipher`, `refs/hydra/jwk`, `refs/hydra/aead`
* **Goal:** Rock-solid password hashing, encryption at rest, and signing key management.
* **Deliverables:**
  * `auth/hash` — Argon2id (default) + Bcrypt with constant-time comparison and rehash-needed detection.
  * `auth/crypto` — AEAD (`XChaCha20-Poly1305` / `AES-256-GCM`) with key-rotation support for encrypting stored secrets and TOTP seeds.
  * `auth/jwk` — `EdDSA`/`ES256`/`RS256` keyset generation, encrypted persistence (SQLite/Postgres), key rotation, and public `/.well-known/jwks.json` endpoint.
* **Exit Criteria:** Full crypto test suite (including key rotation and constant-time hash verification) passes with `-race`.

### Slice 3.2: Identities & Dual-Client Sessions (`auth/identity/`, `auth/session/`)
* **Skills:** `golang-security`, `golang-database`, `implementing-jwt-signing-and-verification`, `implementing-api-key-security-controls` | *Security Verification:* `performing-csrf-attack-simulation`, `testing-jwt-token-security`, `testing-for-sensitive-data-exposure`, `exploiting-race-condition-vulnerabilities`
* **Reference & Credit:** `refs/kratos/identity`, `refs/kratos/session`
* **Goal:** Decoupled user identities and sessions that work seamlessly for both Angular and Flutter.
* **Deliverables:**
  * `auth/identity` — Identity model (`id`, `state`, `traits` JSON, `verifiable_addresses`, `credentials`), SQLite/Postgres migrations.
  * `auth/session` — Session issuance, `WhoAmI`, `AAL1`/`AAL2` assurance tracking, revocation (single & all-devices), **Session-to-JWT tokenization** (signed by `auth/jwk`), plus:
    * **Browser mode (Angular):** `HttpOnly`, `Secure`, `SameSite` cookie + CSRF token protection.
    * **API mode (Flutter):** Opaque `X-Session-Token` / `Authorization: Bearer` token.
  * `auth.Authenticator` middleware injecting `auth.Identity` + `auth.Session` into `context.Context`, plus `testkit.ForceAuthenticate`.
* **Exit Criteria:** Browser cookie+CSRF and Flutter Bearer/JWT flows both authenticate against protected routes and revoke cleanly.

### Slice 3.3: Headless Self-Service Flows & MFA (`auth/flow/`)
* **Skills:** `golang-security`, `golang-cli`, `golang-error-handling` | *Security Verification:* `testing-for-open-redirect-vulnerabilities`, `testing-for-host-header-injection`, `testing-for-email-header-injection`, `testing-for-business-logic-vulnerabilities`, `exploiting-race-condition-vulnerabilities`
* **Reference & Credit:** `refs/kratos/selfservice/flow`, `refs/kratos/otp`
* **Goal:** Complete headless JSON auth API endpoints out of the box.
* **Deliverables:**
  * JSON endpoints (automatically documented in OpenAPI 3.1):
    * `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/whoami`
    * `POST /auth/verify/request`, `POST /auth/verify/confirm` (email verification)
    * `POST /auth/recovery/request`, `POST /auth/recovery/confirm` (password reset)
    * `POST /auth/mfa/totp/setup`, `POST /auth/mfa/totp/verify` (step-up to `AAL2`)
  * CLI command: `butterfly createsuperuser`.
  * Auth system checks (`auth.E001`–`auth.W003` for cipher keys, cookie security, JWT TTLs).
* **Exit Criteria:** End-to-end tests cover signup -> verify -> login -> TOTP step-up -> recovery -> logout for both browser and API clients.

### Slice 3.4: Roles, Permissions & Object-Level Policies (`auth/perm/`)
* **Skills:** `golang-structs-interfaces`, `golang-security` | *Security Verification:* `testing-for-broken-access-control`, `testing-api-for-broken-object-level-authorization`, `testing-api-for-mass-assignment-vulnerability`
* **Reference:** `refs/django/django/contrib/auth`
* **Goal:** Declarative authorization on routes and domain objects.
* **Deliverables:**
  * Roles & permissions tables (`app.action` format, e.g., `posts.write`), user-role assignments, superuser bypass.
  * Route-level middleware (`perm.Require("posts.write")`, `perm.RequireAAL2()`) and `perm.Policy[T]` interface for object-level checks.
* **Exit Criteria:** Unauthorized requests return RFC 9457 `401`/`403`; authorized roles and object owners pass.

### Slice 3.5: OAuth2 PKCE & Refresh Token Rotation (`auth/oauth2/`)
* **Skills:** `golang-security`, `implementing-jwt-signing-and-verification` | *Security Verification:* `testing-oauth2-implementation-flaws`, `testing-for-open-redirect-vulnerabilities`, `testing-jwt-token-security`, `exploiting-race-condition-vulnerabilities`
* **Reference & Credit:** `refs/hydra/oauth2`, `refs/hydra/fosite`
* **Goal:** Standards-compliant OAuth2 PKCE for native/SPA clients and optional 3rd-party OAuth clients.
* **Deliverables:**
  * Authorization Code + **PKCE (`S256`)**, rotating refresh tokens with **reuse detection** (revoking the entire token family on replay), and token revocation endpoint.
* **Exit Criteria:** PKCE flow and refresh token reuse-detection security tests pass.

---

## Wave 4 — Django Batteries (Signing, Tasks, Mail, Storage, Cache)

### Slice 4.1: Cryptographic Signing (`signing/`)
* **Skills:** `golang-security` | *Security Verification:* `performing-cryptographic-audit-of-application`
* **Reference:** `refs/django/django/core/signing.py`
* **Goal:** Tamper-proof, expiring signed tokens for invites, magic links, and webhooks.
* **Deliverables:** `Signer` and `TimestampSigner` (HMAC-SHA256 + salt + max-age verification + key fallback list for rotation).
* **Exit Criteria:** Signature tampering, wrong salt, and expired timestamps are rejected.

### Slice 4.2: Background Tasks & Transactional Outbox (`tasks/`)
* **Skills:** `golang-concurrency`, `golang-database`, `golang-context`, `golang-observability`, `golang-error-handling` | *Security Verification:* `exploiting-race-condition-vulnerabilities`, `exploiting-insecure-deserialization`
* **Reference:** `refs/django/django/tasks`, `refs/kratos/courier`
* **Goal:** Reliable async jobs in a single binary with zero external broker required.
* **Deliverables:**
  * Typed `tasks.Definition[Payload]` + `tasks.Enqueue(ctx, payload)` (automatically honoring `db.OnCommit` when called inside a transaction).
  * Backends: `MemoryBackend` (instant/controlled execution in tests) and `DBBackend` (SQLite/Postgres table with exponential backoff retries, scheduled `run_at`, and dead-letter state).
  * In-process worker pool running inside `butterfly serve` (or standalone `butterfly worker`).
* **Exit Criteria:** Tasks enqueued inside a rolled-back transaction never run; committed tasks execute with retry semantics.

### Slice 4.3: Pluggable Mail, File Storage & Cache (`mail/`, `storage/`, `cache/`)
* **Skills:** `golang-structs-interfaces`, `golang-samber-hot`, `golang-performance`, `golang-benchmark` | *Security Verification:* `performing-directory-traversal-testing`, `auditing-aws-s3-bucket-permissions`, `testing-for-email-header-injection`, `implementing-dmarc-dkim-spf-email-security`, `exploiting-server-side-request-forgery`
* **Reference:** `refs/django/django/core/mail`, `refs/django/django/core/files/storage`, `refs/django/django/core/cache`
* **Goal:** Clean swappable interfaces for common backend I/O.
* **Deliverables:**
  * `mail/` — `ConsoleBackend`, `MemoryBackend` (for asserting sent emails in tests), `SMTPBackend`, wired into `auth/flow` verification/recovery via `tasks/`.
  * `storage/` — `LocalStorage` (dev/single-node) + `S3Storage` (S3/R2/MinIO) with **presigned upload/download URLs** for Flutter/Angular media.
  * `cache/` — `MemoryCache` (TTL + LRU) + `RedisCache` option, plus `ETag` / `If-None-Match` middleware.
* **Exit Criteria:** Auth verification emails captured in `mail.MemoryBackend` during tests; local storage upload/download and ETag `304 Not Modified` verified.

---

## Wave 5 — Headless Admin API, Real-Time & Reference Starter

### Slice 5.1: Headless Admin API & Schema Metadata (`admin/`)
* **Skills:** `golang-structs-interfaces`, `golang-security`, `golang-swagger` | *Security Verification:* `testing-for-broken-access-control`, `testing-api-for-broken-object-level-authorization`, `testing-api-for-mass-assignment-vulnerability`
* **Reference:** `refs/django/django/contrib/admin` (reimagined headless)
* **Goal:** Zero-boilerplate admin backend for Angular/Flutter admin panels.
* **Deliverables:**
  * Resource registration (`admin.Register(resource)`) exposing `/admin/meta` (JSON Schema + list/filter/search metadata) and `/admin/<resource>` CRUD endpoints guarded by staff/superuser permissions.
* **Exit Criteria:** Registered resource appears in `/admin/meta` and supports filtered CRUD with permission enforcement.

### Slice 5.2: Real-Time (SSE / WebSockets) & Rate Limiting (`realtime/`, `middleware/ratelimit/`)
* **Skills:** `golang-concurrency`, `golang-context`, `golang-performance`, `implementing-api-rate-limiting-and-throttling` | *Security Verification:* `testing-websocket-api-security`, `exploiting-race-condition-vulnerabilities`
* **Goal:** Push updates to Flutter/Angular clients and protect auth/API endpoints from abuse.
* **Deliverables:**
  * Auth-aware Server-Sent Events (SSE) & WebSocket hub with per-user/channel topics.
  * Token-bucket rate limiter middleware (in-memory default, Redis-ready) pre-wired on auth endpoints.
* **Exit Criteria:** Authenticated SSE stream delivers events and cleans up on disconnect; rate limiter returns `429 Too Many Requests` with `Retry-After`.

### Slice 5.3: Starter Example & Client Codegen Verification (`examples/starter/`)
* **Skills:** `golang-project-layout`, `golang-documentation`, `golang-testing`, `golang-benchmark` | *Security & Packaging:* `testing-api-security-with-owasp-top-10`, `hardening-docker-containers-for-production`, `performing-container-image-hardening`, `scanning-containers-with-trivy-in-cicd`
* **Goal:** Prove the full framework end-to-end as a real headless backend.
* **Deliverables:**
  * Complete single-binary example app (custom domain app + built-in auth + tasks + storage + admin) running out of the box on SQLite and switchable to Postgres via `DATABASE_URL`.
  * Generated `openapi.json` verified for clean TypeScript (Angular) and Dart (Flutter) client generation.
* **Exit Criteria:** `go run ./examples/starter migrate && go run ./examples/starter serve` boots cleanly from scratch with zero external dependencies.

---

## Verification Strategy Across All Waves

* **Default CI (Zero External Services):** `go test -race ./...` runs every unit and integration test against in-memory SQLite.
* **Postgres Parity Gate:** `TEST_POSTGRES_URL=... go test -race ./db/... ./auth/... ./tasks/...` validates dialect parity against PostgreSQL.
* **Security & Deploy Gate:** `butterfly check --deploy` + `go vet ./...` verified in every wave.
