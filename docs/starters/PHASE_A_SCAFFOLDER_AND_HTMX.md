# Phase A — Scaffolder CLI, HTMX Bridge & Level 0 (`minimal`)

> **Master Roadmap:** [ROADMAP.md](./ROADMAP.md)
> **Goal:** Ship the standalone `butterfly` project scaffolder CLI (`cmd/butterfly`), the stdlib `html/template` + HTMX web layer (`web/htmx`), and the Level 0 `minimal` starter (`--template htmx` and `--template headless`), verified end-to-end by an automated Scaffold Smoke Gate.

---

## Scope & Design Decisions

1. **Zero Delimiter Collisions in Scaffolds:** Project scaffold templates use `[[ ... ]]` delimiters in `text/template` so generated Go `html/template` files can contain normal `{{ ... }}` syntax without escaping hacks.
2. **Pure OpenAPI 3.1 Preservation:** HTML pages, HTMX fragments, and static assets are registered on Butterfly's `api.Router` with `api.WithExcludeOpenAPI()` so `/openapi.json` stays strictly typed for Flutter/Angular SDK generation.
3. **Zero-CDN, Strict-CSP HTMX:** `web/htmx` embeds vendored `htmx.min.js`, a tiny `butterfly-htmx.js` helper (CSRF header injection + `422` swap behavior), and clean base CSS served locally under `/static/`, enabling a strict `script-src 'self'` CSP with no inline scripts and 100% offline local development.
4. **Offline-Testable Generated Modules:** `butterfly startproject` supports `--butterfly-replace <path>` (optional, omitted for published releases) so both local framework development and CI's Scaffold Smoke Gate can compile and test freshly generated standalone Go modules with zero network access.

```mermaid
flowchart LR
    A1["Slice A.1<br/>Router & Session Hooks<br/>(api, openapi, auth/session)"] --> A2["Slice A.2<br/>HTMX Web Bridge<br/>(web/htmx)"]
    A2 --> A3["Slice A.3<br/>Starter Registry &<br/>minimal Templates"]
    A3 --> A4["Slice A.4<br/>cmd/butterfly CLI &<br/>Scaffold Smoke Gate"]
```

---

## Cross-Cutting Baseline Skills (`.agents/skills`)

Apply across every slice in Phase A:
* **Go Engineering:** `golang-code-style`, `golang-naming`, `golang-safety`, `golang-error-handling`, `golang-context`, `golang-modernize`, `golang-testing`, `golang-stretchr-testify`
* **Security:** `performing-csrf-attack-simulation`, `testing-for-xss-vulnerabilities`, `performing-security-headers-audit`, `performing-directory-traversal-testing`

---

## Slice A.1 — Core Router & Session Hooks (`api/`, `openapi/`, `auth/session/`)

* **Skills:** `golang-structs-interfaces`, `golang-security`, `golang-swagger` | *Security Verification:* `performing-csrf-attack-simulation`
* **Goal:** Add two surgical, backward-compatible hooks to the core framework so HTML/HTMX apps integrate cleanly without duplicating auth or polluting OpenAPI specs.
* **Deliverables:**
  * `api/router.go`:
    * Add `ExcludeOpenAPI bool` to `api.RouteMeta`.
    * Add `api.WithExcludeOpenAPI() RouteOption` (and group-level helper or route option pass-through).
  * `openapi/generator.go`:
    * Skip routes where `rt.ExcludeOpenAPI` is `true` during `openapi.Generate`.
  * `auth/session/middleware.go` & `auth/session/session.go`:
    * Add `CSRFTokenFromContext(ctx context.Context) string` convenience helper reading `SessionFromContext(ctx).CSRFToken`.
    * Extend browser CSRF extraction so `X-CSRF-Token` / `X-XSRF-Token` headers remain primary, with a safe fallback to form field `_csrf` **only** when `Content-Type` is `application/x-www-form-urlencoded` or `multipart/form-data` (supporting progressive-enhancement HTML `<form>` posts while keeping constant-time `VerifyCSRF` enforcement).
* **Exit Criteria:**
  * Existing `go test -race ./...` remains 100% green.
  * New unit tests verify:
    * Routes marked `api.WithExcludeOpenAPI()` still appear in `router.Routes()` and serve traffic, but are omitted from `openapi.Generate`.
    * Cookie-authenticated `POST` with valid `_csrf` form field passes; missing/tampered `_csrf` returns `403` RFC 9457 `csrf-invalid`; JSON `POST` without header still rejects `_csrf` fallback.

---

## Slice A.2 — HTMX & Server-Rendered HTML Bridge (`web/htmx/`)

* **Skills:** `golang-structs-interfaces`, `golang-error-handling`, `golang-security` | *Security Verification:* `testing-for-xss-vulnerabilities`, `performing-security-headers-audit`, `performing-csrf-attack-simulation`, `performing-clickjacking-attack-test`
* **Goal:** Provide a lightweight, stdlib-only (`html/template`) HTML/HTMX layer that bridges Butterfly's `auth/session` and RFC 9457 `api.Problem` into responsive server-rendered UIs.
* **Deliverables:**
  * `web/htmx/renderer.go`:
    * `Renderer` built on `html/template` + `fs.FS`: pairs a base layout template (`layouts/base.html`) with per-page templates and shared partials (`partials/*.html`).
    * Pre-parses template sets at startup in production; supports optional dev reload (`WithDevReload(dir string)`) for instant template edits.
    * Built-in safe `FuncMap` (e.g., `csrfField`, `fieldErrors`, `hasError`, `formatTime`, `dict`, plus extensible custom funcs).
    * `RenderPage(w, r, status, pageName, data)` — renders full layout on normal browser navigation, or automatically renders the `"content"` block when `IsHTMX(r)` and not boosted (optional convenience) / explicit `RenderPartial(w, r, status, partialName, data)`.
  * `web/htmx/headers.go`:
    * Request helpers: `IsHTMX(r)`, `IsBoosted(r)`, `Target(r)`, `CurrentURL(r)`.
    * Response helpers: `SetTrigger`, `SetTriggerAfterSwap`, `SetRetarget`, `SetReswap`, `SetPushURL`, `SetRefresh`, and `Redirect(w, r, url)` (sets `HX-Redirect` + `200` for HTMX requests, `http.StatusSeeOther` `303` for normal browser requests).
  * `web/htmx/errors.go`:
    * `FormState` & `ExtractProblem(err error)` mapping `*api.Problem` (`Detail`, `Status`, `Errors map[string][]string`) into template-friendly struct fields.
    * `RenderValidationError(w, r, partialName, data, err)` writing `422 Unprocessable Entity` with inline field errors so HTMX swaps the invalid form fragment cleanly.
  * `web/htmx/middleware.go`:
    * `SecurityHeaders(opts...)` middleware for HTML/static route groups overriding the strict API `default-src 'none'` CSP with an HTML-safe strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`).
    * `RequireAuth(loginURL string)` browser guard redirecting unauthenticated requests via `Redirect(w, r, loginURL+"?next=...")` (strictly validating `next` is a safe relative path to prevent open redirects).
  * `web/htmx/assets.go` & `web/htmx/static/`:
    * Embedded vendored `htmx.min.js` (pinned version + license notice in `NOTICE`), tiny `butterfly-htmx.js` (auto-attaches `X-CSRF-Token` from `butterfly_csrf` cookie on `htmx:configRequest`, enables swapping `422` responses, handles toast events), and a clean, lightweight `butterfly.css` base stylesheet.
    * `MountStatic(r *api.Router, prefix string)` mounting embedded assets with `api.WithExcludeOpenAPI()` and cache headers.
* **Exit Criteria:**
  * Unit & HTTP tests verify layout vs. partial rendering, auto-escaping against XSS payloads, `422` RFC 9457 form error binding, `HX-Trigger`/`HX-Redirect` headers, open-redirect rejection in `RequireAuth`, strict HTML CSP headers, and `/static/htmx.min.js` serving.

---

## Slice A.3 — Starter Registry, Scaffold Engine & Level 0 `minimal` (`starters/`)

* **Skills:** `golang-project-layout`, `golang-testing`, `golang-documentation` | *Security Verification:* `performing-directory-traversal-testing`, `hardening-docker-containers-for-production`
* **Goal:** Build the reusable scaffold engine and embed Butterfly's first official starter (`minimal`) in both `htmx` and `headless` template modes.
* **Deliverables:**
  * `starters/registry.go`:
    * `Starter` metadata struct (`Name`, `Level`, `Title`, `Summary`, `Templates []string`, `FS fs.FS`).
    * Built-in registry (`List()`, `Get(name)`) sorted by graded `Level`.
  * `starters/scaffold.go`:
    * `Options` (`ProjectName`, `ModulePath`, `Starter`, `Template`, `OutputDir`, `ButterflyModule`, `ButterflyReplace`, `Force`).
    * Input validation: strict project/module name validation, path-traversal protection ensuring no generated file escapes `OutputDir`, refuses to overwrite non-empty directory unless `Force: true`.
    * `Scaffold(opts)` walking embedded `common/` + `<template>/` trees, rendering `.tmpl` files with `[[ ... ]]` delimiters, stripping `.tmpl` suffix, and preserving executable bits where needed.
    * `ScaffoldApp(opts)` for `startapp <name>` generating a clean pluggable `app.App` package (`app.go`, `migrations.go`, `handlers.go`, `app_test.go`, plus optional HTMX partial stub).
  * `starters/minimal/` (embedded templates for Level 0):
    * **Shared (`common/`):** `go.mod.tmpl`, `main.go.tmpl`, `app.go.tmpl`, `notes_service.go.tmpl` (service layer + SQLite/Postgres migrations + `admin/` registration + `tasks/` + `storage/`), `notes_api.go.tmpl` (`/api/v1/notes` pure typed JSON/OpenAPI handlers), `seed.go.tmpl` (`seed` CLI subcommand), `app_test.go.tmpl`, `Makefile.tmpl`, `Dockerfile.tmpl`, `.gitignore.tmpl`, `README.md.tmpl`.
    * **`headless/`:** API-focused wiring + OpenAPI export instructions for Flutter/Angular clients.
    * **`htmx/`:** Wires `web/htmx` (`MountStatic`, `SecurityHeaders`, `Renderer`), adds `notes_web.go.tmpl` + `templates/` (base layout, auth login/register pages using `auth/flow` + browser cookies, interactive Notes list with HTMX create/edit/delete, inline RFC 9457 `422` validation errors, and `HX-Trigger` toasts) — all calling the exact same `NotesService` as `/api/v1/notes`.
* **Exit Criteria:**
  * Scaffold unit tests verify path traversal rejection, non-empty dir guard, `[[ ... ]]` rendering without touching `{{ ... }}` HTML templates, and deterministic file trees for both `minimal/headless` and `minimal/htmx`.

---

## Slice A.4 — Standalone Global CLI (`cmd/butterfly/`) & Scaffold Smoke Gate

* **Skills:** `golang-cli`, `golang-spf13-cobra`, `golang-testing`, `golang-stretchr-testify`
* **Goal:** Ship the installable `butterfly` binary and an automated end-to-end smoke suite proving every generated project builds and passes all quality checks out of the box.
* **Deliverables:**
  * `cmd/butterfly/main.go` & `cmd/butterfly/commands.go`:
    * `butterfly starters` — tabular list of graded starters (`LEVEL`, `NAME`, `TEMPLATES`, `DESCRIPTION`).
    * `butterfly startproject <project-name>`
      * Flags: `--starter` (default `minimal`), `--template` (default `htmx`; accepts `htmx`, `headless`), `--module` (defaults to `<project-name>`), `--dir` (defaults to `./<project-name>`), `--butterfly-replace` (optional local path for dev/CI), `--force`.
      * Prints clear "Next steps" instructions (`cd <dir>`, `go run . migrate`, `go run . seed`, `go run . serve`).
    * `butterfly startapp <app-name>`
      * Flags: `--dir` (defaults to `./internal/<app-name>`), `--template` (`htmx` | `headless`), `--force`.
      * Scaffolds a ready-to-wire `app.App` module and prints the 1-line registration snippet for `app.go`.
    * `butterfly --version`.
  * `Makefile` update: add `build-cli` target (`go build ./cmd/butterfly`).
  * `starters/smoke_test.go` (**Scaffold Smoke Gate**):
    * For each template in `{headless, htmx}`:
      1. Invokes `startproject` into `t.TempDir()` with `--butterfly-replace <repoRoot>`.
      2. Runs `go test -race ./...` inside the generated module.
      3. Runs `go run . migrate`, `go run . seed`, `go run . check`, and `go run . openapi export`.
      4. Parses the exported OpenAPI 3.1 JSON and asserts:
         * All `/api/v1/notes` and `/auth/*` routes are present and valid.
         * Zero HTML/HTMX (`/`, `/login`, `/notes`, `/static/*`) routes leak into `openapi.json`.
    * Also invokes `startapp billing` inside a generated project and verifies `go test ./...` passes.
* **Exit Criteria:**
  * `go test -race ./...` and `go vet ./...` pass across the entire Butterfly repository including the full Scaffold Smoke Gate.
  * Manual sanity run of `butterfly startproject demo --starter minimal --template htmx` boots cleanly and allows register -> login -> create/delete notes in the browser with zero external services.

---

## Verification Checklist Before Closing Phase A

- [x] `go test -race ./...` green (including `starters/smoke_test.go`)
- [x] `go vet ./...` green
- [x] Generated `minimal` (`htmx` and `headless`) OpenAPI specs are identical on `/api/v1/*` and free of HTML routes
- [x] Security audit verified: HTML CSP `script-src 'self'`, CSRF enforced on browser mutations, open-redirect blocked on `RequireAuth`, template auto-escaping verified against XSS
- [x] Update [ROADMAP.md](./ROADMAP.md) Phase A status to **Done** and draft `PHASE_B_DTC_STARTER.md`
