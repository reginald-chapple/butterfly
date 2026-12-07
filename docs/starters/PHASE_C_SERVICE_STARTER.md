# Phase C — Level 2: Service Booking (`service`) & Time-Based Scheduling Primitive

> **Master Roadmap:** [ROADMAP.md](./ROADMAP.md)
> **Prerequisite:** [Phase B](./PHASE_B_DTC_STARTER.md) (Done)
> **Goal:** Ship Butterfly's Level 2 appointment and service-booking starter (`butterfly startproject myclinic --starter service --template htmx|headless`) powered by a reusable `commerce/scheduling` primitive, while reusing Phase B's `commerce/money`, `commerce/payments`, and `commerce/holds`.

---

## Scope & Design Decisions

1. **Reuse Phase B Primitives Without Duplication:**
   * `commerce/money` computes all service prices, add-ons, deposits, package credits, and cancellation fees in exact minor units.
   * `commerce/payments` handles deposits or full prepayment via `DevGateway` locally and `StripeGateway` in production (`commerce.E001` deploy check).
   * `commerce/holds` reserves appointment slots (`resource_type = "slot"`, `resource_key = "<provider_id>:<slot_start_utc>"`, `TotalCapacity = 1`) during checkout so two customers cannot race for the same time window.
2. **Timezone & DST-Safe Scheduling Engine (`commerce/scheduling/`):**
   * Weekly provider availability rules and date overrides/blackouts are stored in the provider's IANA timezone (e.g., `America/New_York`) and materialized into exact UTC instants for slot generation, overlap checks, and storage.
   * Prep and cleanup buffers (`BufferBefore`, `BufferAfter`) extend the effective blocked interval around booked appointments so back-to-back bookings never collide.
3. **Multi-Role Staff Portal with `auth/perm` RBAC:**
   * Customers can browse services, pick slots, book/reschedule/cancel their own appointments (strict BOLA `403` on other customers' bookings).
   * Staff members holding `booking.manage` access the staff schedule portal (`/staff/schedule` and `/api/v1/staff/bookings/*`) to view daily schedules, check in clients, mark no-shows, and edit availability.
4. **Headless OpenAPI 3.1 Parity:**
   * `/api/v1/*` exposes typed JSON endpoints (`services`, `providers`, `slots`, `bookings`, `packages`, `staff/bookings`), while `/*` serves the HTMX slot picker and staff portal under `ExcludeOpenAPI()` + `htmx.SecurityHeaders()`.

```mermaid
flowchart LR
    C1["Slice C.1<br/>commerce/scheduling<br/>(Rules, Buffers, DST Slots)"] --> C2["Slice C.2<br/>commerce/scheduling<br/>(Booking Exclusion & Policies)"]
    C2 --> C3["Slice C.3<br/>service Common Domain,<br/>API, Staff RBAC & Seed"]
    C3 --> C4["Slice C.4<br/>service HTMX Slot Picker,<br/>Staff Portal & Smoke Gate"]
```

---

## Cross-Cutting Baseline Skills (`.agents/skills`)

Apply across every slice in Phase C:
* **Go Engineering:** `golang-code-style`, `golang-naming`, `golang-safety`, `golang-error-handling`, `golang-context`, `golang-database`, `golang-concurrency`, `golang-testing`, `golang-stretchr-testify`
* **Security & Booking Integrity:** `testing-for-business-logic-vulnerabilities`, `exploiting-race-condition-vulnerabilities`, `testing-api-for-broken-object-level-authorization`, `testing-for-broken-access-control`, `performing-csrf-attack-simulation`, `testing-for-xss-vulnerabilities`

---

## Slice C.1 — Availability Rules, Buffers & Timezone-Aware Slot Generation (`commerce/scheduling/`)

* **Skills:** `golang-structs-interfaces`, `golang-safety`, `golang-error-handling`, `golang-testing`
* **Goal:** Generate deterministic, DST-safe bookable slots from weekly availability schedules, date overrides, blackout windows, service durations, and prep/cleanup buffers.
* **Deliverables:**
  * `commerce/scheduling/schedule.go`:
    * Types: `WeeklyRule` (`Weekday`, `StartMinute`, `EndMinute`), `DateOverride` (`Date`, `Available`, `StartMinute`, `EndMinute`), `Interval` (`Start`, `End` in UTC), `SlotRequest` (`ProviderID`, `Timezone`, `From`, `To`, `Duration`, `Step`, `BufferBefore`, `BufferAfter`, `MinLeadTime`), `Slot`.
    * `GenerateSlots(req SlotRequest, rules []WeeklyRule, overrides []DateOverride, busy []Interval) ([]Slot, error)`:
      * Evaluates local dates in `time.LoadLocation(req.Timezone)` cleanly across spring-forward (23h) and fall-back (25h) DST transitions.
      * Applies date overrides/blackouts over weekly rules, enforces `MinLeadTime`, and subtracts `busy` intervals expanded by `BufferBefore` / `BufferAfter`.
* **Exit Criteria:**
  * Table-driven tests verify spring-forward and fall-back DST days, overlapping busy intervals with prep/cleanup buffers, multi-day windows, date blackout overrides, and invalid timezone rejection.

---

## Slice C.2 — Concurrent Slot Exclusion & Cancellation/Reschedule Policies (`commerce/scheduling/`)

* **Skills:** `golang-database`, `golang-concurrency`, `golang-context`, `golang-error-handling` | *Security Verification:* `exploiting-race-condition-vulnerabilities`
* **Goal:** Guarantee zero double-bookings under concurrent requests on SQLite WAL and PostgreSQL, and codify cancellation/reschedule fee policies.
* **Deliverables:**
  * `commerce/scheduling/policy.go`:
    * `CancellationPolicy` (`FreeCancelBefore`, `LateFeeBps`, `AllowRescheduleBefore`) computing deterministic fee vs. refund splits via `commerce/money`.
  * `commerce/scheduling/store.go`:
    * Dialect-safe migration (`commerce_booking_locks` or provider interval lock helper) working alongside `commerce/holds` (`pg_advisory_xact_lock` on Postgres, serialized writer on SQLite WAL) so overlapping intervals `[start - bufferBefore, end + bufferAfter)` for the same `provider_id` can never both commit.
* **Exit Criteria:**
  * Concurrency test spawns 10 goroutines booking overlapping slots for the same staff member on SQLite WAL: **exactly 1 succeeds** and 9 fail with `ErrSlotConflict` (plus optional `TEST_POSTGRES_URL` parity test).

---

## Slice C.3 — Level 2 `service` Starter: Domain, Migrations, Headless API, RBAC & Seed (`starters/service/`)

* **Skills:** `golang-project-layout`, `golang-database`, `golang-security`, `golang-swagger` | *Security Verification:* `testing-for-broken-access-control`, `testing-api-for-broken-object-level-authorization`, `testing-for-business-logic-vulnerabilities`
* **Goal:** Author the complete `service` starter domain (`services`, `addons`, `providers`, `availability`, `bookings`, `packages/credits`), headless `/api/v1/*` API, `auth/perm` staff RBAC (`booking.manage`), automated reminder emails via `tasks/` + `mail/`, admin resources, and idempotent `seed`.
* **Deliverables (`starters/service/common/` + `starters/service/headless/`):**
  * Migrations (`svc_services`, `svc_addons`, `svc_providers`, `svc_weekly_rules`, `svc_date_overrides`, `svc_packages`, `svc_customer_credits`, `svc_bookings`).
  * Domain service integrating `commerce/scheduling`, `commerce/holds`, `commerce/payments` (deposit or full prepay + package credit redemption), and `tasks/` + `mail/` confirmation & reminder scheduling (`WithRunAt(start - 24h)`).
  * Headless `/api/v1/*` endpoints: catalog, live slot lookup, booking creation/reschedule/cancel, payment webhook, customer bookings (strict BOLA `403`), and staff endpoints guarded by `perm.Require("booking.manage")`.
  * Seed command creating demo customer, demo staff (`booking.manage`), demo admin, sample services/add-ons, 2 providers with weekly availability, and a 5-session prepaid package.
* **Exit Criteria:**
  * Generated tests verify concurrent overlapping slot booking rejection, DST slot generation, package credit redemption, cancellation fee math, reminder task enqueuing, BOLA `403` between customers, and `403` when non-staff calls staff endpoints.

---

## Slice C.4 — Level 2 `service` HTMX Slot Picker, Staff Portal, Registry & Smoke Gate (`starters/service/htmx/`)

* **Skills:** `golang-testing`, `golang-documentation` | *Security Verification:* `testing-for-xss-vulnerabilities`, `performing-csrf-attack-simulation`, `performing-security-headers-audit`
* **Goal:** Ship the zero-build HTMX customer slot picker and staff schedule portal, register Level 2 `service` in `starters/registry.go`, and extend `TestScaffoldSmokeGate`.
* **Deliverables:**
  * `starters/service/htmx/web.go.tmpl` + `templates/` (under `ExcludeOpenAPI()` + `htmx.SecurityHeaders()`):
    * Service catalog (`/`), interactive day/week HTMX slot picker (`/services/{slug}/slots`), countdown hold checkout (`/book`), customer self-service reschedule/cancel (`/bookings`, `/bookings/{id}`), and `perm.Require("booking.manage")` staff schedule dashboard (`/staff/schedule`).
  * Register `service` (`Level: 2`, `Templates: [htmx, headless]`) in `starters/registry.go` and extend `starters/smoke_test.go`.
* **Exit Criteria:**
  * `butterfly starters` displays Level 0 `minimal`, Level 1 `dtc`, and Level 2 `service`.
  * `go vet ./...` and `go test -race ./...` pass across the entire repo including `TestScaffoldSmokeGate/service/htmx` and `TestScaffoldSmokeGate/service/headless`.
