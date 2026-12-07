# Butterfly Project Starters — Graded Path Roadmap

> **Purpose:** This document is the master phase outline for Butterfly's project starter ecosystem (`butterfly startproject`). It defines the overall product strategy, architectural guardrails, and graded progression from a minimal starter through the three highest-impact everyday commerce verticals (**DTC**, **Service Booking**, and **Food & Delivery**). Detailed slice-by-slice engineering specs live in individual phase files alongside this roadmap as each phase is activated.

---

## 1. Product Thesis & Graded Path

Butterfly's core engine (Waves 0–5 in [IMPLEMENTATION_PLAN.md](../IMPLEMENTATION_PLAN.md)) already ships the hard infrastructure: SQLite-first/Postgres-ready persistence, `db.Atomic` + `db.OnCommit`, Ory-inspired dual-mode auth, transactional `tasks/`, `storage/`, `mail/`, `realtime/` SSE, OpenAPI 3.1, and headless `admin/`.

**Project Starters** are the differentiator that turns those batteries into immediate real-world leverage:

* **Built for "people who know people":** Nearly every developer knows a friend, family member, or neighborhood business running a retail brand (**DTC**), an appointment-based trade (**Service Booking**), or a local cafe/restaurant (**Food & Delivery**) who is paying steep SaaS or marketplace commissions.
* **A graded onboarding ramp for newcomers:** Instead of dumping a complex monolithic commerce framework on a new Butterfly developer, each starter is one step up a clear ladder—reusing everything from the previous level and introducing one new layer of Butterfly batteries and commerce primitives.
* **60-second time to first working storefront:**
  ```bash
  butterfly startproject myshop --starter dtc --template htmx
  cd myshop
  go run . migrate
  go run . seed
  go run . serve
  ```

```mermaid
flowchart LR
    PA["Phase A (Level 0)<br/>cmd/butterfly + web/htmx<br/>--starter minimal"] --> PB["Phase B (Level 1)<br/>Core Commerce Primitives<br/>--starter dtc"]
    PB --> PC["Phase C (Level 2)<br/>Scheduling & Staff RBAC<br/>--starter service"]
    PC --> PD["Phase D (Level 3)<br/>Dispatch & Live SSE KDS<br/>--starter food-delivery"]
    PD -.-> PE["Phase E+ (Horizon)<br/>digital, subscriptions,<br/>marketplace, hospitality"]
```

---

## 2. Architectural Guardrails

Every phase file must adhere to these five non-negotiable rules:

1. **Hybrid Ownership ("Primitives Imported, Domain Owned")**
   * **Importable `butterfly/commerce/*` & `butterfly/web/htmx` packages** own error-prone, reusable plumbing: integer money math, payment gateway adapters, idempotent webhook verification, TTL hold/reservation primitives, scheduling/dispatch engines, and the HTMX/CSRF/RFC 9457 bridge.
   * **Scaffolded project files** own domain handlers, SQL migrations, routes, seed data, and HTML templates so developers can read every line and customize business rules without fighting framework internals.
2. **Headless-First Parity (Never Pollute OpenAPI)**
   * Domain services sit underneath **two thin transport layers** rather than conflating JSON and HTML inside one handler:
     * `/api/v1/*` — Pure typed `api.Handle[Req, Resp]` JSON endpoints producing a spotless OpenAPI 3.1 contract for Flutter, Angular, and third-party integrations.
     * `/*` (when `--template htmx`) — Thin HTMX handlers calling the exact same domain services, using `auth/session` browser cookies + CSRF and mapping `api.Problem.Errors` into inline `422` HTML form fragments.
   * Every starter supports both `--template htmx` and `--template headless` from day one.
3. **Zero-Config Local Experience**
   * **Stdlib `html/template` + HTMX** by default (no Node, npm, or external template codegen required to build and run).
   * **Built-in `DevGateway`** for payments in `dev` mode (simulated test card / decline / webhook trigger) so newcomers and client demos run end-to-end checkout with zero Stripe keys, switching to Stripe via configuration in production.
   * **Built-in `seed` command** in every starter populating realistic sample data and a documented dev admin account.
4. **Money & Concurrency Integrity (SQLite + Postgres Parity)**
   * Never represent currency with `float64`; all amounts use `commerce/money` (`int64` minor units + ISO-4217 currency code).
   * Stock, time-slot, and prep-capacity reservations use atomic TTL holds inside `db.Atomic` with `db.OnCommit` and a `tasks/` expiration reaper, tested against concurrent access on both SQLite WAL and Postgres.
5. **Organic Kernel Growth (No Speculative Abstractions)**
   * Do not build shared `commerce/*` packages ahead of the phase that exercises them. Extract shared abstractions only when concrete starters prove their shape.

---

## 3. Master Phase Index

| Phase | Level | Starter | Status | Detailed Spec File | Primary Focus |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase A** | Level 0 | `minimal` | Done | [PHASE_A_SCAFFOLDER_AND_HTMX.md](./PHASE_A_SCAFFOLDER_AND_HTMX.md) | Global `cmd/butterfly` CLI (`startproject`, `startapp`, `starters`), `web/htmx` UI bridge, and Level 0 `minimal` starter (`htmx` + `headless`). |
| **Phase B** | Level 1 | `dtc` | Done | [PHASE_B_DTC_STARTER.md](./PHASE_B_DTC_STARTER.md) | Core commerce primitives (`money`, `payments`, `holds`) + Branded DTC storefront (products/variants, guest-to-user cart, checkout, inventory holds, admin orders). |
| **Phase C** | Level 2 | `service` | Done | [PHASE_C_SERVICE_STARTER.md](./PHASE_C_SERVICE_STARTER.md) | `commerce/scheduling` (availability rules, buffers, timezones, atomic slot holds, packages) + customer slot picker & `auth/perm` staff schedule portal. |
| **Phase D** | Level 3 | `food-delivery` | Ready to Implement | [PHASE_D_FOOD_DELIVERY_STARTER.md](./PHASE_D_FOOD_DELIVERY_STARTER.md) | `commerce/dispatch` (dayparts, modifiers, prep throttling, delivery zones, KDS tickets, tips) + `realtime/` SSE live order tracker & Kitchen Display System. |
| **Phase E+** | Horizon | *TBD* | Deferred | *(Created after Phase D)* | `digital`, `subscriptions`, `marketplace`, `hospitality`, `social`, `shopping-engine`, and additional `--template` flavors (`flutter`, `angular`, `htmx-templ`). |

---

## 4. Phase Outlines

### Phase A — Foundation: Scaffolder CLI, HTMX Bridge & Level 0 (`minimal`)
* **Goal:** Establish the `butterfly startproject` developer workflow and server-rendered HTMX foundation without commerce complexity.
* **Key Packages & Deliverables:**
  * `cmd/butterfly/` — Standalone global CLI (`startproject`, `startapp`, `starters list`) using `//go:embed` templates, module-path rewriting, and flag validation (`--starter`, `--template`, `--module`).
  * `web/htmx/` — Stdlib `html/template` layout/partial renderer, `auth/session` CSRF hidden-input helper, `HX-Trigger` / OOB-swap helpers, and `api.Problem` -> `422 Unprocessable Entity` inline form error adapter.
  * `starters/minimal/` — Level 0 starter (evolving [examples/starter](../../examples/starter)) in both `--template htmx` and `--template headless`, complete with `migrate`, `seed`, `check`, `serve`, `Dockerfile`, and `Makefile`.
* **Exit Criteria:** Running `butterfly startproject demo --starter minimal --template htmx` (and `--template headless`) in a temp directory produces a self-contained Go module that compiles, passes `go test -race ./...`, applies migrations, seeds data, passes `check`, and exports valid OpenAPI 3.1 JSON.

### Phase B — Level 1: Branded DTC Storefront (`dtc`) & Core Commerce Primitives
* **Target Businesses:** Local brands, boutiques, makers, merch shops, small retailers.
* **Goal:** Deliver a complete, production-credible physical storefront while establishing Butterfly's foundational commerce primitives.
* **New Shared Primitives (`commerce/`):**
  * `commerce/money/` — Exact integer minor-unit arithmetic, currency validation, formatting, allocation/splitting (no rounding drift).
  * `commerce/payments/` — Provider-agnostic `Gateway` interface, idempotency keys, webhook signature verification (via `signing/`), built-in `DevGateway` (zero-config local test checkout), and Stripe adapter.
  * `commerce/holds/` — Dialect-safe TTL reservation primitive built on `db.Atomic` + `tasks/` reaper (prevents overselling under concurrent checkouts).
* **Starter Features (`starters/dtc/`):**
  * Catalog with variants/SKUs, pricing, and product media (`storage/`).
  * Cookie-bound guest cart seamlessly merged into authenticated user cart on login.
  * Immutable order snapshots, state machine (`pending` -> `paid` -> `fulfilled` -> `refunded`), atomic stock hold -> capture, and order receipt emails (`tasks/` + `mail/`).
  * HTMX storefront: live variant selector, slide-over cart drawer (`HX-Trigger`), progressive checkout, order status page, plus full `/api/v1/*` headless parity and `admin/` registration.
* **Exit Criteria:** End-to-end tests verify concurrent checkout prevents overselling, guest-to-user cart merge, payment webhook idempotency, both `htmx` and `headless` scaffolds pass all gates, and `seed` -> checkout works out of the box with `DevGateway`.

### Phase C — Level 2: Service Booking (`service`) & Time-Based Capacity
* **Target Businesses:** Barbers, salons, personal trainers, tutors, therapists, cleaners, consultants, local trades.
* **Goal:** Prove that Butterfly's commerce primitives generalize cleanly from physical inventory to time-based services and multi-role staff workflows.
* **Reuses from Phase B:** `commerce/money`, `commerce/payments` (deposits or full prepay), `commerce/holds` (short-lived slot holds during checkout), order/cart patterns.
* **New Shared Primitive (`commerce/scheduling/`):**
  * Provider/staff weekly availability rules, date overrides/blackouts, service durations, prep/cleanup buffer times, timezone-aware slot generation, double-booking exclusion under concurrency, and cancellation/reschedule policies.
* **Starter Features (`starters/service/`):**
  * Service catalog (single appointments, add-ons, prepaid session packages/credits).
  * HTMX storefront: interactive week/day slot picker, countdown slot hold during checkout, booking confirmation, and self-service reschedule/cancel.
  * Staff portal guarded by `auth/perm` (`booking.manage`): daily schedule view, check-in/no-show actions, and availability management.
  * Automated appointment confirmation & reminder emails scheduled via `tasks/` + `mail/`.
* **Exit Criteria:** Concurrent booking tests prove two customers cannot book overlapping staff slots; timezone DST boundaries and buffer windows pass unit tests; staff RBAC blocks non-staff access with `403`.

### Phase D — Level 3: Food & Local Delivery (`food-delivery`) & Live Dispatch
* **Target Businesses:** Restaurants, cafes, bakeries, food trucks, caterers, local delivery businesses.
* **Goal:** Showcase Butterfly's full stack (including `realtime/` SSE) in a high-urgency operational domain.
* **Reuses from Phases B & C:** `commerce/money`, `commerce/payments` (auth-and-capture / tip support), `commerce/holds`, catalog/cart/orders, and pacing/slot mechanics from `commerce/scheduling`.
* **New Shared Primitive (`commerce/dispatch/`):**
  * Menu dayparts (breakfast/lunch/dinner availability windows) and nested modifier groups (required/optional add-ons with price deltas).
  * Order modes (`delivery`, `pickup`, `dine_in`), delivery zone checks (radius / polygon), minimum order rules, delivery fee & tip calculation.
  * Kitchen load throttling (dynamically extending quoted prep/ETA when active ticket count exceeds threshold) and KDS ticket state machine (`received` -> `prepping` -> `ready` -> `out_for_delivery` -> `completed`).
* **Starter Features (`starters/food-delivery/`):**
  * HTMX storefront: mode switcher (`Delivery` / `Pickup` / `Dine-In`), modal dish customizer calculating modifier totals live, zone validation, tipping at checkout.
  * Live customer order progress tracker (`realtime/` SSE via `hx-ext="sse"`).
  * Back-of-house **Kitchen Display System (KDS)** (`perm.Require("kitchen.manage")`) streaming new tickets in real time; bumping ticket states pushes instant updates to customers.
* **Exit Criteria:** SSE stream tests verify KDS state transitions push live events to the customer tracker; daypart cutoff, modifier pricing, zone validation, and kitchen load throttling pass race-enabled tests.

### Phase E+ — Future Horizon (Deferred)
Once Phases A–D are battle-tested in real usage, expand selectively based on demand (see [transcript.md](../transcript.md) for initial sketches):
* **Additional Starters:** `digital` (presigned vault downloads + software licensing), `subscriptions` (recurring billing + dunning + entitlements), `marketplace` (multi-vendor sub-orders + split payouts), `hospitality` (multi-night room inventory + housekeeping + guest folios), `social` (creator drops/affiliates), `shopping-engine` (search/price comparison).
* **Additional `--template` Options:** `htmx-templ`, plus client companion generators (`--with-client flutter`, `--with-client angular`) powered by Butterfly's OpenAPI 3.1 export.

---

## 5. Target Repository Layout

```text
butterfly/
├── api/ app/ auth/ cache/ checks/ cli/ config/ db/ log/ mail/
│   middleware/ openapi/ realtime/ signing/ storage/ tasks/ testkit/  # Core framework (Waves 0–5)
├── cmd/
│   └── butterfly/               # Phase A: Standalone global CLI (startproject, startapp, starters)
├── web/
│   └── htmx/                    # Phase A: html/template renderer, CSRF, HX-Trigger, RFC 9457 binder
├── commerce/                    # Grown organically across Phases B–D
│   ├── money/                   # Phase B
│   ├── payments/                # Phase B (Gateway interface, DevGateway, Stripe)
│   ├── holds/                   # Phase B (TTL reservation primitive)
│   ├── scheduling/              # Phase C (availability, slots, buffers, timezones)
│   └── dispatch/                # Phase D (dayparts, modifiers, zones, KDS, load throttling)
├── starters/                    # Embedded project templates + starter registry + scaffold tests
│   ├── minimal/                 # Phase A (htmx + headless)
│   ├── dtc/                     # Phase B (htmx + headless)
│   ├── service/                 # Phase C (htmx + headless)
│   └── food-delivery/           # Phase D (htmx + headless)
└── docs/
    ├── IMPLEMENTATION_PLAN.md   # Core framework plan (Waves 0–5)
    ├── transcript.md            # Original ideation notes
    └── starters/
        ├── ROADMAP.md           # This master outline
        ├── PHASE_A_SCAFFOLDER_AND_HTMX.md
        ├── PHASE_B_DTC_STARTER.md
        ├── PHASE_C_SERVICE_STARTER.md
        └── PHASE_D_FOOD_DELIVERY_STARTER.md
```

---

## 6. Cross-Phase Verification Gates

Every phase must pass all four gates before advancing to the next phase:

1. **Core & Primitive Gate:** `go test -race ./...` and `go vet ./...` pass across the entire repository with zero external services required.
2. **Scaffold Smoke Gate:** Automated tests invoke `butterfly startproject` for every `(starter, template)` pair into a temporary directory, then run `go test -race ./...`, `migrate`, `seed`, `check`, and `openapi export` inside the *generated* project.
3. **Postgres Parity Gate:** Commerce primitives (`holds`, `scheduling`, `dispatch`, starter migrations) pass `TEST_POSTGRES_URL=... go test -race ...` when Postgres is available.
4. **Security Gate:** Every starter undergoes targeted verification for XSS/template auto-escaping, CSRF on all state-mutating HTMX endpoints, BOLA/IDOR on customer orders/bookings, race conditions on holds/checkout/webhooks, and `butterfly check --deploy`.

---

## 7. Working Cadence

For each phase:
1. Author `docs/starters/PHASE_<X>_<NAME>.md` breaking the phase into vertical slices (matching the slice + skills + exit criteria format of [IMPLEMENTATION_PLAN.md](../IMPLEMENTATION_PLAN.md)).
2. Implement slice-by-slice, keeping the repository green after every slice.
3. Update the status table in this roadmap once the phase passes all verification gates, then draft the next phase file incorporating lessons learned.
