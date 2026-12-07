# Phase D — Level 3: Food & Local Delivery (`food-delivery`) & Live Dispatch

> **Master Roadmap:** [ROADMAP.md](./ROADMAP.md)
> **Prerequisites:** [Phase B](./PHASE_B_DTC_STARTER.md) (Done), [Phase C](./PHASE_C_SERVICE_STARTER.md) (Ready to Implement)
> **Goal:** Ship Butterfly's Level 3 capstone commerce starter (`butterfly startproject mybistro --starter food-delivery --template htmx|headless`) powered by a reusable `commerce/dispatch` primitive and Butterfly's `realtime/` SSE hub—bringing together menus, dayparts, modifier pricing, delivery zones, kitchen load throttling, a live customer order tracker, and a real-time Kitchen Display System (KDS).

---

## Scope & Design Decisions

1. **Full-Stack Showcase of Phases A–C + `realtime/` SSE:**
   * Reuses `commerce/money` (item prices, modifier deltas, delivery fees, tips, tax), `commerce/payments` (`DevGateway` locally + `StripeGateway` in production + `commerce.E001`), `commerce/holds` (pickup/kitchen pacing capacity), and `commerce/scheduling` (operating hours / scheduled pickup windows).
   * Adds `commerce/dispatch` strictly for real-time food/local prep concerns: daypart availability windows, modifier group validation/pricing, geofenced delivery zones, kitchen load throttling, and mode-aware KDS ticket transitions.
2. **Auth-Aware Real-Time SSE Without BOLA Leakage:**
   * Uses Butterfly's built-in `realtime.Hub` (`GET /realtime/events`) with `realtime.WithTopicAuthorizer`:
     * `"kds:tickets"` is authorized strictly for actors holding `kitchen.manage` (or staff/superuser).
     * `"order:<order_id>"` is authorized strictly for the order's owner or kitchen staff, while `"user:<id>"` delivers private customer updates automatically.
   * All SSE wiring in `web/htmx` runs locally under strict `script-src 'self'` CSP with zero third-party CDNs.
3. **Server-Authoritative Modifiers, Fees & Tips:**
   * Clients submit menu item IDs, selected modifier option IDs, quantities, order mode, delivery coordinates/address, and tip selection; the server validates daypart availability, required modifier bounds, delivery zone eligibility, minimum order subtotal, and computes every cent via `commerce/money`.
4. **Headless OpenAPI 3.1 Parity:**
   * `/api/v1/*` exposes typed JSON endpoints (`menu`, `zones/check`, `cart`, `checkout`, `orders`, `kitchen/tickets`), while `/*` serves the HTMX storefront, live order tracker, and KDS board under `ExcludeOpenAPI()` + `htmx.SecurityHeaders()`.

```mermaid
flowchart LR
    D1["Slice D.1<br/>commerce/dispatch<br/>(Dayparts, Modifiers, Zones)"] --> D2["Slice D.2<br/>commerce/dispatch<br/>(KDS State Machine & Throttling)"]
    D2 --> D3["Slice D.3<br/>food-delivery Domain,<br/>API, SSE Hub, RBAC & Seed"]
    D3 --> D4["Slice D.4<br/>food-delivery HTMX UI,<br/>Live KDS, Registry & Smoke Gate"]
```

---

## Cross-Cutting Baseline Skills (`.agents/skills`)

Apply across every slice in Phase D:
* **Go Engineering:** `golang-code-style`, `golang-naming`, `golang-safety`, `golang-error-handling`, `golang-context`, `golang-database`, `golang-concurrency`, `golang-testing`, `golang-stretchr-testify`
* **Security & Operational Integrity:** `testing-for-business-logic-vulnerabilities`, `exploiting-race-condition-vulnerabilities`, `testing-api-for-broken-object-level-authorization`, `testing-for-broken-access-control`, `testing-websocket-api-security`, `performing-csrf-attack-simulation`, `testing-for-xss-vulnerabilities`

---

## Slice D.1 — Menu Dayparts, Modifier Pricing & Delivery Zones (`commerce/dispatch/`)

* **Skills:** `golang-structs-interfaces`, `golang-safety`, `golang-error-handling`, `golang-testing`
* **Goal:** Model restaurant menu availability windows, customizable dish modifiers, and local delivery zone eligibility/fees cleanly in pure Go.
* **Deliverables:**
  * `commerce/dispatch/daypart.go`:
    * `Daypart` (`ID`, `Name`, `Timezone`, `Weekdays []time.Weekday`, `StartMinute`, `EndMinute`) with `IsActiveAt(t time.Time) (bool, error)` supporting normal daytime windows (`07:00–11:00`), overnight windows (`22:00–02:00`), and IANA DST transitions.
  * `commerce/dispatch/modifiers.go`:
    * `ModifierGroup` (`ID`, `Name`, `MinSelect`, `MaxSelect`, `Options []ModifierOption`) and `ModifierOption` (`ID`, `Name`, `PriceDelta money.Money`, `Available bool`).
    * `PriceLineItem(base money.Money, qty int64, groups []ModifierGroup, selectedOptionIDs []string) (PricedLineItem, error)`:
      * Rejects unknown/unavailable options, duplicate selections, or violations of `MinSelect`/`MaxSelect` with structured validation errors.
      * Computes exact `UnitTotal = base + SUM(deltas)` and `LineTotal = UnitTotal * qty` via `commerce/money` (rejecting mismatched currencies).
  * `commerce/dispatch/zones.go`:
    * `Point` (`Lat`, `Lng`), `DeliveryZone` supporting **radius** (`Center`, `RadiusMeters` via Haversine distance) and **polygon** (`Polygon []Point` via ray-casting point-in-polygon), ordered by priority.
    * `MatchZone(dest Point, zones []DeliveryZone) (DeliveryZone, error)` returning the matching zone (`DeliveryFee`, `MinOrder`, `ExtraETA`) or `ErrOutsideDeliveryZone`.
* **Exit Criteria:**
  * Table-driven tests cover daytime & overnight dayparts across DST, required/optional/bounded modifier groups, unavailable option rejection, exact minor-unit modifier math, Haversine radius boundary checks, convex & concave polygon checks, and outside-zone rejection.

---

## Slice D.2 — KDS Ticket State Machine, Tipping & Kitchen Load Throttling (`commerce/dispatch/`)

* **Skills:** `golang-structs-interfaces`, `golang-concurrency`, `golang-error-handling`, `golang-testing` | *Security Verification:* `testing-for-business-logic-vulnerabilities`
* **Goal:** Encapsulate kitchen operational pacing, tip math, and mode-aware KDS ticket transitions so back-of-house workflows stay deterministic under rush load.
* **Deliverables:**
  * `commerce/dispatch/kds.go`:
    * `OrderMode` (`ModeDelivery`, `ModePickup`, `ModeDineIn`) and `TicketStatus` (`StatusReceived`, `StatusPrepping`, `StatusReady`, `StatusOutForDelivery`, `StatusCompleted`, `StatusCanceled`).
    * `NextStatus(mode OrderMode, current TicketStatus) (TicketStatus, bool)` and `ValidateTransition(mode OrderMode, from, to TicketStatus) error`:
      * `delivery`: `received -> prepping -> ready -> out_for_delivery -> completed`
      * `pickup` / `dine_in`: `received -> prepping -> ready -> completed`
      * `canceled` permitted only before `completed` / `out_for_delivery` (unless forced by staff refund workflow).
  * `commerce/dispatch/throttle.go`:
    * `ThrottlePolicy` (`BasePrepMinutes`, `ActiveThreshold`, `StepTickets`, `PenaltyMinutes`, `MaxPrepMinutes`, `PauseAtActiveTickets`) and `QuoteETA(mode OrderMode, activeTickets int, zoneExtraMinutes int, policy ThrottlePolicy) (ETAQuote, error)`:
      * Dynamically extends quoted prep/delivery ETA as active kitchen tickets climb above `ActiveThreshold`.
      * Returns `ErrKitchenPaused` when `PauseAtActiveTickets > 0 && activeTickets >= PauseAtActiveTickets`.
  * `commerce/dispatch/tips.go`:
    * `ComputeTip(subtotal money.Money, tipBps int64, fixedTip *money.Money) (money.Money, error)` preventing negative tips and enforcing exact minor-unit rounding.
* **Exit Criteria:**
  * Unit tests verify every legal/illegal transition across `delivery`, `pickup`, and `dine_in`, ETA scaling curve and kitchen saturation pause, and tip calculation edge cases (0%, 15%, 20%, fixed tip, negative rejection).

---

## Slice D.3 — Level 3 `food-delivery` Starter: Domain, Migrations, Headless API, SSE Hub & Seed (`starters/food-delivery/`)

* **Skills:** `golang-project-layout`, `golang-database`, `golang-security`, `golang-swagger` | *Security Verification:* `testing-for-broken-access-control`, `testing-api-for-broken-object-level-authorization`, `testing-websocket-api-security`, `exploiting-race-condition-vulnerabilities`
* **Goal:** Author the complete `food-delivery` domain app (`KitchenApp`), SQLite/Postgres migrations, pure headless `/api/v1/*` API, auth-aware `realtime/` SSE publishing, `kitchen.manage` RBAC, admin resources, and idempotent `seed`.
* **Deliverables (`starters/food-delivery/common/` + `starters/food-delivery/headless/`):**
  * **Schema Migrations (`migrations.go.tmpl`):**
    * `fd_dayparts`, `fd_menu_items`, `fd_modifier_groups`, `fd_modifier_options`, `fd_delivery_zones`, `fd_carts`, `fd_cart_items` (storing `selected_options_json`), `fd_orders` (order mode, delivery address/coords, subtotal, delivery fee, tax, tip, total, quoted ETA, KDS status, timestamps), `fd_order_items` (immutable title + selected modifier snapshot), and `fd_kitchen_settings` (live throttle override / pause toggle).
  * **Domain Service (`kitchen_service.go.tmpl`):**
    * Menu browsing filtered by active daypart (with next-available label for off-daypart items).
    * Cart management (signed guest cookie + automatic merge on login), live pricing via `commerce/dispatch.PriceLineItem` + `commerce/money`, mode switching (`delivery` / `pickup` / `dine_in`), zone check, min-order enforcement, and tip calculation.
    * Transactional Checkout (`db.Atomic` + `db.OnCommit`): verifies kitchen is not paused, acquires pacing hold (`commerce/holds`), validates daypart + modifiers + zone, creates immutable order + KDS ticket (`received`), processes payment (`DevGateway` / `StripeGateway`), clears cart, enqueues confirmation email (`tasks/` + `mail/`), and publishes `kds.ticket.created` on `realtime.Hub` (`"kds:tickets"`).
    * KDS Operations (`ListActiveTickets`, `AdvanceTicket`, `UpdateThrottle`): guarded by `perm.Require("kitchen.manage")`; bumping a ticket persists the new status and publishes `order.updated` to `"kds:tickets"`, `"order:<id>"`, and `"user:<owner_id>"` via `db.OnCommit`.
  * **Topic Authorization (`realtime.WithTopicAuthorizer`):**
    * `"kds:tickets"` requires active identity with `kitchen.manage` permission (or staff/superuser).
    * `"order:<id>"` verifies order ownership or `kitchen.manage` permission.
  * **Headless API (`kitchen_api.go.tmpl`):**
    * `GET /healthz`, `GET /api/v1/menu`, `POST /api/v1/zones/check`
    * `GET /api/v1/cart`, `POST /api/v1/cart/items`, `PATCH /api/v1/cart/mode`, `DELETE /api/v1/cart/items/{id}`
    * `POST /api/v1/checkout`, `POST /api/v1/payments/webhook/{provider}`
    * `GET /api/v1/orders`, `GET /api/v1/orders/{id}` (strict BOLA `403`)
    * `GET /api/v1/kitchen/tickets`, `POST /api/v1/kitchen/tickets/{id}/advance`, `PATCH /api/v1/kitchen/throttle` (`perm.Require("kitchen.manage")`)
  * **Admin & Seed (`seed.go.tmpl`):**
    * Registers menu items, delivery zones, and orders with `admin/`.
    * `seed` creates demo diner (`diner@example.com` / `butterfly-diner-pass`), demo kitchen staff (`kitchen@example.com` / `butterfly-kitchen-pass` with `kitchen.manage`), demo admin, Breakfast/Lunch/Dinner/All-Day dayparts, 6 realistic menu items with required & optional modifier groups, and 2 local delivery zones (Inner Radius + Extended Polygon).
* **Exit Criteria:**
  * Generated tests verify: daypart cutoff enforcement, modifier min/max validation & pricing, outside-zone & min-order rejection, kitchen load ETA throttling & pause, SSE event delivery when KDS bumps a ticket, topic authorizer rejecting unauthorized `"kds:tickets"` and cross-user `"order:<id>"` subscriptions with `403`, and `403` when non-staff hits `/api/v1/kitchen/*`.

---

## Slice D.4 — Level 3 `food-delivery` HTMX Storefront, Live KDS, Registry & Smoke Gate (`starters/food-delivery/htmx/`)

* **Skills:** `golang-testing`, `golang-documentation` | *Security Verification:* `testing-for-xss-vulnerabilities`, `performing-csrf-attack-simulation`, `performing-security-headers-audit`
* **Goal:** Ship the zero-build HTMX restaurant storefront, live SSE customer order tracker, and real-time Kitchen Display System (KDS), register Level 3 `food-delivery` in `starters/registry.go`, and extend `TestScaffoldSmokeGate` across all four graded levels.
* **Deliverables:**
  * `web/htmx/static/butterfly-htmx.js` (small enhancement):
    * Lightweight built-in SSE listener (`data-bf-sse-url` + `data-bf-sse-event` -> triggers `htmx.trigger(el, eventName)`) using native `EventSource` so live SSE updates work out of the box with zero extra CDN scripts and strict `script-src 'self'` CSP.
  * `starters/food-delivery/htmx/web.go.tmpl` + `templates/` (under `ExcludeOpenAPI()` + `htmx.SecurityHeaders()`):
    * **Menu & Mode Switcher (`/`):** Toggling `Delivery` (address/zone check) vs `Pickup` vs `Dine-In` refreshes live ETA pill, fees, and menu items via `HX-Trigger`.
    * **Modifier Customizer Modal (`/menu/{id}/customize`):** HTMX modal displaying required/optional modifier groups and recalculating item price live as options change.
    * **Cart Drawer & Tipping Checkout (`/cart`, `/checkout`):** Preset tip buttons (`15%`, `20%`, `25%`, `Custom`), delivery min-order `422` feedback, and `DevGateway` approve/decline test card selector.
    * **Live Customer Order Tracker (`/orders/{id}`):** Connects to `/realtime/events?topic=order:<id>` and refreshes the order status progress stepper (`Received` -> `Prepping` -> `Ready` -> `Out for Delivery` -> `Completed`) automatically whenever the kitchen bumps the ticket.
    * **Kitchen Display System (`/kitchen`):** Guarded by `perm.Require("kitchen.manage")`, subscribes to `/realtime/events?topic=kds:tickets`, renders active ticket cards grouped by stage with one-click Bump buttons and a live pause/throttle toggle.
  * `starters/registry.go`:
    * Register `food-delivery` (`Level: 3`, `Templates: [htmx, headless]`).
  * `starters/smoke_test.go`:
    * Extend starter-specific OpenAPI assertions so `TestScaffoldSmokeGate` validates all four levels (`minimal`, `dtc`, `service`, `food-delivery` x `{htmx, headless}`) with zero HTML route leakage.
* **Exit Criteria:**
  * `butterfly starters` displays Level 0 `minimal`, Level 1 `dtc`, Level 2 `service`, and Level 3 `food-delivery`.
  * `go vet ./...` and `go test -race ./...` pass across the entire repository including `TestScaffoldSmokeGate/food-delivery/htmx` and `TestScaffoldSmokeGate/food-delivery/headless`.
  * Manual two-tab browser test (customer tab on `/orders/{id}`, kitchen staff tab on `/kitchen`): clicking **Start Prep** / **Mark Ready** in the KDS tab updates the customer's progress tracker live via SSE with zero page reloads.

---

## Verification Checklist Before Closing Phase D

- [ ] `commerce/dispatch` unit & race tests green (dayparts, DST, modifiers, Haversine + polygon zones, KDS transitions, load throttling, tips)
- [ ] `TestScaffoldSmokeGate` passes for all 8 combinations (`minimal`, `dtc`, `service`, `food-delivery` x `htmx`, `headless`)
- [ ] Postgres parity test verified for `commerce/holds`, `commerce/scheduling`, and `food-delivery` migrations (when `TEST_POSTGRES_URL` is set)
- [ ] Security audit verified: SSE topic authorizer blocks cross-customer `order:<id>` and non-staff `kds:tickets` (`403`), server-authoritative modifier/fee/tip pricing, CSRF on cart/checkout/KDS mutations, strict HTML CSP (`script-src 'self'`), deploy check `commerce.E001` blocks `DevGateway` in prod
- [ ] Update [ROADMAP.md](./ROADMAP.md) Phase D status to **Done** and evaluate Phase E+ priorities
