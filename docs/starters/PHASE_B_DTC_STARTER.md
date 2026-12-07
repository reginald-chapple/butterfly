# Phase B — Level 1: Branded DTC Storefront (`dtc`) & Core Commerce Primitives

> **Master Roadmap:** [ROADMAP.md](./ROADMAP.md)
> **Prerequisite:** [Phase A](./PHASE_A_SCAFFOLDER_AND_HTMX.md) (Done)
> **Goal:** Ship Butterfly's first real-world commerce vertical (`butterfly startproject myshop --starter dtc --template htmx|headless`) along with three battle-tested, reusable commerce primitives (`commerce/money`, `commerce/payments`, `commerce/holds`) that also power Phases C (`service`) and D (`food-delivery`).

---

## Scope & Design Decisions

1. **Hybrid Ownership ("Primitives Imported, Domain Owned"):**
   * `butterfly/commerce/money`, `butterfly/commerce/payments`, and `butterfly/commerce/holds` are importable framework packages encapsulating bug-prone financial math, payment gateway protocols, idempotent webhook handling, and atomic TTL capacity holds.
   * The scaffolded `dtc` project owns its product/variant/cart/promo/order SQL migrations, domain services, `/api/v1/*` handlers, and HTMX templates so developers can freely customize shipping rules, tax logic, or storefront branding.
2. **Zero-Config Local Checkout (`DevGateway` + `seed`):**
   * Out of the box, `dtc` boots with SQLite WAL, seeded products/variants, a `WELCOME10` promo code, and `payments.DevGateway` (offering instant test-card approval and simulated decline flows with zero API keys).
   * Switching to Stripe in production is a pure configuration toggle (`BUTTERFLY_PAYMENT_PROVIDER=stripe` + keys), guarded by a deploy-only system check (`commerce.E001`) that blocks `DevGateway` in production.
3. **Server-Authoritative Pricing & Concurrency Safety:**
   * Checkout computes every subtotal, promo discount, tax, and total strictly server-side from current catalog prices via `commerce/money` (ignoring any client-supplied totals or unit prices).
   * Inventory holds use `commerce/holds` inside `db.Atomic` with `db.OnCommit` task-based expiration reaping, guaranteeing zero overselling under concurrent checkouts on both SQLite WAL and PostgreSQL.
4. **Headless OpenAPI 3.1 Parity:**
   * All JSON commerce endpoints live under `/api/v1/*` (`api.Handle[Req, Resp]`), producing a spotless OpenAPI 3.1 spec for Flutter/Angular storefronts.
   * All HTMX storefront routes live under `/*` with `ExcludeOpenAPI()` + `htmx.SecurityHeaders()` and call the exact same domain service methods.

```mermaid
flowchart LR
    B1["Slice B.1<br/>commerce/money<br/>(Exact Minor Units)"] --> B2["Slice B.2<br/>commerce/payments<br/>(Gateway, Dev, Stripe)"]
    B2 --> B3["Slice B.3<br/>commerce/holds<br/>(Atomic TTL Holds)"]
    B3 --> B4["Slice B.4<br/>dtc Common Domain,<br/>API, Admin & Seed"]
    B4 --> B5["Slice B.5<br/>dtc HTMX Storefront,<br/>Registry & Smoke Gate"]
```

---

## Cross-Cutting Baseline Skills (`.agents/skills`)

Apply across every slice in Phase B:
* **Go Engineering:** `golang-code-style`, `golang-naming`, `golang-safety`, `golang-error-handling`, `golang-context`, `golang-database`, `golang-concurrency`, `golang-testing`, `golang-stretchr-testify`
* **Security & Commerce Integrity:** `testing-for-business-logic-vulnerabilities`, `exploiting-race-condition-vulnerabilities`, `testing-api-for-broken-object-level-authorization`, `testing-api-for-mass-assignment-vulnerability`, `performing-csrf-attack-simulation`, `testing-for-xss-vulnerabilities`

---

## Slice B.1 — Exact Money & Currency Primitive (`commerce/money/`)

* **Skills:** `golang-structs-interfaces`, `golang-safety`, `golang-error-handling`, `golang-testing`
* **Goal:** Eliminate floating-point rounding bugs and currency-mixing errors across all commerce starters.
* **Deliverables:**
  * `commerce/money/currency.go`:
    * `Currency` type with ISO-4217 code (`USD`, `EUR`, `GBP`, `CAD`, `AUD`, `JPY`, `MXN`, `BRL`, `INR`, `KWD`, etc.), symbol, and minor-unit scale (`0`, `2`, `3`).
    * `ParseCurrency(code string) (Currency, error)` and `RegisterCurrency(Currency)` for custom/regional currencies.
  * `commerce/money/money.go`:
    * `Money` value struct (`Amount int64`, `Currency Currency`) with strict JSON marshaling/unmarshaling (`{"amount":2500,"currency":"USD"}`) rejecting invalid currencies or mismatched types.
    * Overflow-checked arithmetic: `Add`, `Sub`, `Mul(factor int64)`, `Neg`, `Abs`, `Compare`, `Equal`, `IsZero`, `IsPositive`, `IsNegative`.
    * `ApplyBasisPoints(bps int64)` (e.g. `825` = 8.25% tax, `1000` = 10% discount) using deterministic half-up integer rounding.
    * `Allocate(ratios ...int64) ([]Money, error)` — penny-exact distribution ensuring `SUM(parts) == original` with zero rounding drift (critical for promo proration and future marketplace splits).
    * `Format()` producing human-readable strings (`"$25.00"`, `"-€12.50"`, `"¥1,500"`).
    * All cross-currency operations return `ErrCurrencyMismatch`.
* **Exit Criteria:**
  * Table-driven unit tests cover 0/2/3-decimal currencies, `math.MaxInt64` overflow protection, negative amounts, `Allocate` sum conservation across prime ratios, JSON round-trip validation, and `ErrCurrencyMismatch`.

---

## Slice B.2 — Provider-Agnostic Payments, Idempotent Webhooks & `DevGateway` (`commerce/payments/`)

* **Skills:** `golang-structs-interfaces`, `golang-database`, `golang-security`, `golang-error-handling` | *Security Verification:* `exploiting-race-condition-vulnerabilities`, `testing-for-business-logic-vulnerabilities`
* **Goal:** Provide a clean payment gateway abstraction with a zero-key local `DevGateway`, a production-ready `StripeGateway`, and DB-backed webhook idempotency.
* **Deliverables:**
  * `commerce/payments/gateway.go`:
    * Core types: `IntentStatus` (`requires_payment`, `processing`, `succeeded`, `canceled`, `failed`), `PaymentIntent`, `CreateIntentInput` (requiring `IdempotencyKey`, `OrderID`, `Amount money.Money`, `Metadata`), `RefundInput`, `Refund`, `WebhookEvent`.
    * `Gateway` interface: `Name() string`, `CreateIntent`, `GetIntent`, `ConfirmIntent`, `Capture`, `Cancel`, `Refund`, `ParseWebhook(r *http.Request) (WebhookEvent, error)`.
  * `commerce/payments/dev.go`:
    * `DevGateway` — pure-Go simulated gateway with zero external dependencies, deterministic test tokens (`tok_ok` -> `succeeded`, `tok_decline` -> `failed`, `tok_pending` -> `requires_payment`), simulated refund support, and HMAC-signed webhook verification via `signing.TimestampSigner`.
    * `DevCheck(gw Gateway) checks.Check` (`commerce.E001`, `DeployOnly: true`, `SeverityError`) failing `butterfly check --deploy` if `DevGateway` is configured in production.
  * `commerce/payments/stripe.go`:
    * `StripeGateway` using stdlib `net/http` (`context.Context`-aware, configurable base URL for unit tests with `httptest.Server`, `Idempotency-Key` header on all mutations, `Stripe-Signature` `t=<ts>,v1=<hex>` HMAC-SHA256 verification with constant-time compare and 5-minute replay window).
  * `commerce/payments/events.go`:
    * Dialect-safe migration (`commerce_payment_events` table with `UNIQUE(provider, event_id)`).
    * `EventStore.RecordOnce(ctx, provider, eventID, eventType)` returning `(firstTime bool, err error)` inside `db.Atomic` so duplicate or concurrent webhook deliveries are processed at most once.
* **Exit Criteria:**
  * Unit tests verify `DevGateway` approve/decline/refund flows, `commerce.E001` deploy check failure, `StripeGateway` HTTP interactions + valid/tampered/expired `Stripe-Signature` verification (against `httptest.Server`), and concurrent `EventStore.RecordOnce` race tests passing with `-race`.

---

## Slice B.3 — Atomic TTL Capacity Holds (`commerce/holds/`)

* **Skills:** `golang-database`, `golang-concurrency`, `golang-context`, `golang-error-handling` | *Security Verification:* `exploiting-race-condition-vulnerabilities`
* **Goal:** Build a reusable, dialect-safe TTL reservation engine that prevents overselling physical SKUs (Phase B) and generalizes cleanly to appointment slots (Phase C) and prep capacity (Phase D).
* **Deliverables:**
  * `commerce/holds/holds.go`:
    * Dialect-safe migration (`commerce_holds` table: `id`, `resource_type`, `resource_key`, `owner_key`, `quantity`, `status` [`active`, `committed`, `released`, `expired`], `expires_at`, `created_at`, `updated_at`, indexed on `(resource_type, resource_key, status, expires_at)`).
    * `Manager` with injectable clock (`SetNowFunc`) for deterministic tests:
      * `Acquire(ctx, AcquireInput{ResourceType, ResourceKey, OwnerKey, Quantity, TotalCapacity, TTL})` — runs inside `db.Atomic`, counts active non-expired holds (`status = 'active' AND expires_at > now`), rejects with `ErrInsufficientCapacity` if `activeHeld + quantity > TotalCapacity`, inserts hold, and schedules an expiration reaper task (`tasks.Enqueue` with `RunAt: expiresAt` via `db.OnCommit`).
      * `ActiveQuantity(ctx, resourceType, resourceKey) (int64, error)` — returns current non-expired held quantity.
      * `Commit(ctx, holdID)` — atomically marks an active, non-expired hold as `committed` (returns `ErrHoldExpired` if expired or `ErrHoldNotActive` if already released/committed).
      * `Release(ctx, holdID)` — marks an active hold as `released` (idempotent on already-released/expired holds).
      * `ExpireStale(ctx) (int64, error)` — transitions all `active` holds with `expires_at <= now` to `expired`.
    * `RegisterTasks(m *tasks.Manager)` registering `commerce.holds.expire` task.
* **Exit Criteria:**
  * Concurrency test spawns 10 goroutines racing to hold `quantity=1` against `TotalCapacity=3` on SQLite WAL: **exactly 3 succeed** and 7 receive `ErrInsufficientCapacity` with zero `SQLITE_BUSY` errors.
  * Expiry tests prove expired holds do not block new acquisitions, `Commit` rejects expired holds, and `ExpireStale` transitions them cleanly.

---

## Slice B.4 — Level 1 `dtc` Starter: Domain, Migrations, Headless API & Admin (`starters/dtc/`)

* **Skills:** `golang-project-layout`, `golang-database`, `golang-security`, `golang-swagger` | *Security Verification:* `testing-for-business-logic-vulnerabilities`, `testing-api-for-broken-object-level-authorization`, `testing-api-for-mass-assignment-vulnerability`, `exploiting-race-condition-vulnerabilities`
* **Goal:** Author the complete `dtc` domain app, SQLite/Postgres migrations, pure headless `/api/v1/*` JSON API, `admin/` resources, and `seed` command.
* **Deliverables (`starters/dtc/common/` + `starters/dtc/headless/`):**
  * **Schema Migrations (`migrations.go.tmpl`):**
    * `dtc_products` (`id`, `slug`, `title`, `description`, `image_key`, `active`, `created_at`, `updated_at`)
    * `dtc_variants` (`id`, `product_id`, `sku`, `title`, `price_cents`, `currency`, `stock_on_hand`, `active`, `created_at`, `updated_at`)
    * `dtc_carts` (`id`, `owner_id`, `guest_token_hash`, `promo_code`, `created_at`, `updated_at`)
    * `dtc_cart_items` (`id`, `cart_id`, `variant_id`, `quantity`, `created_at`, `updated_at`)
    * `dtc_promo_codes` (`code`, `kind` [`percent_bps`, `fixed_cents`], `value`, `min_subtotal_cents`, `active`, `expires_at`)
    * `dtc_orders` (`id`, `order_number`, `owner_id`, `email`, `status` [`pending`, `paid`, `fulfilled`, `canceled`, `refunded`], `currency`, `subtotal_cents`, `discount_cents`, `tax_cents`, `shipping_cents`, `total_cents`, `shipping_address_json`, `payment_provider`, `payment_intent_id`, `hold_ids_json`, `created_at`, `updated_at`)
    * `dtc_order_items` (`id`, `order_id`, `variant_id`, `sku_snapshot`, `title_snapshot`, `unit_price_cents`, `quantity`, `line_total_cents`)
  * **Domain Services (`store_service.go.tmpl`):**
    * Catalog browsing with live `available_stock = stock_on_hand - holds.ActiveQuantity(...)` and presigned media upload/download URLs via `storage/`.
    * Guest cart token signed via `signing.Signer` (HttpOnly cookie) with automatic guest-to-user cart merge (`MergeGuestCart`) on login/register.
    * Server-authoritative cart pricing (`PriceCart`) using `commerce/money` (subtotal, promo discount, flat/free-over-threshold shipping, configurable tax bps, grand total).
    * Transactional Checkout (`Checkout`):
      1. Validates shipping details and non-empty cart.
      2. Acquires `commerce/holds` for every line item inside `db.Atomic`.
      3. Creates immutable `dtc_orders` + `dtc_order_items` snapshot (`status: pending`).
      4. Calls `payments.Gateway.CreateIntent` (and in `DevGateway` direct-confirm mode or webhook callback, finalizes payment).
      5. On payment confirmation (`FinalizeOrderPayment`, idempotent via `payments.EventStore.RecordOnce`): commits holds, decrements `stock_on_hand`, clears cart, sets `status: paid`, and enqueues order receipt email via `tasks/` + `mail/`.
      6. On payment failure/decline: releases holds and marks order `canceled`.
  * **Pure Headless API (`store_api.go.tmpl`):**
    * `GET /healthz`
    * `GET /api/v1/products`, `GET /api/v1/products/{slug}`
    * `GET /api/v1/cart`, `POST /api/v1/cart/items`, `PATCH /api/v1/cart/items/{id}`, `DELETE /api/v1/cart/items/{id}`, `POST /api/v1/cart/promo`
    * `POST /api/v1/checkout`, `POST /api/v1/payments/webhook/{provider}`
    * `GET /api/v1/orders`, `GET /api/v1/orders/{id}` (strict owner-or-staff BOLA check)
  * **Admin & Seed (`seed.go.tmpl`):**
    * Registers `products`, `variants`, `promo_codes`, and `orders` with Butterfly's headless `admin/`.
    * `seed` command creates demo customer (`shopper@example.com` / `butterfly-shop-pass`), demo admin (`admin@example.com` / `butterfly-admin-pass`, staff+superuser), 4 realistic DTC products with variants/stock, and promo code `WELCOME10` (10% off).
* **Exit Criteria:**
  * Generated `dtc` unit/integration tests verify: catalog listing, guest-to-user cart merge, promo code math, server-authoritative pricing (rejecting unknown price fields), concurrent checkout oversell prevention, webhook idempotency, order receipt captured in `mail.MemoryBackend`, and BOLA `403` when another user requests someone else's order.

---

## Slice B.5 — Level 1 `dtc` HTMX Storefront, Registry Wiring & Smoke Gate (`starters/dtc/htmx/`)

* **Skills:** `golang-testing`, `golang-documentation` | *Security Verification:* `testing-for-xss-vulnerabilities`, `performing-csrf-attack-simulation`, `performing-security-headers-audit`
* **Goal:** Ship a polished, zero-build HTMX storefront for `dtc`, register Level 1 `dtc` in `starters/registry.go`, and extend the automated Scaffold Smoke Gate to validate every starter automatically.
* **Deliverables:**
  * `starters/dtc/htmx/web.go.tmpl` + `templates/` (all under `ExcludeOpenAPI()` + `htmx.SecurityHeaders()`):
    * **Storefront Home (`/`) & Product Grid:** Search/filter bar (`hx-get="/"` with `hx-push-url="true"`), product cards showing formatted price range and stock status.
    * **Product Detail (`/products/{slug}`):** Live variant selector (`hx-get="/products/{slug}/variant?variant_id=..."`) swapping price, SKU, availability badge, and "Add to Cart" button state without full page reload.
    * **Cart Drawer & Badge (`/cart`, `/cart/items`, `/cart/promo`):** Slide-over/inline cart panel updated via `HX-Trigger: cartUpdated` + live navbar badge count + quantity increment/decrement/remove + promo code form (`WELCOME10`) with inline `422` errors.
    * **Progressive Checkout (`/checkout`):** Shipping form with RFC 9457 `422` inline field validation, order summary, and built-in `DevGateway` card selector ("Test Card — Approve" vs. "Test Card — Simulate Decline") so newcomers can test both success and decline paths immediately.
    * **Order Confirmation & History (`/orders`, `/orders/{id}`):** Clean receipt view and customer order history.
    * **Auth Pages (`/login`, `/register`, `/logout`):** Merges guest cart automatically upon browser sign-in/sign-up.
  * `starters/registry.go`:
    * Register `dtc` (`Level: 1`, `Templates: [htmx, headless]`).
  * `starters/smoke_test.go`:
    * Update starter-specific OpenAPI assertions so `TestScaffoldSmokeGate` validates both `minimal/*` and `dtc/*` (`go mod tidy`, `go test -race ./...`, binary build, `migrate`, idempotent `seed`, `check`, `openapi export` with zero HTML route leakage, and `startapp`).
* **Exit Criteria:**
  * `butterfly starters` displays Level 0 `minimal` and Level 1 `dtc`.
  * `go vet ./...` and `go test -race ./...` pass across the entire repo including `TestScaffoldSmokeGate/dtc/htmx` and `TestScaffoldSmokeGate/dtc/headless`.
  * Manual smoke run (`butterfly startproject myshop --starter dtc --template htmx && cd myshop && go run . migrate && go run . seed && go run . serve`) completes browse -> variant select -> add to cart -> apply `WELCOME10` -> checkout -> order confirmation in the browser with zero external services.

---

## Verification Checklist Before Closing Phase B

- [x] `commerce/money`, `commerce/payments`, and `commerce/holds` unit & race tests green
- [x] `TestScaffoldSmokeGate` passes for `minimal/htmx`, `minimal/headless`, `dtc/htmx`, and `dtc/headless`
- [ ] Postgres parity test verified for `commerce/payments` and `commerce/holds` (when `TEST_POSTGRES_URL` is set) *(parity tests implemented and ready for CI/local Postgres with `TEST_POSTGRES_URL`)*
- [x] Security audit verified: zero overselling under concurrent checkout, server-authoritative totals, idempotent webhooks, BOLA on orders, CSRF on cart/checkout/auth mutations, strict HTML CSP (`script-src 'self'`), deploy check `commerce.E001` blocks `DevGateway` in prod
- [x] Update [ROADMAP.md](./ROADMAP.md) Phase B status to **Done** and draft `PHASE_C_SERVICE_STARTER.md`
