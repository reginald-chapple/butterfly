What will make this framework stand is app starters, if we set up a collection of that constitute e-commerce business models like:
 - Branded DTC Websites: Your own online storefront where you control branding, pricing, checkout, and customer data, though you drive your own traffic (e.g., via SEO, email, or ads)
 - Service booking: A service-based e-commerce business lets customers book, buy packages, or pay for services online instead of relying solely on quotes or phone calls. It typically starts with low overhead because you don't carry physical inventory.
 - Marketplace: A platform hosts listings from many different sellers and earns money through commissions, listing fees, or ads.
 - Subscription: Customers pay recurring fees (monthly or annually) for regular deliveries of consumables or ongoing access to digital goods and memberships.
 - Social Commerce: Buying and selling happens directly inside social media apps or feeds rather than sending shoppers to a separate website.
 - Digital Products / Software: Selling downloadable files, courses, templates, or cloud/software access without physical shipping or warehouse inventory.
 - Search & Shopping Engines: Product discovery and comparison surfaces like Google Shopping and Bing Shopping that show listings, prices, and ads to high-intent searchers.

These apps can start with HTMX server-side rendered templates for the starter templates. They are created using the commands CLI:

`butterfly startproject --starter <starter-name> --template htmx`

Turning Butterfly’s `app.App` plugin system into a suite of vertical e-commerce starters is a natural fit—especially since the framework already ships with SQLite/Postgres parity, built-in Ory-inspired auth, transactional background tasks (`tasks/`), storage, and an OpenAPI-backed router (`api/`). Adding an HTMX + `html/template` (or `templ`) web layer alongside the headless JSON API lets each starter ship as a zero-build, single-binary storefront while preserving the OpenAPI contract for future Flutter/Angular clients.

Because Butterfly’s core abstraction is composable `app.App` modules with isolated migrations (`db/migrate/`), permissions (`auth/perm/`), and background jobs (`tasks/`), the best architecture is a **shared commerce kernel (`commerce/*`)** composed into **seven thin vertical starter binaries (`starters/*`)**.

---

## 1. Shared Commerce Apps (`pkg/commerce/*`)

Every e-commerce business model shares core primitives that should live as reusable `app.App` packages rather than duplicated per starter:

| Shared App | Core Responsibilities & Models | Butterfly Integration |
| --- | --- | --- |
| **`commerce/catalog`** | Polymorphic `Offer` / `SKU` (`physical`, `service`, `digital`, `plan`), variants, pricing tiers, tax categories, media assets, and attribute JSON schemas. | `storage/` for product media; `api/pagination/` for cursor/offset browsing; `admin/` registration. |
| **`commerce/cart`** | Ephemeral guest carts (cookie-bound) merged into authenticated user carts on login; line items, promo/coupon engine, tax & shipping calculation hooks. | `auth/session` guest-to-user cart merge hook; `cache/` for active cart state. |
| **`commerce/orders`** | Immutable order snapshots, line-item state machines (`pending`, `paid`, `fulfilled`, `refunded`), split-order support (for marketplaces), and ledger entries. | `db.Atomic` + `db.OnCommit` to guarantee inventory lock and task enqueue happen atomically. |
| **`commerce/payments`** | Provider-agnostic `Gateway` interface (Stripe, Square, Braintree, manual/COD), idempotency keys, webhook signature verification, and refund orchestration. | `signing/` for webhook/callback verification; `tasks/` for async webhook retries and receipt emails. |
| **`commerce/fulfillment`** | Pluggable fulfillment drivers: shipping labels/tracking (physical), license/download link issuance (digital), calendar slot confirmation (service). | `tasks/` transactional outbox; `realtime/` SSE order status push to HTMX (`hx-ext="sse"`). |
| **`commerce/analytics`** | Lightweight event ingestion (`view`, `add_to_cart`, `checkout_start`, `purchase`), conversion funnels, and seller/merchant rollups. | SQLite/Postgres time-bucketed queries; `admin/` dashboard widgets. |
| **`commerce/htmxui`** | Shared `html/template` layout engine, CSRF hidden-input injector, `HX-Trigger` toast/event helpers, and Tailwind/PicoCSS base partials. | Bridges `auth/session` browser CSRF tokens and RFC 9457 validation errors into inline HTMX HTML fragments. |

---

## 2. How Each Starter Composes the Apps

Each starter in `starters/<model>/` is a `main.go` wiring `app.Engine` with `commerce/*`, 1–2 model-specific apps, and tailored HTMX templates:

### 1. Branded DTC Website (`starters/dtc`)

* **Composes:** `catalog`, `cart`, `orders`, `payments`, `fulfillment` (shipping driver) + **`dtc/inventory`** & **`dtc/marketing`**.
* **Domain Additions:** Warehouse stock reservations with TTL, back-in-stock alerts, bundle/kit SKUs, and abandoned-cart email sequences via `tasks/`.
* **HTMX Storefront:** Slide-over cart drawer (`hx-post="/cart/items"` updating badge + drawer via `HX-Trigger`), live variant/size selector swapping price & stock status (`hx-get="/products/{slug}/variant"`), and single-page progressive checkout.

### 2. Service Booking (`starters/booking`)

* **Composes:** `catalog` (`service` offers), `cart` (packages/add-ons), `orders`, `payments` + **`booking/scheduling`** & **`booking/staff`**.
* **Domain Additions:** Provider availability rules, buffer times, resource/room constraints, timezone-aware slot generation, prepaid session packages/credits, and cancellation/reschedule policies.
* **HTMX Storefront:** Interactive week/day slot picker (`hx-get="/slots?service=X&date=Y"`), instant slot hold with countdown timer during checkout, and a staff calendar/check-in portal powered by `perm.Require("booking.manage")`.

### 3. Multi-Vendor Marketplace (`starters/marketplace`)

* **Composes:** `catalog`, `cart`, `orders`, `payments` (Stripe Connect / split payouts), `fulfillment` + **`marketplace/vendors`** & **`marketplace/ledger`**.
* **Domain Additions:** Vendor onboarding/KYC state, per-vendor storefronts, commission & listing-fee rules, parent-order-to-sub-order splitting (`Order` -> `VendorSubOrder`), and escrow/payout schedules.
* **HTMX Storefront:** Multi-vendor cart grouped by seller with independent shipping options, vendor self-service dashboard (listings, sub-orders, payout balance), and inline buyer-seller messaging via `realtime/`.

### 4. Subscription & Membership (`starters/subscriptions`)

* **Composes:** `catalog` (`plan` offers), `orders`, `payments` (vaulted payment methods) + **`subs/billing`** & **`subs/entitlements`**.
* **Domain Additions:** Billing cycles (monthly/annual/metered), trial periods, proration on upgrades/downgrades, dunning retry schedules (`tasks/` with exponential backoff), and entitlement middleware (`subs.RequirePlan("pro")`) gating digital content or recurring physical box shipments.
* **HTMX Storefront:** Plan comparison toggle (`hx-get="/pricing?interval=annual"`), self-service customer portal for skipping a box, swapping box contents, pausing, or updating cards without full page reloads.

### 5. Social Commerce (`starters/social`)

* **Composes:** `catalog`, `cart`, `orders`, `payments`, `fulfillment` + **`social/drops`** & **`social/affiliates`**.
* **Domain Additions:** Ultra-fast link-in-bio / shoppable post landing pages, creator attribution codes & commission tracking, flash-drop inventory queues, and webhook/feed sync adapters (Instagram/TikTok catalog feeds).
* **HTMX Storefront:** Mobile-first, zero-chrome "tap-to-buy" product cards designed for in-app browsers (WebViews), one-tap express checkout, and a live creator referral dashboard (`realtime/` SSE commission ticker).

### 6. Digital Products & Software (`starters/digital`)

* **Composes:** `catalog` (`digital` offers), `cart`, `orders`, `payments` + **`digital/vault`** & **`digital/licensing`**.
* **Domain Additions:** Private S3/RustFS file storage with short-lived presigned download URLs (`storage/`), download count/IP throttling, software license key generation & machine-activation endpoints, and drip-fed course/module access.
* **HTMX Storefront:** Instant post-payment download & license key reveal screen (polled or pushed via `realtime/` SSE immediately on payment webhook), customer library page with versioned release updates, and a `/api/v1/licenses/verify` JSON endpoint for desktop/CLI apps.

### 7. Search & Shopping Engine (`starters/shopping-engine`)

* **Composes:** `catalog`, `analytics` + **`engine/ingestion`**, **`engine/search`**, & **`engine/cpc`**.
* **Domain Additions:** Merchant product feed ingestion (XML/CSV/JSON scheduled crawlers via `tasks/`), normalized product canonicalization/deduplication (matching UPC/GTIN across merchants), full-text + faceted search (SQLite FTS5 / Postgres `tsvector`), price-history tracking, and CPC (cost-per-click) sponsored placement auctions with click-fraud filtering.
* **HTMX Storefront:** Instant search-as-you-type (`hx-get="/search"` with `hx-trigger="keyup changed delay:200ms"`), dynamic multi-facet sidebar filters pushing URL state (`hx-push-url="true"`), side-by-side merchant price comparison tables, and tracked outbound redirect links (`/out/{offer_id}`).

---

## 3. Recommended Directory Layout

```text
butterfly/
├── api/ db/ auth/ tasks/ mail/ storage/ cache/ admin/ realtime/  # Core framework
├── commerce/                     # Shared e-commerce app.App modules
│   ├── catalog/
│   ├── cart/
│   ├── orders/
│   ├── payments/
│   ├── fulfillment/
│   ├── analytics/
│   └── htmxui/                   # Template renderer, CSRF & RFC 9457 form binder
└── starters/                     # Independent single-binary reference apps
    ├── dtc/
    ├── booking/
    ├── marketplace/
    ├── subscriptions/
    ├── social/
    ├── digital/
    └── shopping-engine/

```

### Architectural Glue Worth Adding to Wave 1 / Wave 4

To make HTMX templates feel as first-class as Flutter/Angular in Butterfly without duplicating handlers:

1. **Content-Negotiated Handlers (`api.Negotiate`):** Allow a single route handler to return JSON (`application/json`) when called by mobile/SPA clients or render an HTMX partial (`text/html`) when the `HX-Request: true` header is present.
2. **RFC 9457 -> HTML Form Error Mapping:** Map `api.Problem.Errors` (`map[string]string`) directly into template context so invalid form submissions re-render the exact HTMX form fragment with field-level errors and a `422 Unprocessable Entity` status (configured via `htmx.config.responseHandling`).

Would you like to design the `commerce/htmxui` content-negotiation bridge first, or sketch out the shared `commerce/catalog` and `commerce/orders` schemas?

Both restaurants and hotels span **two distinct operational engines** in e-commerce: **capacity-based reservations** and **real-time food/room delivery**. While `commerce/booking` handles time-slot appointments, hospitality requires **resource-pool & date-range inventory** plus **live prep-to-door fulfillment**.

Rather than forcing them into a basic service-booking starter, they fit cleanly as two additional starters—or as **Hospitality (`starters/hospitality`)** and **Food & Delivery (`starters/food-delivery`)**—built on two shared hospitality modules:

---

### 1. Shared Hospitality Modules (`commerce/*`)

| Shared App | Core Responsibilities & Models | How It Differs from Standard `booking` & `fulfillment` |
| --- | --- | --- |
| **`commerce/reservations`** | **Date-range & capacity-pool inventory:** room types/units (nights, check-in/out windows, housekeeping turn status, dynamic nightly rates, occupancy/pet/resort fees) and dining floor plans (table combinatorics, party size, turn-time windows, pacing limits per 15-min slot). | Standard service booking locks 1 staff member for 1 fixed slot; reservations allocate across **multi-night date ranges** or **combinable table capacities** with overbooking buffers and hold deposits. |
| **`commerce/dispatch`** | **Prep-queued & local delivery fulfillment:** menu modifiers/add-ons, kitchen ticket routing (KDS), prep-time throttling, delivery zones (geofenced polygons or radius), driver assignment, and pickup/curbside/room-service modes. | Standard shipping creates a carrier label days later; food/room delivery requires **minute-level prep SLAs**, modifier pricing, live kitchen status (`received` -> `prepping` -> `out_for_delivery`), and tip handling. |

---

### 2. How the Two Starters Look

#### 8. Restaurant & Local Delivery (`starters/food-delivery`)

* **Composes:** `catalog` (menus, dayparts/breakfast-lunch-dinner schedules, modifier groups), `cart` (tipping, delivery fee by zone, minimum order rules), `orders`, `payments` (auth-and-capture for tip adjustments), **`commerce/reservations`** (table reservations), & **`commerce/dispatch`**.
* **Domain Additions:** Menu availability windows (e.g., lunch ends at 2:30 PM), kitchen load throttling (auto-extending quoted delivery/pickup ETA when active tickets spike), waitlist/table-pacing rules, and optional courier webhook adapters (DoorDash Drive / Uber Direct) alongside in-house drivers.
* **HTMX Storefront:**
* **Menu & Modifiers:** Clicking a dish opens an HTMX modal (`hx-get="/menu/{item}/customize"`) calculating dynamic add-on prices in real time.
* **Order Mode Switcher:** Toggling `Delivery` (address/zone check) vs. `Pickup` vs. `Dine-In Reservation` updates available items and live wait/prep ETAs via `HX-Trigger`.
* **Live Order Tracker & KDS:** Customer order page and back-of-house Kitchen Display System both subscribe to `realtime/` SSE streams—bumping a ticket in the kitchen immediately updates the customer's progress bar.



#### 9. Hotel & Lodging (`starters/hospitality`)

* **Composes:** `catalog` (room categories, rate plans, packages/enhancements, on-property dining/spa), `cart` (multi-night stay + add-ons), `orders` (guest folio / incidentals ledger), `payments` (deposit + incidental pre-authorization), **`commerce/reservations`**, & **`commerce/dispatch`** (room service / on-property dining).
* **Domain Additions:** Nightly rate calendars (seasonal pricing, min-night stays, weekend rules), room-unit assignment & housekeeping readiness states (`dirty`, `inspected`, `ready`), self-check-in / digital key code issuance, and unified **Guest Folio** billing (charging room service or spa bookings directly to the active stay).
* **HTMX Storefront:**
* **Date-Range & Occupancy Search:** Interactive check-in/check-out + guest-count bar (`hx-get="/rooms/availability"`) returning available room tiers with total stay tax/fee breakdowns.
* **Guest Stay Portal:** Mobile-friendly HTMX portal for pre-arrival check-in, viewing room access codes, ordering room service via `commerce/dispatch`, and viewing live folio charges.
* **Front-Desk & Housekeeping Board:** Internal HTMX grid (`perm.Require("hospitality.frontdesk")`) showing arrivals, departures, room status flips (`hx-patch="/rooms/{id}/status"`), and active room-service tickets.



---

### Updated Composable Matrix

With these two added, the 9 starters map cleanly across every e-commerce transaction model using only **9 shared `commerce/*` modules**:

* **Physical / Catalog Goods:** `dtc`, `marketplace`, `social`
* **Recurring / Access:** `subscriptions`, `digital`
* **Discovery / Aggregation:** `shopping-engine`
* **Time, Space & Local Prep:** `booking` (1:1 appointments), `food-delivery` (menus, table pacing & local dispatch), `hospitality` (multi-night room inventory, folios & room service)

Would you like to examine how `commerce/reservations` models both **nightly hotel inventory** and **15-minute restaurant table pacing** without overcomplicating the SQLite/Postgres schema?