# Butterfly Starter

A single-binary headless Go API reference application showcasing the full **Butterfly** stack for **Flutter (Dart)** and **Angular (TypeScript)** clients:

- **SQLite-first, PostgreSQL-ready** (`modernc.org/sqlite` WAL default; switch to Postgres via `DATABASE_URL`)
- **Ory-inspired Auth** (`/auth/*`, `/oauth2/*`, `/.well-known/jwks.json`, pre-wired token-bucket rate limiting, dual-mode Angular cookie+CSRF & Flutter Bearer/JWT)
- **Custom Domain App (`notes`)** with offset pagination, allowlist sorting/filtering, ETag `304 Not Modified`, object-level BOLA policy (`perm.Policy`), transactional background task outbox (`tasks/`), presigned file upload/download URLs (`storage/`), and live push notifications (`realtime/` SSE & WebSockets)
- **Headless Admin API** (`/admin/meta` JSON Schema 2020-12 + `/admin/notes` RBAC-enforced CRUD)
- **OpenAPI 3.1** (`/openapi.json` & `openapi.json`) verified for TypeScript (Angular) and Dart (Flutter) SDK generation

## Quickstart (Zero External Dependencies)

```bash
# 1. Apply all SQLite migrations (auth, tasks, notes)
go run ./examples/starter migrate

# 2. (Optional) Create an admin superuser
go run ./examples/starter createsuperuser --email admin@example.com --password 'CorrectHorseBattery99!'

# 3. Boot the API server + in-process background task worker pool
go run ./examples/starter serve
```

Inspect routes, system checks, or export the OpenAPI 3.1 spec at any time:

```bash
go run ./examples/starter routes
go run ./examples/starter check
go run ./examples/starter openapi export -o examples/starter/openapi.json
```

## Switching to PostgreSQL

Set `DATABASE_URL` (no code changes required):

```bash
export DATABASE_URL="postgres://butterfly:secret@localhost:5432/butterfly?sslmode=disable"
go run ./examples/starter migrate
go run ./examples/starter serve
```

## Client SDK Codegen (Angular & Flutter)

```bash
# Angular / TypeScript client
npx openapi-typescript examples/starter/openapi.json -o src/app/api/schema.d.ts
# or OpenAPI Generator (Angular HttpClient service)
npx @openapitools/openapi-generator-cli generate \
  -i examples/starter/openapi.json -g typescript-angular -o ./clients/angular

# Flutter / Dart client
npx @openapitools/openapi-generator-cli generate \
  -i examples/starter/openapi.json -g dart-dio -o ./clients/flutter
```

## Production Hardening & Docker

Run production deployment checks before rollout:

```bash
BUTTERFLY_ENV=production \
BUTTERFLY_DEBUG=false \
BUTTERFLY_SECURITY_SECRET_KEY="$(openssl rand -base64 48)" \
BUTTERFLY_SECURITY_COOKIE_SECURE=true \
BUTTERFLY_SECURITY_ALLOWED_ORIGINS="https://app.example.com" \
go run ./examples/starter check --deploy
```

Build and run the CIS-hardened non-root container:

```bash
docker build -f examples/starter/Dockerfile -t butterfly-starter:latest .

docker run --rm -p 8080:8080 \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --pids-limit 100 \
  --memory 256m \
  --cpus 1.0 \
  -e BUTTERFLY_SECURITY_SECRET_KEY="$(openssl rand -base64 48)" \
  -e BUTTERFLY_SECURITY_COOKIE_SECURE=true \
  -e DATABASE_URL="postgres://..." \
  butterfly-starter:latest
```
