.PHONY: test test-race test-postgres vet fmt lint tidy build-cli clean

GO ?= go
PACKAGES ?= ./...

## test: Run unit and integration tests (SQLite in-memory default)
test:
	$(GO) test $(PACKAGES)

## test-race: Run tests with Go's race detector enabled
test-race:
	$(GO) test -race -count=1 $(PACKAGES)

## test-postgres: Run database/auth/tasks tests against PostgreSQL (requires TEST_POSTGRES_URL)
test-postgres:
	@if [ -z "$(TEST_POSTGRES_URL)" ]; then \
		echo "ERROR: TEST_POSTGRES_URL is not set (e.g. postgres://user:pass@localhost:5432/butterfly_test?sslmode=disable)"; \
		exit 1; \
	fi
	TEST_POSTGRES_URL="$(TEST_POSTGRES_URL)" $(GO) test -race -count=1 $(PACKAGES)

## vet: Run go vet across all packages
vet:
	$(GO) vet $(PACKAGES)

## fmt: Format all Go source files
fmt:
	gofmt -s -w .

## lint: Run golangci-lint if installed, otherwise fall back to go vet
lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run $(PACKAGES); \
	else \
		echo "golangci-lint not found; running go vet"; \
		$(GO) vet $(PACKAGES); \
	fi

## tidy: Tidy go.mod and go.sum
tidy:
	$(GO) mod tidy

## build-cli: Build the standalone butterfly scaffolder CLI binary
build-cli:
	$(GO) build -o bin/butterfly ./cmd/butterfly

## clean: Remove build and coverage artifacts
clean:
	rm -rf bin/ coverage.out coverage.html
