// Copyright © 2026 Reginald Chapple (Butterfly)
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

package storage

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"butterfly/api"
	"butterfly/app"
	"butterfly/checks"
	"butterfly/config"
)

// AppName is the canonical registry name for Butterfly's built-in storage app.
const AppName = "storage"

// Canonical system check IDs for the storage subsystem.
const (
	CheckIDS3Config       = "storage.E001"
	CheckIDDeployLocal    = "storage.W001"
	CheckIDInsecureS3HTTP = "storage.W002"
)

const devFallbackPresignKey = "butterfly-dev-only-storage-presign-secret-do-not-use-in-prod"

// AppOption customizes storage.App.
type AppOption func(*App)

// WithBackend injects an explicit Storage implementation (e.g. LocalStorage or S3Storage).
func WithBackend(backend Storage) AppOption {
	return func(a *App) {
		a.backend = backend
		a.owned = false
	}
}

// WithMountLocalHandler mounts LocalStorage's presigned GET/PUT HTTP handler
// at prefix (e.g. "/storage") on *api.Router when LocalStorage is active.
func WithMountLocalHandler(prefix string) AppOption {
	return func(a *App) {
		a.mountPrefix = strings.TrimRight(strings.TrimSpace(prefix), "/")
	}
}

// App integrates Butterfly's pluggable Storage and Presigner into app.Engine.
type App struct {
	backend     Storage
	owned       bool
	mountPrefix string
}

var (
	_ app.App            = (*App)(nil)
	_ app.Initializer    = (*App)(nil)
	_ app.Shutdowner     = (*App)(nil)
	_ api.RouteRegistrar = (*App)(nil)
	_ checks.Registrar   = (*App)(nil)
)

// NewApp constructs a pluggable storage.App ready to register on *app.Engine.
func NewApp(opts ...AppOption) *App {
	a := &App{owned: true}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns "storage".
func (a *App) Name() string { return AppName }

// Storage returns the wired Storage backend after Init.
func (a *App) Storage() Storage { return a.backend }

// Init initializes the configured LocalStorage or S3Storage backend and provides
// Storage (and Presigner when supported) into Engine.
func (a *App) Init(_ context.Context, e *app.Engine) error {
	if a.backend == nil {
		scfg := e.Config().Storage
		switch strings.ToLower(strings.TrimSpace(scfg.Backend)) {
		case config.StorageBackendS3:
			s3Store, err := NewS3Storage(S3Config{
				Bucket:               scfg.S3Bucket,
				Region:               scfg.S3Region,
				Endpoint:             scfg.S3Endpoint,
				AccessKeyID:          scfg.S3AccessKeyID,
				SecretAccessKey:      scfg.S3SecretAccessKey,
				UsePathStyle:         scfg.S3UsePathStyle,
				ServerSideEncryption: "AES256",
			})
			if err != nil {
				return fmt.Errorf("initializing s3 storage: %w", err)
			}
			a.backend = s3Store
			a.owned = true
		default:
			key := strings.TrimSpace(e.Config().Security.SecretKey)
			if key == "" && !e.Config().IsProduction() {
				key = devFallbackPresignKey
			}
			baseURL := scfg.BaseURL
			if baseURL == "" && a.mountPrefix != "" {
				baseURL = a.mountPrefix
			}
			localStore, err := NewLocalStorage(LocalConfig{
				RootDir:    scfg.LocalRoot,
				BaseURL:    baseURL,
				SigningKey: []byte(key),
			})
			if err != nil {
				return fmt.Errorf("initializing local storage: %w", err)
			}
			a.backend = localStore
			a.owned = true
		}
	}

	if err := app.Provide[Storage](e, a.backend); err != nil {
		return fmt.Errorf("providing storage backend: %w", err)
	}
	if p, ok := a.backend.(Presigner); ok {
		if err := app.Provide[Presigner](e, p); err != nil {
			return fmt.Errorf("providing storage presigner: %w", err)
		}
	}
	return nil
}

// RegisterRoutes optionally mounts LocalStorage's signed upload/download HTTP
// handler when WithMountLocalHandler was configured.
func (a *App) RegisterRoutes(r *api.Router) error {
	if a.mountPrefix == "" {
		return nil
	}
	local, ok := a.backend.(*LocalStorage)
	if !ok {
		return nil
	}
	h := local.Handler()
	pattern := a.mountPrefix + "/{path...}"
	if err := r.HandleRaw(http.MethodGet, pattern, h, api.WithName("storage.presigned.get"), api.WithSummary("Download object via presigned URL")); err != nil {
		return err
	}
	return r.HandleRaw(http.MethodPut, pattern, h, api.WithName("storage.presigned.put"), api.WithSummary("Upload object via presigned URL"))
}

// Shutdown closes LocalStorage's os.Root handle if owned by this App.
func (a *App) Shutdown(_ context.Context) error {
	if !a.owned || a.backend == nil {
		return nil
	}
	if closer, ok := a.backend.(interface{ Close() error }); ok {
		return closer.Close()
	}
	return nil
}

// RegisterChecks registers storage system checks (storage.E001, storage.W001, storage.W002).
func (a *App) RegisterChecks(r *checks.Registry) error {
	return r.Register(
		checks.Check{
			Name:       "storage.config",
			Tags:       []string{checks.TagStorage},
			DeployOnly: false,
			Fn:         a.checkConfig,
		},
		checks.Check{
			Name:       "storage.deploy",
			Tags:       []string{checks.TagStorage, checks.TagSecurity},
			DeployOnly: true,
			Fn:         a.checkDeploy,
		},
	)
}

func (a *App) checkConfig(_ context.Context, e *app.Engine) []checks.Message {
	if e == nil || a.backend != nil {
		return nil
	}
	scfg := e.Config().Storage
	if strings.EqualFold(scfg.Backend, config.StorageBackendS3) && strings.TrimSpace(scfg.S3Bucket) == "" {
		return []checks.Message{
			checks.Error(
				CheckIDS3Config,
				"storage.backend is 's3' but storage.s3_bucket is empty.",
				"Set BUTTERFLY_STORAGE_S3_BUCKET to your S3/R2/MinIO bucket name.",
			).WithObject("storage.s3").WithTag(checks.TagStorage),
		}
	}
	return nil
}

func (a *App) checkDeploy(_ context.Context, _ *app.Engine) []checks.Message {
	var msgs []checks.Message
	switch b := a.backend.(type) {
	case *LocalStorage:
		msgs = append(msgs, checks.Warning(
			CheckIDDeployLocal,
			"storage app uses LocalStorage in deployment; uploaded files are tied to a single node's local disk.",
			"Use S3Storage (S3/R2/MinIO) for multi-instance deployments or ensure persistent volume backups.",
		).WithObject("storage.local").WithTag(checks.TagStorage))
	case *S3Storage:
		if b.endpoint != nil && b.endpoint.Scheme != "https" {
			msgs = append(msgs, checks.Warning(
				CheckIDInsecureS3HTTP,
				fmt.Sprintf("S3Storage endpoint %q uses plain HTTP in deployment.", b.endpoint.String()),
				"Use an HTTPS endpoint for production object storage.",
			).WithObject("storage.s3").WithTag(checks.TagStorage))
		}
	}
	return msgs
}
