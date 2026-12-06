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

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"butterfly/admin"
	"butterfly/api"
	"butterfly/api/pagination"
	"butterfly/app"
	"butterfly/auth/perm"
	"butterfly/auth/session"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/log"
	"butterfly/middleware"
	"butterfly/realtime"
	"butterfly/storage"
	"butterfly/tasks"
)

const notesTimeFormat = time.RFC3339Nano

// Note is the core domain model for the Butterfly starter application.
type Note struct {
	ID            string    `json:"id"`
	OwnerID       string    `json:"owner_id"`
	Title         string    `json:"title" validate:"required,min=1,max=160" admin:"label=Title"`
	Body          string    `json:"body" admin:"widget=textarea,label=Content"`
	Status        string    `json:"status" validate:"required,oneof=draft active archived"`
	AttachmentKey string    `json:"attachment_key,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// CreateNoteRequest is the strict JSON payload for POST /api/v1/notes.
type CreateNoteRequest struct {
	Title  string `json:"title" validate:"required,min=1,max=160"`
	Body   string `json:"body" validate:"max=10000"`
	Status string `json:"status,omitempty" validate:"oneof=draft active archived"`
}

// UpdateNoteRequest is the strict JSON payload for PATCH /api/v1/notes/{id}.
type UpdateNoteRequest struct {
	ID     string  `path:"id" validate:"required"`
	Title  *string `json:"title,omitempty" validate:"min=1,max=160"`
	Body   *string `json:"body,omitempty" validate:"max=10000"`
	Status *string `json:"status,omitempty" validate:"oneof=draft active archived"`
}

// AdminCreateNoteInput is the strict JSON payload for POST /admin/notes.
type AdminCreateNoteInput struct {
	OwnerID string `json:"owner_id" validate:"required"`
	Title   string `json:"title" validate:"required,min=1,max=160"`
	Body    string `json:"body" validate:"max=10000"`
	Status  string `json:"status" validate:"required,oneof=draft active archived"`
}

// AdminUpdateNoteInput is the strict JSON payload for PATCH/PUT /admin/notes/{id}.
type AdminUpdateNoteInput struct {
	Title  *string `json:"title,omitempty" validate:"min=1,max=160"`
	Body   *string `json:"body,omitempty" validate:"max=10000"`
	Status *string `json:"status,omitempty" validate:"oneof=draft active archived"`
}

// ListNotesRequest holds query parameters for GET /api/v1/notes.
type ListNotesRequest struct {
	pagination.OffsetParams
	Status string `query:"status" validate:"oneof=draft active archived"`
	Sort   string `query:"sort"`
}

// NoteIDRequest holds the path parameter for single-note endpoints.
type NoteIDRequest struct {
	ID string `path:"id" validate:"required"`
}

// AttachmentRequest requests presigned upload/download URLs for a note attachment.
type AttachmentRequest struct {
	ID          string `path:"id" validate:"required"`
	Filename    string `json:"filename" validate:"required,min=1,max=120"`
	ContentType string `json:"content_type" validate:"required"`
}

// AttachmentResponse returns presigned storage URLs for Flutter/Angular direct uploads.
type AttachmentResponse struct {
	Key         string    `json:"key"`
	UploadURL   string    `json:"upload_url"`
	DownloadURL string    `json:"download_url"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// HealthResponse is returned by GET /healthz.
type HealthResponse struct {
	Status string `json:"status"`
}

// NoteNotifyPayload is the background task payload dispatched when a note is created.
type NoteNotifyPayload struct {
	NoteID  string `json:"note_id"`
	OwnerID string `json:"owner_id"`
	Title   string `json:"title"`
}

// noteOwnerPolicy enforces object-level authorization (BOLA defense):
// only the note's owner or an active superuser may read, update, or delete it.
var noteOwnerPolicy = perm.OwnerPolicy(func(n Note) string { return n.OwnerID })

// NotesApp is a complete custom domain app demonstrating Butterfly's pluggable
// app hooks: migrations, typed REST API, ETag caching, BOLA policies,
// transactional background tasks, real-time SSE/WebSocket events, presigned
// file storage, and headless admin CRUD + JSON Schema metadata.
type NotesApp struct {
	engine    *app.Engine
	db        *db.DB
	tasksMgr  *tasks.Manager
	presigner storage.Presigner
	hub       *realtime.Hub

	sortSpec   *pagination.SortSpec
	filterSpec *pagination.FilterSpec
	notifyTask tasks.Definition[NoteNotifyPayload]

	mu       sync.Mutex
	notified []NoteNotifyPayload
}

var (
	_ app.App            = (*NotesApp)(nil)
	_ app.Initializer    = (*NotesApp)(nil)
	_ migrate.Registrar  = (*NotesApp)(nil)
	_ api.RouteRegistrar = (*NotesApp)(nil)
	_ tasks.Registrar    = (*NotesApp)(nil)
	_ admin.Registrar    = (*NotesApp)(nil)
)

// NewNotesApp constructs the starter domain app.
func NewNotesApp() *NotesApp {
	sortSpec, err := pagination.NewSortSpec(map[string]string{
		"created_at": "created_at",
		"updated_at": "updated_at",
		"title":      "title",
		"status":     "status",
	}, "-created_at")
	if err != nil {
		panic(err)
	}

	filterSpec, err := pagination.NewFilterSpec(map[string]pagination.FilterField{
		"status": {
			Column:    "status",
			Type:      pagination.TypeString,
			Operators: []pagination.Operator{pagination.OpEq, pagination.OpIn},
		},
		"owner_id": {
			Column:    "owner_id",
			Type:      pagination.TypeString,
			Operators: []pagination.Operator{pagination.OpEq},
		},
		"title": {
			Column:    "title",
			Type:      pagination.TypeString,
			Operators: []pagination.Operator{pagination.OpContains, pagination.OpPrefix},
		},
	})
	if err != nil {
		panic(err)
	}

	n := &NotesApp{
		sortSpec:   sortSpec,
		filterSpec: filterSpec,
	}
	n.notifyTask = tasks.Definition[NoteNotifyPayload]{
		Name:        "notes.notify",
		Queue:       tasks.DefaultQueue,
		MaxAttempts: 3,
		Handler: func(ctx context.Context, p NoteNotifyPayload) error {
			n.mu.Lock()
			n.notified = append(n.notified, p)
			n.mu.Unlock()
			log.FromContext(ctx).Info("processed note notification task",
				slog.String("note_id", p.NoteID),
				slog.String("owner_id", p.OwnerID),
			)
			return nil
		},
	}
	return n
}

// Name returns "notes".
func (n *NotesApp) Name() string { return "notes" }

// NotifiedEvents returns a snapshot of processed background notifications (for tests).
func (n *NotesApp) NotifiedEvents() []NoteNotifyPayload {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]NoteNotifyPayload, len(n.notified))
	copy(out, n.notified)
	return out
}

// Init resolves framework dependencies from the Engine container.
func (n *NotesApp) Init(_ context.Context, e *app.Engine) error {
	n.engine = e

	database, ok := app.Resolve[*db.DB](e)
	if !ok {
		return fmt.Errorf("notes app requires *db.DB")
	}
	n.db = database

	if mgr, ok := app.Resolve[*tasks.Manager](e); ok {
		n.tasksMgr = mgr
	}
	if p, ok := app.Resolve[storage.Presigner](e); ok {
		n.presigner = p
	}
	if hub, ok := app.Resolve[*realtime.Hub](e); ok {
		n.hub = hub
	}
	return nil
}

// RegisterMigrations contributes the SQLite + PostgreSQL compatible notes table migration.
func (n *NotesApp) RegisterMigrations(r *migrate.Registry) error {
	return r.Register(migrate.Migration{
		App:         "notes",
		ID:          "0001_initial",
		Description: "create notes workspace table",
		Dependencies: []migrate.Key{
			{App: "auth", ID: "0002_identity"},
		},
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS notes (
	id             TEXT PRIMARY KEY,
	owner_id       TEXT NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	title          TEXT NOT NULL,
	body           TEXT NOT NULL DEFAULT '',
	status         TEXT NOT NULL DEFAULT 'active',
	attachment_key TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL,
	updated_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_owner_created ON notes (owner_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notes_status ON notes (status);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `DROP TABLE IF EXISTS notes;`,
		},
	})
}

// RegisterTasks registers the notes.notify background task definition.
func (n *NotesApp) RegisterTasks(m *tasks.Manager) error {
	n.tasksMgr = m
	return tasks.Register(m, n.notifyTask)
}

// RegisterRoutes mounts GET /healthz and /api/v1/notes/* typed endpoints.
func (n *NotesApp) RegisterRoutes(r *api.Router) error {
	if err := api.Get(r, "/healthz", func(context.Context, api.Empty) (HealthResponse, error) {
		return HealthResponse{Status: "ok"}, nil
	},
		api.WithName("healthz"),
		api.WithSummary("Liveness and readiness probe"),
		api.WithTags("system"),
	); err != nil {
		return err
	}

	v1 := r.Group("/api/v1", session.RequireAuth())

	if err := api.Get(v1, "/notes", n.handleList,
		api.WithName("notes.list"),
		api.WithSummary("List the authenticated user's notes"),
		api.WithTags("notes"),
		api.WithRouteMiddleware(middleware.ETag()),
	); err != nil {
		return err
	}

	if err := api.Post(v1, "/notes", n.handleCreate,
		api.WithName("notes.create"),
		api.WithSummary("Create a new note"),
		api.WithTags("notes"),
		api.WithStatus(http.StatusCreated),
	); err != nil {
		return err
	}

	if err := api.Get(v1, "/notes/{id}", n.handleGet,
		api.WithName("notes.get"),
		api.WithSummary("Retrieve a note by ID"),
		api.WithTags("notes"),
	); err != nil {
		return err
	}

	if err := api.Patch(v1, "/notes/{id}", n.handleUpdate,
		api.WithName("notes.update"),
		api.WithSummary("Update an existing note"),
		api.WithTags("notes"),
	); err != nil {
		return err
	}

	if err := api.Delete(v1, "/notes/{id}", n.handleDelete,
		api.WithName("notes.delete"),
		api.WithSummary("Delete a note"),
		api.WithTags("notes"),
	); err != nil {
		return err
	}

	return api.Post(v1, "/notes/{id}/attachment", n.handlePresignAttachment,
		api.WithName("notes.attachment.presign"),
		api.WithSummary("Generate presigned upload and download URLs for a note attachment"),
		api.WithTags("notes", "storage"),
	)
}

// RegisterAdmin registers the Notes resource on Butterfly's headless Admin API
// (/admin/meta and /admin/notes).
func (n *NotesApp) RegisterAdmin(site *admin.Site) error {
	return admin.Register(site, &admin.ModelResource[Note, AdminCreateNoteInput, AdminUpdateNoteInput]{
		Slug:           "notes",
		Label:          "Note",
		PluralLabel:    "Notes",
		App:            "notes",
		ListDisplay:    []string{"id", "owner_id", "title", "status", "created_at"},
		SearchFields:   []string{"title", "body"},
		SortFields:     []string{"created_at", "updated_at", "title", "status"},
		DefaultSort:    "-created_at",
		ReadOnlyFields: []string{"id", "created_at", "updated_at"},
		FilterFields: []admin.FilterMeta{
			{
				Name:      "status",
				Label:     "Status",
				Type:      "string",
				Operators: []pagination.Operator{pagination.OpEq, pagination.OpIn},
				Enum:      []string{"draft", "active", "archived"},
			},
			{
				Name:      "owner_id",
				Label:     "Owner",
				Type:      "string",
				Operators: []pagination.Operator{pagination.OpEq},
			},
		},
		List: func(ctx context.Context, q admin.ListQuery) (pagination.OffsetPage[Note], error) {
			where, err := q.Where(n.filterSpec)
			if err != nil {
				return pagination.OffsetPage[Note]{}, err
			}
			if q.Search != "" {
				like := "%" + escapeSQLiteLike(q.Search) + "%"
				where = where.And(pagination.WhereClause{
					SQL:  `(title LIKE ? ESCAPE '\' OR body LIKE ? ESCAPE '\')`,
					Args: []any{like, like},
				})
			}
			orderBy, err := q.OrderBy(n.sortSpec)
			if err != nil {
				return pagination.OffsetPage[Note]{}, err
			}
			return n.queryNotesPage(ctx, where, orderBy, q.Page, q.PageSize, q.Offset)
		},
		Get: func(ctx context.Context, id string) (Note, error) {
			return n.getNoteByID(ctx, id)
		},
		Create: func(ctx context.Context, in AdminCreateNoteInput) (Note, error) {
			return n.insertNote(ctx, in.OwnerID, in.Title, in.Body, in.Status)
		},
		Update: func(ctx context.Context, id string, in AdminUpdateNoteInput) (Note, error) {
			return n.patchNote(ctx, id, in.Title, in.Body, in.Status)
		},
		Delete: func(ctx context.Context, id string) error {
			return n.deleteNoteByID(ctx, id)
		},
	})
}

func (n *NotesApp) handleList(ctx context.Context, req ListNotesRequest) (pagination.OffsetPage[Note], error) {
	actor, ok := session.IdentityFromContext(ctx)
	if !ok {
		return pagination.OffsetPage[Note]{}, api.Unauthorized("authentication is required")
	}

	page, pageSize, offset, err := req.Resolve(pagination.DefaultPageSize, pagination.DefaultMaxPageSize)
	if err != nil {
		return pagination.OffsetPage[Note]{}, err
	}
	orderBy, err := n.sortSpec.OrderBy(req.Sort)
	if err != nil {
		return pagination.OffsetPage[Note]{}, err
	}

	where := pagination.WhereClause{SQL: "owner_id = ?", Args: []any{actor.ID}}
	if req.Status != "" {
		where = where.And(pagination.WhereClause{SQL: "status = ?", Args: []any{req.Status}})
	}

	return n.queryNotesPage(ctx, where, orderBy, page, pageSize, offset)
}

func (n *NotesApp) handleCreate(ctx context.Context, req CreateNoteRequest) (Note, error) {
	actor, ok := session.IdentityFromContext(ctx)
	if !ok {
		return Note{}, api.Unauthorized("authentication is required")
	}
	status := req.Status
	if status == "" {
		status = "active"
	}

	var created Note
	err := n.db.Atomic(ctx, func(txCtx context.Context) error {
		var err error
		created, err = n.insertNote(txCtx, actor.ID, req.Title, req.Body, status)
		if err != nil {
			return err
		}
		if n.tasksMgr != nil {
			if _, err := tasks.Enqueue(txCtx, n.tasksMgr, n.notifyTask, NoteNotifyPayload{
				NoteID:  created.ID,
				OwnerID: created.OwnerID,
				Title:   created.Title,
			}); err != nil {
				return err
			}
		}
		if n.hub != nil {
			noteCopy := created
			db.OnCommit(txCtx, func(commitCtx context.Context) error {
				_, _, _ = n.hub.PublishToUser(commitCtx, noteCopy.OwnerID, "note.created", noteCopy)
				return nil
			})
		}
		return nil
	})
	if err != nil {
		return Note{}, err
	}
	return created, nil
}

func (n *NotesApp) handleGet(ctx context.Context, req NoteIDRequest) (Note, error) {
	note, err := n.getNoteByID(ctx, req.ID)
	if err != nil {
		return Note{}, mapNoteError(err)
	}
	if err := perm.Authorize(ctx, noteOwnerPolicy, "view", note); err != nil {
		return Note{}, err
	}
	return note, nil
}

func (n *NotesApp) handleUpdate(ctx context.Context, req UpdateNoteRequest) (Note, error) {
	existing, err := n.getNoteByID(ctx, req.ID)
	if err != nil {
		return Note{}, mapNoteError(err)
	}
	if err := perm.Authorize(ctx, noteOwnerPolicy, "update", existing); err != nil {
		return Note{}, err
	}

	updated, err := n.patchNote(ctx, req.ID, req.Title, req.Body, req.Status)
	if err != nil {
		return Note{}, mapNoteError(err)
	}
	if n.hub != nil {
		_, _, _ = n.hub.PublishToUser(ctx, updated.OwnerID, "note.updated", updated)
	}
	return updated, nil
}

func (n *NotesApp) handleDelete(ctx context.Context, req NoteIDRequest) (api.Empty, error) {
	existing, err := n.getNoteByID(ctx, req.ID)
	if err != nil {
		return api.Empty{}, mapNoteError(err)
	}
	if err := perm.Authorize(ctx, noteOwnerPolicy, "delete", existing); err != nil {
		return api.Empty{}, err
	}
	if err := n.deleteNoteByID(ctx, req.ID); err != nil {
		return api.Empty{}, mapNoteError(err)
	}
	return api.Empty{}, nil
}

func (n *NotesApp) handlePresignAttachment(ctx context.Context, req AttachmentRequest) (AttachmentResponse, error) {
	existing, err := n.getNoteByID(ctx, req.ID)
	if err != nil {
		return AttachmentResponse{}, mapNoteError(err)
	}
	if err := perm.Authorize(ctx, noteOwnerPolicy, "update", existing); err != nil {
		return AttachmentResponse{}, err
	}
	if n.presigner == nil {
		return AttachmentResponse{}, api.NewProblem(http.StatusServiceUnavailable, "storage presigning is not available")
	}

	safeName := sanitizeFilename(req.Filename)
	key := fmt.Sprintf("notes/%s/%s-%s", existing.ID, uuid.NewString()[:8], safeName)
	ttl := 15 * time.Minute

	uploadURL, err := n.presigner.PresignPut(ctx, key,
		storage.WithExpiry(ttl),
		storage.WithPresignContentType(req.ContentType),
	)
	if err != nil {
		return AttachmentResponse{}, err
	}
	downloadURL, err := n.presigner.PresignGet(ctx, key, storage.WithExpiry(ttl))
	if err != nil {
		return AttachmentResponse{}, err
	}

	_, err = n.db.ExecContext(ctx,
		`UPDATE notes SET attachment_key = ?, updated_at = ? WHERE id = ?`,
		key, time.Now().UTC().Format(notesTimeFormat), existing.ID,
	)
	if err != nil {
		return AttachmentResponse{}, err
	}

	return AttachmentResponse{
		Key:         key,
		UploadURL:   uploadURL.URL,
		DownloadURL: downloadURL.URL,
		ExpiresAt:   uploadURL.ExpiresAt,
	}, nil
}

func (n *NotesApp) insertNote(ctx context.Context, ownerID, title, body, status string) (Note, error) {
	now := time.Now().UTC()
	note := Note{
		ID:        uuid.NewString(),
		OwnerID:   ownerID,
		Title:     strings.TrimSpace(title),
		Body:      body,
		Status:    status,
		CreatedAt: now,
		UpdatedAt: now,
	}
	_, err := n.db.ExecContext(ctx, `
INSERT INTO notes (id, owner_id, title, body, status, attachment_key, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		note.ID, note.OwnerID, note.Title, note.Body, note.Status, note.AttachmentKey,
		now.Format(notesTimeFormat), now.Format(notesTimeFormat),
	)
	if err != nil {
		return Note{}, fmt.Errorf("inserting note: %w", err)
	}
	return note, nil
}

func (n *NotesApp) getNoteByID(ctx context.Context, id string) (Note, error) {
	var (
		note       Note
		createdRaw string
		updatedRaw string
	)
	err := n.db.QueryRowContext(ctx, `
SELECT id, owner_id, title, body, status, attachment_key, created_at, updated_at
FROM notes WHERE id = ?`, id).Scan(
		&note.ID, &note.OwnerID, &note.Title, &note.Body, &note.Status,
		&note.AttachmentKey, &createdRaw, &updatedRaw,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Note{}, admin.ErrNotFound
		}
		return Note{}, err
	}
	note.CreatedAt, _ = time.Parse(notesTimeFormat, createdRaw)
	note.UpdatedAt, _ = time.Parse(notesTimeFormat, updatedRaw)
	return note, nil
}

func (n *NotesApp) patchNote(ctx context.Context, id string, title, body, status *string) (Note, error) {
	existing, err := n.getNoteByID(ctx, id)
	if err != nil {
		return Note{}, err
	}
	if title != nil {
		existing.Title = strings.TrimSpace(*title)
	}
	if body != nil {
		existing.Body = *body
	}
	if status != nil {
		existing.Status = *status
	}
	existing.UpdatedAt = time.Now().UTC()

	_, err = n.db.ExecContext(ctx, `
UPDATE notes SET title = ?, body = ?, status = ?, updated_at = ? WHERE id = ?`,
		existing.Title, existing.Body, existing.Status, existing.UpdatedAt.Format(notesTimeFormat), existing.ID,
	)
	if err != nil {
		return Note{}, fmt.Errorf("updating note: %w", err)
	}
	return existing, nil
}

func (n *NotesApp) deleteNoteByID(ctx context.Context, id string) error {
	res, err := n.db.ExecContext(ctx, `DELETE FROM notes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return admin.ErrNotFound
	}
	return nil
}

func (n *NotesApp) queryNotesPage(ctx context.Context, where pagination.WhereClause, orderBy string, page, pageSize, offset int) (pagination.OffsetPage[Note], error) {
	var total int
	countSQL := "SELECT COUNT(*) FROM notes " + where.Clause()
	if err := n.db.QueryRowContext(ctx, countSQL, where.Args...).Scan(&total); err != nil {
		return pagination.OffsetPage[Note]{}, fmt.Errorf("counting notes: %w", err)
	}
	if total == 0 {
		return pagination.NewOffsetPage([]Note{}, 0, page, pageSize), nil
	}

	if orderBy == "" {
		orderBy = "ORDER BY created_at DESC"
	}
	listSQL := fmt.Sprintf(`
SELECT id, owner_id, title, body, status, attachment_key, created_at, updated_at
FROM notes %s %s LIMIT ? OFFSET ?`, where.Clause(), orderBy)

	args := make([]any, 0, len(where.Args)+2)
	args = append(args, where.Args...)
	args = append(args, pageSize, offset)

	rows, err := n.db.QueryContext(ctx, listSQL, args...)
	if err != nil {
		return pagination.OffsetPage[Note]{}, fmt.Errorf("querying notes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]Note, 0, pageSize)
	for rows.Next() {
		var (
			note       Note
			createdRaw string
			updatedRaw string
		)
		if err := rows.Scan(
			&note.ID, &note.OwnerID, &note.Title, &note.Body, &note.Status,
			&note.AttachmentKey, &createdRaw, &updatedRaw,
		); err != nil {
			return pagination.OffsetPage[Note]{}, err
		}
		note.CreatedAt, _ = time.Parse(notesTimeFormat, createdRaw)
		note.UpdatedAt, _ = time.Parse(notesTimeFormat, updatedRaw)
		items = append(items, note)
	}
	if err := rows.Err(); err != nil {
		return pagination.OffsetPage[Note]{}, err
	}
	return pagination.NewOffsetPage(items, total, page, pageSize), nil
}

func mapNoteError(err error) error {
	if errors.Is(err, admin.ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
		return api.NotFound("note was not found")
	}
	return err
}

func sanitizeFilename(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "file.bin"
	}
	return out
}

func escapeSQLiteLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
