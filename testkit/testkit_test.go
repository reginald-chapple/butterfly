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

package testkit_test

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"butterfly/api"
	"butterfly/api/pagination"
	"butterfly/app"
	"butterfly/db"
	"butterfly/db/migrate"
	"butterfly/openapi"
	"butterfly/testkit"
)

// tasksApp is a realistic domain app using migrations, db.DB, pagination,
// filtering, sorting, and typed API routes.
type tasksApp struct {
	db         *db.DB
	sortSpec   *pagination.SortSpec
	filterSpec *pagination.FilterSpec
}

type taskRecord struct {
	ID       int64  `json:"id"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Priority int    `json:"priority"`
}

type createTaskReq struct {
	Title    string `json:"title" validate:"required,min=2"`
	Status   string `json:"status" validate:"oneof=open done"`
	Priority int    `json:"priority" validate:"min=1,max=5"`
}

type listTasksReq struct {
	pagination.OffsetParams
	Sort        string `query:"sort"`
	Status      string `query:"status"`
	MinPriority int    `query:"min_priority"`
}

type cursorTasksReq struct {
	pagination.CursorParams
}

type taskCursor struct {
	ID int64 `json:"id"`
}

func (a *tasksApp) Name() string { return "tasks" }

func (a *tasksApp) Init(_ context.Context, e *app.Engine) error {
	a.db = app.MustResolve[*db.DB](e)
	var err error
	a.sortSpec, err = pagination.NewSortSpec(map[string]string{
		"id":       "id",
		"priority": "priority",
		"title":    "title",
	}, "-priority", "id")
	if err != nil {
		return err
	}
	a.filterSpec, err = pagination.NewFilterSpec(map[string]pagination.FilterField{
		"status":   {Column: "status", Type: pagination.TypeString, Operators: []pagination.Operator{pagination.OpEq}},
		"priority": {Column: "priority", Type: pagination.TypeInt, Operators: []pagination.Operator{pagination.OpGte}},
	})
	return err
}

func (a *tasksApp) RegisterMigrations(r *migrate.Registry) error {
	return r.Register(migrate.Migration{
		App:         "tasks",
		ID:          "0001_create_tasks",
		Description: "Create tasks table",
		UpSQL: migrate.SQL{
			SQLite: `CREATE TABLE tasks (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				title TEXT NOT NULL,
				status TEXT NOT NULL,
				priority INTEGER NOT NULL
			);`,
			Postgres: `CREATE TABLE tasks (
				id BIGSERIAL PRIMARY KEY,
				title TEXT NOT NULL,
				status TEXT NOT NULL,
				priority INTEGER NOT NULL
			);`,
		},
		DownSQL: migrate.SQL{Shared: `DROP TABLE tasks;`},
	})
}

func (a *tasksApp) RegisterRoutes(r *api.Router) error {
	v1 := r.Group("/api/v1")

	if err := api.Post(v1, "/tasks", a.createTask,
		api.WithName("tasks.create"),
		api.WithStatus(http.StatusCreated),
	); err != nil {
		return err
	}
	if err := api.Get(v1, "/tasks", a.listTasksOffset, api.WithName("tasks.list")); err != nil {
		return err
	}
	return api.Get(v1, "/tasks/feed", a.listTasksCursor, api.WithName("tasks.feed"))
}

func (a *tasksApp) createTask(ctx context.Context, req createTaskReq) (taskRecord, error) {
	status := req.Status
	if status == "" {
		status = "open"
	}
	priority := req.Priority
	if priority == 0 {
		priority = 1
	}

	var rec taskRecord
	err := a.db.QueryRowContext(
		ctx,
		`INSERT INTO tasks (title, status, priority) VALUES (?, ?, ?) RETURNING id, title, status, priority`,
		req.Title, status, priority,
	).Scan(&rec.ID, &rec.Title, &rec.Status, &rec.Priority)
	return rec, err
}

func (a *tasksApp) listTasksOffset(ctx context.Context, req listTasksReq) (pagination.OffsetPage[taskRecord], error) {
	page, pageSize, offset, err := req.Resolve(10, 50)
	if err != nil {
		return pagination.OffsetPage[taskRecord]{}, err
	}
	orderBy, err := a.sortSpec.OrderBy(req.Sort)
	if err != nil {
		return pagination.OffsetPage[taskRecord]{}, err
	}

	var filters []pagination.Filter
	if req.Status != "" {
		filters = append(filters, pagination.Filter{Field: "status", Operator: pagination.OpEq, Values: []string{req.Status}})
	}
	if req.MinPriority > 0 {
		filters = append(filters, pagination.Filter{Field: "priority", Operator: pagination.OpGte, Values: []string{strconv.Itoa(req.MinPriority)}})
	}
	where, err := a.filterSpec.Build(filters...)
	if err != nil {
		return pagination.OffsetPage[taskRecord]{}, err
	}

	var total int
	if err := a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tasks `+where.Clause(), where.Args...).Scan(&total); err != nil {
		return pagination.OffsetPage[taskRecord]{}, err
	}

	query := `SELECT id, title, status, priority FROM tasks ` + where.Clause() + ` ` + orderBy + ` LIMIT ? OFFSET ?`
	args := append(append([]any{}, where.Args...), pageSize, offset)
	rows, err := a.db.QueryContext(ctx, query, args...)
	if err != nil {
		return pagination.OffsetPage[taskRecord]{}, err
	}
	defer func() { _ = rows.Close() }()

	var items []taskRecord
	for rows.Next() {
		var item taskRecord
		if err := rows.Scan(&item.ID, &item.Title, &item.Status, &item.Priority); err != nil {
			return pagination.OffsetPage[taskRecord]{}, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return pagination.OffsetPage[taskRecord]{}, err
	}

	return pagination.NewOffsetPage(items, total, page, pageSize), nil
}

func (a *tasksApp) listTasksCursor(ctx context.Context, req cursorTasksReq) (pagination.CursorPage[taskRecord], error) {
	limit, fetchLimit, err := req.Resolve(10, 50)
	if err != nil {
		return pagination.CursorPage[taskRecord]{}, err
	}

	var where pagination.WhereClause
	if req.Cursor != "" {
		c, decErr := pagination.DecodeCursor[taskCursor](req.Cursor)
		if decErr != nil {
			return pagination.CursorPage[taskRecord]{}, pagination.CursorProblem(decErr)
		}
		where, err = pagination.KeysetWhere("id", "id", false, c.ID, c.ID)
		if err != nil {
			return pagination.CursorPage[taskRecord]{}, err
		}
	}

	query := `SELECT id, title, status, priority FROM tasks ` + where.Clause() + ` ORDER BY id ASC LIMIT ?`
	args := append(where.Args, fetchLimit)
	rows, err := a.db.QueryContext(ctx, query, args...)
	if err != nil {
		return pagination.CursorPage[taskRecord]{}, err
	}
	defer func() { _ = rows.Close() }()

	var items []taskRecord
	for rows.Next() {
		var item taskRecord
		if err := rows.Scan(&item.ID, &item.Title, &item.Status, &item.Priority); err != nil {
			return pagination.CursorPage[taskRecord]{}, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return pagination.CursorPage[taskRecord]{}, err
	}

	return pagination.NewCursorPage(items, limit, func(last taskRecord) (string, error) {
		return pagination.EncodeCursor(taskCursor{ID: last.ID})
	})
}

func TestTestApp_EndToEndTypedAPIAndPagination(t *testing.T) {
	t.Parallel()

	ta := testkit.NewTestApp(t, testkit.WithApps(&tasksApp{}))
	client := ta.Client()

	// Create 3 tasks using typed Post helper.
	t1, resp := testkit.Post[taskRecord](t, client, "/api/v1/tasks", createTaskReq{Title: "Alpha", Status: "open", Priority: 2})
	resp.RequireStatus(t, http.StatusCreated)
	assert.Equal(t, int64(1), t1.ID)

	_, resp = testkit.Post[taskRecord](t, client, "/api/v1/tasks", createTaskReq{Title: "Beta", Status: "done", Priority: 5})
	resp.RequireStatus(t, http.StatusCreated)

	_, resp = testkit.Post[taskRecord](t, client, "/api/v1/tasks", createTaskReq{Title: "Gamma", Status: "open", Priority: 4})
	resp.RequireStatus(t, http.StatusCreated)

	// Offset pagination + filtering + default sorting (-priority, id).
	page, resp := testkit.Get[pagination.OffsetPage[taskRecord]](t, client, "/api/v1/tasks?status=open&page=1&page_size=1")
	resp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, 2, page.Total)
	assert.Equal(t, 2, page.TotalPages)
	assert.True(t, page.HasNext)
	require.Len(t, page.Items, 1)
	assert.Equal(t, "Gamma", page.Items[0].Title)

	// Invalid sort field (URL-encoded SQLi payload) returns RFC 9457 422 Problem Details.
	badSort := client.Get(t, "/api/v1/tasks?sort=id%3BDROP+TABLE+tasks")
	badSort.RequireStatus(t, http.StatusUnprocessableEntity)
	prob := badSort.Problem(t)
	assert.Contains(t, prob.Errors, "sort")

	// Cursor pagination infinite scroll.
	feed1, resp := testkit.Get[pagination.CursorPage[taskRecord]](t, client, "/api/v1/tasks/feed?limit=2")
	resp.RequireStatus(t, http.StatusOK)
	require.Len(t, feed1.Items, 2)
	assert.True(t, feed1.HasMore)
	assert.NotEmpty(t, feed1.NextCursor)

	feed2, resp := testkit.Get[pagination.CursorPage[taskRecord]](t, client, "/api/v1/tasks/feed?limit=2&cursor="+feed1.NextCursor)
	resp.RequireStatus(t, http.StatusOK)
	require.Len(t, feed2.Items, 1)
	assert.False(t, feed2.HasMore)
	assert.Equal(t, "Gamma", feed2.Items[0].Title)

	// OpenAPI 3.1 document is served automatically with valid component schema names for generic pagination envelopes.
	spec, resp := testkit.Get[openapi.Document](t, client, "/openapi.json")
	resp.RequireStatus(t, http.StatusOK)
	assert.Equal(t, "3.1.0", spec.OpenAPI)
	assert.Contains(t, spec.Paths, "/api/v1/tasks")
	assert.Contains(t, spec.Paths, "/api/v1/tasks/feed")
	require.NotNil(t, spec.Components)
	assert.Contains(t, spec.Components.Schemas, "OffsetPage_taskRecord")
	assert.Contains(t, spec.Components.Schemas, "CursorPage_taskRecord")
	for schemaName := range spec.Components.Schemas {
		assert.NotContains(t, schemaName, "/", "OpenAPI component schema names must be valid JSON Pointer segments")
		assert.NotContains(t, schemaName, "[", "OpenAPI component schema names must not contain brackets")
	}
}

func TestTestApp_PerTestRollbackHelpersAndParallelIsolation(t *testing.T) {
	t.Parallel()

	ta := testkit.NewTestApp(t, testkit.WithApps(&tasksApp{}))

	// WithRollback discards DB writes executed inside the callback.
	ta.WithRollback(t, func(txCtx context.Context) {
		txClient := ta.Client().WithContext(txCtx)
		_, resp := testkit.Post[taskRecord](t, txClient, "/api/v1/tasks", createTaskReq{
			Title: "Ephemeral", Status: "open", Priority: 1,
		})
		resp.RequireStatus(t, http.StatusCreated)

		// Visible inside the transaction.
		page, _ := testkit.Get[pagination.OffsetPage[taskRecord]](t, txClient, "/api/v1/tasks")
		assert.Equal(t, 1, page.Total)
	})

	// Gone after WithRollback exits.
	after, _ := testkit.Get[pagination.OffsetPage[taskRecord]](t, ta.Client(), "/api/v1/tasks")
	assert.Equal(t, 0, after.Total)

	// BeginRollbackTx rolls back automatically via subtest t.Cleanup.
	t.Run("subtest rolls back automatically", func(t *testing.T) {
		txCtx := ta.BeginRollbackTx(t)
		txClient := ta.Client().WithContext(txCtx)

		_, resp := testkit.Post[taskRecord](t, txClient, "/api/v1/tasks", createTaskReq{
			Title: "Subtest Row", Status: "open", Priority: 3,
		})
		resp.RequireStatus(t, http.StatusCreated)

		page, _ := testkit.Get[pagination.OffsetPage[taskRecord]](t, txClient, "/api/v1/tasks")
		assert.Equal(t, 1, page.Total)
	})

	afterSub, _ := testkit.Get[pagination.OffsetPage[taskRecord]](t, ta.Client(), "/api/v1/tasks")
	assert.Equal(t, 0, afterSub.Total)
}

func TestTestApp_ParallelInstancesFullyIsolated(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"instance-a", "instance-b", "instance-c"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ta := testkit.NewTestApp(t, testkit.WithApps(&tasksApp{}))
			_, resp := testkit.Post[taskRecord](t, ta.Client(), "/api/v1/tasks", createTaskReq{
				Title: name, Status: "open", Priority: 1,
			})
			resp.RequireStatus(t, http.StatusCreated)

			page, _ := testkit.Get[pagination.OffsetPage[taskRecord]](t, ta.Client(), "/api/v1/tasks")
			assert.Equal(t, 1, page.Total)
			assert.Equal(t, name, page.Items[0].Title)
		})
	}
}
