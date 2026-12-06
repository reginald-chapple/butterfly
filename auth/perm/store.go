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

// Package perm provides Butterfly's declarative RBAC roles, app.action
// permissions, superuser bypass, route-level authorization middleware
// (Require, RequireAAL2), and generic object-level policies (Policy[T]),
// inspired by Django's django.contrib.auth.
package perm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"butterfly/auth/identity"
	"butterfly/db"
	"butterfly/db/migrate"
)

const timeFormat = "2006-01-02T15:04:05.000000000Z"

// Sentinel errors returned by role and permission management.
var (
	ErrNotFound          = errors.New("role or permission not found")
	ErrInvalidCodename   = errors.New("invalid permission codename (must use app.action format, e.g. posts.write)")
	ErrInvalidRoleName   = errors.New("invalid role name")
	ErrDuplicateRoleName = errors.New("role name already exists")
)

var (
	codenameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]*\.[a-z][a-z0-9_.-]*$`)
	roleNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
)

// Role represents a named group of permissions assignable to identities.
type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// Permission represents an app.action capability (e.g., "posts.write").
type Permission struct {
	ID          string    `json:"id"`
	Codename    string    `json:"codename"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// Checker evaluates whether an identity possesses a permission codename.
type Checker interface {
	HasPermission(ctx context.Context, actor *identity.Identity, codename string) (bool, error)
}

// Migration returns the database migration creating Butterfly's RBAC tables.
// Compatible with both SQLite and PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         "auth",
		ID:          "0005_perm",
		Description: "Create auth_roles, auth_permissions, and assignment join tables",
		Dependencies: []migrate.Key{
			{App: "auth", ID: "0002_identity"},
		},
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS auth_roles (
	id          TEXT PRIMARY KEY,
	name        TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_permissions (
	id          TEXT PRIMARY KEY,
	codename    TEXT NOT NULL UNIQUE,
	description TEXT NOT NULL DEFAULT '',
	created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_role_permissions (
	role_id       TEXT NOT NULL REFERENCES auth_roles(id) ON DELETE CASCADE,
	permission_id TEXT NOT NULL REFERENCES auth_permissions(id) ON DELETE CASCADE,
	PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE IF NOT EXISTS auth_identity_roles (
	identity_id TEXT NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	role_id     TEXT NOT NULL REFERENCES auth_roles(id) ON DELETE CASCADE,
	assigned_at TEXT NOT NULL,
	PRIMARY KEY (identity_id, role_id)
);
CREATE INDEX IF NOT EXISTS idx_auth_identity_roles_role ON auth_identity_roles (role_id);

CREATE TABLE IF NOT EXISTS auth_identity_permissions (
	identity_id   TEXT NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	permission_id TEXT NOT NULL REFERENCES auth_permissions(id) ON DELETE CASCADE,
	assigned_at   TEXT NOT NULL,
	PRIMARY KEY (identity_id, permission_id)
);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `
DROP TABLE IF EXISTS auth_identity_permissions;
DROP TABLE IF EXISTS auth_identity_roles;
DROP TABLE IF EXISTS auth_role_permissions;
DROP TABLE IF EXISTS auth_permissions;
DROP TABLE IF EXISTS auth_roles;
`,
		},
	}
}

// Service manages roles, permissions, assignments, and authorization checks.
type Service struct {
	db  *db.DB
	now func() time.Time
}

var _ Checker = (*Service)(nil)

// NewService constructs a permission Service backed by database.
func NewService(database *db.DB) (*Service, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	return &Service{
		db:  database,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

// ValidateCodename ensures codename uses lowercase app.action format (e.g. "posts.write").
func ValidateCodename(codename string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(codename))
	if !codenameRe.MatchString(norm) {
		return "", fmt.Errorf("%w: %q", ErrInvalidCodename, codename)
	}
	return norm, nil
}

// ValidateRoleName ensures name is a valid lowercase role identifier.
func ValidateRoleName(name string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if !roleNameRe.MatchString(norm) {
		return "", fmt.Errorf("%w: %q", ErrInvalidRoleName, name)
	}
	return norm, nil
}

// CreateRole inserts a new named role.
func (s *Service) CreateRole(ctx context.Context, name, description string) (*Role, error) {
	norm, err := ValidateRoleName(name)
	if err != nil {
		return nil, err
	}
	now := s.now()
	role := &Role{
		ID:          uuid.NewString(),
		Name:        norm,
		Description: strings.TrimSpace(description),
		CreatedAt:   now,
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_roles (id, name, description, created_at) VALUES (?, ?, ?, ?)`,
		role.ID, role.Name, role.Description, now.Format(timeFormat),
	)
	if err != nil {
		if isUniqueErr(err) {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateRoleName, norm)
		}
		return nil, fmt.Errorf("creating role %q: %w", norm, err)
	}
	return role, nil
}

// GetRoleByName fetches a role by its unique lowercase name.
func (s *Service) GetRoleByName(ctx context.Context, name string) (*Role, error) {
	norm, err := ValidateRoleName(name)
	if err != nil {
		return nil, err
	}
	var (
		role       Role
		createdRaw string
	)
	err = s.db.QueryRowContext(ctx, `
SELECT id, name, description, created_at FROM auth_roles WHERE name = ?`, norm).
		Scan(&role.ID, &role.Name, &role.Description, &createdRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("loading role %q: %w", norm, err)
	}
	role.CreatedAt, _ = time.Parse(timeFormat, createdRaw)
	return &role, nil
}

// EnsurePermission idempotently creates or retrieves a permission in app.action format.
func (s *Service) EnsurePermission(ctx context.Context, codename, description string) (*Permission, error) {
	norm, err := ValidateCodename(codename)
	if err != nil {
		return nil, err
	}

	if existing, err := s.GetPermission(ctx, norm); err == nil {
		return existing, nil
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}

	now := s.now()
	p := &Permission{
		ID:          uuid.NewString(),
		Codename:    norm,
		Description: strings.TrimSpace(description),
		CreatedAt:   now,
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_permissions (id, codename, description, created_at) VALUES (?, ?, ?, ?)`,
		p.ID, p.Codename, p.Description, now.Format(timeFormat),
	)
	if err != nil {
		if isUniqueErr(err) {
			return s.GetPermission(ctx, norm)
		}
		return nil, fmt.Errorf("creating permission %q: %w", norm, err)
	}
	return p, nil
}

// GetPermission retrieves a permission by its app.action codename.
func (s *Service) GetPermission(ctx context.Context, codename string) (*Permission, error) {
	norm, err := ValidateCodename(codename)
	if err != nil {
		return nil, err
	}
	var (
		p          Permission
		createdRaw string
	)
	err = s.db.QueryRowContext(ctx, `
SELECT id, codename, description, created_at FROM auth_permissions WHERE codename = ?`, norm).
		Scan(&p.ID, &p.Codename, &p.Description, &createdRaw)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("loading permission %q: %w", norm, err)
	}
	p.CreatedAt, _ = time.Parse(timeFormat, createdRaw)
	return &p, nil
}

// GrantPermissionToRole grants one or more app.action permissions to roleName
// (creating the permissions automatically if they do not exist yet).
func (s *Service) GrantPermissionToRole(ctx context.Context, roleName string, codenames ...string) error {
	role, err := s.GetRoleByName(ctx, roleName)
	if err != nil {
		return err
	}
	return s.db.Atomic(ctx, func(txCtx context.Context) error {
		for _, cn := range codenames {
			p, err := s.EnsurePermission(txCtx, cn, "")
			if err != nil {
				return err
			}
			_, err = s.db.ExecContext(txCtx, `
INSERT INTO auth_role_permissions (role_id, permission_id) VALUES (?, ?)
ON CONFLICT (role_id, permission_id) DO NOTHING`, role.ID, p.ID)
			if err != nil {
				return fmt.Errorf("granting %q to role %q: %w", p.Codename, role.Name, err)
			}
		}
		return nil
	})
}

// RevokePermissionFromRole removes permission codename from roleName.
func (s *Service) RevokePermissionFromRole(ctx context.Context, roleName, codename string) error {
	role, err := s.GetRoleByName(ctx, roleName)
	if err != nil {
		return err
	}
	p, err := s.GetPermission(ctx, codename)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
DELETE FROM auth_role_permissions WHERE role_id = ? AND permission_id = ?`, role.ID, p.ID)
	return err
}

// AssignRole assigns roleName to identityID idempotently.
func (s *Service) AssignRole(ctx context.Context, identityID, roleName string) error {
	role, err := s.GetRoleByName(ctx, roleName)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_identity_roles (identity_id, role_id, assigned_at) VALUES (?, ?, ?)
ON CONFLICT (identity_id, role_id) DO NOTHING`, identityID, role.ID, s.now().Format(timeFormat))
	if err != nil {
		return fmt.Errorf("assigning role %q to identity %q: %w", role.Name, identityID, err)
	}
	return nil
}

// RemoveRole unassigns roleName from identityID.
func (s *Service) RemoveRole(ctx context.Context, identityID, roleName string) error {
	role, err := s.GetRoleByName(ctx, roleName)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
DELETE FROM auth_identity_roles WHERE identity_id = ? AND role_id = ?`, identityID, role.ID)
	return err
}

// GrantPermissionToIdentity directly grants app.action permissions to identityID.
func (s *Service) GrantPermissionToIdentity(ctx context.Context, identityID string, codenames ...string) error {
	return s.db.Atomic(ctx, func(txCtx context.Context) error {
		now := s.now().Format(timeFormat)
		for _, cn := range codenames {
			p, err := s.EnsurePermission(txCtx, cn, "")
			if err != nil {
				return err
			}
			_, err = s.db.ExecContext(txCtx, `
INSERT INTO auth_identity_permissions (identity_id, permission_id, assigned_at) VALUES (?, ?, ?)
ON CONFLICT (identity_id, permission_id) DO NOTHING`, identityID, p.ID, now)
			if err != nil {
				return fmt.Errorf("granting %q to identity %q: %w", p.Codename, identityID, err)
			}
		}
		return nil
	})
}

// RevokePermissionFromIdentity revokes a direct permission grant from identityID.
func (s *Service) RevokePermissionFromIdentity(ctx context.Context, identityID, codename string) error {
	p, err := s.GetPermission(ctx, codename)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
DELETE FROM auth_identity_permissions WHERE identity_id = ? AND permission_id = ?`, identityID, p.ID)
	return err
}

// RolesForIdentity returns all roles assigned to identityID.
func (s *Service) RolesForIdentity(ctx context.Context, identityID string) ([]Role, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT r.id, r.name, r.description, r.created_at
FROM auth_roles r
INNER JOIN auth_identity_roles ir ON ir.role_id = r.id
WHERE ir.identity_id = ?
ORDER BY r.name ASC`, identityID)
	if err != nil {
		return nil, fmt.Errorf("listing roles for identity: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Role
	for rows.Next() {
		var r Role
		var createdRaw string
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &createdRaw); err != nil {
			return nil, err
		}
		r.CreatedAt, _ = time.Parse(timeFormat, createdRaw)
		out = append(out, r)
	}
	return out, rows.Err()
}

// PermissionsForIdentity returns the sorted union of direct and role-inherited
// permission codenames for identityID.
func (s *Service) PermissionsForIdentity(ctx context.Context, identityID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT DISTINCT p.codename
FROM auth_permissions p
WHERE p.id IN (
	SELECT permission_id FROM auth_identity_permissions WHERE identity_id = ?
	UNION
	SELECT rp.permission_id
	FROM auth_role_permissions rp
	INNER JOIN auth_identity_roles ir ON ir.role_id = rp.role_id
	WHERE ir.identity_id = ?
)
ORDER BY p.codename ASC`, identityID, identityID)
	if err != nil {
		return nil, fmt.Errorf("listing permissions for identity: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []string
	for rows.Next() {
		var cn string
		if err := rows.Scan(&cn); err != nil {
			return nil, err
		}
		out = append(out, cn)
	}
	return out, rows.Err()
}

// HasPermission reports whether actor is active and holds codename (either via
// superuser bypass, direct grant, or assigned role).
func (s *Service) HasPermission(ctx context.Context, actor *identity.Identity, codename string) (bool, error) {
	if actor == nil || !actor.IsActive() {
		return false, nil
	}
	norm, err := ValidateCodename(codename)
	if err != nil {
		return false, err
	}
	if actor.IsSuperuser {
		return true, nil
	}

	var found int
	err = s.db.QueryRowContext(ctx, `
SELECT 1
FROM auth_permissions p
WHERE p.codename = ?
  AND (
    EXISTS (
      SELECT 1 FROM auth_identity_permissions ip
      WHERE ip.identity_id = ? AND ip.permission_id = p.id
    )
    OR EXISTS (
      SELECT 1 FROM auth_role_permissions rp
      INNER JOIN auth_identity_roles ir ON ir.role_id = rp.role_id
      WHERE ir.identity_id = ? AND rp.permission_id = p.id
    )
  )
LIMIT 1`, norm, actor.ID, actor.ID).Scan(&found)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("checking permission %q: %w", norm, err)
	}
	return found == 1, nil
}

func isUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate key value") ||
		strings.Contains(msg, "sqlstate 23505")
}
