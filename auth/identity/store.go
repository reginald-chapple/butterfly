// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Kratos
// (https://github.com/ory/kratos/identity), Copyright © Ory Corp.
// Modifications: Implemented SQLite and PostgreSQL parity persistence using
// Butterfly's *db.DB and atomic transaction hooks.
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

package identity

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"butterfly/db"
	"butterfly/db/migrate"
)

const timeFormat = "2006-01-02T15:04:05.000000000Z"

// Migration returns the database migration creating Butterfly's identity tables.
// Compatible with both SQLite and PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         "auth",
		ID:          "0002_identity",
		Description: "Create auth_identities, auth_verifiable_addresses, and auth_credentials tables",
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS auth_identities (
	id           TEXT    PRIMARY KEY,
	state        TEXT    NOT NULL DEFAULT 'active',
	traits       TEXT    NOT NULL DEFAULT '{}',
	is_superuser BOOLEAN NOT NULL DEFAULT FALSE,
	is_staff     BOOLEAN NOT NULL DEFAULT FALSE,
	created_at   TEXT    NOT NULL,
	updated_at   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_verifiable_addresses (
	id          TEXT    PRIMARY KEY,
	identity_id TEXT    NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	value       TEXT    NOT NULL,
	via         TEXT    NOT NULL DEFAULT 'email',
	verified    BOOLEAN NOT NULL DEFAULT FALSE,
	status      TEXT    NOT NULL DEFAULT 'pending',
	verified_at TEXT,
	created_at  TEXT    NOT NULL,
	updated_at  TEXT    NOT NULL,
	UNIQUE (via, value)
);
CREATE INDEX IF NOT EXISTS idx_auth_verifiable_addresses_identity ON auth_verifiable_addresses (identity_id);

CREATE TABLE IF NOT EXISTS auth_credentials (
	id              TEXT    PRIMARY KEY,
	identity_id     TEXT    NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	credential_type TEXT    NOT NULL,
	config          TEXT    NOT NULL DEFAULT '{}',
	version         INTEGER NOT NULL DEFAULT 1,
	created_at      TEXT    NOT NULL,
	updated_at      TEXT    NOT NULL,
	UNIQUE (identity_id, credential_type)
);

CREATE TABLE IF NOT EXISTS auth_credential_identifiers (
	id              TEXT PRIMARY KEY,
	credential_id   TEXT NOT NULL REFERENCES auth_credentials(id) ON DELETE CASCADE,
	identity_id     TEXT NOT NULL REFERENCES auth_identities(id) ON DELETE CASCADE,
	credential_type TEXT NOT NULL,
	identifier      TEXT NOT NULL,
	created_at      TEXT NOT NULL,
	UNIQUE (credential_type, identifier)
);
CREATE INDEX IF NOT EXISTS idx_auth_cred_identifiers_identity ON auth_credential_identifiers (identity_id);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `
DROP TABLE IF EXISTS auth_credential_identifiers;
DROP TABLE IF EXISTS auth_credentials;
DROP TABLE IF EXISTS auth_verifiable_addresses;
DROP TABLE IF EXISTS auth_identities;
`,
		},
	}
}

// Store persists identities, verifiable addresses, and credentials on *db.DB.
type Store struct {
	db  *db.DB
	now func() time.Time
}

// NewStore creates an identity Store backed by database.
func NewStore(database *db.DB) (*Store, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	return &Store{
		db:  database,
		now: func() time.Time { return time.Now().UTC() },
	}, nil
}

// Create persists a new Identity along with any initial VerifiableAddresses and
// Credentials inside a single atomic transaction.
func (s *Store) Create(ctx context.Context, id *Identity) error {
	if id == nil {
		return ErrInvalidIdentity
	}

	now := s.now()
	if strings.TrimSpace(id.ID) == "" {
		id.ID = uuid.NewString()
	}
	if id.State == "" {
		id.State = StateActive
	}
	if !id.State.Valid() {
		return fmt.Errorf("%w: invalid state %q", ErrInvalidIdentity, id.State)
	}
	if len(id.Traits) == 0 {
		id.Traits = json.RawMessage(`{}`)
	}
	if !json.Valid(id.Traits) {
		return fmt.Errorf("%w: traits must be valid JSON", ErrInvalidIdentity)
	}
	if id.CreatedAt.IsZero() {
		id.CreatedAt = now
	}
	if id.UpdatedAt.IsZero() {
		id.UpdatedAt = now
	}

	return s.db.Atomic(ctx, func(txCtx context.Context) error {
		_, err := s.db.ExecContext(txCtx, `
INSERT INTO auth_identities (id, state, traits, is_superuser, is_staff, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
			id.ID,
			string(id.State),
			string(id.Traits),
			id.IsSuperuser,
			id.IsStaff,
			id.CreatedAt.UTC().Format(timeFormat),
			id.UpdatedAt.UTC().Format(timeFormat),
		)
		if err != nil {
			if isUniqueConstraintErr(err) {
				return ErrDuplicateIdentifier
			}
			return fmt.Errorf("inserting identity: %w", err)
		}

		for i := range id.VerifiableAddresses {
			addr := &id.VerifiableAddresses[i]
			if err := s.insertAddress(txCtx, id.ID, addr, now); err != nil {
				return err
			}
		}

		for credType, cred := range id.Credentials {
			if cred.Type == "" {
				cred.Type = credType
			}
			if err := s.upsertCredentialTx(txCtx, id.ID, &cred, now); err != nil {
				return err
			}
			id.Credentials[cred.Type] = cred
		}

		return nil
	})
}

// Get loads an Identity by ID including its VerifiableAddresses and Credentials.
func (s *Store) Get(ctx context.Context, identityID string) (*Identity, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT id, state, traits, is_superuser, is_staff, created_at, updated_at
FROM auth_identities
WHERE id = ?`, identityID)

	id, err := scanIdentity(row)
	if err != nil {
		return nil, err
	}
	if err := s.hydrate(ctx, id); err != nil {
		return nil, err
	}
	return id, nil
}

// GetByIdentifier looks up an Identity by normalized credential identifier
// (e.g. CredentialTypePassword + lowercase email).
func (s *Store) GetByIdentifier(ctx context.Context, credType CredentialType, rawIdentifier string) (*Identity, error) {
	norm, err := NormalizeIdentifier(rawIdentifier)
	if err != nil {
		return nil, err
	}

	var identityID string
	err = s.db.QueryRowContext(ctx, `
SELECT identity_id
FROM auth_credential_identifiers
WHERE credential_type = ? AND identifier = ?`, string(credType), norm).Scan(&identityID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("looking up credential identifier: %w", err)
	}
	return s.Get(ctx, identityID)
}

// GetByEmail looks up an Identity by email via its verifiable addresses.
func (s *Store) GetByEmail(ctx context.Context, email string) (*Identity, error) {
	norm, err := NormalizeIdentifier(email)
	if err != nil {
		return nil, err
	}
	var identityID string
	err = s.db.QueryRowContext(ctx, `
SELECT identity_id
FROM auth_verifiable_addresses
WHERE via = 'email' AND value = ?`, norm).Scan(&identityID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("looking up identity by email: %w", err)
	}
	return s.Get(ctx, identityID)
}

// UpdateTraits replaces an identity's traits JSON document.
func (s *Store) UpdateTraits(ctx context.Context, identityID string, traits json.RawMessage) error {
	if len(traits) == 0 || !json.Valid(traits) {
		return fmt.Errorf("%w: traits must be valid JSON", ErrInvalidIdentity)
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE auth_identities SET traits = ?, updated_at = ? WHERE id = ?`,
		string(traits), s.now().Format(timeFormat), identityID,
	)
	if err != nil {
		return fmt.Errorf("updating identity traits: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateState updates an identity's active/inactive state.
func (s *Store) UpdateState(ctx context.Context, identityID string, state State) error {
	if !state.Valid() {
		return fmt.Errorf("%w: invalid state %q", ErrInvalidIdentity, state)
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE auth_identities SET state = ?, updated_at = ? WHERE id = ?`,
		string(state), s.now().Format(timeFormat), identityID,
	)
	if err != nil {
		return fmt.Errorf("updating identity state: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetSuperuser updates an identity's superuser and staff flags.
func (s *Store) SetSuperuser(ctx context.Context, identityID string, isSuperuser, isStaff bool) error {
	res, err := s.db.ExecContext(ctx, `
UPDATE auth_identities SET is_superuser = ?, is_staff = ?, updated_at = ? WHERE id = ?`,
		isSuperuser, isStaff, s.now().Format(timeFormat), identityID,
	)
	if err != nil {
		return fmt.Errorf("updating superuser flags: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpsertCredential creates or replaces a credential and its identifiers atomically.
func (s *Store) UpsertCredential(ctx context.Context, identityID string, cred Credential) error {
	now := s.now()
	return s.db.Atomic(ctx, func(txCtx context.Context) error {
		return s.upsertCredentialTx(txCtx, identityID, &cred, now)
	})
}

// DeleteCredential removes a credential of credType from identityID.
func (s *Store) DeleteCredential(ctx context.Context, identityID string, credType CredentialType) error {
	res, err := s.db.ExecContext(ctx, `
DELETE FROM auth_credentials WHERE identity_id = ? AND credential_type = ?`,
		identityID, string(credType),
	)
	if err != nil {
		return fmt.Errorf("deleting credential %q: %w", credType, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkAddressVerified marks the verifiable address (via, value) for identityID as verified.
func (s *Store) MarkAddressVerified(ctx context.Context, identityID, via, value string) error {
	norm, err := NormalizeIdentifier(value)
	if err != nil {
		return err
	}
	if strings.TrimSpace(via) == "" {
		via = "email"
	}
	now := s.now().Format(timeFormat)
	res, err := s.db.ExecContext(ctx, `
UPDATE auth_verifiable_addresses
SET verified = TRUE, status = ?, verified_at = ?, updated_at = ?
WHERE identity_id = ? AND via = ? AND value = ?`,
		string(AddressStatusCompleted), now, now, identityID, via, norm,
	)
	if err != nil {
		return fmt.Errorf("marking address verified: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes an identity and cascades to its addresses, credentials, and sessions.
func (s *Store) Delete(ctx context.Context, identityID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_identities WHERE id = ?`, identityID)
	if err != nil {
		return fmt.Errorf("deleting identity: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// List returns identities ordered by creation time descending.
func (s *Store) List(ctx context.Context, limit, offset int) ([]*Identity, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, state, traits, is_superuser, is_staff, created_at, updated_at
FROM auth_identities
ORDER BY created_at DESC, id DESC
LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("listing identities: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []*Identity
	for rows.Next() {
		id, err := scanIdentity(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range out {
		if err := s.hydrate(ctx, id); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) insertAddress(ctx context.Context, identityID string, addr *VerifiableAddress, now time.Time) error {
	normVal, err := NormalizeIdentifier(addr.Value)
	if err != nil {
		return err
	}
	addr.Value = normVal
	addr.IdentityID = identityID
	if strings.TrimSpace(addr.ID) == "" {
		addr.ID = uuid.NewString()
	}
	if strings.TrimSpace(addr.Via) == "" {
		addr.Via = "email"
	}
	if addr.Status == "" {
		if addr.Verified {
			addr.Status = AddressStatusCompleted
		} else {
			addr.Status = AddressStatusPending
		}
	}
	if addr.Verified && addr.VerifiedAt == nil {
		t := now
		addr.VerifiedAt = &t
	}
	if addr.CreatedAt.IsZero() {
		addr.CreatedAt = now
	}
	if addr.UpdatedAt.IsZero() {
		addr.UpdatedAt = now
	}

	var verifiedAt any
	if addr.VerifiedAt != nil {
		verifiedAt = addr.VerifiedAt.UTC().Format(timeFormat)
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_verifiable_addresses (id, identity_id, value, via, verified, status, verified_at, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		addr.ID,
		identityID,
		addr.Value,
		addr.Via,
		addr.Verified,
		string(addr.Status),
		verifiedAt,
		addr.CreatedAt.UTC().Format(timeFormat),
		addr.UpdatedAt.UTC().Format(timeFormat),
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return ErrDuplicateIdentifier
		}
		return fmt.Errorf("inserting verifiable address: %w", err)
	}
	return nil
}

func (s *Store) upsertCredentialTx(ctx context.Context, identityID string, cred *Credential, now time.Time) error {
	if cred.Type == "" {
		return fmt.Errorf("%w: credential type must not be empty", ErrInvalidIdentity)
	}
	if len(cred.Config) == 0 {
		cred.Config = json.RawMessage(`{}`)
	}
	if !json.Valid(cred.Config) {
		return fmt.Errorf("%w: credential config must be valid JSON", ErrInvalidIdentity)
	}

	normIDs := make([]string, 0, len(cred.Identifiers))
	for _, raw := range cred.Identifiers {
		n, err := NormalizeIdentifier(raw)
		if err != nil {
			return err
		}
		normIDs = append(normIDs, n)
	}
	cred.Identifiers = normIDs

	// Check if a credential of this type already exists for identityID.
	var existingID string
	var existingVersion int
	err := s.db.QueryRowContext(ctx, `
SELECT id, version FROM auth_credentials WHERE identity_id = ? AND credential_type = ?`,
		identityID, string(cred.Type),
	).Scan(&existingID, &existingVersion)

	switch {
	case err == nil:
		cred.ID = existingID
		cred.IdentityID = identityID
		cred.Version = existingVersion + 1
		cred.UpdatedAt = now
		if _, err := s.db.ExecContext(ctx, `
UPDATE auth_credentials SET config = ?, version = ?, updated_at = ?
WHERE id = ?`, string(cred.Config), cred.Version, now.Format(timeFormat), existingID); err != nil {
			return fmt.Errorf("updating credential: %w", err)
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM auth_credential_identifiers WHERE credential_id = ?`, existingID); err != nil {
			return fmt.Errorf("clearing old credential identifiers: %w", err)
		}
	case errors.Is(err, sql.ErrNoRows):
		if strings.TrimSpace(cred.ID) == "" {
			cred.ID = uuid.NewString()
		}
		cred.IdentityID = identityID
		if cred.Version <= 0 {
			cred.Version = 1
		}
		cred.CreatedAt = now
		cred.UpdatedAt = now
		if _, err := s.db.ExecContext(ctx, `
INSERT INTO auth_credentials (id, identity_id, credential_type, config, version, created_at, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
			cred.ID, identityID, string(cred.Type), string(cred.Config), cred.Version,
			now.Format(timeFormat), now.Format(timeFormat),
		); err != nil {
			return fmt.Errorf("inserting credential: %w", err)
		}
	default:
		return fmt.Errorf("checking existing credential: %w", err)
	}

	for _, ident := range cred.Identifiers {
		if _, err := s.db.ExecContext(ctx, `
INSERT INTO auth_credential_identifiers (id, credential_id, identity_id, credential_type, identifier, created_at)
VALUES (?, ?, ?, ?, ?, ?)`,
			uuid.NewString(), cred.ID, identityID, string(cred.Type), ident, now.Format(timeFormat),
		); err != nil {
			if isUniqueConstraintErr(err) {
				return ErrDuplicateIdentifier
			}
			return fmt.Errorf("inserting credential identifier: %w", err)
		}
	}
	return nil
}

func (s *Store) hydrate(ctx context.Context, id *Identity) error {
	// Load verifiable addresses.
	addrRows, err := s.db.QueryContext(ctx, `
SELECT id, identity_id, value, via, verified, status, verified_at, created_at, updated_at
FROM auth_verifiable_addresses
WHERE identity_id = ?
ORDER BY created_at ASC, id ASC`, id.ID)
	if err != nil {
		return fmt.Errorf("loading verifiable addresses: %w", err)
	}
	defer func() { _ = addrRows.Close() }()

	id.VerifiableAddresses = make([]VerifiableAddress, 0)
	for addrRows.Next() {
		var (
			a           VerifiableAddress
			statusRaw   string
			verifiedRaw sql.NullString
			createdRaw  string
			updatedRaw  string
		)
		if err := addrRows.Scan(&a.ID, &a.IdentityID, &a.Value, &a.Via, &a.Verified, &statusRaw, &verifiedRaw, &createdRaw, &updatedRaw); err != nil {
			return fmt.Errorf("scanning verifiable address: %w", err)
		}
		a.Status = VerifiableAddressStatus(statusRaw)
		if verifiedRaw.Valid && verifiedRaw.String != "" {
			if t, err := time.Parse(timeFormat, verifiedRaw.String); err == nil {
				a.VerifiedAt = &t
			}
		}
		a.CreatedAt, _ = time.Parse(timeFormat, createdRaw)
		a.UpdatedAt, _ = time.Parse(timeFormat, updatedRaw)
		id.VerifiableAddresses = append(id.VerifiableAddresses, a)
	}
	if err := addrRows.Err(); err != nil {
		return err
	}

	// Load credentials.
	credRows, err := s.db.QueryContext(ctx, `
SELECT id, identity_id, credential_type, config, version, created_at, updated_at
FROM auth_credentials
WHERE identity_id = ?`, id.ID)
	if err != nil {
		return fmt.Errorf("loading credentials: %w", err)
	}
	defer func() { _ = credRows.Close() }()

	id.Credentials = make(map[CredentialType]Credential)
	byCredID := make(map[string]CredentialType)
	for credRows.Next() {
		var (
			c          Credential
			typeRaw    string
			cfgRaw     string
			createdRaw string
			updatedRaw string
		)
		if err := credRows.Scan(&c.ID, &c.IdentityID, &typeRaw, &cfgRaw, &c.Version, &createdRaw, &updatedRaw); err != nil {
			return fmt.Errorf("scanning credential: %w", err)
		}
		c.Type = CredentialType(typeRaw)
		c.Config = json.RawMessage(cfgRaw)
		c.CreatedAt, _ = time.Parse(timeFormat, createdRaw)
		c.UpdatedAt, _ = time.Parse(timeFormat, updatedRaw)
		id.Credentials[c.Type] = c
		byCredID[c.ID] = c.Type
	}
	if err := credRows.Err(); err != nil {
		return err
	}

	// Load credential identifiers.
	identRows, err := s.db.QueryContext(ctx, `
SELECT credential_id, identifier
FROM auth_credential_identifiers
WHERE identity_id = ?
ORDER BY created_at ASC`, id.ID)
	if err != nil {
		return fmt.Errorf("loading credential identifiers: %w", err)
	}
	defer func() { _ = identRows.Close() }()

	for identRows.Next() {
		var credID, identifier string
		if err := identRows.Scan(&credID, &identifier); err != nil {
			return fmt.Errorf("scanning credential identifier: %w", err)
		}
		if ct, ok := byCredID[credID]; ok {
			c := id.Credentials[ct]
			c.Identifiers = append(c.Identifiers, identifier)
			id.Credentials[ct] = c
		}
	}
	return identRows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanIdentity(row rowScanner) (*Identity, error) {
	var (
		id         Identity
		stateRaw   string
		traitsRaw  string
		createdRaw string
		updatedRaw string
	)
	if err := row.Scan(&id.ID, &stateRaw, &traitsRaw, &id.IsSuperuser, &id.IsStaff, &createdRaw, &updatedRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("scanning identity: %w", err)
	}
	id.State = State(stateRaw)
	id.Traits = json.RawMessage(traitsRaw)
	id.CreatedAt, _ = time.Parse(timeFormat, createdRaw)
	id.UpdatedAt, _ = time.Parse(timeFormat, updatedRaw)
	return &id, nil
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") ||
		strings.Contains(msg, "duplicate key value") ||
		strings.Contains(msg, "sqlstate 23505")
}
