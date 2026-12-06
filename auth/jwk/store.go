// Copyright © 2026 Reginald Chapple (Butterfly)
//
// Portions of this file are adapted from Ory Hydra
// (https://github.com/ory/hydra/jwk), Copyright © Ory Corp.
// Modifications: Adapted to Butterfly's dialect-aware *db.DB, AEAD-encrypted
// private key storage with AAD binding, and atomic key rotation.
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

package jwk

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	authcrypto "butterfly/auth/crypto"
	"butterfly/db"
	"butterfly/db/migrate"
)

const timeFormat = "2006-01-02T15:04:05.000000000Z"

// Migration returns the database migration creating the auth_jwks table.
// Compatible with both SQLite and PostgreSQL.
func Migration() migrate.Migration {
	return migrate.Migration{
		App:         "auth",
		ID:          "0001_jwk",
		Description: "Create auth_jwks table for encrypted asymmetric signing keysets",
		UpSQL: migrate.SQL{
			Shared: `
CREATE TABLE IF NOT EXISTS auth_jwks (
	set_name              TEXT NOT NULL,
	kid                   TEXT NOT NULL,
	alg                   TEXT NOT NULL,
	key_use               TEXT NOT NULL DEFAULT 'sig',
	status                TEXT NOT NULL DEFAULT 'active',
	public_jwk            TEXT NOT NULL,
	encrypted_private_key TEXT NOT NULL,
	created_at            TEXT NOT NULL,
	rotated_at            TEXT,
	PRIMARY KEY (set_name, kid)
);
CREATE INDEX IF NOT EXISTS idx_auth_jwks_set_status ON auth_jwks (set_name, status, created_at);
`,
		},
		DownSQL: migrate.SQL{
			Shared: `DROP TABLE IF EXISTS auth_jwks;`,
		},
	}
}

// Store persists JWK keysets in SQLite or PostgreSQL with private key material
// encrypted at rest using auth/crypto.Cipher.
type Store struct {
	db     *db.DB
	cipher authcrypto.Cipher
	now    func() time.Time
}

// NewStore constructs a JWK Store backed by database and encrypted by cipher.
func NewStore(database *db.DB, cipher authcrypto.Cipher) (*Store, error) {
	if database == nil {
		return nil, db.ErrNilDB
	}
	if cipher == nil {
		return nil, authcrypto.ErrNoKeys
	}
	return &Store{
		db:     database,
		cipher: cipher,
		now:    func() time.Time { return time.Now().UTC() },
	}, nil
}

// SaveKey encrypts k's private key with AAD bound to (set, kid, alg) and inserts it.
func (s *Store) SaveKey(ctx context.Context, k *Key) error {
	if k == nil || k.Private == nil || k.Public == nil {
		return ErrInvalidKey
	}
	setName := normalizeSetName(k.Set)
	if strings.TrimSpace(k.ID) == "" {
		return fmt.Errorf("%w: kid must not be empty", ErrInvalidKey)
	}
	if !k.Algorithm.Valid() {
		return fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, k.Algorithm)
	}

	pubJWK, err := k.ToPublicJWK()
	if err != nil {
		return err
	}
	pubJSON, err := json.Marshal(pubJWK)
	if err != nil {
		return fmt.Errorf("marshaling public JWK: %w", err)
	}

	privDER, err := MarshalPrivateKeyPKCS8(k.Private)
	if err != nil {
		return err
	}
	encryptedPriv, err := s.cipher.Encrypt(ctx, privDER, keyAAD(setName, k.ID, k.Algorithm))
	if err != nil {
		return fmt.Errorf("encrypting private key: %w", err)
	}

	created := k.CreatedAt.UTC()
	if created.IsZero() {
		created = s.now()
	}
	status := k.Status
	if status == "" {
		status = StatusActive
	}
	use := k.Use
	if use == "" {
		use = "sig"
	}

	var rotatedAt any
	if k.RotatedAt != nil {
		rotatedAt = k.RotatedAt.UTC().Format(timeFormat)
	}

	_, err = s.db.ExecContext(ctx, `
INSERT INTO auth_jwks (
	set_name, kid, alg, key_use, status, public_jwk, encrypted_private_key, created_at, rotated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		setName,
		k.ID,
		string(k.Algorithm),
		use,
		string(status),
		string(pubJSON),
		encryptedPriv,
		created.Format(timeFormat),
		rotatedAt,
	)
	if err != nil {
		return fmt.Errorf("saving jwk %s/%s: %w", setName, k.ID, err)
	}
	return nil
}

// GetKey loads and decrypts a single key by (setName, kid).
func (s *Store) GetKey(ctx context.Context, setName, kid string) (*Key, error) {
	setName = normalizeSetName(setName)
	row := s.db.QueryRowContext(ctx, `
SELECT set_name, kid, alg, key_use, status, encrypted_private_key, created_at, rotated_at
FROM auth_jwks
WHERE set_name = ? AND kid = ?`, setName, kid)
	return s.scanKey(ctx, row)
}

// ActiveKey returns the newest active signing key for setName.
func (s *Store) ActiveKey(ctx context.Context, setName string) (*Key, error) {
	setName = normalizeSetName(setName)
	row := s.db.QueryRowContext(ctx, `
SELECT set_name, kid, alg, key_use, status, encrypted_private_key, created_at, rotated_at
FROM auth_jwks
WHERE set_name = ? AND status = ?
ORDER BY created_at DESC, kid DESC
LIMIT 1`, setName, string(StatusActive))
	return s.scanKey(ctx, row)
}

// EnsureActiveKey returns the active signing key for setName, atomically
// generating and persisting a new key of algorithm alg if none exists yet.
func (s *Store) EnsureActiveKey(ctx context.Context, setName string, alg Algorithm) (*Key, error) {
	setName = normalizeSetName(setName)
	if alg == "" {
		alg = AlgEdDSA
	}
	if !alg.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}

	if existing, err := s.ActiveKey(ctx, setName); err == nil {
		return existing, nil
	} else if !errors.Is(err, ErrKeyNotFound) {
		return nil, err
	}

	var result *Key
	err := s.db.Atomic(ctx, func(txCtx context.Context) error {
		if existing, err := s.ActiveKey(txCtx, setName); err == nil {
			result = existing
			return nil
		} else if !errors.Is(err, ErrKeyNotFound) {
			return err
		}

		k, err := GenerateKey(alg, "")
		if err != nil {
			return err
		}
		k.Set = setName
		k.CreatedAt = s.now()
		if err := s.SaveKey(txCtx, k); err != nil {
			return err
		}
		result = k
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// RotateKey atomically retires all currently active keys in setName (keeping
// them available in PublicJWKS for verification of in-flight tokens) and creates
// a brand-new active signing key using alg.
func (s *Store) RotateKey(ctx context.Context, setName string, alg Algorithm) (*Key, error) {
	setName = normalizeSetName(setName)
	if alg == "" {
		alg = AlgEdDSA
	}
	if !alg.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedAlgorithm, alg)
	}

	var created *Key
	err := s.db.Atomic(ctx, func(txCtx context.Context) error {
		now := s.now()
		if _, err := s.db.ExecContext(txCtx, `
UPDATE auth_jwks
SET status = ?, rotated_at = ?
WHERE set_name = ? AND status = ?`,
			string(StatusRetired),
			now.Format(timeFormat),
			setName,
			string(StatusActive),
		); err != nil {
			return fmt.Errorf("retiring active keys in set %q: %w", setName, err)
		}

		k, err := GenerateKey(alg, "")
		if err != nil {
			return err
		}
		k.Set = setName
		k.Status = StatusActive
		k.CreatedAt = now
		if err := s.SaveKey(txCtx, k); err != nil {
			return err
		}
		created = k
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// DeleteKey permanently removes a key by (setName, kid).
func (s *Store) DeleteKey(ctx context.Context, setName, kid string) error {
	setName = normalizeSetName(setName)
	res, err := s.db.ExecContext(ctx, `DELETE FROM auth_jwks WHERE set_name = ? AND kid = ?`, setName, kid)
	if err != nil {
		return fmt.Errorf("deleting jwk %s/%s: %w", setName, kid, err)
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		return ErrKeyNotFound
	}
	return nil
}

// PruneRetired removes retired keys in setName that were rotated before cutoff.
func (s *Store) PruneRetired(ctx context.Context, setName string, cutoff time.Time) (int64, error) {
	setName = normalizeSetName(setName)
	res, err := s.db.ExecContext(ctx, `
DELETE FROM auth_jwks
WHERE set_name = ? AND status = ? AND rotated_at IS NOT NULL AND rotated_at < ?`,
		setName, string(StatusRetired), cutoff.UTC().Format(timeFormat),
	)
	if err != nil {
		return 0, fmt.Errorf("pruning retired jwks: %w", err)
	}
	return res.RowsAffected()
}

// PublicJWKS returns all active and retired public keys for setName, ordered
// with active keys first and newest keys first.
func (s *Store) PublicJWKS(ctx context.Context, setName string) (PublicJWKS, error) {
	setName = normalizeSetName(setName)
	rows, err := s.db.QueryContext(ctx, `
SELECT public_jwk
FROM auth_jwks
WHERE set_name = ?
ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END ASC, created_at DESC, kid DESC`, setName)
	if err != nil {
		return PublicJWKS{}, fmt.Errorf("querying public jwks for %q: %w", setName, err)
	}
	defer func() { _ = rows.Close() }()

	keys := make([]PublicJWK, 0)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return PublicJWKS{}, fmt.Errorf("scanning public jwk: %w", err)
		}
		var pub PublicJWK
		if err := json.Unmarshal([]byte(raw), &pub); err != nil {
			return PublicJWKS{}, fmt.Errorf("unmarshaling stored public jwk: %w", err)
		}
		keys = append(keys, pub)
	}
	if err := rows.Err(); err != nil {
		return PublicJWKS{}, fmt.Errorf("iterating public jwks: %w", err)
	}
	return PublicJWKS{Keys: keys}, nil
}

func (s *Store) scanKey(ctx context.Context, row *sql.Row) (*Key, error) {
	var (
		setName       string
		kid           string
		algRaw        string
		use           string
		statusRaw     string
		encryptedPriv string
		createdRaw    string
		rotatedRaw    sql.NullString
	)
	if err := row.Scan(&setName, &kid, &algRaw, &use, &statusRaw, &encryptedPriv, &createdRaw, &rotatedRaw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrKeyNotFound
		}
		return nil, fmt.Errorf("scanning jwk row: %w", err)
	}

	alg := Algorithm(algRaw)
	der, err := s.cipher.Decrypt(ctx, encryptedPriv, keyAAD(setName, kid, alg))
	if err != nil {
		return nil, fmt.Errorf("decrypting private key %s/%s: %w", setName, kid, err)
	}
	priv, pub, err := ParsePrivateKeyPKCS8(alg, der)
	if err != nil {
		return nil, err
	}

	createdAt, _ := time.Parse(timeFormat, createdRaw)
	var rotatedAt *time.Time
	if rotatedRaw.Valid && rotatedRaw.String != "" {
		if t, err := time.Parse(timeFormat, rotatedRaw.String); err == nil {
			rotatedAt = &t
		}
	}

	return &Key{
		Set:       setName,
		ID:        kid,
		Algorithm: alg,
		Use:       use,
		Status:    Status(statusRaw),
		Private:   priv,
		Public:    pub,
		CreatedAt: createdAt,
		RotatedAt: rotatedAt,
	}, nil
}

func normalizeSetName(setName string) string {
	trimmed := strings.TrimSpace(setName)
	if trimmed == "" {
		return DefaultSetName
	}
	return trimmed
}

func keyAAD(setName, kid string, alg Algorithm) []byte {
	return []byte("butterfly:jwk:" + setName + ":" + kid + ":" + string(alg))
}
