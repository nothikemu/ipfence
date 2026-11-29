// Package store keeps ipfence's local state in an embedded SQLite database.
//
// It holds the install identity, bans and their history, offense scores, recent
// scoring hits, the allowlist, reader positions and local counters. It never
// holds passwords, user names, request bodies or raw log lines.
//
// A database that is corrupt, newer than this program or not ours is reported
// and left exactly as it was found.
package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, registered as "sqlite"

	"ipfence/internal/product"
	"ipfence/internal/safepath"
)

var (
	// ErrNotOurDatabase means the file exists but ipfence did not create it.
	ErrNotOurDatabase = errors.New("file is not an ipfence database; it was left untouched")
	// ErrNewerSchema means a newer version of ipfence wrote the database.
	ErrNewerSchema = errors.New("database was written by a newer version; upgrade ipfence (the file was left untouched)")
	// ErrCorrupt means SQLite's integrity check failed.
	ErrCorrupt = errors.New("database is corrupt; it was left untouched (see docs/troubleshooting.md to recover)")
)

// migrations are applied in order. Never edit one that has been released.
var migrations = []string{
	`
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE bans (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  prefix        TEXT    NOT NULL,
  is_host       INTEGER NOT NULL,
  origin        TEXT    NOT NULL,
  service       TEXT    NOT NULL DEFAULT '',
  detector      TEXT    NOT NULL DEFAULT '',
  reason        TEXT    NOT NULL DEFAULT '',
  offense       INTEGER NOT NULL DEFAULT 0,
  observed      INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL DEFAULT 0,
  ended_at      INTEGER NOT NULL DEFAULT 0,
  end_reason    TEXT    NOT NULL DEFAULT '',
  enforced      INTEGER NOT NULL DEFAULT 0,
  enforce_error TEXT    NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX bans_one_active ON bans(prefix) WHERE ended_at = 0;
CREATE INDEX bans_due ON bans(expires_at) WHERE ended_at = 0 AND expires_at > 0;
CREATE INDEX bans_ended ON bans(ended_at);
CREATE TABLE offenses (
  prefix   TEXT PRIMARY KEY,
  count    INTEGER NOT NULL,
  last_end INTEGER NOT NULL
);
CREATE TABLE hits (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  prefix          TEXT    NOT NULL,
  detector        TEXT    NOT NULL,
  event_key       TEXT    NOT NULL,
  ts              INTEGER NOT NULL,
  weight          INTEGER NOT NULL,
  high_confidence INTEGER NOT NULL,
  UNIQUE (detector, event_key)
);
CREATE INDEX hits_score ON hits(prefix, detector, ts);
CREATE INDEX hits_ts ON hits(ts);
CREATE TABLE allow (
  prefix     TEXT PRIMARY KEY,
  note       TEXT    NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE cursors (
  source     TEXT PRIMARY KEY,
  cursor     TEXT    NOT NULL DEFAULT '',
  dev        INTEGER NOT NULL DEFAULT 0,
  inode      INTEGER NOT NULL DEFAULT 0,
  offset     INTEGER NOT NULL DEFAULT 0,
  head       TEXT    NOT NULL DEFAULT '',
  head_len   INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);
CREATE TABLE counters (
  name  TEXT PRIMARY KEY,
  value INTEGER NOT NULL
);
`,
}

// Store is an open database.
type Store struct {
	db        *sql.DB
	installID string
	readOnly  bool
}

const sqliteMagic = "SQLite format 3\x00"

// checkHeader rejects files that are plainly not a database before SQLite can
// write anything to them.
func checkHeader(path string) (exists bool, err error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() {
		return true, fmt.Errorf("%s is not a regular file (symlinks are refused)", path)
	}
	if err := safepath.CheckPrivateFile(path); err != nil {
		return true, err
	}
	if fi.Size() == 0 {
		return true, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return true, err
	}
	defer f.Close()
	head := make([]byte, len(sqliteMagic))
	if _, err := io.ReadFull(f, head); err != nil || !bytes.Equal(head, []byte(sqliteMagic)) {
		return true, fmt.Errorf("%s: %w", path, ErrNotOurDatabase)
	}
	return true, nil
}

// Open opens or creates the database and applies pending migrations.
func Open(path string) (*Store, error) {
	if strings.ContainsAny(path, "?#") {
		return nil, fmt.Errorf("database path %q may not contain ? or #", path)
	}
	exists, err := checkHeader(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		// Create it ourselves so the mode does not depend on the umask.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.prepare(context.Background()); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// OpenReadOnly opens an existing database without changing it.
func OpenReadOnly(path string) (*Store, error) {
	exists, err := checkHeader(path)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, fmt.Errorf("%s: %w", path, fs.ErrNotExist)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	slashed := filepath.ToSlash(abs)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	u := url.URL{Scheme: "file", Path: slashed, RawQuery: "mode=ro&_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, readOnly: true}
	version, err := s.inspect(context.Background())
	if err == nil && version != len(migrations) {
		err = fmt.Errorf("database schema is version %d; start the daemon to migrate it", version)
	}
	if err == nil {
		err = db.QueryRow("SELECT value FROM meta WHERE key = 'install_id'").Scan(&s.installID)
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// inspect verifies identity, integrity and version using only reads.
// Version 0 means an empty database.
func (s *Store) inspect(ctx context.Context) (int, error) {
	var appID, objects int
	if err := s.db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return 0, fmt.Errorf("%w (%v)", ErrCorrupt, err)
	}
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master").Scan(&objects); err != nil {
		return 0, fmt.Errorf("%w (%v)", ErrCorrupt, err)
	}
	if appID == 0 && objects == 0 {
		return 0, nil
	}
	if appID != product.SQLiteApplicationID {
		return 0, ErrNotOurDatabase
	}
	var result string
	if err := s.db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&result); err != nil || result != "ok" {
		return 0, fmt.Errorf("%w (%s %v)", ErrCorrupt, result, err)
	}
	var version int
	if err := s.db.QueryRowContext(ctx, "SELECT coalesce(max(version), 0) FROM schema_version").Scan(&version); err != nil {
		return 0, fmt.Errorf("%w (%v)", ErrCorrupt, err)
	}
	if version > len(migrations) {
		return version, ErrNewerSchema
	}
	return version, nil
}

func (s *Store) prepare(ctx context.Context) error {
	version, err := s.inspect(ctx)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA journal_mode = WAL"); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA synchronous = FULL"); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if version == 0 {
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", product.SQLiteApplicationID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"); err != nil {
			return err
		}
	}
	for v := version; v < len(migrations); v++ {
		if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_version(version, applied_at) VALUES (?, ?)", v+1, time.Now().UnixMilli()); err != nil {
			return err
		}
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO meta(key, value) VALUES ('install_id', ?)", hex.EncodeToString(raw)); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'install_id'").Scan(&s.installID); err != nil {
		return err
	}
	return tx.Commit()
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// InstallID identifies this installation; it also marks firewall ownership.
func (s *Store) InstallID() string { return s.installID }

// Update runs fn in one write transaction. An error rolls everything back.
func (s *Store) Update(ctx context.Context, fn func(*Tx) error) error {
	if s.readOnly {
		return errors.New("database is open read-only")
	}
	return s.run(ctx, fn)
}

// View runs fn in a transaction that is always rolled back.
func (s *Store) View(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return fn(&Tx{ctx: ctx, tx: tx})
}

func (s *Store) run(ctx context.Context, fn func(*Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := &Tx{ctx: ctx, tx: tx}
	if err := fn(t); err != nil {
		return err
	}
	// A statement that failed inside fn must not be committed around.
	if t.err != nil {
		return t.err
	}
	return tx.Commit()
}
