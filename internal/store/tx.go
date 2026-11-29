package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"time"

	"ipfence/internal/netaddr"
)

// Ban origins.
const (
	OriginAuto       = "auto"
	OriginManual     = "manual"
	OriginEscalation = "escalation"
)

// Reasons a ban ended.
const (
	EndExpired    = "expired"
	EndUnbanned   = "unbanned"
	EndAllowed    = "allowlisted"
	EndSuperseded = "replaced"
)

// Ban is a current or past ban.
type Ban struct {
	ID       int64
	Prefix   netip.Prefix
	Origin   string
	Service  string
	Detector string
	// Reason is a short fixed description with counts, never raw log text.
	Reason  string
	Offense int
	// Observed marks a decision made while enforcement was off. It is recorded
	// so it can be reviewed and is never sent to the firewall.
	Observed     bool
	CreatedAt    time.Time
	ExpiresAt    time.Time // zero means no expiry
	EndedAt      time.Time // zero means active
	EndReason    string
	Enforced     bool
	EnforceError string
}

// Offense is the repeat-offense record for a prefix.
type Offense struct {
	Count int
	// LastEnd is when the most recent ban ended or is due to end. Events at or
	// before it were already answered.
	LastEnd time.Time
}

// Hit is one scored event.
type Hit struct {
	Prefix         netip.Prefix
	Detector       string
	Key            string
	Time           time.Time
	Weight         int
	HighConfidence bool
}

// Allow is a persistent allowlist entry added from the command line.
type Allow struct {
	Prefix    netip.Prefix
	Note      string
	CreatedAt time.Time
}

// Cursor is a reader's resume position.
type Cursor struct {
	Source    string
	Cursor    string // journal cursor
	Dev       uint64 // file identity
	Inode     uint64
	Offset    int64
	Head      string // hash of the first HeadLen bytes, to notice rewrites
	HeadLen   int
	UpdatedAt time.Time
}

// Tx is a database transaction.
type Tx struct {
	ctx context.Context
	tx  *sql.Tx
	err error
}

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMillis(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

func (t *Tx) fail(err error) error {
	if err != nil && t.err == nil {
		t.err = err
	}
	return err
}

func (t *Tx) exec(query string, args ...any) (sql.Result, error) {
	r, err := t.tx.ExecContext(t.ctx, query, args...)
	return r, t.fail(err)
}

// query runs fn for each result row.
func (t *Tx) query(fn func(scan func(...any) error) error, query string, args ...any) error {
	rows, err := t.tx.QueryContext(t.ctx, query, args...)
	if err != nil {
		return t.fail(err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows.Scan); err != nil {
			return t.fail(err)
		}
	}
	return t.fail(rows.Err())
}

// row reads at most one row; ok is false when there is none.
func (t *Tx) row(dest []any, query string, args ...any) (ok bool, err error) {
	err = t.tx.QueryRowContext(t.ctx, query, args...).Scan(dest...)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, t.fail(err)
}

// Meta reads a named setting.
func (t *Tx) Meta(key string) (value string, ok bool, err error) {
	ok, err = t.row([]any{&value}, "SELECT value FROM meta WHERE key = ?", key)
	return value, ok, err
}

// SetMeta writes a named setting.
func (t *Tx) SetMeta(key, value string) error {
	_, err := t.exec("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

// InsertBan adds an active ban. Only one may be active per prefix.
func (t *Tx) InsertBan(b Ban) (int64, error) {
	r, err := t.exec(`INSERT INTO bans(prefix, is_host, origin, service, detector, reason, offense, observed, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.Prefix.String(), netaddr.IsHost(b.Prefix), b.Origin, b.Service, b.Detector, b.Reason, b.Offense, b.Observed,
		millis(b.CreatedAt), millis(b.ExpiresAt))
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

const banColumns = "id, prefix, origin, service, detector, reason, offense, observed, created_at, expires_at, ended_at, end_reason, enforced, enforce_error"

func (t *Tx) bans(tail string, args ...any) ([]Ban, error) {
	var out []Ban
	err := t.query(func(scan func(...any) error) error {
		var b Ban
		var prefix string
		var created, expires, ended int64
		if err := scan(&b.ID, &prefix, &b.Origin, &b.Service, &b.Detector, &b.Reason, &b.Offense, &b.Observed,
			&created, &expires, &ended, &b.EndReason, &b.Enforced, &b.EnforceError); err != nil {
			return err
		}
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			return err
		}
		b.Prefix, b.CreatedAt, b.ExpiresAt, b.EndedAt = p, fromMillis(created), fromMillis(expires), fromMillis(ended)
		out = append(out, b)
		return nil
	}, "SELECT "+banColumns+" FROM bans "+tail, args...)
	return out, err
}

// ActiveBans returns every ban that has not ended, oldest first.
func (t *Tx) ActiveBans() ([]Ban, error) { return t.bans("WHERE ended_at = 0 ORDER BY id") }

// ActiveBan returns the active ban for exactly this prefix.
func (t *Tx) ActiveBan(p netip.Prefix) (Ban, bool, error) {
	b, err := t.bans("WHERE ended_at = 0 AND prefix = ?", p.String())
	if err != nil || len(b) == 0 {
		return Ban{}, false, err
	}
	return b[0], true, nil
}

// ActiveNetworkBans returns active bans covering more than one address.
func (t *Tx) ActiveNetworkBans() ([]Ban, error) {
	return t.bans("WHERE ended_at = 0 AND is_host = 0 ORDER BY id")
}

// DueBans returns active bans whose expiry is at or before now.
func (t *Tx) DueBans(now time.Time) ([]Ban, error) {
	return t.bans("WHERE ended_at = 0 AND expires_at > 0 AND expires_at <= ? ORDER BY id", millis(now))
}

// History returns ended bans, most recently ended first.
func (t *Tx) History(limit int) ([]Ban, error) {
	return t.bans("WHERE ended_at > 0 ORDER BY ended_at DESC, id DESC LIMIT ?", limit)
}

// AutoHostBansSince returns automatic single-address bans created at or after
// since, used by the IPv6 prefix policy.
func (t *Tx) AutoHostBansSince(since time.Time) ([]Ban, error) {
	return t.bans("WHERE is_host = 1 AND origin = ? AND observed = 0 AND created_at >= ? ORDER BY id", OriginAuto, millis(since))
}

// EndBan closes a ban.
func (t *Tx) EndBan(id int64, reason string, at time.Time) error {
	_, err := t.exec("UPDATE bans SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at = 0", millis(at), reason, id)
	return err
}

// SetEnforced records whether the firewall currently holds a ban.
func (t *Tx) SetEnforced(id int64, enforced bool, problem string) error {
	_, err := t.exec("UPDATE bans SET enforced = ?, enforce_error = ? WHERE id = ?", enforced, problem, id)
	return err
}

// PruneHistory removes ended bans older than before and keeps at most maxRows
// of the rest. Active bans are never removed.
func (t *Tx) PruneHistory(before time.Time, maxRows int) error {
	if _, err := t.exec("DELETE FROM bans WHERE ended_at > 0 AND ended_at < ?", millis(before)); err != nil {
		return err
	}
	_, err := t.exec(`DELETE FROM bans WHERE id IN (
		SELECT id FROM bans WHERE ended_at > 0 ORDER BY ended_at DESC, id DESC LIMIT -1 OFFSET ?)`, maxRows)
	return err
}

// Offense reads the repeat-offense record.
func (t *Tx) Offense(p netip.Prefix) (Offense, bool, error) {
	var o Offense
	var end int64
	ok, err := t.row([]any{&o.Count, &end}, "SELECT count, last_end FROM offenses WHERE prefix = ?", p.String())
	o.LastEnd = fromMillis(end)
	return o, ok, err
}

// PutOffense stores the repeat-offense record.
func (t *Tx) PutOffense(p netip.Prefix, o Offense) error {
	_, err := t.exec(`INSERT INTO offenses(prefix, count, last_end) VALUES (?, ?, ?)
		ON CONFLICT(prefix) DO UPDATE SET count = excluded.count, last_end = excluded.last_end`,
		p.String(), o.Count, millis(o.LastEnd))
	return err
}

// DeleteOffense forgets a prefix's history.
func (t *Tx) DeleteOffense(p netip.Prefix) error {
	_, err := t.exec("DELETE FROM offenses WHERE prefix = ?", p.String())
	return err
}

// PruneOffenses forgets records whose last ban ended before the cutoff, then
// keeps at most maxRows of the newest.
func (t *Tx) PruneOffenses(before time.Time, maxRows int) error {
	if _, err := t.exec(`DELETE FROM offenses WHERE last_end > 0 AND last_end < ?
		AND prefix NOT IN (SELECT prefix FROM bans WHERE ended_at = 0)`, millis(before)); err != nil {
		return err
	}
	_, err := t.exec(`DELETE FROM offenses WHERE prefix IN (
		SELECT prefix FROM offenses ORDER BY last_end DESC LIMIT -1 OFFSET ?)`, maxRows)
	return err
}

// AddHit stores a hit and reports false if the same event was already counted.
func (t *Tx) AddHit(h Hit) (bool, error) {
	r, err := t.exec(`INSERT OR IGNORE INTO hits(prefix, detector, event_key, ts, weight, high_confidence)
		VALUES (?, ?, ?, ?, ?, ?)`, h.Prefix.String(), h.Detector, h.Key, millis(h.Time), h.Weight, h.HighConfidence)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// Score sums hit weights at or after since. allHigh is true when every counted
// hit was high confidence.
func (t *Tx) Score(p netip.Prefix, detector string, since time.Time) (sum int, allHigh bool, err error) {
	var low int
	_, err = t.row([]any{&sum, &low}, `SELECT coalesce(sum(weight), 0), coalesce(sum(1 - high_confidence), 0)
		FROM hits WHERE prefix = ? AND detector = ? AND ts >= ?`, p.String(), detector, millis(since))
	return sum, err == nil && sum > 0 && low == 0, err
}

// ClearHits removes every hit for a prefix.
func (t *Tx) ClearHits(p netip.Prefix) error {
	_, err := t.exec("DELETE FROM hits WHERE prefix = ?", p.String())
	return err
}

// PruneHits removes hits older than before, then the oldest beyond maxRows.
// It returns how many were removed.
func (t *Tx) PruneHits(before time.Time, maxRows int) (int64, error) {
	r, err := t.exec("DELETE FROM hits WHERE ts < ?", millis(before))
	if err != nil {
		return 0, err
	}
	old, _ := r.RowsAffected()
	r, err = t.exec("DELETE FROM hits WHERE id IN (SELECT id FROM hits ORDER BY ts DESC, id DESC LIMIT -1 OFFSET ?)", maxRows)
	if err != nil {
		return old, err
	}
	over, _ := r.RowsAffected()
	return old + over, nil
}

// HitCount returns the number of stored hits.
func (t *Tx) HitCount() (n int, err error) {
	_, err = t.row([]any{&n}, "SELECT count(*) FROM hits")
	return n, err
}

// Allows lists allowlist entries.
func (t *Tx) Allows() ([]Allow, error) {
	var out []Allow
	err := t.query(func(scan func(...any) error) error {
		var a Allow
		var prefix string
		var created int64
		if err := scan(&prefix, &a.Note, &created); err != nil {
			return err
		}
		p, err := netip.ParsePrefix(prefix)
		if err != nil {
			return err
		}
		a.Prefix, a.CreatedAt = p, fromMillis(created)
		out = append(out, a)
		return nil
	}, "SELECT prefix, note, created_at FROM allow ORDER BY created_at, prefix")
	return out, err
}

// PutAllow adds or updates an allowlist entry.
func (t *Tx) PutAllow(a Allow) error {
	_, err := t.exec(`INSERT INTO allow(prefix, note, created_at) VALUES (?, ?, ?)
		ON CONFLICT(prefix) DO UPDATE SET note = excluded.note`, a.Prefix.String(), a.Note, millis(a.CreatedAt))
	return err
}

// DeleteAllow removes an entry and reports whether it existed.
func (t *Tx) DeleteAllow(p netip.Prefix) (bool, error) {
	r, err := t.exec("DELETE FROM allow WHERE prefix = ?", p.String())
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}

// Cursor reads a source's resume position.
func (t *Tx) Cursor(source string) (Cursor, bool, error) {
	c := Cursor{Source: source}
	var dev, inode, updated int64
	ok, err := t.row([]any{&c.Cursor, &dev, &inode, &c.Offset, &c.Head, &c.HeadLen, &updated},
		"SELECT cursor, dev, inode, offset, head, head_len, updated_at FROM cursors WHERE source = ?", source)
	if !ok {
		return Cursor{}, false, err
	}
	c.Dev, c.Inode, c.UpdatedAt = uint64(dev), uint64(inode), fromMillis(updated)
	return c, true, nil
}

// PutCursor stores a source's resume position.
func (t *Tx) PutCursor(c Cursor) error {
	_, err := t.exec(`INSERT INTO cursors(source, cursor, dev, inode, offset, head, head_len, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(source) DO UPDATE SET cursor = excluded.cursor, dev = excluded.dev, inode = excluded.inode,
		offset = excluded.offset, head = excluded.head, head_len = excluded.head_len, updated_at = excluded.updated_at`,
		c.Source, c.Cursor, int64(c.Dev), int64(c.Inode), c.Offset, c.Head, c.HeadLen, millis(c.UpdatedAt))
	return err
}

// Incr adds n to a persisted counter.
func (t *Tx) Incr(name string, n int64) error {
	if n == 0 {
		return nil
	}
	_, err := t.exec(`INSERT INTO counters(name, value) VALUES (?, ?)
		ON CONFLICT(name) DO UPDATE SET value = value + excluded.value`, name, n)
	return err
}

// Counters returns all persisted counters.
func (t *Tx) Counters() (map[string]int64, error) {
	out := map[string]int64{}
	err := t.query(func(scan func(...any) error) error {
		var name string
		var v int64
		if err := scan(&name, &v); err != nil {
			return err
		}
		out[name] = v
		return nil
	}, "SELECT name, value FROM counters")
	return out, err
}

// CountActive returns the number of active bans.
func (t *Tx) CountActive() (n int, err error) {
	_, err = t.row([]any{&n}, "SELECT count(*) FROM bans WHERE ended_at = 0")
	return n, err
}
