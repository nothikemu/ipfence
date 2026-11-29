package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var (
	bg   = context.Background()
	t0   = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	host = netip.MustParsePrefix("203.0.113.9/32")
)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ipfence.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, p
}

func update(t *testing.T, s *Store, fn func(*Tx) error) {
	t.Helper()
	if err := s.Update(bg, fn); err != nil {
		t.Fatal(err)
	}
}

func TestInstallIdentitySurvivesReopen(t *testing.T) {
	s, p := open(t)
	id := s.InstallID()
	if len(id) != 32 {
		t.Fatalf("install id %q", id)
	}
	s.Close()
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if s2.InstallID() != id {
		t.Fatal("install id changed")
	}
	ro, err := OpenReadOnly(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if ro.InstallID() != id {
		t.Fatal("read-only id")
	}
	if err := ro.Update(bg, func(tx *Tx) error { return tx.SetMeta("x", "y") }); err == nil {
		t.Fatal("read-only store accepted a write")
	}
}

func TestOpenReadOnlyDoesNotCreate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "none.db")
	if _, err := OpenReadOnly(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("file was created")
	}
}

func preserved(t *testing.T, path string, content []byte, want error) {
	t.Helper()
	s, err := Open(path)
	if err == nil {
		s.Close()
		t.Fatalf("opened %s", path)
	}
	if want != nil && !errors.Is(err, want) {
		t.Errorf("err = %v, want %v", err, want)
	}
	got, rerr := os.ReadFile(path)
	if rerr != nil || !bytes.Equal(got, content) {
		t.Errorf("file was changed or removed (%v)", rerr)
	}
}

func TestRefusesAndPreservesForeignFiles(t *testing.T) {
	dir := t.TempDir()

	text := filepath.Join(dir, "text.db")
	os.WriteFile(text, []byte("this is not a database, it is important"), 0o600)
	preserved(t, text, []byte("this is not a database, it is important"), ErrNotOurDatabase)

	other := filepath.Join(dir, "other.db")
	db, err := sql.Open("sqlite", other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE customers(name TEXT)"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	// Same mode as our own files, so the content check is what rejects it.
	if err := os.Chmod(other, 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(other)
	preserved(t, other, b, ErrNotOurDatabase)

	corrupt := filepath.Join(dir, "corrupt.db")
	garbage := append([]byte("SQLite format 3\x00"), bytes.Repeat([]byte{0xa5}, 8192)...)
	os.WriteFile(corrupt, garbage, 0o600)
	preserved(t, corrupt, garbage, nil)
}

func TestRefusesNewerSchema(t *testing.T) {
	s, p := open(t)
	s.Close()
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO schema_version(version, applied_at) VALUES (999, 0)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	b, _ := os.ReadFile(p)
	preserved(t, p, b, ErrNewerSchema)
}

func TestSymlinkRefused(t *testing.T) {
	_, p := open(t)
	link := filepath.Join(t.TempDir(), "link.db")
	if err := os.Symlink(p, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if s, err := Open(link); err == nil {
		s.Close()
		t.Fatal("symlinked database accepted")
	}
}

func TestBanLifecycle(t *testing.T) {
	s, _ := open(t)
	var id int64
	update(t, s, func(tx *Tx) (err error) {
		id, err = tx.InsertBan(Ban{Prefix: host, Origin: OriginAuto, Service: "ssh", Reason: "r", Offense: 1, CreatedAt: t0, ExpiresAt: t0.Add(15 * time.Minute)})
		return err
	})
	if err := s.Update(bg, func(tx *Tx) error {
		_, err := tx.InsertBan(Ban{Prefix: host, Origin: OriginManual, CreatedAt: t0})
		return err
	}); err == nil {
		t.Fatal("two active bans for one prefix")
	}
	update(t, s, func(tx *Tx) error {
		b, ok, err := tx.ActiveBan(host)
		if err != nil || !ok || b.ID != id || b.Prefix != host || !b.ExpiresAt.Equal(t0.Add(15*time.Minute)) || b.Enforced {
			t.Fatalf("active: %+v %v %v", b, ok, err)
		}
		if due, _ := tx.DueBans(t0.Add(14 * time.Minute)); len(due) != 0 {
			t.Fatal("not yet due")
		}
		if due, _ := tx.DueBans(t0.Add(15 * time.Minute)); len(due) != 1 {
			t.Fatal("due")
		}
		return tx.SetEnforced(id, true, "")
	})
	update(t, s, func(tx *Tx) error { return tx.EndBan(id, EndExpired, t0.Add(15*time.Minute)) })
	update(t, s, func(tx *Tx) error {
		active, _ := tx.ActiveBans()
		hist, _ := tx.History(10)
		if len(active) != 0 || len(hist) != 1 || hist[0].EndReason != EndExpired || !hist[0].Enforced {
			t.Fatalf("active=%v history=%+v", active, hist)
		}
		// permanent bans are never due
		if _, err := tx.InsertBan(Ban{Prefix: host, Origin: OriginManual, CreatedAt: t0}); err != nil {
			return err
		}
		if due, _ := tx.DueBans(t0.Add(1000 * time.Hour)); len(due) != 0 {
			t.Fatal("permanent ban became due")
		}
		return nil
	})
}

func TestNetworkBans(t *testing.T) {
	s, _ := open(t)
	update(t, s, func(tx *Tx) error {
		for _, p := range []string{"203.0.113.9/32", "198.51.100.0/24", "2001:db8::/64", "2001:db8:1::1/128"} {
			if _, err := tx.InsertBan(Ban{Prefix: netip.MustParsePrefix(p), Origin: OriginManual, CreatedAt: t0}); err != nil {
				return err
			}
		}
		if n, err := tx.CountActive(); err != nil || n != 4 {
			t.Fatalf("count %d %v", n, err)
		}
		nets, err := tx.ActiveNetworkBans()
		if err != nil || len(nets) != 2 {
			t.Fatalf("nets = %v %v", nets, err)
		}
		return nil
	})
}

func TestHitsDeduplicateAndScoreInWindow(t *testing.T) {
	s, _ := open(t)
	hit := func(key string, at time.Time, high bool) Hit {
		return Hit{Prefix: host, Detector: "ssh-auth", Key: key, Time: at, Weight: 1, HighConfidence: high}
	}
	update(t, s, func(tx *Tx) error {
		for _, c := range []struct {
			h     Hit
			added bool
		}{
			{hit("a", t0.Add(-20*time.Minute), true), true},
			{hit("b", t0.Add(-time.Minute), true), true},
			{hit("b", t0.Add(-time.Minute), true), false},
			{hit("c", t0, true), true},
		} {
			added, err := tx.AddHit(c.h)
			if err != nil || added != c.added {
				t.Fatalf("AddHit(%s) = %v %v", c.h.Key, added, err)
			}
		}
		sum, high, err := tx.Score(host, "ssh-auth", t0.Add(-10*time.Minute))
		if err != nil || sum != 2 || !high {
			t.Fatalf("score = %d %v %v", sum, high, err)
		}
		if _, err := tx.AddHit(hit("d", t0, false)); err != nil {
			return err
		}
		if _, high, _ := tx.Score(host, "ssh-auth", t0.Add(-10*time.Minute)); high {
			t.Fatal("one normal hit must clear high confidence")
		}
		if sum, _, _ := tx.Score(host, "nginx-probe", t0.Add(-10*time.Minute)); sum != 0 {
			t.Fatal("detectors must score separately")
		}
		return nil
	})
	update(t, s, func(tx *Tx) error {
		n, err := tx.PruneHits(t0.Add(-10*time.Minute), 100)
		if err != nil || n != 1 {
			t.Fatalf("pruned %d %v", n, err)
		}
		n, err = tx.PruneHits(t0.Add(-10*time.Minute), 1)
		if err != nil || n != 2 {
			t.Fatalf("cap pruned %d %v", n, err)
		}
		if err := tx.ClearHits(host); err != nil {
			return err
		}
		if sum, _, _ := tx.Score(host, "ssh-auth", time.Time{}); sum != 0 {
			t.Fatal("not cleared")
		}
		return nil
	})
}

func TestUpdateIsAtomic(t *testing.T) {
	s, _ := open(t)
	boom := errors.New("boom")
	err := s.Update(bg, func(tx *Tx) error {
		tx.PutCursor(Cursor{Source: "journal:ssh", Cursor: "c2"})
		tx.AddHit(Hit{Prefix: host, Detector: "d", Key: "k", Time: t0, Weight: 1})
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	update(t, s, func(tx *Tx) error {
		if _, ok, _ := tx.Cursor("journal:ssh"); ok {
			t.Fatal("cursor persisted despite rollback")
		}
		if sum, _, _ := tx.Score(host, "d", time.Time{}); sum != 0 {
			t.Fatal("hit persisted despite rollback")
		}
		return nil
	})
}

func TestCursorAllowOffenseCountersMeta(t *testing.T) {
	s, _ := open(t)
	want := Cursor{Source: "file:/var/log/x", Dev: 1<<63 + 5, Inode: 42, Offset: 1000, Head: "abc", HeadLen: 64, UpdatedAt: t0}
	update(t, s, func(tx *Tx) error {
		if err := tx.PutCursor(want); err != nil {
			return err
		}
		if err := tx.PutAllow(Allow{Prefix: host, Note: "laptop", CreatedAt: t0}); err != nil {
			return err
		}
		if err := tx.PutAllow(Allow{Prefix: host, Note: "laptop2", CreatedAt: t0}); err != nil {
			return err
		}
		if err := tx.PutOffense(host, Offense{Count: 2, LastEnd: t0}); err != nil {
			return err
		}
		if err := tx.Incr("events", 3); err != nil {
			return err
		}
		return tx.Incr("events", 2)
	})
	update(t, s, func(tx *Tx) error {
		got, ok, err := tx.Cursor(want.Source)
		if err != nil || !ok || got != want {
			t.Fatalf("cursor %+v %v %v", got, ok, err)
		}
		allows, _ := tx.Allows()
		if len(allows) != 1 || allows[0].Note != "laptop2" || allows[0].Prefix != host {
			t.Fatalf("allows %+v", allows)
		}
		if removed, _ := tx.DeleteAllow(host); !removed {
			t.Fatal("not removed")
		}
		if removed, _ := tx.DeleteAllow(host); removed {
			t.Fatal("removed twice")
		}
		o, ok, _ := tx.Offense(host)
		if !ok || o.Count != 2 || !o.LastEnd.Equal(t0) {
			t.Fatalf("offense %+v", o)
		}
		if err := tx.DeleteOffense(host); err != nil {
			return err
		}
		if _, ok, _ := tx.Offense(host); ok {
			t.Fatal("offense kept")
		}
		c, _ := tx.Counters()
		if c["events"] != 5 {
			t.Fatalf("counters %v", c)
		}
		if err := tx.SetMeta("enforcement", "enabled"); err != nil {
			return err
		}
		v, ok, _ := tx.Meta("enforcement")
		if !ok || v != "enabled" {
			t.Fatal("meta")
		}
		return nil
	})
}

func TestPruneHistoryKeepsActiveBans(t *testing.T) {
	s, _ := open(t)
	update(t, s, func(tx *Tx) error {
		for i := 0; i < 5; i++ {
			id, err := tx.InsertBan(Ban{Prefix: host, Origin: OriginAuto, CreatedAt: t0})
			if err != nil {
				return err
			}
			if err := tx.EndBan(id, EndExpired, t0.Add(time.Duration(i)*time.Hour)); err != nil {
				return err
			}
		}
		_, err := tx.InsertBan(Ban{Prefix: host, Origin: OriginAuto, CreatedAt: t0})
		return err
	})
	update(t, s, func(tx *Tx) error {
		if err := tx.PruneHistory(t0.Add(90*time.Minute), 2); err != nil {
			return err
		}
		h, _ := tx.History(100)
		a, _ := tx.ActiveBans()
		if len(h) != 2 || len(a) != 1 {
			t.Fatalf("history %d active %d", len(h), len(a))
		}
		return nil
	})
}
