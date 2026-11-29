package file

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"ipfence/internal/store"
)

type fx struct {
	t    *testing.T
	path string
	tail *Tailer
}

func newFx(t *testing.T) *fx {
	p := filepath.Join(t.TempDir(), "access.log")
	f := &fx{t: t, path: p}
	f.tail = NewTailer(p, 64)
	t.Cleanup(func() { f.tail.Close() })
	return f
}

func (f *fx) append(path, s string) {
	f.t.Helper()
	h, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		f.t.Fatal(err)
	}
	defer h.Close()
	if _, err := h.WriteString(s); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fx) write(s string) { f.append(f.path, s) }

func (f *fx) poll() ([]string, Result) {
	f.t.Helper()
	var lines []string
	var all Result
	for {
		r, err := f.tail.Poll(1<<20, func(line, _ string) { lines = append(lines, line) })
		if err != nil {
			f.t.Fatal(err)
		}
		all.Dropped += r.Dropped
		all.Notices = append(all.Notices, r.Notices...)
		all.Missing = r.Missing
		if !r.More {
			return lines, all
		}
	}
}

func (f *fx) want(lines ...string) Result {
	f.t.Helper()
	got, r := f.poll()
	if !slices.Equal(got, lines) {
		f.t.Fatalf("lines %q want %q (%+v)", got, lines, r)
	}
	return r
}

func TestStartsAtEndAndFollows(t *testing.T) {
	f := newFx(t)
	f.write("old1\nold2\nhalf")
	f.want()
	f.write("-finished\nnew1\nnew2\npart")
	f.want("new1", "new2") // the line already in progress at attach is skipped
	f.write("ial\n")
	f.want("partial")
	f.want()
}

func TestFileCreatedLaterIsReadFromStart(t *testing.T) {
	f := newFx(t)
	if r := f.want(); !r.Missing {
		t.Fatal("missing not reported")
	}
	f.write("a\nb\n")
	f.want("a", "b")
}

func TestRotationByRename(t *testing.T) {
	f := newFx(t)
	f.write("seed\n")
	f.want()
	f.write("a\n")
	f.want("a")
	if err := os.Rename(f.path, f.path+".1"); err != nil {
		t.Fatal(err)
	}
	f.append(f.path+".1", "b\n") // writer has not reopened yet
	f.want("b")
	f.write("") // logrotate creates the new file
	f.append(f.path+".1", "c\n")
	f.want("c")
	f.append(f.path+".1", "d\n")
	f.write("e\nf\n") // writer reopened
	f.want("d", "e", "f")
	f.want()
}

func TestTruncation(t *testing.T) {
	f := newFx(t)
	f.write("seed-seed-seed\n")
	f.want()
	if err := os.Truncate(f.path, 0); err != nil {
		t.Fatal(err)
	}
	f.write("a\n")
	r := f.want("a")
	if !strings.Contains(strings.Join(r.Notices, " "), "truncated") {
		t.Fatalf("%v", r.Notices)
	}
	// copytruncate where the new content already passed the old offset
	if err := os.Truncate(f.path, 0); err != nil {
		t.Fatal(err)
	}
	f.write("completely different content here\nsecond\n")
	f.want("completely different content here", "second")
}

func TestOversizedLines(t *testing.T) {
	f := newFx(t)
	f.want()
	f.write(strings.Repeat("x", 500) + "\nok\n" + strings.Repeat("y", 300))
	r := f.want("ok")
	if r.Dropped != 2 {
		t.Fatalf("dropped %d", r.Dropped)
	}
	f.write(strings.Repeat("y", 300) + "\nafter\n")
	r = f.want("after")
	if r.Dropped != 0 {
		t.Fatalf("the same long line counted twice: %d", r.Dropped)
	}
}

func TestBudgetBoundsOnePoll(t *testing.T) {
	f := newFx(t)
	f.want()
	f.write(strings.Repeat("abcdefghi\n", 1000))
	n := 0
	r, err := f.tail.Poll(100, func(string, string) { n++ })
	if err != nil || !r.More || n == 0 || n > 20 {
		t.Fatalf("n=%d %+v %v", n, r, err)
	}
	rest, _ := f.poll()
	if n+len(rest) != 1000 {
		t.Fatalf("total %d", n+len(rest))
	}
}

func resume(f *fx, c store.Cursor) {
	f.tail.Close()
	f.tail = NewTailer(f.path, 64)
	f.tail.Restore(c)
}

func TestResumeAfterRestart(t *testing.T) {
	f := newFx(t)
	f.want()
	f.write("a\nb\n")
	f.want("a", "b")
	c := f.tail.Cursor()
	if c.Offset != 4 || c.Inode == 0 {
		t.Fatalf("%+v", c)
	}
	f.write("c\n")
	resume(f, c)
	f.want("c")

	// rotated while stopped
	c = f.tail.Cursor()
	os.Rename(f.path, f.path+".1")
	f.write("n1\nn2\nn3\nn4\n")
	resume(f, c)
	f.want("n1", "n2", "n3", "n4")

	// rewritten in place while stopped, longer than before
	c = f.tail.Cursor()
	os.Truncate(f.path, 0)
	f.write("zz1\nzz2\nzz3\nzz4\nzz5\nzz6\n")
	resume(f, c)
	f.want("zz1", "zz2", "zz3", "zz4", "zz5", "zz6")

	// nothing new
	resume(f, f.tail.Cursor())
	f.want()
}

func TestEventKeysIdentifyTheRecord(t *testing.T) {
	f := newFx(t)
	f.want()
	f.write("same\nsame\n")
	var keys []string
	if _, err := f.tail.Poll(1<<20, func(_, key string) { keys = append(keys, key) }); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || keys[0] == keys[1] {
		t.Fatalf("keys %v", keys)
	}
	// Reading the same record again yields the same key, so it is counted once.
	var again []string
	c := f.tail.Cursor()
	c.Offset, c.Head, c.HeadLen = 0, "", 0
	resume(f, c)
	if _, err := f.tail.Poll(1<<20, func(_, key string) { again = append(again, key) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(keys, again) {
		t.Fatalf("keys changed: %v %v", keys, again)
	}
}

func TestRefusesSymlinkAndSpecialFiles(t *testing.T) {
	f := newFx(t)
	target := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(target, []byte("x\n"), 0o600)
	if err := os.Symlink(target, f.path); err != nil {
		t.Fatal(err)
	}
	if _, err := f.tail.Poll(100, func(string, string) {}); err == nil {
		t.Fatal("symlink followed")
	}
	os.Remove(f.path)
	if err := syscall.Mkfifo(f.path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.tail.Poll(100, func(string, string) {}); err == nil {
		t.Fatal("fifo opened")
	}
}
