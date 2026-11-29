package safepath

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestEnsurePrivateDir(t *testing.T) {
	base := t.TempDir()
	d := filepath.Join(base, "a", "b")
	if err := EnsurePrivateDir(d); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(d)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode = %v", fi.Mode())
	}
	if err := EnsurePrivateDir(d); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(d); err == nil {
		t.Fatal("group/other readable state directory accepted")
	}
}

func TestEnsurePrivateDirRejectsSymlinkAndOpenParent(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(link); err == nil {
		t.Fatal("symlinked directory accepted")
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	os.Chmod(open, 0o777)
	if err := EnsurePrivateDir(filepath.Join(open, "state")); err == nil {
		t.Fatal("directory under a world-writable parent accepted")
	}
}

func TestCheckPrivateFile(t *testing.T) {
	base := t.TempDir()
	p := filepath.Join(base, "f")
	os.WriteFile(p, nil, 0o600)
	if err := CheckPrivateFile(p); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o644)
	if err := CheckPrivateFile(p); err == nil {
		t.Fatal("readable by others")
	}
	os.Chmod(p, 0o600)
	l := filepath.Join(base, "l")
	os.Symlink(p, l)
	if err := CheckPrivateFile(l); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestOpenTrusted(t *testing.T) {
	base := t.TempDir()
	p := filepath.Join(base, "c")
	os.WriteFile(p, []byte("x"), 0o644)
	f, err := OpenTrusted(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	os.Chmod(p, 0o666)
	if _, err := OpenTrusted(p); err == nil {
		t.Fatal("world-writable config accepted")
	}
	os.Chmod(p, 0o600)
	l := filepath.Join(base, "l")
	os.Symlink(p, l)
	if _, err := OpenTrusted(l); err == nil {
		t.Fatal("symlink accepted")
	}
	fifo := filepath.Join(base, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenTrusted(fifo); err == nil {
		t.Fatal("fifo accepted")
	}
	if _, err := OpenTrusted(filepath.Join(base, "none")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: %v", err)
	}
	if err := os.Chown(p, 12345, 12345); err == nil {
		if _, err := OpenTrusted(p); err == nil {
			t.Fatal("file owned by another user accepted")
		}
	}
}

func TestLockIsExclusive(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lock")
	release, err := Lock(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(p); !errors.Is(err, ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	release()
	release2, err := Lock(p)
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	release2()
}
