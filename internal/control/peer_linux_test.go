package control

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSocketIsPrivate(t *testing.T) {
	path := socketPath(t)
	defer serve(t, path, &ops{})()
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
}

// helperEnv makes the test binary act as a client of the given socket.
const helperEnv = "IPFENCE_TEST_CLIENT"

func TestMain(m *testing.M) {
	if path := os.Getenv(helperEnv); path != "" {
		c, err := net.Dial("unix", path)
		if err != nil {
			os.Stdout.WriteString("dial: " + err.Error())
			os.Exit(0)
		}
		c.Write([]byte(`{"op":"disable"}` + "\n"))
		buf := make([]byte, 4096)
		n, _ := c.Read(buf)
		os.Stdout.Write(buf[:n])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// Even if the socket permissions were loosened, another user is refused.
func TestOtherUsersAreRefused(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("skipped: switching user needs root")
	}
	path := socketPath(t)
	o := &ops{}
	defer serve(t, path, o)()
	os.Chmod(filepath.Dir(path), 0o755)
	os.Chmod(path, 0o666)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Run a world-readable copy as an unprivileged user.
	dir, _ := os.MkdirTemp("", "ipfx")
	defer os.RemoveAll(dir)
	os.Chmod(dir, 0o755)
	bin := filepath.Join(dir, "client")
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin)
	cmd.Env = []string{helperEnv + "=" + path}
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !strings.Contains(string(out), CodePermission) || len(o.calls) != 0 {
		t.Fatalf("reply %q calls %v", out, o.calls)
	}
}
