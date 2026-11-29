package discovery

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"ipfence/internal/config"
	"ipfence/internal/firewall/fwtest"
)

func TestParseUnits(t *testing.T) {
	out := "Id=ssh.service\nNames=ssh.service sshd.service\nLoadState=loaded\nActiveState=active\nUnitFileState=enabled\n\n" +
		"Id=caddy.service\nNames=caddy.service\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n\n" +
		"Id=nginx.service\nNames=nginx.service\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"
	got := parseUnits(out, []string{"sshd.service", "caddy.service", "nginx.service"})
	if got["sshd.service"] != (Unit{ID: "ssh.service", Active: true, Enabled: true}) ||
		got["nginx.service"] != (Unit{ID: "nginx.service"}) || len(got) != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestParseProcAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:0016":                         "127.0.0.1:22",
		"00000000000000000000000001000000:01BB": "[::1]:443",
		"B80D0120000000000000000001000000:0050": "[2001:db8::1]:80",
	} {
		got, ok := parseProcAddr(in)
		if !ok || got != netip.MustParseAddrPort(want) {
			t.Errorf("%s = %v %v, want %s", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "zz:0016", "0100007F", "0100007F:zzzz"} {
		if _, ok := parseProcAddr(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestQueryDockerOverUnixSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var methods []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/info":
			io.WriteString(w, `{"ServerVersion":"29.0.0","LoggingDriver":"journald","ContainersRunning":2,"FirewallBackend":{"Driver":"nftables"}}`)
		case "/containers/json":
			io.WriteString(w, `[{"Ports":[{"PublicPort":80},{"PublicPort":443}]},{"Ports":[{"PrivatePort":5432}]}]`)
		}
	})}
	go srv.Serve(l)
	defer srv.Close()
	d, err := queryDocker(context.Background(), sock)
	if err != nil {
		t.Fatal(err)
	}
	want := DockerInfo{Version: "29.0.0", LoggingDriver: "journald", FirewallBackend: "nftables", Running: 2, Published: 1}
	if *d != want {
		t.Fatalf("%+v", d)
	}
	for _, m := range methods {
		if m[:3] != "GET" {
			t.Errorf("non-read request %s", m)
		}
	}
}

// Runs against the machine executing the tests and only reads it.
func TestLocalSystemReads(t *testing.T) {
	cfg := config.Default()
	l := NewLocal(cfg, fwtest.New())
	procs, err := l.Processes()
	if err != nil || len(procs) == 0 {
		t.Fatalf("processes: %d %v", len(procs), err)
	}
	if _, err := l.Interfaces(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	interesting = append(interesting, readSmall("/proc/self/comm"))
	listeners, err := l.Listeners()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range listeners {
		if x.PID == os.Getpid() && x.Addr.String() == ln.Addr().String() {
			found = true
		}
	}
	if !found {
		t.Fatalf("own listener %s not found in %v", ln.Addr(), listeners)
	}
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte("0123456789"), 0o600)
	if b, err := l.ReadTail(p, 4); err != nil || string(b) != "6789" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := l.ReadFile(p, 4); err == nil {
		t.Fatal("oversize accepted")
	}
	if os.Getenv("IPFENCE_INTEGRATION") != "1" {
		return
	}
	if _, err := os.Stat("/usr/bin/systemctl"); err == nil {
		units, err := l.Units(context.Background(), []string{"ssh.service", "systemd-journald.service", "nope.service"})
		if err != nil || !units["systemd-journald.service"].Active {
			t.Fatalf("units %+v %v", units, err)
		}
		if _, err := l.Journal(context.Background(), []string{"_COMM=sshd-session"}, 5); err != nil {
			t.Fatal(err)
		}
		r := Run(context.Background(), cfg, l)
		s, _ := r.Service("ssh")
		t.Logf("ssh on this machine: %+v", s)
	}
}

func TestEstablishedPeer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	peer := netip.MustParseAddrPort(c.LocalAddr().String())
	if !EstablishedPeer(peer) {
		t.Fatalf("open connection from %s not found", peer)
	}
	c.Close()
	s.Close()
	if EstablishedPeer(netip.MustParseAddrPort("127.0.0.1:1")) {
		t.Fatal("matched a peer with no connection")
	}
}
