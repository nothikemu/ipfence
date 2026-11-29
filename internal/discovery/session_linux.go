package discovery

import (
	"bufio"
	"bytes"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// AncestorEnv returns the values of an environment variable in this process's
// parents, nearest first. sudo clears SSH_CONNECTION, but the shell that ran
// it still has it. Reading another user's environment needs root.
func AncestorEnv(key string) []string {
	var out []string
	pid := os.Getppid()
	for depth := 0; depth < 20 && pid > 1; depth++ {
		dir := "/proc/" + strconv.Itoa(pid)
		if f, err := os.Open(dir + "/environ"); err == nil {
			data, _ := io.ReadAll(io.LimitReader(f, 256<<10))
			f.Close()
			for _, entry := range bytes.Split(data, []byte{0}) {
				if v, ok := strings.CutPrefix(string(entry), key+"="); ok {
					out = append(out, v)
				}
			}
		}
		// The parent PID is the second field after the parenthesized name.
		stat := readSmall(dir + "/stat")
		fields := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
		if len(fields) < 2 {
			break
		}
		next, err := strconv.Atoi(fields[1])
		if err != nil {
			break
		}
		pid = next
	}
	return out
}

// EstablishedPeer reports whether a TCP connection from peer is open now.
func EstablishedPeer(peer netip.AddrPort) bool {
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(table)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(f, 16<<20))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 4 || fields[3] != "01" { // 01 is ESTABLISHED
				continue
			}
			if remote, ok := parseProcAddr(fields[2]); ok && remote == peer {
				f.Close()
				return true
			}
		}
		f.Close()
	}
	return false
}
