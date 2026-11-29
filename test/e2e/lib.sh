# Shared helpers for the end-to-end scripts. Source this file; do not run it.
#
# THE SCRIPTS THAT USE IT REWRITE THE MACHINE THEY RUN ON. They refuse to start
# unless /etc/ipfence-disposable-test-machine exists.

MARKER=/etc/ipfence-disposable-test-machine
[ -f "$MARKER" ] || { echo "refusing: $MARKER does not exist; this is not a disposable test machine" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 2; }
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

PASSED=0
FAILED=0
pass() { PASSED=$((PASSED + 1)); echo "PASS  $*"; }
fail() { FAILED=$((FAILED + 1)); echo "FAIL  $*"; }
step() { echo; echo "== $*"; }
# check "description" command...
check() { local d=$1; shift; if "$@" >/tmp/check.out 2>&1; then pass "$d"; else fail "$d"; sed 's/^/      /' /tmp/check.out | head -20; fi; }
refute() { local d=$1; shift; if "$@" >/tmp/check.out 2>&1; then fail "$d"; sed 's/^/      /' /tmp/check.out | head -20; else pass "$d"; fi; }
# eventually "description" seconds command...
eventually() {
	local d=$1 n=$(($2 * 4)); shift 2
	for _ in $(seq "$n"); do "$@" >/tmp/check.out 2>&1 && { pass "$d"; return 0; }; sleep 0.25; done
	fail "$d"; sed 's/^/      /' /tmp/check.out | head -20; return 1
}
summary() { echo; echo "passed: $PASSED  failed: $FAILED"; [ "$FAILED" = 0 ]; }

H4=203.0.113.1
H6=2001:db8:200::1

# network creates the "attacker" namespace connected to the host.
network() {
	ip netns del attacker 2>/dev/null
	ip link del veth-h 2>/dev/null
	ip netns add attacker
	ip link add veth-h type veth peer name veth-a
	ip link set veth-a netns attacker
	ip addr add $H4/24 dev veth-h
	ip addr add 10.200.0.1/24 dev veth-h
	ip -6 addr add $H6/64 dev veth-h nodad
	ip link set veth-h up
	ip netns exec attacker ip link set lo up
	ip netns exec attacker ip link set veth-a up
	for a in 50 60 61 62 70 80 81 82 90 91 99; do ip netns exec attacker ip addr add 203.0.113.$a/24 dev veth-a; done
	ip netns exec attacker ip addr add 10.200.0.2/24 dev veth-a
	for a in 50 60; do ip netns exec attacker ip -6 addr add 2001:db8:200::$a/64 dev veth-a nodad; done
	ip netns exec attacker ip route add default via $H4
	sleep 1
}

# reach <source> [destination]
reach() {
	local dst=${2:-$H4}
	case $1 in *:*) dst=${2:-$H6} ;; esac
	ip netns exec attacker ping -n -c1 -W1 -I "$1" "$dst" >/dev/null 2>&1
}
# get <source> <url path> [port] [extra curl args]
get() {
	local src=$1 path=$2 port=${3:-80}
	shift 2
	[ $# -gt 0 ] && shift
	ip netns exec attacker curl --interface "$src" -s -o /dev/null -m 4 "$@" "http://$H4:$port$path"
}

# q <python expression over the status object s>
q() { ipfence status --json | python3 -c "import json,sys; s=json.load(sys.stdin); sys.exit(0 if ($1) else 1)"; }
kernel_has() { nft list table inet ipfence 2>/dev/null | grep -qF "$1"; }
no_table() { ! nft list table inet ipfence >/dev/null 2>&1; }
# The tests start the service far more often than systemd's start limit allows.
start() { systemctl reset-failed ipfence 2>/dev/null; systemctl start ipfence; }
restart() { systemctl reset-failed ipfence 2>/dev/null; systemctl restart ipfence && sleep 1; }

# fresh installs the binary and unit with empty state and no config.
fresh() {
	systemctl disable --now ipfence >/dev/null 2>&1
	nft delete table inet ipfence 2>/dev/null
	rm -rf /var/lib/ipfence /etc/ipfence /run/ipfence
	install -m 0755 "$1" /usr/local/bin/ipfence
	install -m 0644 "$2" /etc/systemd/system/ipfence.service
	systemctl daemon-reload
}
