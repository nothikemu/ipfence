#!/bin/bash
# End-to-end test of the real binary under systemd, with real sshd, Nginx and
# Caddy, attacked from a network namespace.
#
# THIS REWRITES THE MACHINE IT RUNS ON: it installs a service, edits sshd, web
# server and ipfence configuration, and changes and flushes nftables. Run it only
# inside a disposable virtual machine. It refuses to start unless the file
# /etc/ipfence-disposable-test-machine exists.
#
#   sudo ./e2e.sh main <binary> <unit-file>
#   (reboot the machine)
#   sudo ./e2e.sh after-reboot
#
# Needs lib.sh beside it, systemd, openssh-server, nftables, iproute2, curl, python3, nginx,
# caddy, logrotate, strace.
set -u

. "$(dirname "$0")/lib.sh"

# attack <source> <user> <count>
attack() {
	local dst=$H4
	case $1 in *:*) dst=$H6 ;; 10.*) dst=10.200.0.1 ;; esac
	for _ in $(seq "$3"); do
		ip netns exec attacker env SSH_ASKPASS=/usr/local/bin/badpass SSH_ASKPASS_REQUIRE=force \
			setsid timeout 15 ssh -b "$1" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
			-o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
			-o ConnectTimeout=3 -l "$2" "$dst" true </dev/null >/dev/null 2>&1
	done
}
probe() { for p in /.env /.git/config /.aws/credentials; do get "$1" "$p" "${2:-80}"; done; }

banned() { q "any(b['address']=='$1' and not b['observed_only'] and b['enforced'] for b in s['active_bans'])"; }
observed() { q "any(b['address']=='$1' and b['observed_only'] for b in s['active_bans'])"; }
no_record() { q "not any(b['address']=='$1' for b in s['active_bans'])"; }
offense() { q "any(b['address']=='$1' and b['offense']==$2 for b in s['active_bans'])"; }
detector() { q "any(d['service']=='$1' and d['state'] in ($2) for d in s['detectors'])"; }
counter() { q "s['local_counters'].get('$1',0) >= $2"; }
operator_table() { nft list table inet operator | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'; }
operator_intact() { [ "$(operator_table)" = "$OPERATOR" ]; }

main() {
	local bin=$1 unit=$2

	step "prepare the disposable machine"
	systemctl disable --now ipfence >/dev/null 2>&1
	nft delete table inet ipfence 2>/dev/null
	rm -rf /var/lib/ipfence /etc/ipfence /run/ipfence
	network
	printf '#!/bin/sh\necho wrong-password\n' >/usr/local/bin/badpass
	chmod 755 /usr/local/bin/badpass
	printf 'PasswordAuthentication yes\nMaxStartups 100:30:200\n' >/etc/ssh/sshd_config.d/00-ipfence-test.conf
	# Newer sshd throttles failing sources itself, which would hide ipfence's work.
	if sshd -t -o PerSourcePenalties=no 2>/dev/null; then
		echo 'PerSourcePenalties no' >>/etc/ssh/sshd_config.d/00-ipfence-test.conf
	fi
	check "sshd restarts with the test settings" systemctl restart sshd
	nft delete table inet operator 2>/dev/null
	nft add table inet operator
	nft add chain inet operator input '{ type filter hook input priority 0; policy accept; }'
	nft add rule inet operator input tcp dport 9 counter drop
	nft add set inet operator keep '{ type ipv4_addr; }'
	nft add element inet operator keep '{ 192.0.2.1 }'
	OPERATOR=$(operator_table)
	echo "$OPERATOR" >/var/tmp/operator.nft
	check "attacker namespace reaches the host" reach 203.0.113.50
	check "attacker namespace reaches the host over IPv6" reach 2001:db8:200::50

	step "install"
	install -m 0755 "$bin" /usr/local/bin/ipfence
	install -m 0644 "$unit" /etc/systemd/system/ipfence.service
	check "unit file passes systemd-analyze verify" sh -c '! systemd-analyze verify /etc/systemd/system/ipfence.service 2>&1 | grep -i ipfence'
	systemctl daemon-reload

	step "init (run through sudo from an SSH session)"
	ipfence init >/tmp/init.txt 2>&1
	check "init succeeds" grep -q "WILL ACTIVATE" /tmp/init.txt
	cat /tmp/init.txt
	check "init allowlists the live SSH client, found through parent processes" grep -q "Allowlisting 10.0.2.2" /tmp/init.txt
	check "init writes a short config" sh -c 'test "$(wc -l </etc/ipfence/config.toml)" -le 8 && grep -q 10.0.2.2 /etc/ipfence/config.toml'
	check "init changes no firewall state" no_table
	check "init creates no database" test ! -e /var/lib/ipfence/ipfence.db
	cp /etc/ipfence/config.toml /tmp/config.first
	ipfence init >/dev/null 2>&1
	check "a second init leaves the config untouched" cmp /tmp/config.first /etc/ipfence/config.toml

	step "start the service in observe mode"
	check "systemctl start (Type=notify)" systemctl enable --now ipfence
	eventually "ssh detector is active" 15 detector ssh "'active'"
	ipfence status
	check "state files are private" sh -c '[ "$(stat -c %a /var/lib/ipfence)" = 700 ] && [ "$(stat -c %a /var/lib/ipfence/ipfence.db)" = 600 ] && [ "$(stat -c %a /run/ipfence/control.sock)" = 600 ]'
	refute "an unprivileged user cannot control the daemon" sudo -u nobody ipfence unban 203.0.113.50
	attack 203.0.113.50 tester 5
	eventually "five failures are recorded as an observed decision" 10 observed 203.0.113.50
	check "observe mode creates no table" no_table
	check "observe mode blocks nothing" reach 203.0.113.50
	attack 10.200.0.2 tester 6
	eventually "private source is counted as exempt" 10 counter ignored.private_address 5
	check "private source is not recorded" no_record 10.200.0.2

	step "enable enforcement"
	check "enable" ipfence enable
	check "table exists with the ownership marker" kernel_has "chain owner_v1_"
	check "operator table untouched" operator_intact
	check "observed decision did not become a ban" reach 203.0.113.50
	sleep 1
	attack 203.0.113.50 tester 4
	sleep 2
	check "four failures do not ban" reach 203.0.113.50
	attack 203.0.113.50 tester 1
	eventually "fifth failure bans" 10 banned 203.0.113.50
	check "first offense" offense 203.0.113.50 1
	refute "banned source cannot ping" reach 203.0.113.50
	refute "banned source cannot open TCP" ip netns exec attacker curl --interface 203.0.113.50 -s -m 3 -o /dev/null http://$H4/
	check "another source still reaches the host" reach 203.0.113.60
	check "loopback unaffected" ping -n -c1 -W1 127.0.0.1
	check "kernel counters are reported" q "any(c['set']=='ban4' and c['packets']>0 for c in s['firewall']['kernel_counters'])"

	attack 2001:db8:200::50 nosuchuser 3
	eventually "IPv6 source banned as a single address" 10 banned 2001:db8:200::50
	refute "banned IPv6 source blocked" reach 2001:db8:200::50
	check "neighbouring IPv6 address unaffected" reach 2001:db8:200::60

	step "log forgery attempts"
	attack 203.0.113.70 'x from 203.0.113.60 port 22 ssh2' 3
	eventually "injected user name bans the real source" 10 banned 203.0.113.70
	check "and not the address inside the user name" no_record 203.0.113.60
	for _ in $(seq 8); do
		sudo -u tester logger -t sshd "Failed password for root from 203.0.113.61 port 1 ssh2"
		logger -t sshd-session "Failed password for root from 203.0.113.61 port 1 ssh2"
	done
	cp "$(command -v logger)" /var/tmp/sshd && chmod 755 /var/tmp/sshd
	for _ in $(seq 8); do sudo -u tester /var/tmp/sshd "Failed password for root from 203.0.113.62 port 1 ssh2"; done
	eventually "a process named sshd run by a user is counted as untrusted" 10 counter journal.untrusted 8
	check "logger forgery ignored" no_record 203.0.113.61
	check "renamed-binary forgery ignored" no_record 203.0.113.62
	rm -f /var/tmp/sshd

	step "restart and stop preserve protection"
	restart
	refute "blocked immediately after restart" reach 203.0.113.50
	eventually "ban still listed and enforced after restart" 15 banned 203.0.113.50
	sleep 2
	check "restart did not replay into a new offense" offense 203.0.113.50 1
	check "stop" systemctl stop ipfence
	refute "blocked while the daemon is stopped" reach 203.0.113.50
	check "table remains while stopped" kernel_has 203.0.113.50
	ipfence status >/tmp/offline.txt 2>&1
	check "status works without the daemon" grep -q "not running" /tmp/offline.txt
	check "recovery: unban without the daemon" ipfence unban 203.0.113.50
	check "unbanned source reaches the host" reach 203.0.113.50
	check "manual ban without the daemon" ipfence ban 203.0.113.99 --for 1h
	refute "manual ban is effective" reach 203.0.113.99
	attack 203.0.113.82 tester 5 # while stopped: read from the journal cursor later
	start
	eventually "failures logged while stopped are processed on start" 15 banned 203.0.113.82

	step "the kernel state is repaired"
	nft delete table inet ipfence
	eventually "deleted table recreated within the maintenance interval" 25 kernel_has 203.0.113.99
	nft flush ruleset
	nft -f /var/tmp/operator.nft
	eventually "rules restored after flush ruleset" 25 kernel_has 203.0.113.99
	refute "ban effective again" reach 203.0.113.99

	step "modified table is left alone"
	nft add rule inet ipfence input iifname veth-nothing accept
	refute "ban reported as failing while the table is not ours" ipfence ban 203.0.113.62 --for 10m
	check "status says foreign" q "s['firewall']['state']=='foreign' and s['degraded']"
	check "the foreign rule was not removed" kernel_has veth-nothing
	nft delete rule inet ipfence input handle "$(nft -a list chain inet ipfence input | awk '/veth-nothing/{print $NF}')"
	eventually "enforcement resumes once the table is ours again" 25 kernel_has 203.0.113.62
	ipfence unban 203.0.113.62 >/dev/null

	step "expiry"
	ipfence ban 203.0.113.61 --for 6s >/dev/null
	refute "short ban blocks" reach 203.0.113.61
	systemctl stop ipfence
	sleep 8
	check "the kernel expires it with no daemon" reach 203.0.113.61
	start
	eventually "history records the expiry" 25 q "any(b['address']=='203.0.113.61' and b['end_reason']=='expired' for b in s['recent_history'])"

	step "allowlist"
	check "allow removes the ban" ipfence allow 203.0.113.70 --note e2e
	check "allowed source reaches the host" reach 203.0.113.70
	attack 203.0.113.70 tester 6
	sleep 2
	check "allowlisted source is not banned again" no_record 203.0.113.70
	ipfence ban 203.0.113.64/29 --for 1h >/dev/null
	ipfence allow 203.0.113.70 >/dev/null
	check "allowlist wins inside a network ban" reach 203.0.113.70
	ipfence unban 203.0.113.64/29 >/dev/null

	step "nginx"
	: >/var/log/nginx/access.log
	systemctl restart nginx
	get 203.0.113.60 /
	cp /etc/ipfence/config.toml /tmp/config.base
	cat >>/etc/ipfence/config.toml <<-'EOF'

		[nginx]
		enabled = true
		clients = "direct"
	EOF
	# RHEL-family and nginx.org packages log with their "main" format.
	if grep -qE '^[[:space:]]*access_log[^;]* main;' /etc/nginx/nginx.conf; then
		restart
		eventually "a format mismatch is reported with the fix" 15 q "any(d['service']=='nginx' and d['state']=='disabled' and 'format = \"main\"' in d['parser']['detail'] for d in s['detectors'])"
		echo 'format = "main"' >>/etc/ipfence/config.toml
	fi
	restart
	eventually "nginx detector active on a verified log" 20 detector nginx "'active','unverified'"
	for p in / /favicon.ico /robots.txt /missing /wp-login.php /admin /index.html /.well-known/security.txt; do get 203.0.113.60 "$p"; done
	probe 203.0.113.80
	eventually "three probes ban the source" 10 banned 203.0.113.80
	refute "probing source blocked" reach 203.0.113.80
	check "ordinary visitor not banned" no_record 203.0.113.60
	check "logrotate rotates the log" logrotate -f /etc/logrotate.d/nginx
	sleep 2
	get 203.0.113.60 /
	probe 203.0.113.81
	eventually "detection continues after rotation" 15 banned 203.0.113.81
	check "rotation did not re-ban or escalate" offense 203.0.113.80 1

	step "nginx behind realip is refused"
	echo 'set_real_ip_from 203.0.113.60; real_ip_header X-Forwarded-For;' >/etc/nginx/conf.d/zz-realip.conf
	systemctl reload nginx
	restart
	check "detector disabled with an explanation" q "any(d['service']=='nginx' and d['state']=='disabled' and 'realip' in d['packet_path']['detail'] for d in s['detectors'])"
	rm /etc/nginx/conf.d/zz-realip.conf
	systemctl reload nginx

	step "caddy access log file"
	install -d -o caddy -g caddy -m 0755 /var/log/caddy
	cat >/etc/caddy/Caddyfile <<-'EOF'
		{
			auto_https off
		}
		:8080 {
			log {
				output file /var/log/caddy/access.log
				format json
			}
			respond /ok "ok" 200
			respond 404
		}
	EOF
	check "caddy starts" systemctl restart caddy
	get 203.0.113.60 /ok 8080
	cp /tmp/config.base /etc/ipfence/config.toml
	cat >>/etc/ipfence/config.toml <<-'EOF'

		[caddy]
		enabled = true
		clients = "direct"
		access_logs = ["/var/log/caddy/access.log"]
	EOF
	restart
	eventually "caddy detector active" 20 detector caddy "'active','unverified'"
	probe 203.0.113.90 8080
	eventually "caddy probes ban the source" 10 banned 203.0.113.90
	refute "probing source blocked" reach 203.0.113.90

	step "caddy through the journal, behind a trusted proxy"
	sed -i 's|output file /var/log/caddy/access.log|output stderr|' /etc/caddy/Caddyfile
	systemctl restart caddy
	cp /tmp/config.base /etc/ipfence/config.toml
	cat >>/etc/ipfence/config.toml <<-'EOF'

		[proxy]
		trusted = ["203.0.113.60"]

		[caddy]
		enabled = true
		clients = "proxied"
		journal_unit = "caddy.service"
	EOF
	restart
	eventually "caddy journal detector active" 20 detector caddy "'active','unverified'"
	for p in /.env /.git/config /.aws/credentials; do get 203.0.113.60 "$p" 8080 -H 'X-Forwarded-For: 198.51.100.99'; done
	eventually "probes through the proxy are counted as not enforceable" 10 counter ignored.behind_proxy 3
	check "the proxy is not banned" reach 203.0.113.60
	check "the forwarded address is not banned" no_record 198.51.100.99
	for p in /.env /.git/config /.aws/credentials; do get 203.0.113.91 "$p" 8080 -H 'X-Forwarded-For: 203.0.113.60'; done
	eventually "a direct client with a forged header is banned by its own address" 10 banned 203.0.113.91
	cp /tmp/config.base /etc/ipfence/config.toml
	restart

	step "no network connections"
	local pid
	pid=$(systemctl show -p MainPID --value ipfence)
	timeout 25 strace -f -qq -e trace=socket,connect,sendto -o /tmp/strace.txt -p "$pid" &
	local tracer=$!
	sleep 1
	ipfence status >/dev/null
	attack 203.0.113.62 tester 5
	sleep 20
	wait $tracer 2>/dev/null
	check "the trace captured activity" grep -qE 'socket\(AF_(UNIX|NETLINK)' /tmp/strace.txt
	refute "no IPv4 or IPv6 socket was created or connected" grep -E 'AF_INET' /tmp/strace.txt
	refute "daemon holds no IP socket" sh -c "ss -tuaxpn | grep -E '^(tcp|udp)' | grep -q ipfence"

	step "vacuumed journal cursor"
	systemctl stop ipfence
	journalctl --rotate >/dev/null 2>&1
	sleep 2
	journalctl --vacuum-time=1s >/dev/null 2>&1
	attack 10.200.0.2 tester 1
	start
	eventually "the gap is reported" 20 q "s['local_counters'].get('journal.cursor_lost',0) >= 1"

	step "disable and foreign tables"
	refute "disable without --yes is refused" ipfence disable
	check "disable --yes" ipfence disable --yes
	check "table removed" no_table
	check "operator table untouched" operator_intact
	sleep 17
	check "the daemon does not recreate it" no_table
	nft add table inet ipfence
	nft add chain inet ipfence theirs
	ipfence enable >/tmp/foreign.txt 2>&1
	check "enable over a foreign table exits 5" sh -c 'ipfence enable >/dev/null 2>&1; [ $? = 5 ]'
	check "foreign table untouched" sh -c 'nft list table inet ipfence | grep -q "chain theirs"'
	nft delete table inet ipfence

	step "resource use"
	ps -o rss=,vsz=,comm= -p "$(systemctl show -p MainPID --value ipfence)"
	systemd-analyze security ipfence.service 2>/dev/null | tail -2

	step "prepare for reboot"
	check "enable again" ipfence enable
	check "long ban" ipfence ban 203.0.113.50 --for 2h
	journalctl -u ipfence --no-pager -p warning | tail -20
}

after_reboot() {
	OPERATOR=
	step "after reboot"
	eventually "service started at boot" 60 systemctl is-active --quiet ipfence
	eventually "ban restored into the kernel" 30 kernel_has 203.0.113.50
	check "ban listed and enforced" banned 203.0.113.50
	network
	refute "restored ban blocks" reach 203.0.113.50
	check "other sources unaffected" reach 203.0.113.60
	check "uninstall: disable removes the table" ipfence disable --yes
	check "table gone" no_table
	check "uninstall: service stops" systemctl disable --now ipfence
}

case ${1:-} in
main) main "$2" "$3" ;;
after-reboot) after_reboot ;;
*) echo "usage: $0 main <binary> <unit> | after-reboot" >&2; exit 2 ;;
esac
summary
