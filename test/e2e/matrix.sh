#!/bin/bash
# Compatibility matrix: ipfence next to a real Docker engine, ufw and firewalld.
#
# THIS REWRITES THE MACHINE IT RUNS ON, including "nft flush ruleset" and
# switching the iptables variant. Disposable virtual machines only; it refuses to
# start unless /etc/ipfence-disposable-test-machine exists.
#
#   sudo ./matrix.sh docker   <binary> <unit>   # tests whichever engine and backend is configured
#   sudo ./matrix.sh ufw      <binary> <unit>
#   sudo ./matrix.sh firewalld <binary> <unit>
#
# docker needs a running engine and a static busybox (package busybox-static).
set -u
. "$(dirname "$0")/lib.sh"

# Everything except our own table, with counters and handles blanked.
others() {
	nft list ruleset | awk '/^table inet ipfence /{skip=1} !skip{print} skip && /^}/{skip=0}' |
		sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/g'
}

docker_matrix() {
	local server
	server=$(docker version --format '{{.Server.Version}}') || { fail "docker engine is not running"; return; }
	step "Docker $server, $(iptables --version 2>/dev/null), daemon.json: $(cat /etc/docker/daemon.json 2>/dev/null || echo none)"
	fresh "$1" "$2"
	network
	local img=/var/tmp/ipf-img
	rm -rf $img && mkdir -p $img/bin $img/www && cp /usr/bin/busybox $img/bin/busybox && echo ok >$img/www/index.html
	docker rm -f ipf-web >/dev/null 2>&1
	tar -C $img -c . | docker import - ipf-busybox >/dev/null
	check "container publishing a port starts" docker run -d --name ipf-web -p 8088:80 ipf-busybox /bin/busybox httpd -f -p 80 -h /www
	eventually "published port reachable" 20 get 203.0.113.60 / 8088
	check "published port reachable from the future offender" get 203.0.113.50 / 8088

	step "docker.mode = off"
	ipfence init >/dev/null 2>&1
	start
	ipfence enable >/dev/null
	sleep 1
	local before
	before=$(others)
	ipfence ban 203.0.113.50 --for 1h >/dev/null
	ipfence ban 2001:db8:200::50 --for 1h >/dev/null
	refute "host input is blocked" reach 203.0.113.50
	check "published port is NOT covered in off mode (documented limit)" get 203.0.113.50 / 8088
	check "status says container traffic is not enforced" q "any('NOT enforced' in n for n in s['notes'])"
	check "Docker engine is detected" q "s['docker']['version']=='$server'"
	check "ssh stays protected next to Docker" q "any(d['service']=='ssh' and d['state']=='active' for d in s['detectors'])"

	step "docker.mode = forward"
	printf '\n[docker]\nmode = "forward"\n' >>/etc/ipfence/config.toml
	restart
	eventually "forward chain installed" 20 kernel_has "hook forward"
	refute "published port blocked for the banned source" get 203.0.113.50 / 8088
	check "published port open to others" get 203.0.113.60 / 8088
	refute "banned IPv6 source blocked on the published port" ip netns exec attacker curl -g -s -m 4 -o /dev/null --interface 2001:db8:200::50 "http://[$H6]:8088/"
	check "other IPv6 source reaches the published port" ip netns exec attacker curl -g -s -m 4 -o /dev/null --interface 2001:db8:200::60 "http://[$H6]:8088/"
	check "container outbound to others works" docker exec ipf-web /bin/busybox ping -c1 -W2 203.0.113.60
	refute "container gets no reply from a banned address" docker exec ipf-web /bin/busybox ping -c1 -W2 203.0.113.50
	check "forward counters move" q "any(c['chain']=='forward' and c['packets']>0 for c in s['firewall']['kernel_counters'])"
	check "no other table was changed by ipfence" test "$(others)" = "$before"

	step "Docker restart"
	check "restart docker" systemctl restart docker
	docker start ipf-web >/dev/null 2>&1
	eventually "published port back" 30 get 203.0.113.60 / 8088
	check "ipfence table survives a Docker restart" kernel_has "hook forward"
	refute "ban still effective on the published port" get 203.0.113.50 / 8088

	step "disable"
	check "disable --yes" ipfence disable --yes
	check "published port reachable again" get 203.0.113.50 / 8088
	docker rm -f ipf-web >/dev/null 2>&1
	systemctl disable --now ipfence >/dev/null 2>&1
}

# manager_matrix <name> <reload command...>
manager_matrix() {
	local name=$1
	shift
	sleep 2
	local before
	before=$(others)
	ipfence init >/dev/null 2>&1
	start
	check "enable next to $name" ipfence enable
	check "ban" ipfence ban 203.0.113.50 --for 1h
	refute "banned source blocked with $name active" reach 203.0.113.50
	check "other source still allowed by $name" reach 203.0.113.60
	check "status notes $name" q "any('$name' in n for n in s['notes'])"
	check "ipfence changed no other rules" test "$(others)" = "$before"
	check "$name reload" "$@"
	check "ipfence table survives the reload" kernel_has 203.0.113.50
	refute "ban effective after reload" reach 203.0.113.50
	check "disable --yes" ipfence disable --yes
	check "$name rules intact after disable" test "$(others)" = "$before"
	check "source reachable again" reach 203.0.113.50
	systemctl disable --now ipfence >/dev/null 2>&1
}

case ${1:-} in
docker) docker_matrix "$2" "$3" ;;
ufw)
	step "$(ufw version | head -1)"
	fresh "$2" "$3"
	network
	nft flush ruleset
	ufw allow 22/tcp >/dev/null
	check "ufw enabled" ufw --force enable
	manager_matrix ufw ufw reload
	check "ufw restart keeps working" systemctl restart ufw
	ufw --force disable >/dev/null
	;;
firewalld)
	step "firewalld $(firewall-cmd --version 2>/dev/null)"
	fresh "$2" "$3"
	network
	nft flush ruleset
	check "firewalld starts" systemctl restart firewalld
	manager_matrix firewalld sh -c 'firewall-cmd --reload && systemctl restart firewalld && sleep 3'
	systemctl stop firewalld
	;;
*)
	echo "usage: $0 docker|ufw|firewalld <binary> <unit>" >&2
	exit 2
	;;
esac
summary
