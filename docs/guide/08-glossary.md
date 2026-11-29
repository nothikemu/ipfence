# Glossary

| Term | Meaning |
|---|---|
| access log | a web server's record of requests |
| allowlist | addresses that are never blocked |
| amd64, arm64 | the two processor families ipfence is built for |
| atomic | happening entirely or not at all |
| backpressure | slowing down input when processing cannot keep up |
| ban | an instruction to drop an address's packets, usually for a limited time |
| capability | one slice of root's power, such as `CAP_NET_ADMIN` |
| CDN | content delivery network; a large distributed proxy |
| chain | an ordered list of firewall rules attached to a hook |
| CIDR | the `address/length` way of writing a range |
| cursor | a bookmark in a log |
| daemon | a program that runs in the background |
| deny-only | rules that only ever drop, never accept |
| detector | the part of ipfence handling one service's failures |
| drift | our firewall table differing from what it should be |
| drop | discard a packet silently |
| enforcement | actually blocking, as opposed to observing |
| escalation | the optional policy that bans an IPv6 range after several addresses in it |
| event | one recognized failure, with address and time |
| false positive | blocking someone innocent |
| forward hook | where the kernel handles packets passing through to elsewhere |
| fuzzing | testing with huge amounts of random input |
| hit | a stored event counting toward a threshold |
| hook (firewall) | a point in packet processing where chains run |
| hook (ipfence) | your optional program run after a decision |
| host address | a single address, `/32` or `/128` |
| inet family | an nftables table covering IPv4 and IPv6 |
| input hook | where the kernel handles packets addressed to this machine |
| IPv4, IPv6 | the two kinds of internet address |
| journal, journald | systemd's central log and the program that keeps it |
| JSON | a structured text format programs read easily |
| kernel | the core of the operating system |
| link-local | an address valid only on the directly attached network |
| lockout | being blocked from your own server |
| loopback | the machine's address for itself |
| netfilter | the kernel's packet filtering machinery |
| netlink | how programs talk to the kernel about networking |
| nftables | the modern Linux firewall configuration system |
| observe mode | recording decisions without blocking |
| offense | one ban of an address; repeats last longer |
| packet | a small unit of network data |
| packet path | the route a packet takes through the kernel |
| peer | the machine directly at the other end of a connection |
| port | a number identifying a service on a machine |
| priority | ordering of chains on the same hook |
| private address | an address used inside local networks |
| probe | a request looking for a weakness |
| reconcile | make the firewall match the recorded state |
| reverse proxy | a server that receives requests on another's behalf |
| root | the administrator account |
| rotation | replacing a full log file with a new one |
| rule | "if a packet matches, do this" |
| sandbox | restrictions placed on a running program |
| set | a list inside the firewall that rules consult |
| socket | a communication endpoint |
| SQLite | a database in a single file |
| sshd | the SSH server program |
| status code | a web server's numeric answer, such as 404 |
| systemd, unit | the service manager, and one service's description file |
| table | the top-level container in nftables |
| threshold | how much evidence causes a ban |
| TOML | the settings file format |
| transaction | a group of changes applied together |
| trusted proxy | a proxy you listed, whose forwarded address may be reported |
| ufw, firewalld | common firewall front ends |
| Unix socket | communication that stays on one machine |
| window | the period over which events are counted |
