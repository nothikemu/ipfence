# Documentation

## Start here: understand it

Plain English, no background needed. Read in order.

| | Page | You will learn |
|---|---|---|
| 1 | [What ipfence does](guide/01-what-it-does.md) | the problem, the idea, what it will and will not do |
| 2 | [Concepts](guide/02-concepts.md) | addresses, ports, firewalls, logs and the rest, from zero |
| 3 | [The story of an attack](guide/03-story-of-an-attack.md) | a real attack, moment by moment, with real output |
| | [Glossary](guide/08-glossary.md) | one-line definitions |

## Use it

| Page | For |
|---|---|
| [Getting started](guide/04-getting-started.md) | a careful first installation |
| [Reading the status report](guide/05-reading-status.md) | every line of `status` explained |
| [Everyday tasks](guide/06-everyday-tasks.md) | ban, allow, recover, configure, upgrade, uninstall |
| [FAQ](guide/07-faq.md) | "will it lock me out?" and more |
| [Troubleshooting](troubleshooting.md) | symptoms and fixes |
| [Installation and removal](installation.md) | files, service sandbox |
| [Nginx, Caddy and proxies](web-servers.md) | formats, probes, CDNs |
| [SSH and journald](ssh-journal.md) | which messages count |
| [Firewall and Docker](firewall-and-docker.md) | packet path, tested matrix |
| [IPv6 and lockout](ipv6-and-lockout.md) | address policy |
| [Privacy and threat model](privacy-and-threat-model.md) | what is stored, what is defended |

## Look something up

| Page | Contains |
|---|---|
| [Commands](reference/commands.md) | every command, option and exit code |
| [Settings](configuration.md) | every configuration key |
| [Status JSON](reference/status-json.md) | every field |
| [Counters](reference/counters.md) | every counter |
| [Messages and errors](reference/messages.md) | every message and what to do |
| [Files and limits](reference/files-and-limits.md) | paths, processes, timings, limits |

## Understand and change the code

| | Page | Covers |
|---|---|---|
| 0 | [Code tour](internals/00-code-tour.md) | the map; start here |
| 1 | [Detection](internals/01-detection.md) | parsing and trust |
| 2 | [The engine](internals/02-engine.md) | every decision |
| 3 | [Readers](internals/03-readers.md) | following logs |
| 4 | [Storage](internals/04-storage.md) | the database |
| 5 | [Firewall](internals/05-firewall.md) | ownership and updates |
| 6 | [Discovery](internals/06-discovery.md) | what gets protected |
| 7 | [Daemon and commands](internals/07-daemon-and-cli.md) | processes and protocol |
| 8 | [Safety mechanisms](internals/08-safety.md) | protections in one place |
| 9 | [Testing](internals/09-testing.md) | what is proven |
| 10 | [Design decisions](internals/10-design-decisions.md) | why; bugs; rough edges |
| | [Architecture](architecture.md) | the one-page overview |
| | [Development and tests](development.md) | how to build and test |
| | [Release procedure](release.md) | before publishing |

## About the examples

Output shown in these pages was recorded from real runs on disposable test
machines. Addresses such as `203.0.113.x` are reserved for documentation;
`10.0.2.2` is the test machine's administrator.
