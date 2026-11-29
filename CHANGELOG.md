# Changelog

All notable changes to this project are recorded here.

## 0.1.0 (unreleased)

First working version. No release has been tagged and no binaries are published.

### Detection

- OpenSSH authentication failures from the systemd journal, with checks on who
  wrote each entry.
- Fixed list of exploit probes in Nginx and Caddy access logs (opt in).
- Trusted proxy handling: probes are reported, the proxy is never banned.

### Blocking

- A dedicated nftables table, `inet ipfence`, with deny-only rules, ownership
  verification, drift repair and atomic updates.
- Observe mode by default; `enable` and `disable`.
- Ban ladder of 15 minutes, 6 hours, 7 days; optional permanent bans.
- Optional IPv6 prefix escalation; optional forward-hook coverage for Docker.

### Operation

- `init`, `daemon`, `status`, `test`, `enable`, `disable`, `ban`, `unban`,
  `allow`, `version`.
- SQLite state; bans survive restarts and reboots.
- Hardened systemd unit with no ability to open IP sockets.
- Optional local hook.

### Known limitations

See [Design decisions](docs/internals/10-design-decisions.md#known-rough-edges).
