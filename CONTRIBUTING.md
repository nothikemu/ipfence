# Contributing

Notes for anyone changing ipfence, including future you.

## First

1. Read [What ipfence does](docs/guide/01-what-it-does.md), then the
   [code tour](docs/internals/00-code-tour.md).
2. Read the [design decisions](docs/internals/10-design-decisions.md) before
   changing behaviour.

## Promises that must not break

A change that breaks one of these changes what the project is.

| Promise | Meaning |
|---|---|
| Nothing leaves the machine | no telemetry, update checks, downloads or remote services at runtime |
| Only one firewall table | never flush or edit anything ipfence did not create |
| Never guess ownership | if the table cannot be proven ours, do not touch it |
| Client text never chooses a target | only the peer address a firewall would see |
| Observe by default | nothing is blocked without an explicit `enable` |
| Stopping keeps protection | no cleanup of rules on shutdown |
| Show gaps | never report something as protected or enforced when it is not |
| No false results | a skipped or unrun check is reported as such |

## Workflow

1. Write a test that fails for the behaviour you want.
2. Make it pass with the smallest change.
3. Run:

   ```sh
   gofmt -l .
   go vet ./...
   GOOS=linux go vet ./...
   go test ./...
   ```

4. For anything touching the firewall, readers, daemon or service, also run the
   kernel tests and the end-to-end script **on a disposable machine**:
   [Development and tests](docs/development.md).
5. Update the documentation in the same change.

## Never

- Run the integration or end-to-end tests on a machine you depend on.
- Edit a database migration that has been released.
- Commit logs, databases or configuration files containing real addresses or
  secrets. Use documentation addresses: `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`.
- Add a publishing or deployment workflow without the owner's approval.

## Documentation style

Write for someone who has not seen the code. Show real output. State what was not
tested.
