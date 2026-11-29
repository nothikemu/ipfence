# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private reporting: the repository's **Security** tab, then **Report a
vulnerability**. If that button is not available, contact the repository owner
privately through GitHub before sharing any detail.

Include the version (`ipfence version`), the distribution and kernel, what you did,
what happened, and what you expected. Remove real addresses and anything private
from logs.

This is a personal early-stage project: there is no response-time commitment and no
bug bounty.

## Supported versions

Only the latest code. Version 0.1 has not been independently audited.

## In scope

Examples of what is especially worth reporting:

- a way to make ipfence ban an address chosen by an attacker;
- a way to make it ignore real failures that it says it counts;
- anything that makes it change nftables objects it did not create;
- privilege escalation through its files, socket or hook;
- a crash or unbounded resource use triggered by log content;
- any network connection made by its built-in components.

## Known and accepted

The limits listed in [Privacy and threat model](docs/privacy-and-threat-model.md),
such as attackers using many addresses, are not vulnerabilities.
