# Security

openwrt-mcp lets an agent read and change a router, and one of its two processes holds root. Please
report a flaw privately. The model it is held to is in [docs/security.md](docs/security.md).

## Reporting a vulnerability

Use GitHub's private report:
[Report a vulnerability](https://github.com/TAIPANBOX/openwrt-mcp/security/advisories/new).
Do not open a public issue or pull request for it.

Please include:

- what you did and what happened, with the commands, so it can be reproduced;
- the router's architecture (`cat /etc/apk/arch`) and OpenWrt version (`cat /etc/openwrt_release`);
- the package version (`apk list --installed | grep openwrt-mcp`) or the commit you built, and the
  client's policy section. Never send a real token, PIN or authenticator secret.

Supported: the latest release in the signed feed and `main`. A fix lands on `main` and then in the
feed, and the advisory is published once the fix is there.

## In scope

- a call that runs without a valid token, or beyond what the client's policy grants;
- the owner's side: a held change that runs without the owner's approval, a second factor reused,
  guessed without the delay, or forgiven by a restart;
- `uci_apply`, `exec` and `apk_add`: a change that makes the router run code, an argument form the
  policy does not name, a package from anywhere but the official feeds, a change that does not roll
  back;
- the privilege split: anything the listener can do with root, or listening beyond loopback;
- secrets: a value reaching the audit log or an answer of `uci_get`.

## Not a vulnerability here

A broad policy is a broad permission: a client that was granted `exec` for a program can run that
program.

This repository is a fork of [GlassOnTin/openwrt-mcp](https://github.com/GlassOnTin/openwrt-mcp). A
flaw in this package is reported here, also when the original has it. A flaw in OpenWrt or Go
itself belongs upstream.
