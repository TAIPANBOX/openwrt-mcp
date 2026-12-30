# Changelog

## v0.5.0-taipanbox.14 (binary version 0.5.0.14)

**An agent can look at the router through a tool that can do nothing else.**

- `ubus_read` makes only the ubus reads on a list built into the program (the board, uptime, interfaces,
  Wi-Fi clients, leases, services, netryx), each with its own typed arguments. A grant narrows the list and
  cannot widen it. A gateway in front of the agent can now let it look after it has read untrusted text and
  still refuse it a change. It needs a grant of its own; `ubus_call` works as before.
- The README's read-only example granted `ubus_call` on `network.*`, which also covers `network.reload`. It
  grants `ubus_read` now.

## v0.5.0-taipanbox.13 (binary version 0.5.0.13)

Released 2026-12-25.

**A change `uci_apply` makes is undone unless someone vouched for it, whatever goes wrong.**

- The record of an apply is written atomically and synced before the first `uci commit` (`intent`,
  then `armed`), and nothing is applied when it cannot be written. A cut at any step is rolled back at
  the next start, staged changes included, before the config is read. The `pending.json` of 0.5.0.12 is
  read as before.
- One lock covers an apply from the check that none is pending to the armed record, shared with the
  owner's approval: two applies, or an apply and an approval, cannot both pass.
- A batch that fails while staging reverts every config it staged into. A read of the uncommitted
  changes that fails now refuses the apply, and a reload that fails after the commit is said.
- A restore replaces each config whole, by rename, keeping mode, owner and symlinks. The first one
  puts every config back, also one rewritten, emptied or removed in the window; a content that is
  neither the old one nor what the apply left is copied to `rollback/kept-<token>-<config>` first, and
  the audit log, the owner's chat and `status` name it. Those copies hold secrets and are removed by
  hand. A later try, after a failed reload say, leaves a file changed since and names it.
- A rollback that fails keeps its record and saved copy, is tried again (5 s doubling to 5 min, across
  restarts), cannot be confirmed away and is said in the owner's chat. A saved copy that does not read
  is given up after five tries; [docs/tools.md](docs/tools.md) says how to clear that. The reload runs
  even when `uci revert` fails.
- A `pending.json` that does not read is kept under `pending.json.unreadable-*`, audited and said.
  Saved copies no record names are removed at start.
- `openwrt-mcp status` shows the pending rollbacks and where the router's bot sends.
- The card and the answer in the router's chat say that an approved `uci_apply` is on a 300 s rollback
  timer and when it ends (`confirm_by` in `action_status`), and every rollback is told there.

**Also**

- `bot_api` and `bot_api_ca` in `config server` send the router's bot to a Bot API of your own (https
  only, always verified, no redirects followed); `uci_apply` can neither set nor remove them.
- A tap on a long card of non-Latin text is read: the message bound is counted in characters, not bytes.
- A command that leaves a child running no longer holds the call for as long as the child lives.
- Built with Go 1.27.5.

## v0.5.0-taipanbox.12 (binary version 0.5.0.12)

- The tool listing passes a tokenfuse gateway's poisoning scan with no High finding. The `uci_get`
  description named secrets beside "never", and the `uci_apply` one named `uci_confirm` beside "run"
  and "everything"; tokenfuse read both as instructions aimed at the model and labelled an agent's
  whole run as suspected injection, which closed its writes. Both now say what the tool returns or
  does, with the same meaning: secret fields still read `<redacted>`.
- `testdata/tools-list.json` is the listing as a client receives it, held equal to the tools by a test;
  CI runs `tokenfuse mcp-scan` (v1.27.0, pinned by digest) on it, and Go tests hold the scan's rules
  over every description and parameter description (`features/tool-listing-reads-clean.feature`).
- Built with Go 1.27.4 (GO-2026-6859).

## v0.5.0-taipanbox.11 (binary version 0.5.0.11)

- The router's own bot takes the factor as the owner types it: the PIN and the code in one message
  or the PIN and then the code in the next, within the same 180 seconds, and the code whole or in the
  two halves the authenticator app shows (`305 917`). It is still tried once, after both messages are
  deleted.
- After Approve the bot says exactly what to send: the PIN, a space and the six digits of the app's
  entry (`openwrt-mcp, <client>@<router>`), with an example.
- With the bot bound, a held change's answer sends the agent's owner to the card in the router's own
  chat (Approve, then the PIN and the code), says `/unlock` does not approve it, and tells the agent to
  read the outcome with `action_status`.
- Binding the owner's chat, and removing the bot or giving it a new token, send the procd service
  event `openwrt-mcp.owner_bot` (`bound` or `cleared`), so the agent's init can restart it without
  the page that set the bot up; `status --json` names `owner_bot_tells_the_router`.
- Each card the bot sends, and each it closes, is a line in the log.
- The `.apk` installs its files owned by root: `apk mkpkg` recorded the builder's uid, and a router
  showed the binary and a config's `.apk-new` owned by `nobody`. `gate-apk-parity.sh` checks the owner
  of every file and of `.apk-new`, and sorts the `.ipk`'s list in the C locale as busybox does.

## v0.5.0-taipanbox.10 (binary version 0.5.0.10)

**The owner approves past the listener, through the router's own bot.** `@decided 2026-11-08`: option
A2 of [docs/approval-path.md](docs/approval-path.md). The helper sends the card of a held change to the
owner's Telegram chat and reads the owner's tap and factor itself, through a bot of the router's own;
TLS ends in the helper and runs over a pipe the listener serves, which copies bytes it has no key for,
so the helper still opens no IP socket; the owner approves as before, one tap and one message with the
PIN and the code. Once a chat is bound, no MCP client approves, lists, rejects, unlocks or locks for an
approval section. A router with no bot bound keeps today's path.

### Added

- `openwrt-mcp owner-bot set | bind | status | clear`: the bot's token from standard input, a one-time
  code and its t.me link that bind the owner's chat when Start is pressed, the state, and its removal.
  Files in `/etc/openwrt-mcp/owner-bot` (0700, each 0600).
- The listener's pipe to `api.telegram.org:443` on `/var/run/openwrt-mcp-relay/telegram.sock`, served
  for root only; the init script makes its directory, the listener's own, 0700. `-relay` names another
  socket.
- In the owner's chat: the card with Approve and Reject, a prompt of 180 seconds after Approve, the
  factor's message deleted before it is read, `/unlock PIN code` and `/lock`, and the card edited with
  each outcome. A card Telegram does not take waits with a delay of its own while the others go out.
- A held change whose card would not fit one Telegram message (3696 UTF-16 units, room left for the
  outcome) is refused, as a card over 3500 characters always was.
- `owner_approves_past_the_listener` in `status --json`'s capabilities; `owner_bot` and each approval's
  `channel` in the report.
- Invariant 13, `scripts/gate-ownbot.sh` with its teeth, `scripts/mutate-ownbot.py`,
  `features/owner-bot.feature`, `FuzzTelegramUpdates`, and `TestOwnBotVlab` in `scripts/e2e-vlab.sh`.

### Changed

- `action_list`, `action_approve`, `action_reject`, and `mfa_unlock` and `mfa_lock` naming another
  client are refused once the router's chat is bound, and binding revokes the approver clients'
  tokens.
- The token file is written under a lock, from what it holds at that moment, so `pair` and the
  helper's revoke do not undo each other.

## v0.5.0-taipanbox.9 (binary version 0.5.0.9)

**The part of the daemon that meets the network holds no root.** The second step of the estate's gap
G3.14. The daemon is two processes: the listener (`openwrt-mcp serve`) parses HTTP and MCP as its own
account, `openwrt-mcp`, with no capability, no ubus and no program it may start, and refuses to run as
root; the helper (`openwrt-mcp helper`) holds root, makes every decision (tokens, policies, the
owner's rules, the second factor, held changes, the audit log) and runs every tool, and does not
listen on the network. They speak over a Unix socket only the listener's account can reach, in four
typed requests the helper decodes strictly, and the helper resolves the bearer token itself on every
call. `@decided 2026-11-08`: the split straight after the light cage below.
[docs/privilege-split.md](docs/privilege-split.md) has the boundary, the protocol, what the helper
checks for each tool, and what the split does not hold: the listener sees the tokens and factors that
pass through it, the helper is trusted and holds the whole gate, and `exec` is a root shell under the
owner's grant and second factor, as before.

### Added

- `openwrt-mcp helper`, the root part, and `/etc/capabilities/openwrt-mcp-serve.json`, the listener's
  capability file with all five lists empty, installed by the .apk, the .ipk and `make install`, and
  carried across a firmware upgrade by `keep.d`.
- The account `openwrt-mcp`, made by the init script when it is missing.
- `listener_holds_no_root` in `status --json`'s capabilities.
- `scripts/gate-split.sh` with its teeth, `scripts/mutate-split.py`, `features/privilege-split.feature`,
  and the split's subtests in `scripts/e2e-vlab.sh`, which also takes `--daemon DIR` to run the same
  tests against another tree's daemon.

### Changed

- `openwrt-mcp serve` is the listener: it reads no file of the daemon's, asks the helper for its listen
  address, and refuses to run as root. The init script starts two procd instances, `helper` and
  `serve`.
- The listener's seccomp filter kills `execve` and `execveat` as well as the daemon's list.
- A call carries the bearer token of the request it arrived in, and the helper resolves it again, so
  a token revoked with `unpair` stops at its next call.
- `/health` answers 503 when the helper does not answer, since the listener alone runs nothing.
- An answer that does not arrive is never told as nothing run: an error's text is cut like an answer's,
  an answer too large to send becomes a short one saying the call ran, and a call whose answer was lost
  after it was sent is reported to the agent as of unknown outcome, with a line in the audit log.

**The daemon runs with `no_new_privs`, a capability set of nine and its own seccomp filter, and does
not listen unless the kernel shows all three.** Since the split above, this is the helper's. The
first step of the estate's gap G3.14. It narrows the kernel surface; it builds no jail and does not
contain a broken daemon, which is root with the whole of ubus and a writable `/etc`. `@decided 2026-11-08`: a light cage now, the split of the part
that parses input from the part that acts in a separate change after it.
[docs/security.md](docs/security.md#the-daemons-kernel-surface-is-narrowed) says what is narrowed and
what is not.

### Added

- `/etc/capabilities/openwrt-mcp.json`, installed by the .apk, the .ipk and `make install`, and
  carried across a firmware upgrade by `keep.d`.
- `openwrt-mcp serve` installs a seccomp filter (`seccomp/denied.txt`, the x32 numbers killed too)
  before it reads anything, and refuses to listen unless `/proc/self/status` shows `NoNewPrivs`,
  `Seccomp` and exactly the expected `CapBnd` and `CapEff`.
- `scripts/gate-jail.sh` with its teeth in `scripts/gate-jail-teeth.sh`,
  `features/service-narrowing.feature`, and `scripts/e2e-vlab.sh`, which runs every tool against the
  daemon on a virtual router.
- `scripts/gate-seccomp-native.sh`, with its teeth: the filter on a real kernel of each architecture,
  every listed call by the number the kernel's own headers give its name. CI runs it on amd64 and on
  an arm64 runner, so arm64's table, the one a router uses, is executed and not only compiled.
- The filter is not built from a table that gives two names one system call number, on any
  architecture, so `serve` does not start on such a table: one of the two names would point at another
  call's number, and the call it stands for would never be killed.

### Changed

- The init script starts the daemon through ujail with the capability file, `no_new_privs` and no
  mount or namespace, so a program started by `exec` sees the router as before.

## v0.5.0-taipanbox.8 (binary version 0.5.0.8)

**Guessing the second factor costs time that grows, and a restart forgives none of it.**
`@decided 2026-11-07`: five free tries, then waits of 15, 30 and 60 minutes, capped at one try an
hour, with `mfa_max_failures` and `mfa_lockout` keeping their meaning as the first threshold and the
first delay. There is no overall cap, because a lockout does not outlive the attack; that is a
deliberate departure from the limit in NIST SP 800-63B-4 section 3.2.2, and
[security.md](docs/security.md#guessing-costs-time-and-the-time-grows) records the reasons.

### Changed

- The end of a wait gives one try, not the free ones back. Before this, every wait came with five
  new tries, 480 a day; now it is 30 in the first day and 24 a day after it.
- The count is on the disk, in `/etc/openwrt-mcp/throttle`, with the last accepted TOTP step, and
  no time: the moment of the next try lives in memory on the monotonic clock, and a client at or above
  the limit starts a fresh delay after a restart or a reboot. A restart no longer forgives a
  lockout, and a spent code stays spent across one.
- A success resets the count, and so do 24 hours of uptime with no counted failure.
- A run of refusals that cost the caller nothing is folded in `audit.jsonl`: the first is written,
  the rest are counted, and one summary line with a `folded` count follows. That covers tries refused
  inside a delay, bad bearer tokens and an `mfa_unlock` turned away before any try, so a flood of
  those cannot rotate the evidence out of the log.
- `pin set` refuses the most common PINs. A PIN already on file keeps working.
- `status` reads `failures` from the disk and adds `throttle_persisted`; `/health` says
  `throttle_persisted: false` while the count is not reaching the disk.

### Added

- `openwrt-mcp mfa reset <client>`, for root on the router. No MCP client can reset a count.
- The capability `second_factor_throttle_persisted`.
- `action_list` carries a `throttle` list, so the owner's chat can say that someone else is trying.
  The notice itself belongs to hermes-openwrt.

### Fixed

- **`apk upgrade` now restarts the daemon.** apk runs `post-upgrade`, not `post-install`, when it
  replaces a version, and the package had no `post-upgrade`: the new binary landed on the disk and the
  old daemon ran on until the next reboot, whatever the docs said. It restarts an enabled service
  and leaves the start at boot as the owner set it. The `.ipk` was never affected.
- A code spent by `mfa activate` stays spent for a daemon started afterwards.

## v0.5.0-taipanbox.7 (binary version 0.5.0.7)

**Built with Go 1.27.3.** No change in behaviour. Go 1.27.2's `crypto/x509` carries
GO-2026-6809, fixed in 1.27.3; this daemon makes no TLS connection, so the flaw is not reached,
but a binary built on 1.27.2 still reports it to anyone who scans it. The version moves so that a
router upgrading from the feed gets the rebuilt binary and the running daemon is restarted onto
it. CI's actions move to their current major versions (Node.js 24).

## v0.5.0-taipanbox.6 (binary version 0.5.0.6)

**A code from the app keeps working for a minute after the app moves on.** `@decided 2026-10-22`
(the owner's, paraphrased): approving a held change took too long to type in time, since the owner
reads the code, switches to the chat and types the PIN before it. A code is now accepted up to two
time-steps after its own (60 s past the moment it leaves the app's screen, up to 90 s after it
first appears) and still one step before it; a code three steps old, or two steps ahead, is refused.
Codes stay single-use. The same window applies to `mfa_unlock` and `action_approve`.

## v0.5.0-taipanbox.5 (binary version 0.5.0.5)

**High-impact changes wait for the owner's approval, one change at a time.** For a client with an
approval section, a change that opens the router to the internet, weakens the firewall, changes
VPN or policy routing, DNS or the time servers, opens Wi-Fi without a password into a trusted
network, stops a guard service or reboots the router is held instead of run, inside an unlock
window or out of one, and runs once its approver approves it with a PIN and a code against the
hash of its card.

### Added

- `config approval`: per client, the approver's client, the factor (`pin+totp` by default, or
  `totp`), how long a held change waits, and the limits on proposing (one at a time, six an hour,
  a pause of an hour after three rejections). `list hold` and `list refuse` add rules.
- Policy options `approval` (the section must exist and be the client's) and `hold '1'`.
- Tools `action_status` and `action_withdraw` for the client, `action_list`, `action_approve` and
  `action_reject` for the approver; `mfa_unlock {client}` and `mfa_lock {client}` for the approver.
- A classifier that reads the state a `uci_apply` would leave (the router's own uci on a RAM copy
  of the configs), and `rc.init` and `system.reboot` over ubus.
- `MFAStore.Verify`: the factors checked, a failure counted and the TOTP step spent, with no window.
- Keywords are decided on trimmed and in any case, and a value the classifier does not know counts
  as the one that opens; `masq` is read as a boolean; an approved apply checks the configs again as
  its last step before staging; an answered `action_list`, the approver's poll, writes no audit line.
- How the router is wired is held whatever it wires to: any change to a `bridge-vlan`,
  `switch_vlan` or `switch_port` section, to a device's `ports` or `ifname` (one added or removed
  included), or to what an interface sits on, except an interface put on a new port-less bridge
  named `br-<name>` that the kernel does not have yet (a guest network). A zone that takes a
  `device` or a `subnet` faces the internet, and any change to what it takes, or to a raw nftables
  fragment (`extra`, `extra_src`, `extra_dest`), is held, and so is a network on the internet side
  put into a zone that does not face it. Routes and routing rules are read trimmed.
- Audit outcome `HELD`; capability `actions_held_for_approval`; `status --json` gives each client's
  approval facts (approver, factor, on, ready).

### Changed

- A client with an approval section cannot open its own window (`mfa_unlock` refuses without
  counting a try), and is refused `exec`, `wg_new_client`, changes to the agent's and this daemon's
  own configs and the ways into the router, and `file.*`, `system.sysupgrade`, `system.signal`,
  `service.*`, `uci.*` and `rpc-sys.*` over ubus, whatever its grants say. A client without an
  approval section works exactly as before.
- A policy with `hold '1'` grants only `uci_apply` and `ubus_call`, the tools an approval can run;
  one that also grants another tool (`uci_confirm`, `uci_get`) stops the configuration loading,
  and a `list hold` rule naming `apk_add` does too.

## v0.5.0-taipanbox.4 (binary version 0.5.0.4)

**`apk_add` installs packages from the official OpenWrt feeds, and from nowhere else.** An
agent may install packages only from the official OpenWrt feed, and only where the owner has
opted in; never from a link, never from a local file, never with signature checks off.

### Added

- `apk_add {packages, dry_run}`: installs 1 to 20 packages by name on OpenWrt 25.12 and later.
  Granted like any other tool, by a policy whose scope is the package name (`'tcpdump'`,
  `'kmod-*'`, `'*'`); the shipped configuration grants it to nobody.
- apk is given `--repositories-file` naming a file that holds only the lines of
  `/etc/apk/repositories.d/distfeeds.list` that are `https` URLs of a `packages.adb` on
  `downloads.openwrt.org`. `customfeeds.list`, any other feed, mirrors, http, local paths,
  tagged lines and look-alike hosts are not used, and the call is refused when no official
  line is left. A line that is not used is counted, never repeated: a private feed's URL can
  carry a token.
- apk runs with `APK_CONFIG=/dev/null`, so `/etc/apk/config` cannot add `allow-untrusted` or a
  repository, and in an empty directory of its own, since `apk add` reads a dotted argument as
  a local file when one of that name exists in the working directory. The argv is fixed:
  `apk --repositories-file <file> --no-interactive update`, then
  `apk --repositories-file <file> --no-interactive add [--simulate] -- <names>`.
- Refused before apk runs, audited as `DENIED`: an empty list or more than 20 names, a URL, a
  path, a name beginning with `-` or `.`, an `.apk` file name, a version constraint (`=`, `<`,
  `>`, `~`), a repository tag (`@`), `:`, `..`, a name over 100 characters, and anything
  outside letters, digits, `+`, `-`, `.`, `_`. Upper case is allowed: official names such as
  `UDPspeeder` and `cJSON` have it.
- `dry_run` runs `apk update` and `apk add --simulate` against the official feeds and lists
  every package that would be installed, with any installed package that would be upgraded
  listed apart. Output is bounded to 16 KiB, keeping apk's verdict at the end.
- `status --json` capabilities carry `"apk_add_official_feed_only": true`.
- `features/apk-add-official-feed.feature`, 13 scenarios bound to 21 tests.

### How far it reaches

- An official package's install scripts run as root: that is the trust in the official
  signed feeds. apk add pulls in dependencies and may upgrade an installed library a new
  package needs; only the names asked for are checked against the policy scope.
- It reads feeds on `downloads.openwrt.org`: a router on a mirror or on `archive.openwrt.org` is
  refused, and on an opkg-based router it fails because there is no apk.
- `exec` granted on `apk` is still a way to run apk with any option.

## v0.5.0-taipanbox.3 (binary version 0.5.0.3)

**`uci_apply` never makes the router run code as root.** A policy is a glob over
`config.section.option` and cannot tell a firewall rule from a firewall include, so a grant on
`firewall.*` let an agent create an include whose `path` is a script the firewall runs as root
on every reload; `dhcp.*` let it set dnsmasq's `dhcpscript`.

### Added

- `uci_apply` checks the whole batch before it snapshots or stages anything, for every client,
  with no switch, and refuses any change that would make the router run a program or load
  configuration that can: firewall and pbr `include` sections (created, or any option changed
  on an existing one, however the section is named; the type is read from `uci -X show`, and
  if it cannot be read the change is refused), net-snmp `exec`/`extend`/`pass`, LuCI
  `command`, rpcd `login` and collectd exec sections; dnsmasq `dhcpscript`, `extraconftext`
  and `confdir`, odhcpd `leasetrigger`, uhttpd's interpreters and handler prefixes, ppp
  `connect`/`disconnect`/`pppd_options`, openvpn's scripts, plugins and config file, and the
  hook families `*script`, `*cmd`, `*command`, `*exec`, `*hook`, `*handler`, `*parm`,
  `*conffile`, `*confdir`, `*config_file`; every change to `nginx` and `ucitrack`; options
  named `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`; a line break anywhere in a change. Each entry
  in `uci_noexec.go` names the OpenWrt source it comes from. One refused change refuses the
  batch. The agent is told `refused: <key> makes the router run code as root; openwrt-mcp
  never applies that`, and the audit log records it as `DENIED`.
- `status --json` capabilities carry `"uci_apply_refuses_code_exec": true`.
- `features/uci-apply-no-code-exec.feature`, 11 scenarios bound to tests.

### Changed

- `uci_apply` refuses a config, section, option or type name outside uci's own alphabet
  (letters, digits, `_`, `-`, and `@type[n]` for a section). Before, a section or option
  holding a `.` or `=` reached `uci set` as a different key from the one the policy matched.
- Deleting a hook option, or a whole include section, is still allowed: removing a hook runs
  nothing. Deleting one option of an include is refused, since deleting `enabled` re-enables it.

### How far it reaches

- `exec` and `ubus_call` (rpcd's `file.exec`) still run whatever policy grants them.
- Options that write or read a data file (`leasefile`, `log`, `addnhosts`), raw directives of
  daemons that cannot run a program (`hostapd_options`), and shell-giving services such as
  ttyd or rtty left at their defaults are allowed.
- A package the list does not know is judged by the names of its options.

## v0.5.0-taipanbox.2 (binary version 0.5.0.2)

**`uci_get` never returns a secret.** What a tool answers reaches the agent's model provider,
and the configs an agent needs to read (`wireless`, `network`) hold the router's keys.

### Added

- Every `uci_get` answer has the value of each secret option replaced by `'<redacted>'`, for
  every client, with no way to turn it off. Secret by option name, in any config: an explicit
  list and suffix families in `uci_redact.go`, each entry naming the OpenWrt config it comes
  from (Wi-Fi keys and passwords, RADIUS and DAE secrets, 802.11r key holders, WireGuard
  private and preshared keys, PPP/L2TP/6in4/VPN passwords, the SIM PIN, key files). A
  WireGuard peer's `public_key` and the `*_rekey` intervals stay readable. The output is read
  by libuci's own grammar, so quoted, list and multi-line values are hidden whole.
- `status --json` carries `"capabilities": {"uci_get_redacts_credentials": true}`, so a client
  can check for the guarantee before it grants reads of `wireless` or the whole of `network`.
- `features/uci-get-redaction.feature`, 11 scenarios bound to tests. The binding gate now reads
  every feature file except the apk one, instead of a list kept by hand.

### Fixed

- `uci_apply`'s refusal on top of someone else's uncommitted edits listed those edits raw,
  a staged passphrase included; it is redacted now. So is the `uci show wireguard_server`
  output that `wg_new_client` returned when that read failed, which holds the server's private
  key.

### Changed

- `uci_apply` refuses a value containing `<redacted>`: written back it would become the
  secret, and a passphrase printed in the README is no passphrase.
- `uci_get` refuses a config, section or option that begins with `-`.
- The binary reports `0.5.0.2`: upstream 0.5.0 plus the fork's second release. The fork's
  first release still reported `0.5.0`. A fork-style `0.5.0-taipanbox.2` is not a version apk
  accepts, so the package could not have been built with it.

### How far it reaches

- `uci_get` is the redacted read path: `ubus_call` and `exec` return what they read, and some
  ubus methods return the Wi-Fi keys (`network.wireless status`, rpcd's `uci get`). The match is
  by name, so a secret under a name that gives no sign of it (a token in a ddns `update_url`) is
  returned as it is.

## v0.5.0-taipanbox.1

**Owner-controlled unlocking: a PIN, a TOTP code, or both, with a lockout.**

### Added

- `mfa_factor` per policy (`totp` default, `pin`, `pin+totp`), `mfa_max_failures` (default 5)
  and `mfa_lockout` (default 15m). `mfa_unlock` takes `{"code", "pin"}` and requires exactly
  what the policy names; with `pin+totp` the PIN is checked first so a wrong PIN never spends
  the TOTP replay counter, and no refusal says which factor was wrong.
- `openwrt-mcp pin set <client>` (one line on stdin, 4 to 8 digits, never an argument) and
  `pin clear <client>`. Stored as a salted PBKDF2-HMAC-SHA256 hash in `<state>/pin`, verified in
  constant time, hot-reloaded. `BenchmarkPINVerify` prices one verification.
- Per-client lockout after `mfa_max_failures` consecutive failures: attempts are refused
  without checking or counting, and the refusal names when it ends.
- `mfa_lock` tool, closes the caller's unlock window at once.
- `mfa enrol --qr`, `--json` and `--pending`, and `mfa activate <client> <code>`.
- `status --json`: a per-client `mfa` object (factor, totp_enrolled, totp_pending, pin_set,
  unlocked_until, locked_out_until, failures, live_state).
- `features/owner-unlock.feature`, bound to Go tests by `scripts/gate-scenarios-bound.sh`, and
  `scripts/gate-scenarios-bound-teeth.sh`.

### Fixed

- `uci_apply`'s rollback snapshot is kept in `<state>/rollback` (0700, files 0600) instead of
  `/tmp`, which is RAM on OpenWrt: a reboot used to leave a pending record naming a snapshot
  that no longer existed. Deleted on confirm and after a successful rollback.
- The `code` and `pin` arguments of `mfa_unlock` are now redacted from `audit.jsonl`.

### Changed

- `MFAStore.Unlock` goes through the same lockout as every other way in.
- A refused `mfa_unlock` under a `pin` or `pin+totp` policy reads "invalid credentials"; under
  `totp` the messages are unchanged.

## v0.5.0

**Issue a WireGuard client and show a QR to scan it**, plus `uci_get` to read configuration
without a root shell.

### Added

- `wg_new_client` -- issues a WireGuard client for the router's VPN server: generates a
  keypair, allocates the next free tunnel address, writes a peer the vendor UI still lists,
  and returns the config together with a UTF-8 QR code. Adding a client by hand is three
  fiddly steps and then a config has to reach a phone; transcription is what actually goes
  wrong, so the QR sits next to the text.

  It hot-adds the peer with `wg set` rather than restarting the interface -- a restart drops
  every established session, a poor trade for adding one client. If the running interface
  cannot be identified the peer is still committed and the output says so. It prefers the
  router's dynamic-DNS name over its WAN address for `Endpoint`, since a dynamic address
  baked into a client config stops working at the next reconnect. A full subnet is an error,
  never a recycled address: two devices sharing one tunnel address breaks whichever connects
  second, and it fails silently.

  The tool returns a new private key. It never reaches `audit.jsonl`, which records arguments
  and a summary but not tool output, and `wg pubkey` reads the key on stdin so it is never in
  argv where `/proc` would expose it. It does land in the caller's context, so issue one
  client per device and consider gating the tool behind `mfa_tools`.

- `uci_get` -- read current UCI configuration (via `uci show`) through the same policy gate
  as every other tool. Closes the read gap: an agent can inspect state before an `uci_apply`
  without being granted `exec` (a root shell) or a broad ubus `uci.*` scope just to look. Its
  policy scope mirrors `uci_apply` (`<config>[.<section>[.<option>]]`), so one grant reasons
  about reads and writes symmetrically.

### Fixed

- `wg_new_client` names the server field that is actually absent. A section with an address
  and port but no keypair -- a VPN server that was never set up -- reported "missing
  address_v4, public_key or port", sending you to check all three. It now names only what is
  missing and, when there is no keypair at all, says the server has probably never been
  configured.

## v0.4.0

**An optional TOTP second factor for the tools that can change or read anything.** Opt-in per
policy — absent means off, so every existing configuration behaves exactly as before.

### Added

- `mfa_tools` and `mfa_window` on a policy. Naming a tool there additionally requires an
  unexpired TOTP unlock; `'*'` covers every tool the policy grants.
- `openwrt-mcp mfa enrol <client>` prints a QR-scannable `otpauth://` URI once, and
  `openwrt-mcp mfa status` shows who is enrolled and what is gated.
- An `mfa_unlock` tool taking a 6-digit code.

### Why a window rather than a code per call

A broad grant plus a stolen bearer token is root on the router. The token is something the
workstation has; a TOTP code is something the operator has, elsewhere.

But an agent works in bursts, and a control that demands six digits per call gets switched
off — a control too annoying to leave on protects nothing. So one code opens a time-boxed
window and the gated tools work normally until it lapses, the way `sudo` does.

### Decisions worth knowing

- `mfa_unlock` is itself ungated, or satisfying the factor would deadlock behind the factor.
  Safe because it grants nothing without a valid current code.
- The check runs **after** authorisation, so an unauthorised caller learns nothing about which
  tools are gated.
- Unenrolled and wrong-code fail with identical text; distinguishing them tells an attacker
  which clients are worth attacking.
- Codes are single-use. Without that a code is good for its whole ~90-second acceptance span.
- Unlocks live in memory only, so a restart re-locks everything.
- `mfa_tools` naming a tool the policy does not grant is rejected at load — a typo would
  otherwise sit there looking like protection.
- The secret is stored recoverably, because TOTP is symmetric, unlike bearer tokens which are
  kept only as digests. Hence mode 0600, and `enrol` is CLI-only. **Run it yourself**: a
  secret that passes through anyone else is not a second factor.

### Fixed before release

- A freshly enrolled client was rejected with "invalid code" on a **running** daemon. The
  secret file was read once at startup, and `mfa enrol` is a separate process writing it, so
  enrolment silently needed a restart. It now reloads on change, the way `allow` already did.
  Rotating a secret closes any window opened under the old one.
- The `otpauth://` account now names the router (`claude-code@GL-BE14000`). Without it, two
  routers produce identical authenticator entries and the only way to pair them up is trying
  each code against each router — which is precisely how this was found.

### Verified

End to end on hardware: `exec` denied, a real code unlocked for 15m, `exec` worked, the same
code was refused as replayed, and `ubus_call` — not listed in `mfa_tools` — was unaffected
throughout.

76 tests. TOTP is checked against RFC 6238's own vectors, because a hand-rolled
implementation that is subtly wrong still agrees with itself: enrolment and unlock would
match while no real authenticator app could produce an accepted code. Nine mutations all
killed, including gate-always-allows, accepts-any-code, replay-removed, window-never-expires,
reload-removed and 0600→0644.

## v0.3.2

**Fixes a bug that hid the status page on any router not in "router" net mode.** Worth
upgrading if you run GL.iNet firmware and the page never appeared.

### Fixed

- `menu.d/openwrt-mcp.json` declared `show_mode: ["router"]`, copied from AdGuard Home
  without checking whether it applied. It does not: openwrt-mcp exposes `ubus` and `uci`,
  which exist in every net mode, so there is no mode in which the daemon runs but its status
  page should be invisible. The key is now omitted, matching `plugins`, and the page appears
  in every mode.

Found by installing on a second device — a Slate 7 Pro (GL-BE10000) running firmware 4.8.4
in **ap** mode. Everything worked except the visible part: the package installed, the RPC
answered, `ui.get_menu_list` returned the entry and the view was served, but the nav had no
item. AdGuard Home, Tailscale and ZeroTier were missing too — all declaring
`show_mode: ["router"]` — so the SPA was faithfully honouring a declaration that was wrong.

### Verified

The published `.ipk` installed unchanged on the Slate 7 Pro: different SoC (mt7987 vs
mt7988), different firmware (4.8.4 vs 4.9.0), same `aarch64_cortex-a53`. Auth matrix, scope
gate, response pruning, the RPC module and its access gate all behaved as on the Flint 4, and
the page now renders in both router and ap mode.

## v0.3.1

Documentation only — **no functional change from v0.3.0**, so there is no reason to upgrade
unless you want the version string to match. The binary differs only in that string.

- README now leads with a screenshot of the MCP Server page in GL.iNet's admin panel,
  captured from a real Flint 4 rather than mocked up.
- The screenshot shows the recommended *narrow* grant, and its audit tail includes a genuine
  refusal — `ubus_call` on `dnsmasq.metrics` denied against scopes covering `network.*`,
  `iwinfo.*`, `system.*` and `gl-clients.*`, with the `allow` line that would cover it. An
  earlier capture showed `scope: *`, which contradicted the README's own advice to start
  narrow.

## v0.3.0

A status page inside the router's own web UI, under **Applications → MCP Server**: daemon
state, paired clients, standing policies and the recent audit tail. Read-only.

### Added

- `openwrt-mcp status [--json] [--audit N]` — daemon state, pairings, grants and recent
  audit entries. `--json` is what the web UI consumes.
- An oui-httpd RPC module at `/usr/lib/oui-httpd/rpc/openwrt-mcp` exposing
  `openwrt-mcp.status`, plus the view and menu entry the GL.iNet SPA loads.

### Why the UI is read-only

`pair`, `allow` and `unpair` stay command-line only, so nothing reachable over the network
can widen a grant — the same property that keeps them out of the MCP tool list. The page
shows and explains grants; it never issues them.

Status is a CLI subcommand rather than a second HTTP endpoint for the same reason. The
daemon's only listener is loopback and reachability is explicitly not treated as identity,
so a second HTTP surface would mean either exposing policy and audit data to every process
on the router, or storing a bearer token on the router for the UI to present. oui-httpd
already runs as root and can read the state directory anyway, so a CLI read grants its
caller nothing new.

### Notes for anyone building a GL.iNet view

No GL.iNet SDK or bundler is needed. The SPA fetches a view as text, `eval`s it, and uses
the resulting value as the route component, so a plain IIFE returning a Vue 2 options object
is sufficient. The shipped views' `module.exports=…` form works only because a direct `eval`
inherits the enclosing webpack wrapper's scope. Vue is 2.6.12, so render functions avoid
needing a template compiler at eval time.

`running` in the report asks `/health` and requires the daemon to identify itself, rather
than just dialling the port — 8730 is an ordinary port for something else to hold, and an
`ssh -L` answers it happily.

## v0.2.0

First release with a downloadable package. The `.ipk` on the release page installs without a
Go toolchain or the OpenWrt SDK.

Verified on a GL.iNet Flint 4 (GL-BE14000), OpenWrt 21.02-SNAPSHOT / GL firmware 4.9.0.

### It installs on someone else's machine now

`v0.1.0` could not be installed by anyone but the author:

- `Makefile` hardcoded `GO ?= /usr/local/go/bin/go`, so Go from apt, brew or asdf failed
  with `make: *** Error 127` on the first command.
- The `files/` tree — the procd init script and the default UCI config — had **never been
  committed**. An unanchored `.gitignore` pattern swallowed it, so a fresh clone could not
  run `make install` at all.
- SSH key auth was assumed but never documented, while `make install` pipes over
  non-interactive ssh and a factory router has no `authorized_keys`.
- `$TOK` appeared in the connect instructions and was never defined.

### Added

- `.ipk` packaging. The daemon survives a firmware upgrade via `/lib/upgrade/keep.d`, and
  `/etc/config/openwrt-mcp` is a conffile so upgrades never clobber live policies.
- `uci_apply` creates and deletes whole sections, not just options. A change with `type` and
  no `option` creates a named section; `delete` with no `option` removes one. Adding a static
  lease or a firewall rule is now one rollback-armed call rather than a root shell.
  Section-level changes take the scope `<config>.<section>`, distinct from
  `<config>.<section>.<option>`.
- Response pruning for oversized ubus replies. `gl-clients list` measured 100,587 bytes on a
  49-client network; replies over 8 KB now have arrays capped at 16 elements, pruned from the
  decoded tree so the result stays valid JSON. That call is now 43,676 bytes.
- CI: vet, tests, cross-build, and assertions that the package contains the four files the
  router needs and declares its conffile.

### Fixed

- `make install` failed with `ETXTBSY` on every install after the first — `cat >` cannot
  overwrite a running executable. It now writes a sidecar and renames.
- Pruning no longer touches replies small enough to read whole. The first version capped a
  17-element list in 196 bytes (`iwinfo devices`), discarded a real interface and made the
  reply longer.

### Documented

Findings from the Flint 4 `gl-*` surface, including why `gl_screen.*` should not be granted
(its ubus `set` bypasses the Lua validation layer and corrupts the value type) and that the
screen passcode is stored in plaintext under `/tmp`.

### Packaging

The `.ipk` targets `opkg`, which GL.iNet firmware 4.x uses, so it serves the Flint range.
Stock OpenWrt moved to `apk` with 25.12, which the `.apk` that `make apk` builds serves.

## v0.1.0

Initial implementation: resident MCP server under procd, six generic tools over `ubus`/`uci`,
bearer auth, standing policies with deny-by-default, audit log, and `uci_apply` rollback.
Written against a GL.iNet Flint 2.
