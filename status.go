package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// `openwrt-mcp status --json` backs the router's own web UI.
//
// Deliberately a CLI subcommand rather than an HTTP endpoint. The daemon's only listener is
// loopback and unauthenticated reachability is explicitly not treated as identity, so adding
// a second HTTP surface would mean either leaving policy and audit data readable to every
// process on the router, or storing a bearer token on the router for the UI to present --
// the same hole docs/tools.md rejects for rpcd's credentialed uci apply.
//
// A CLI read has neither problem: oui-httpd already runs as root, and root can read the
// state directory regardless, so this exposes nothing that caller could not already reach.
// It also keeps every administrative operation on one surface.

type statusReport struct {
	Version      string          `json:"version"`
	Source       string          `json:"source"`
	Listen       string          `json:"listen"`
	Running      bool            `json:"running"`
	Capabilities map[string]bool `json:"capabilities"`
	// ThrottlePersisted is false while the daemon says its guess throttle is not reaching the disk
	// (a full overlay): the counts then stand in its memory, and `failures` below can be behind.
	ThrottlePersisted bool `json:"throttle_persisted"`
	// OwnerBot is the router's own bot (ownbot.go): whether it is set up, and where held changes are
	// approved.
	OwnerBot ownerBotStatus `json:"owner_bot"`
	// BotAPI is the server the router's own bot speaks to: a host and, at most, a port.
	BotAPI string `json:"bot_api"`
	// Rollbacks is what pending.json holds: applies not yet confirmed or not yet undone.
	Rollbacks []rollbackReport `json:"rollbacks"`
	Clients   []clientReport   `json:"clients"`
	Policies  []policyReport   `json:"policies"`
	Audit     []auditRow       `json:"audit"`
	Counts    map[string]int   `json:"counts"`
}

// capabilities are guarantees this binary makes, by name, so a caller can ask for the
// guarantee it depends on rather than infer it from a version number. A package that grants
// uci_get on wireless, say, checks uci_get_redacts_credentials first:
//
//	openwrt-mcp status --json --audit 0 | jsonfilter -e '@.capabilities.uci_get_redacts_credentials'
//
// A name is only ever added, and its value is always true: a binary without the guarantee
// lacks the key, which reads the same as false.
func capabilities() map[string]bool {
	return map[string]bool{
		// Every uci_get answer has secret option values replaced, for every client, with no
		// way to turn it off (uci_redact.go).
		"uci_get_redacts_credentials": true,
		// uci_apply refuses, before staging anything and for every client, any change that would
		// make the router run code as root: an include, a dhcpscript, a hook (uci_noexec.go).
		"uci_apply_refuses_code_exec": true,
		// apk_add installs by name from downloads.openwrt.org's feeds in distfeeds.list and
		// nowhere else: never a URL, a local file, a custom feed or a mirror, never with
		// signature checks off, and only for a client a policy grants it to (apk_add.go).
		"apk_add_official_feed_only": true,
		// A client with an approval section has its high-impact changes held for its approver,
		// who approves each one with fresh factors against the hash of its card; what only a
		// person may do is refused; and only the approver opens that client's window
		// (approval.go, classify.go).
		"actions_held_for_approval": true,
		// The guess throttle of the second factor outlives a restart and a reboot: the failure count
		// and the last accepted step are on the disk, no time is, and a client at or above the limit
		// starts a fresh delay (throttle.go).
		"second_factor_throttle_persisted": true,
		// The daemon is two processes: the listener, which parses HTTP and MCP, runs as its own
		// account with no capability and starts no program, and refuses to run as root; the helper,
		// which holds root, does not listen on the network and serves only the listener's uid
		// (helper.go, frontend.go, docs/privilege-split.md).
		"listener_holds_no_root": true,
		// Once the router's own bot is bound, the helper sends the card of a held change and reads the
		// owner's tap and factor itself, over TLS that ends in the helper and passes the listener as
		// bytes it has no key for; no MCP client approves, lists, rejects, unlocks or locks for an
		// approval section any more (ownbot.go, docs/approval-path.md).
		"owner_approves_past_the_listener": true,
		// Binding the owner's chat, and removing the bot or giving it a new token, tell the router
		// with the procd service event openwrt-mcp.owner_bot, so the agent's init restarts it and the
		// page that set the bot up need not (ownbot.go ownerBotEvent).
		"owner_bot_tells_the_router": true,
	}
}

// rollbackReport is one record of pending.json, without its token: that confirms an apply.
type rollbackReport struct {
	State   string   `json:"state"` // intent, armed, reverting, failed, conflict, replaced or unreadable
	Configs []string `json:"configs,omitempty"`
	Left    []string `json:"left,omitempty"` // conflict: the configs not restored
	// Changed is the configs replaced though changed after the apply, each with its copy, if saved.
	Changed map[string]string `json:"changed,omitempty"`
	Copy    string            `json:"copy,omitempty"` // where the saved configs are
}

func rollbackStatus(statePath string) []rollbackReport {
	good, broken := readRecord(path.Join(statePath, "pending.json"))
	out := []rollbackReport{}
	for _, p := range good {
		state := p.State
		if state == "" {
			state = stateArmed // a record 0.5.0 wrote
		}
		out = append(out, rollbackReport{State: state, Configs: p.Configs, Left: p.Left, Changed: p.Changed, Copy: p.Snapshot})
	}
	aside, _ := filepath.Glob(path.Join(statePath, "pending.json.unreadable-*"))
	if broken {
		aside = append(aside, path.Join(statePath, "pending.json"))
	}
	for _, f := range aside {
		out = append(out, rollbackReport{State: "unreadable", Copy: f})
	}
	return out
}

type clientReport struct {
	Name string `json:"name"`
	// No token and no digest. Tokens are unrecoverable by construction and digests are
	// credential material; neither belongs in a browser.
	Policies int       `json:"policies"`
	MFA      mfaReport `json:"mfa"`
	// Approval is the client's approval section, when it has one: facts only.
	Approval *approvalReport `json:"approval,omitempty"`
}

// approvalReport is what a status pane shows of a client's approval section. Ready says whether
// a held change of this client could be approved now: approvals on, the approver paired, and the
// factors the approval asks for set up.
type approvalReport struct {
	Approver string `json:"approver"`
	Factor   string `json:"factor"`
	On       bool   `json:"on"`
	Ready    bool   `json:"ready"`
	// Channel is where this client's held changes are approved: "bot", the router's own chat, or
	// "mcp", the approver's client.
	Channel string `json:"channel"`
}

// mfaReport is the owner-unlock picture of one client. It holds facts and times only: never a
// TOTP secret, a PIN, or any part of a PIN's hash or salt, so it is safe to hand to a browser.
//
// The first four fields and the failure count come from files and are true for any process. An
// open window and a running delay exist only in the daemon's memory, by design: a restart
// re-locks everything, and the moment of the next try is never written down. `status` runs as its
// own process and has no channel into the daemon -- adding one for this would be a second control
// surface -- so it reports them as absent and says so with live_state:false. Only a caller that
// holds the daemon's own MFAStore gets live_state:true.
type mfaReport struct {
	Factor         string `json:"factor"` // totp | pin | pin+totp, or "none" when no tool is gated
	TOTPEnrolled   bool   `json:"totp_enrolled"`
	TOTPPending    bool   `json:"totp_pending"`
	PINSet         bool   `json:"pin_set"`
	UnlockedUntil  string `json:"unlocked_until,omitempty"`
	LockedOutUntil string `json:"locked_out_until,omitempty"`
	Failures       int    `json:"failures"`
	LiveState      bool   `json:"live_state"`
}

// buildMFAReport describes one client. ms may be nil (the state directory could not be
// read), which reports every file-backed fact as false rather than failing the whole status.
// live says whether ms is the daemon's own store, so the runtime fields can be trusted.
func buildMFAReport(ms *MFAStore, cfg *Config, client string, now time.Time, live bool) mfaReport {
	r := mfaReport{Factor: "none", LiveState: live}
	up := (&Policy{}).unlockPolicy()
	for _, p := range cfg.Policies {
		if p.Client == client && p.Enabled && len(p.MFATools) > 0 {
			up = p.unlockPolicy()
			r.Factor = up.Factor
			break
		}
	}
	if ms == nil {
		return r
	}
	r.TOTPEnrolled = ms.Enrolled(client)
	r.TOTPPending = ms.TOTPPending(client)
	r.PINSet = ms.PINSet(client)
	r.Failures = ms.RecordedFailures(client, up)
	if live {
		st := ms.StateUnder(client, up, now)
		if !st.UnlockedUntil.IsZero() {
			r.UnlockedUntil = st.UnlockedUntil.Format(time.RFC3339)
		}
		if !st.LockedOutUntil.IsZero() {
			r.LockedOutUntil = st.LockedOutUntil.Format(time.RFC3339)
		}
		r.Failures = st.Failures
	}
	return r
}

type policyReport struct {
	Client    string   `json:"client"`
	Tools     []string `json:"tools"`
	Scopes    []string `json:"scopes"`
	MaxPerMin int      `json:"max_per_min"`
	Expires   string   `json:"expires,omitempty"`
	Expired   bool     `json:"expired"`
	Enabled   bool     `json:"enabled"`
}

type auditRow struct {
	Time    string `json:"time"`
	Client  string `json:"client"`
	Tool    string `json:"tool,omitempty"`
	Scope   string `json:"scope,omitempty"`
	Outcome string `json:"outcome"`
	Summary string `json:"summary,omitempty"`
	Error   string `json:"error,omitempty"`
}

func runStatus(configPath, statePath string, auditLines int, asJSON bool) error {
	cfg, err := LoadConfig(configPath)
	if err != nil {
		return err
	}

	running, persisted := probeDaemon(cfg.Listen)
	rep := statusReport{
		Version:           version,
		Source:            sourceURL,
		Listen:            cfg.Listen,
		Running:           running,
		Capabilities:      capabilities(),
		ThrottlePersisted: persisted,
		OwnerBot:          ownerBotStatusOf(statePath),
		BotAPI:            cfg.botAPI().Authority,
		Rollbacks:         rollbackStatus(statePath),
		Counts:            map[string]int{},
	}

	perClient := map[string]int{}
	now := time.Now()
	for _, p := range cfg.Policies {
		pr := policyReport{
			Client: p.Client, Tools: p.Tools, Scopes: p.Scopes,
			MaxPerMin: p.MaxPerMin, Enabled: p.Enabled,
		}
		if !p.Expires.IsZero() {
			pr.Expires = p.Expires.Format(time.RFC3339)
			pr.Expired = now.After(p.Expires)
		}
		rep.Policies = append(rep.Policies, pr)
		perClient[p.Client]++
	}

	// Pairings come from the token store, not from the policy list: a client can be paired
	// with nothing granted, and that is worth seeing rather than hiding.
	if ts, err := LoadTokens(statePath + "/tokens"); err == nil {
		// Loading the MFA store reads files and writes none. An unreadable one is not
		// fatal: every client then reports its factors as not set up.
		ms, _ := LoadMFA(statePath + "/mfa")
		names := ts.Clients()
		sort.Strings(names)
		for _, n := range names {
			cr := clientReport{Name: n, Policies: perClient[n], MFA: buildMFAReport(ms, cfg, n, now, false)}
			if a := cfg.approvalFor(n); a != nil {
				channel, reachable := "mcp", contains(names, a.Approver)
				if rep.OwnerBot.Bound {
					channel, reachable = "bot", true
				}
				ready := a.On && reachable && cr.MFA.TOTPEnrolled && (a.Factor != factorPINTOTP || cr.MFA.PINSet)
				cr.Approval = &approvalReport{Approver: a.Approver, Factor: a.Factor, On: a.On, Ready: ready, Channel: channel}
			}
			rep.Clients = append(rep.Clients, cr)
		}
	}

	rep.Audit = tailAudit(cfg.AuditPath, auditLines)
	rep.Counts["clients"] = len(rep.Clients)
	rep.Counts["policies"] = len(rep.Policies)
	rep.Counts["audit_shown"] = len(rep.Audit)

	if !asJSON {
		return writeStatusText(os.Stdout, rep)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// daemonRunning checks that *this daemon* is serving on the configured address, not merely
// that the port is occupied. A bare TCP dial is a proxy for the wrong question: 8730 is a
// perfectly ordinary port for something else to hold -- an ssh -L on a workstation will
// answer it happily -- and reporting that as "running" would be a lie in exactly the case a
// status pane exists to catch. So ask /health and require it to identify itself.
func daemonRunning(listen string) bool {
	running, _ := probeDaemon(listen)
	return running
}

// probeDaemon is daemonRunning, and what the same answer says of the throttle: the daemon names a
// write that failed, so only that word turns persisted to false. A daemon that is not running has
// no write to report.
func probeDaemon(listen string) (running, persisted bool) {
	if listen == "" {
		listen = defaultListen
	}
	c, err := net.DialTimeout("tcp", listen, 2*time.Second)
	if err != nil {
		return false, true
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(c, "GET /health HTTP/1.0\r\nHost: %s\r\n\r\n", listen); err != nil {
		return false, true
	}
	body, _ := io.ReadAll(io.LimitReader(c, 4096))
	running = strings.Contains(string(body), "openwrt-mcp")
	return running, !(running && strings.Contains(string(body), "throttle_persisted: false"))
}

// tailAudit returns the last n entries of the JSONL audit log, oldest first.
//
// The auditor has already redacted secret-looking values on the way in, so nothing further is
// stripped here -- doing it twice invites the two implementations to disagree about what
// counts as a secret. Args are dropped entirely: they are the bulkiest field and the least
// useful in a status pane.
func tailAudit(path string, n int) []auditRow {
	if n <= 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	// A ring buffer keeps this O(n) in memory no matter how large the log has grown.
	ring := make([]string, n)
	count := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		ring[count%n] = line
		count++
	}

	start, total := 0, count
	if total > n {
		start, total = count%n, n
	}
	out := make([]auditRow, 0, total)
	for i := 0; i < total; i++ {
		var e AuditEvent
		if json.Unmarshal([]byte(ring[(start+i)%n]), &e) != nil {
			continue
		}
		out = append(out, auditRow{
			Time: e.Time, Client: e.Client, Tool: e.Tool, Scope: e.Scope,
			Outcome: string(e.Outcome), Summary: e.Summary, Error: firstLine(e.Error),
		})
	}
	return out
}

// firstLine keeps a refusal's headline and drops the "grant it: ..." remedy that follows,
// which is actionable at a terminal and just noise in a table.
func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func writeStatusText(w io.Writer, r statusReport) error {
	state := "stopped"
	if r.Running {
		state = "running"
	}
	fmt.Fprintf(w, "openwrt-mcp %s -- %s on %s\n", r.Version, state, r.Listen)
	fmt.Fprintf(w, "%d paired client(s), %d policy/policies\n", len(r.Clients), len(r.Policies))
	if !r.ThrottlePersisted {
		fmt.Fprintln(w, "  the second-factor throttle is not reaching the disk: the daemon is counting in memory")
	}
	if r.BotAPI != telegramHost {
		fmt.Fprintf(w, "  the router's bot speaks to %s\n", r.BotAPI)
	}
	for _, rb := range r.Rollbacks {
		line := "  rollback " + rb.State + ": " + strings.Join(rb.Configs, ", ")
		if len(rb.Left) > 0 {
			line += " (not restored: " + strings.Join(rb.Left, ", ") + ")"
		}
		for _, c := range rb.Configs {
			if copied, ok := rb.Changed[c]; ok {
				if copied == "" {
					copied = "no copy saved"
				}
				line += " (replaced " + c + ", changed after the apply: " + copied + ")"
			}
		}
		fmt.Fprintf(w, "%s, %s\n", line, rb.Copy)
	}
	for _, c := range r.Clients {
		fmt.Fprintf(w, "  %s (%d policy/policies)\n", c.Name, c.Policies)
		if c.MFA.Factor != "none" {
			fmt.Fprintf(w, "    unlock factor %s: totp %s, pin %s\n", c.MFA.Factor,
				setOrNot(c.MFA.TOTPEnrolled, c.MFA.TOTPPending), setOrNot(c.MFA.PINSet, false))
		}
		if c.MFA.Failures > 0 {
			fmt.Fprintf(w, "    failed tries on record: %d\n", c.MFA.Failures)
		}
	}
	for _, p := range r.Policies {
		exp := "never"
		if p.Expires != "" {
			exp = p.Expires
			if p.Expired {
				exp += " (EXPIRED)"
			}
		}
		fmt.Fprintf(w, "  %s: %s on %s, %d/min, expires %s\n",
			p.Client, strings.Join(p.Tools, ","), strings.Join(p.Scopes, " "), p.MaxPerMin, exp)
	}
	for _, a := range r.Audit {
		fmt.Fprintf(w, "  %s %-7s %-12s %s\n", a.Time, a.Outcome, a.Tool, a.Scope)
	}
	return nil
}

func setOrNot(set, pending bool) string {
	switch {
	case set:
		return "set"
	case pending:
		return "pending activation"
	}
	return "not set"
}
