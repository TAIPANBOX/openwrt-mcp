package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// openwrt-mcp -- an MCP server hosted on an OpenWrt router.
// Copyright (c) 2026 Ian Williams
//
// Released under the MIT Licence. See the LICENSE file.

// The fork's releases are upstream's version plus a fourth number, the fork release:
// 0.5.0.2 is upstream 0.5.0 with this fork's second release on top (tag v0.5.0-taipanbox.2).
// Not "0.5.0-taipanbox.2": the package version is taken from this line, and apk accepts only
// digits, dots and its own suffixes, so that string would not build an .apk. 0.5.0.2 sorts
// after 0.5.0 for both apk and opkg, and before an upstream 0.5.1.
var version = "0.5.0.13"

const sourceURL = "https://github.com/GlassOnTin/openwrt-mcp"

const (
	defaultConfigPath = "/etc/config/openwrt-mcp"
	defaultStatePath  = "/etc/openwrt-mcp"
)

func randToken() string {
	b := make([]byte, 9)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprint(time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func main() {
	log.SetFlags(0)
	configPath := flag.String("config", defaultConfigPath, "path to the UCI config file")
	statePath := flag.String("state", defaultStatePath, "directory for tokens, audit log and pending state")
	socketPath := flag.String("socket", defaultHelperSocket, "the helper's Unix socket, between the two parts of the daemon")
	relayPath := flag.String("relay", defaultRelaySocket, "the listener's pipe to Telegram, for the router's own bot")
	flag.Usage = usage
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	switch args[0] {
	case "serve":
		// The listener (frontend.go): its own user, no capability, no program it may start. It
		// reads no file of the daemon's state: even the address it listens on comes from the helper.
		confineServe()
		hc := &helperClient{path: *socketPath}
		listen, err := hc.listen(30 * time.Second)
		must(err)
		startRelay(*relayPath, hc.botAPIAddr)
		must(newFrontend(hc).Serve(listen))

	case "helper":
		// The part that holds root (helper.go): every decision and every action, and no network.
		confine()
		s, err := NewServer(*configPath, *statePath)
		must(err)
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
		go func() {
			s.housekeep(stop, time.NewTicker(time.Minute).C)
			os.Exit(0)
		}()
		must(runHelper(s, *socketPath, *relayPath))

	case "pair":
		if len(args) != 2 {
			die("usage: openwrt-mcp pair <client-name>")
		}
		ts, err := LoadTokens(*statePath + "/tokens")
		must(err)
		raw, err := ts.Mint(args[1])
		must(err)
		// Printed once and never recoverable: only the SHA-256 digest is stored.
		fmt.Println(raw)

	case "unpair":
		if len(args) != 2 {
			die("usage: openwrt-mcp unpair <client-name>")
		}
		ts, err := LoadTokens(*statePath + "/tokens")
		must(err)
		fmt.Printf("revoked %d token(s) for %q\n", ts.Revoke(args[1]), args[1])

	case "clients":
		ts, err := LoadTokens(*statePath + "/tokens")
		must(err)
		for _, c := range ts.Clients() {
			fmt.Println(c)
		}

	case "allow":
		if len(args) != 5 {
			die("usage: openwrt-mcp allow <client> <tool[,tool...]> <scope-glob[ scope-glob...]> <duration|never>\n" +
				"  e.g. openwrt-mcp allow claude-code ubus_call 'network.* iwinfo.*' 30d")
		}
		must(appendPolicy(*configPath, args[1], args[2], args[3], args[4]))
		fmt.Printf("granted %s -> %s on '%s' for %s\nrestart to apply: /etc/init.d/openwrt-mcp restart\n",
			args[1], args[2], args[3], args[4])

	case "policies":
		cfg, err := LoadConfig(*configPath)
		must(err)
		if len(cfg.Policies) == 0 {
			fmt.Println("(none -- every gated tool is denied)")
		}
		for _, p := range cfg.Policies {
			exp := "never"
			if !p.Expires.IsZero() {
				exp = p.Expires.Format(time.RFC3339)
				if time.Now().After(p.Expires) {
					exp += " (EXPIRED)"
				}
			}
			state := ""
			if !p.Enabled {
				state = " [disabled]"
			}
			fmt.Printf("%s%s\n  tools:  %s\n  scopes: %s\n  rate:   %d/min\n  expires:%s\n",
				p.Client, state, strings.Join(p.Tools, ", "), strings.Join(p.Scopes, " "), p.MaxPerMin, exp)
		}

	case "mfa":
		// Enrolment is CLI-only for the same reason pair/allow are: the secret is credential
		// material, and nothing reachable over the network should be able to mint or read it.
		ms, err := LoadMFA(*statePath + "/mfa")
		must(err)
		sub := ""
		if len(args) > 1 {
			sub = args[1]
		}
		switch sub {
		case "enrol", "enroll":
			must(runMFAEnrol(os.Stdout, ms, *statePath, args[2:]))

		case "activate":
			must(runMFAActivate(os.Stdout, ms, args[2:], time.Now()))

		case "reset":
			must(runMFAReset(os.Stdout, ms, args[2:]))

		case "status", "":
			cfg, err := LoadConfig(*configPath)
			must(err)
			writeMFAStatus(os.Stdout, ms, cfg)

		default:
			die("usage: openwrt-mcp mfa enrol <client> [--qr] [--json] [--pending] | mfa activate <client> <code> | mfa reset <client> | mfa status")
		}

	case "pin":
		// The PIN is read from stdin and never from argv: argv is world-readable in /proc and
		// lands in shell history. It is checked and hashed in runPIN.
		if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 && len(args) > 1 && args[1] == "set" {
			fmt.Fprintln(os.Stderr, "reading the PIN from the terminal: it will be echoed. To keep it off the screen (bash, zsh):\n"+
				"  read -rs PIN; printf '%s\\n' \"$PIN\" | openwrt-mcp pin set "+strings.Join(args[2:], " "))
		}
		must(runPIN(os.Stdout, os.Stdin, *statePath, args[1:]))

	case "owner-bot":
		// The router's own bot (ownbot.go): its token is read from stdin, never from argv.
		must(runOwnerBot(os.Stdout, os.Stdin, *statePath, args[1:]))

	case "status":
		// Backs the router's own web UI via the oui-httpd RPC module; --json is the
		// machine-readable form of exactly what the text output shows.
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "emit JSON")
		lines := fs.Int("audit", 20, "how many recent audit entries to include (0 for none)")
		must(fs.Parse(args[1:]))
		must(runStatus(*configPath, *statePath, *lines, *asJSON))

	case "version":
		fmt.Printf("openwrt-mcp %s\n", version)

	default:
		die("unknown command %q", args[0])
	}
}

// appendPolicy adds a policy block to the UCI config. Grant management is CLI-only and is
// deliberately not exposed as an MCP tool, so there is no tool for a policy to cover and
// therefore no self-escalation path through the policy system itself.
func appendPolicy(configPath, client, tools, scopes, duration string) error {
	var expires string
	if duration != "never" {
		d, err := parseDuration(duration)
		if err != nil {
			return err
		}
		expires = time.Now().Add(d).Format(time.RFC3339)
	}
	var b strings.Builder
	b.WriteString("\nconfig policy\n")
	fmt.Fprintf(&b, "\toption client\t'%s'\n", client)
	for _, t := range strings.Split(tools, ",") {
		if t = strings.TrimSpace(t); t != "" {
			fmt.Fprintf(&b, "\tlist tools\t'%s'\n", t)
		}
	}
	for _, sc := range strings.Fields(scopes) {
		fmt.Fprintf(&b, "\tlist scopes\t'%s'\n", sc)
	}
	if expires != "" {
		fmt.Fprintf(&b, "\toption expires\t'%s'\n", expires)
	}
	b.WriteString("\toption enabled\t'1'\n")

	f, err := os.OpenFile(configPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(b.String())
	return err
}

// parseDuration extends time.ParseDuration with 'd' for days, since grants are
// naturally expressed in days and Go's parser stops at hours.
func parseDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		var days float64
		if _, err := fmt.Sscanf(strings.TrimSuffix(s, "d"), "%f", &days); err != nil {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return time.Duration(days * 24 * float64(time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func usage() {
	fmt.Fprintf(os.Stderr, `openwrt-mcp %s -- an MCP server hosted on the router

  helper                                      run the daemon's root part (procd starts it)
  serve                                       run the daemon's listener, as openwrt-mcp (loopback only)
  pair     <client>                           mint a bearer token, printed once
  unpair   <client>                           revoke every token for a client
  clients                                     list paired clients
  allow    <client> <tools> <scopes> <dur>    grant a standing policy
  revoke                                      (edit %s and restart)
  policies                                    show current grants
  status   [--json] [--audit N]                daemon state, pairings, grants, recent audit
  mfa      enrol <client> [device] [--qr] [--json] [--pending]   optional TOTP second factor
           activate <client> <code> | status                      (--pending enrols into mfa.pending)
           reset <client>                                         clear a client's failed tries
  pin      set <client> | clear <client>      owner PIN as a second factor (set reads stdin)
  owner-bot set | bind | status | clear       the router's own bot, where the owner approves (set reads stdin)
  version

Reach it from a workstation with:
  ssh -N -L 8730:127.0.0.1:8730 root@router
`, version, defaultConfigPath)
	flag.PrintDefaults()
}

func must(err error) {
	if err != nil {
		log.Fatalf("openwrt-mcp: %v", err)
	}
}

func die(format string, a ...any) {
	log.Fatalf("openwrt-mcp: "+format, a...)
}
