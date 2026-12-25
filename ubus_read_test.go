package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const ubusReadAll = "config policy\n\toption client 'a'\n\tlist tools 'ubus_read'\n\tlist scopes '*'\n"

type ubusReadCall struct {
	object, method string
	args           map[string]any
}

func (c ubusReadCall) input() map[string]any {
	in := map[string]any{"object": c.object, "method": c.method}
	if c.args != nil {
		in["args"] = c.args
	}
	return in
}

// recordUbus puts a ubus on PATH that writes its arguments to a file, one to a line, and answers body.
func recordUbus(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "argv")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + file + "'\ncat <<'ENDOFBODY'\n" + body + "\nENDOFBODY\n"
	if err := os.WriteFile(filepath.Join(dir, "ubus"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return file
}

// ubusRan is the arguments of the last ubus run, or nil when none ran.
func ubusRan(t *testing.T, argvFile string) []string {
	t.Helper()
	b, err := os.ReadFile(argvFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func TestUbusReadAnswersEveryReadOnItsList(t *testing.T) {
	for _, c := range []ubusReadCall{
		{"system", "board", nil},
		{"system", "info", nil},
		{"network.interface", "dump", nil},
		{"network.interface.lan", "status", nil},
		{"network.interface.wg_home-1", "status", nil},
		{"network.device", "status", nil},
		{"network.device", "status", map[string]any{"name": "br-lan"}},
		{"iwinfo", "devices", nil},
		{"iwinfo", "info", map[string]any{"device": "phy1-ap0"}},
		{"iwinfo", "assoclist", map[string]any{"device": "phy1-ap0", "mac": "02:00:00:00:00:01"}},
		{"dhcp", "ipv6leases", nil},
		{"luci-rpc", "getDHCPLeases", map[string]any{"family": 4}},
		{"luci-rpc", "getHostHints", nil},
		{"luci-rpc", "getNetworkDevices", nil},
		{"rc", "list", map[string]any{"name": "dnsmasq", "skip_running_check": true}},
		{"netryx", "status", nil},
		{"netryx", "devices", nil},
		{"netryx", "rules", nil},
		{"netryx", "alerts", nil},
		{"netryx", "apps", map[string]any{"mac": "02:00:00:00:00:01"}},
		{"netryx", "usage", map[string]any{"mac": "02:00:00:00:00:01"}},
	} {
		argv := recordUbus(t, `{"answered":true}`)
		s, _ := newToolRig(t, ubusReadAll)
		out, isErr := callTool(t, s, "a", "ubus_read", c.input())
		if isErr || !strings.Contains(out, "answered") {
			t.Errorf("%s.%s %v is a read and was not answered: %q", c.object, c.method, c.args, out)
			continue
		}
		ran := ubusRan(t, argv)
		if len(ran) < 3 || !reflect.DeepEqual(ran[:3], []string{"call", c.object, c.method}) {
			t.Errorf("%s.%s ran ubus %q", c.object, c.method, ran)
			continue
		}
		if len(c.args) == 0 {
			if len(ran) != 3 {
				t.Errorf("%s.%s passed arguments nobody gave: %q", c.object, c.method, ran)
			}
			continue
		}
		want, _ := json.Marshal(c.args)
		if len(ran) != 4 || ran[3] != string(want) {
			t.Errorf("%s.%s ran ubus %q, want the arguments %s", c.object, c.method, ran, want)
		}
	}
}

// refusedRead requires c to be refused with a reason that holds why, and ubus never to have run.
func refusedRead(t *testing.T, c ubusReadCall, why string) {
	t.Helper()
	argv := recordUbus(t, "{}")
	s, _ := newToolRig(t, ubusReadAll)
	out, isErr := callTool(t, s, "a", "ubus_read", c.input())
	if !isErr || !strings.Contains(out, why) {
		t.Errorf("%s.%s %v: want a refusal saying %q, got %q", c.object, c.method, c.args, why, out)
	}
	if ran := ubusRan(t, argv); ran != nil {
		t.Errorf("%s.%s %v was refused and ubus still ran: %q", c.object, c.method, c.args, ran)
	}
}

func TestUbusReadRefusesWhatIsNotOnItsList(t *testing.T) {
	for _, c := range []ubusReadCall{
		{"system", "reboot", nil},
		{"system", "sysupgrade", nil},
		{"system", "boards", nil},
		{"rc", "init", map[string]any{"name": "dnsmasq", "action": "stop"}},
		{"file", "exec", map[string]any{"command": "/bin/sh"}},
		{"file", "read", map[string]any{"path": "/etc/shadow"}},
		{"uci", "set", nil},
		{"uci", "get", map[string]any{"config": "wireless"}},
		{"service", "list", nil},
		{"iwinfo", "scan", map[string]any{"device": "phy1-ap0"}},
		{"network", "reload", nil},
		{"network.interface", "down", nil},
		{"network.interface.lan", "down", nil},
		{"network.interface.lan", "dump", nil},
		{"network.interface.lan.x", "status", nil},
		{"network.interface.", "status", nil},
		{"network.wireless", "status", nil},
		{"netryx", "block", nil},
		{"SYSTEM", "board", nil},
		{"iwinfo", "*", nil},
	} {
		refusedRead(t, c, "is not a read")
	}
}

func TestUbusReadRefusesAnArgumentItsMethodDoesNotTake(t *testing.T) {
	for _, c := range []ubusReadCall{
		{"system", "board", map[string]any{"x": "y"}},
		{"iwinfo", "info", map[string]any{"device": "phy1-ap0", "ubus_rpc_session": "0"}},
		{"iwinfo", "info", map[string]any{"device": 5}},
		{"iwinfo", "info", map[string]any{"device": []any{"phy1-ap0"}}},
		{"iwinfo", "info", map[string]any{"device": nil}},
		{"iwinfo", "info", map[string]any{"device": ""}},
		{"iwinfo", "info", map[string]any{"device": "-x"}},
		{"iwinfo", "info", map[string]any{"device": "a b"}},
		{"iwinfo", "info", map[string]any{"device": "../x"}},
		{"iwinfo", "info", map[string]any{"device": strings.Repeat("a", 65)}},
		{"rc", "list", map[string]any{"name": "dnsmasq", "action": "stop"}},
		{"rc", "list", map[string]any{"skip_running_check": "true"}},
		{"luci-rpc", "getDHCPLeases", map[string]any{"family": 4.5}},
		{"luci-rpc", "getDHCPLeases", map[string]any{"family": "4"}},
		{"luci-rpc", "getDHCPLeases", map[string]any{"family": 1 << 21}},
	} {
		refusedRead(t, c, "argument")
	}
}

// rpcd asks whether a service runs by running its init script with "running", for every script there is
// when none is named. The tool asks that of one named service, and of the rest only what the files say.
func TestUbusReadNeverRunsEveryInitScript(t *testing.T) {
	for _, c := range []struct {
		args map[string]any
		want string
	}{
		{nil, `{"skip_running_check":true}`},
		{map[string]any{"skip_running_check": false}, `{"skip_running_check":true}`},
		{map[string]any{"name": "dnsmasq"}, `{"name":"dnsmasq"}`},
		{map[string]any{"name": "dnsmasq", "skip_running_check": false}, `{"name":"dnsmasq","skip_running_check":false}`},
	} {
		argv := recordUbus(t, "{}")
		s, _ := newToolRig(t, ubusReadAll)
		out, isErr := callTool(t, s, "a", "ubus_read", ubusReadCall{"rc", "list", c.args}.input())
		if ran := ubusRan(t, argv); isErr || len(ran) != 4 || ran[3] != c.want {
			t.Errorf("rc.list %v ran ubus %q, want the arguments %s: %q", c.args, ran, c.want, out)
		}
	}
}

// The list is what the program holds, not what a test remembers: every entry is asked once, and the
// number is stated, so an entry added without a look at this file goes red.
func TestUbusReadListIsTheOneReviewed(t *testing.T) {
	if len(ubusReads) != 19 {
		t.Errorf("the list has %d reads and 19 were reviewed: does the new one change nothing, start nothing and answer no secret?", len(ubusReads))
	}
	for _, name := range ubusReadNames() {
		object, method, _ := splitUbusScope(strings.ReplaceAll(name, "*", "lan"))
		if _, ok := ubusReadArgs(object, method); !ok {
			t.Errorf("%s is on the list and cannot be called", name)
		}
		if r := humanOnlyRefusal("ubus_call", []string{object + "." + method}); r != "" {
			t.Errorf("%s is on the list and only the owner may call it: %s", name, r)
		}
	}
}

func TestUbusReadUnderAnApprovalSection(t *testing.T) {
	const appr = "config approval 'appr'\n\toption client 'a'\n\toption approver 'owner'\n\n"
	board := ubusReadCall{"system", "board", nil}

	recordUbus(t, "{}")
	s, _ := newToolRig(t, appr+ubusReadAll+"\toption approval 'appr'\n")
	if out, isErr := callTool(t, s, "a", "ubus_read", board.input()); isErr || strings.Contains(out, "HELD") {
		t.Errorf("a read of a client with an approval section was not answered: %q", out)
	}

	argv := recordUbus(t, "{}")
	s, _ = newToolRig(t, appr+ubusReadAll+"\toption approval 'appr'\n\tlist mfa_tools '*'\n\toption mfa_factor 'pin'\n")
	if out, isErr := callTool(t, s, "a", "ubus_read", board.input()); !isErr || ubusRan(t, argv) != nil {
		t.Errorf("a policy that asks the second factor for everything let a read through without it: %q", out)
	}

	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte(appr+ubusReadAll+"\toption approval 'appr'\n\toption hold '1'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(cfg); err == nil || !strings.Contains(err.Error(), "holds ubus_read") {
		t.Errorf("a policy that holds a read for approval loaded: %v", err)
	}
}

func TestUbusReadNeedsItsOwnGrant(t *testing.T) {
	for _, c := range []struct {
		tools, scope string
		tool         string
		call         ubusReadCall
		ok           bool
	}{
		{"ubus_call", "*", "ubus_read", ubusReadCall{"system", "board", nil}, false},
		{"ubus_read", "system.board", "ubus_read", ubusReadCall{"system", "board", nil}, true},
		{"ubus_read", "system.board", "ubus_read", ubusReadCall{"system", "info", nil}, false},
		{"ubus_read", "*", "ubus_call", ubusReadCall{"system", "board", nil}, false},
		{"ubus_read", "network.*", "ubus_read", ubusReadCall{"network.interface.lan", "status", nil}, false},
		{"ubus_read", "network.interface.*.status", "ubus_read", ubusReadCall{"network.interface.lan", "status", nil}, true},
	} {
		argv := recordUbus(t, "{}")
		s, _ := newToolRig(t, "config policy\n\toption client 'a'\n\tlist tools '"+c.tools+"'\n\tlist scopes '"+c.scope+"'\n")
		out, isErr := callTool(t, s, "a", c.tool, c.call.input())
		if ran := ubusRan(t, argv) != nil; isErr == c.ok || ran != c.ok {
			t.Errorf("%s on %q calling %s %s.%s: answered %v, ubus ran %v, want %v: %q",
				c.tools, c.scope, c.tool, c.call.object, c.call.method, !isErr, ran, c.ok, out)
		}
		if !c.ok && !strings.Contains(out, "denied: ") {
			t.Errorf("%s on %q calling %s: not refused by the policy: %q", c.tools, c.scope, c.tool, out)
		}
	}
}
