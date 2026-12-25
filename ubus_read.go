package main

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
)

// ubus_read is a ubus call that can only look. What it may call is this closed list, not a guess from a
// method's name: a policy narrows the list and never widens it, so a gateway or a person that sees the
// tool's name knows that nothing on the router changes, whatever the grant says. ubus_call stays the way to
// everything else.
//
// A method joins the list only when it changes nothing, starts nothing on the air (iwinfo.scan does) and
// answers no secret: not network.wireless status (Wi-Fi keys), nor service.list (every service's command
// line and environment), nor anything of uci (uci_get redacts, ubus does not).

// readArg is the type of one argument of a read.
type readArg int

const (
	argName readArg = iota // a plain name: a device, a service, a MAC address
	argInt
	argBool
)

// ubusReads are the reads as object.method, each with the arguments it takes. A "*" stands for one part of
// an object's name, without a dot.
var ubusReads = map[string]map[string]readArg{
	"system.board":               nil,
	"system.info":                nil,
	"network.interface.dump":     nil,
	"network.interface.*.status": nil,
	"network.device.status":      {"name": argName},
	"iwinfo.devices":             nil,
	"iwinfo.info":                {"device": argName},
	"iwinfo.assoclist":           {"device": argName, "mac": argName},
	"dhcp.ipv6leases":            nil,
	"luci-rpc.getDHCPLeases":     {"family": argInt},
	"luci-rpc.getHostHints":      nil,
	"luci-rpc.getNetworkDevices": nil,
	"rc.list":                    {"name": argName, "skip_running_check": argBool},
	"netryx.status":              nil,
	"netryx.devices":             nil,
	"netryx.rules":               nil,
	"netryx.alerts":              nil,
	"netryx.apps":                {"mac": argName},
	"netryx.usage":               {"mac": argName},
}

// ubusReadArgs returns the arguments a read takes, and whether object and method are a read at all.
func ubusReadArgs(object, method string) (map[string]readArg, bool) {
	if !ubusNameOK(object, false) || !ubusNameOK(method, true) {
		return nil, false
	}
	if args, ok := ubusReads[object+"."+method]; ok {
		return args, true
	}
	const iface = "network.interface."
	if name, ok := strings.CutPrefix(object, iface); ok && name != "" && !strings.Contains(name, ".") {
		args, ok := ubusReads[iface+"*."+method]
		return args, ok
	}
	return nil, false
}

// maxReadArg bounds a name given to a read; an interface name is at most 15 characters and a MAC 17.
const maxReadArg = 64

func (a readArg) accepts(v any) bool {
	switch a {
	case argInt:
		f, ok := v.(float64)
		return ok && f == math.Trunc(f) && math.Abs(f) <= 1<<20
	case argBool:
		_, ok := v.(bool)
		return ok
	}
	s, ok := v.(string)
	if !ok || s == "" || len(s) > maxReadArg || !isAlnum(s[0]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isAlnum(s[i]) && !strings.ContainsRune("._-:@", rune(s[i])) {
			return false
		}
	}
	return true
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// ubusReadShape refuses, before any grant is read, what is not on the list and what its method does not take.
func ubusReadShape(in ubusCallIn) callShape {
	takes, ok := ubusReadArgs(in.Object, in.Method)
	if !ok {
		return callShape{refusal: fmt.Sprintf("denied: %q.%q is not a read this tool makes. It makes these and no other: %s",
			in.Object, in.Method, strings.Join(ubusReadNames(), ", "))}
	}
	for _, k := range orderedKeys(in.Args) {
		if t, ok := takes[k]; !ok || !t.accepts(in.Args[k]) {
			return callShape{refusal: fmt.Sprintf("denied: %s.%s does not take the argument %q with that value; it takes: %s",
				in.Object, in.Method, k, readArgsText(takes))}
		}
	}
	return callShape{scopes: []string{in.Object + "." + in.Method}, input: in}
}

// ubusReadSent is the call as it is made. rpcd answers rc.list by running each init script with "running",
// unless it is told not to: asked of one named service that is its status, asked of none it would run them
// all as root, so then the check is always skipped and the answer comes from the files.
func ubusReadSent(in ubusCallIn) ubusCallIn {
	if _, named := in.Args["name"]; in.Object == "rc" && in.Method == "list" && !named {
		in.Args = map[string]any{"skip_running_check": true}
	}
	return in
}

func ubusReadNames() []string { return orderedKeys(ubusReads) }

func readArgsText(takes map[string]readArg) string {
	if len(takes) == 0 {
		return "none"
	}
	kinds := map[readArg]string{argName: "a plain name", argInt: "a whole number", argBool: "true or false"}
	var out []string
	for _, k := range orderedKeys(takes) {
		out = append(out, k+" ("+kinds[takes[k]]+")")
	}
	return strings.Join(out, ", ")
}

func orderedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
