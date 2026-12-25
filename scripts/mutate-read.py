#!/usr/bin/env python3
"""mutate-read.py -- break ubus_read on purpose, and require a named test to notice.

Each mutant would let the tool that only looks change something, answer a secret, or reach past its grant,
without a word. The runner is mutate-rollback.py's: every named test passes on the unmutated code first, a
mutant's text is in its file exactly once, it builds, and its test fails on an assertion.

    ./scripts/mutate-read.py            every mutant
    ./scripts/mutate-read.py 3 7        just those, by number
"""
import importlib.util
import os

LIST = "TestUbusReadRefusesWhatIsNotOnItsList"
ARGS = "TestUbusReadRefusesAnArgumentItsMethodDoesNotTake"
READS = "TestUbusReadAnswersEveryReadOnItsList"
INIT = "TestUbusReadNeverRunsEveryInitScript"
GRANT = "TestUbusReadNeedsItsOwnGrant"

# (what it breaks, file, the text, what it becomes, the test that must go red)
MUTANTS = [
    ("anything is a read", "ubus_read.go", "\tif !ok {\n\t\treturn callShape{refusal: fmt.Sprintf(\"denied: %q.%q is not",
     "\tif !ok && false {\n\t\treturn callShape{refusal: fmt.Sprintf(\"denied: %q.%q is not", LIST),
    ("a reboot is on the list", "ubus_read.go", '"system.info":                nil,',
     '"system.info": nil, "system.reboot": nil,', LIST),
    ("a Wi-Fi scan is on the list", "ubus_read.go", '"iwinfo.devices":             nil,',
     '"iwinfo.devices": nil, "iwinfo.scan": {"device": argName},', LIST),
    ("every method of an interface is a read", "ubus_read.go", 'ubusReads[iface+"*."+method]\n\t\treturn args, ok',
     'ubusReads[iface+"*."+method]\n\t\treturn args, ok || true', LIST),
    ("an interface's name holds a dot", "ubus_read.go", 'name != "" && !strings.Contains(name, ".")', 'name != ""', LIST),
    ("an interface has no name", "ubus_read.go", 'ok && name != "" &&', "ok &&", LIST),
    ("an argument the method does not take is passed", "ubus_read.go", "!ok || !t.accepts(in.Args[k])",
     "ok && !t.accepts(in.Args[k])", ARGS),
    ("an argument's value is not looked at", "ubus_read.go", "!ok || !t.accepts(in.Args[k])", "!ok || false && !t.accepts(nil)", ARGS),
    ("a name begins with a dash", "ubus_read.go", " || !isAlnum(s[0])", "", ARGS),
    ("a name holds any character", "ubus_read.go", 'if !isAlnum(s[i]) && !strings.ContainsRune("._-:@", rune(s[i])) {',
     "if false {", ARGS),
    ("a name is as long as it likes", "ubus_read.go", " || len(s) > maxReadArg", "", ARGS),
    ("a number has a fraction", "ubus_read.go", "f == math.Trunc(f) && ", "math.Trunc(f) <= f+1 && ", ARGS),
    ("a switch is text", "ubus_read.go", "\t\t_, ok := v.(bool)\n\t\treturn ok", "\t\t_, ok := v.(bool)\n\t\treturn ok || v != nil", ARGS),
    ("the arguments are dropped", "tools.go", "ubusCall(ctx, ubusReadSent(in))",
     "ubusCall(ctx, ubusReadSent(ubusCallIn{Object: in.Object, Method: in.Method}))", READS),
    ("every init script is run", "tools.go", "ubusCall(ctx, ubusReadSent(in))", "ubusCall(ctx, in)", INIT),
    ("a check asked for in so many words runs every init script", "ubus_read.go",
     'in.Method == "list" && !named {', 'in.Method == "list" && !named && len(in.Args) == 0 {', INIT),
    ("a number is as large as it likes", "ubus_read.go", " && math.Abs(f) <= 1<<20", "", ARGS),
    ("a read can be held for approval", "approval.go", 'heldTools     = map[string]bool{"uci_apply": true,',
     'heldTools     = map[string]bool{"uci_apply": true, "ubus_read": true,', "TestUbusReadUnderAnApprovalSection"),
    ("the list grew unseen", "ubus_read.go", '"dhcp.ipv6leases":            nil,',
     '"dhcp.ipv6leases": nil, "dhcp.ipv4leases": nil,', "TestUbusReadListIsTheOneReviewed"),
    ("no grant is asked for", "tools.go", 'ungated = map[string]bool{"ubus_list": true,',
     'ungated = map[string]bool{"ubus_list": true, "ubus_read": true,', GRANT),
    ("a grant reaches a neighbouring object", "config.go", ' && tool != "ubus_read" {', " {", GRANT),
]

if __name__ == "__main__":
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mutate-rollback.py")
    spec = importlib.util.spec_from_file_location("runner", path)
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    runner.MUTANTS, runner.NAME = MUTANTS, "mutate-read"
    runner.main()
