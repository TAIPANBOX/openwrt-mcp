package main

// The rollback of uci_apply under the worst moments: a cut between any two steps, two applies at
// once, a full disk, a batch that fails half way, a restore that fails, a record that does not read.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// cutRig is rollbackRig with a uci that behaves as the router's does where it matters here: set and
// delete leave a staged file in ctl/staged, commit writes the config and drops it, revert drops it.
// Before and after every command that changes something, the whole of the router's disk (the state
// directory, the configs) and the staged files are copied into ctl/images: each copy is what the
// router would be left with if the power or the helper went at that moment.
type cutRig struct {
	*rollbackRig
	staged, images, calls string
}

func newCutRig(t *testing.T) *cutRig {
	t.Helper()
	r := &cutRig{rollbackRig: newRollbackRig(t)}
	r.staged = filepath.Join(r.ctl, "staged")
	r.images = filepath.Join(r.ctl, "images")
	r.calls = filepath.Join(r.ctl, "calls")
	for _, d := range []string{r.staged, r.images, r.stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(r.cfgDir, "network"), []byte("original network\n"), 0o644)
	os.WriteFile(filepath.Join(r.cfgDir, "firewall"), []byte("original firewall\n"), 0o644)
	uci := `#!/bin/sh
img() {
	[ -e "` + r.ctl + `/no-images" ] && return
	n=$(cat "` + r.ctl + `/n" 2>/dev/null || echo 100); n=$((n+1)); echo $n > "` + r.ctl + `/n"
	d="` + r.images + `/$n-$1"; mkdir -p "$d"
	cp -Rp "` + r.stateDir + `" "$d/state"; cp -Rp "` + r.cfgDir + `" "$d/cfg"; cp -Rp "` + r.staged + `" "$d/staged"
}
echo "$*" >> "` + r.calls + `"
cmd=$1
case "$cmd" in
	changes) for f in "` + r.staged + `"/*; do [ -f "$f" ] && cat "$f"; done; exit 0 ;;
	show) exit 0 ;;
	set|delete)
		cfg=${2%%.*}
		img before-$cmd-$cfg
		while [ -e "` + r.ctl + `/hold-set" ]; do sleep 0.05; done
		if [ -e "` + r.ctl + `/fail-set-$cfg" ]; then echo "uci: forced failure" >&2; exit 1; fi
		echo "$2" >> "` + r.staged + `/$cfg"
		img after-$cmd-$cfg ;;
	commit)
		img before-commit-$2
		if [ -e "` + r.ctl + `/fail-commit-$2" ]; then echo "uci: forced failure" >&2; exit 1; fi
		if [ -f "` + r.staged + `/$2" ]; then echo "changed $2" > "` + r.cfgDir + `/$2"; rm "` + r.staged + `/$2"; fi
		img after-commit-$2 ;;
	revert)
		img before-revert-$2
		if [ -e "` + r.ctl + `/fail-revert" ]; then echo "uci: forced failure" >&2; exit 1; fi
		rm -f "` + r.staged + `/$2" ;;
esac
exit 0
`
	ubus := `#!/bin/sh
if [ -e "` + r.ctl + `/fail-ubus" ]; then echo "ubus: forced failure" >&2; exit 1; fi
if [ ! -e "` + r.ctl + `/no-images" ]; then
	n=$(cat "` + r.ctl + `/n" 2>/dev/null || echo 100); n=$((n+1)); echo $n > "` + r.ctl + `/n"
	d="` + r.images + `/$n-ubus"; mkdir -p "$d"
	cp -Rp "` + r.stateDir + `" "$d/state"; cp -Rp "` + r.cfgDir + `" "$d/cfg"; cp -Rp "` + r.staged + `" "$d/staged"
fi
exit 0
`
	bin := filepath.Join(filepath.Dir(r.stateDir), "bin")
	for name, body := range map[string]string{"uci": uci, "ubus": ubus} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

var twoConfigs = uciApplyIn{Timeout: 600, Changes: []UCIChange{
	{Config: "network", Section: "lan", Option: "ipaddr", Value: "10.0.0.1"},
	{Config: "firewall", Section: "zone", Option: "input", Value: "ACCEPT"},
}}

func (r *cutRig) unchanged(t *testing.T) (bad []string) {
	t.Helper()
	for _, c := range []string{"network", "firewall"} {
		b, err := os.ReadFile(filepath.Join(r.cfgDir, c))
		if err != nil || string(b) != "original "+c+"\n" {
			bad = append(bad, fmt.Sprintf("%s is %q (%v)", c, b, err))
		}
	}
	es, _ := os.ReadDir(r.staged)
	for _, e := range es {
		bad = append(bad, "a staged change is left in "+e.Name())
	}
	return bad
}

// everyImageRecovers puts each copy back on the disk, as a restart would find it, starts a daemon over
// it and requires the router to end with its old configs and nothing staged. A power cut loses the
// staged files, which live in RAM; a helper that only restarts keeps them.
func (r *cutRig) everyImageRecovers(t *testing.T) {
	t.Helper()
	es, err := os.ReadDir(r.images)
	if err != nil || len(es) == 0 {
		t.Fatalf("no images to recover from: %v", err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	r.flag(t, "no-images")
	for _, name := range names {
		for _, powerCut := range []bool{true, false} {
			for _, d := range []string{r.stateDir, r.cfgDir, r.staged} {
				os.RemoveAll(d)
				src := map[string]string{r.stateDir: "state", r.cfgDir: "cfg", r.staged: "staged"}[d]
				if out, err := run(context.Background(), 0, "cp", "-Rp", filepath.Join(r.images, name, src), d); err != nil {
					t.Fatal(err, out)
				}
			}
			if powerCut {
				os.RemoveAll(r.staged)
				os.MkdirAll(r.staged, 0o700)
			}
			s := r.server(t)
			if bad := r.unchanged(t); len(bad) != 0 {
				t.Errorf("cut at %s (power cut %v), then a restart: %s", name, powerCut, strings.Join(bad, "; "))
			}
			s.mu.Lock()
			left := len(s.pending)
			s.mu.Unlock()
			if left != 0 {
				t.Errorf("cut at %s: %d applies still pending after the restart", name, left)
			}
		}
	}
}

func TestACutBetweenAnyTwoStepsEndsRolledBackOrUnchanged(t *testing.T) {
	for name, fail := range map[string]string{"an apply that succeeds": "", "a batch that fails at staging": "fail-set-firewall",
		"a batch that fails at its second commit": "fail-commit-firewall", "an apply that rolls back": "rollback"} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			s := r.server(t)
			if fail != "" && fail != "rollback" {
				r.flag(t, fail)
			}
			_, _, err := s.uciApply(context.Background(), twoConfigs)
			if (err != nil) != strings.HasPrefix(fail, "fail-") {
				t.Fatalf("apply: %v", err)
			}
			if fail == "rollback" {
				s.mu.Lock()
				var token string
				for k := range s.pending {
					token = k
				}
				s.mu.Unlock()
				s.rollback(token, "timeout")
			}
			// A batch that failed has left the router as it was, without waiting for any restart.
			if strings.HasPrefix(fail, "fail-") {
				if bad := r.unchanged(t); len(bad) != 0 {
					t.Errorf("after the failed apply: %s", strings.Join(bad, "; "))
				}
			}
			os.Remove(filepath.Join(r.ctl, fail))
			r.everyImageRecovers(t)
		})
	}
}

// The end of an apply is such a moment too: armed, not confirmed, and then the power goes.
func TestTheLastMomentOfAnApplyIsRolledBack(t *testing.T) {
	r := newCutRig(t)
	s := r.server(t)
	if _, _, err := s.uciApply(context.Background(), twoConfigs); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(r.stateDir, "pending.json"))
	var list []struct {
		State string `json:"state"`
	}
	if err != nil || json.Unmarshal(b, &list) != nil || len(list) != 1 || list[0].State != "armed" {
		t.Fatalf("the record of an armed apply is %s (%v), want state armed", b, err)
	}
	s.mu.Lock()
	for _, p := range s.pending {
		p.timer.Stop()
	}
	s.mu.Unlock()
	r.flag(t, "no-images")
	r.server(t)
	if bad := r.unchanged(t); len(bad) != 0 {
		t.Fatalf("after a restart: %v", bad)
	}
}

// A second apply while the first is still staging is refused at once, and stages nothing.
func TestASecondApplyIsRefusedWhileOneIsStaging(t *testing.T) {
	r := newCutRig(t)
	s := r.server(t)
	r.flag(t, "no-images")
	r.flag(t, "hold-set")
	first := make(chan error, 1)
	go func() {
		_, _, err := s.uciApply(context.Background(), oneChange)
		first <- err
	}()
	waitFor(t, "the first apply to reach uci set", 10*time.Second, func() bool {
		b, _ := os.ReadFile(r.calls)
		return strings.Contains(string(b), "set network")
	})
	second := make(chan error, 1)
	go func() {
		_, _, err := s.uciApply(context.Background(), uciApplyIn{Timeout: 600, Changes: twoConfigs.Changes[1:]})
		second <- err
	}()
	select {
	case err := <-second:
		if err == nil || !strings.Contains(err.Error(), "in progress") {
			t.Errorf("the second apply: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("the second apply was let in: it did not return while the first was staging")
	}
	os.Remove(filepath.Join(r.ctl, "hold-set"))
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(r.calls); strings.Contains(string(b), "set firewall") {
		t.Errorf("the second apply staged:\n%s", b)
	}
}

// An approval that meets an apply in progress is refused before a code is looked at: the record
// stays held and can be approved again.
func TestAnApprovalDuringAnApplyIsRefusedAndKeepsTheRecord(t *testing.T) {
	r := newApRig(t, "")
	id := r.holdPortForward()
	a := r.action(id)
	os.WriteFile(filepath.Join(r.ctl, "hold-set"), nil, 0o644)
	defer os.Remove(filepath.Join(r.ctl, "hold-set"))
	first := make(chan error, 1)
	go func() {
		_, _, err := r.s.uciApply(context.Background(), uciApplyIn{Timeout: 600, Changes: []UCIChange{
			{Config: "network", Section: "lan", Option: "ipaddr", Value: "10.0.0.1"}}})
		first <- err
	}()
	waitFor(t, "the apply to reach uci set", 10*time.Second, func() bool { return len(r.staged()) > 0 })
	code := r.code(time.Now())
	done := make(chan string, 1)
	go func() {
		out, _ := r.approve("owner", id, a.Hash, apPIN, code)
		done <- out
	}()
	select {
	case out := <-done:
		if !strings.Contains(out, "being applied") {
			t.Errorf("the approval: %q", out)
		}
	case <-time.After(5 * time.Second):
		t.Error("the approval was let in beside an apply in progress")
	}
	os.Remove(filepath.Join(r.ctl, "hold-set"))
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if st := r.status(id); st.Status != "held" || r.failures() != 0 {
		t.Errorf("the record is %s, failures %d", st.Status, r.failures())
	}
}

// A record that cannot be written means no rollback after a power cut, so nothing is applied.
func TestAFullDiskAppliesNothing(t *testing.T) {
	for name, fill := range map[string]func(t *testing.T, r *cutRig){
		"the record cannot be written": func(t *testing.T, r *cutRig) {
			// A directory where the record goes: the rename onto it fails, as a write on a full disk does.
			if err := os.MkdirAll(filepath.Join(r.stateDir, "pending.json", "x"), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"nothing can be synced": func(t *testing.T, r *cutRig) {
			old := syncFile
			syncFile = func(*os.File) error { return fmt.Errorf("no space left on device") }
			t.Cleanup(func() { syncFile = old })
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCutRig(t)
			s := r.server(t)
			r.flag(t, "no-images")
			fill(t, r)
			_, _, err := s.uciApply(context.Background(), twoConfigs)
			if err == nil || !strings.Contains(err.Error(), "nothing was applied") {
				t.Errorf("err = %v", err)
			}
			if bad := r.unchanged(t); len(bad) != 0 {
				t.Errorf("after the refusal: %v", bad)
			}
			if b, _ := os.ReadFile(r.calls); strings.Contains(string(b), "commit") {
				t.Errorf("committed:\n%s", b)
			}
			if es, _ := os.ReadDir(filepath.Join(r.stateDir, "rollback")); len(es) != 0 {
				t.Errorf("a refused apply left %d snapshots", len(es))
			}
			s.mu.Lock()
			n := len(s.pending)
			s.mu.Unlock()
			if n != 0 {
				t.Errorf("%d applies pending after a refusal", n)
			}
		})
	}
}

func TestAFailedBatchRevertsEveryConfigItStaged(t *testing.T) {
	r := newCutRig(t)
	s := r.server(t)
	r.flag(t, "no-images")
	r.flag(t, "fail-set-firewall")
	// A change staged by someone else in a config this batch does not touch is not ours to drop; it
	// is refused at the start, and stays.
	other := filepath.Join(r.staged, "dhcp")
	os.WriteFile(other, []byte("dhcp.lan.start='9'\n"), 0o600)
	if _, _, err := s.uciApply(context.Background(), twoConfigs); err == nil {
		t.Fatal("applied over somebody else's staged change")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("somebody else's staged change was dropped")
	}
	os.Remove(other)
	if _, _, err := s.uciApply(context.Background(), twoConfigs); err == nil {
		t.Fatal("a failing batch was applied")
	}
	if bad := r.unchanged(t); len(bad) != 0 {
		t.Errorf("after the failed batch: %v", bad)
	}
}

func TestApplyRefusesWhenTheStagedChangesCannotBeRead(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	r.flag(t, "fail-changes")
	_, _, err := s.uciApply(context.Background(), oneChange)
	if err == nil || !strings.Contains(err.Error(), "cannot read what is uncommitted") {
		t.Fatalf("applied, or refused for another reason: %v", err)
	}
}

// fastRetries shortens the wait before a failed restore is tried again.
func fastRetries(t *testing.T) {
	t.Helper()
	first, max := rollbackRetryFirst, rollbackRetryMax
	rollbackRetryFirst, rollbackRetryMax = 50*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { rollbackRetryFirst, rollbackRetryMax = first, max })
}

func recordThere(r *rollbackRig) bool {
	_, err := os.Stat(filepath.Join(r.stateDir, "pending.json"))
	return err == nil
}

// A restore that fails keeps the record, is tried again, and cannot be confirmed away meanwhile.
func TestAFailedRollbackKeepsTheRecordAndIsRetried(t *testing.T) {
	fastRetries(t)
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	r.flag(t, "fail-ubus")
	s.rollback(token, "timeout")
	if !recordThere(r) {
		t.Fatal("the record of a rollback that failed is gone")
	}
	if _, _, err := s.uciConfirm(context.Background(), token); err == nil {
		t.Fatal("a half rolled back apply was confirmed")
	}
	if _, _, err := s.uciApply(context.Background(), oneChange); err == nil {
		t.Fatal("an apply went in over a rollback that has not finished")
	}
	os.Remove(filepath.Join(r.ctl, "fail-ubus"))
	waitFor(t, "the retry to finish the rollback", 10*time.Second, func() bool { return !recordThere(r) })
	if got := r.read(t); got != "original\n" {
		t.Errorf("config = %q", got)
	}
}

// And a restart in the middle keeps at it.
func TestAFailedRollbackIsRepeatedAfterARestart(t *testing.T) {
	fastRetries(t)
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	r.flag(t, "fail-ubus")
	s.rollback(token, "timeout")
	s.mu.Lock()
	for _, p := range s.pending {
		p.timer.Stop()
	}
	s.mu.Unlock()
	s2 := r.server(t) // still failing at start
	if !recordThere(r) || len(r.snapshots(t)) != 1 {
		t.Fatalf("after a restart while the restore still fails: record %v, snapshots %v", recordThere(r), r.snapshots(t))
	}
	if _, _, err := s2.uciApply(context.Background(), oneChange); err == nil {
		t.Fatal("an apply went in over an unfinished rollback after the restart")
	}
	os.Remove(filepath.Join(r.ctl, "fail-ubus"))
	waitFor(t, "the restarted daemon to finish the rollback", 10*time.Second, func() bool { return !recordThere(r) })
}

// A confirmation that cannot be recorded would be undone by the next restart, so it is refused and
// the timer keeps running.
func TestAConfirmThatCannotBeRecordedStaysArmed(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	old := syncFile
	syncFile = func(*os.File) error { return fmt.Errorf("no space left on device") }
	_, _, err := s.uciConfirm(context.Background(), token)
	syncFile = old
	if err == nil {
		t.Fatal("confirmed with nothing recorded")
	}
	s.mu.Lock()
	armed := len(s.pending) == 1
	s.mu.Unlock()
	if !armed || len(r.snapshots(t)) != 1 {
		t.Fatal("the rollback is no longer armed")
	}
	if _, _, err := s.uciConfirm(context.Background(), token); err != nil {
		t.Fatalf("once the disk writes again: %v", err)
	}
}

// A record that does not read is set aside and said, never skipped in silence.
func TestAnUnreadablePendingRecordIsSetAsideAndSaid(t *testing.T) {
	for _, body := range []string{"{not json", `[{"token":"x"}]`, `[null]`} {
		r := newRollbackRig(t)
		os.MkdirAll(r.stateDir, 0o700)
		os.WriteFile(filepath.Join(r.stateDir, "pending.json"), []byte(body), 0o600)
		r.server(t)
		kept, _ := filepath.Glob(filepath.Join(r.stateDir, "pending.json.unreadable-*"))
		if len(kept) != 1 {
			t.Errorf("%s: the record was not kept aside: %v", body, kept)
		}
		a, _ := os.ReadFile(filepath.Join(r.stateDir, "audit.jsonl"))
		if !strings.Contains(string(a), "could not be read") {
			t.Errorf("%s: nothing in the audit log:\n%s", body, a)
		}
		if got := r.read(t); got != "original\n" {
			t.Errorf("%s: config = %q", body, got)
		}
	}
}

// The record 0.5.0 wrote has no state: it is rolled back at start as before.
func TestTheRecordOfTheReleasedVersionIsRolledBack(t *testing.T) {
	r := newRollbackRig(t)
	os.MkdirAll(filepath.Join(r.stateDir, "rollback"), 0o700)
	snap := filepath.Join(r.stateDir, "rollback", "openwrt-mcp-rollback-AbC.tar.gz")
	if out, err := run(context.Background(), 0, "tar", "-czf", snap, "-C", r.cfgDir, "network"); err != nil {
		t.Fatal(err, out)
	}
	os.WriteFile(r.configPath, []byte("changed by apply\n"), 0o644)
	os.WriteFile(filepath.Join(r.stateDir, "pending.json"),
		[]byte(`[{"token":"AbC","snapshot":"`+snap+`","deadline":"2026-12-01T10:00:00Z","configs":["network"],"approved_for":"a"}]`), 0o600)
	r.server(t)
	if got := r.read(t); got != "original\n" {
		t.Errorf("config = %q", got)
	}
	if recordThere(r) {
		t.Error("the record stayed after a finished recovery")
	}
}

// The record is worth nothing if the archive it names is still in the cache when the power goes: the
// snapshot and its directory are synced before the record is written.
func TestTheSnapshotIsSyncedBeforeTheRecord(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	var synced []string
	old := syncFile
	syncFile = func(f *os.File) error { synced = append(synced, f.Name()); return f.Sync() }
	t.Cleanup(func() { syncFile = old })
	if _, _, err := s.uciApply(context.Background(), oneChange); err != nil {
		t.Fatal(err)
	}
	at := func(match func(string) bool) int {
		for i, n := range synced {
			if match(n) {
				return i
			}
		}
		return -1
	}
	snap := at(func(n string) bool { return strings.Contains(n, ".tar.gz") })
	dir := at(func(n string) bool { return n == filepath.Join(r.stateDir, "rollback") })
	record := at(func(n string) bool { return strings.Contains(n, "pending.json") })
	if snap < 0 || dir < 0 || record < 0 || snap > record || dir > record {
		t.Errorf("synced in this order: %v", synced)
	}
}
