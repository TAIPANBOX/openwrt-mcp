package main

// What keeps a rollback from doing harm: a change made after the apply, a saved copy that does not
// read, a config that does not load, a symlink, a restart in the middle.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// holdSync stops the first sync of a name that matches until the returned release is called.
func holdSync(t *testing.T, match func(string) bool) (held chan struct{}, release func()) {
	t.Helper()
	held, gate := make(chan struct{}), make(chan struct{})
	var once, open sync.Once
	old := syncFile
	syncFile = func(f *os.File) error {
		if match(f.Name()) {
			first := false
			once.Do(func() { first = true })
			if first {
				close(held)
				<-gate
			}
		}
		return old(f)
	}
	release = func() { open.Do(func() { close(gate) }) }
	t.Cleanup(func() { release(); syncFile = old })
	return held, release
}

func waitHeld(t *testing.T, held chan struct{}) {
	t.Helper()
	select {
	case <-held:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reached the sync that is held")
	}
}

type recordRow struct {
	Token string   `json:"token"`
	State string   `json:"state"`
	Left  []string `json:"left"`
	Told  bool     `json:"told"`
}

func records(t *testing.T, stateDir string) []recordRow {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, "pending.json"))
	if os.IsNotExist(err) {
		return nil
	}
	var out []recordRow
	if err != nil || json.Unmarshal(b, &out) != nil {
		t.Fatalf("pending.json: %q (%v)", b, err)
	}
	return out
}

func noticeText(s *Server) string {
	s.noticeMu.Lock()
	defer s.noticeMu.Unlock()
	var out []string
	for _, n := range s.notices {
		out = append(out, n.text)
	}
	return strings.Join(out, "\n")
}

func stopTimers(s *Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.pending {
		if p.timer != nil {
			p.timer.Stop()
		}
	}
}

func auditText(t *testing.T, path string) string {
	t.Helper()
	b, _ := os.ReadFile(path)
	return string(b)
}

func writeRecord(t *testing.T, r *rollbackRig, list []pendingApply) {
	t.Helper()
	os.MkdirAll(filepath.Join(r.stateDir, "rollback"), 0o700)
	b, _ := json.Marshal(list)
	if err := os.WriteFile(filepath.Join(r.stateDir, "pending.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// saved writes a copy of the rig's config as it is now and returns its path.
func saved(t *testing.T, r *rollbackRig, name string) string {
	t.Helper()
	os.MkdirAll(filepath.Join(r.stateDir, "rollback"), 0o700)
	p := filepath.Join(r.stateDir, "rollback", "openwrt-mcp-rollback-"+name+".tar.gz")
	if out, err := run(context.Background(), 0, "tar", "-czf", p, "-C", r.cfgDir, "network"); err != nil {
		t.Fatal(err, out)
	}
	return p
}

// A uci_apply that arrives while an approved one is being applied is refused: the approval holds the
// same lock, up to its record.
func TestAnApplyDuringAnApprovedApplyIsRefused(t *testing.T) {
	r := newApRig(t, "")
	id := r.holdPortForward()
	a := r.action(id)
	code := r.code(time.Now())
	held, release := holdSync(t, func(n string) bool { return strings.Contains(n, ".tar.gz") })
	done := make(chan string, 1)
	go func() {
		out, _ := r.approve("owner", id, a.Hash, apPIN, code)
		done <- out
	}()
	waitHeld(t, held)
	second := make(chan error, 1)
	go func() {
		_, _, err := r.s.uciApply(context.Background(), uciApplyIn{Timeout: 600, Changes: []UCIChange{
			{Config: "network", Section: "lan", Option: "ipaddr", Value: "10.0.0.1"}}})
		second <- err
	}()
	select {
	case err := <-second:
		if err == nil || !strings.Contains(err.Error(), "in progress") {
			t.Errorf("an apply beside an approved one: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("an apply beside an approved one did not return")
	}
	release()
	<-done
}

// The timer that fires while a confirmation is being written undoes nothing: the agent is about to
// be told the change is permanent.
func TestATimerThatFiresWhileAConfirmationIsRecordedUndoesNothing(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	held, release := holdSync(t, func(n string) bool { return n == r.stateDir })
	confirmed := make(chan error, 1)
	go func() {
		_, _, err := s.uciConfirm(context.Background(), token)
		confirmed <- err
	}()
	waitHeld(t, held)
	fired := make(chan struct{})
	go func() {
		s.rollback(token, "timeout")
		close(fired)
	}()
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
	}
	release()
	if err := <-confirmed; err != nil {
		t.Fatal(err)
	}
	<-fired
	if got := r.read(t); got != "changed by apply\n" {
		t.Errorf("a confirmed change was undone: %q", got)
	}
}

func TestAChangeMadeAfterTheRestoreIsNotOverwritten(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	stopTimers(s)
	// The files go back and the reload fails; then somebody repairs by hand.
	r.flag(t, "fail-ubus")
	s.rollback(token, "timeout")
	stopTimers(s)
	if got := r.read(t); got != "original\n" {
		t.Fatalf("the first restore: %q", got)
	}
	os.WriteFile(r.configPath, []byte("edited by hand\n"), 0o644)
	os.Remove(filepath.Join(r.ctl, "fail-ubus"))
	s.rollback(token, "timeout")
	if got := r.read(t); got != "edited by hand\n" {
		t.Fatalf("a later edit was overwritten: %q", got)
	}
	recs := records(t, r.stateDir)
	if len(recs) != 1 || recs[0].State != "conflict" || len(recs[0].Left) != 1 || recs[0].Left[0] != "network" {
		t.Fatalf("record %+v", recs)
	}
	if kept, _ := filepath.Glob(filepath.Join(r.stateDir, "rollback", "kept-*")); len(kept) != 1 {
		t.Errorf("the saved copy was not kept: %v", r.snapshots(t))
	}
	if a := auditText(t, filepath.Join(r.stateDir, "audit.jsonl")); !strings.Contains(a, "NOT RESTORED: network") {
		t.Errorf("audit:\n%s", a)
	}
	if n := noticeText(s); !strings.Contains(n, "NOT RESTORED: network") {
		t.Errorf("notices: %q", n)
	}
	// A restart tries nothing and, not told yet, says it again; once told it says nothing.
	s2 := r.server(t)
	if got := r.read(t); got != "edited by hand\n" {
		t.Errorf("after a restart: %q", got)
	}
	if n := noticeText(s2); !strings.Contains(n, "NOT RESTORED: network") {
		t.Errorf("after a restart the owner is not told: %q", n)
	}
	s2.markTold(token)
	if n := noticeText(r.server(t)); n != "" {
		t.Errorf("told twice: %q", n)
	}
	if kept, _ := filepath.Glob(filepath.Join(r.stateDir, "rollback", "kept-*")); len(kept) != 1 {
		t.Errorf("a restart removed the kept copy: %v", r.snapshots(t))
	}
	// And it holds no other apply.
	if _, _, err := s2.uciApply(context.Background(), oneChange); err != nil {
		t.Errorf("a conflict holds the next apply: %v", err)
	}
}

func TestOnlyTheFileSomebodyElseChangedIsLeft(t *testing.T) {
	r := newCutRig(t)
	s := r.server(t)
	r.flag(t, "no-images")
	if _, _, err := s.uciApply(context.Background(), twoConfigs); err != nil {
		t.Fatal(err)
	}
	stopTimers(s)
	recs := records(t, r.stateDir)
	r.flag(t, "fail-ubus")
	s.rollback(recs[0].Token, "timeout")
	stopTimers(s)
	os.WriteFile(filepath.Join(r.cfgDir, "firewall"), []byte("edited by hand\n"), 0o644)
	os.Remove(filepath.Join(r.ctl, "fail-ubus"))
	os.Remove(r.calls)
	s.rollback(recs[0].Token, "timeout")
	for name, want := range map[string]string{"network": "original network\n", "firewall": "edited by hand\n"} {
		if b, _ := os.ReadFile(filepath.Join(r.cfgDir, name)); string(b) != want {
			t.Errorf("%s = %q, want %q", name, b, want)
		}
	}
	if calls, _ := os.ReadFile(r.calls); strings.Contains(string(calls), "revert firewall") {
		t.Errorf("the config left alone was reverted:\n%s", calls)
	}
}

// A cut before the change was hashed: the first restore puts the files back whatever they hold, and
// from then on what they were is known.
func TestAnInterruptedApplyIsRestoredOnceWhateverItHolds(t *testing.T) {
	fastRetries(t)
	r := newRollbackRig(t)
	snap := saved(t, r, "cut")
	writeRecord(t, r, []pendingApply{{Token: "cut", State: "intent", Snapshot: snap, Configs: []string{"network"},
		Before: map[string]string{"network": sum([]byte("original\n"))}}})
	os.WriteFile(r.configPath, []byte("half applied\n"), 0o644)
	r.flag(t, "fail-ubus")
	s := r.server(t)
	if got := r.read(t); got != "original\n" {
		t.Fatalf("the first restore: %q", got)
	}
	os.WriteFile(r.configPath, []byte("edited by hand\n"), 0o644)
	os.Remove(filepath.Join(r.ctl, "fail-ubus"))
	waitFor(t, "the retry to end", 10*time.Second, func() bool {
		recs := records(t, r.stateDir)
		return len(recs) == 1 && recs[0].State == "conflict"
	})
	if got := r.read(t); got != "edited by hand\n" {
		t.Errorf("a retry overwrote an edit: %q", got)
	}
	stopTimers(s)
}

func TestASavedCopyThatDoesNotReadIsGivenUp(t *testing.T) {
	fastRetries(t)
	r := newRollbackRig(t)
	snap := filepath.Join(r.stateDir, "rollback", "openwrt-mcp-rollback-bad.tar.gz")
	writeRecord(t, r, []pendingApply{{Token: "bad", State: "armed", Snapshot: snap, Configs: []string{"network"}}})
	os.WriteFile(snap, []byte("not a tarball"), 0o600)
	s := r.server(t)
	if recs := records(t, r.stateDir); len(recs) != 1 || recs[0].State != "reverting" {
		t.Fatalf("given up at the first try: %+v", recs)
	}
	waitFor(t, "the restore to be given up", 10*time.Second, func() bool {
		recs := records(t, r.stateDir)
		return len(recs) == 1 && recs[0].State == "failed"
	})
	_, _, err := s.uciApply(context.Background(), oneChange)
	if err == nil || !strings.Contains(err.Error(), "/etc/init.d/openwrt-mcp stop") {
		t.Errorf("the refusal does not say how to get out: %v", err)
	}
	if n := noticeText(s); !strings.Contains(n, "ROLLBACK FAILED for good") {
		t.Errorf("notices: %q", n)
	}
	s2 := r.server(t)
	if recs := records(t, r.stateDir); recs[0].State != "failed" {
		t.Errorf("after a restart: %+v", recs)
	}
	if n := noticeText(s2); !strings.Contains(n, "ROLLBACK FAILED for good") {
		t.Errorf("after a restart the owner is not told: %q", n)
	}
	if _, _, err := s2.uciApply(context.Background(), oneChange); err == nil {
		t.Error("an apply went in over a failed rollback")
	}
	if kept, _ := filepath.Glob(filepath.Join(r.stateDir, "rollback", "kept-*")); len(kept) != 1 {
		t.Errorf("the saved copy was not kept: %v", r.snapshots(t))
	}
}

func TestAPendingChangeIsRolledBackThoughTheConfigDoesNotLoad(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	r.applyAndEdit(t, s)
	stopTimers(s)
	cfg := filepath.Join(filepath.Dir(r.stateDir), "config")
	os.WriteFile(cfg, []byte("config server\n\toption bot_api_ca '/nowhere'\n"), 0o600)
	if _, err := NewServer(cfg, r.stateDir); err == nil {
		t.Fatal("the broken config loaded")
	}
	if got := r.read(t); got != "original\n" {
		t.Errorf("config = %q", got)
	}
	if a := auditText(t, filepath.Join(r.stateDir, "audit.jsonl")); !strings.Contains(a, "rolled back network") {
		t.Errorf("audit:\n%s", a)
	}
}

func TestWhatRecoveryDidGoesToTheConfiguredAuditLog(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	r.applyAndEdit(t, s)
	stopTimers(s)
	log := filepath.Join(filepath.Dir(r.stateDir), "elsewhere.jsonl")
	cfg := filepath.Join(filepath.Dir(r.stateDir), "config")
	os.WriteFile(cfg, []byte("config server\n\toption audit '"+log+"'\n"), 0o600)
	if _, err := NewServer(cfg, r.stateDir); err != nil {
		t.Fatal(err)
	}
	if a := auditText(t, log); !strings.Contains(a, "rolled back network") {
		t.Errorf("audit:\n%s", a)
	}
}

func TestARestoreKeepsASymlinkedConfig(t *testing.T) {
	r := newRollbackRig(t)
	real := filepath.Join(filepath.Dir(r.cfgDir), "real")
	os.MkdirAll(real, 0o755)
	target := filepath.Join(real, "network")
	os.WriteFile(target, []byte("original\n"), 0o644)
	os.Remove(r.configPath)
	if err := os.Symlink("../real/network", r.configPath); err != nil {
		t.Fatal(err)
	}
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	s.rollback(token, "timeout")
	if st, err := os.Lstat(r.configPath); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the symlink is gone: %v %v", st, err)
	}
	if b, _ := os.ReadFile(target); string(b) != "original\n" {
		t.Errorf("the file it points at = %q", b)
	}
}

// The config is at every moment the old file or the new one, with its mode.
func TestARestoreThatFailsLeavesTheFileWholeAndItsMode(t *testing.T) {
	r := newRollbackRig(t)
	if err := os.Chmod(r.configPath, 0o640); err != nil {
		t.Fatal(err)
	}
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	stopTimers(s)
	old := syncFile
	syncFile = func(f *os.File) error {
		if strings.Contains(f.Name(), restorePrefix) {
			return fmt.Errorf("no space left on device")
		}
		return old(f)
	}
	s.rollback(token, "timeout")
	syncFile = old
	stopTimers(s)
	if got := r.read(t); got != "changed by apply\n" {
		t.Errorf("after a restore that failed: %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(r.cfgDir, ".*")); len(left) != 0 {
		t.Errorf("left beside the config: %v", left)
	}
	os.Chmod(r.configPath, 0o666)
	s.rollback(token, "timeout")
	if got := r.read(t); got != "original\n" {
		t.Errorf("config = %q", got)
	}
	if st, _ := os.Stat(r.configPath); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want 0640", st.Mode().Perm())
	}
}

func TestARestoredFileAndItsDirectoryAreSynced(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	var synced []string
	old := syncFile
	syncFile = func(f *os.File) error { synced = append(synced, f.Name()); return old(f) }
	s.rollback(token, "timeout")
	syncFile = old
	file, dir, record := -1, -1, -1
	for i, n := range synced {
		switch {
		case strings.Contains(n, restorePrefix):
			file = i
		case n == r.cfgDir:
			dir = i
		case n == r.stateDir:
			record = i // the record's removal
		}
	}
	if file < 0 || dir < file || record < dir {
		t.Errorf("synced in this order: %v", synced)
	}
}

func TestTheReloadRunsThoughTheRevertFails(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	reloaded := filepath.Join(r.ctl, "reloaded")
	fakeCmd(t, "ubus", `touch "`+reloaded+`"`)
	r.flag(t, "fail-revert")
	s.rollback(token, "timeout")
	stopTimers(s)
	if _, err := os.Stat(reloaded); err != nil {
		t.Error("the router was not reloaded")
	}
	if recs := records(t, r.stateDir); len(recs) != 1 || recs[0].State != "reverting" {
		t.Errorf("record %+v", recs)
	}
}

func TestASavedCopyThatIsGoneStillDropsWhatWasStaged(t *testing.T) {
	r := newRollbackRig(t)
	writeRecord(t, r, []pendingApply{{Token: "gone", Snapshot: filepath.Join(r.tmp, "wiped.tar.gz"),
		Configs: []string{"network"}}})
	calls := filepath.Join(r.ctl, "calls")
	fakeCmd(t, "uci", `echo "$*" >> "`+calls+`"`)
	r.server(t)
	if b, _ := os.ReadFile(calls); !strings.Contains(string(b), "revert network") {
		t.Errorf("uci ran: %q", b)
	}
}

// A record that cannot be rewritten still names the copy of a batch that failed, so the copy stays.
func TestTheCopyStaysWhileTheRecordNamesIt(t *testing.T) {
	r := newCutRig(t)
	writeRecord(t, r.rollbackRig, []pendingApply{{Token: "old", State: "conflict", Told: true,
		Snapshot: "/nowhere/kept-x", Configs: []string{"dhcp"}, Left: []string{"dhcp"}}})
	s := r.server(t)
	r.flag(t, "no-images")
	r.flag(t, "fail-set-firewall")
	old := syncFile
	syncFile = func(f *os.File) error {
		b, _ := os.ReadFile(r.calls)
		if strings.Contains(string(b), "revert") && strings.Contains(f.Name(), "pending.json") {
			return fmt.Errorf("no space left on device")
		}
		return old(f)
	}
	_, _, err := s.uciApply(context.Background(), twoConfigs)
	syncFile = old
	if err == nil {
		t.Fatal("a failing batch was applied")
	}
	if len(records(t, r.stateDir)) != 2 {
		t.Fatalf("records %+v", records(t, r.stateDir))
	}
	if es, _ := filepath.Glob(filepath.Join(r.stateDir, "rollback", "openwrt-mcp-rollback-*")); len(es) != 1 {
		t.Errorf("the record names a copy that is gone: %v", es)
	}
}

func TestARevertThatFailsAfterAFailedStagingIsRolledBack(t *testing.T) {
	r := newCutRig(t)
	s := r.server(t)
	r.flag(t, "no-images")
	r.flag(t, "fail-set-firewall")
	r.flag(t, "fail-revert")
	if _, _, err := s.uciApply(context.Background(), twoConfigs); err == nil {
		t.Fatal("a failing batch was applied")
	}
	stopTimers(s)
	if recs := records(t, r.stateDir); len(recs) != 1 || recs[0].State != "reverting" {
		t.Fatalf("staged changes are left and nothing keeps at them: %+v", recs)
	}
	if _, _, err := s.uciApply(context.Background(), oneChange); err == nil {
		t.Error("an apply went in over staged changes of a failed one")
	}
}

func TestAReloadThatFailsAfterTheCommitIsSaid(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	r.flag(t, "fail-ubus")
	out, _, err := s.uciApply(context.Background(), oneChange)
	if err != nil || !strings.Contains(out, "the reload failed") {
		t.Errorf("out %q err %v", out, err)
	}
}

func TestTheWholeRecordsBesideABrokenOneStayOnTheFlash(t *testing.T) {
	r := newRollbackRig(t)
	snap := saved(t, r, "good")
	writeRecord(t, r, []pendingApply{{Token: "good", State: "conflict", Told: true, Snapshot: snap,
		Configs: []string{"network"}, Left: []string{"network"}}, {}})
	r.server(t)
	if recs := records(t, r.stateDir); len(recs) != 1 || recs[0].Token != "good" {
		t.Errorf("records %+v", recs)
	}
}

func TestCopiesNoRecordNamesAreRemovedAtStart(t *testing.T) {
	for _, aside := range []bool{false, true} {
		r := newRollbackRig(t)
		named := saved(t, r, "named")
		orphan := saved(t, r, "orphan")
		kept := filepath.Join(r.stateDir, "rollback", "kept-openwrt-mcp-rollback-k.tar.gz")
		restore := filepath.Join(r.cfgDir, restorePrefix+"123")
		for _, f := range []string{kept, restore} {
			os.WriteFile(f, []byte("x"), 0o600)
		}
		if aside {
			os.WriteFile(filepath.Join(r.stateDir, "pending.json.unreadable-1"), []byte("x"), 0o600)
		}
		writeRecord(t, r, []pendingApply{{Token: "n", State: "conflict", Told: true, Snapshot: named,
			Configs: []string{"network"}}})
		r.server(t)
		exists := func(f string) bool { _, err := os.Stat(f); return err == nil }
		if !exists(named) || !exists(kept) || exists(restore) || exists(orphan) != aside {
			t.Errorf("set aside %v: named %v, kept %v, restore file %v, orphan %v", aside, exists(named),
				exists(kept), exists(restore), exists(orphan))
		}
	}
}

func TestStatusShowsTheRollbackAndTheBotAPI(t *testing.T) {
	r := newRollbackRig(t)
	writeRecord(t, r, []pendingApply{{Token: "SECRETTOKEN", State: "conflict", Snapshot: "/x/kept-y",
		Configs: []string{"network", "firewall"}, Left: []string{"firewall"}}})
	cfg := filepath.Join(filepath.Dir(r.stateDir), "config")
	os.WriteFile(cfg, []byte("config server\n\toption bot_api 'https://relay.lab:8793'\n\toption audit '"+
		filepath.Join(r.stateDir, "audit.jsonl")+"'\n"), 0o600)
	for _, asJSON := range []bool{true, false} {
		rd, wr, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = wr
		out := make(chan []byte)
		go func() { b, _ := io.ReadAll(rd); out <- b }()
		err = runStatus(cfg, r.stateDir, 0, asJSON)
		os.Stdout = old
		wr.Close()
		got := string(<-out)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"relay.lab:8793", "conflict", "firewall", "/x/kept-y"} {
			if !strings.Contains(got, want) {
				t.Errorf("status (json %v) does not show %q:\n%s", asJSON, want, got)
			}
		}
		if strings.Contains(got, "SECRETTOKEN") {
			t.Errorf("status shows the token:\n%s", got)
		}
	}
}

// Neither the options that say where the bot's traffic goes nor the section that holds them.
func TestUCIApplyNeverRemovesTheBotAPI(t *testing.T) {
	r := newRollbackRig(t)
	os.WriteFile(filepath.Join(r.cfgDir, "openwrt-mcp"), []byte("config server\n"), 0o600)
	s := r.server(t)
	fakeCmd(t, "uci", `[ "$1 $2" = "-X show" ] && printf '%s\n' openwrt-mcp.cfg01=server openwrt-mcp.main=server openwrt-mcp.p=policy
exit 0`)
	for name, c := range map[string]UCIChange{
		"delete bot_api":              {Section: "@server[0]", Option: "bot_api", Delete: true},
		"delete bot_api_ca":           {Section: "main", Option: "bot_api_ca", Delete: true},
		"delete the section":          {Section: "@server[0]", Delete: true},
		"delete the named section":    {Section: "main", Delete: true},
		"delete it by its id":         {Section: "cfg01", Delete: true},
		"retype the named section":    {Section: "main", Type: "policy"},
		"retype the section by index": {Section: "@server[0]", Type: "policy"},
	} {
		c.Config = "openwrt-mcp"
		_, _, err := s.uciApply(context.Background(), uciApplyIn{Changes: []UCIChange{c}})
		if err == nil || !strings.Contains(err.Error(), "where the router's bot sends") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := refuseBotAPIChange(context.Background(), UCIChange{Config: "openwrt-mcp", Section: "p", Delete: true}); err != nil {
		t.Errorf("a policy cannot be removed: %v", err)
	}
}

func TestTheBotFollowsNoRedirect(t *testing.T) {
	c := newTelegramClient("t", pipeDialer{}, defaultBotAPI(), nil)
	if c.hc.CheckRedirect == nil || c.hc.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("the bot's client follows redirects")
	}
}

func TestACommandIsNotHeldByAChildItLeavesBehind(t *testing.T) {
	start := time.Now()
	out, err := run(context.Background(), 20*time.Second, "sh", "-c", "sleep 8 & echo done")
	if err != nil || !strings.Contains(out, "done") || time.Since(start) > 6*time.Second {
		t.Errorf("after %s: %q, %v", time.Since(start).Round(time.Second), out, err)
	}
}

// While a restore runs, the record still says armed: the confirmation is refused all the same.
func TestAChangeBeingRolledBackCannotBeConfirmed(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	held, release := holdSync(t, func(n string) bool { return strings.Contains(n, restorePrefix) })
	done := make(chan struct{})
	go func() {
		s.rollback(token, "timeout")
		close(done)
	}()
	waitHeld(t, held)
	if _, _, err := s.uciConfirm(context.Background(), token); err == nil {
		t.Error("a change being rolled back was confirmed")
	}
	release()
	<-done
}

func noticeCount(s *Server) int {
	s.noticeMu.Lock()
	defer s.noticeMu.Unlock()
	return len(s.notices)
}

// A change nobody confirmed is undone also when something else rewrote the config in the window; what
// was there is copied aside and the owner is told once.
func TestAServiceThatRewroteAConfigIsStillUndone(t *testing.T) {
	for _, how := range []string{"the timer", "a restart"} {
		t.Run(how, func(t *testing.T) {
			r := newRollbackRig(t)
			s := r.server(t)
			token := r.applyAndEdit(t, s)
			stopTimers(s)
			os.WriteFile(r.configPath, []byte("rewritten by a service\n"), 0o644)
			var synced []string
			old := syncFile
			syncFile = func(f *os.File) error { synced = append(synced, f.Name()); return old(f) }
			if how == "the timer" {
				s.rollback(token, "timeout")
			} else {
				s = r.server(t)
			}
			syncFile = old
			if got := r.read(t); got != "original\n" {
				t.Fatalf("the change nobody confirmed stands: %q", got)
			}
			kept := filepath.Join(r.stateDir, "rollback", "kept-"+token+"-network")
			if b, _ := os.ReadFile(kept); string(b) != "rewritten by a service\n" {
				t.Fatalf("the copy holds %q", b)
			}
			if st, err := os.Stat(kept); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("copy mode: %v %v", st, err)
			}
			if !strings.Contains(strings.Join(synced, "\n"), kept) {
				t.Errorf("the copy was not synced: %v", synced)
			}
			if n := noticeText(s); noticeCount(s) != 1 || !strings.Contains(n, "Rolled back network") ||
				!strings.Contains(n, "Changed after the apply") || !strings.Contains(n, filepath.Base(kept)) ||
				!strings.Contains(n, filepath.Dir(kept)) {
				t.Errorf("notices: %q", n)
			}
			if a := auditText(t, filepath.Join(r.stateDir, "audit.jsonl")); !strings.Contains(a, "copy: rollback/kept-"+token+"-network\"") {
				t.Errorf("audit:\n%s", a)
			}
			b, _ := json.Marshal(rollbackStatus(r.stateDir))
			if got := string(b); !strings.Contains(got, `"state":"replaced"`) ||
				!strings.Contains(got, `"changed":{"network":"`+kept+`"}`) {
				t.Errorf("status: %s", got)
			}
			s2 := r.server(t)
			if n := noticeText(s2); !strings.Contains(n, filepath.Base(kept)) {
				t.Errorf("after a restart the owner is not told: %q", n)
			}
			if _, err := os.Stat(kept); err != nil {
				t.Errorf("a restart removed the copy: %v", err)
			}
			if _, _, err := s2.uciApply(context.Background(), oneChange); err != nil {
				t.Errorf("it holds the next apply: %v", err)
			}
			stopTimers(s2)
		})
	}
}

// A cut can leave a config empty or gone: the first restore brings it back.
func TestAnEmptiedOrMissingConfigIsRestored(t *testing.T) {
	for name, spoil := range map[string]func(string) error{
		"empty":   func(f string) error { return os.WriteFile(f, nil, 0o644) },
		"missing": os.Remove,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRollbackRig(t)
			s := r.server(t)
			r.applyAndEdit(t, s)
			stopTimers(s)
			if err := spoil(r.configPath); err != nil {
				t.Fatal(err)
			}
			r.server(t)
			if got := r.read(t); got != "original\n" {
				t.Fatalf("config = %q", got)
			}
			if es, _ := filepath.Glob(filepath.Join(r.stateDir, "rollback", "kept-*")); len(es) != 0 {
				t.Errorf("a copy of nothing: %v", es)
			}
		})
	}
}

func TestACopyThatCannotBeSavedDoesNotStopTheRestore(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	stopTimers(s)
	os.WriteFile(r.configPath, []byte("rewritten by a service\n"), 0o644)
	old := syncFile
	syncFile = func(f *os.File) error {
		if strings.Contains(f.Name(), "kept-"+token+"-") {
			return fmt.Errorf("no space left on device")
		}
		return old(f)
	}
	s.rollback(token, "timeout")
	syncFile = old
	stopTimers(s)
	if got := r.read(t); got != "original\n" {
		t.Fatalf("config = %q", got)
	}
	if n := noticeText(s); !strings.Contains(n, "no copy of it could be saved") {
		t.Errorf("notices: %q", n)
	}
	if a := auditText(t, filepath.Join(r.stateDir, "audit.jsonl")); !strings.Contains(a, "no copy of it could be saved") {
		t.Errorf("audit:\n%s", a)
	}
}

func TestACopyIsNeverWrittenOverAnEarlierOne(t *testing.T) {
	r := newRollbackRig(t)
	s := r.server(t)
	token := r.applyAndEdit(t, s)
	stopTimers(s)
	first := filepath.Join(r.stateDir, "rollback", "kept-"+token+"-network")
	os.WriteFile(first, []byte("an earlier copy\n"), 0o600)
	os.WriteFile(r.configPath, []byte("rewritten again\n"), 0o644)
	s.rollback(token, "timeout")
	for f, want := range map[string]string{first: "an earlier copy\n", first + "-2": "rewritten again\n"} {
		if b, _ := os.ReadFile(f); string(b) != want {
			t.Errorf("%s = %q, want %q", filepath.Base(f), b, want)
		}
	}
}
