package main

// The rollback of uci_apply: the record on the flash, the saved copy, the restore and what is done
// when it cannot run.
//
// The record (pending.json) is written before the first commit and removed only once the change was
// confirmed or undone. The first restore that succeeds puts every config back, whatever it holds: a
// change nobody confirmed is undone, also when a service rewrote the file or a cut emptied it. A
// content that is neither the old one nor what the apply left is copied aside first. Once the files
// are back, a later try leaves one somebody changed since, and says so.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// The states of the record of a pending apply, as pending.json holds them. A record 0.5.0 wrote has
// none.
const (
	// stateIntent is written before the first uci commit: the router may hold all of the change, some
	// of it or none.
	stateIntent = "intent"
	// stateArmed is written once the change is committed and reloaded and the timer runs.
	stateArmed = "armed"
	// stateReverting is a restore that failed and is being tried again.
	stateReverting = "reverting"
	// stateFailed is a restore given up because the saved copy does not read. It holds every other
	// apply until a person clears it.
	stateFailed = "failed"
	// stateConflict is a restore that left a config alone because it changed after the files had been
	// put back. Nothing more is tried, and it holds nothing.
	stateConflict = "conflict"
	// stateReplaced is a finished restore that replaced a config somebody changed after the apply.
	// Nothing more is tried, it holds nothing, and the record says where the copies are.
	stateReplaced = "replaced"
)

type pendingApply struct {
	Token    string    `json:"token"`
	State    string    `json:"state,omitempty"`
	Snapshot string    `json:"snapshot"`
	Deadline time.Time `json:"deadline"`
	Configs  []string  `json:"configs"`
	// ApprovedFor is the client whose held change this apply is, once the owner approved it. That
	// client confirms it without an unlock: the approval was the owner's consent to this change.
	ApprovedFor string `json:"approved_for,omitempty"`
	// Before and After are the SHA-256 of each config as the saved copy holds it and as the apply
	// left it. A record 0.5.0 wrote has neither, and is restored whatever the files hold.
	Before map[string]string `json:"before,omitempty"`
	After  map[string]string `json:"after,omitempty"`
	// Restored says the files have been put back once, so that a later try knows what they were.
	Restored bool `json:"restored,omitempty"`
	// Changed names the configs the restore replaced though they no longer held what the apply left,
	// each with the path of the copy taken first, or "" when no copy could be saved.
	Changed map[string]string `json:"changed,omitempty"`
	// Left names the configs a restore did not touch.
	Left []string `json:"left,omitempty"`
	// Told says the owner's chat has been told how this record ended.
	Told bool `json:"told,omitempty"`

	// What follows lives in memory only, under s.mu.
	timer     *time.Timer
	closing   bool // confirmed or restored: left out of the next write of the record
	restoring bool // a restore is running now
	reverting bool // a rollback has begun, so it can no longer be confirmed
	failures  int  // restores that failed
	damaged   int  // of them, on a saved copy that does not read
}

// Why a rollback runs, where it changes what the owner is told.
const (
	reasonCommitFailed  = "commit failed"
	reasonStagingFailed = "staging failed"
)

// The wait before a restore that failed is tried again: it doubles, up to the second figure.
// Variables only so a test can shorten them.
var rollbackRetryFirst, rollbackRetryMax = 5 * time.Second, 5 * time.Minute

const (
	rollbackWait = 60 * time.Second
	// damagedTries is how often a saved copy that does not read is tried before it is given up.
	damagedTries = 5
	// maxSnapshot bounds what is read out of a saved copy; the configs of a router are far smaller.
	maxSnapshot = 8 << 20
)

const (
	snapshotPrefix = "openwrt-mcp-rollback-"
	// keptPrefix names the copy of a restore that was given up, which nothing removes.
	keptPrefix = "kept-"
	// restorePrefix names the file a restore writes beside a config before it renames it over it.
	// A dot file: uci does not read it as a config.
	restorePrefix = ".openwrt-mcp-restore-"
)

var (
	errSnapshotGone    = errors.New("the saved copy is missing")
	errSnapshotDamaged = errors.New("the saved copy does not read")
)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// hashConfigs is what the named configs hold now. One that cannot be read leaves the map out, and
// with it the check: the restore then puts every file back.
func hashConfigs(names []string) map[string]string {
	out := map[string]string{}
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(uciConfigDir, n))
		if err != nil {
			return nil
		}
		out[n] = sum(b)
	}
	return out
}

// ---------------------------------------------------------------- the saved copy

// takeSnapshot writes the configs an apply touches to a tar.gz on the flash, synced with its
// directory: the record that names it is worth nothing without it. A config that is a symlink is
// saved as what it points at. The hashes are of the very bytes saved.
func (s *Server) takeSnapshot(token string, names []string) (string, map[string]string, error) {
	snapshot, err := s.newSnapshotPath(token)
	if err != nil {
		return "", nil, err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hashes := map[string]string{}
	for _, n := range names {
		file := filepath.Join(uciConfigDir, n)
		st, err := os.Stat(file)
		if err != nil {
			return "", nil, err
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return "", nil, err
		}
		h := &tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: int64(st.Mode().Perm()), Size: int64(len(b)),
			ModTime: st.ModTime()}
		if o, ok := st.Sys().(*syscall.Stat_t); ok {
			h.Uid, h.Gid = int(o.Uid), int(o.Gid)
		}
		if err := tw.WriteHeader(h); err != nil {
			return "", nil, err
		}
		if _, err := tw.Write(b); err != nil {
			return "", nil, err
		}
		hashes[n] = sum(b)
	}
	if err := tw.Close(); err != nil {
		return "", nil, err
	}
	if err := gz.Close(); err != nil {
		return "", nil, err
	}
	if err := atomicWriteFile(snapshot, buf.Bytes(), 0o600); err != nil {
		_ = os.Remove(snapshot)
		return "", nil, err
	}
	return snapshot, hashes, nil
}

type savedFile struct {
	data     []byte
	link     string // a symlink, which only a copy 0.5.0 made can hold
	mode     os.FileMode
	uid, gid int
}

// readSnapshot reads a saved copy whole, this binary's or one 0.5.0 made with tar.
func readSnapshot(snapshot string) (map[string]savedFile, error) {
	f, err := os.Open(snapshot)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", errSnapshotGone, snapshot)
	} else if err != nil {
		return nil, fmt.Errorf("saved copy %s: %w", snapshot, err)
	}
	defer f.Close()
	damaged := func(err error) error { return fmt.Errorf("%w: %s: %v", errSnapshotDamaged, snapshot, err) }
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, damaged(err)
	}
	tr := tar.NewReader(io.LimitReader(gz, maxSnapshot))
	out := map[string]savedFile{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, damaged(err)
		}
		e := savedFile{mode: os.FileMode(h.Mode).Perm(), uid: h.Uid, gid: h.Gid}
		switch h.Typeflag {
		case tar.TypeReg:
			if e.data, err = io.ReadAll(tr); err != nil {
				return nil, damaged(err)
			}
		case tar.TypeSymlink:
			e.link = h.Linkname
		default:
			continue
		}
		out[path.Clean(h.Name)] = e
	}
	// The checksum of the stream is read only at its end.
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return nil, damaged(err)
	}
	return out, nil
}

// configTarget is the file a config's name leads to: itself, or what the symlink there points at, so
// that a restore writes the content and keeps the link.
func configTarget(file string) (string, error) {
	for range 8 {
		st, err := os.Lstat(file)
		if errors.Is(err, os.ErrNotExist) {
			return file, nil
		} else if err != nil {
			return "", err
		}
		if st.Mode()&os.ModeSymlink == 0 {
			return file, nil
		}
		to, err := os.Readlink(file)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(file), to)
		}
		file = to
	}
	return "", fmt.Errorf("%s: too many symlinks", file)
}

// replaceFile writes a saved file beside its target, syncs it and renames it over: the config is at
// every moment the old one or the new one, never empty.
func replaceFile(target string, e savedFile) error {
	f, err := os.CreateTemp(filepath.Dir(target), restorePrefix+"*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // gone already after the rename
	err = f.Chmod(e.mode)
	if err == nil {
		_, err = f.Write(e.data)
	}
	if err == nil {
		var st os.FileInfo
		if st, err = f.Stat(); err == nil {
			if o, ok := st.Sys().(*syscall.Stat_t); ok && (int(o.Uid) != e.uid || int(o.Gid) != e.gid) {
				err = f.Chown(e.uid, e.gid)
			}
		}
	}
	if err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

// syncPath flushes a file, or a directory's entries, to the flash.
func syncPath(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return syncFile(f)
}

// mayReplace says whether a config that no longer holds what the saved copy does is to be put back.
// Until the files have been restored once, always: nobody confirmed the change, and whatever is there
// now may be the change still, rewritten or cut short. After that only the apply's own content is
// undone. A record with no hashes is 0.5.0's, restored as it always was.
func (p *pendingApply) mayReplace(config, now string) bool {
	if len(p.Before) == 0 || !p.Restored {
		return true
	}
	return now != "" && now == p.After[config]
}

// keepChanged copies aside what a config holds before the first restore replaces it, when that is
// neither what the saved copy holds nor what the apply left, and records it before the file goes. A
// copy that cannot be saved does not stop the restore: undoing the change matters more.
func (s *Server) keepChanged(p *pendingApply, config string, data []byte, now string) {
	if p.Restored || p.After[config] == "" || len(data) == 0 || now == p.After[config] {
		return
	}
	// Never over an earlier copy: a try that failed may have left one of another content.
	base := filepath.Join(s.rollbackDir(), keptPrefix+p.Token+"-"+config)
	name := base
	for n := 2; ; n++ {
		old, err := os.ReadFile(name)
		if err != nil || bytes.Equal(old, data) {
			break
		}
		name = fmt.Sprintf("%s-%d", base, n)
	}
	if err := atomicWriteFile(name, data, 0o600); err != nil {
		log.Printf("openwrt-mcp: apply %s: %s changed after the apply and no copy of it could be saved: %v",
			p.Token, config, err)
		name = ""
	}
	s.mu.Lock()
	if p.Changed == nil {
		p.Changed = map[string]string{}
	}
	p.Changed[config] = name
	s.mu.Unlock()
	if err := s.savePending(); err != nil {
		log.Printf("openwrt-mcp: apply %s: the record was not rewritten: %v", p.Token, err)
	}
}

// restoreFiles puts the saved configs back and returns those it left alone.
func (s *Server) restoreFiles(p *pendingApply) ([]string, error) {
	saved, err := readSnapshot(p.Snapshot)
	if err != nil {
		return nil, err
	}
	for _, c := range p.Configs {
		if _, ok := saved[c]; !ok {
			return nil, fmt.Errorf("%w: it holds no %s", errSnapshotDamaged, c)
		}
	}
	var left []string
	dirs := map[string]bool{}
	for _, c := range p.Configs {
		e := saved[c]
		file := filepath.Join(uciConfigDir, c)
		if e.link != "" {
			if to, err := os.Readlink(file); err != nil || to != e.link {
				_ = os.Remove(file)
				if err := os.Symlink(e.link, file); err != nil {
					return nil, fmt.Errorf("restore of %s failed: %w", c, err)
				}
			}
			dirs[filepath.Dir(file)] = true
			continue
		}
		target, err := configTarget(file)
		if err != nil {
			return nil, fmt.Errorf("restore of %s failed: %w", c, err)
		}
		dirs[filepath.Dir(target)] = true
		now := ""
		b, err := os.ReadFile(target)
		if err == nil {
			now = sum(b)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("restore of %s failed: %w", c, err)
		}
		switch {
		case now == sum(e.data):
			// Back already; what put it there may not have synced it.
			err = syncPath(target)
		case p.mayReplace(c, now):
			s.keepChanged(p, c, b, now)
			err = replaceFile(target, e)
		default:
			left = append(left, c)
		}
		if err != nil {
			return nil, fmt.Errorf("restore of %s failed: %w", c, err)
		}
	}
	// The record goes once this returns, so the renames must be on the flash.
	for d := range dirs {
		if err := syncPath(d); err != nil {
			return nil, fmt.Errorf("restore failed: %w", err)
		}
	}
	return left, nil
}

// restore undoes an apply: the files, the staged changes, the services. The reload is run whatever
// the revert says, or the router would go on running a change that is no longer on its flash.
func (s *Server) restore(ctx context.Context, p *pendingApply) ([]string, error) {
	left, err := s.restoreFiles(p)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	p.Restored = true
	s.mu.Unlock()
	if err := s.savePending(); err != nil {
		log.Printf("openwrt-mcp: apply %s: the restore was not recorded: %v", p.Token, err)
	}
	return left, s.settle(ctx, p.Configs, left)
}

// settle drops the staged changes of the configs that were put back and reloads.
func (s *Server) settle(ctx context.Context, configs, left []string) error {
	var failed []error
	for _, c := range configs {
		if contains(left, c) {
			continue
		}
		if out, err := run(ctx, defaultCmdTimeout, "uci", "revert", c); err != nil {
			failed = append(failed, fmt.Errorf("dropping the staged changes of %s failed: %w\n%s", c, err, out))
		}
	}
	if out, err := run(ctx, defaultCmdTimeout, "ubus", "call", "uci", "reload_config", "{}"); err != nil {
		failed = append(failed, fmt.Errorf("reload after restore failed: %w\n%s", err, out))
	}
	return errors.Join(failed...)
}

// ---------------------------------------------------------------- the rollback

// blocked says why no apply may start, or nil.
func (s *Server) blocked() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var err error
	for _, p := range s.pending {
		switch p.State {
		case stateConflict, stateReplaced:
		case stateFailed:
			return fmt.Errorf("the rollback of %s failed and the router takes no change until a person clears it: "+
				"stop openwrt-mcp (/etc/init.d/openwrt-mcp stop), remove %s, start it; the saved copy is %s",
				strings.Join(p.Configs, ", "), s.pendingPath(), p.Snapshot)
		default:
			err = fmt.Errorf("an apply is already pending confirmation; call uci_confirm or wait for it to roll back")
		}
	}
	return err
}

// abandonStaged undoes a batch that failed while it was staged: every config it staged into, and
// nothing else. Nothing was committed. One that cannot be reverted is left to the rollback, which
// keeps the record and tries again.
func (s *Server) abandonStaged(token string, configs []string) {
	ctx, cancel := context.WithTimeout(context.Background(), rollbackWait)
	defer cancel()
	for _, c := range configs {
		if _, err := run(ctx, defaultCmdTimeout, "uci", "revert", c); err != nil {
			s.rollback(token, reasonStagingFailed)
			return
		}
	}
	s.dropRecord(token)
}

// dropRecord forgets an apply that left nothing to undo. The saved copy goes unless the record on the
// flash still names it: a start then restores from it.
func (s *Server) dropRecord(token string) {
	s.mu.Lock()
	p := s.pending[token]
	delete(s.pending, token)
	s.mu.Unlock()
	if p == nil {
		return
	}
	if err := s.savePending(); err != nil {
		log.Printf("openwrt-mcp: apply %s: the record was not rewritten: %v", token, err)
		if b, _ := os.ReadFile(s.pendingPath()); bytes.Contains(b, []byte(token)) {
			return
		}
	}
	_ = os.Remove(p.Snapshot)
}

// rollback restores the saved copy of a pending apply. The record and the copy go only once the
// restore has succeeded; until then the record stays on the flash, no other apply goes in, and the
// restore is tried again, here and after a restart. Running it again is harmless.
func (s *Server) rollback(token, reason string) {
	s.mu.Lock()
	p := s.pending[token]
	if p == nil || p.restoring || p.closing || p.State == stateFailed || p.State == stateConflict || p.State == stateReplaced {
		s.mu.Unlock()
		return
	}
	p.restoring, p.reverting = true, true
	if p.timer != nil {
		p.timer.Stop()
	}
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), rollbackWait)
	defer cancel()
	what := strings.Join(p.Configs, ", ")
	left, err := s.restore(ctx, p)
	switch {
	case errors.Is(err, errSnapshotGone):
		// Nothing can bring the old config back, so trying again would only hold every other apply.
		// What was staged is still dropped.
		if serr := s.settle(ctx, p.Configs, nil); serr != nil {
			log.Printf("openwrt-mcp: apply %s: %v", token, serr)
		}
		s.dropRecord(token)
		s.auditRollback(token, OutcomeError, "ROLLBACK IMPOSSIBLE for "+what+": "+err.Error())
		s.tellOwner(fmt.Sprintf("The change to %s could NOT be rolled back: its saved copy is gone. "+
			"Check the router's configuration by hand.", what), "")
		return
	case errors.Is(err, errSnapshotDamaged):
		p.damaged++
		if p.damaged >= damagedTries {
			s.giveUp(p, stateFailed, nil, err)
			return
		}
	case err == nil && len(left) > 0:
		s.giveUp(p, stateConflict, left, nil)
		return
	case err == nil && len(p.Changed) > 0:
		s.giveUp(p, stateReplaced, nil, nil)
		return
	case err == nil:
		// The record goes from the flash while the apply still counts as pending, so that no other
		// apply starts before it has.
		s.mu.Lock()
		p.closing = true
		s.mu.Unlock()
		err = s.savePending()
		s.mu.Lock()
		if err == nil {
			delete(s.pending, token)
		} else {
			p.closing = false
			err = fmt.Errorf("restored, but the record could not be removed: %w", err)
		}
		s.mu.Unlock()
	}
	if err != nil {
		s.mu.Lock()
		p.restoring, p.State = false, stateReverting
		p.failures++
		n := p.failures
		delay := min(rollbackRetryFirst<<min(n-1, 16), rollbackRetryMax)
		p.timer = time.AfterFunc(delay, func() { s.rollback(token, reason) })
		s.mu.Unlock()
		if serr := s.savePending(); serr != nil {
			log.Printf("openwrt-mcp: apply %s: the record was not rewritten: %v", token, serr)
		}
		s.auditRollback(token, OutcomeError, fmt.Sprintf("ROLLBACK FAILED for %s (%s), trying again: %v", what, reason, err))
		if n == 1 {
			s.tellOwner(fmt.Sprintf("ROLLBACK FAILED: the change to %s was to be undone and was not. The router "+
				"keeps trying, and takes no other change until it succeeds. Its log says why. Once the files are "+
				"back, one you edit by hand is left as you made it; until then a try replaces it and keeps a copy.", what), "")
		}
		return
	}
	_ = os.Remove(p.Snapshot)
	s.auditRollback(token, OutcomeOK, fmt.Sprintf("rolled back %s (%s)", what, reason))
	if p.failures > 0 || (reason != reasonCommitFailed && reason != reasonStagingFailed) {
		s.tellOwner(fmt.Sprintf("The change to %s was rolled back (%s): the router has its old configuration.", what, reason), "")
	}
}

// giveUp ends the retries of a record, also one whose restore is done and has something to say. The saved copy is kept under a name nothing removes and the
// record stays, so that status shows it and a restart says it again if the owner was not told.
func (s *Server) giveUp(p *pendingApply, state string, left []string, cause error) {
	kept := p.Snapshot
	if !strings.HasPrefix(filepath.Base(kept), keptPrefix) {
		kept = filepath.Join(filepath.Dir(p.Snapshot), keptPrefix+filepath.Base(p.Snapshot))
		if err := os.Rename(p.Snapshot, kept); err != nil {
			log.Printf("openwrt-mcp: apply %s: the saved copy keeps its name: %v", p.Token, err)
			kept = p.Snapshot
		} else if err := syncPath(filepath.Dir(kept)); err != nil {
			log.Printf("openwrt-mcp: apply %s: %v", p.Token, err)
		}
	}
	s.mu.Lock()
	p.State, p.Left, p.Snapshot, p.restoring, p.Told = state, left, kept, false, false
	msg := s.endText(p)
	s.mu.Unlock()
	if err := s.savePending(); err != nil {
		log.Printf("openwrt-mcp: apply %s: the record was not rewritten: %v", p.Token, err)
	}
	if cause != nil {
		msg += " (" + cause.Error() + ")"
	}
	outcome := OutcomeError
	if state == stateReplaced && !contains(mapValues(p.Changed), "") {
		outcome = OutcomeOK
	}
	log.Printf("openwrt-mcp: %s", msg)
	s.audit.Record(AuditEvent{Time: nowISO(), Client: "<system>", Tool: "uci_rollback", Outcome: outcome, Summary: msg})
	// A line each, short enough to reach the log whole: the one above is cut at the log's bound.
	for _, c := range p.Configs {
		copied, ok := p.Changed[c]
		if !ok {
			continue
		}
		line := c + " changed after the apply and was replaced; copy: rollback/" + filepath.Base(copied)
		if copied == "" {
			line = c + " changed after the apply and was replaced; no copy of it could be saved"
		}
		s.audit.Record(AuditEvent{Time: nowISO(), Client: "<system>", Tool: "uci_rollback", Outcome: outcome, Summary: line})
	}
	s.tellOwner(s.lockedEndText(p), p.Token)
}

func (s *Server) lockedEndText(p *pendingApply) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.endText(p)
}

// endText says how a record that is finished ended. Callers hold s.mu.
func (s *Server) endText(p *pendingApply) string {
	if p.State == stateFailed {
		return fmt.Sprintf("ROLLBACK FAILED for good: the change to %s could not be undone, its saved copy does "+
			"not read. The router takes no other change. To clear it: stop openwrt-mcp (/etc/init.d/openwrt-mcp "+
			"stop), remove %s, start it. The copy is %s.", strings.Join(p.Configs, ", "), s.pendingPath(), p.Snapshot)
	}
	var back, changed []string
	for _, c := range p.Configs {
		if !contains(p.Left, c) {
			back = append(back, c)
		}
		if copied, ok := p.Changed[c]; ok {
			if copied == "" {
				changed = append(changed, c+" (no copy of it could be saved)")
			} else {
				changed = append(changed, c+" (copy "+filepath.Base(copied)+")")
			}
		}
	}
	restored := "nothing"
	if len(back) > 0 {
		restored = strings.Join(back, ", ")
	}
	replaced := ""
	if len(changed) > 0 {
		replaced = " Changed after the apply and replaced by the old configuration: " + strings.Join(changed, ", ") +
			". Copies are in " + s.rollbackDir() + "."
	}
	if p.State == stateConflict {
		return fmt.Sprintf("NOT RESTORED: %s changed after the files were put back, so the rollback left it as "+
			"it is. Restored: %s.%s The saved copy is %s.", strings.Join(p.Left, ", "), restored, replaced, p.Snapshot)
	}
	return fmt.Sprintf("Rolled back %s: the router has its old configuration.%s", restored, replaced)
}

func mapValues(m map[string]string) []string {
	var out []string
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// auditRollback writes a rollback's line. Every failed try of one apply after its first is folded.
func (s *Server) auditRollback(token string, outcome Outcome, msg string) {
	log.Printf("openwrt-mcp: %s", msg)
	ev := AuditEvent{Time: nowISO(), Client: "<system>", Tool: "uci_rollback", Outcome: outcome, Summary: msg}
	if outcome == OutcomeError {
		s.audit.Fold(foldNote{key: "rollback-" + token, what: "failed rollbacks of apply " + token}, ev)
		return
	}
	s.audit.Record(ev)
}

// ---------------------------------------------------------------- the owner's notices

type ownerNotice struct {
	text  string
	token string // the record this says the end of, or ""
}

// maxNotices bounds what waits to be told to the owner while Telegram does not answer.
const maxNotices = 8

// tellOwner queues a message for the owner's chat on the router's own bot, with the date and time.
// With no bot bound it waits for one; the audit log has the same facts either way. What must outlive
// a restart is in the record, which names it again at the next start until the chat took it.
func (s *Server) tellOwner(text, token string) {
	s.noticeMu.Lock()
	s.notices = append(s.notices, ownerNotice{time.Now().UTC().Format("2006-01-02 15:04:05 UTC") + ". " + text, token})
	if len(s.notices) > maxNotices {
		s.notices = s.notices[len(s.notices)-maxNotices:]
	}
	s.noticeMu.Unlock()
	s.notifyBot()
}

// markTold records that the chat has the end of a record.
func (s *Server) markTold(token string) {
	s.mu.Lock()
	p := s.pending[token]
	if p != nil {
		p.Told = true
	}
	s.mu.Unlock()
	if p == nil {
		return
	}
	if err := s.savePending(); err != nil {
		log.Printf("openwrt-mcp: apply %s: the record was not rewritten: %v", token, err)
	}
}

// ---------------------------------------------------------------- the record

// savePending writes the records to the flash: a sidecar, synced, renamed over pending.json, and the
// directory synced. With none left the file is removed, which a full disk allows too. A record that
// is closing is left out.
func (s *Server) savePending() error {
	s.recordMu.Lock()
	defer s.recordMu.Unlock()
	s.mu.RLock()
	var list []*pendingApply
	for _, p := range s.pending {
		if !p.closing {
			list = append(list, p)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Token < list[j].Token })
	var b []byte
	var err error
	if len(list) > 0 {
		b, err = json.Marshal(list)
	}
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	if len(list) > 0 {
		return atomicWriteFile(s.pendingPath(), b, 0o600)
	}
	if err := os.Remove(s.pendingPath()); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return syncPath(s.statePath)
}

// readRecord reads the record: the entries that are whole, and whether the file held anything else.
// No file is no record.
func readRecord(file string) (good []*pendingApply, broken bool) {
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	var list []*pendingApply
	if err == nil {
		err = json.Unmarshal(b, &list)
	}
	for _, p := range list {
		if p != nil && p.Token != "" && p.Snapshot != "" && len(p.Configs) > 0 {
			good = append(good, p)
		}
	}
	return good, err != nil || len(good) != len(list)
}

// recoverPending rolls back any apply that was still unconfirmed when we stopped, and says again how
// one that was given up ended. A restart during the confirmation window means nobody ever vouched for
// the change. It needs the state directory and nothing of the config.
func (s *Server) recoverPending() {
	good, broken := readRecord(s.pendingPath())
	if broken {
		s.setRecordAside()
	}
	var undo []string
	var ended []*pendingApply
	s.mu.Lock()
	for _, p := range good {
		p.reverting = true
		s.pending[p.Token] = p
		if p.State == stateFailed || p.State == stateConflict || p.State == stateReplaced {
			ended = append(ended, p)
		} else {
			undo = append(undo, p.Token)
		}
	}
	s.mu.Unlock()
	// The whole records of a file that was set aside go back onto the flash before anything is tried.
	if broken && len(good) > 0 {
		if err := s.savePending(); err != nil {
			log.Printf("openwrt-mcp: the records that do read were not rewritten: %v", err)
		}
	}
	for _, p := range ended {
		if !p.Told {
			s.tellOwner(s.lockedEndText(p), p.Token)
		}
	}
	for _, token := range undo {
		log.Printf("openwrt-mcp: unconfirmed apply %s found at startup, rolling back", token)
		s.rollback(token, "the daemon restarted before it was confirmed")
	}
	s.removeOrphans()
}

// removeOrphans removes the saved copies no record names, which a cut between the copy and its record
// leaves behind, and the files of a restore that was cut. They hold the configs' secrets. Nothing is
// removed while a record that could not be read is set aside: its copies are all that is left.
func (s *Server) removeOrphans() {
	restores, _ := filepath.Glob(filepath.Join(uciConfigDir, restorePrefix+"*"))
	for _, f := range restores {
		_ = os.Remove(f)
	}
	if aside, _ := filepath.Glob(s.pendingPath() + ".unreadable-*"); len(aside) > 0 {
		return
	}
	named := map[string]bool{}
	s.mu.RLock()
	for _, p := range s.pending {
		named[filepath.Base(p.Snapshot)] = true
	}
	s.mu.RUnlock()
	copies, _ := filepath.Glob(filepath.Join(s.rollbackDir(), snapshotPrefix+"*"))
	for _, f := range copies {
		if !named[filepath.Base(f)] {
			_ = os.Remove(f)
		}
	}
}

// setRecordAside keeps a record that cannot be read, under another name, and says so: nothing can be
// rolled back from it, and the next apply would write over it.
func (s *Server) setRecordAside() {
	aside := fmt.Sprintf("%s.unreadable-%d", s.pendingPath(), time.Now().UnixNano())
	if err := os.Rename(s.pendingPath(), aside); err != nil {
		aside = s.pendingPath()
	}
	msg := "the record of a pending change could not be read, so it was not rolled back; it is kept as " +
		aside + ", and the saved configs are in " + s.rollbackDir()
	log.Printf("openwrt-mcp: %s", msg)
	s.audit.Record(AuditEvent{Time: nowISO(), Client: "<system>", Tool: "uci_rollback", Outcome: OutcomeError, Summary: msg})
	s.tellOwner("The router found "+msg+". Check its configuration.", "")
}
