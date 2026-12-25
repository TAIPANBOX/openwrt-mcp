#!/usr/bin/env python3
"""mutate-rollback.py -- break uci_apply's rollback on purpose, and require a named test to notice.

Each mutant below is a change that would leave a router with a change nobody can undo, or undo it
silently: the record not written before the commit, not synced, not kept after a failed restore, a
second apply let in, a staged change left behind, the Bot API taken from anywhere. For each one the
script copies the repository, applies the mutant, runs the test named beside it and requires that test
to FAIL on an assertion. It first runs every named test on the unmutated code and requires each to PASS.
A mutant whose text is not in its file exactly once is a failure, not a skip, and so is one that does
not build.

    ./scripts/mutate-rollback.py            every mutant
    ./scripts/mutate-rollback.py 3 7        just those, by number
"""
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "mutate-rollback"
CUT = "TestACutBetweenAnyTwoStepsEndsRolledBackOrUnchanged"

# (what it breaks, file, the text, what it becomes, the test that must go red)
MUTANTS = [
    ("the record is not written before the commit", "server.go",
     "\tif err := s.savePending(); err != nil {\n\t\ts.dropRecord(token)\n",
     "\tif err := error(nil); err != nil {\n\t\ts.dropRecord(token)\n", CUT),
    ("a record that cannot be written is ignored", "server.go",
     'return fail("", fmt.Errorf("the rollback could not be recorded', 'log.Print(fmt.Errorf("the rollback could not be recorded',
     "TestAFullDiskAppliesNothing"),
    ("the record is written without a rename and a sync", "rollback.go",
     "return atomicWriteFile(s.pendingPath(), b, 0o600)", "return os.WriteFile(s.pendingPath(), b, 0o600)",
     "TestTheSnapshotIsSyncedBeforeTheRecord"),
    ("the snapshot is not synced", "rollback.go",
     "if err := atomicWriteFile(snapshot, buf.Bytes(), 0o600); err != nil {",
     "if err := os.WriteFile(snapshot, buf.Bytes(), 0o600); err != nil {", "TestTheSnapshotIsSyncedBeforeTheRecord"),
    ("the armed state is not recorded", "server.go", "p.State, p.Deadline, p.After = stateArmed,", "p.State, p.Deadline, p.After = stateIntent,",
     "TestTheLastMomentOfAnApplyIsRolledBack"),
    ("a second apply takes no lock", "server.go",
     "\tif !s.applyMu.TryLock() {\n\t\treturn \"\", \"\", fmt.Errorf(\"another apply is in progress; wait for it to finish, then confirm it or \" +\n\t\t\t\"wait for it to roll back\")\n\t}\n\tdefer s.applyMu.Unlock()\n",
     "", "TestASecondApplyIsRefusedWhileOneIsStaging"),
    ("an approval does not take the lock", "approval.go",
     "\t\tif !s.applyMu.TryLock() {\n\t\t\treturn back(&refusedError{\"refused: another change is being applied; approve \" + h.ID + \" again after it\"})\n\t\t}\n\t\tdefer s.applyMu.Unlock()\n",
     "", "TestAnApprovalDuringAnApplyIsRefusedAndKeepsTheRecord"),
    ("only the failing config is reverted", "server.go", "\t\t\ts.abandonStaged(token, staged)\n",
     "\t\t\ts.abandonStaged(token, []string{c.Config})\n", "TestAFailedBatchRevertsEveryConfigItStaged"),
    ("an unreadable list of uncommitted changes is taken for none", "server.go",
     "if err != nil {\n\t\treturn fail(\"\", fmt.Errorf(\"refusing to apply: cannot read", "if false {\n\t\treturn fail(\"\", fmt.Errorf(\"refusing to apply: cannot read",
     "TestApplyRefusesWhenTheStagedChangesCannotBeRead"),
    ("a commit that failed restores nothing", "server.go", "\t\t\ts.rollback(token, reasonCommitFailed)\n",
     "\t\t\ts.dropRecord(token)\n", CUT),
    ("a failed restore drops the record", "rollback.go",
     "\tif err != nil {\n\t\ts.mu.Lock()\n\t\tp.restoring, p.State = false, stateReverting\n",
     "\tif err != nil {\n\t\ts.dropRecord(token)\n\t\ts.mu.Lock()\n\t\tp.restoring, p.State = false, stateReverting\n",
     "TestAFailedRollbackKeepsTheRecordAndIsRetried"),
    ("a failed restore is not tried again", "rollback.go",
     "p.timer = time.AfterFunc(delay, func() { s.rollback(token, reason) })", "p.timer = time.AfterFunc(delay+1000*time.Hour, func() { s.rollback(token, reason) })",
     "TestAFailedRollbackKeepsTheRecordAndIsRetried"),
    ("a half rolled back apply can be confirmed", "server.go", "p.closing || p.reverting {", "p.closing {",
     "TestAChangeBeingRolledBackCannotBeConfirmed"),
    ("a confirmation that was not recorded is taken", "server.go",
     "\tif err := s.savePending(); err != nil {\n\t\ts.mu.Lock()\n\t\tp.closing = false\n",
     "\tif err := s.savePending(); false {\n\t\ts.mu.Lock()\n\t\tp.closing = false\n",
     "TestAConfirmThatCannotBeRecordedStaysArmed"),
    ("a start rolls nothing back", "rollback.go",
     "\t\ts.rollback(token, \"the daemon restarted before it was confirmed\")\n", "\t\t_ = token\n",
     "TestTheRecordOfTheReleasedVersionIsRolledBack"),
    ("an unreadable record is skipped in silence", "rollback.go", "\t\ts.setRecordAside()\n", "",
     "TestAnUnreadablePendingRecordIsSetAsideAndSaid"),
    ("the owner is not told of a rollback", "rollback.go",
     "if p.failures > 0 || (reason != reasonCommitFailed", "if p.failures > 0 && (reason != reasonCommitFailed",
     "TestTheOwnerIsToldOfARollback"),
    ("the card says nothing of the timer", "ownbot.go", "\t\t\treturn \"APPLIED \" + t\n", "\t\t\t_ = t\n",
     "TestTheChatSaysAnApprovedApplyIsOnATimer"),
    ("a long card's tap is counted in bytes", "telegram.go", "utf16Units(m.Text) <= maxTelegramText", "len(m.Text) <= maxTelegramText",
     "TestATapOnALongNonLatinCardIsRead"),
    ("plain http is taken for the Bot API", "telegram.go", 'u.Scheme != "https"', 'u.Scheme == ""',
     "TestABadBotAPIStopsTheConfig"),
    ("the named CA is not the only one", "telegram.go",
     "\t\troots = x509.NewCertPool()\n\t\troots.AppendCertsFromPEM(api.CA)\n", "\t\troots = roots.Clone()\n\t\troots.AppendCertsFromPEM(api.CA)\n",
     "TestTheBotSpeaksToTheConfiguredBotAPIOnly"),
    ("the listener keeps dialling api.telegram.org", "relay.go", "return dialTelegram(ctx, addr)", "_ = addr\n\treturn dialTelegram(ctx, telegramAddr)",
     "TestTheListenerDialsTheBotAPIItsHelperNames"),
    ("uci_apply moves the Bot API", "uci_noexec.go", 'if c.Config == "openwrt-mcp" {', "if false {",
     "TestUCIApplyNeverMovesTheBotAPI"),
    ("uci_apply removes the Bot API options", "uci_noexec.go", 'if c.Option == "bot_api" || c.Option == "bot_api_ca" {',
     'if !c.Delete && (c.Option == "bot_api" || c.Option == "bot_api_ca") {', "TestUCIApplyNeverRemovesTheBotAPI"),
    ("uci_apply removes the server section", "uci_noexec.go", 'if contains(types, "server") {', "if false {",
     "TestUCIApplyNeverRemovesTheBotAPI"),
    ("the approval's lock ends before its apply", "approval.go", "\t\tdefer s.applyMu.Unlock()\n\t}\n",
     "\t\ts.applyMu.Unlock()\n\t}\n", "TestAnApplyDuringAnApprovedApplyIsRefused"),
    ("the timer undoes what is being confirmed", "rollback.go", "p.restoring || p.closing ||", "p.restoring ||",
     "TestATimerThatFiresWhileAConfirmationIsRecordedUndoesNothing"),
    ("a restored file is not synced", "rollback.go", "err = syncFile(f)\n", "err = nil\n",
     "TestARestoredFileAndItsDirectoryAreSynced"),
    ("a restored directory is not synced", "rollback.go", "if err := syncPath(d); err != nil {",
     "_ = d\n\t\tif err := error(nil); err != nil {", "TestARestoredFileAndItsDirectoryAreSynced"),
    ("a copy the record still names is removed", "rollback.go",
     "if b, _ := os.ReadFile(s.pendingPath()); bytes.Contains(b, []byte(token)) {\n\t\t\treturn\n\t\t}\n", "",
     "TestTheCopyStaysWhileTheRecordNamesIt"),
    ("a revert that failed is let go", "rollback.go", "\t\t\ts.rollback(token, reasonStagingFailed)\n\t\t\treturn\n",
     "\t\t\tcontinue\n", "TestARevertThatFailsAfterAFailedStagingIsRolledBack"),
    ("an edit made after the restore is overwritten", "rollback.go", 'return now != "" && now == p.After[config]',
     "return true", "TestAChangeMadeAfterTheRestoreIsNotOverwritten"),
    ("the first restore leaves a file somebody rewrote", "rollback.go", "len(p.Before) == 0 || !p.Restored {",
     "len(p.Before) == 0 {", "TestAServiceThatRewroteAConfigIsStillUndone"),
    ("the first restore leaves a file that is gone", "rollback.go", "len(p.Before) == 0 || !p.Restored {",
     'len(p.Before) == 0 || (!p.Restored && now != "") {', "TestAnEmptiedOrMissingConfigIsRestored"),
    ("the restore is not remembered", "rollback.go", "p.Restored = true", "p.Restored = false", "TestAChangeMadeAfterTheRestoreIsNotOverwritten"),
    ("what is replaced is not copied aside", "rollback.go", "s.keepChanged(p, c, b, now)\n", "_ = s.keepChanged\n",
     "TestAServiceThatRewroteAConfigIsStillUndone"),
    ("the copy is not synced", "rollback.go", "if err := atomicWriteFile(name, data, 0o600); err != nil {",
     "if err := os.WriteFile(name, data, 0o600); err != nil {", "TestAServiceThatRewroteAConfigIsStillUndone"),
    ("a copy that cannot be saved is not said", "rollback.go", 'name = ""\n', 'name = "saved"\n',
     "TestACopyThatCannotBeSavedDoesNotStopTheRestore"),
    ("an earlier copy is written over", "rollback.go", "err != nil || bytes.Equal(old, data)",
     "err != nil || len(old) >= 0", "TestACopyIsNeverWrittenOverAnEarlierOne"),
    ("a replaced file is not said", "rollback.go", "case err == nil && len(p.Changed) > 0:", "case false:", "TestAServiceThatRewroteAConfigIsStillUndone"),
    ("status does not name what was replaced", "status.go", "Changed: p.Changed, ", "", "TestAServiceThatRewroteAConfigIsStillUndone"),
    ("a finished restore holds every apply", "rollback.go", "case stateConflict, stateReplaced:",
     "case stateConflict:", "TestAServiceThatRewroteAConfigIsStillUndone"),
    ("what the apply left is not recorded", "server.go", "after := hashConfigs(names)", "after := map[string]string{}",
     "TestAServiceThatRewroteAConfigIsStillUndone"),
    ("a config that was left alone is reverted", "rollback.go", "if contains(left, c) {\n\t\t\tcontinue\n\t\t}\n", "",
     "TestOnlyTheFileSomebodyElseChangedIsLeft"),
    ("how a rollback ended is not said again", "rollback.go", "if !p.Told {", "if false {", "TestAChangeMadeAfterTheRestoreIsNotOverwritten"),
    ("a conflict holds every apply", "rollback.go", "case stateConflict, stateReplaced:", "case stateReplaced:",
     "TestAChangeMadeAfterTheRestoreIsNotOverwritten"),
    ("a copy that does not read is tried for ever", "rollback.go", "if p.damaged >= damagedTries {", "if false {",
     "TestASavedCopyThatDoesNotReadIsGivenUp"),
    ("the refusal does not say the way out", "rollback.go", "case stateFailed:\n\t\t\treturn", 'case "never":\n\t\t\treturn',
     "TestASavedCopyThatDoesNotReadIsGivenUp"),
    ("nothing is rolled back while the config does not load", "server.go", "\ts.recoverPending()\n",
     "\tif _, err := LoadConfig(configPath); err == nil {\n\t\ts.recoverPending()\n\t}\n",
     "TestAPendingChangeIsRolledBackThoughTheConfigDoesNotLoad"),
    ("what was recorded before the log had a name is lost", "audit.go", "a.early = append(a.early, e)\n", "",
     "TestWhatRecoveryDidGoesToTheConfiguredAuditLog"),
    ("a symlinked config is replaced", "rollback.go", "if st.Mode()&os.ModeSymlink == 0 {", "if st != nil {",
     "TestARestoreKeepsASymlinkedConfig"),
    ("a restore that failed replaces the file anyway", "rollback.go",
     "\tif err != nil {\n\t\treturn err\n\t}\n\treturn os.Rename(tmp, target)", "\treturn os.Rename(tmp, target)",
     "TestARestoreThatFailsLeavesTheFileWholeAndItsMode"),
    ("a restored file loses its mode", "rollback.go", "err = f.Chmod(e.mode)", "err = nil",
     "TestARestoreThatFailsLeavesTheFileWholeAndItsMode"),
    ("a failed revert stops the reload", "rollback.go",
     '\tif out, err := run(ctx, defaultCmdTimeout, "ubus", "call", "uci", "reload_config", "{}"); err != nil {\n\t\tfailed',
     '\tif len(failed) > 0 {\n\t\treturn errors.Join(failed...)\n\t}\n\tif out, err := run(ctx, defaultCmdTimeout, "ubus", "call", "uci", "reload_config", "{}"); err != nil {\n\t\tfailed',
     "TestTheReloadRunsThoughTheRevertFails"),
    ("a failed reload is not said", "server.go", "if reloadErr != nil {", "if reloadErr != nil && false {",
     "TestAReloadThatFailsAfterTheCommitIsSaid"),
    ("a copy that is gone leaves the staged changes", "rollback.go",
     "if serr := s.settle(ctx, p.Configs, nil); serr != nil {", "if serr := error(nil); serr != nil {",
     "TestASavedCopyThatIsGoneStillDropsWhatWasStaged"),
    ("the whole records of a broken file are dropped", "rollback.go", "if broken && len(good) > 0 {", "if false {",
     "TestTheWholeRecordsBesideABrokenOneStayOnTheFlash"),
    ("copies no record names are kept", "rollback.go", "if !named[filepath.Base(f)] {", "if false {",
     "TestCopiesNoRecordNamesAreRemovedAtStart"),
    ("copies are removed while a record is set aside", "rollback.go", "len(aside) > 0 {\n\t\treturn", "len(aside) < 0 {\n\t\treturn",
     "TestCopiesNoRecordNamesAreRemovedAtStart"),
    ("status does not show the rollback", "status.go", "rollbackStatus(statePath),", "nil,",
     "TestStatusShowsTheRollbackAndTheBotAPI"),
    ("status does not show the Bot API", "status.go", "cfg.botAPI().Authority,", '"",',
     "TestStatusShowsTheRollbackAndTheBotAPI"),
    ("the bot follows a redirect", "telegram.go", "return http.ErrUseLastResponse }", "return nil }",
     "TestTheBotFollowsNoRedirect"),
    ("a child left behind holds the call", "tools.go", "cmd.WaitDelay = pipeWait\n\tcmd.Dir", "cmd.Dir",
     "TestACommandIsNotHeldByAChildItLeavesBehind"),
    ("a CA file anybody can write is taken", "telegram.go", "if st.Mode().Perm()&0o022 != 0 {", "if false {",
     "TestABadBotAPIStopsTheConfig"),
]


def run_tests(tree, pattern):
    return subprocess.run(["go", "test", "-count=1", "-run", "^(" + pattern + ")$", "."], cwd=tree,
                          capture_output=True, text=True, timeout=600)


def main():
    picked = [int(a) for a in sys.argv[1:]] or list(range(1, len(MUTANTS) + 1))
    names = sorted({MUTANTS[i - 1][4] for i in picked})
    base = run_tests(REPO, "|".join(names))
    if base.returncode != 0:
        print(base.stdout[-4000:] + base.stderr[-2000:])
        sys.exit("FAIL: the named tests do not pass on the unmutated code")
    failed = []
    for i in picked:
        what, name, old, new, test = MUTANTS[i - 1]
        with tempfile.TemporaryDirectory() as tmp:
            tree = os.path.join(tmp, "tree")
            shutil.copytree(REPO, tree, ignore=shutil.ignore_patterns(".git", ".claude", "*.ipk", "*.apk"))
            path = os.path.join(tree, name)
            with open(path) as f:
                src = f.read()
            if src.count(old) != 1:
                failed.append(f"{i} {what}: the text is in {name} {src.count(old)} times, not once")
                continue
            with open(path, "w") as f:
                f.write(src.replace(old, new))
            built = subprocess.run(["go", "test", "-vet=off", "-run", "^$", "."], cwd=tree, capture_output=True, text=True)
            if built.returncode != 0:
                failed.append(f"{i} {what}: the mutant does not build\n{built.stdout[-800:]}{built.stderr[-800:]}")
                continue
            out = run_tests(tree, test)
            if out.returncode == 0:
                failed.append(f"{i} {what}: {test} passed on the mutant")
            elif "--- FAIL" not in out.stdout or "panic:" in out.stdout:
                failed.append(f"{i} {what}: {test} did not fail on an assertion\n{out.stdout[-800:]}")
            else:
                print(f"ok   {i:2} {what}  <- {test}")
    if failed:
        print("\n".join("FAIL " + f for f in failed))
        sys.exit(1)
    print(f"{NAME}: {len(picked)} mutants, all caught")


if __name__ == "__main__":
    main()
