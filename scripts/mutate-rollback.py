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
CUT = "TestACutBetweenAnyTwoStepsEndsRolledBackOrUnchanged"

# (what it breaks, file, the text, what it becomes, the test that must go red)
MUTANTS = [
    ("the record is not written before the commit", "server.go",
     "\tif err := s.savePending(); err != nil {\n\t\ts.dropRecord(token)\n",
     "\tif err := error(nil); err != nil {\n\t\ts.dropRecord(token)\n", CUT),
    ("a record that cannot be written is ignored", "server.go",
     'return fail("", fmt.Errorf("the rollback could not be recorded', 'log.Print(fmt.Errorf("the rollback could not be recorded',
     "TestAFullDiskAppliesNothing"),
    ("the record is written without a rename and a sync", "server.go",
     "return atomicWriteFile(s.pendingPath(), b, 0o600)", "return os.WriteFile(s.pendingPath(), b, 0o600)",
     "TestAConfirmThatCannotBeRecordedStaysArmed"),
    ("the snapshot is not synced", "server.go",
     "if err := syncPath(snapshot); err != nil {", "if err := error(nil); err != nil {",
     "TestTheSnapshotIsSyncedBeforeTheRecord"),
    ("the armed state is not recorded", "server.go", "p.State, p.Deadline = stateArmed,", "p.State, p.Deadline = stateIntent,",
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
    ("a failed restore drops the record", "server.go",
     "\tif err != nil {\n\t\ts.mu.Lock()\n\t\tp.restoring = false\n", "\tif err != nil {\n\t\ts.dropRecord(token)\n\t\ts.mu.Lock()\n\t\tp.restoring = false\n",
     "TestAFailedRollbackKeepsTheRecordAndIsRetried"),
    ("a failed restore is not tried again", "server.go",
     "p.timer = time.AfterFunc(delay, func() { s.rollback(token, reason) })", "p.timer = time.AfterFunc(delay+1000*time.Hour, func() { s.rollback(token, reason) })",
     "TestAFailedRollbackKeepsTheRecordAndIsRetried"),
    ("a half rolled back apply can be confirmed", "server.go", "p.closing || p.reverting {", "p.closing {",
     "TestAFailedRollbackKeepsTheRecordAndIsRetried"),
    ("a confirmation that was not recorded is taken", "server.go",
     "\tif err := s.savePending(); err != nil {\n\t\ts.mu.Lock()\n\t\tp.closing = false\n",
     "\tif err := s.savePending(); false {\n\t\ts.mu.Lock()\n\t\tp.closing = false\n",
     "TestAConfirmThatCannotBeRecordedStaysArmed"),
    ("a start rolls nothing back", "server.go", "\t\ts.rollback(p.Token, \"the daemon restarted before it was confirmed\")\n",
     "\t\t_ = p\n", "TestTheRecordOfTheReleasedVersionIsRolledBack"),
    ("an unreadable record is skipped in silence", "server.go", "\t\ts.setRecordAside()\n", "",
     "TestAnUnreadablePendingRecordIsSetAsideAndSaid"),
    ("the owner is not told of a rollback", "server.go",
     "s.tellOwner(fmt.Sprintf(\"The change to %s was rolled back", "_ = (fmt.Sprintf(\"The change to %s was rolled back",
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
    ("uci_apply moves the Bot API", "uci_noexec.go", '(c.Option == "bot_api" || c.Option == "bot_api_ca")', "false",
     "TestUCIApplyNeverMovesTheBotAPI"),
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
    print(f"mutate-rollback: {len(picked)} mutants, all caught")


if __name__ == "__main__":
    main()
