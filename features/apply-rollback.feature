# Where these scenarios come from
#
# `@decided 2026-12-25`, paraphrased: the record of an apply reaches the flash before the first commit,
# so a cut at any moment ends rolled back; one lock covers the whole apply and the approval path; a
# failed batch takes back all of its own staged changes; the record of a rollback goes only once the
# restore worked, a failed one is repeated and said; the owner's chat says the change is on a timer;
# the Bot API's address and CA are the operator's to set, https only and always verified; the first
# restore puts every config back whatever it holds, keeping a copy of what somebody else wrote, and
# only after it does a later edit stay.
#
# Each scenario is bound to a test below it, and scripts/gate-scenarios-bound.sh checks the binding
# both ways and runs the tests.

Feature: a change nobody vouched for is undone, whatever goes wrong

  # bound to: TestACutBetweenAnyTwoStepsEndsRolledBackOrUnchanged, TestTheLastMomentOfAnApplyIsRolledBack
  Scenario: a cut between any two steps
    When the power or the helper goes between any two steps of an apply, a failed batch or a rollback
    Then after the next start the router has its old configs and nothing staged

  # bound to: TestAFullDiskAppliesNothing, TestTheSnapshotIsSyncedBeforeTheRecord
  Scenario: a full disk
    When the record of the apply cannot be written
    Then the agent is told nothing was applied, and nothing was committed

  # bound to: TestASecondApplyIsRefusedWhileOneIsStaging, TestAnApprovalDuringAnApplyIsRefusedAndKeepsTheRecord, TestAnApplyDuringAnApprovedApplyIsRefused
  Scenario: two applies at once
    When a second apply or the owner's approval arrives while one is being staged
    Then it is refused at once, stages nothing and spends no code

  # bound to: TestAFailedBatchRevertsEveryConfigItStaged, TestApplyRefusesWhenTheStagedChangesCannotBeRead
  Scenario: a batch that fails leaves nothing staged
    When a change of the batch cannot be staged
    Then every config the batch staged into is reverted, and somebody else's edits are left alone

  # bound to: TestAFailedRollbackKeepsTheRecordAndIsRetried, TestAFailedRollbackIsRepeatedAfterARestart
  Scenario: a restore that fails is repeated
    When the restore fails
    Then the record stays, no other apply goes in, it cannot be confirmed, and it is tried again, after a restart too

  # bound to: TestAConfirmThatCannotBeRecordedStaysArmed, TestATimerThatFiresWhileAConfirmationIsRecordedUndoesNothing, TestAChangeBeingRolledBackCannotBeConfirmed
  Scenario: a confirmation that cannot be recorded
    Then it is refused and the rollback stays armed

  # bound to: TestAnUnreadablePendingRecordIsSetAsideAndSaid, TestTheRecordOfTheReleasedVersionIsRolledBack
  Scenario: the record on the flash
    Given a record the released version wrote, it is rolled back at start
    Given a record that does not read, it is kept aside, audited and said, never skipped

  # bound to: TestTheChatSaysAnApprovedApplyIsOnATimer, TestTheOwnerIsToldOfARollback
  Scenario: the owner knows about the timer
    When the owner approves a uci_apply in the router's chat
    Then the card and the answer say when it is undone unless confirmed
    When it is rolled back
    Then the chat says so

  # bound to: TestATapOnALongNonLatinCardIsRead
  Scenario: a tap on a long card
    When the card is long in bytes but within Telegram's characters
    Then the tap is read

  # bound to: TestTheBotSpeaksToTheConfiguredBotAPIOnly, TestTheListenerDialsTheBotAPIItsHelperNames, TestABadBotAPIStopsTheConfig, TestUCIApplyNeverMovesTheBotAPI
  Scenario: a Bot API of the operator's own
    Given bot_api and bot_api_ca in the router's config
    Then the listener dials that address, and the certificate is checked against that CA and name only
    And anything but plain https, or a CA file with no certificate, stops the config, and no client sets either option

  # bound to: TestAServiceThatRewroteAConfigIsStillUndone, TestAnEmptiedOrMissingConfigIsRestored
  Scenario: a config rewritten, emptied or removed in the window
    Given an applied change nobody confirmed
    When the config no longer holds what the apply left and the rollback runs
    Then the old configuration is put back all the same

  # bound to: TestAServiceThatRewroteAConfigIsStillUndone, TestACopyIsNeverWrittenOverAnEarlierOne, TestACopyThatCannotBeSavedDoesNotStopTheRestore
  Scenario: what the restore replaces is kept
    Given a config changed by somebody else after the apply
    When the rollback replaces it
    Then a copy is saved first and named to the owner, and a copy that cannot be saved is said

  # bound to: TestAChangeMadeAfterTheRestoreIsNotOverwritten, TestOnlyTheFileSomebodyElseChangedIsLeft, TestAnInterruptedApplyIsRestoredOnceWhateverItHolds
  Scenario: an edit made after the files were put back
    Given a rollback whose files are back and that is still being tried
    When somebody changes a config
    Then the next try leaves it, stops and says which were not restored

  # bound to: TestASavedCopyThatDoesNotReadIsGivenUp, TestASavedCopyThatIsGoneStillDropsWhatWasStaged
  Scenario: a saved copy that does not read, or is gone
    Given a pending change whose saved copy cannot be used
    When the rollback runs
    Then it is given up after a few tries, and a refused apply says the way out

  # bound to: TestAPendingChangeIsRolledBackThoughTheConfigDoesNotLoad, TestWhatRecoveryDidGoesToTheConfiguredAuditLog
  Scenario: the daemon's own config does not load
    Given a pending change
    When the daemon starts
    Then the change is rolled back whether or not the config loads, and audited

  # bound to: TestARestoreKeepsASymlinkedConfig, TestARestoreThatFailsLeavesTheFileWholeAndItsMode, TestARestoredFileAndItsDirectoryAreSynced
  Scenario: a config is replaced whole
    Given a pending change
    When the restore writes a config, or fails half way
    Then the file is the old one or the new one, synced, with its mode, and a link stays a link

  # bound to: TestTheReloadRunsThoughTheRevertFails, TestAReloadThatFailsAfterTheCommitIsSaid, TestACommandIsNotHeldByAChildItLeavesBehind
  Scenario: a command that fails or hangs
    Given a router where a command of the apply or the restore fails
    Then the router is still reloaded, a failed reload is said, and no call is held by a child left behind

  # bound to: TestTheCopyStaysWhileTheRecordNamesIt, TestARevertThatFailsAfterAFailedStagingIsRolledBack, TestTheWholeRecordsBesideABrokenOneStayOnTheFlash, TestCopiesNoRecordNamesAreRemovedAtStart
  Scenario: nothing that is still needed is removed
    Given records and saved copies on the flash
    Then a record and its copy stay while anything is left to undo, and copies nothing names go

  # bound to: TestStatusShowsTheRollbackAndTheBotAPI
  Scenario: the state is shown outside the chat
    Given a record and a Bot API of the operator's own
    When the operator runs openwrt-mcp status
    Then it shows the record and where the bot sends, without the token

  # bound to: TestUCIApplyNeverRemovesTheBotAPI, TestTheBotFollowsNoRedirect
  Scenario: nothing moves the owner's approvals elsewhere
    Given a client allowed to change openwrt-mcp's own config
    Then no uci_apply removes the options or their section, and the bot follows no redirect
