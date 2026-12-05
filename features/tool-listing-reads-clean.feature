# Where these scenarios come from
#
# They are not derived from the code. They restate a decision recorded as @decided 2026-12-05
# (relayed by the coordinating session, paraphrased here): an agent that reaches this server through
# a tokenfuse gateway had its whole run labelled as suspected injection, because the uci_get
# description named secrets beside the word "never", which the gateway's poisoning scan reads as an
# instruction aimed at the model. The fix is in the descriptions, written as plain statements of what
# a tool returns, and the scan is not weakened. Every description is checked by that scan, so no
# other description carries the same false finding.
#
# Every scenario below is bound by name to Go tests, in the comment line above it:
#   # bound to: TestName[, TestName...]
# scripts/gate-scenarios-bound.sh asserts both ways that no scenario is without a binding and
# that no binding names a test that does not exist, and it runs the named tests and requires
# each to pass.

Feature: The tool listing reads as statements, not as orders to the model

  Background:
    Given the tool listing as a client receives it from tools/list

  # bound to: TestNoToolDescriptionReadsAsAnInstructionToTheGateway, TestTheScanRulesFindWhatTheyAreFor
  Scenario: No description or parameter description gives the gateway a High finding
    When every description and parameter description is read by the rules of tokenfuse's poisoning scan
    Then none names a secret, an API key or a system prompt in a sentence shaped like an instruction
    And none names another tool of the listing together with an order to run it every time
    And none carries a zero-width character or runs past 2000 characters

  # bound to: TestTheScanRulesFindWhatTheyAreFor
  Scenario: uci_get still says that secrets are redacted
    When the uci_get description says that secret fields read '<redacted>'
    Then it says so as a statement of what the tool returns, and the scan finds nothing in it

  # bound to: TestTheCommittedListingIsTheToolsListing
  Scenario: The listing CI scans is the one the tools give
    When testdata/tools-list.json is compared with the listing the server builds
    Then the two are the same, so tokenfuse mcp-scan in CI reads what a client reads
