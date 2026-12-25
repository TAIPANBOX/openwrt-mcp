# Where these scenarios come from
#
# @decided 2026-12-25: an agent can look at the router's live state through a tool that can do nothing
# else, so a gateway in front of the agent can tell looking from changing by the tool's name. What it
# reads is a closed list in the program, and a policy can only narrow it. Paraphrased here, not derived
# from the code.
#
# Every scenario below is bound by name to Go tests, in the comment line above it:
#   # bound to: TestName[, TestName...]

Feature: ubus_read looks at the router's state and can change nothing

  # bound to: TestUbusReadAnswersEveryReadOnItsList
  Scenario: a granted read answers
    Given a client whose policy grants ubus_read on every pair
    When it reads the board, the uptime, the interfaces, the Wi-Fi clients, the leases, the services or the traffic monitor
    Then ubus is called with that object, that method and the arguments given

  # bound to: TestUbusReadRefusesWhatIsNotOnItsList
  Scenario: a method that is not on the list is refused whatever the grant
    Given a client whose policy grants ubus_read on every pair
    When it names a reboot, a service start, a file command, a configuration write, a Wi-Fi scan or a method nobody listed
    Then the call is refused as not a read, and ubus never runs

  # bound to: TestUbusReadRefusesAnArgumentItsMethodDoesNotTake
  Scenario: a read takes only its own arguments
    Given a client whose policy grants ubus_read on every pair
    When it adds an argument the method does not take, one of another type, or text that is not a plain name
    Then the call is refused, and ubus never runs

  # bound to: TestUbusReadNeverRunsEveryInitScript
  Scenario: asking about services does not run every init script
    Given a client whose policy grants ubus_read on every pair
    When it lists the services and names none
    Then the router answers from its files, and no init script runs
    But for one named service it says whether that one is running

  # bound to: TestUbusReadListIsTheOneReviewed
  Scenario: the list is a reviewed one
    Given the list of reads in the program
    Then none of them is a call only the owner may make
    And a read added to it is noticed by its number

  # bound to: TestUbusReadUnderAnApprovalSection
  Scenario: a read never waits for the owner, and still asks what its policy asks
    Given a client whose changes wait for the owner's approval
    When it reads through ubus_read
    Then the read is answered at once
    But a policy that asks the second factor for everything asks it for a read too
    And a policy that would hold a read for approval does not load

  # bound to: TestUbusReadNeedsItsOwnGrant
  Scenario: the policy still decides
    Given a client whose policy grants ubus_call and not ubus_read
    When it calls ubus_read
    Then the call is refused
    Given a client whose policy grants ubus_read on system.board
    When it reads the uptime through ubus_read, or calls ubus_call
    Then the call is refused
    And a grant of network.* does not cover the object network.interface.lan
