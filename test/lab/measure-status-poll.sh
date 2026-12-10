#!/bin/sh
# Measures what polling the status of five windows costs the core, against the spec's budget (under 1% of a core
# for five open windows), on a lab VM: five pollers, each a different object, once a second through the web port
# with a session cookie and the background mark, over IPv4 and then IPv6, the core's CPU read from /proc before and
# after with an idle stretch of the same box as the control (T-WEB-POLL, A-3978).
#
#   VM=root@<address> [POLL_SECONDS=600] sh test/lab/measure-status-poll.sh
#
# The result is in the test's log lines "poll-budget:"; record them with the hardware, the date and the
# commit. Over budget the test fails, and the owner is told which object costs most before status moves into the
# core (A-3487): rerun with one window at a time by editing the window list in test/net/statuspoll_linux_test.go.
# It goes through test/lab/run-net-tests.sh, so SSH, SCP, DIR and RUN are as that script says; NET_ONLY=1 is set.
set -eu
: "${VM:?set VM to root@address}"
FW_POLL_SECONDS=${POLL_SECONDS:-600}
export FW_POLL_SECONDS NET_ONLY=1
exec sh "$(dirname "$0")/run-net-tests.sh" -test.run '^TestStatusPollBudget$'
