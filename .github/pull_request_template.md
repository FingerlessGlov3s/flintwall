## What and why

<!-- What changed, and the problem it solves. Link the issue. -->

## Checklist

- [ ] Settings catalogue updated: every setting this touches is implemented or listed as omitted with a reason (`go test ./internal/schema/catalog`).
- [ ] IPv6 tested as well as IPv4, or this says which family the result covers.
- [ ] Tests can fail: expected results come from an independent policy, and each deny test has a positive control.
- [ ] Documentation address ranges only (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and private AS numbers. No real addresses, hostnames, keys or credentials.
- [ ] Decisions recorded in `docs/spec/14-decisions.md`, spike results in `test/spikes/README.md`, milestone state in the roadmap's Progress table.
- [ ] `go build ./...`, `go vet ./...` and `go test ./...` pass.

## Tests run

<!-- Which of test/net, test/e2e and test/os you ran, and which you did not. -->
