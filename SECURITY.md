# Security policy

Flintwall is in development and has no released versions yet, so there is no supported-versions table. Once there are releases, this file will say which ones get fixes.

## Reporting a vulnerability

Do not open a public issue for a security problem. Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Only the maintainers can see the report.

Please include:

- what you found and what it lets an attacker do;
- the commit or version, and how you built or ran it;
- steps or a test that show it, using documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), never addresses or credentials from a real network;
- whether it is already public.

There is no service-level promise yet. A report will be acknowledged, assessed and fixed as a volunteer project can, and the reporter is told what was decided. Please keep it private until a fix is available or a date is agreed.

## What counts

The firewall's job is to fail closed, so these are in scope as vulnerabilities: traffic that a policy denies passing, a window during a commit, restart or boot where something denied gets through, a way around authentication, a secret appearing in the configuration, its history, a log or an API response, an addon escaping its sandbox, and a signed release or update accepted when it should not be.

Out of scope: the lab-only scripts and test keys under `test/` and `testdata/` directories (they protect nothing, see [internal/certs/testdata/README.md](internal/certs/testdata/README.md)), and bugs in Alpine, the kernel or other packages the image installs, which belong to those projects. Tell us if Flintwall's use of one is the problem.
