# Security policy

[Report a vulnerability privately to the maintainers](https://github.com/davidfeldi/passwd-page/security/advisories/new).
Use GitHub's **Report a vulnerability** form. Keep discussion in that private
report. Public issues and pull requests are for non-sensitive bugs only.

Include the affected revision, client, operating system, deployment type,
expected behavior and observed impact. Provide a minimal example using
disposable local data. Omit real secrets, URLs, receipts, tokens, database
files and identifying logs. If a credential was exposed, rotate it at the
issuing service. Revocation cannot retract a copy already received.

Maintainers triage reports privately, confirm affected versions, prepare a fix
and regression check, and coordinate release and advisory timing with the
reporter. Agree on attribution before disclosure. Flag any ongoing exposure
in the initial report.

## Support

Security fixes target the [latest stable release](https://github.com/davidfeldi/passwd-page/releases/latest).
Older versions and prereleases may require upgrading. Reports about unreleased
code are welcome too. Link format names such as v3 are independent of application
versions. Upgrade the server and embedded browser together, followed by local
clients. Check migration notes first.

## Release threat model

- A complete ordinary link grants retrieval while the share exists. Protected
  links also require a separate passphrase. A cancellation receipt grants
  deletion. Keep those credentials separate.
- The server sees metadata and controls availability. Clients encrypt locally.
  Browsers trust the delivered code. Compromised clients, extensions and
  distribution channels can expose data.
- A failed transfer can spend a read. Downloads, browser history, clipboard
  contents, backups and external logs have independent lifetimes.
- MCP hosts can retain arguments and results and may have other file access.
  Use private directories, trusted approval and the minimum necessary tools.
- Before release, revisit these assumptions, test migration and rollback with
  disposable data and verify packaged binaries and embedded UI. Update this
  policy when trust boundaries or support commitments change.
