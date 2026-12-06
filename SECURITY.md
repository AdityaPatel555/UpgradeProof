# Security Policy

## Scope
UpgradeProof handles untrusted installers, binaries, contracts and guest-generated evidence. Reports involving host execution, Sandbox escape, path traversal, secret exposure, unsafe IPC, malicious report rendering or artifact collection are important.

## Reporting
Do not include exploit details, credentials or sensitive logs in public issues. Use GitHub private vulnerability reporting if enabled. If unavailable, request a private contact channel without posting reproduction details publicly.

## Security expectations
- Target code runs only in disposable guest.
- Guest networking disabled by default.
- Host paths tightly scoped.
- Guest output untrusted.
- Normal tests require no secrets or real user data.

During early 0.x, security fixes target latest public development version.
