# Contributing to UpgradeProof

UpgradeProof is an early-stage public project focused on safe, reliable desktop upgrade verification.

## Before contributing
- Read `README.md`, `docs/MVP_SCOPE.md`, `docs/ARCHITECTURE.md` and `docs/THREAT_MODEL.md`.
- Search issues before opening a new one.
- Propose an ADR for substantial architecture / security changes.

## Principles
- Keep changes focused and independently testable.
- Add tests for behavior and failure cases.
- Never execute target installers or user commands on host.
- Never weaken Sandbox security without explicit review.
- Version contract / protocol / report schemas.
- Update docs when public behavior changes.
- Never commit secrets, signing keys, real user data, local DBs, logs or generated installers.

## Commits
Use Conventional Commit style:
- `feat(contract): add JSON record preservation assertion`
- `test(sandbox): verify network-disabled WSB config`
- `fix(artifacts): reject guest output traversal`
- `docs(roadmap): record M2 exit criteria`

Commits should be meaningful. Do not create empty / cosmetic commits to inflate activity.

## Tests
Run focused tests and list commands / results in PR. Real Windows Sandbox E2E must be distinguished from simulated tests.

## PRs
Include problem, issue, scope, tests, security implications, screenshots where relevant, and limitations / blocked platform tests.

## Security
Do not publish exploitable vulnerability details in ordinary public issues. Follow `SECURITY.md`.
