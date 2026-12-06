# Quality Gates

## Per-commit checks
Run checks relevant to the change:
- Python: format, lint, type-check and targeted pytest.
- Rust: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, targeted `cargo test`.
- Frontend: TypeScript type-check, lint and targeted tests.
- Contract: JSON Schema validation and positive / negative fixtures.
- Security: path / argv / output validation tests.
- Docs: links / code examples / Mermaid syntax review where practical.

Do not run expensive E2E on docs-only commits.

## PR gates
- Relevant unit / integration checks pass.
- No unreviewed dependency added.
- No secret scan finding.
- No generated artifact accidentally staged.
- Focused readable diff.
- Public support claims match tests actually run.
- Security invariant changes receive explicit review.

## Release gates
- Full supported test suite passes.
- Real Windows Sandbox E2E on documented host.
- Deliberately broken migration fails; corrected one passes.
- Report schema validates and export is reproducible.
- Installer / contract hashes recorded.
- Clean and upgrade install paths exercised.
- Known limitations and host support published.

## Honesty
When Sandbox / virtualization is unavailable, mark E2E blocked / skipped. Fake adapter tests are not a substitute for real Windows E2E.
