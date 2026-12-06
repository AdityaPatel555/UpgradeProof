# Product Charter

## Product
**UpgradeProof** — Prove your upgrades. Protect your users.

## Vision
Make release-to-release continuity testing a normal, repeatable part of shipping desktop software, so developers catch data loss and workflow regressions before users receive an update.

## Mission
Provide a local-first workbench that installs a previous application release in a disposable Windows environment, creates representative user state, performs the target release's real upgrade path, validates developer-defined continuity requirements and records reproducible evidence.

## Problem statement
A clean installation verifies that a release can start from an empty state. It does not prove that an existing user's accumulated data and workflows survive an upgrade. Installer success is not proof that migrations, encrypted state, preferences or files remain correct.

## Primary audience
- Independent Windows desktop developers.
- Small software teams shipping Windows desktop applications.
- Developers of Tauri / Electron / native Windows applications who own their data migrations and packaging.

Secondary audiences later: QA / release engineers, open-source maintainers and maintainers of supported self-hosted Windows CI runners.

## Core promise
“Given a declared continuity contract and two application releases, UpgradeProof can reproduce an upgrade in an isolated environment and tell the developer which requirements passed, failed, were skipped or could not be evaluated.”

## Product principles
1. **Continuity over installation:** Verify user data and workflows, not just installer exit codes.
2. **Real upgrade path:** Execute supplied release artifacts and intended upgrade mechanism in the guest.
3. **Explicit contracts:** Developers declare what must remain true; the product does not pretend to infer every app's semantics.
4. **Evidence before score:** Every verdict maps to assertions and evidence.
5. **Local-first:** Projects, run metadata and evidence stay on the machine by default.
6. **Safe by default:** Target code runs in disposable guest, not on host.
7. **Honest results:** Separate application defects from infrastructure failures and untested conditions.
8. **Incremental scope:** Prove one Windows path before broadening platform / installer coverage.

## Differentiation hypothesis
Existing tools provide pieces: installer construction, update delivery, OS isolation, UI automation and certification. UpgradeProof's proposed differentiation joins real version-to-version installation with developer-defined state contracts, semantic assertions and reproducible evidence. This is a hypothesis to validate with users; do not market the product as an uncontested category.

## Business hypothesis
An open-source local core may earn developer trust. Possible later paid value: shared team test suites, managed artifact retention and CI orchestration. Do not build monetization features before validating repeat usage.

## Success signals
- A developer runs a complete upgrade test without manually operating Sandbox.
- A deliberately broken migration is detected reliably.
- A corrected release passes the same test.
- Results distinguish product defects from infrastructure failures.
- At least three external Windows desktop developers understand the value and provide feedback.
