# Antigravity sub-prompt: M0 sample upgrade target

Use after public repository bootstrap. Read `docs/MVP_SCOPE.md`, `docs/ROADMAP.md`, `docs/CONTRACT_SPEC.md` and `docs/IMPLEMENTATION_BACKLOG.md`.

Goal: prove the continuity problem with a small sample Tauri application before building the UpgradeProof desktop UI.

Build under `examples/upgrade-target/`:
- v1.0.0: Tauri sample app with stable app ID and a simple versioned JSON state file under its own app data directory.
- State contains synthetic records, preferences and stable IDs / relationships.
- A deterministic fixture generator writes a predictable data set.
- v2.0.0: changes state format, preserves stable IDs and existing values, and introduces a new field with an explicit default / transformation.
- A test-only broken migration drops or mutates a known record.
- A verifier produces deterministic expected / observed output.

Build actual Windows NSIS packages for v1 and v2 if the local environment supports it. Do not execute these installers on the host to test the upgrade. Use a supported disposable Windows environment. If Windows Sandbox is not available, stop at build / static validation and mark sandbox validation blocked.

Tests must prove:
1. fixed-seed fixture generation is repeatable;
2. correct v2 migration preserves records / relationships and adds the intended field;
3. broken migration is detected;
4. no real user data is used.

Keep the sample app small. Make small issue-linked commits for coherent units: v1 shell, persistence, fixture generator, v2 migration, broken case tests, packaging documentation. Update README / support matrix with exact tested facts only.
