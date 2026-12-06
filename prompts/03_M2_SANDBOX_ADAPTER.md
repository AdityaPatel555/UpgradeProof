# Antigravity sub-prompt: M2 Windows Sandbox adapter

Read `docs/WINDOWS_SANDBOX.md`, `docs/THREAT_MODEL.md`, `docs/ARCHITECTURE.md` and current official Microsoft docs before implementation.

Implement the real Sandbox adapter only after verifying actual host prerequisites:
1. Read-only host preflight for Windows edition / build, virtualization and Sandbox feature.
2. Per-run staging folders with canonical paths and unique run ID.
3. Generate `.wsb` configuration with networking and unnecessary host integrations disabled.
4. Map only a unique input directory read-only and a dedicated output directory read-write.
5. Guest bootstrap validates staged manifest / hashes and writes bounded structured result.
6. Rust host adapter starts / monitors / cancels Sandbox using documented behavior validated on this Windows host.
7. Collector validates guest output schema, path, type, count and size; never executes guest output.
8. Add timeout / cancellation / cleanup and adversarial tests.

Missing Sandbox must return BLOCKED. Never install Windows features, change firmware settings or weaken security without explicit user approval. Never fall back to local execution. Keep fake adapter visibly separate and SIMULATED.
