# UpgradeProof

**Prove your upgrades. Protect your users.**

UpgradeProof is a planned Windows-first, local-first desktop testing workbench for verifying that desktop applications preserve user data and existing functionality across real version-to-version upgrades.

A successful installer exit code is not proof that an upgrade is safe. UpgradeProof installs an older release in a disposable Windows environment, creates representative user state, performs the target release's real upgrade process, and evaluates developer-defined continuity contracts.

> **Status:** Planning / initial engineering. This README describes the intended product, not features already implemented.

## The problem

A clean installation verifies that a release can start from an empty state. Existing users have databases, settings, files, identities, preferences and workflows accumulated over time. A new release can install successfully while silently dropping records, breaking relationships, losing settings, invalidating encrypted data or preventing the application from starting.

UpgradeProof focuses on **release continuity verification**: checking the properties that should remain true when an existing installation moves from one release to another.

## Core workflow

1. Configure an application project and select previous and target release artifacts.
2. Define a versioned `upgradeproof.json` continuity contract.
3. Launch an isolated Windows Sandbox environment.
4. Install the previous release and generate synthetic user state.
5. Capture the baseline state.
6. Run the target release's actual upgrade installer / updater.
7. Execute post-upgrade data and functional assertions.
8. Collect logs and evidence, then create a reproducible report.

## Initial scope

- Windows host with Windows Sandbox and virtualization prerequisites.
- Tauri sample application as the first test target.
- NSIS upgrade path as the first supported packaging path.
- JSON / filesystem continuity checks first; SQLite assertions next.
- Local project and test history stored in SQLite.
- React + TypeScript UI, Tauri 2 + Rust host controller, Python test engine.
- Guest networking disabled by default.

## Planned technology

| Area | Technology |
|---|---|
| Desktop shell / trusted host | Tauri 2, Rust |
| UI | React, TypeScript |
| Test engine | Python 3.13+ |
| Local metadata | SQLite |
| Isolation | Windows Sandbox (`.wsb`) |
| Guest setup | PowerShell |
| Optional UI automation | Windows UI Automation / WinApp CLI adapter |
| Reports | Versioned JSON, HTML, JUnit XML |

No new frontend or backend framework is required for MVP. Add dependencies only when justified by a concrete requirement and reviewed.

## MVP non-goals

- Running target installers or target scripts on the host.
- Cloud execution, hosted dashboards, user accounts or paid services.
- Linux / macOS support.
- Generic-purpose UI automation framework.
- Automatic repair of failed migrations.
- AI-generated verdicts.
- Support for every installer technology.

## Proposed repository layout

```text
UpgradeProof/
├── apps/desktop/                  # Tauri + React + TypeScript
├── packages/contracts/            # JSON Schema and examples
├── packages/python-engine/        # Python contract and test engine
├── examples/upgrade-target/       # Sample v1 / v2 application
├── scripts/                        # Safe development scripts
├── docs/                           # Product, architecture, security, roadmap
├── tests/
├── .github/
├── ANTIGRAVITY_MASTER_PROMPT.md
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE
└── README.md
```

The exact layout may evolve through ADRs. Preserve product boundaries and security invariants.

## Development principles

- Test the real upgrade path, not merely a clean install.
- Prefer deterministic, explainable assertions over opaque scores.
- Separate application failures from infrastructure failures.
- Execute target code only inside the disposable guest.
- Keep the host controller small, auditable and least-privileged.
- Make every run reproducible from recorded inputs and versions.
- Ship vertical slices with small, meaningful commits and automated verification.

See `docs/REFERENCES.md` for official Windows, Tauri and GitHub documentation.
