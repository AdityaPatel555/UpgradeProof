# UpgradeProof — Antigravity project pack

This is the product and engineering source of truth for starting UpgradeProof. Supply this folder (or ZIP) to Antigravity together with `ANTIGRAVITY_MASTER_PROMPT.md`.

## Included artefacts
- Product charter, PRD, user workflows, MVP scope and non-goals.
- System architecture, component design, data model and Rust↔Python IPC protocol.
- Versioned `upgradeproof.json` contract proposal.
- Windows Sandbox execution design and threat model.
- Assertion / report specifications, test strategy and quality gates.
- Roadmap, milestone backlog, risks and open decisions.
- Public GitHub strategy, contribution rules, PR / issue templates and ADRs.
- Master Antigravity prompt.

## Suggested reading order
1. `ANTIGRAVITY_MASTER_PROMPT.md`
2. `README.md`
3. `docs/PRODUCT_CHARTER.md`, `docs/PRD.md`
4. `docs/MVP_SCOPE.md`, `docs/ROADMAP.md`
5. `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`, `docs/WINDOWS_SANDBOX.md`
6. `docs/CONTRACT_SPEC.md`, `docs/IPC_PROTOCOL.md`, `docs/DATA_MODEL.md`
7. `docs/IMPLEMENTATION_BACKLOG.md`, `docs/QUALITY_GATES.md`
8. `docs/GITHUB_WORKFLOW.md`

## First actions for Antigravity
1. Inspect the local machine, Git, GitHub CLI authentication, Rust, Node, Python, Tauri prerequisites, virtualization and Windows Sandbox. Do not assume anything is installed.
2. Create a new **public** standalone GitHub repository named `UpgradeProof`, default branch `main`, if authenticated access is available. If not, prepare the local repository and provide exact manual steps. Never silently create a private repository.
3. Commit the bootstrap in several small, coherent commits.
4. Build the M0 sample target: a small Tauri application with v1 and v2, synthetic user state and a deliberately broken migration fixture.
5. Prove that the intended continuity checks catch the broken migration and pass the corrected migration. Real Sandbox success must only be claimed after running on a supported Windows host.

## Important
This pack describes intended behavior, not implemented software. Do not claim any feature works until it has been built and tested. If Sandbox is unavailable, label real E2E as BLOCKED. Fake-adapter tests must be labelled SIMULATED, never as real Sandbox passes.

## License
Apache-2.0 is the selected default for the initial public repository; the owner may change it before the first push. Preserve third-party notices and do not include third-party code without reviewing its license.
