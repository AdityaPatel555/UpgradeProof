# First message to send Antigravity

I am starting a new public project called UpgradeProof. I have attached the complete `UpgradeProof_Antigravity_Pack.zip`.

Treat `ANTIGRAVITY_MASTER_PROMPT.md` as the governing instruction set and the rest of the pack as the project source of truth. Read the documents before implementation.

Start working now, but do it incrementally:
1. Audit the local development environment and GitHub authentication without exposing credentials.
2. Create `AdityaPatel555/UpgradeProof` as a **public standalone GitHub repository from the beginning**, with `main` as the default branch. If you cannot create a public remote, leave it local and give me the exact manual steps; do not create a private repository.
3. Bootstrap the repository with the supplied docs, license, security / contribution policy and templates.
4. Use several small, meaningful commits for independently complete work. Do not create empty, cosmetic or artificial commits. Run relevant checks before each commit and merge verified work into `main`.
5. Begin M0 only: build the small Tauri sample target with v1 / v2 synthetic state, deterministic fixtures, a deliberately broken migration test and NSIS packaging proof.
6. Do not start the complete UpgradeProof UI or later milestones yet. The priority is to prove the core upgrade-continuity workflow.

Follow all stack and security constraints in the master prompt. In particular, never run target installers or target-supplied commands on my host. If Windows Sandbox is unavailable, report the real E2E as blocked; do not fake a pass or fall back to host execution.

At the end, report the public repo URL, files changed, commit hashes and subjects, exact tests and outcomes, Sandbox status, blockers and the next three smallest tasks.
