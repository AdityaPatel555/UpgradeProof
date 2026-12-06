# Antigravity sub-prompt: Public repository bootstrap

Use this only after reading `ANTIGRAVITY_MASTER_PROMPT.md`.

Goal: establish UpgradeProof as a public, standalone GitHub project without beginning a large implementation.

1. Inspect the current working directory and verify no existing project will be overwritten.
2. Check Git and GitHub CLI availability. Run `gh auth status` without printing tokens.
3. Check whether `AdityaPatel555/UpgradeProof` already exists. If it exists and is non-empty, stop before modifying it and report findings.
4. Confirm Git author name and email; verify the email is associated with the GitHub account.
5. Create a **public** repo with `main` as default if authorized. Never make a private repo as a workaround. If GitHub auth is unavailable, initialize local repo and provide exact manual steps to create the public remote.
6. Add the planning pack, README, Apache-2.0 LICENSE, .gitignore, CONTRIBUTING, SECURITY, issue templates and PR template.
7. Review staged files for keys, tokens, user paths, local databases, logs, binaries and generated installers.
8. Create several focused commits, one per independently complete and useful artifact or group. Do not create fake / empty commits or excessive cosmetic splits.
9. Push only after verifying visibility is Public and the staged diff is safe.
10. Report public URL, branch, commit hashes, author email verification result and any blocked steps.

Do not implement the full product during this bootstrap task.
