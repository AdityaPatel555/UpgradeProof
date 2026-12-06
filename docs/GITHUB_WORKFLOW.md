# Public GitHub and Contribution Workflow

## 1. Public from day one
- Repository: `UpgradeProof`.
- Owner: user's existing GitHub account.
- Visibility: **Public at creation time**.
- Default branch: `main`.
- Standalone repository, not a fork.
- Never push secrets, private keys, real user data, local databases, logs or installer binaries.
- Never create a private repo as a temporary step.

Suggested description:
> Windows-first, local-first desktop upgrade continuity testing. Verify that application upgrades preserve user data and workflows in disposable Windows Sandbox environments.

Suggested topics: `windows`, `tauri`, `rust`, `python`, `desktop-app`, `software-testing`, `upgrade-testing`, `windows-sandbox`, `data-migration`, `developer-tools`.

## 2. Contribution graph — accurate expectations
GitHub's official Profile contributions reference says repository creation always counts. Commits have conditions including an email associated with the account, a standalone repository rather than a fork, and being on the default branch or `gh-pages`; additional account / repository relationship conditions apply. Issues, PRs and discussions have separate eligibility criteria.

Practical rules:
- Confirm `git config user.email` is associated with GitHub account (or configured GitHub noreply address).
- Feature-branch commits generally appear as commit contributions after reaching the default branch through merge.
- A qualifying PR can count separately; commit graph rules still apply to commits.
- Public visibility alone does not make every commit count.
- Updates may not appear instantly.

Official reference: https://docs.github.com/en/account-and-profile/reference/profile-contributions-reference

## 3. Meaningful contribution-maxxing
Optimize for steady, visible, useful progress—not manufactured activity.

Good commit-sized changes:
- One complete, independently useful spec.
- One schema with positive / negative validation tests.
- One assertion adapter with tests.
- One run-state transition group.
- One Sandbox preflight capability.
- One guest phase with bounded output and tests.
- One reproducible bug fix with regression coverage.
- One focused screen connected to actual engine data.

Never:
- Create empty commits.
- Change whitespace / rename files only to increase count.
- Add fake tests or falsely claim completion.
- Split one atomic change solely to inflate contribution count.
- Commit generated binaries, logs, databases or local screenshots except intentional small docs assets.
- Commit to `main` with failing tests just to get a square.

## 4. Commit format
Use Conventional Commit style: `<type>(<scope>): <imperative summary>`.

Types: `feat`, `fix`, `test`, `docs`, `refactor`, `perf`, `build`, `ci`, `chore`, `security`.

Examples:
- `docs(product): define upgrade continuity problem`
- `docs(architecture): document host and guest trust boundaries`
- `feat(contract): validate schema version`
- `test(contract): reject traversal paths`
- `feat(engine): add deterministic run state machine`
- `feat(assertions): compare JSON records by stable identity`
- `test(assertions): detect dropped records after migration`
- `feat(sandbox): generate network-disabled WSB profile`
- `fix(artifacts): reject guest output path traversal`

A commit should be reviewable and meaningful. One commit per small complete task is good; several commits per milestone are expected.

## 5. Branch / PR workflow
Branches: `docs/<topic>`, `feat/<topic>`, `fix/<topic>`, `test/<topic>`, `security/<topic>`.

For each issue:
1. Branch from current `main`.
2. Implement one focused task.
3. Commit verified slices (one or more).
4. Push and open PR linking issue.
5. Run checks and inspect diff.
6. Merge when green.
7. Pull latest `main`.

For solo work, direct verified issue-linked commits to `main` are acceptable for small changes where PR overhead adds no value. Do not create fake PRs.

## 6. Suggested bootstrap commits
1. `docs: add UpgradeProof project overview`
2. `docs: define product charter and target users`
3. `docs: specify MVP scope and acceptance criteria`
4. `docs: add architecture and trust boundaries`
5. `docs: define continuity contract v1`
6. `docs: specify Rust Python IPC protocol`
7. `docs: add Windows Sandbox security design`
8. `docs: add roadmap and implementation backlog`
9. `chore: add repository templates and hygiene files`

Separate docs only when each artifact is independently complete and reviewed. Combine tightly coupled files rather than creating noisy commits.

## 7. Git checks
Before work:
```powershell
git config --get user.name
git config --get user.email
gh auth status
```
Never print tokens. After push / merge:
```powershell
git status --short
git log --oneline --decorate -20
git branch --show-current
```

## 8. Public hygiene
- `.gitignore` for `.env`, keys, venvs, Rust / Node build output, databases, logs and installers.
- `SECURITY.md`, `CONTRIBUTING.md`, issue / PR templates.
- Dependency review only when configured / tested; avoid badge theater.
- Pin CI actions to reviewed versions / SHAs where practical.
- Never commit Tauri updater private keys. If updater signing is added, protect the key and document recovery / rotation implications.
