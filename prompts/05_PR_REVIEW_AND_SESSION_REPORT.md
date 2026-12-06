# Antigravity sub-prompt: PR review and session closeout

Before ending any work session:
1. Inspect `git status`, staged files, complete diff and recent log.
2. Run secret / artifact scan. Check for credentials, private keys, real user data, personal paths, DB files, logs, binaries and installer artifacts.
3. Run relevant formatting, lint, type-check and tests.
4. Verify tests marked as passed actually ran. List skipped / blocked tests.
5. Review security boundary changes: host execution, path handling, Sandbox mappings, network, IPC, guest output and HTML rendering.
6. Ensure each commit is focused, meaningful and uses Conventional Commit format.
7. Update docs, backlog and support matrix truthfully.
8. Open / update focused PR with issue link, scope, tests, security impact and limitations; merge only if gates pass.
9. Report repo URL, branch, commit hashes / subjects, test commands / results, actual Sandbox status and next three smallest tasks.

Do not create empty commits, split atomic changes for count, or claim contribution graph updates as guaranteed.
