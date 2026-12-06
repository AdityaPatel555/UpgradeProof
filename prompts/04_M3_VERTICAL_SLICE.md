# Antigravity sub-prompt: M3 full upgrade vertical slice

Read the current contract, execution, Sandbox and test specifications.

Connect the already tested sample target and engine:
1. Stage and hash v1 / v2 installers and guest scripts.
2. Start fresh Sandbox with restrictive profile.
3. Install v1 in guest.
4. Generate seeded synthetic user data inside guest.
5. Capture declared baseline and hashes.
6. Execute v2 upgrade inside guest with explicit installer adapter / exit-code semantics.
7. Capture post-upgrade state.
8. Run contract assertions and classify results.
9. Emit guest result manifest to output mapping.
10. Validate / collect output on host as untrusted data.
11. Persist run events, assertions and canonical JSON / HTML report.
12. Run once with the deliberately broken migration (must FAIL), then with fixed migration (must PASS).

Critical: prove the target installer process runs inside guest and never on host. If environment prerequisites are absent, mark the real E2E blocked. Do not pass the simulated adapter result off as real.

Keep one active backlog task at a time; create small commits for independently testable phases. Update support matrix with host / build / versions only after real test.
