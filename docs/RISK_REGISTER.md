# Risk Register

| ID | Risk | Likelihood / impact | Mitigation | Trigger |
|---|---|---|---|---|
| R-01 | Sandbox unavailable on host edition | Medium / High | Early preflight, support matrix, fake adapter only in tests | M0 |
| R-02 | Sandbox lifecycle automation is difficult | Medium / High | Prototype benign guest before full engine; isolate adapter | M2 |
| R-03 | Installer requires network | Medium / Medium | Pre-stage dependencies; guest network stays off | Per project |
| R-04 | Installer silent switches differ | High / Medium | Explicit adapter / contract; no universal assumption | M0 / M3 |
| R-05 | Malicious guest output / path traversal | Medium / High | Strict manifest, canonical paths, quotas, never execute | M2 |
| R-06 | Raw comparison false positives | Medium / High | Semantic assertions by stable key / explicit transforms | M1 / M4 |
| R-07 | Required skipped assertion creates false PASS | Low / Critical | Central verdict rules, plan-completeness checks, and regression tests | M1 |
| R-08 | Secrets or real user data staged | Medium / Critical | Synthetic fixtures, allowlists, secret scan, no home mapping | All |
| R-09 | WinApp CLI preview changes | Medium / Medium | Optional adapter and capability check | M6 |
| R-10 | Scope becomes generic automation suite | High / Medium | MVP boundaries and issue backlog gate | Every planning review |
| R-11 | Contribution expectations misunderstood | Medium / Low | Official graph criteria and meaningful commits to main | Bootstrap |
| R-12 | UpgradeProof metadata migration damages history | Low / High | Backup before migration and fixture tests | M1 / M4 |
| R-13 | CI runner lacks virtualization / Sandbox | High / Medium | Local first; later validate self-hosted runner | M7 |

Review after each milestone and whenever an assumption is disproven.
