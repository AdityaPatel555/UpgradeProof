# Antigravity Prompt Library

`ANTIGRAVITY_MASTER_PROMPT.md` is the governing instruction set. These smaller prompts are invoked at the corresponding roadmap milestone and must not override the master constraints.

| Prompt | Use |
|---|---|
| `00_BOOTSTRAP_PUBLIC_REPO.md` | Public GitHub repository and docs bootstrap |
| `01_M0_SAMPLE_TARGET.md` | Small Tauri v1 / v2 sample app and migration proof |
| `02_M1_CONTRACT_ENGINE.md` | Contract validation and deterministic assertion engine |
| `03_M2_SANDBOX_ADAPTER.md` | Windows Sandbox adapter and secure artifact collection |
| `04_M3_VERTICAL_SLICE.md` | Real v1→v2 end-to-end upgrade test |
| `05_PR_REVIEW_AND_SESSION_REPORT.md` | Quality review and work-session closeout |

Do not invoke a later milestone prompt before its dependencies and exit criteria are met. Each prompt still follows the master GitHub, technology and security rules.
