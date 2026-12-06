# Open Decisions / Decision Log

Do not silently decide items that affect user-facing promises, security or compatibility.

| ID | Question | Proposed default | Decision gate |
|---|---|---|---|
| OD-01 | Repository license? | Apache-2.0 selected as initial default; owner can change before first push | Bootstrap |
| OD-02 | Minimum supported host? | Windows 11 supported editions with Sandbox; exact build verified in preflight | M2 |
| OD-03 | First installer? | Tauri NSIS | M0 |
| OD-04 | Sample state format? | JSON first; SQLite adapter after vertical slice | M0 / M4 |
| OD-05 | UI automation? | Not required for initial sample; script / command checks first | M3 |
| OD-06 | Project metadata location? | Per-user app data plus user-selected project root | M1 |
| OD-07 | CLI? | Defer until engine API stabilizes | M6 |
| OD-08 | CI? | Defer; later supported self-hosted Windows runner | M7 |
| OD-09 | Installer command policy? | Explicit adapter and structured argv; no universal switch auto-detection | M0 / M3 |
| OD-10 | Sample artifacts? | Local test artifacts; do not publish unsigned artifacts as production release | M0 |

## Decision process
For material choices create ADR with context, options, decision, consequences, security impact, migration plan and official docs. Update this table to Accepted / Rejected / Deferred with date and ADR.
