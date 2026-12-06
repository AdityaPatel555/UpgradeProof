# ADR-002: Windows Sandbox as First Execution Backend

- **Status:** Proposed
- **Date:** 2026-12-06

## Context
Target installers and application code must execute away from the developer's host. A disposable Windows guest is required.

## Decision
Use Windows Sandbox as first real execution backend. Add adapter interface and fake adapter for tests. Disable guest networking by default and map only a per-run read-only input folder plus dedicated output folder.

## Alternatives
- Host execution: rejected because target installers / scripts are untrusted.
- Docker: does not provide the same Windows desktop / installer environment and adds a platform dependency.
- Full Hyper-V VM management: potentially more flexible but more operations for MVP.
- WinApp CLI sandbox flow: promising but public preview; keep optional.

## Consequences
Windows edition / virtualization prerequisites limit host support. Guest lifecycle and result transfer require testing. Network-dependent installers require staged dependencies or separately reviewed future profile. Sandbox is risk reduction, not perfect containment.
