# ADR-001: Technology Stack

- **Status:** Proposed
- **Date:** 2026-12-06

## Context
UpgradeProof requires a Windows desktop UI, host-level process / Sandbox orchestration, a test engine and local persistence. The project should deepen the developer's existing skills rather than introduce frameworks for novelty.

## Decision
Use Tauri 2 + Rust for desktop shell and trusted host controller, React + TypeScript for UI, Python 3.13+ for contract / assertion / report logic, and SQLite for local metadata.

## Alternatives
- Electron + Node: unnecessary framework shift for this use case.
- FastAPI local server: adds an extra local HTTP boundary with no MVP need.
- Python-only GUI: not aligned with the chosen Tauri / Rust host design.
- Cloud backend: out of scope and conflicts with local-first MVP.

## Consequences
Rust↔Python IPC must be versioned and supervised. Packaging is more complex than a web app, but host operations remain small and security-focused.
