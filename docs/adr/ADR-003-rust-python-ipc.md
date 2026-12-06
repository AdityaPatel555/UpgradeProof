# ADR-003: Versioned NDJSON Between Rust and Python

- **Status:** Proposed
- **Date:** 2026-12-06

## Context
Rust owns trusted host operations; Python owns test-domain logic. A process boundary allows independent testing and future engine reuse.

## Decision
Supervise Python child and communicate with UTF-8 NDJSON over stdin/stdout. stdout is protocol-only; stderr is logs. Messages include protocol version and request IDs. No generic host-execute method exists.

## Alternatives
- Local HTTP server: adds network / port boundary with no MVP need.
- Direct FFI: tighter coupling and harder process isolation.
- Shared database polling: poor event / cancellation semantics.

## Consequences
Protocol schema / compatibility tests required. Rust handles child crashes, message limits and cancellation.
