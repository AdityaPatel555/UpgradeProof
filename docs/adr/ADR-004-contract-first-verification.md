# ADR-004: Contract-First Continuity Verification

- **Status:** Proposed
- **Date:** 2026-12-06

## Context
Applications have different data formats and user-visible invariants. Universal automatic comparison would create false positives and false passes.

## Decision
Use versioned JSON contract with developer-declared artifacts, guest steps, fixtures and typed assertions. Report only what can be verified.

## Consequences
Users must describe their continuity requirements. JSON Schema is a public compatibility surface. Generic assertions cover common patterns; app-specific checks run inside guest. No opaque AI verdict in core.
