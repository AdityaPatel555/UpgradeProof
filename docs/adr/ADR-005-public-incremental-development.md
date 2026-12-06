# ADR-005: Public, Issue-Driven, Incremental Development

- **Status:** Proposed
- **Date:** 2026-12-06

## Context
The repository should be public from day one and show steady, understandable engineering progress.

## Decision
Create standalone public repository with `main` as default. Track work as small issues. Use focused branches / PRs where practical and meaningful commits for independently reviewable changes. Merge verified work to `main`.

## Consequences
Secrets / local artifacts must be excluded from first commit. Feature branch commits may not immediately appear as commit contributions; follow GitHub official criteria. Empty / cosmetic commits are prohibited.
