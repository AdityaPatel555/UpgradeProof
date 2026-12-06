# Release Policy

## Early development
- Use `0.x` while contract, report and IPC formats evolve.
- Do not claim stable compatibility before a policy exists.
- Each release states tested Windows edition / build, Sandbox prerequisites, installer adapters and limitations.

## Release qualification
1. Unit / integration / security suites pass.
2. Real Windows Sandbox E2E runs on documented supported host.
3. Broken migration fails and corrected migration passes.
4. Report schema validates and export is reproducible.
5. Public docs match supported behavior.
6. Dependency and license review complete.
7. Release artifacts have checksums.
8. Signing secrets are never committed; if signing is added later, protect private key and document recovery implications.

## Versioning
Use SemVer when public APIs stabilize. Until then, contract / report / IPC each have explicit schema versions.
