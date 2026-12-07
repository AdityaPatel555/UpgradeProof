# Windows Sandbox Adapter Design

## Support boundary
Windows Sandbox is the first real execution backend. It is a disposable Windows guest, not a universal feature. Initial target is a supported Windows 11 host with Sandbox feature and hardware virtualization enabled. Preflight reports exact capability / prerequisite status.

## Preflight readiness model (`UP-022`)
`upgradeproof.preflight` (`PreflightStatus`, `CapabilityState`, `CapabilityRecord`, `PreflightResult`, `evaluate_preflight_status`, `evaluate_preflight`) models host readiness from already-observed capabilities without inspecting the machine or altering host state:

- **Aggregate outcomes:**
  - `READY` (`can_execute=True`): every recorded capability is `AVAILABLE`.
  - `DEGRADED` (`can_execute=True`): all required capabilities are `AVAILABLE`, while one or more optional capabilities are `UNAVAILABLE` or `UNKNOWN` (without pretending optional capabilities succeeded).
  - `BLOCKED` (`can_execute=False`): at least one required capability is `UNAVAILABLE` or `UNKNOWN`. Empty capability collections are rejected (`PreflightValidationError`) rather than producing a misleading `READY` outcome, and callers cannot override derived aggregate status.
- **Required vs. optional & `UNKNOWN` handling:** Required checks (`required=True`) block execution whenever `UNAVAILABLE` or `UNKNOWN`; optional checks (`required=False`) degrade readiness to `DEGRADED` without blocking execution. `UNKNOWN` is explicit and never silently treated as `AVAILABLE`.
- **Separation from host detection:** `UP-022` defines pure, immutable, bounded domain models preserving deterministic capability order and strictly rejecting arbitrary environment dumps, secrets, personal profile paths, and unbounded payloads. Actual read-only host inspection belongs to `UP-023`.
- **Non-mutating guarantee:** Preflight is strictly read-only and must never enable or toggle Windows features, alter firmware/virtualization settings, request elevation, install tools, execute target installers, or start Windows Sandbox.

## Windows preflight detection (`UP-023`)
`upgradeproof.preflight.windows` (`WindowsPreflightDetector`, `inspect_windows_preflight`, `SystemWindowsHostProbe`, `evaluate_windows_host_snapshot`) performs explicit, strictly read-only host inspection on demand (never at package import time) and feeds `UP-022` `evaluate_preflight()`:

- **Capabilities queried (deterministic order):**
  - **Required (`required=True` -> `BLOCKED` if `UNAVAILABLE` or `UNKNOWN`):**
    1. `host.os.supported`: Host OS and UpgradeProof product policy. UpgradeProof currently targets **Windows 11 client** (`build >= 22000`) only. While Microsoft documents Windows Sandbox on Windows 10 `1903+` (`build >= 18362`), Windows 10 hosts are reported as `UNAVAILABLE` (`meets_product_policy=false`, `meets_sandbox_platform_minimum=true`) so the broader Windows feature floor does not silently expand UpgradeProof's supported matrix. Non-Windows hosts report `UNAVAILABLE` and skip all Windows-specific queries, marking unqueried Windows capabilities `UNKNOWN`.
    2. `host.edition.supported`: Normalized reliable Windows edition IDs (`EditionID` / Win32 `GetProductInfo` SKU). Pro, Enterprise, Pro Education, SE (`CloudEdition` / `CloudEditionN`, Win32 SKU `203` `PRODUCT_CLOUDEDITION` / `202` `PRODUCT_CLOUDEDITIONN`), and Education are `AVAILABLE`; Windows Home variants (`Core`, `CoreN`, `CoreSingleLanguage`, `CoreCountrySpecific`, `Home`), S-mode/Cloud (`Cloud` / `CloudN`, Win32 SKU `178` `PRODUCT_CLOUD` / `179` `PRODUCT_CLOUDN`), and Server editions are `UNAVAILABLE`; unrecognized or conflicting `EditionID` vs. SKU support states (such as `CloudEdition` vs. `178` or `Cloud` vs. `203`) are `UNKNOWN` (never guessed from marketing substrings).
    3. `host.architecture.supported`: Native OS CPU architecture detected via `IsWow64Process2` / 64-bit registry view (never Python process architecture under WOW64/emulation). `AMD64` is supported; `ARM64` requires Windows 11 `22H2` (`build >= 22621`, `UNAVAILABLE` below, `UNKNOWN` if build cannot be verified).
    4. `windows.sandbox.feature`: Read-only inspection of `Containers-DisposableClientVM` via `Get-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM` (with unprivileged read-only `Win32_OptionalFeature` CIM fallback when DISM requires elevation). `Enabled` (`InstallState=1`) yields `AVAILABLE`; `Disabled` / `DisabledWithPayloadRemoved` (`InstallState=2`) yields `UNAVAILABLE`; pending states (`EnablePending`, `DisablePending`, etc.), `Absent`/`Unknown`, missing tools, permission errors, timeouts, or malformed/oversized outputs yield `UNKNOWN`.
    5. `hardware.virtualization.extensions`: Distinguishes CPU virtualization support (`Win32_Processor.VMMonitorModeExtensions` and `SecondLevelAddressTranslationExtensions`) from firmware and hypervisor state. Missing extensions with `HypervisorPresent=false` yield `UNAVAILABLE`; false/missing flags when `HypervisorPresent=true` or hypervisor state is unknown yield `UNKNOWN`.
    6. `hardware.virtualization.firmware`: Inspects `Win32_Processor.VirtualizationFirmwareEnabled`, `Win32_ComputerSystem` (`HypervisorPresent`, `Manufacturer`, `Model`, `SystemFamily`), and optional non-serial `Win32_BIOS` / `Win32_BaseBoard` indicators. Unrecognized or empty system strings yield `running_in_vm=None` (indeterminate) and are **never** classified as confirmed bare metal (`False`), and a single ambiguous or uncorroborated BIOS/BaseBoard marker never establishes `running_in_vm=True` (BIOS/BaseBoard VM detection requires two corroborating DMI sources or an unambiguous marker alongside `HypervisorPresent=true`). `HypervisorPresent=true` is never treated by itself as proof of firmware or nested virtualization; when `running_in_vm=true`, when `running_in_vm` is indeterminate (`None`) while `HypervisorPresent` is `true` or `None`, or when a hypervisor masks `VirtualizationFirmwareEnabled=false`, the capability reports `UNKNOWN` unless nested virtualization is explicitly verified. Only `VirtualizationFirmwareEnabled=true` with `HypervisorPresent=false` (when no VM is detected) or explicit confirmed bare metal (`running_in_vm=false`) yields `AVAILABLE`, and only `VirtualizationFirmwareEnabled=false` with `HypervisorPresent=false` (when not inside a VM) yields `UNAVAILABLE`.
    7. `sandbox.resources.memory`: Minimum `4 GiB` (`4,294,967,296` bytes) physical RAM (`GlobalMemoryStatusEx`).
    8. `sandbox.resources.cpu`: Minimum `2` physical CPU cores (`GetLogicalProcessorInformationEx`).
    9. `sandbox.resources.storage`: Minimum `1 GiB` (`1,073,741,824` bytes) free space on the intended `%LOCALAPPDATA%/UpgradeProof` volume inspected via the nearest existing ancestor **without creating directories** and recording only numeric `available_bytes` (never exposing user filesystem paths). Staging destinations must still be re-checked by `UP-024`.
  - **Optional recommendations (`required=False` -> `DEGRADED` when below/unknown, never `BLOCKED`):**
    10. `sandbox.resources.memory.recommended`: Recommended `8 GiB` (`8,589,934,592` bytes) physical RAM.
    11. `sandbox.resources.cpu.recommended`: Recommended `4+` physical CPU cores with hyper-threading (`logical_processors > physical_cores` and `>= 8`).
- **Partial failures, privacy, and read-only command policy:** Independent probes continue when another query fails, isolating failures as `UNKNOWN`. Subprocess-backed PowerShell queries execute only fixed internally authored read-only scripts with sequence `argv`, `shell=False`, short timeouts, bounded stdout/stderr, and strict JSON allowlisting. Capability records never expose full paths, usernames, environment variables, hardware serials, raw stderr, or arbitrary command output, and UP-023 never enables Windows features or starts Windows Sandbox.

## `.wsb` security baseline (`UP-025`)
`upgradeproof-host` (`WsbGenerator::render`, `WsbGenerator::write`, `GeneratedWsb`, `WsbError`, `WsbErrorKind`, and `StagingManager::validate_initial_staging`) generates a deterministic, hardened per-run `<Configuration>` XML document from a verified `PreparedStaging` handle without launching Windows Sandbox, spawning subprocesses, or performing network operations:

- **Explicitly disabled baseline settings (Microsoft canonical tag spellings):**
  - `<vGPU>Disable</vGPU>` (forces software rendering via WARP rather than exposing host GPU virtualization; avoids GPU attack surface in MVP).
  - `<Networking>Disable</Networking>`.
  - `<AudioInput>Disable</AudioInput>`, `<VideoInput>Disable</VideoInput>`, `<ClipboardRedirection>Disable</ClipboardRedirection>`, `<PrinterRedirection>Disable</PrinterRedirection>`.
  - **Protected Client (`<ProtectedClient>Disable</ProtectedClient>`):** Explicitly disabled for the initial MVP profile. Do not enable `ProtectedClient` until compatibility has been validated against the actual sample upgrade workflow on a supported Windows host; security benefits alone do not justify unvalidated breakage.
- **Memory configuration decision:** `<MemoryInMB>` is intentionally omitted in the initial MVP profile rather than synthesizing an unvalidated host-to-guest allocation formula or reading environment variables. Explicit host-capability-based memory sizing remains a future integration decision.
- **Minimal mapped folders (exactly two):**
  1. Verified canonical `PreparedStaging.input_root` -> `C:\UpgradeProof\Input` with `<ReadOnly>true</ReadOnly>`.
  2. Verified canonical `PreparedStaging.output_root` -> `C:\UpgradeProof\Output` with `<ReadOnly>false</ReadOnly>`.
  Never map the app-data root, `UpgradeProof` parent, `runs` directory, full per-run root, home directory, source repository, drive root, or any extra host folder.
- **Fixed guest logon command:** Emits one internally authored `<LogonCommand><Command>` invoking `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\UpgradeProof\Input\scripts\Start-UpgradeProofGuest.ps1"` (implemented later by `UP-026`). Callers cannot inject executables, PowerShell arguments, script paths, guest destinations, or raw XML fragments.
- **Mandatory staging validation, XML escaping & path safety:** Prior to rendering or writing, `WsbGenerator` revalidates manager root identities, run ID, `PreparedStaging` ownership, `GuestQuiescenceState::NeverStarted`, non-reparse ordinary directories (`run_root`, `input/`, `input/artifacts/`, `input/scripts/`, `output/`), and empty `output/`. All XML text nodes pass through strict entity escaping (`&`, `<`, `>`, `"`, `'`), no DTD/entity/stylesheet/URL/host-metadata is emitted, and host mapping paths must be absolute local drive paths within standard Win32 directory bounds (`UTF-16 len < 248`), rejecting UNC, remote/network, NT device, and `\\?\` extended-length paths without blindly stripping `\\?\`.
- **Safe no-overwrite generation & startup separation:** `WsbGenerator::write()` revalidates layout immediately before publishing `<run-root>/sandbox.wsb` (outside both mapped folders) via a uniquely created temporary file in `run_root` followed by non-overwriting atomic publish (`MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` on Windows; `hard_link` + unlink on Unix). Existing regular files, directories, symlinks, and reparse points at `sandbox.wsb` fail closed (`AlreadyExists`), failed attempts roll back only the current temporary file without touching pre-existing run files or sibling runs, and Windows Sandbox launch remains strictly separated in `UP-027`.
- **Remaining TOCTOU & quiescence boundaries:** Pre-open/pre-publish validation and handle identity checks reduce tampering risk on host-controlled staging roots, but cannot prevent arbitrary out-of-band concurrent host filesystem changes between `.wsb` write and Sandbox startup (`UP-027`); callers must preserve `NeverStarted` exclusive run ownership until `UP-027` launches and later confirms `StoppedQuiescent`.

## Per-run staging layout

Canonical per-run staging tree (full layout across `UP-024`–`UP-028`):

```text
%LOCALAPPDATA%/UpgradeProof/runs/<run-id>/
├── input/                 # guest read-only mapping (UP-024 creates root, artifacts/, scripts/)
│   ├── manifest.json      # staged later by UP-026
│   ├── artifacts/
│   ├── contract.snapshot.json  # staged later by UP-026
│   └── scripts/
├── output/                # guest write mapping, unique and empty at UP-024 preparation
│   ├── guest-result.json  # written inside guest during UP-026 / UP-027
│   ├── logs/
│   └── evidence/
├── sandbox.wsb            # generated later by UP-025
└── host-run.json          # written later by host lifecycle adapter
```

Never map the parent app-data directory, home directory, source repo or drive root.

### Host staging manager (`UP-024`)

Rust host staging lives in the standalone library crate `upgradeproof-host` (`packages/host/`), kept separate from `examples/upgrade-target/` and without a Tauri dependency. It never launches Windows Sandbox, executes target code, accesses the network, spawns subprocesses, or reads/parses guest output.

- **Provisioned layout & injected root:** `StagingManager::new(StagingConfig)` accepts an explicit `app_data_root` (so tests run in temporary directories without touching a user profile) and owns `<app-data-root>/UpgradeProof/runs/`. `StagingManager::prepare_run(run_id)` creates `<run-id>/`, `input/artifacts/`, `input/scripts/`, and an empty `output/` directory without writing placeholder manifests, `.wsb` files, or host/guest records.
- **Run ID & root validation:** `validate_run_id()` aligns with UpgradeProof domain IDs (`2..=64` ASCII `[A-Za-z0-9][A-Za-z0-9._-]`, rejecting `..`, separators, drive/UNC/device/ADS syntax, control chars, trailing dots/spaces, and Windows reserved device names `CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`) without silently rewriting IDs. Root validation requires an absolute local filesystem drive root (rejecting UNC, `//`, `\\?\`, `\\.\`, and remote drives via `GetDriveTypeW`), walks existing ancestors for symlinks/NTFS junctions/`FILE_ATTRIBUTE_REPARSE_POINT`, canonicalizes to standard local paths, and records directory identities (`(volume_serial, file_index)` on Windows via `GetFileInformationByHandle` + `GetFinalPathNameByHandleW`; `(dev, ino)` on Unix) so unexpected root replacement fails closed (`RootChanged`).
- **Atomic run creation & rollback:** `prepare_run()` creates `<run-id>/` atomically with `fs::create_dir` (returning `RunAlreadyExists` on duplicate IDs without overwriting or reusing existing runs), verifies strict canonical containment for every created directory, confirms `output/` is empty, and rolls back only directories created by that call if a partial step fails.
- **Confined relative-path helpers:** `StagingManager::resolve_input_path()`, `StagingManager::resolve_output_path()`, and `resolve_confined_path()` enforce UP-012-equivalent lexical rules independently in Rust and inspect each existing component for symlinks/junctions/reparse points so paths resolve strictly inside `input/` or `output/`.
- **Quiescent-only confined cleanup:** `PreparedStaging` never auto-deletes on `Drop`. Cleanup (`cleanup_run()` / `cleanup_run_with_state()`) requires `GuestQuiescenceState::NeverStarted` or `StoppedQuiescent` and rejects `RunningOrWriting` and `Unknown` (`RunNotQuiescent`). Cleanup revalidates canonical root identity, refuses reparse-replaced boundary roots (`run_root`, `input`, `output`), never deletes parents or sibling runs, and never follows symlinks/junctions/reparse points inside a run (`ReparseCleanupPolicy::UnlinkWithoutTraversing` removes only the link entry itself and reports it in `CleanupReport`; `FailClosed` aborts immediately).
- **Trust boundary & remaining TOCTOU limits:** `GuestQuiescenceState` enforces host state discipline rather than an OS kernel lock; `UP-027` is responsible for genuinely confirming Sandbox process/job termination before marking `StoppedQuiescent`. While root-identity handle checks detect root swaps, relative-path checks remain pre-open rather than race-free handle-pinned traversal (`openat`/handle-relative resolution), so `input/`/`output/` inspection and cleanup must only occur while host-controlled and quiescent.
- **API handoff (`UP-025`–`UP-028`):** `UP-025` (`WsbGenerator::render` / `WsbGenerator::write`) revalidates `PreparedStaging` ownership, `NeverStarted` state, non-reparse boundaries, and empty `output/` to emit `<run-root>/sandbox.wsb`; `UP-026` stages the bundled `Start-UpgradeProofGuest.ps1` (`GuestBootstrapAsset::stage`) and staged input manifest (`GuestInputManifest::write_to_staging` alongside `contract.snapshot.json`) into `input/`; `UP-027` verifies the staged bootstrap script hash against `GuestBootstrapAsset::bundled_script_sha256()` before launch and drives `mark_guest_running()`, `mark_guest_unknown()`, `mark_guest_stopped_quiescent()`, and `cleanup_run()`; `UP-028` collects `output_root` only after `StoppedQuiescent` is confirmed.

## Guest bootstrap (`UP-026`)
`packages/host` bundles `packages/host/guest/Start-UpgradeProofGuest.ps1` (Windows PowerShell 5.1 compatible, zero external runtime dependencies or network access) alongside Rust asset staging (`GuestBootstrapAsset::stage`) and narrow deterministic manifest generation (`GuestInputManifest::write_to_staging` / `to_canonical_json`).

- **Bootstrap asset staging (`GuestBootstrapAsset::stage`):** Validates `PreparedStaging` ownership, `NeverStarted` quiescence, canonical non-reparse boundaries, and empty `output/`, resolves `input/scripts/Start-UpgradeProofGuest.ps1` via safe input path APIs, and publishes the crate-bundled script with create-new/no-overwrite atomic semantics without ever executing it.
- **Host orchestrator handoff & pre-launch verification:** The future host orchestrator (`UP-027`) stages `contract.snapshot.json` and payload files into `input/`, publishes `input/manifest.json` via `GuestInputManifest::write_to_staging` (or deterministic manifest generation), stages `Start-UpgradeProofGuest.ps1` via `GuestBootstrapAsset::stage`, and **must verify the staged script on disk against `GuestBootstrapAsset::bundled_script_sha256()` before launching Windows Sandbox**. Guest-side self-hashing cannot authenticate code that is already running, so `Start-UpgradeProofGuest.ps1` is treated as a control asset rather than a manifest payload entry.
- **Versioned input manifest (`packages/host/schemas/guest-input-manifest.v1.schema.json`):** Written to `C:\UpgradeProof\Input\manifest.json` (`manifest_version = 1`), identifying `run_id`, mandatory `contract_snapshot` (`path = "contract.snapshot.json"`, `size_bytes >= 1`, 64-hex `sha256`), and deterministically ordered `files[]` (`path`, `kind` in `installer|script|fixture|tool|other`, `size_bytes`, 64-hex `sha256`). Rejects `manifest.json` self-listing, `contract.snapshot.json` duplication in `files[]`, `scripts/Start-UpgradeProofGuest.ps1` self-listing, unknown fields, wrong types, duplicate/case-colliding paths, unsafe paths, and malformed SHA-256 strings.
- **Strict PowerShell 5.1 verification behavior:** Uses fixed guest paths (`C:\UpgradeProof\Input`, `C:\UpgradeProof\Output`), rejects UTF-8 BOM / invalid UTF-8, uses a custom bounded strict RFC 8259 JSON parser (rejecting duplicate object keys including `\uXXXX`-escaped duplicates and strict type coercions rather than relying on PowerShell 5.1's `ConvertFrom-Json`, which silently overwrites duplicate keys), validates every relative path lexically and component-by-component without following reparse points/junctions/symlinks, enumerates `C:\UpgradeProof\Input` without following reparse points to reject unexpected files and case-colliding entries, and verifies exact sizes and streaming 64 KiB SHA-256 digests without loading installers into memory.
- **Fixed non-overridable limits:**
  - `manifest.json`: maximum `1 MiB` (`1,048,576` bytes).
  - Payload `files` entries: maximum `512`.
  - Individual file size: maximum `4 GiB` (`4,294,967,296` bytes).
  - Aggregate verified payload size (`contract.snapshot.json` + `files`): maximum `8 GiB` (`8,589,934,592` bytes).
  - Relative path length: maximum `260` characters.
  - Output `guest-result.json`: maximum `64 KiB` (`65,536` bytes).
- **Bounded result (`packages/host/schemas/guest-bootstrap-result.v1.schema.json`):** Emits one UTF-8 (no BOM) JSON document to `C:\UpgradeProof\Output\guest-result.json` via same-directory temporary file + non-overwriting `[System.IO.File]::Move` (never deleting or overwriting pre-existing output). `bootstrap_status = "READY"` confirms **input verification succeeded only**—never that an installer ran or an upgrade passed. Failures map to fixed sanitized error codes (`INVALID_MANIFEST`, `UNSUPPORTED_MANIFEST_VERSION`, `INVALID_RUN_ID`, `INVALID_PATH`, `DUPLICATE_PATH`, `MISSING_FILE`, `UNEXPECTED_FILE`, `REPARSE_POINT_REJECTED`, `SIZE_MISMATCH`, `HASH_MISMATCH`, `RESOURCE_LIMIT_EXCEEDED`, `INPUT_READ_FAILED`, `OUTPUT_WRITE_FAILED`) without leaking stack traces, host paths, usernames, environment variables, installer contents, or arbitrary manifest values.
- **Defined exit codes:** `0` (`READY` written), `2` (`FAILED` result written cleanly to `guest-result.json`), `3` (`OUTPUT_WRITE_FAILED`—output dir missing/reparse, `guest-result.json` collision, or result > 64 KiB), `4` (unhandled internal failure).
- **No target execution in UP-026:** Bootstrap is strictly a verifier. It never executes installers, contract `steps`, sample applications, or scripts (`UP-030`/`UP-033`), and never accesses the network.
- **Remaining limitations:** Guest output (`guest-result.json`) remains untrusted until `UP-028` validates it after `UP-027` confirms Sandbox quiescence; component-by-component reparse checks remain pre-open rather than race-free kernel locks; and Windows Sandbox container `<MappedFolder>` (`bindflt`/`wcifs`) `ReparsePoint` behavior on `C:\UpgradeProof\Input` and `C:\UpgradeProof\Output` root directories still requires validation on a Sandbox-enabled host in `UP-027`.

## Host collection
- Wait for exit or enforce timeout.
- Validate manifest against strict schema.
- Enumerate files without following reparse points / symlinks.
- Reject traversal, absolute paths, unexpected types and oversized files.
- Copy allowed output to controlled evidence store and hash each file.
- Treat all content as untrusted; never execute it or render unescaped HTML.
- **Quiescent collection boundary:** Current path confinement checks (`resolve_confined_path()`) validate path segments prior to opening/stat'ing a path and are not TOCTOU-proof against concurrent path replacement; staging manager (`UP-024`) and artifact collector (`UP-028`) must only inspect output after guest execution has stopped and the staging root is quiescent, and enforce handle-based safety where required.

## Lifecycle
Start only after preflight / contract validation. Keep per-run lock. Track Sandbox process lifecycle through a tested adapter. On cancellation, request guest stop, wait bounded grace, then terminate / close only through a documented tested mechanism. Record cleanup status. Cleanup only canonical paths under the run root.

## Network policy
Guest networking disabled in MVP. Any future network-enabled profile needs separate security review, domain allowlist, SSRF / private network protections and explicit user confirmation. Stage inputs ahead of execution; do not enable network to download packages.

## Adapter interface
`preflight()`, `prepare(plan)`, `start(prepared)`, `wait(handle, timeout)`, `cancel(handle)`, `collect(handle, output_root)`, `cleanup(handle, staging_root)`. Fake adapter uses same interface and always returns `SIMULATED`.

## Optional UI automation
WinApp CLI may be an optional adapter for guest UI inspect / invoke. It is in public preview; detect capabilities and never make core pass/fail depend on unavailable preview behavior. Initial MVP uses guest scripts / command-line checks.
