# Rust ↔ Python IPC Protocol (Proposal v1)

## Transport
UTF-8 NDJSON over child-process stdin/stdout. One JSON object per line. `stdout` is protocol-only; `stderr` is structured, redacted logs. Default max message size 1 MiB. Every request has `request_id`; all messages identify `protocol_version`. Major protocol mismatch fails closed.

## Envelope examples

Request:
```json
{"protocol_version":"1.0","message_type":"request","request_id":"req_01J","method":"engine.validate_contract","params":{"contract_path":"..."}}
```

Success:
```json
{"protocol_version":"1.0","message_type":"response","request_id":"req_01J","ok":true,"result":{"valid":true,"contract_hash":"sha256:..."}}
```

Error:
```json
{"protocol_version":"1.0","message_type":"response","request_id":"req_01J","ok":false,"error":{"code":"CONTRACT_VALIDATION_FAILED","message":"Contract contains invalid fields.","details":[{"path":"$.schema_version","reason":"unsupported version"}]}}
```

Event:
```json
{"protocol_version":"1.0","message_type":"event","event_id":"evt_01J","run_id":"run_01J","sequence":12,"event":"run.phase_changed","payload":{"phase":"VERIFYING"}}
```

## Initial methods
- `system.handshake`
- `system.health`
- `engine.validate_contract`
- `engine.plan_run`
- `engine.start_run`
- `engine.get_run`
- `engine.cancel_run`
- `engine.list_runs`
- `reports.export`
- `system.shutdown`

Python engine must not expose `host.exec` or any generic host command method.

## Initial events
`engine.ready`, `run.created`, `run.phase_changed`, `run.step_started`, `run.step_completed`, `run.assertion_completed`, `run.log_line`, `run.artifact_collected`, `run.completed`, `run.failed`, `run.blocked`, `run.cancelled`, `engine.health_changed`.

## Lifecycle
- Unique immutable run IDs.
- Idempotent cancellation.
- Monotonic event sequence per run.
- UI can call `get_run` after restart; it must not depend only on transient events.
- Rust host is authoritative for Sandbox lifecycle.
- Cancellation requests guest stop, waits a bounded grace period, terminates remaining control processes per tested policy and records cleanup outcome.
- Timeout is distinct from user cancellation.

## Error codes
`PROTOCOL_VERSION_UNSUPPORTED`, `MESSAGE_TOO_LARGE`, `INVALID_MESSAGE`, `METHOD_NOT_FOUND`, `CONTRACT_VALIDATION_FAILED`, `PREREQUISITE_MISSING`, `SANDBOX_START_FAILED`, `STEP_TIMED_OUT`, `RUN_CANCELLED`, `ARTIFACT_REJECTED`, `INTERNAL_ERROR`.

Never return stack traces / secrets in user-facing errors.

## Security
Strict schema validation, bounded messages / log rate, no unsafe polymorphic deserialization, no secrets in logs and no generic command execution exposed to webview.
