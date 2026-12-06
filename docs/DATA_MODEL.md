# Local Data Model

**Storage:** SQLite under UpgradeProof per-user app data. Evidence files live separately and are referenced by safe relative path.

## Entities

### `projects`
`id` TEXT PK, `name` TEXT, `application_id` TEXT, `project_root` TEXT, `created_at` / `updated_at` UTC timestamps, optional `archived_at`.

### `contract_snapshots`
`id` TEXT PK, `project_id` FK, `schema_version` INTEGER, `sha256` TEXT, `content_json` TEXT, `created_at` UTC. Runs point to an immutable snapshot, not a mutable contract file.

### `releases`
`id` TEXT PK, `project_id` FK, `version` TEXT, `artifact_relative_path` TEXT, `artifact_sha256` TEXT, `artifact_size_bytes` INTEGER, `installer_adapter` TEXT, `created_at` UTC.

### `test_runs`
`id` TEXT PK, project / contract / from-release / to-release FKs, `status`, `started_at`, `finished_at`, `environment_json`, `manifest_sha256`, `error_code`, `error_summary`.

### `run_events`
`id` TEXT PK, `run_id` FK, monotonic `sequence`, `occurred_at`, `event_type`, `payload_json`; UNIQUE (`run_id`, `sequence`).

### `assertion_results`
`id` TEXT PK, `run_id` FK, `assertion_id`, `status`, `required`, `expected_json`, `observed_json`, `message`, `evidence_ids_json`, optional `duration_ms`.

### `artifacts`
`id` TEXT PK, `run_id` FK, `kind`, `relative_path`, `sha256`, `size_bytes`, `media_type`, `trusted_status` default `untrusted`, `created_at`.

### `app_settings`
`key` TEXT PK, `value_json`, `updated_at`.

## Indexes
- `test_runs(project_id, started_at DESC)`
- `run_events(run_id, sequence)` UNIQUE
- `assertion_results(run_id, status)`
- `releases(project_id, version)`
- `artifacts(run_id, kind)`

## Integrity rules
- Enable SQLite foreign keys on every connection.
- Use explicit database migrations with recorded migration version.
- Reruns create new immutable history; never overwrite old results.
- Store UTC timestamps in RFC 3339 / ISO 8601.
- Use CHECK constraints for status values where practical and parameterized SQL.
- Do not store secrets or installer contents in SQLite.
- Validate artifact path against UpgradeProof data root before reading / deleting.

## Retention
Retain metadata and reports until user deletes them. Clean temporary sandbox staging after terminal state unless debugging retention is explicitly enabled. Cleanup must only target canonical paths under the run root created for that run.

## UpgradeProof's own database
Back up its metadata DB before its own migrations and test migrations on a copy. Do not recursively run the product's external app upgrade engine to migrate UpgradeProof itself.
