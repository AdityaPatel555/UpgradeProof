"""Safe contract loading from bytes, JSON strings, and files."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from upgradeproof.contracts.errors import ContractIssue, ContractValidationError
from upgradeproof.contracts.models import LoadedContract
from upgradeproof.contracts.validator import validate_contract_dict

MAX_CONTRACT_BYTES: int = 1_048_576  # 1 MiB limit aligned with IPC max message size


def compute_canonical_contract_sha256(data: dict[str, Any]) -> str:
    """Computes a deterministic `sha256:<hex>` digest over canonicalized JSON."""
    canonical = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


def load_contract_bytes(
    raw_bytes: bytes,
    *,
    max_bytes: int = MAX_CONTRACT_BYTES,
    schema_path: Path | None = None,
) -> LoadedContract:
    """Decodes UTF-8 JSON bytes, validates size/schema/semantics, and returns `LoadedContract`."""
    size = len(raw_bytes)
    if size == 0:
        raise ContractValidationError(
            "CONTRACT_PARSE_ERROR",
            "Contract input is empty.",
            [ContractIssue(path="$", reason="contract payload must not be empty")],
        )
    if size > max_bytes:
        raise ContractValidationError(
            "CONTRACT_TOO_LARGE",
            f"Contract exceeds maximum allowed size of {max_bytes} bytes.",
            [
                ContractIssue(
                    path="$",
                    reason=f"payload size {size} bytes exceeds limit {max_bytes} bytes",
                )
            ],
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractValidationError(
            "CONTRACT_PARSE_ERROR",
            "Contract is not valid UTF-8.",
            [ContractIssue(path="$", reason=f"UTF-8 decode error at byte {exc.start}")],
        ) from exc

    return load_contract_json(text, schema_path=schema_path, _raw_size_override=size)


def load_contract_json(
    text: str,
    *,
    max_bytes: int = MAX_CONTRACT_BYTES,
    schema_path: Path | None = None,
    _raw_size_override: int | None = None,
) -> LoadedContract:
    """Parses a JSON contract string and validates it against Contract v1 rules."""
    raw_size = _raw_size_override if _raw_size_override is not None else len(text.encode("utf-8"))
    if raw_size == 0:
        raise ContractValidationError(
            "CONTRACT_PARSE_ERROR",
            "Contract input is empty.",
            [ContractIssue(path="$", reason="contract payload must not be empty")],
        )
    if raw_size > max_bytes:
        raise ContractValidationError(
            "CONTRACT_TOO_LARGE",
            f"Contract exceeds maximum allowed size of {max_bytes} bytes.",
            [
                ContractIssue(
                    path="$",
                    reason=f"payload size {raw_size} bytes exceeds limit {max_bytes} bytes",
                )
            ],
        )

    try:
        decoded = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ContractValidationError(
            "CONTRACT_PARSE_ERROR",
            "Contract contains malformed JSON.",
            [
                ContractIssue(
                    path="$",
                    reason=f"JSON syntax error at line {exc.lineno}, column {exc.colno}: {exc.msg}",
                )
            ],
        ) from exc

    contract = validate_contract_dict(decoded, schema_path=schema_path)
    digest = compute_canonical_contract_sha256(decoded)
    return LoadedContract(contract=contract, sha256=digest, raw_size_bytes=raw_size)


def load_contract_file(
    path: Path | str,
    *,
    max_bytes: int = MAX_CONTRACT_BYTES,
    schema_path: Path | None = None,
) -> LoadedContract:
    """Loads and validates a contract JSON file with pre-read size checking."""
    target = Path(path)
    try:
        stat = target.stat()
    except OSError as exc:
        raise ContractValidationError(
            "CONTRACT_IO_ERROR",
            "Unable to read contract file.",
            [ContractIssue(path="$", reason=f"cannot access file: {exc.strerror or exc}")],
        ) from exc

    if not target.is_file():
        raise ContractValidationError(
            "CONTRACT_IO_ERROR",
            "Contract path is not a regular file.",
            [ContractIssue(path="$", reason="expected a regular file")],
        )

    if stat.st_size > max_bytes:
        raise ContractValidationError(
            "CONTRACT_TOO_LARGE",
            f"Contract exceeds maximum allowed size of {max_bytes} bytes.",
            [
                ContractIssue(
                    path="$",
                    reason=f"file size {stat.st_size} bytes exceeds limit {max_bytes} bytes",
                )
            ],
        )

    try:
        raw_bytes = target.read_bytes()
    except OSError as exc:
        raise ContractValidationError(
            "CONTRACT_IO_ERROR",
            "Unable to read contract file.",
            [ContractIssue(path="$", reason=f"read failed: {exc.strerror or exc}")],
        ) from exc

    return load_contract_bytes(raw_bytes, max_bytes=max_bytes, schema_path=schema_path)
