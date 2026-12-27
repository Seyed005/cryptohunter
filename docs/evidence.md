# Evidence Provenance & Limitations

## Provenance Schema (`build_provenance`)

Executed adapters attach a `provenance` dictionary with:
- `evidence_id`: UUIDv4 string per collection.
- `engagement_id`: Optional validated engagement identifier.
- `source_integration`: Dotted module name (e.g., `app.integrations.web_enum`).
- `source_tool`: Registered catalog name (e.g., `ffuf`).
- `collection_timestamp`: UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` string.
- `request_digest`: SHA-256 fingerprint of the approved request.
- `source_output_sha256` & `command_outputs_sha256`: SHA-256 digests of raw command output bytes.
- `collection_status` & `validation_status`.
- `immutable_storage`: `False`.

Forensic adapters additionally record `input_sha256` and raise `RuntimeError` if original input bytes change during tool execution, while authentication parsers redact recovered plaintext credentials (`secret_redacted: True`, `secret_length`).

## Explicit Non-Guarantees

- **No persistent database or WORM storage**: Results live in memory/stdout JSON only (`immutable_storage` is `False`).
- **No cryptographic evidence signing service**: Only raw SHA-256 hashes of requests, inputs, and outputs are produced.
- **Masscan broker absent**: Active Masscan scanning cannot run in this repository.
