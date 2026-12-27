# Execution Safety & Resource Controls

- **POSIX Process-Group Isolation**: `app/integrations/safety.py` runs `subprocess.Popen(..., shell=False, start_new_session=True, stdin=DEVNULL)` using sanitized environment variables (`PATH`, `LC_ALL=C`, `LANG=C`) and fixed `cwd=tempfile.gettempdir()`. Non-POSIX platforms fail closed (`UnsupportedPlatformError`).
- **Executable Validation**: `validate_trusted_executable()` enforces absolute paths without `..` segments or control characters, matching expected binary basenames, and verifies existing files are regular executable files.
- **Timeouts, Cancellation & Output Bounds**:
  - Public scan timeouts range between `1.0` and `300.0` seconds (`ScanTimeoutError`).
  - `threading.Event` cancellation (`ScanCancelledError`) is checked before approval, before spawn, and during the wait loop.
  - Streaming `selectors` readers bound `stdout + stderr` (`OutputLimitExceededError`).
  - Incomplete process groups are signaled with `SIGTERM` -> `SIGKILL` (`_terminate_process`); reaping failures attach `cleanup_error` or raise `ProcessCleanupError`.
- **Tool Guardrails**:
  - SQLmap: `--batch --risk=1 --level=1..2 --technique=BE`.
  - Nuclei: `-no-interactsh`, safe tag/severity allowlists.
  - WhatWeb: `--aggression 1`, `--follow-redirect=never` by default.
  - Hydra: single login, `--tasks <= 4`, protocol allowlist, secret redaction.
  - John / Hashcat: local validated files, Hashcat `--potfile-disable`, secret redaction.
  - Binwalk & Foremost: isolated `mkdtemp` directories cleaned in `finally`, non-recursive Binwalk (`-d 1`), symlink/path-escape checks, and original-evidence SHA-256 tamper detection.
