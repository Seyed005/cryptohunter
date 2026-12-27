# Verification & Testing

## Running Local Checks

```bash
.venv/bin/python -m compileall -q app tests
.venv/bin/python -m pip check
.venv/bin/python -m pytest -q
git diff --check
```

## Offline & No-Scanner Guarantee

All unit and integration test suites use local fixtures, `os.pipe()`-backed mock `Popen` objects, or controlled local Python child processes—never external network targets or live Kali scanner binaries. Verify zero dependency on external scanner binaries by running integration tests with `shutil.which` returning `None` or minimal PATH.

## Python Matrix

GitHub Actions (`.github/workflows/ci.yml`) tests Python `3.10`, `3.11`, and `3.12` on `ubuntu-latest` with an inert step-local Masscan stub. Locally, if `.venv/bin/python` runs a newer Python (e.g., `3.14`), treat `3.10`–`3.12` runtime behavior as verified only when executed by the CI matrix.
