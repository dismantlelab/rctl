---
name: rctl-dev-verify
description: >-
  Use this skill when modifying rctl source code, adding tests, verifying
  packaging, or reviewing changes against rctl's security and runtime invariants.
---

# rctl Development & Verification

Follow this workflow whenever modifying `rctl/config.py`, `rctl/rctl_cli.py`, `rctl/rctl_server.py`, `scripts/`, or `pyproject.toml`.

For module responsibilities, API contracts, and runtime constants, see [architecture.md](./references/architecture.md).

## Verification Steps

1. Run syntax compilation across all Python files:

   ```powershell
   python -m compileall rctl scripts tests
   ```

2. Run the unit test suite:

   ```powershell
   python -m unittest discover -s tests -v
   ```

3. If packaging or CLI entry points (`rctl_cli`) changed, verify editable installation:

   ```powershell
   pip install -e .
   ```

## Security & Behavior Invariants Checklist

Check every change against these project invariants before finishing:

1. **Authentication & Server Exposure (`rctl/rctl_server.py`)**
   - `AUTH_TOKEN` is required and must be at least 32 characters; never allow an unauthenticated fallback.
   - `enforce_auth_token` uses `hmac.compare_digest(supplied, AUTH_TOKEN)` against `X-Auth-Token`.
   - FastAPI docs remain disabled (`docs_url=None, redoc_url=None, openapi_url=None`).
   - Uvicorn binds only to `127.0.0.1:8000` (traffic enters through the tunnel, not a public socket).
2. **Archive Upload & Extraction Safety (`rctl/rctl_server.py`)**
   - `project_name` matches `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` and `dest_dir` resolves strictly inside `SERVER_ROOT`.
   - `_safe_extract()` blocks null bytes, absolute paths, Windows drive prefixes (`^[A-Za-z]:`), `os.path.realpath` escapes outside `dest_real`, symlinks (`0o120000`), and uncompressed totals over `MAX_UPLOAD_BYTES` (`100 MiB`).
   - `upload_file()` caps streamed upload bytes at `MAX_UPLOAD_BYTES`, removes temporary `repo.zip` on error/success, and closes `UploadFile`.
3. **Client URL & Sync Hygiene (`rctl/rctl_cli.py`)**
   - `validate_server_url()` permits only `http`/`https`, rejects embedded credentials, and rejects plaintext `http://` for any host outside `localhost`, `127.0.0.1`, `::1`.
   - `sync_repository()` excludes `.git`, virtualenvs, build artifacts, symlinks, `.env*`, private keys, and credential files, and enforces `MAX_UPLOAD_BYTES`.
4. **Secret Handling (`rctl/config.py`, `tests/`)**
   - Never log, print, or commit `.env` or token values; keep tests isolated with `tempfile.TemporaryDirectory()` and clean up any modified `os.environ` keys in `finally` blocks.
