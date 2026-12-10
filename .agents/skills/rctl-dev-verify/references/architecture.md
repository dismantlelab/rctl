# rctl Architecture & Contracts

## Package Layout

- `rctl/config.py`: `.env` discovery (`_find_env_file`), parser (`_parse_env_file`), runtime detection (`get_runtime_env`), client config (`load_config`), server config (`load_server_config`), Kaggle dataset fallback (`_load_kaggle_dataset_secrets`), and token registry helper (`load_auth_registry`).
- `rctl/rctl_cli.py`: CLI entry point (`rctl_cli` -> `main`), URL validation (`validate_server_url`), command dispatch (`send_command`, `poll_task`), repository zipping/upload (`sync_repository`), and interactive shell (`start_interactive_shell`).
- `rctl/rctl_server.py`: FastAPI service, auth middleware (`enforce_auth_token`), subprocess task runner (`Task`, `gc_tasks`), safe zip extraction (`_safe_extract`), and Cloudflare tunnel bootstrap (`ensure_cloudflared_binary`, `start_cloudflare_tunnel`).
- `scripts/generate_auth_token.py`: Generates URL-safe tokens via `secrets.token_urlsafe(32)`.
- `tests/test_config.py`: Unit tests for `load_config` `.env` discovery and environment variable precedence.

## HTTP API Endpoints

All endpoints require the `X-Auth-Token` header.

- `POST /exec`: Accepts `{"command": "<1..4096 chars>"}`; returns `{"task_id": "<uuid>"}` or `429` if `len(tasks) >= MAX_TRACKED_TASKS`.
- `GET /task/{task_id}`: Returns `{"completed": bool, "exit_code": int | null, "stdout": str, "stderr": str, "cwd": str}`; returns `404` if unknown. Strips `__RCTL_CWD_MARKER__` from completed stdout when updating `cwd`.
- `POST /upload/{project_name}`: Accepts multipart `file` (`repo.zip`), validates `project_name` and zip contents, extracts into `<SERVER_ROOT>/<project_name>/`, and returns `{"status": "success", "message": ...}`.

## Key Constants

- `rctl_server.py`: `TASK_TIMEOUT_SECONDS = 300`, `MAX_TASK_AGE_SECONDS = 3600`, `MAX_TRACKED_TASKS = 100`, `MAX_UPLOAD_BYTES = 100 * 1024 * 1024`, `TASK_OUTPUT_LIMIT = 10 * 1024 * 1024`.
- `rctl_cli.py`: `MAX_UPLOAD_BYTES = 100 * 1024 * 1024`, poll interval `0.5s`, HTTP timeouts `10s` (exec/poll) and `30s` (upload).
