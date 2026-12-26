---
name: rctl-remote-ops
description: >-
  Use this skill when configuring the rctl client, syncing a local repository to
  a remote rctl server, executing remote commands via rctl_cli, or
  troubleshooting client connection and upload failures.
---

# rctl Remote Operations

Use `rctl_cli` (or `python -m rctl.rctl_cli`) to run commands and upload project files to a running `rctl` server over an authenticated HTTP/HTTPS tunnel.

## Configuration

`rctl.config.load_config()` reads settings with environment variables taking precedence over the nearest `.env` file found by walking upward from the current working directory.

Required settings:

- `PUBLIC_URL`: Server base URL. Must use `https://` for remote hosts; `http://` is only permitted for `localhost`, `127.0.0.1`, or `::1`. Embedded credentials (`user:pass@`) are rejected.
- `AUTH_TOKEN`: Shared secret token sent in the `X-Auth-Token` header (the server requires at least 32 characters).
- `PROJECT_NAME`: Target directory name under `SERVER_ROOT` on the server. Must match `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`.

To scaffold local config from the template:

1. Copy `.example.env` to `.env` (never commit `.env`).
2. Populate `PUBLIC_URL`, `AUTH_TOKEN`, and `PROJECT_NAME`.

## Workflows

### 1. Run a Single Remote Command

```powershell
rctl_cli "uname -a"
```

Or without an installed console script:

```powershell
python -m rctl.rctl_cli "uname -a"
```

The client posts to `POST /exec`, polls `GET /task/{task_id}` every `0.5s`, streams incremental `stdout`/`stderr`, and exits with the remote command's exit code.

### 2. Sync the Local Repository

Run from the root of the directory you want to upload:

```powershell
rctl_cli sync
```

Files are zipped in memory and uploaded to `POST /upload/{PROJECT_NAME}` into `<SERVER_ROOT>/<PROJECT_NAME>/`.

Excluded automatically by `sync_repository()`:

- Directories: `.git`, `.hg`, `.svn`, `.venv`, `venv`, `env`, `node_modules`, `__pycache__`, `.idea`, `.vscode`, `dist`, `build`, `coverage`
- Secrets & keys: `.env`, `.env.*`, `credentials`, `credentials.json`, `id_rsa`, `id_dsa`, `id_ed25519`, `id_ecdsa`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `*.jks`
- Symlinks and any single file or total archive exceeding `100 MiB` (`MAX_UPLOAD_BYTES`)

### 3. Inspect Logs and Transfer Files

```powershell
rctl_cli logs server --lines 100
rctl_cli logs tunnel --lines 50
rctl_cli upload local_file.bin my_project/remote_file.bin
rctl_cli download my_project/output.csv local_output.csv
```

Logs redact `AUTH_TOKEN`, `CF_TUNNEL_TOKEN`, bearer headers, and `--token` values. Single-file transfers are jailed strictly under `SERVER_ROOT` (blocking symlinks, `tasks/`, `.env*`, `rctl-secrets.json`, `tunnel.log`, and `cloudflared`) and capped at `100 MiB`.

### 4. Interactive Shell

```powershell
rctl_cli
```

Built-in shell commands:

- `sync`: Upload the current directory to `<SERVER_ROOT>/<PROJECT_NAME>/`
- `logs [server|tunnel] [--lines N]`: View recent redacted server or tunnel logs
- `upload <local_path> <remote_path>`: Upload a single file under `SERVER_ROOT`
- `download <remote_path> [local_path]`: Download a single file from `SERVER_ROOT`
- `clear`: Clear the terminal screen
- `exit` / `quit`: Close the shell

## Troubleshooting

- `Refusing plaintext HTTP for a remote PUBLIC_URL`: Use `https://` (such as the `trycloudflare.com` tunnel URL) for any non-loopback host.
- `HTTP 401`: `AUTH_TOKEN` does not match the server's `AUTH_TOKEN`.
- `HTTP 400` on `sync`: `PROJECT_NAME` failed `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}` or the archive contained disallowed paths/symlinks.
- `HTTP 413` on `sync`: Archive exceeds `100 MiB`.
- `HTTP 429` on command execution: Server reached `MAX_TRACKED_TASKS` (100); wait for tasks to finish or age out (`MAX_TASK_AGE_SECONDS = 3600`).
- Exit code `-9`: Command exceeded `TASK_TIMEOUT_SECONDS` (300s) and was terminated.

## Validation

Verify client configuration is detected without printing secret values:

```powershell
python -c "from rctl.config import load_config; c = load_config(); print({k: bool(v) for k, v in c.items()})"
```

Verify end-to-end connectivity against a live server with a harmless read-only command:

```powershell
rctl_cli "echo rctl-ok"
```
