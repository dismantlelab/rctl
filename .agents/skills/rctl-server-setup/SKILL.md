---
name: rctl-server-setup
description: >-
  Use this skill when deploying, configuring, starting, or troubleshooting the
  rctl server (`rctl.rctl_server`) locally, in Kaggle, or in Google Colab,
  including auth token generation and Cloudflare tunnel setup.
---

# rctl Server Setup & Deployment

The `rctl` server (`rctl/rctl_server.py`) exposes authenticated command execution and archive upload endpoints on `127.0.0.1:8000` behind an optional Cloudflare tunnel.

## Prerequisites

1. Install all server dependencies (note that `pyproject.toml` only includes client dependencies):

   ```powershell
   pip install -r requirements.txt
   ```

2. Generate a token with at least 32 characters (required at server startup):

   ```powershell
   python scripts/generate_auth_token.py
   ```

## Configure Secrets by Runtime

`rctl.config.load_server_config()` selects the secret source using `get_runtime_env()`:

| Runtime | Detection Condition | `SERVER_ROOT` | Secret Source (`AUTH_TOKEN`, `CF_TUNNEL_TOKEN`) |
| :--- | :--- | :--- | :--- |
| `local` | Default | `os.getcwd()` | Environment variables, falling back to nearest `.env` |
| `kaggle` | `KAGGLE_KERNEL_RUN_TYPE` is set | `/kaggle/working` | `kaggle_secrets.UserSecretsClient()`, falling back to `rctl-secrets.json` under `/kaggle/input` |
| `colab` | `google.colab` in `sys.modules` | `/content` | `google.colab.userdata` |

### Local

Set `AUTH_TOKEN` (and optionally `CF_TUNNEL_TOKEN`) in `.env` or environment variables.

### Kaggle

1. Add `AUTH_TOKEN` (and optionally `CF_TUNNEL_TOKEN`) to Kaggle Secrets, **or** attach a private Kaggle dataset containing `rctl-secrets.json` (`{"AUTH_TOKEN": "...", "CF_TUNNEL_TOKEN": "..."}`).
2. Keep internet enabled if using Cloudflare quick tunnels or downloading `cloudflared` on first start.

### Google Colab

Add `AUTH_TOKEN` (and optionally `CF_TUNNEL_TOKEN`) to Colab Secrets (`userdata`).

## Start the Server

```powershell
python -m rctl.rctl_server
```

On startup the server:

1. Validates `AUTH_TOKEN` is non-empty and at least 32 characters (raises `RuntimeError` otherwise).
2. Creates `<SERVER_ROOT>/tasks` with mode `0o700`.
3. Ensures `cloudflared` (`cloudflared.exe` on Windows, Linux amd64 binary on POSIX) exists in `SERVER_ROOT`, downloading it from GitHub releases if absent.
4. Starts `cloudflared` (`tunnel run --token ...` when `CF_TUNNEL_TOKEN` is set, or `tunnel --url http://localhost:8000` otherwise) and writes output to `<SERVER_ROOT>/tunnel.log`.
5. Starts FastAPI via Uvicorn on `127.0.0.1:8000` with Swagger/ReDoc/OpenAPI disabled.

## Troubleshooting

- **Missing quick-tunnel URL in stdout**: `rctl_server.py` writes `cloudflared` logs to `<SERVER_ROOT>/tunnel.log`. Check `tunnel.log` directly for the `https://<subdomain>.trycloudflare.com` URL.
- **`RuntimeError: AUTH_TOKEN must contain at least 32 characters.`**: Regenerate with `python scripts/generate_auth_token.py` and verify the active runtime secret source.
- **Commands running on Windows**: `Task` sets `executable="/bin/bash"` only when `os.name != "nt"`; on Windows commands run under the default Windows shell.

## Validation

Confirm the local server rejects unauthenticated requests (`401`) and accepts authenticated requests (for example, `404` on a nonexistent task ID):

```powershell
python -c "import os, requests; base='http://127.0.0.1:8000'; r1=requests.get(f'{base}/task/check', timeout=5); r2=requests.get(f'{base}/task/check', headers={'X-Auth-Token': os.environ['AUTH_TOKEN']}, timeout=5); print('unauth:', r1.status_code, 'auth:', r2.status_code)"
```

Expected output: `unauth: 401 auth: 404`.
