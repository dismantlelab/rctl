---
name: rctl-mcp-setup
description: >-
  Use this skill when enabling, configuring, connecting, or troubleshooting the
  optional Google OAuth 2.1-protected MCP server mounted on rctl_server at /mcp.
---

# rctl MCP Server Setup Recipe (Google OAuth 2.1)

`rctl.rctl_server` can optionally mount a Streamable HTTP MCP server at `/mcp` secured with a Google OAuth 2.1 proxy and an explicit email allowlist (`MCP_ALLOWED_EMAILS`).

If **any** required OAuth variable is missing (or optional `[mcp]` dependencies are not installed), MCP setup is **skipped automatically** and the regular `X-Auth-Token` REST API (`/exec`, `/task/{task_id}`, `/upload/{project_name}`) starts normally.

## 1. Install Dependencies

Install both the `server` and `mcp` extras:

```bash
pip install "dismantlelab-rctl[server,mcp]"
```

(Or from a local clone: `pip install -e ".[server,mcp]"`. Requires `mcp>=2.0.0`, `PyJWT[crypto]>=2.9.0`, and `httpx>=0.27.0`.)

## 2. Configure Google Cloud OAuth 2.0

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and select or create a project.
2. Go to **APIs & Services → OAuth consent screen**:
   - Choose **External** (or **Internal** for Google Workspace).
   - Add the minimal scopes: `openid` and `email`.
   - If the app is in **Testing** mode, add every allowed Google email under **Test users**.
3. Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   - Application type: **Web application**.
   - **Authorized redirect URIs**: add the exact callback URL for your server:
     ```text
     https://<your-public-domain>/oauth/callback
     ```
     *(Use `http://127.0.0.1:8000/oauth/callback` only for local loopback testing.)*
4. Copy the generated **Client ID** and **Client Secret**.

## 3. Set Required Environment Variables

All **four** variables are required. If any one is absent or invalid, the server logs which variable name is missing and skips MCP setup:

| Variable | Description | Example |
| :--- | :--- | :--- |
| `GOOGLE_OAUTH_CLIENT_ID` | Google OAuth 2.0 Web Client ID | `123456-abc.apps.googleusercontent.com` |
| `GOOGLE_OAUTH_CLIENT_SECRET` | Google OAuth 2.0 Client Secret | *(store in secrets/env, never commit)* |
| `PUBLIC_URL` | Base URL of the `rctl` server (must be `https://` for non-loopback; no query/fragment/credentials) | `https://your-tunnel.example.com` |
| `MCP_ALLOWED_EMAILS` | Comma-separated allowlist of verified Google emails allowed to execute commands (no wildcards) | `alice@example.com,bob@example.com` |

Configure these in the same secret source as your server runtime:
- **Local:** Environment variables or your trusted `.env` file (`chmod 600 .env` on Linux/macOS). Note: do not mix `GOOGLE_OAUTH_CLIENT_SECRET` from `os.environ` with `GOOGLE_OAUTH_CLIENT_ID`, `PUBLIC_URL`, or `MCP_ALLOWED_EMAILS` from `.env`.
- **Kaggle:** Kaggle Secrets (`UserSecretsClient`). Dataset fallback (`rctl-secrets.json`) is only used when `GOOGLE_OAUTH_CLIENT_SECRET` and allowlist vars are not already loaded from env/Kaggle Secrets.
- **Google Colab:** Colab Secrets (`userdata`).

## 4. Start the Server

```bash
python -m rctl.rctl_server
```

Expected startup line when enabled:

```text
MCP server enabled at /mcp with Google OAuth 2.1.
```

Expected startup line when skipped (no OAuth vars configured):

```text
MCP server skipped: missing required OAuth config (GOOGLE_OAUTH_CLIENT_ID, GOOGLE_OAUTH_CLIENT_SECRET, PUBLIC_URL, MCP_ALLOWED_EMAILS).
```

## 5. Verify Endpoints

1. Confirm unauthenticated `/mcp` returns `401` with a `WWW-Authenticate` challenge:

   ```bash
   curl -i -X POST "https://<your-public-domain>/mcp" -H "Content-Type: application/json" -d "{}"
   ```

2. Confirm OAuth metadata endpoints respond `200`:

   ```bash
   curl -s "https://<your-public-domain>/.well-known/oauth-authorization-server"
   curl -s "https://<your-public-domain>/.well-known/oauth-protected-resource/mcp"
   ```

3. Confirm REST endpoints (`/exec`, `/task/*`, `/upload/*`) still reject requests without `X-Auth-Token` (`401`).

## 6. Connect an MCP Client

Point any OAuth 2.1-capable Streamable HTTP MCP client (Claude, Codex, Antigravity, MCP Inspector) at:

```text
https://<your-public-domain>/mcp
```

The client will automatically:
1. Discover `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-authorization-server`.
2. Register dynamically via `/register` (PKCE required; redirect URIs must be `https://` or loopback `http://`).
3. Open `/authorize`, redirect to Google Sign-In, verify the RS256 Google ID token (`iss`, `aud`, `exp`, `nonce`, `email_verified=true`, and `MCP_ALLOWED_EMAILS`), and issue scoped (`rctl:exec`) bearer + rotating refresh tokens.

### Exposed Tools

- `run_command(command, timeout=60.0)` — Runs a shell command or multiline script/heredoc (`1..131072` chars) and waits up to `timeout` seconds (max `300`), returning `{task_id, completed, exit_code, stdout, stderr, cwd, truncated}`.
- `exec_command(command)` — Starts a command asynchronously and returns `{task_id}`.
- `get_task_status(task_id, wait=0.0)` — Polls output and completion status for a task UUID (`wait` clamped to `0..30s`).
- `get_logs(source="server", lines=100)` — Fetches recent redacted server or `cloudflared` tunnel logs (`source`: `server` or `tunnel`, `lines`: `1..500`).
- `upload_file(remote_path, content_base64)` — Uploads a base64-encoded file (up to `5 MiB` decoded) to a relative path inside `SERVER_ROOT` (for larger files up to `100 MiB`, use `rctl_cli upload`).
- `download_file(remote_path, max_bytes=5242880)` — Downloads a file (up to `5 MiB`) from a relative path inside `SERVER_ROOT` as base64 with `sha256` (for larger files up to `100 MiB`, use `rctl_cli download`).

## Security Notes

- Always keep a **named** Cloudflare tunnel (`CF_TUNNEL_TOKEN`) when using Google OAuth so `PUBLIC_URL` and Google's registered `/oauth/callback` URL remain stable.
- `MCP_ALLOWED_EMAILS` is mandatory and rejects wildcards (`*`); unauthorized Google accounts receive HTTP `403` and never receive an authorization code.
- Auth codes (`120s`), access tokens (`1h`), and refresh tokens (`7d`) are stored only as SHA-256 hashes in memory, with single-use auth codes, refresh-token rotation, and pair revocation via `/revoke`.
- All MCP tool executions reuse `rctl_server`'s hardened `Task` runner (scrubbed env, process-tree timeout kills, `0o600` task files, output size caps, and exit-code preservation).
- DNS rebinding protection allows only `PUBLIC_URL`'s host and loopback hosts on `/mcp`.

## Troubleshooting

- **`MCP server skipped: missing required OAuth config (...)`**: Set all four required variables in the same trust source and restart the server.
- **`MCP server skipped: missing optional dependency (...)`**: Install `pip install "dismantlelab-rctl[server,mcp]"`.
- **Google `redirect_uri_mismatch`**: Ensure `https://<your-public-domain>/oauth/callback` matches `PUBLIC_URL` (no trailing slash mismatch or wrong scheme).
- **HTTP `403` after Google login**: The signed-in Google email is not in `MCP_ALLOWED_EMAILS`, or `email_verified` is not `true`.
- **HTTP `421` on `/mcp`**: Request `Host` header does not match `PUBLIC_URL` (verify tunnel forwarding preserves `Host`).
