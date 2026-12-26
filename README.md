# rctl

rctl is a lightweight remote-control toolkit designed for secure machine interaction over a tunnel. It lets you send commands to a remote host, work through an interactive shell, and sync project files without exposing your environment to the public internet.

The project is built around a simple idea:
- run a small server on the remote machine,
- expose it through a secure tunnel,
- authenticate every request with a shared token,
- and interact with it from your local machine through a CLI.

## Why rctl?

rctl is useful when you want to:
- remotely execute commands on a machine you control,
- manage deployments or maintenance tasks from your laptop,
- interact with a remote environment securely over a temporary tunnel,
- quickly sync repository content to a server for testing or automation.

## Features

- Secure command execution over authenticated HTTP requests
- Interactive remote shell experience
- Repository sync support for uploading local project files
- Safe archive extraction for uploaded repositories
- Simple configuration through environment variables or a .env file
- Optional Cloudflare tunnel support for public access without exposing raw services

## Architecture

The project has two main parts:
- a client CLI that sends commands and polls for results
- a server component that runs commands, tracks task output, and accepts uploads

Requests are protected with an authentication token, and the server only accepts commands after verifying that token.

## Requirements

- Python 3.9 or newer
- pip
- Optional: Cloudflare tunnel support via cloudflared

## Installation

Clone the repository and install it locally:

```bash
git clone <your-repo-url>
cd rctl
pip install -e .
```
or with Pypi
```bash
# cli
pip install dismantlelab-rctl
# server
pip install dismantlelab-rctl[server]
```
## Configuration

Copy the example environment file and update it:

```bash
copy .example.env .env
```

Then edit .env with your values:

```env
PUBLIC_URL="https://your-tunnel-url.trycloudflare.com"
AUTH_TOKEN="<at-least-32-random-characters>"
PROJECT_NAME="my_project"
```

### Configuration Notes

- PUBLIC_URL is the public address used by the client to reach the server.
- AUTH_TOKEN is required (at least 32 random characters; generate with `python scripts/generate_auth_token.py`).
- PROJECT_NAME is used for project-specific upload handling.
- CF_TUNNEL_TOKEN is optional if you want to use a Cloudflare tunnel token instead of a quick tunnel.
- On Linux/macOS, the client falls back to `$XDG_CONFIG_HOME/rctl/config.env` (or `~/.config/rctl/config.env`) and stores `readline` history with `0o600` permissions in `$XDG_STATE_HOME/rctl/history` (set `RCTL_NO_HISTORY=1` to disable).
- On Kaggle, set `RCTL_KAGGLE_SECRETS_DATASET` (`<slug>` or `<user>/<slug>`) to pin a secrets dataset when multiple datasets are attached.

## Running the Server

Start the server on the remote machine:

```bash
python -m rctl.rctl_server
```

The server will:
- validate that `AUTH_TOKEN` is configured and at least 32 characters (refusing to start otherwise),
- start the API service,
- and attempt to expose the service through a tunnel if possible.

## Using the Client

Once the server is reachable, you can send commands from your local machine:

```bash
rctl_cli "uname -a"
```

Start an interactive shell:

```bash
rctl_cli
```

Inside the shell, you can use:
- sync - upload the current repository contents to the remote server
- logs [server|tunnel] [--lines N] - view recent redacted server or tunnel logs
- upload <local_path> <remote_path> - upload a single file (up to 100 MiB) under `SERVER_ROOT`
- download <remote_path> [local_path] - download a single file (up to 100 MiB) from `SERVER_ROOT`
- exit - close the shell
- clear - clear the terminal output

One-shot equivalents: `rctl_cli logs [server|tunnel] [--lines N]`, `rctl_cli upload <local_path> <remote_path>`, `rctl_cli download <remote_path> [local_path]`.

## Syncing Files

To sync a project directory to the remote server:

```bash
rctl_cli sync
```

This packages selected project files and uploads them to the remote server for use in the target environment.

## Security Considerations

This tool is designed for controlled, authenticated remote access. A few important safeguards are built in:

- every request must include a shared auth token,
- uploaded archives are validated before extraction,
- path traversal is rejected during repository extraction,
- the server refuses requests without authentication.

For production or shared environments, use a strong token and avoid exposing the service without proper access controls.

## Optional MCP Server (Google OAuth 2.1)

`rctl_server` can also expose a Streamable HTTP MCP endpoint at `/mcp` with tools `run_command`, `exec_command`, `get_task_status`, `get_logs`, `upload_file`, and `download_file`, protected by a Google OAuth 2.1 proxy and an explicit email allowlist.

1. Install extras: `pip install "dismantlelab-rctl[server,mcp]"`
2. Register `https://<your-public-domain>/oauth/callback` as an Authorized Redirect URI on a Google Cloud OAuth 2.0 Web Client.
3. Set all four required variables: `GOOGLE_OAUTH_CLIENT_ID`, `GOOGLE_OAUTH_CLIENT_SECRET`, `PUBLIC_URL`, and `MCP_ALLOWED_EMAILS` (comma-separated verified emails).

If any required variable is missing (or `[mcp]` dependencies are not installed), MCP setup is **skipped automatically** and the `X-Auth-Token` REST server starts normally. See [.agents/skills/rctl-mcp-setup/SKILL.md](.agents/skills/rctl-mcp-setup/SKILL.md) for the full setup recipe.

## Agent Skills

This repository ships portable [Agent Skills](https://agentskills.io) in `.agents/skills/` using the open `SKILL.md` format:

- `rctl-remote-ops` — Configure `rctl_cli`, sync repositories, execute remote commands, and troubleshoot client errors.
- `rctl-server-setup` — Generate auth tokens, configure secrets (`local`, Kaggle, Colab), and run `rctl.rctl_server` with Cloudflare tunnels.
- `rctl-mcp-setup` — Enable the optional Google OAuth 2.1-protected MCP server at `/mcp` (automatically skipped if required OAuth env vars are missing).
- `rctl-dev-verify` — Run syntax/unit checks and verify changes against `rctl` security invariants.

### Automatic Discovery

Tools that follow the `.agents/skills/` convention pick these skills up automatically when you open this repository:

- **Antigravity CLI**
- **OpenAI Codex CLI**
- **OpenCode**

### Install Across Coding Agents (`npx skills`)

Use [`skills`](https://github.com/vercel-labs/skills) to install these skills into **Codex**, **Antigravity**, **Claude Code**, **OpenCode**, and other supported agents:

```bash
# List available skills in this repository
npx skills add dismantlelab/rctl --list

# Install all skills into specific agents for the current project
npx skills add dismantlelab/rctl -a codex -a antigravity -a claude-code -a opencode

# Install the client & server skills globally (-g) for use across any project
npx skills add dismantlelab/rctl -g --skill rctl-remote-ops --skill rctl-server-setup -a codex -a antigravity -a claude-code -a opencode
```

To install from a local clone instead of GitHub, replace `dismantlelab/rctl` with the path to your local directory (for example, `.` from the repo root).

### Manual Paths by Agent

If you prefer copying or symlinking skill folders manually from `.agents/skills/`:

| Agent / CLI | Project Path | Global Path |
| :--- | :--- | :--- |
| **Antigravity CLI** | `.agents/skills/<name>/` | `~/.gemini/config/skills/<name>/` |
| **Codex CLI** | `.agents/skills/<name>/` or `.codex/skills/<name>/` | `~/.codex/skills/<name>/` or `~/.agents/skills/<name>/` |
| **Claude Code** | `.claude/skills/<name>/` | `~/.claude/skills/<name>/` |
| **OpenCode** | `.agents/skills/<name>/` or `.opencode/skills/<name>/` | `~/.config/opencode/skills/<name>/` or `~/.agents/skills/<name>/` |

- **Claude Code**: Once installed in `.claude/skills/` or `~/.claude/skills/`, skills match automatically and can also be invoked directly as `/rctl-remote-ops`, `/rctl-server-setup`, or `/rctl-dev-verify`.
- **Antigravity CLI**: You can also point `.agents/skills.json` or `~/.gemini/config/skills.json` at a custom folder via `"entries": [{ "path": "..." }]`.

## Project Structure

```text
.agents/
  skills/
    rctl-dev-verify/
      SKILL.md
      references/
        architecture.md
    rctl-remote-ops/
      SKILL.md
    rctl-server-setup/
      SKILL.md
rctl/
  __init__.py
  config.py
  rctl_cli.py
  rctl_server.py
scripts/
  generate_auth_token.py
tests/
  test_config.py
```

## License

This project is licensed under the MIT License. See the LICENSE file for details.
