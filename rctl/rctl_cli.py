#!/usr/bin/env python3

import io
import os
import sys
import time
import zipfile
from urllib.parse import urlparse

try:
    import requests
except ImportError:
    requests = None

from rctl.config import load_config

SERVER_URL = ""
AUTH_TOKEN = ""
PROJECT_NAME = ""
MAX_UPLOAD_BYTES = 100 * 1024 * 1024
POLL_WAIT_SECONDS = 15
FALLBACK_POLL_INTERVAL_SECONDS = 0.5
_http_session = None


def _get_session():
    global _http_session
    if _http_session is None and requests is not None:
        _http_session = requests.Session()
    return _http_session


def validate_server_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("PUBLIC_URL must be an HTTP or HTTPS URL")
    if parsed.username or parsed.password:
        raise ValueError("PUBLIC_URL must not contain embedded credentials")
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Refusing plaintext HTTP for a remote PUBLIC_URL")
    return url.rstrip("/")


def main():
    global SERVER_URL, AUTH_TOKEN, PROJECT_NAME

    config = load_config()
    SERVER_URL = config.get("SERVER_URL", "")
    AUTH_TOKEN = config.get("AUTH_TOKEN", "")
    PROJECT_NAME = config.get("PROJECT_NAME", "")

    if not SERVER_URL:
        print("Error: PUBLIC_URL is not set.")
        sys.exit(1)
    try:
        SERVER_URL = validate_server_url(SERVER_URL)
    except ValueError as exc:
        print(f"Error: {exc}")
        sys.exit(1)

    if not AUTH_TOKEN:
        print("Error: AUTH_TOKEN is required.")
        sys.exit(1)

    if not PROJECT_NAME:
        print("Error: PROJECT_NAME is required.")
        sys.exit(1)

    if requests is None:
        print("Error: The 'requests' package is required but is not installed.")
        sys.exit(1)

    endpoint = f"{SERVER_URL}/exec"
    if len(sys.argv) > 1:
        full_command = " ".join(sys.argv[1:])
        if full_command.lower() == "sync":
            sys.exit(0 if sync_repository() else 1)
        task_id = send_command(full_command, endpoint)
        if task_id:
            result = poll_task(task_id, SERVER_URL)
            if result:
                sys.exit(result["exit_code"])
        sys.exit(1)
    start_interactive_shell()


def send_command(command: str, endpoint: str):
    try:
        response = _get_session().post(
            endpoint,
            json={"command": command},
            headers={"X-Auth-Token": AUTH_TOKEN},
            timeout=10,
        )
        if response.status_code == 200:
            result = response.json()
            return result.get("task_id")
        print(f"\n[Client Error] Server status: {response.status_code}")
        return None
    except requests.exceptions.RequestException as exc:
        print(f"\n[Client Error] Connection failed: {exc}")
        return None


def poll_task(task_id: str, server_url: str):
    status_url = f"{server_url}/task/{task_id}"
    session = _get_session()
    while True:
        try:
            started = time.monotonic()
            response = session.get(
                status_url,
                params={"wait": POLL_WAIT_SECONDS},
                headers={"X-Auth-Token": AUTH_TOKEN},
                timeout=POLL_WAIT_SECONDS + 5,
            )
            elapsed = time.monotonic() - started
            if response.status_code == 200:
                data = response.json()
                stdout = data.get("stdout")
                stderr = data.get("stderr")
                if stdout:
                    print(stdout, end="", flush=True)
                if stderr:
                    print(stderr, file=sys.stderr, end="", flush=True)
                if data.get("completed"):
                    return {
                        "exit_code": data.get("exit_code", 1),
                        "cwd": data.get("cwd", ""),
                    }
                # Avoid busy-looping if talking to an older server that ignores ?wait=.
                if not stdout and not stderr and elapsed < FALLBACK_POLL_INTERVAL_SECONDS:
                    time.sleep(FALLBACK_POLL_INTERVAL_SECONDS)
            else:
                print(f"\n[Client Error] Polling failed: {response.status_code}")
                return None
        except Exception as exc:
            print(f"\n[Client Error] Connection lost: {exc}")
            return None


def sync_repository():
    print("Syncing local repository with remote server...")
    zip_buffer = io.BytesIO()
    exclude_dirs = {
        ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
        "__pycache__", ".idea", ".vscode", "dist", "build", "coverage",
    }
    secret_names = {
        ".env", ".env.local", ".env.development", ".env.test", ".env.production",
        "id_rsa", "id_dsa", "id_ed25519", "id_ecdsa", "credentials", "credentials.json",
    }

    try:
        with zipfile.ZipFile(
            zip_buffer,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=1,
        ) as zipf:
            for root, dirs, files in os.walk(".", followlinks=False):
                dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
                for filename in sorted(files):
                    lower_name = filename.lower()
                    if (
                        filename in secret_names
                        or lower_name.startswith(".env.")
                        or lower_name.endswith((".pem", ".key", ".p12", ".pfx"))
                        or lower_name.endswith((".keystore", ".jks"))
                    ):
                        continue
                    full_path = os.path.join(root, filename)
                    if os.path.islink(full_path) or not os.path.isfile(full_path):
                        continue
                    rel_path = os.path.relpath(full_path, ".")
                    archive_path = rel_path.replace(os.sep, "/")
                    if os.path.getsize(full_path) > MAX_UPLOAD_BYTES:
                        print(f"Skipping large file {full_path}")
                        continue
                    zipf.write(full_path, archive_path)

        zip_buffer.seek(0)
        if zip_buffer.getbuffer().nbytes > MAX_UPLOAD_BYTES:
            print("Archive exceeds the upload size limit")
            return False

        upload_url = f"{SERVER_URL}/upload/{PROJECT_NAME}"
        with _get_session().post(
            upload_url,
            files={"file": ("repo.zip", zip_buffer, "application/zip")},
            headers={"X-Auth-Token": AUTH_TOKEN},
            timeout=30,
        ) as response:
            if response.status_code != 200:
                print(f"Sync failed: HTTP {response.status_code}")
                return False
            result = response.json()
            if result.get("status") == "success":
                print("Sync successful! Repository updated on server.")
                return True
            print(f"Sync failed: {result.get('message', 'Unknown server error')}")
            return False
    except requests.RequestException as exc:
        print(f"Connection failed during sync: {exc}")
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        print(f"Failed to prepare repository archive: {exc}")
    return False


def start_interactive_shell():
    endpoint = f"{SERVER_URL}/exec"
    print("=== Connected to Remote Interactive Shell ===")
    while True:
        try:
            command = input("rctl> ").strip()
            if not command:
                continue
            if command.lower() in {"exit", "quit"}:
                return
            if command.lower() == "clear":
                print("\033[H\033[2J", end="")
                continue
            if command.lower() == "sync":
                sync_repository()
                continue
            task_id = send_command(command, endpoint)
            if task_id:
                poll_task(task_id, SERVER_URL)
        except (KeyboardInterrupt, EOFError):
            print("\nClosing session.")
            return


if __name__ == "__main__":
    main()
