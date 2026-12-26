#!/usr/bin/env python3

from __future__ import annotations

import fnmatch
import io
import os
import re
import shlex
import stat
import sys
import tempfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

try:
    import readline
except ImportError:
    readline = None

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
MAX_POLL_DURATION_SECONDS = 360.0
_PROJECT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_RESERVED_PROJECT_NAMES = {"tasks", "rctl", "scripts", "tests"}
_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_BUILTIN_COMMANDS = ("sync", "logs", "upload", "download", "clear", "exit", "quit")
_DANGEROUS_ESCAPE_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC (e.g., OSC 52 clipboard, title)
    r"|\x1b[PX^_].*?\x1b\\"  # DCS, SOS, PM, APC
    r"|[\x90\x98\x9d\x9e\x9f][^\x07\x9c\x1b]*(?:\x07|\x9c|\x1b\\)",  # 8-bit C1 string sequences
    re.DOTALL,
)
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_SAFE_TTY_CSI_RE = re.compile(r"^\x1b\[[0-9;]*[mK]$")
_ESC_TWO_CHAR_RE = re.compile(r"\x1b[@-Z\\-_]")
_UNSAFE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_http_session = None


def _sanitize_terminal_output(text: str, is_tty: bool) -> str:
    cleaned = _DANGEROUS_ESCAPE_RE.sub("", text)
    if is_tty:
        def _keep_safe_csi(match: re.Match[str]) -> str:
            seq = match.group(0)
            return seq if _SAFE_TTY_CSI_RE.match(seq) else ""

        cleaned = _CSI_RE.sub(_keep_safe_csi, cleaned)
        cleaned = _ESC_TWO_CHAR_RE.sub("", cleaned)
        return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1a\x1c-\x1f\x7f-\x9f]", "", cleaned)
    cleaned = _CSI_RE.sub("", cleaned)
    cleaned = _ESC_TWO_CHAR_RE.sub("", cleaned)
    return _UNSAFE_CTRL_RE.sub("", cleaned)


def _get_history_path() -> Optional[Path]:
    if sys.platform == "win32" or os.environ.get("RCTL_NO_HISTORY"):
        return None
    xdg_state = os.environ.get("XDG_STATE_HOME", "").strip()
    if xdg_state and os.path.isabs(xdg_state):
        base = Path(xdg_state)
    else:
        try:
            base = Path.home() / ".local" / "state"
        except RuntimeError:
            return None
    return base / "rctl" / "history"


def _complete_builtin(text: str, state: int):
    matches = [cmd for cmd in _BUILTIN_COMMANDS if cmd.startswith(text.lower())]
    return matches[state] if state < len(matches) else None


def _setup_readline() -> Optional[Path]:
    if readline is None:
        return None
    try:
        readline.set_completer(_complete_builtin)
        readline.parse_and_bind("tab: complete")
        readline.set_history_length(1000)
    except Exception:
        pass

    history_path = _get_history_path()
    if history_path is None:
        return None
    try:
        parent = history_path.parent
        os.makedirs(parent, mode=0o700, exist_ok=True)
        parent_stat = os.lstat(parent)
        if not stat.S_ISDIR(parent_stat.st_mode):
            return None
        if hasattr(os, "getuid") and parent_stat.st_uid != os.getuid():
            return None
        if hasattr(os, "chmod"):
            os.chmod(parent, 0o700)

        if history_path.is_symlink():
            return None
        if history_path.exists():
            hist_stat = os.lstat(history_path)
            if not stat.S_ISREG(hist_stat.st_mode):
                return None
            if hasattr(os, "getuid") and hist_stat.st_uid != os.getuid():
                return None
            if hasattr(os, "chmod"):
                os.chmod(history_path, 0o600)
            readline.read_history_file(str(history_path))
    except OSError:
        return None
    return history_path


def _save_readline_history(history_path: Optional[Path]) -> None:
    if readline is None or history_path is None or history_path.is_symlink():
        return
    try:
        flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(history_path, flags, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        readline.write_history_file(str(history_path))
    except OSError:
        pass


def _get_session():
    global _http_session
    if _http_session is None and requests is not None:
        _http_session = requests.Session()
    return _http_session


def validate_server_url(url: str) -> str:
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("PUBLIC_URL must not contain whitespace or control characters")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("PUBLIC_URL must be an HTTP or HTTPS URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("PUBLIC_URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("PUBLIC_URL must not contain a query string or fragment")
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Refusing plaintext HTTP for a remote PUBLIC_URL")
    return url.rstrip("/")


def validate_project_name(name: str) -> str:
    if not _PROJECT_NAME_RE.fullmatch(name) or name.endswith("."):
        raise ValueError("PROJECT_NAME contains invalid characters")
    if name.lower() in _RESERVED_PROJECT_NAMES:
        raise ValueError("PROJECT_NAME uses a reserved name")
    if name.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        raise ValueError("PROJECT_NAME uses a reserved device name")
    return name


def _is_valid_task_id(task_id: str) -> bool:
    if not isinstance(task_id, str):
        return False
    try:
        return str(uuid.UUID(task_id)) == task_id.lower()
    except ValueError:
        return False


def _load_gitignore_rules(root_dir: str = ".") -> list[tuple[bool, bool, bool, str]]:
    """Return (negated, dir_only, anchored, pattern) tuples from root .gitignore."""
    gitignore_path = os.path.join(root_dir, ".gitignore")
    if os.path.islink(gitignore_path) or not os.path.isfile(gitignore_path):
        return []
    try:
        if os.path.getsize(gitignore_path) > 256 * 1024:
            return []
        with open(gitignore_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except OSError:
        return []

    rules: list[tuple[bool, bool, bool, str]] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = line.startswith("/")
        if anchored:
            line = line.lstrip("/")
        if line:
            rules.append((negated, dir_only, anchored, line))
    return rules


def _matches_gitignore(rel_posix: str, is_dir: bool, rules: list[tuple[bool, bool, bool, str]]) -> bool:
    ignored = False
    basename = rel_posix.rsplit("/", 1)[-1]
    for negated, dir_only, anchored, pattern in rules:
        if dir_only and not is_dir:
            continue
        if anchored or "/" in pattern:
            matched = fnmatch.fnmatchcase(rel_posix, pattern) or (
                is_dir and fnmatch.fnmatchcase(rel_posix + "/", pattern + "/")
            )
            if not matched and not is_dir and pattern.endswith("/*"):
                matched = fnmatch.fnmatchcase(rel_posix, pattern)
        else:
            matched = fnmatch.fnmatchcase(basename, pattern) or any(
                fnmatch.fnmatchcase(seg, pattern) for seg in rel_posix.split("/")[:-1]
            )
        if matched:
            ignored = not negated
    return ignored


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
    try:
        PROJECT_NAME = validate_project_name(PROJECT_NAME)
    except ValueError as exc:
        print(f"Error: {exc}")
        sys.exit(1)

    if requests is None:
        print("Error: The 'requests' package is required but is not installed.")
        sys.exit(1)

    endpoint = f"{SERVER_URL}/exec"
    if len(sys.argv) > 1:
        first_arg = sys.argv[1].lower()
        if len(sys.argv) == 2 and first_arg == "sync":
            sys.exit(0 if sync_repository() else 1)
        if first_arg == "logs":
            try:
                source, lines = _parse_logs_args(sys.argv[2:])
            except ValueError as exc:
                print(f"Error: {exc}")
                sys.exit(1)
            sys.exit(0 if fetch_logs(source=source, lines=lines) else 1)
        if first_arg == "upload":
            if len(sys.argv) != 4:
                print("Usage: rctl_cli upload <local_path> <remote_path>")
                sys.exit(1)
            sys.exit(0 if upload_file(sys.argv[2], sys.argv[3]) else 1)
        if first_arg == "download":
            if len(sys.argv) not in (3, 4):
                print("Usage: rctl_cli download <remote_path> [local_path]")
                sys.exit(1)
            local_dest = sys.argv[3] if len(sys.argv) == 4 else None
            sys.exit(0 if download_file(sys.argv[2], local_dest) else 1)
        full_command = " ".join(sys.argv[1:])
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
            allow_redirects=False,
        )
        if response.status_code == 200:
            result = response.json()
            task_id = result.get("task_id")
            if task_id is not None and not _is_valid_task_id(task_id):
                print("\n[Client Error] Server returned an invalid task ID")
                return None
            return task_id
        if 300 <= response.status_code < 400:
            print(f"\n[Client Error] Refusing redirect from server (HTTP {response.status_code})")
            return None
        print(f"\n[Client Error] Server status: {response.status_code}")
        return None
    except requests.exceptions.RequestException as exc:
        print(f"\n[Client Error] Connection failed: {exc}")
        return None


def poll_task(task_id: str, server_url: str):
    if not _is_valid_task_id(task_id):
        print("\n[Client Error] Refusing to poll invalid task ID")
        return None
    status_url = f"{server_url}/task/{task_id}"
    session = _get_session()
    total_elapsed = 0.0
    while True:
        try:
            started = time.monotonic()
            response = session.get(
                status_url,
                params={"wait": POLL_WAIT_SECONDS},
                headers={"X-Auth-Token": AUTH_TOKEN},
                timeout=POLL_WAIT_SECONDS + 5,
                allow_redirects=False,
            )
            elapsed = max(0.0, time.monotonic() - started)
            total_elapsed += elapsed
            if response.status_code == 200:
                data = response.json()
                stdout = data.get("stdout")
                stderr = data.get("stderr")
                if stdout:
                    print(_sanitize_terminal_output(stdout, sys.stdout.isatty()), end="", flush=True)
                if stderr:
                    print(
                        _sanitize_terminal_output(stderr, sys.stderr.isatty()),
                        file=sys.stderr,
                        end="",
                        flush=True,
                    )
                if data.get("completed"):
                    return {
                        "exit_code": data.get("exit_code", 1),
                        "cwd": data.get("cwd", ""),
                    }
                if total_elapsed >= MAX_POLL_DURATION_SECONDS:
                    print("\n[Client Error] Polling timed out waiting for task completion")
                    return None
                # Avoid busy-looping if talking to an older server that ignores ?wait=.
                if not stdout and not stderr and elapsed < FALLBACK_POLL_INTERVAL_SECONDS:
                    time.sleep(FALLBACK_POLL_INTERVAL_SECONDS)
                    total_elapsed += FALLBACK_POLL_INTERVAL_SECONDS
            elif 300 <= response.status_code < 400:
                print(f"\n[Client Error] Refusing redirect from server (HTTP {response.status_code})")
                return None
            else:
                print(f"\n[Client Error] Polling failed: {response.status_code}")
                return None
        except Exception as exc:
            print(f"\n[Client Error] Connection lost: {exc}")
            return None


def _extract_error_detail(response) -> str:
    try:
        payload = response.json()
        if isinstance(payload, dict):
            detail = payload.get("detail") or payload.get("error") or payload.get("message")
            if isinstance(detail, str) and detail.strip():
                return _sanitize_terminal_output(detail.strip(), is_tty=False)[:200]
    except Exception:
        pass
    return ""


def _validate_remote_file_path(remote_path: str) -> str:
    if (
        not isinstance(remote_path, str)
        or not remote_path
        or len(remote_path) > 512
        or "\x00" in remote_path
        or "\\" in remote_path
        or remote_path.startswith("/")
        or remote_path.endswith("/")
        or re.match(r"^[A-Za-z]:", remote_path)
    ):
        raise ValueError("Remote path must be a relative POSIX file path")
    parts = remote_path.split("/")
    for part in parts:
        if not part or part in {".", ".."} or ":" in part or part.endswith((".", " ")):
            raise ValueError("Remote path contains invalid segments")
        if part.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            raise ValueError("Remote path uses a reserved device name")
    return "/".join(parts)


def _parse_logs_args(args: list[str]) -> tuple[str, int]:
    source = "server"
    lines = 100
    idx = 0
    while idx < len(args):
        token = args[idx]
        if token in {"--lines", "-n"}:
            if idx + 1 >= len(args):
                raise ValueError("Missing value for --lines")
            try:
                lines = int(args[idx + 1])
            except ValueError as exc:
                raise ValueError("--lines must be an integer") from exc
            idx += 2
        elif token.lower() in {"server", "tunnel"}:
            source = token.lower()
            idx += 1
        else:
            try:
                lines = int(token)
                idx += 1
            except ValueError as exc:
                raise ValueError("Usage: logs [server|tunnel] [--lines N]") from exc
    if not (1 <= lines <= 500):
        raise ValueError("--lines must be between 1 and 500")
    return (source, lines)


def fetch_logs(source: str = "server", lines: int = 100) -> bool:
    src = (source or "server").strip().lower()
    if src not in {"server", "tunnel"}:
        print("Error: log source must be 'server' or 'tunnel'.")
        return False
    count = max(1, min(int(lines), 500))
    try:
        with _get_session().get(
            f"{SERVER_URL}/logs",
            params={"source": src, "lines": count},
            headers={"X-Auth-Token": AUTH_TOKEN},
            timeout=15,
            allow_redirects=False,
        ) as response:
            if 300 <= response.status_code < 400:
                print(f"[Client Error] Refusing redirect from server (HTTP {response.status_code})")
                return False
            if response.status_code != 200:
                detail = _extract_error_detail(response)
                suffix = f": {detail}" if detail else ""
                print(f"Failed to fetch logs: HTTP {response.status_code}{suffix}")
                return False
            data = response.json()
            text = data.get("text", "")
            if text:
                print(_sanitize_terminal_output(text, sys.stdout.isatty()))
            else:
                print(f"(No {src} logs yet.)")
            return True
    except requests.RequestException as exc:
        print(f"Connection failed while fetching logs: {exc}")
        return False


def upload_file(local_path: str, remote_path: str) -> bool:
    try:
        normalized_remote = _validate_remote_file_path(remote_path)
    except ValueError as exc:
        print(f"Upload failed: {exc}")
        return False
    if not os.path.isfile(local_path):
        print(f"Upload failed: local file not found: {local_path}")
        return False
    try:
        file_size = os.path.getsize(local_path)
    except OSError as exc:
        print(f"Upload failed: {exc}")
        return False
    if file_size > MAX_UPLOAD_BYTES:
        print("Upload failed: file exceeds upload size limit")
        return False

    basename = normalized_remote.rsplit("/", 1)[-1]
    try:
        with open(local_path, "rb") as fh, _get_session().post(
            f"{SERVER_URL}/files/upload",
            params={"path": normalized_remote},
            files={"file": (basename, fh, "application/octet-stream")},
            headers={"X-Auth-Token": AUTH_TOKEN},
            timeout=60,
            allow_redirects=False,
        ) as response:
            if 300 <= response.status_code < 400:
                print(f"Upload failed: refusing redirect from server (HTTP {response.status_code})")
                return False
            if response.status_code != 200:
                detail = _extract_error_detail(response)
                suffix = f": {detail}" if detail else ""
                print(f"Upload failed: HTTP {response.status_code}{suffix}")
                return False
            result = response.json()
            print(f"Uploaded '{result.get('path', normalized_remote)}' ({result.get('size', file_size)} bytes).")
            return True
    except (requests.RequestException, OSError) as exc:
        print(f"Upload failed: {exc}")
        return False


def download_file(remote_path: str, local_path: Optional[str] = None) -> bool:
    try:
        normalized_remote = _validate_remote_file_path(remote_path)
    except ValueError as exc:
        print(f"Download failed: {exc}")
        return False

    if local_path is None:
        dest_path = normalized_remote.rsplit("/", 1)[-1]
    else:
        dest_path = local_path
    dest_abs = os.path.abspath(dest_path)
    if os.path.isdir(dest_abs):
        dest_abs = os.path.join(dest_abs, normalized_remote.rsplit("/", 1)[-1])
    dest_dir = os.path.dirname(dest_abs) or "."
    if not os.path.isdir(dest_dir):
        print(f"Download failed: local directory does not exist: {dest_dir}")
        return False

    tmp_path = None
    try:
        with _get_session().get(
            f"{SERVER_URL}/files/download",
            params={"path": normalized_remote},
            headers={"X-Auth-Token": AUTH_TOKEN},
            timeout=60,
            stream=True,
            allow_redirects=False,
        ) as response:
            if 300 <= response.status_code < 400:
                print(f"Download failed: refusing redirect from server (HTTP {response.status_code})")
                return False
            if response.status_code != 200:
                detail = _extract_error_detail(response)
                suffix = f": {detail}" if detail else ""
                print(f"Download failed: HTTP {response.status_code}{suffix}")
                return False
            tmp_fd, tmp_path = tempfile.mkstemp(prefix=".rctl_dl_", dir=dest_dir)
            if hasattr(os, "fchmod"):
                os.fchmod(tmp_fd, 0o600)
            total = 0
            with os.fdopen(tmp_fd, "wb") as out_file:
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        raise ValueError("Downloaded file exceeds size limit")
                    out_file.write(chunk)
            os.replace(tmp_path, dest_abs)
            tmp_path = None
            print(f"Downloaded '{normalized_remote}' to '{dest_path}' ({total} bytes).")
            return True
    except (requests.RequestException, OSError, ValueError) as exc:
        print(f"Download failed: {exc}")
        return False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def sync_repository():
    print("Syncing local repository with remote server...")
    try:
        project_name = validate_project_name(PROJECT_NAME)
    except ValueError as exc:
        print(f"Sync failed: {exc}")
        return False

    zip_buffer = io.BytesIO()
    exclude_dirs = {
        ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
        "__pycache__", ".idea", ".vscode", "dist", "build", "coverage",
        ".ssh", ".aws", ".gnupg", ".kube", ".azure", ".gcloud", ".docker",
        ".terraform", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    }
    secret_names = {
        ".env", ".envrc", ".netrc", ".npmrc", ".pypirc", ".pgpass",
        ".htpasswd", ".git-credentials", ".dockercfg",
        "id_rsa", "id_dsa", "id_ed25519", "id_ecdsa",
        "credentials", "credentials.json", "secrets.json", "secrets.yaml",
        "secrets.yml", "secrets.toml", "rctl-secrets.json", "kubeconfig",
    }
    secret_suffixes = (
        ".pem", ".key", ".p12", ".pfx", ".keystore", ".jks",
        ".ppk", ".kdbx", ".ovpn", ".tfstate", ".tfstate.backup", ".tfvars",
    )
    gitignore_rules = _load_gitignore_rules(".")
    total_uncompressed = 0

    try:
        with zipfile.ZipFile(
            zip_buffer,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=1,
        ) as zipf:
            for root, dirs, files in os.walk(".", followlinks=False):
                kept_dirs = []
                for d in sorted(dirs):
                    if d.lower() in exclude_dirs:
                        continue
                    dir_rel = os.path.relpath(os.path.join(root, d), ".").replace(os.sep, "/")
                    if gitignore_rules and _matches_gitignore(dir_rel, True, gitignore_rules):
                        continue
                    kept_dirs.append(d)
                dirs[:] = kept_dirs

                for filename in sorted(files):
                    full_path = os.path.join(root, filename)
                    if os.path.islink(full_path) or not os.path.isfile(full_path):
                        continue
                    rel_path = os.path.relpath(full_path, ".")
                    archive_path = rel_path.replace(os.sep, "/")
                    lower_name = filename.lower()
                    lower_rel = archive_path.lower()
                    if (
                        lower_name in secret_names
                        or lower_name.startswith(".env.")
                        or lower_name.endswith(secret_suffixes)
                        or (
                            lower_name.startswith(("service-account", "client_secret"))
                            and lower_name.endswith(".json")
                        )
                        or lower_rel == ".streamlit/secrets.toml"
                        or lower_rel.endswith("/.streamlit/secrets.toml")
                    ):
                        continue
                    if gitignore_rules and _matches_gitignore(archive_path, False, gitignore_rules):
                        continue
                    file_size = os.path.getsize(full_path)
                    if file_size > MAX_UPLOAD_BYTES:
                        print(f"Skipping large file {full_path}")
                        continue
                    total_uncompressed += file_size
                    if total_uncompressed > MAX_UPLOAD_BYTES:
                        print("Repository exceeds the uncompressed upload size limit")
                        return False
                    zipf.write(full_path, archive_path)

        zip_buffer.seek(0)
        if zip_buffer.getbuffer().nbytes > MAX_UPLOAD_BYTES:
            print("Archive exceeds the upload size limit")
            return False

        upload_url = f"{SERVER_URL}/upload/{project_name}"
        with _get_session().post(
            upload_url,
            files={"file": ("repo.zip", zip_buffer, "application/zip")},
            headers={"X-Auth-Token": AUTH_TOKEN},
            timeout=30,
            allow_redirects=False,
        ) as response:
            if 300 <= response.status_code < 400:
                print(f"Sync failed: refusing redirect from server (HTTP {response.status_code})")
                return False
            if response.status_code != 200:
                detail = _extract_error_detail(response)
                suffix = f": {detail}" if detail else ""
                print(f"Sync failed: HTTP {response.status_code}{suffix}")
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
    history_path = _setup_readline()
    print("=== Connected to Remote Interactive Shell ===")
    try:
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
                if command.split(None, 1)[0].lower() in {"logs", "upload", "download"}:
                    try:
                        tokens = shlex.split(command, posix=(os.name != "nt"))
                        if os.name == "nt":
                            tokens = [
                                t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in {'"', "'"} else t
                                for t in tokens
                            ]
                    except ValueError as exc:
                        print(f"Error: {exc}")
                        continue
                    action = tokens[0].lower()
                    if action == "logs":
                        try:
                            source, lines = _parse_logs_args(tokens[1:])
                        except ValueError as exc:
                            print(f"Error: {exc}")
                            continue
                        fetch_logs(source=source, lines=lines)
                        continue
                    if action == "upload":
                        if len(tokens) != 3:
                            print("Usage: upload <local_path> <remote_path>")
                            continue
                        upload_file(tokens[1], tokens[2])
                        continue
                    if action == "download":
                        if len(tokens) not in (2, 3):
                            print("Usage: download <remote_path> [local_path]")
                            continue
                        download_file(tokens[1], tokens[2] if len(tokens) == 3 else None)
                        continue
                task_id = send_command(command, endpoint)
                if task_id:
                    poll_task(task_id, SERVER_URL)
            except (KeyboardInterrupt, EOFError):
                print("\nClosing session.")
                return
    finally:
        _save_readline_history(history_path)


if __name__ == "__main__":
    main()
