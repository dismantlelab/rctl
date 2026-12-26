#!/usr/bin/env python3
import asyncio
import atexit
import codecs
from collections import deque
from contextlib import asynccontextmanager
import hmac
import io
import logging
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
from urllib.parse import quote
import urllib.request

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
import nest_asyncio
import uvicorn

from rctl.config import load_mcp_config, load_server_config

_PLACEHOLDER_AUTH_TOKENS = {
    "replace-with-at-least-32-random-characters",
    "your-secret-token-replace-with-random-value",
}
_SCRUBBED_ENV_KEYS = ("AUTH_TOKEN", "AUTH_TOKENS", "CF_TUNNEL_TOKEN", "TUNNEL_TOKEN")


def _validate_auth_token(token: str) -> str:
    if not token:
        raise RuntimeError("AUTH_TOKEN is required. Refusing to start in unauthenticated mode.")
    if token != token.strip() or not token.strip():
        raise RuntimeError("AUTH_TOKEN must not contain leading or trailing whitespace.")
    if len(token) < 32:
        raise RuntimeError("AUTH_TOKEN must contain at least 32 characters.")
    if token.lower() in _PLACEHOLDER_AUTH_TOKENS:
        raise RuntimeError("AUTH_TOKEN is set to a placeholder value. Generate a random token.")
    if len(set(token)) < 8:
        raise RuntimeError("AUTH_TOKEN has insufficient entropy. Generate a random token.")
    return token


def _scrubbed_env() -> dict[str, str]:
    env = os.environ.copy()
    for secret_key in _SCRUBBED_ENV_KEYS:
        env.pop(secret_key, None)
    return env


config = load_server_config()
AUTH_TOKEN = _validate_auth_token(config.get("AUTH_TOKEN", ""))

CF_TUNNEL_TOKEN = config.get("CF_TUNNEL_TOKEN", "")
RUNNING_IN_COLAB = "google.colab" in sys.modules
RUNNING_IN_KAGGLE = bool(os.environ.get("KAGGLE_KERNEL_RUN_TYPE"))

nest_asyncio.apply()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(GZipMiddleware, minimum_size=1024)

MAX_COMMAND_LENGTH = 131_072
MAX_LOG_ENTRIES = 1000
MAX_LOG_LINES = 500
MAX_LOG_TAIL_BYTES = 256 * 1024
MAX_FILE_PATH_LENGTH = 512
_PROTECTED_FILE_NAMES = {
    ".env",
    "rctl-secrets.json",
    "cloudflared",
    "cloudflared.exe",
    "tunnel.log",
}
_RUNNING_PACKAGE_DIR = os.path.dirname(os.path.realpath(__file__))
_log_buffer: deque[str] = deque(maxlen=MAX_LOG_ENTRIES)
_log_lock = threading.Lock()
_SECRET_HEADER_RE = re.compile(
    r"(?i)(authorization:\s*bearer\s+|x-auth-token:\s*|bearer\s+|--token[=\s]+)\S+"
)
TASK_TIMEOUT_SECONDS = 300
MAX_TASK_AGE_SECONDS = 3600
MAX_TRACKED_TASKS = 100
MAX_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_UPLOAD_REQUEST_BYTES = MAX_UPLOAD_BYTES + 1024 * 1024
MAX_ARCHIVE_ENTRIES = 10_000
EXTRACT_CHUNK_BYTES = 64 * 1024
TASK_OUTPUT_LIMIT = 10 * 1024 * 1024
MAX_TASK_OUTPUT_FILE_BYTES = 50 * 1024 * 1024
MAX_CONCURRENT_POLLERS = 32
REAPER_INTERVAL_SECONDS = 1.0
CWD_TAIL_BYTES = 8192
MAX_POLL_WAIT_SECONDS = 30.0
POLL_STEP_SECONDS = 0.05
CWD_MARKER = f"__RCTL_CWD_{uuid.uuid4().hex}__"


class _UploadTooLargeError(Exception):
    pass


class _RingBufferLogHandler(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            _append_server_log(msg)
        except Exception:
            pass


def _redact_secrets(text: str) -> str:
    if not text:
        return ""
    redacted = _SECRET_HEADER_RE.sub(r"\1<redacted>", text)
    for secret_val in (AUTH_TOKEN, CF_TUNNEL_TOKEN):
        if secret_val:
            redacted = redacted.replace(secret_val, "<redacted>")
    return redacted


def _append_server_log(message: str) -> None:
    safe_msg = _redact_secrets(str(message)).rstrip("\r\n")
    with _log_lock:
        _log_buffer.append(safe_msg)


def _install_log_capture() -> None:
    handler = _RingBufferLogHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    for logger_name in ("rctl", "uvicorn", "uvicorn.error", "uvicorn.access", "mcp"):
        target_logger = logging.getLogger(logger_name)
        if not any(isinstance(h, _RingBufferLogHandler) for h in target_logger.handlers):
            target_logger.addHandler(handler)
            if target_logger.level == logging.NOTSET:
                target_logger.setLevel(logging.INFO)


_install_log_capture()


class UploadSizeLimitMiddleware:
    """Reject oversized upload requests before multipart parsing buffers them."""

    def __init__(self, asgi_app, max_bytes: int):
        self.asgi_app = asgi_app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        req_path = scope.get("path", "")
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
            or not (req_path.startswith("/upload/") or req_path == "/files/upload")
        ):
            await self.asgi_app(scope, receive, send)
            return

        content_lengths = [
            value
            for key, value in scope.get("headers", ())
            if key.lower() == b"content-length"
        ]
        if len(content_lengths) > 1:
            response = JSONResponse(status_code=400, content={"detail": "Duplicate Content-Length header"})
            await response(scope, receive, send)
            return
        if content_lengths:
            try:
                declared_size = int(content_lengths[0].decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                response = JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})
                await response(scope, receive, send)
                return
            if declared_size < 0:
                response = JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header"})
                await response(scope, receive, send)
                return
            if declared_size > self.max_bytes:
                response = JSONResponse(status_code=413, content={"detail": "Upload too large"})
                await response(scope, receive, send)
                return

        received_bytes = 0
        response_started = False

        async def limited_receive():
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > self.max_bytes:
                    raise _UploadTooLargeError()
            return message

        async def tracked_send(message):
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.asgi_app(scope, limited_receive, tracked_send)
        except _UploadTooLargeError:
            if not response_started:
                response = JSONResponse(status_code=413, content={"detail": "Upload too large"})
                await response(scope, receive, send)
                return
            raise


# Added before enforce_auth_token so Starlette executes auth first, then size limiting.
app.add_middleware(UploadSizeLimitMiddleware, max_bytes=MAX_UPLOAD_REQUEST_BYTES)


_mcp_enabled = False
_mcp_oauth_paths: frozenset[str] = frozenset()


@app.middleware("http")
async def enforce_auth_token(request, call_next):
    if _mcp_enabled and request.url.path in _mcp_oauth_paths:
        return await call_next(request)
    supplied = request.headers.get("x-auth-token", "")
    if not supplied or not hmac.compare_digest(
        supplied.encode("utf-8"), AUTH_TOKEN.encode("utf-8")
    ):
        _append_server_log(f"WARNING rctl.auth: unauthorized request to {request.url.path}")
        return JSONResponse(status_code=401, content={"error": "Unauthorized"})
    return await call_next(request)


if RUNNING_IN_COLAB:
    SERVER_ROOT = "/content"
elif RUNNING_IN_KAGGLE:
    SERVER_ROOT = "/kaggle/working"
else:
    SERVER_ROOT = os.getcwd()
os.makedirs(SERVER_ROOT, exist_ok=True)
SERVER_ROOT = os.path.realpath(SERVER_ROOT)

_PROJECT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_RESERVED_PROJECT_NAMES = {"tasks", "rctl", "scripts", "tests"}
_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_upload_commit_lock = threading.Lock()
_pollers_lock = threading.Lock()
_active_pollers = 0
_reaper_stop_event = threading.Event()
_reaper_thread = None
tasks = {}
tasks_lock = threading.Lock()
task_dir = os.path.join(SERVER_ROOT, "tasks")
os.makedirs(task_dir, mode=0o700, exist_ok=True)


def _terminate_process_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        else:
            proc.wait(timeout=5)
        return

    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        proc.wait(timeout=5)


class CodeExecutionRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=MAX_COMMAND_LENGTH)


class Task:
    def __init__(self, task_id, command, cwd):
        if not task_id or os.path.basename(task_id) != task_id or task_id in {".", ".."}:
            raise ValueError("Invalid task ID")
        self.task_id = task_id
        self.command = command
        self.cwd = cwd
        self.cwd_marker = f"__RCTL_CWD_{uuid.uuid4().hex}__"
        self.lock = threading.Lock()
        self.stdout_path = os.path.join(task_dir, f"{task_id}.stdout")
        self.stderr_path = os.path.join(task_dir, f"{task_id}.stderr")
        self.script_path = os.path.join(task_dir, f"{task_id}.sh") if os.name != "nt" else None
        self.stdout_file = None
        self.stderr_file = None
        open_flags = os.O_RDWR | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            stdout_fd = os.open(self.stdout_path, open_flags, 0o600)
            if hasattr(os, "fchmod"):
                os.fchmod(stdout_fd, 0o600)
            self.stdout_file = os.fdopen(stdout_fd, "wb+")

            stderr_fd = os.open(self.stderr_path, open_flags, 0o600)
            if hasattr(os, "fchmod"):
                os.fchmod(stderr_fd, 0o600)
            self.stderr_file = os.fdopen(stderr_fd, "wb+")

            popen_kwargs = {
                "stdout": self.stdout_file,
                "stderr": self.stderr_file,
                "cwd": cwd,
                "env": _scrubbed_env(),
            }
            if os.name != "nt":
                # Normalize CRLF so multiline heredocs (e.g. cat << 'EOF') terminate cleanly,
                # and run via a 0o600 script file to avoid Linux MAX_ARG_STRLEN (E2BIG) limits.
                normalized_cmd = command.replace("\r\n", "\n")
                full_command = (
                    f"{normalized_cmd}\n"
                    f"__rctl_rc=$?\n"
                    f"printf '\\n{self.cwd_marker}%s\\n' \"$PWD\"\n"
                    f"exit \"$__rctl_rc\"\n"
                )
                script_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
                script_fd = os.open(self.script_path, script_flags, 0o600)
                if hasattr(os, "fchmod"):
                    os.fchmod(script_fd, 0o600)
                with os.fdopen(script_fd, "w", encoding="utf-8", newline="\n") as script_file:
                    script_file.write(full_command)
                popen_kwargs["shell"] = False
                popen_kwargs["start_new_session"] = True
                self.proc = subprocess.Popen(["/bin/bash", self.script_path], **popen_kwargs)
            else:
                popen_kwargs["shell"] = True
                popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                self.proc = subprocess.Popen(command, **popen_kwargs)
        except Exception:
            self.cleanup_files()
            raise
        self.start_time = time.time()
        self.finished_time = None
        self.last_read_offset_stdout = 0
        self.last_read_offset_stderr = 0
        self.stdout_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.stderr_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.completed = False
        self.output_truncated = False
        self.cwd_parsed = False
        self.exit_code = None

    def _remove_script_file(self):
        if self.script_path:
            try:
                os.remove(self.script_path)
            except FileNotFoundError:
                pass

    def _close_output_files(self):
        self._remove_script_file()
        for handle in (self.stdout_file, self.stderr_file):
            if handle is None:
                continue
            try:
                if not handle.closed:
                    handle.close()
            except OSError:
                pass

    def _has_exceeded_output_limit(self) -> bool:
        for path in (self.stdout_path, self.stderr_path):
            try:
                if os.path.getsize(path) > MAX_TASK_OUTPUT_FILE_BYTES:
                    return True
            except OSError:
                pass
        return False

    def _needs_status_check(self) -> bool:
        if self.completed:
            return False
        if self.proc.poll() is not None:
            return True
        if self._has_exceeded_output_limit():
            return True
        return (time.time() - self.start_time) > TASK_TIMEOUT_SECONDS

    def _locked_check_status(self) -> None:
        with self.lock:
            self.check_status()

    def check_status(self):
        if self.completed:
            return
        self.exit_code = self.proc.poll()
        if self.exit_code is not None:
            self.completed = True
            self.finished_time = time.time()
            self._close_output_files()
        elif self._has_exceeded_output_limit():
            _terminate_process_tree(self.proc)
            self.output_truncated = True
            self.exit_code = -9
            self.completed = True
            self.finished_time = time.time()
            self._close_output_files()
        elif time.time() - self.start_time > TASK_TIMEOUT_SECONDS:
            _terminate_process_tree(self.proc)
            self.exit_code = -9
            self.completed = True
            self.finished_time = time.time()
            self._close_output_files()

    def has_unread_output(self) -> bool:
        for path, offset in (
            (self.stdout_path, self.last_read_offset_stdout),
            (self.stderr_path, self.last_read_offset_stderr),
        ):
            try:
                if os.path.getsize(path) > offset:
                    return True
            except OSError:
                pass
        return False

    def wait_for_activity(self, wait_seconds: float) -> None:
        if wait_seconds <= 0:
            return
        deadline = time.monotonic() + wait_seconds
        while True:
            with self.lock:
                self.check_status()
                if self.completed or self.has_unread_output():
                    return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            step = min(POLL_STEP_SECONDS, remaining)
            try:
                self.proc.wait(timeout=step)
                return
            except subprocess.TimeoutExpired:
                pass

    async def wait_for_activity_async(self, wait_seconds: float) -> None:
        if wait_seconds <= 0:
            return
        deadline = time.monotonic() + wait_seconds
        while True:
            if self._needs_status_check():
                await asyncio.to_thread(self._locked_check_status)
            with self.lock:
                if self.completed or self.has_unread_output():
                    return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            await asyncio.sleep(min(POLL_STEP_SECONDS, remaining))

    def read_new(self, path: str, offset_attr: str, decoder) -> str:
        try:
            file_size = os.path.getsize(path)
        except OSError:
            return ""
        offset = getattr(self, offset_attr)
        if file_size <= offset and not self.completed:
            return ""
        if file_size <= offset and self.completed:
            return decoder.decode(b"", final=True)
        with open(path, "rb") as f:
            f.seek(offset)
            raw = f.read(TASK_OUTPUT_LIMIT)
            setattr(self, offset_attr, f.tell())
        final = self.completed and getattr(self, offset_attr) >= file_size
        return decoder.decode(raw, final=final)

    def parse_cwd_from_tail(self) -> str:
        if not self.completed or self.cwd_parsed or not os.path.exists(self.stdout_path):
            return self.cwd
        self.cwd_parsed = True
        with open(self.stdout_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            file_size = f.tell()
            f.seek(max(0, file_size - CWD_TAIL_BYTES))
            tail_text = f.read().decode("utf-8", errors="replace")
        if self.cwd_marker in tail_text:
            candidate = tail_text.rsplit(self.cwd_marker, 1)[1].strip()
            if os.path.isdir(candidate):
                self.cwd = candidate
        return self.cwd

    def cleanup_files(self):
        self._close_output_files()
        for path in (self.stdout_path, self.stderr_path):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass


def gc_tasks(reserve_slot: bool = False):
    now = time.time()
    with tasks_lock:
        snapshot = list(tasks.items())

    states = []
    for tid, task in snapshot:
        with task.lock:
            task.check_status()
            states.append((tid, task, task.completed, task.finished_time))

    to_cleanup = []
    target_max = max(0, MAX_TRACKED_TASKS - 1) if reserve_slot else MAX_TRACKED_TASKS
    with tasks_lock:
        for tid, task, completed, finished_time in states:
            if (
                tid in tasks
                and completed
                and finished_time is not None
                and now - finished_time > MAX_TASK_AGE_SECONDS
            ):
                to_cleanup.append(tasks.pop(tid))
        if len(tasks) > target_max:
            completed_items = sorted(
                (
                    (tid, finished_time or 0.0)
                    for tid, _task, completed, finished_time in states
                    if tid in tasks and completed
                ),
                key=lambda item: item[1],
            )
            excess = len(tasks) - target_max
            for tid, _finished_time in completed_items[:excess]:
                to_cleanup.append(tasks.pop(tid))

    for task in to_cleanup:
        task.cleanup_files()


def _task_reaper_loop():
    while not _reaper_stop_event.wait(REAPER_INTERVAL_SECONDS):
        try:
            gc_tasks()
        except Exception:
            pass


def start_task_reaper():
    global _reaper_thread
    if _reaper_thread is not None and _reaper_thread.is_alive():
        return
    _reaper_stop_event.clear()
    _reaper_thread = threading.Thread(target=_task_reaper_loop, daemon=True)
    _reaper_thread.start()


def stop_task_reaper():
    _reaper_stop_event.set()


def _read_task_response(task: Task) -> dict:
    with task.lock:
        task.check_status()
        new_stdout = task.read_new(task.stdout_path, "last_read_offset_stdout", task.stdout_decoder)
        new_stderr = task.read_new(task.stderr_path, "last_read_offset_stderr", task.stderr_decoder)
        cwd = task.parse_cwd_from_tail()
        if task.completed and task.cwd_marker in new_stdout:
            new_stdout = new_stdout.rsplit(task.cwd_marker, 1)[0]
        completed = task.completed
        exit_code = task.exit_code
    return {
        "completed": completed,
        "exit_code": exit_code,
        "stdout": new_stdout,
        "stderr": new_stderr,
        "cwd": cwd,
    }


def _start_task(command: str) -> str:
    gc_tasks(reserve_slot=True)
    with tasks_lock:
        if len(tasks) >= MAX_TRACKED_TASKS:
            raise HTTPException(status_code=429, detail="Too many active tasks")
        task_id = str(uuid.uuid4())
        tasks[task_id] = Task(task_id, command, SERVER_ROOT)
    return task_id


async def _poll_task(task_id: str, wait: float = 0.0) -> dict:
    global _active_pollers
    with tasks_lock:
        task = tasks.get(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")

    if wait > 0:
        with _pollers_lock:
            if _active_pollers >= MAX_CONCURRENT_POLLERS:
                raise HTTPException(status_code=429, detail="Too many concurrent poll requests")
            _active_pollers += 1
        try:
            await task.wait_for_activity_async(wait)
        finally:
            with _pollers_lock:
                _active_pollers -= 1

    return await asyncio.to_thread(_read_task_response, task)


@app.post("/exec")
def execute_command(req: CodeExecutionRequest):
    return {"task_id": _start_task(req.command)}


@app.get("/task/{task_id}")
async def get_task_status(task_id: str, wait: float = Query(0.0, ge=0.0, le=MAX_POLL_WAIT_SECONDS)):
    return await _poll_task(task_id, wait)


def ensure_cloudflared_binary():
    binary_name = "cloudflared.exe" if os.name == "nt" else "cloudflared"
    cloudflared_bin = os.path.join(SERVER_ROOT, binary_name)
    if not os.path.exists(cloudflared_bin):
        print("Downloading cloudflared...")
        download_url = (
            "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
            if os.name == "nt"
            else "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
        )
        urllib.request.urlretrieve(download_url, cloudflared_bin)
        if os.name != "nt":
            os.chmod(cloudflared_bin, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
    return cloudflared_bin


def _validate_project_name(project_name: str) -> None:
    if not _PROJECT_NAME_RE.fullmatch(project_name):
        raise HTTPException(status_code=400, detail="Invalid project name")
    if project_name.endswith("."):
        raise HTTPException(status_code=400, detail="Invalid project name")
    lower_name = project_name.lower()
    if lower_name in _RESERVED_PROJECT_NAMES:
        raise HTTPException(status_code=400, detail="Reserved project name")
    if project_name.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
        raise HTTPException(status_code=400, detail="Reserved project name")


def _validate_archive_member(member: zipfile.ZipInfo) -> tuple[list[str], bool]:
    name = member.filename
    if "\x00" in name or "\\" in name or os.path.isabs(name) or re.match(r"^[A-Za-z]:", name):
        raise ValueError(f"Unsafe path in archive: {name}")
    if member.flag_bits & 0x1:
        raise ValueError(f"Encrypted archive entries are not allowed: {name}")

    unix_type = (member.external_attr >> 16) & 0o170000
    if unix_type == 0o120000:
        raise ValueError(f"Symlinks are not allowed: {name}")
    if unix_type not in (0, 0o100000, 0o040000):
        raise ValueError(f"Unsupported file type in archive: {name}")

    is_dir = member.is_dir() or unix_type == 0o040000
    stripped = name.rstrip("/")
    if not stripped or stripped == ".":
        return ([], True)

    parts: list[str] = []
    for part in stripped.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            raise ValueError(f"Unsafe path in archive: {name}")
        if ":" in part or part.endswith((".", " ")):
            raise ValueError(f"Unsafe path in archive: {name}")
        if part.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            raise ValueError(f"Unsafe path in archive: {name}")
        parts.append(part)

    if not parts:
        return ([], True)
    return (parts, is_dir)


def _ensure_no_symlink_components(base_real: str, rel_parts: list[str]) -> str:
    current = base_real
    for part in rel_parts:
        current = os.path.join(current, part)
        if os.path.islink(current):
            raise ValueError("Refusing to traverse symlink in destination")
    resolved = os.path.realpath(current)
    if resolved != base_real and not resolved.startswith(base_real + os.sep):
        raise ValueError("Unsafe destination path")
    return current


def _commit_staging_dir(staging_dir: str, dest_dir: str) -> None:
    dest_parent = os.path.realpath(os.path.dirname(os.path.abspath(dest_dir)))
    if os.path.islink(dest_dir):
        raise ValueError("Destination cannot be a symlink")
    dest_candidate = os.path.realpath(dest_dir)
    if dest_candidate == dest_parent or not dest_candidate.startswith(dest_parent + os.sep):
        raise ValueError("Invalid destination")
    os.makedirs(dest_candidate, mode=0o700, exist_ok=True)
    dest_real = os.path.realpath(dest_candidate)
    if dest_real == dest_parent or not dest_real.startswith(dest_parent + os.sep):
        raise ValueError("Invalid destination")

    for root, dirs, files in os.walk(staging_dir, followlinks=False):
        rel_root = os.path.relpath(root, staging_dir)
        root_parts = [] if rel_root == "." else rel_root.split(os.sep)
        dst_root = _ensure_no_symlink_components(dest_real, root_parts)
        for dirname in dirs:
            dst_sub = _ensure_no_symlink_components(dest_real, [*root_parts, dirname])
            if os.path.exists(dst_sub) and not os.path.isdir(dst_sub):
                raise ValueError("Archive conflicts with existing destination path")
            os.makedirs(dst_sub, mode=0o700, exist_ok=True)
        for filename in files:
            src_file = os.path.join(root, filename)
            dst_file = _ensure_no_symlink_components(dest_real, [*root_parts, filename])
            if os.path.isdir(dst_file):
                raise ValueError("Archive conflicts with existing destination path")
            os.replace(src_file, dst_file)


def _safe_extract(zip_ref, dest_dir):
    infos = zip_ref.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise ValueError("Archive contains too many entries")

    validated_entries: list[tuple[zipfile.ZipInfo, list[str], bool]] = []
    seen_files: set[str] = set()
    seen_dirs: set[str] = set()
    header_total_size = 0

    for member in infos:
        parts, is_dir = _validate_archive_member(member)
        if not parts:
            continue
        norm_key = "/".join(parts)
        if os.name == "nt":
            norm_key = norm_key.lower()
        if is_dir:
            if norm_key in seen_files:
                raise ValueError(f"Archive path collision: {member.filename}")
            seen_dirs.add(norm_key)
        else:
            if member.file_size < 0:
                raise ValueError(f"Unsafe file size in archive: {member.filename}")
            header_total_size += member.file_size
            if header_total_size > MAX_UPLOAD_BYTES:
                raise ValueError("Archive exceeds size limit")
            if norm_key in seen_files or norm_key in seen_dirs:
                raise ValueError(f"Archive path collision: {member.filename}")
            seen_files.add(norm_key)
        # Ensure no parent prefix conflicts with an explicit file entry.
        for idx in range(1, len(parts)):
            parent_key = "/".join(parts[:idx])
            if os.name == "nt":
                parent_key = parent_key.lower()
            if parent_key in seen_files:
                raise ValueError(f"Archive path collision: {member.filename}")
            seen_dirs.add(parent_key)
        validated_entries.append((member, parts, is_dir))

    dest_parent = os.path.realpath(os.path.dirname(os.path.abspath(dest_dir)))
    staging_dir = tempfile.mkdtemp(prefix=".rctl_upload_", dir=dest_parent)
    staging_real = os.path.realpath(staging_dir)
    actual_total_size = 0
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )

    try:
        for member, parts, is_dir in validated_entries:
            if is_dir:
                target_dir = _ensure_no_symlink_components(staging_real, parts)
                if os.path.exists(target_dir) and not os.path.isdir(target_dir):
                    raise ValueError(f"Archive path collision: {member.filename}")
                os.makedirs(target_dir, mode=0o700, exist_ok=True)
                continue

            if len(parts) > 1:
                parent_dir = _ensure_no_symlink_components(staging_real, parts[:-1])
                if os.path.exists(parent_dir) and not os.path.isdir(parent_dir):
                    raise ValueError(f"Archive path collision: {member.filename}")
                os.makedirs(parent_dir, mode=0o700, exist_ok=True)

            target_path = _ensure_no_symlink_components(staging_real, parts)
            if os.path.isdir(target_path):
                raise ValueError(f"Archive path collision: {member.filename}")

            fd = os.open(target_path, open_flags, 0o600)
            with os.fdopen(fd, "wb") as out_file, zip_ref.open(member, "r") as source:
                while True:
                    remaining = MAX_UPLOAD_BYTES - actual_total_size
                    chunk = source.read(min(EXTRACT_CHUNK_BYTES, remaining + 1))
                    if not chunk:
                        break
                    actual_total_size += len(chunk)
                    if actual_total_size > MAX_UPLOAD_BYTES:
                        raise ValueError("Archive exceeds size limit")
                    out_file.write(chunk)

        with _upload_commit_lock:
            _commit_staging_dir(staging_real, dest_dir)
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def _extract_upload_stream(stream, dest_dir: str) -> None:
    """Validate upload size and extract a ZIP stream directly without an extra disk copy."""
    try:
        stream.seek(0, os.SEEK_END)
        size = stream.tell()
        if size > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Upload too large")
        stream.seek(0)
        zip_stream = stream if hasattr(stream, "seekable") else getattr(stream, "_file", stream)
    except (AttributeError, OSError, io.UnsupportedOperation):
        buf = io.BytesIO()
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="Upload too large")
            buf.write(chunk)
        buf.seek(0)
        zip_stream = buf

    with zipfile.ZipFile(zip_stream, "r") as zip_ref:
        _safe_extract(zip_ref, dest_dir)


@app.post("/upload/{project_name}")
async def upload_file(project_name: str, file: UploadFile = File(...)):
    _validate_project_name(project_name)

    server_root_real = os.path.realpath(SERVER_ROOT)
    candidate_dir = os.path.join(server_root_real, project_name)
    if os.path.islink(candidate_dir):
        raise HTTPException(status_code=400, detail="Invalid destination")
    dest_dir = os.path.realpath(candidate_dir)
    if dest_dir == server_root_real or not dest_dir.startswith(server_root_real + os.sep):
        raise HTTPException(status_code=400, detail="Invalid destination")

    try:
        await asyncio.to_thread(_extract_upload_stream, file.file, dest_dir)
        _append_server_log(f"INFO rctl.upload: extracted project '{project_name}'")
        return {"status": "success", "message": f"Extracted project '{project_name}'"}
    except (zipfile.BadZipFile, zipfile.LargeZipFile):
        raise HTTPException(status_code=400, detail="Invalid ZIP archive")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except (RuntimeError, NotImplementedError):
        raise HTTPException(status_code=400, detail="Unsupported or encrypted ZIP archive")
    finally:
        await file.close()


def _resolve_server_file_path(rel_path: str, *, for_write: bool) -> tuple[str, list[str]]:
    if (
        not isinstance(rel_path, str)
        or not rel_path
        or len(rel_path) > MAX_FILE_PATH_LENGTH
        or "\x00" in rel_path
        or "\\" in rel_path
        or os.path.isabs(rel_path)
        or re.match(r"^[A-Za-z]:", rel_path)
    ):
        raise ValueError("Invalid file path")
    if rel_path.endswith("/"):
        raise ValueError("Path must refer to a file, not a directory")

    raw_parts = rel_path.split("/")
    parts: list[str] = []
    for part in raw_parts:
        if not part or part in {".", ".."}:
            raise ValueError("Invalid file path")
        if ":" in part or part.endswith((".", " ")):
            raise ValueError("Invalid file path")
        if part.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            raise ValueError("Reserved filename is not allowed")
        parts.append(part)

    first_lower = parts[0].lower()
    base_lower = parts[-1].lower()
    if (
        first_lower == "tasks"
        or base_lower in _PROTECTED_FILE_NAMES
        or base_lower.startswith(".env.")
    ):
        raise ValueError("Access to protected server file is denied")

    server_root_real = os.path.realpath(SERVER_ROOT)
    target = _ensure_no_symlink_components(server_root_real, parts)
    if target == server_root_real or not target.startswith(server_root_real + os.sep):
        raise ValueError("Invalid file path")

    if for_write:
        target_real = os.path.realpath(target)
        if (
            target_real == _RUNNING_PACKAGE_DIR
            or target_real.startswith(_RUNNING_PACKAGE_DIR + os.sep)
        ):
            raise ValueError("Refusing to overwrite running rctl package files")
    return (target, parts)


def _write_server_file_stream(rel_path: str, stream) -> tuple[str, int]:
    target, parts = _resolve_server_file_path(rel_path, for_write=True)
    server_root_real = os.path.realpath(SERVER_ROOT)
    parent_dir = (
        _ensure_no_symlink_components(server_root_real, parts[:-1])
        if len(parts) > 1
        else server_root_real
    )
    if os.path.exists(parent_dir) and not os.path.isdir(parent_dir):
        raise ValueError("Parent path is not a directory")
    os.makedirs(parent_dir, mode=0o700, exist_ok=True)
    if os.path.isdir(target):
        raise ValueError("Destination path is a directory")

    tmp_fd, tmp_path = tempfile.mkstemp(prefix=".rctl_file_", dir=parent_dir)
    total = 0
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(tmp_fd, 0o600)
        with os.fdopen(tmp_fd, "wb") as out_file:
            while chunk := stream.read(EXTRACT_CHUNK_BYTES):
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise ValueError("File exceeds upload size limit")
                out_file.write(chunk)
        # Re-check symlinks immediately before atomic replace.
        _ensure_no_symlink_components(server_root_real, parts)
        if os.path.isdir(target):
            raise ValueError("Destination path is a directory")
        os.replace(tmp_path, target)
        _append_server_log(f"INFO rctl.files: uploaded '{'/'.join(parts)}' ({total} bytes)")
        return ("/".join(parts), total)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def _write_server_file_bytes(rel_path: str, data: bytes) -> tuple[str, int]:
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("File exceeds upload size limit")
    return _write_server_file_stream(rel_path, io.BytesIO(data))


def _open_server_file_for_read(rel_path: str):
    target, parts = _resolve_server_file_path(rel_path, for_write=False)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(target, flags)
    except FileNotFoundError:
        raise FileNotFoundError("File not found")
    except OSError as exc:
        raise ValueError("Cannot open requested file") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Requested path is not a regular file")
        if st.st_size > MAX_UPLOAD_BYTES:
            raise ValueError("File exceeds download size limit")
        return os.fdopen(fd, "rb"), "/".join(parts), st.st_size
    except Exception:
        os.close(fd)
        raise


def _read_server_file_bytes(rel_path: str, max_bytes: int) -> tuple[str, bytes]:
    handle, normalized_path, file_size = _open_server_file_for_read(rel_path)
    with handle:
        if file_size > max_bytes:
            raise ValueError(f"File exceeds {max_bytes} byte limit; use rctl_cli download instead")
        data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"File exceeds {max_bytes} byte limit; use rctl_cli download instead")
    _append_server_log(f"INFO rctl.files: read '{normalized_path}' ({len(data)} bytes)")
    return (normalized_path, data)


def _get_logs(source: str = "server", lines: int = 100) -> dict:
    src = (source or "server").strip().lower()
    if src not in {"server", "tunnel"}:
        raise ValueError("source must be 'server' or 'tunnel'")
    count = max(1, min(int(lines), MAX_LOG_LINES))

    if src == "server":
        with _log_lock:
            entries = list(_log_buffer)[-count:]
        return {"source": "server", "lines": entries, "text": "\n".join(entries)}

    tunnel_log = os.path.join(SERVER_ROOT, "tunnel.log")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(tunnel_log, flags)
    except FileNotFoundError:
        return {"source": "tunnel", "lines": [], "text": ""}
    except OSError as exc:
        raise ValueError("Cannot open tunnel log") from exc
    with os.fdopen(fd, "rb") as f:
        f.seek(0, os.SEEK_END)
        file_size = f.tell()
        f.seek(max(0, file_size - MAX_LOG_TAIL_BYTES))
        raw = f.read().decode("utf-8", errors="replace")
    safe_lines = [_redact_secrets(line) for line in raw.splitlines()[-count:]]
    return {"source": "tunnel", "lines": safe_lines, "text": "\n".join(safe_lines)}


@app.get("/logs")
def get_logs_endpoint(
    source: str = Query("server"),
    lines: int = Query(100, ge=1, le=MAX_LOG_LINES),
):
    try:
        return _get_logs(source=source, lines=lines)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/files/upload")
async def upload_single_file(
    path: str = Query(..., min_length=1, max_length=MAX_FILE_PATH_LENGTH),
    file: UploadFile = File(...),
):
    try:
        normalized_path, size = await asyncio.to_thread(_write_server_file_stream, path, file.file)
        return {"status": "success", "path": normalized_path, "size": size}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        await file.close()


@app.get("/files/download")
def download_single_file(
    path: str = Query(..., min_length=1, max_length=MAX_FILE_PATH_LENGTH),
):
    try:
        handle, normalized_path, file_size = _open_server_file_for_read(path)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="File not found")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    filename = normalized_path.rsplit("/", 1)[-1]
    _append_server_log(f"INFO rctl.files: downloading '{normalized_path}' ({file_size} bytes)")

    def _stream():
        with handle:
            while chunk := handle.read(EXTRACT_CHUNK_BYTES):
                yield chunk

    return StreamingResponse(
        _stream(),
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(file_size),
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}",
            "X-Content-Type-Options": "nosniff",
        },
    )


_tunnel_proc = None
_tunnel_lock = threading.Lock()


def stop_cloudflare_tunnel():
    global _tunnel_proc
    with _tunnel_lock:
        proc = _tunnel_proc
        _tunnel_proc = None
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


atexit.register(stop_cloudflare_tunnel)


def start_cloudflare_tunnel():
    global _tunnel_proc
    stop_cloudflare_tunnel()
    cloudflared_bin = ensure_cloudflared_binary()
    tunnel_env = _scrubbed_env()

    if CF_TUNNEL_TOKEN:
        tunnel_cmd = [cloudflared_bin, "tunnel", "run"]
        tunnel_env["TUNNEL_TOKEN"] = CF_TUNNEL_TOKEN
    else:
        tunnel_cmd = [cloudflared_bin, "tunnel", "--url", "http://127.0.0.1:8000"]

    tunnel_log = os.path.join(SERVER_ROOT, "tunnel.log")
    if os.path.islink(tunnel_log):
        raise RuntimeError("Refusing to write tunnel log to a symlink")
    log_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    log_fd = os.open(tunnel_log, log_flags, 0o600)
    if hasattr(os, "fchmod"):
        os.fchmod(log_fd, 0o600)
    with os.fdopen(log_fd, "w", encoding="utf-8") as log_file:
        proc = subprocess.Popen(
            tunnel_cmd,
            stdout=log_file,
            stderr=log_file,
            env=tunnel_env,
        )
    with _tunnel_lock:
        _tunnel_proc = proc

    if not CF_TUNNEL_TOKEN:
        deadline = time.monotonic() + 15.0
        pattern = re.compile(r"https://[a-zA-Z0-9-]+\.trycloudflare\.com")
        while time.monotonic() < deadline:
            try:
                with open(tunnel_log, "r", encoding="utf-8", errors="replace") as log_file:
                    for line in log_file:
                        match = pattern.search(line)
                        if match:
                            print(f"\nSERVER IS LIVE! Copy this URL for your local client:\n{match.group(0)}\n")
                            return proc
            except OSError:
                pass
            if proc.poll() is not None:
                return proc
            time.sleep(0.1)
    return proc


def setup_mcp_server():
    """Conditionally mount the Google OAuth-protected MCP server at /mcp."""
    global _mcp_enabled, _mcp_oauth_paths
    from rctl.rctl_mcp import build_mcp_app

    result = build_mcp_app(
        load_mcp_config(),
        start_task_fn=_start_task,
        get_task_fn=_poll_task,
        get_logs_fn=_get_logs,
        upload_file_fn=_write_server_file_bytes,
        download_file_fn=_read_server_file_bytes,
    )
    if result is None:
        _mcp_enabled = False
        _mcp_oauth_paths = frozenset()
        _append_server_log("INFO rctl.mcp: MCP server skipped")
        return None

    mcp_app, oauth_paths = result
    _mcp_oauth_paths = frozenset(oauth_paths)
    _mcp_enabled = True

    previous_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def _combined_lifespan(target_app):
        async with previous_lifespan(target_app):
            async with mcp_app.router.lifespan_context(mcp_app):
                yield

    app.router.lifespan_context = _combined_lifespan
    app.mount("/", mcp_app)
    _append_server_log("INFO rctl.mcp: MCP server enabled at /mcp with Google OAuth 2.1")
    print("MCP server enabled at /mcp with Google OAuth 2.1.")
    return mcp_app


setup_mcp_server()


def run_api_server():
    start_task_reaper()
    try:
        uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")
    finally:
        stop_task_reaper()


if __name__ == "__main__":
    start_cloudflare_tunnel()
    try:
        run_api_server()
    finally:
        stop_cloudflare_tunnel()
