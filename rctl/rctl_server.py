#!/usr/bin/env python3
import asyncio
import codecs
import hmac
import io
import os
import re
import stat
import subprocess
import sys
import threading
import time
import uuid
import zipfile
import urllib.request

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import nest_asyncio
import uvicorn

from rctl.config import load_server_config

config = load_server_config()
AUTH_TOKEN = config.get("AUTH_TOKEN", "")
if not AUTH_TOKEN:
    raise RuntimeError("AUTH_TOKEN is required. Refusing to start in unauthenticated mode.")
if len(AUTH_TOKEN) < 32:
    raise RuntimeError("AUTH_TOKEN must contain at least 32 characters.")

CF_TUNNEL_TOKEN = config.get("CF_TUNNEL_TOKEN", "")
RUNNING_IN_COLAB = "google.colab" in sys.modules
RUNNING_IN_KAGGLE = bool(os.environ.get("KAGGLE_KERNEL_RUN_TYPE"))

nest_asyncio.apply()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(GZipMiddleware, minimum_size=1024)


@app.middleware("http")
async def enforce_auth_token(request, call_next):
    supplied = request.headers.get("x-auth-token", "")
    if not supplied or not hmac.compare_digest(supplied, AUTH_TOKEN):
        return JSONResponse(status_code=401, content={"error": "Unauthorized"})
    return await call_next(request)


if RUNNING_IN_COLAB:
    SERVER_ROOT = "/content"
elif RUNNING_IN_KAGGLE:
    SERVER_ROOT = "/kaggle/working"
else:
    SERVER_ROOT = os.getcwd()
os.makedirs(SERVER_ROOT, exist_ok=True)

TASK_TIMEOUT_SECONDS = 300
MAX_TASK_AGE_SECONDS = 3600
MAX_TRACKED_TASKS = 100
MAX_UPLOAD_BYTES = 100 * 1024 * 1024
TASK_OUTPUT_LIMIT = 10 * 1024 * 1024
CWD_TAIL_BYTES = 8192
MAX_POLL_WAIT_SECONDS = 30.0
POLL_STEP_SECONDS = 0.05
CWD_MARKER = "__RCTL_CWD_MARKER__"
tasks = {}
tasks_lock = threading.Lock()
task_dir = os.path.join(SERVER_ROOT, "tasks")
os.makedirs(task_dir, mode=0o700, exist_ok=True)


class CodeExecutionRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=4096)


class Task:
    def __init__(self, task_id, command, cwd):
        self.task_id = task_id
        self.command = command
        self.cwd = cwd
        self.lock = threading.Lock()
        self.stdout_path = os.path.join(task_dir, f"{task_id}.stdout")
        self.stderr_path = os.path.join(task_dir, f"{task_id}.stderr")
        self.stdout_file = open(self.stdout_path, "wb+")
        self.stderr_file = open(self.stderr_path, "wb+")

        full_command = f"{command}\nprintf '\\n{CWD_MARKER}%s\\n' \"$PWD\""
        self.proc = subprocess.Popen(
            full_command,
            shell=True,
            executable="/bin/bash" if os.name != "nt" else None,
            stdout=self.stdout_file,
            stderr=self.stderr_file,
            cwd=cwd,
        )
        self.start_time = time.time()
        self.finished_time = None
        self.last_read_offset_stdout = 0
        self.last_read_offset_stderr = 0
        self.stdout_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.stderr_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.completed = False
        self.cwd_parsed = False
        self.exit_code = None

    def _close_output_files(self):
        for handle in (self.stdout_file, self.stderr_file):
            try:
                if not handle.closed:
                    handle.close()
            except OSError:
                pass

    def check_status(self):
        if self.completed:
            return
        self.exit_code = self.proc.poll()
        if self.exit_code is not None:
            self.completed = True
            self.finished_time = time.time()
            self._close_output_files()
        elif time.time() - self.start_time > TASK_TIMEOUT_SECONDS:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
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
        if CWD_MARKER in tail_text:
            candidate = tail_text.rsplit(CWD_MARKER, 1)[1].strip()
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


def gc_tasks():
    now = time.time()
    to_cleanup = []
    with tasks_lock:
        stale = [tid for tid, task in tasks.items() if task.completed and task.finished_time and now - task.finished_time > MAX_TASK_AGE_SECONDS]
        for tid in stale:
            to_cleanup.append(tasks.pop(tid))
        if len(tasks) > MAX_TRACKED_TASKS:
            completed = sorted((tid for tid, task in tasks.items() if task.completed), key=lambda tid: tasks[tid].finished_time or 0)
            for tid in completed[:len(tasks) - MAX_TRACKED_TASKS]:
                to_cleanup.append(tasks.pop(tid))
    for task in to_cleanup:
        task.cleanup_files()


@app.post("/exec")
def execute_command(req: CodeExecutionRequest):
    gc_tasks()
    with tasks_lock:
        if len(tasks) >= MAX_TRACKED_TASKS:
            raise HTTPException(status_code=429, detail="Too many active tasks")
        task_id = str(uuid.uuid4())
        tasks[task_id] = Task(task_id, req.command, SERVER_ROOT)
    return {"task_id": task_id}


@app.get("/task/{task_id}")
def get_task_status(task_id: str, wait: float = Query(0.0, ge=0.0, le=MAX_POLL_WAIT_SECONDS)):
    with tasks_lock:
        task = tasks.get(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")

    if wait > 0:
        task.wait_for_activity(wait)

    with task.lock:
        task.check_status()
        new_stdout = task.read_new(task.stdout_path, "last_read_offset_stdout", task.stdout_decoder)
        new_stderr = task.read_new(task.stderr_path, "last_read_offset_stderr", task.stderr_decoder)
        cwd = task.parse_cwd_from_tail()
        if task.completed and CWD_MARKER in new_stdout:
            new_stdout = new_stdout.rsplit(CWD_MARKER, 1)[0]
        completed = task.completed
        exit_code = task.exit_code

    return {"completed": completed, "exit_code": exit_code, "stdout": new_stdout, "stderr": new_stderr, "cwd": cwd}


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


def _safe_extract(zip_ref, dest_dir):
    dest_real = os.path.realpath(dest_dir)
    total_size = 0
    for member in zip_ref.infolist():
        name = member.filename
        if "\\x00" in name or os.path.isabs(name) or re.match(r"^[A-Za-z]:", name):
            raise ValueError(f"Unsafe path in archive: {name}")
        target = os.path.realpath(os.path.join(dest_real, name))
        if target != dest_real and not target.startswith(dest_real + os.sep):
            raise ValueError(f"Unsafe path in archive: {name}")
        if member.is_dir():
            continue
        if member.external_attr >> 16 & 0o170000 == 0o120000:
            raise ValueError(f"Symlinks are not allowed: {name}")
        total_size += member.file_size
        if total_size > MAX_UPLOAD_BYTES:
            raise ValueError("Archive exceeds size limit")
    zip_ref.extractall(dest_real)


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
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", project_name):
        raise HTTPException(status_code=400, detail="Invalid project name")

    dest_dir = os.path.realpath(os.path.join(SERVER_ROOT, project_name))
    if dest_dir == SERVER_ROOT or not dest_dir.startswith(SERVER_ROOT + os.sep):
        raise HTTPException(status_code=400, detail="Invalid destination")
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)

    try:
        await asyncio.to_thread(_extract_upload_stream, file.file, dest_dir)
        return {"status": "success", "message": f"Extracted to {dest_dir}"}
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid ZIP archive")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        await file.close()


def start_cloudflare_tunnel():
    cloudflared_bin = ensure_cloudflared_binary()
    if CF_TUNNEL_TOKEN:
        tunnel_cmd = [cloudflared_bin, "tunnel", "run", "--token", CF_TUNNEL_TOKEN]
    else:
        tunnel_cmd = [cloudflared_bin, "tunnel", "--url", "http://localhost:8000"]

    tunnel_log = os.path.join(SERVER_ROOT, "tunnel.log")
    with open(tunnel_log, "w") as log_file:
        subprocess.Popen(tunnel_cmd, stdout=log_file, stderr=log_file)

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
                            return
            except OSError:
                pass
            time.sleep(0.1)


def run_api_server():
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")


if __name__ == "__main__":
    start_cloudflare_tunnel()
    run_api_server()
