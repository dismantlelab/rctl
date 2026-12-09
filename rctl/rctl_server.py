#!/usr/bin/env python3
import hmac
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

from fastapi import FastAPI, File, HTTPException, UploadFile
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
        self.stdout_path = os.path.join(task_dir, f"{task_id}.stdout")
        self.stderr_path = os.path.join(task_dir, f"{task_id}.stderr")
        self.stdout_file = open(self.stdout_path, "w+", encoding="utf-8", errors="replace")
        self.stderr_file = open(self.stderr_path, "w+", encoding="utf-8", errors="replace")

        marker = "__RCTL_CWD_MARKER__"
        full_command = f"{command}\nprintf '\\n{marker}%s\\n' \"$PWD\""
        self.proc = subprocess.Popen(
            full_command,
            shell=True,
            executable="/bin/bash" if os.name != "nt" else None,
            stdout=self.stdout_file,
            stderr=self.stderr_file,
            cwd=cwd,
            text=True,
        )
        self.start_time = time.time()
        self.finished_time = None
        self.last_read_offset_stdout = 0
        self.last_read_offset_stderr = 0
        self.completed = False
        self.exit_code = None

    def check_status(self):
        if self.completed:
            return
        self.exit_code = self.proc.poll()
        if self.exit_code is not None:
            self.completed = True
            self.finished_time = time.time()
            self.stdout_file.close()
            self.stderr_file.close()
        elif time.time() - self.start_time > TASK_TIMEOUT_SECONDS:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.exit_code = -9
            self.completed = True
            self.finished_time = time.time()
            self.stdout_file.close()
            self.stderr_file.close()

    def cleanup_files(self):
        for path in (self.stdout_path, self.stderr_path):
            try:
                os.remove(path)
            except FileNotFoundError:
                pass


def gc_tasks():
    now = time.time()
    with tasks_lock:
        stale = [tid for tid, task in tasks.items() if task.completed and task.finished_time and now - task.finished_time > MAX_TASK_AGE_SECONDS]
        for tid in stale:
            tasks[tid].cleanup_files()
            del tasks[tid]
        if len(tasks) > MAX_TRACKED_TASKS:
            completed = sorted((tid for tid, task in tasks.items() if task.completed), key=lambda tid: tasks[tid].finished_time or 0)
            for tid in completed[:len(tasks) - MAX_TRACKED_TASKS]:
                tasks[tid].cleanup_files()
                del tasks[tid]


@app.post("/exec")
async def execute_command(req: CodeExecutionRequest):
    gc_tasks()
    with tasks_lock:
        if len(tasks) >= MAX_TRACKED_TASKS:
            raise HTTPException(status_code=429, detail="Too many active tasks")
        task_id = str(uuid.uuid4())
        tasks[task_id] = Task(task_id, req.command, SERVER_ROOT)
    return {"task_id": task_id}


@app.get("/task/{task_id}")
async def get_task_status(task_id: str):
    with tasks_lock:
        task = tasks.get(task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found")

    task.check_status()

    def read_new(path, offset_attr):
        with open(path, "r", encoding="utf-8", errors="replace") if os.path.exists(path) else open(os.devnull, "r") as f:
            f.seek(getattr(task, offset_attr))
            value = f.read(TASK_OUTPUT_LIMIT)
            setattr(task, offset_attr, f.tell())
            return value

    new_stdout = read_new(task.stdout_path, "last_read_offset_stdout")
    new_stderr = read_new(task.stderr_path, "last_read_offset_stderr")
    cwd = task.cwd
    marker = "__RCTL_CWD_MARKER__"
    if task.completed and os.path.exists(task.stdout_path):
        with open(task.stdout_path, "r", encoding="utf-8", errors="replace") as f:
            full_stdout = f.read()
        if marker in full_stdout:
            candidate = full_stdout.rsplit(marker, 1)[1].strip()
            if os.path.isdir(candidate):
                task.cwd = candidate
                cwd = candidate
            if marker in new_stdout:
                new_stdout = new_stdout.split(marker, 1)[0]

    return {"completed": task.completed, "exit_code": task.exit_code, "stdout": new_stdout, "stderr": new_stderr, "cwd": cwd}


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


@app.post("/upload/{project_name}")
async def upload_file(project_name: str, file: UploadFile = File(...)):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", project_name):
        raise HTTPException(status_code=400, detail="Invalid project name")

    dest_dir = os.path.realpath(os.path.join(SERVER_ROOT, project_name))
    if dest_dir == SERVER_ROOT or not dest_dir.startswith(SERVER_ROOT + os.sep):
        raise HTTPException(status_code=400, detail="Invalid destination")
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    zip_path = os.path.join(dest_dir, "repo.zip")

    try:
        size = 0
        with open(zip_path, "xb") as output:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Upload too large")
                output.write(chunk)

        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            _safe_extract(zip_ref, dest_dir)
        os.remove(zip_path)
        return {"status": "success", "message": f"Extracted to {dest_dir}"}
    except zipfile.BadZipFile:
        if os.path.exists(zip_path):
            os.remove(zip_path)
        raise HTTPException(status_code=400, detail="Invalid ZIP archive")
    except ValueError as exc:
        if os.path.exists(zip_path):
            os.remove(zip_path)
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
        time.sleep(5)
        try:
            with open(tunnel_log, "r", encoding="utf-8", errors="replace") as log_file:
                for line in log_file:
                    match = re.search(r"https://[a-zA-Z0-9-]+\\.trycloudflare\\.com", line)
                    if match:
                        print(f"\\nSERVER IS LIVE! Copy this URL for your local client:\\n{match.group(0)}\\n")
                        break
        except OSError:
            pass


def run_api_server():
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")


if __name__ == "__main__":
    start_cloudflare_tunnel()
    run_api_server()
