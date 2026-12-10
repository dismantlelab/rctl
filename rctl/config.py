from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Dict, Optional


def _parse_env_file(path: Path) -> Dict[str, str]:
    values: Dict[str, str] = {}
    if not path.exists():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.split("#", 1)[0].strip().strip('"').strip("'")
        if key:
            values[key] = value
    return values


def _find_env_file(start_dir: Optional[str | os.PathLike[str]] = None) -> Optional[Path]:
    current = Path(start_dir or os.getcwd()).expanduser().resolve()
    while True:
        env_file = current / ".env"
        if env_file.is_file():
            return env_file
        if current.parent == current:
            break
        current = current.parent
    return None


def get_runtime_env() -> str:
    if "google.colab" in sys.modules:
        return "colab"
    if os.environ.get("KAGGLE_KERNEL_RUN_TYPE"):
        return "kaggle"
    return "local"


def _get_raw_value(key: str) -> str:
    return os.environ.get(key, "") or (
        _parse_env_file(env_file).get(key, "")
        if (env_file := _find_env_file()) is not None
        else ""
    )


def _load_kaggle_dataset_secrets(filename: str = "rctl-secrets.json") -> Dict[str, str]:
    kaggle_input = Path("/kaggle/input")
    if not kaggle_input.is_dir():
        return {}

    # Check common Kaggle mount patterns first (e.g., /kaggle/input/datasets/<user>/<slug>/<file>
    # or /kaggle/input/<slug>/<file>), then fall back to a full recursive walk.
    candidates = [
        *kaggle_input.glob(f"datasets/*/*/{filename}"),
        *kaggle_input.glob(f"*/{filename}"),
    ]

    seen: set[Path] = set()
    for candidate in candidates:
        seen.add(candidate)
        if candidate.is_file():
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return {str(k): str(v) for k, v in data.items() if v is not None}
            except (OSError, json.JSONDecodeError):
                continue

    max_depth = 4
    base_depth = len(kaggle_input.parts)
    for root, dirs, files in os.walk(kaggle_input, followlinks=True):
        if len(Path(root).parts) - base_depth >= max_depth:
            dirs[:] = []
        if filename in files:
            candidate = Path(root) / filename
            if candidate in seen:
                continue
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return {str(k): str(v) for k, v in data.items() if v is not None}
            except (OSError, json.JSONDecodeError):
                continue

    return {}

def load_auth_registry() -> Dict[str, str]:
    raw = _get_raw_value("AUTH_TOKENS")
    if raw:
        try:
            registry = json.loads(raw)
            if isinstance(registry, dict):
                valid = {
                    str(token): str(project)
                    for token, project in registry.items()
                    if isinstance(token, str) and token and isinstance(project, str) and project
                }
                if valid:
                    return valid
        except json.JSONDecodeError:
            pass

    token = _get_raw_value("AUTH_TOKEN")
    project = _get_raw_value("PROJECT_NAME")
    if token:
        return {token: project or token}
    return {}


def load_server_config() -> Dict[str, str]:
    runtime_env = get_runtime_env()
    if runtime_env == "kaggle":
        print("Running in Kaggle environment.")
        auth_token = ""
        cf_tunnel_token = ""

        try:
            from kaggle_secrets import UserSecretsClient  # type: ignore

            secrets_client = UserSecretsClient()
            auth_token = secrets_client.get_secret("AUTH_TOKEN") or ""
            cf_tunnel_token = secrets_client.get_secret("CF_TUNNEL_TOKEN") or ""
        except Exception:
            pass

        if not auth_token or not cf_tunnel_token:
            dataset_secrets = _load_kaggle_dataset_secrets("rctl-secrets.json")
            auth_token = auth_token or dataset_secrets.get("AUTH_TOKEN", "")
            cf_tunnel_token = cf_tunnel_token or dataset_secrets.get("CF_TUNNEL_TOKEN", "")

        return {
            "AUTH_TOKEN": auth_token,
            "CF_TUNNEL_TOKEN": cf_tunnel_token,
        }

    if runtime_env == "colab":
        print("Running in Colab environment.")
        from google.colab import userdata  # type: ignore

        return {
            "AUTH_TOKEN": userdata.get("AUTH_TOKEN") or "",
            "CF_TUNNEL_TOKEN": userdata.get("CF_TUNNEL_TOKEN") or "",
        }

    print("Running in local environment.")
    env_file = _find_env_file()
    parsed = _parse_env_file(env_file) if env_file else {}
    return {
        "AUTH_TOKEN": os.environ.get("AUTH_TOKEN") or parsed.get("AUTH_TOKEN", ""),
        "CF_TUNNEL_TOKEN": os.environ.get("CF_TUNNEL_TOKEN")
        or parsed.get("CF_TUNNEL_TOKEN", ""),
    }


def load_config(start_dir: Optional[str | os.PathLike[str]] = None) -> Dict[str, str]:
    env_file = _find_env_file(start_dir)
    file_values = _parse_env_file(env_file) if env_file else {}
    return {
        "SERVER_URL": os.environ.get("PUBLIC_URL") or file_values.get("PUBLIC_URL", ""),
        "AUTH_TOKEN": os.environ.get("AUTH_TOKEN") or file_values.get("AUTH_TOKEN", ""),
        "PROJECT_NAME": os.environ.get("PROJECT_NAME") or file_values.get("PROJECT_NAME", ""),
    }
