from __future__ import annotations

import json
import os
import re
import stat
import sys
import tempfile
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
        key, raw_value = line.split("=", 1)
        key = key.strip()
        raw_value = raw_value.strip()
        if len(raw_value) >= 2 and raw_value[0] in {'"', "'"}:
            quote = raw_value[0]
            end_idx = raw_value.find(quote, 1)
            if end_idx != -1:
                value = raw_value[1:end_idx]
            else:
                value = raw_value
        else:
            value = raw_value.split("#", 1)[0].strip()
        if key:
            values[key] = value
    return values


def _is_trusted_env_file(path: Path) -> bool:
    try:
        if path.is_symlink():
            return False
        st = os.lstat(path)
    except OSError:
        return False

    if not stat.S_ISREG(st.st_mode):
        return False

    if os.name != "nt":
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return False
        if st.st_mode & 0o022:
            return False
        if st.st_mode & 0o044:
            print(
                f"Warning: {path} is readable by other users; run 'chmod 600' on it.",
                file=sys.stderr,
            )
    return True


def _get_xdg_config_file() -> Optional[Path]:
    if sys.platform == "win32":
        return None
    xdg_home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if xdg_home and os.path.isabs(xdg_home):
        base = Path(xdg_home)
    else:
        try:
            base = Path.home() / ".config"
        except RuntimeError:
            return None
    candidate = base / "rctl" / "config.env"
    if (candidate.is_file() or candidate.is_symlink()) and _is_trusted_env_file(candidate):
        return candidate
    return None


def _is_unsafe_search_dir(directory: Path, temp_root: Path) -> bool:
    if directory.parent == directory or directory == temp_root:
        return True
    if os.name != "nt":
        try:
            st = os.stat(directory)
        except OSError:
            return True
        if st.st_mode & 0o002:
            return True
    return False


def _find_env_file(start_dir: Optional[str | os.PathLike[str]] = None) -> Optional[Path]:
    current = Path(start_dir or os.getcwd()).expanduser().resolve()
    try:
        home_dir = Path.home().resolve()
    except RuntimeError:
        home_dir = None
    temp_root = Path(tempfile.gettempdir()).resolve()

    while True:
        if _is_unsafe_search_dir(current, temp_root):
            break
        env_file = current / ".env"
        if env_file.is_file() or env_file.is_symlink():
            if _is_trusted_env_file(env_file):
                return env_file
            return None
        if (current / ".git").exists() or (home_dir is not None and current == home_dir):
            break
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


_KAGGLE_SECRETS_MAX_BYTES = 64 * 1024
_KAGGLE_SLUG_PART_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


def _read_kaggle_secrets_file(candidate: Path, base_real: str) -> Optional[Dict[str, str]]:
    if candidate.is_symlink():
        return None
    try:
        candidate_real = os.path.realpath(candidate)
    except OSError:
        return None
    if not candidate_real.startswith(base_real + os.sep):
        return None
    try:
        st = os.lstat(candidate_real)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _KAGGLE_SECRETS_MAX_BYTES:
            return None
        data = json.loads(Path(candidate_real).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    return {
        k: v
        for k, v in data.items()
        if isinstance(k, str) and isinstance(v, str)
    }


def _resolve_pinned_kaggle_dataset(kaggle_input: Path, dataset_spec: str) -> list[Path]:
    parts = [p for p in dataset_spec.strip().strip("/").split("/") if p]
    if len(parts) not in {1, 2} or not all(_KAGGLE_SLUG_PART_RE.fullmatch(p) for p in parts):
        print(
            "Warning: ignoring invalid RCTL_KAGGLE_SECRETS_DATASET value.",
            file=sys.stderr,
        )
        return []
    if len(parts) == 2:
        return [kaggle_input / "datasets" / parts[0] / parts[1]]
    return [kaggle_input / parts[0]]


def _load_kaggle_dataset_secrets(filename: str = "rctl-secrets.json") -> Dict[str, str]:
    if not filename or os.path.basename(filename) != filename or filename in {".", ".."}:
        return {}

    kaggle_input = Path("/kaggle/input")
    if not kaggle_input.is_dir():
        return {}

    base_real = os.path.realpath(kaggle_input)
    pinned_dataset = os.environ.get("RCTL_KAGGLE_SECRETS_DATASET", "").strip()
    if pinned_dataset:
        roots = _resolve_pinned_kaggle_dataset(kaggle_input, pinned_dataset)
        for root in roots:
            candidate = root / filename
            parsed = _read_kaggle_secrets_file(candidate, base_real)
            if parsed is not None:
                return parsed
        return {}

    # Check common Kaggle mount patterns first (e.g., /kaggle/input/datasets/<user>/<slug>/<file>
    # or /kaggle/input/<slug>/<file>), then fall back to a bounded recursive walk without
    # following symlinks. Refuse ambiguity if multiple distinct files match.
    candidates = sorted(
        {
            *kaggle_input.glob(f"datasets/*/*/{filename}"),
            *kaggle_input.glob(f"*/{filename}"),
        },
        key=str,
    )

    seen_real: set[str] = set()
    matches: list[Dict[str, str]] = []

    for candidate in candidates:
        if candidate.is_symlink():
            continue
        candidate_real = os.path.realpath(candidate)
        if candidate_real in seen_real:
            continue
        seen_real.add(candidate_real)
        parsed = _read_kaggle_secrets_file(candidate, base_real)
        if parsed is not None:
            matches.append(parsed)

    max_depth = 4
    base_depth = len(kaggle_input.parts)
    for root, dirs, files in os.walk(kaggle_input, followlinks=False):
        dirs.sort()
        if len(Path(root).parts) - base_depth >= max_depth:
            dirs[:] = []
        if filename in files:
            candidate = Path(root) / filename
            if candidate.is_symlink():
                continue
            candidate_real = os.path.realpath(candidate)
            if candidate_real in seen_real:
                continue
            seen_real.add(candidate_real)
            parsed = _read_kaggle_secrets_file(candidate, base_real)
            if parsed is not None:
                matches.append(parsed)

    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        print(
            "Warning: multiple rctl-secrets.json files found under /kaggle/input; "
            "set RCTL_KAGGLE_SECRETS_DATASET or use Kaggle Secrets instead.",
            file=sys.stderr,
        )
    return {}

def load_auth_registry() -> Dict[str, str]:
    raw = _get_raw_value("AUTH_TOKENS")
    if raw:
        try:
            registry = json.loads(raw)
            if isinstance(registry, dict):
                valid = {
                    token: project
                    for token, project in registry.items()
                    if (
                        isinstance(token, str)
                        and len(token) >= 32
                        and isinstance(project, str)
                        and project
                    )
                }
                if valid:
                    return valid
        except json.JSONDecodeError:
            pass

    token = _get_raw_value("AUTH_TOKEN")
    project = _get_raw_value("PROJECT_NAME")
    if token and len(token) >= 32 and project:
        return {token: project}
    return {}


def load_server_config() -> Dict[str, str]:
    runtime_env = get_runtime_env()
    if runtime_env == "kaggle":
        print("Running in Kaggle environment.")
        auth_token = os.environ.get("AUTH_TOKEN") or ""
        cf_tunnel_token = os.environ.get("CF_TUNNEL_TOKEN") or ""

        try:
            from kaggle_secrets import UserSecretsClient  # type: ignore

            secrets_client = UserSecretsClient()
            auth_token = secrets_client.get_secret("AUTH_TOKEN") or ""
            cf_tunnel_token = secrets_client.get_secret("CF_TUNNEL_TOKEN") or ""
        except Exception as exc:
            print(
                f"Warning: failed to load Kaggle Secrets ({type(exc).__name__}).",
                file=sys.stderr,
            )

        if not auth_token:
            dataset_secrets = _load_kaggle_dataset_secrets("rctl-secrets.json")
            auth_token = dataset_secrets.get("AUTH_TOKEN", "")
            cf_tunnel_token = cf_tunnel_token or dataset_secrets.get("CF_TUNNEL_TOKEN", "")
        elif not cf_tunnel_token:
            print(
                "Warning: skipping dataset secret fallback for CF_TUNNEL_TOKEN because "
                "AUTH_TOKEN was loaded from Kaggle Secrets.",
                file=sys.stderr,
            )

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
    env_auth_token = os.environ.get("AUTH_TOKEN", "")
    env_tunnel_token = os.environ.get("CF_TUNNEL_TOKEN", "")
    if env_auth_token and not env_tunnel_token and parsed.get("CF_TUNNEL_TOKEN"):
        print(
            "Warning: ignoring CF_TUNNEL_TOKEN from .env because AUTH_TOKEN is set in the environment.",
            file=sys.stderr,
        )
        cf_tunnel_token = ""
    else:
        cf_tunnel_token = env_tunnel_token or parsed.get("CF_TUNNEL_TOKEN", "")
    return {
        "AUTH_TOKEN": env_auth_token or parsed.get("AUTH_TOKEN", ""),
        "CF_TUNNEL_TOKEN": cf_tunnel_token,
    }


def load_mcp_config() -> Dict[str, str]:
    """Load Google OAuth settings required to enable the optional MCP server."""
    required_keys = (
        "GOOGLE_OAUTH_CLIENT_ID",
        "GOOGLE_OAUTH_CLIENT_SECRET",
        "PUBLIC_URL",
        "MCP_ALLOWED_EMAILS",
    )
    optional_keys = (
        "MCP_STATE_PATH",
        "MCP_OAUTH_SECRET",
    )
    keys = (*required_keys, *optional_keys)
    runtime_env = get_runtime_env()

    if runtime_env == "kaggle":
        values = {k: os.environ.get(k, "").strip() for k in keys}
        try:
            from kaggle_secrets import UserSecretsClient  # type: ignore

            secrets_client = UserSecretsClient()
            for key in keys:
                if not values[key]:
                    try:
                        values[key] = (secrets_client.get_secret(key) or "").strip()
                    except Exception:
                        if key in required_keys:
                            raise
        except Exception as exc:
            print(
                f"Warning: failed to load MCP OAuth Kaggle Secrets ({type(exc).__name__}).",
                file=sys.stderr,
            )
        # Only fall back to dataset secrets when client secret isn't already from a higher-trust source.
        if not values["GOOGLE_OAUTH_CLIENT_SECRET"] and not any(values[k] for k in ("GOOGLE_OAUTH_CLIENT_ID", "MCP_ALLOWED_EMAILS")):
            dataset_secrets = _load_kaggle_dataset_secrets("rctl-secrets.json")
            for key in keys:
                if not values[key]:
                    values[key] = dataset_secrets.get(key, "").strip()
        return values

    if runtime_env == "colab":
        values = {k: os.environ.get(k, "").strip() for k in keys}
        try:
            from google.colab import userdata  # type: ignore

            for key in keys:
                if not values[key]:
                    try:
                        values[key] = (userdata.get(key) or "").strip()
                    except Exception:
                        # Optional secrets raise SecretNotFoundError when unset in Colab.
                        pass
        except Exception as exc:
            print(
                f"Warning: failed to load MCP OAuth Colab Secrets ({type(exc).__name__}).",
                file=sys.stderr,
            )
        return values

    env_file = _find_env_file()
    parsed = _parse_env_file(env_file) if env_file else {}
    env_values = {k: os.environ.get(k, "").strip() for k in keys}
    if env_values["GOOGLE_OAUTH_CLIENT_SECRET"]:
        # Avoid mixing env client secret with lower-trust .env allowlist, client ID, or redirect URL.
        for key in ("GOOGLE_OAUTH_CLIENT_ID", "PUBLIC_URL", "MCP_ALLOWED_EMAILS", "MCP_STATE_PATH", "MCP_OAUTH_SECRET"):
            if not env_values[key] and parsed.get(key, "").strip():
                print(
                    f"Warning: ignoring {key} from .env because GOOGLE_OAUTH_CLIENT_SECRET "
                    "is set in the environment.",
                    file=sys.stderr,
                )
        return env_values
    return {k: env_values[k] or parsed.get(k, "").strip() for k in keys}


def load_config(start_dir: Optional[str | os.PathLike[str]] = None) -> Dict[str, str]:
    env_file = _find_env_file(start_dir)
    if env_file is None and start_dir is None:
        env_file = _get_xdg_config_file()
    file_values = _parse_env_file(env_file) if env_file else {}
    env_url = os.environ.get("PUBLIC_URL", "")
    env_token = os.environ.get("AUTH_TOKEN", "")
    env_project = os.environ.get("PROJECT_NAME", "")
    if env_token and not env_url and file_values.get("PUBLIC_URL"):
        print(
            "Warning: ignoring PUBLIC_URL from .env because AUTH_TOKEN is set in the environment.",
            file=sys.stderr,
        )
        server_url = ""
    else:
        server_url = env_url or file_values.get("PUBLIC_URL", "")
    return {
        "SERVER_URL": server_url,
        "AUTH_TOKEN": env_token or file_values.get("AUTH_TOKEN", ""),
        "PROJECT_NAME": env_project or file_values.get("PROJECT_NAME", ""),
    }
