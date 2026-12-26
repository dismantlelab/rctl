from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import re
import secrets
import time
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Optional
from urllib.parse import urlencode, urlparse

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")

MCP_SCOPE = "rctl:exec"
MCP_PATH = "/mcp"
GOOGLE_CALLBACK_PATH = "/oauth/callback"

REQUIRED_MCP_VARS = (
    "GOOGLE_OAUTH_CLIENT_ID",
    "GOOGLE_OAUTH_CLIENT_SECRET",
    "PUBLIC_URL",
    "MCP_ALLOWED_EMAILS",
)

MAX_CLIENTS = 128
MAX_PENDING_AUTH = 256
MAX_AUTH_CODES = 256
MAX_TOKENS = 512
PENDING_AUTH_TTL_SECONDS = 300
AUTH_CODE_TTL_SECONDS = 120
ACCESS_TOKEN_TTL_SECONDS = 3600
REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 3600
MAX_COMMAND_LENGTH = 131_072
MAX_MCP_FILE_BYTES = 5 * 1024 * 1024
MAX_MCP_REQUEST_BODY_SIZE = 10 * 1024 * 1024
MAX_POLL_WAIT_SECONDS = 30.0
MAX_RUN_TIMEOUT_SECONDS = 300.0
MAX_TOOL_OUTPUT_CHARS = 1_000_000

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _is_valid_uuid(value: str) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value.lower()
    except ValueError:
        return False


def get_missing_mcp_vars(mcp_config: Dict[str, str]) -> list[str]:
    return [key for key in REQUIRED_MCP_VARS if not (mcp_config.get(key) or "").strip()]


def validate_public_url(url: str) -> str:
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("PUBLIC_URL must not contain whitespace or control characters")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("PUBLIC_URL must be an HTTP or HTTPS URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("PUBLIC_URL must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("PUBLIC_URL must not contain a query string or fragment")
    if parsed.scheme == "http" and parsed.hostname not in _LOOPBACK_HOSTS:
        raise ValueError("PUBLIC_URL must use HTTPS for non-loopback hosts")
    return url.rstrip("/")


def parse_allowed_emails(raw: str) -> frozenset[str]:
    emails: set[str] = set()
    for item in (raw or "").split(","):
        email = item.strip().lower()
        if not email:
            continue
        if "*" in email or not _EMAIL_RE.fullmatch(email):
            return frozenset()
        emails.add(email)
    return frozenset(emails)


def _validate_client_redirect_uri(uri: str) -> bool:
    if not uri or any(ch.isspace() or ord(ch) < 32 for ch in uri):
        return False
    parsed = urlparse(uri)
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        return False
    if parsed.scheme == "https" and parsed.hostname:
        return True
    if parsed.scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS:
        return True
    return False


def verify_google_id_token(
    id_token: str,
    *,
    client_id: str,
    expected_nonce: str,
    allowed_emails: frozenset[str],
    jwks_client: Any,
) -> str:
    """Cryptographically verify a Google OIDC ID token and return the authorized email."""
    import jwt

    signing_key = jwks_client.get_signing_key_from_jwt(id_token)
    claims = jwt.decode(
        id_token,
        signing_key.key,
        algorithms=["RS256"],
        audience=client_id,
        issuer=list(GOOGLE_ISSUERS),
        options={"require": ["exp", "iat", "sub", "nonce", "email", "email_verified"]},
    )
    nonce = claims.get("nonce")
    if not isinstance(nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
        raise ValueError("Invalid OAuth nonce")
    if claims.get("email_verified") is not True:
        raise ValueError("Google email is not verified")
    raw_email = claims.get("email")
    if not isinstance(raw_email, str):
        raise ValueError("Missing email claim")
    email = raw_email.strip().lower()
    if email not in allowed_emails:
        raise PermissionError("Google account is not authorized")
    return email


@dataclass
class _PendingAuth:
    client_id: str
    redirect_uri: Any
    redirect_uri_provided_explicitly: bool
    code_challenge: str
    state: Optional[str]
    scopes: list[str]
    resource: str
    nonce: str
    expires_at: float


@dataclass
class _StoredAuthCode:
    client_id: str
    redirect_uri: Any
    redirect_uri_provided_explicitly: bool
    code_challenge: str
    scopes: list[str]
    resource: str
    subject: str
    expires_at: float


@dataclass
class _StoredAccessToken:
    client_id: str
    scopes: list[str]
    expires_at: int
    resource: str
    subject: str
    pair_id: str


@dataclass
class _StoredRefreshToken:
    client_id: str
    scopes: list[str]
    expires_at: int
    subject: str
    resource: str
    pair_id: str


def build_mcp_app(
    mcp_config: Dict[str, str],
    *,
    start_task_fn: Callable[[str], str],
    get_task_fn: Callable[[str, float], Awaitable[Dict[str, Any]]],
    get_logs_fn: Optional[Callable[[str, int], Dict[str, Any]]] = None,
    upload_file_fn: Optional[Callable[[str, bytes], tuple[str, int]]] = None,
    download_file_fn: Optional[Callable[[str, int], tuple[str, bytes]]] = None,
    jwks_client: Optional[Any] = None,
    token_exchange_fn: Optional[Callable[[str], Awaitable[str]]] = None,
) -> Optional[tuple[Any, list[str]]]:
    """Build the Google OAuth 2.1-protected MCP Starlette app, or return None to skip."""
    missing = get_missing_mcp_vars(mcp_config)
    if missing:
        print(f"MCP server skipped: missing required OAuth config ({', '.join(missing)}).")
        return None

    try:
        public_url = validate_public_url(mcp_config["PUBLIC_URL"].strip())
    except ValueError as exc:
        print(f"MCP server skipped: invalid PUBLIC_URL ({exc}).")
        return None

    allowed_emails = parse_allowed_emails(mcp_config["MCP_ALLOWED_EMAILS"])
    if not allowed_emails:
        print("MCP server skipped: MCP_ALLOWED_EMAILS must contain valid comma-separated email addresses.")
        return None

    google_client_id = mcp_config["GOOGLE_OAUTH_CLIENT_ID"].strip()
    google_client_secret = mcp_config["GOOGLE_OAUTH_CLIENT_SECRET"].strip()
    resource_url = f"{public_url}{MCP_PATH}"
    callback_url = f"{public_url}{GOOGLE_CALLBACK_PATH}"

    try:
        import httpx
        import jwt
        from mcp.server.auth.provider import (
            AccessToken,
            AuthorizationCode,
            AuthorizationParams,
            AuthorizeError,
            OAuthToken,
            RefreshToken,
            RegistrationError,
            TokenError,
            construct_redirect_uri,
        )
        from mcp.server.auth.settings import (
            AuthSettings,
            ClientRegistrationOptions,
            RevocationOptions,
        )
        from mcp.server.mcpserver import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
        from mcp.server.transport_security import TransportSecuritySettings
        from pydantic import AnyHttpUrl
        from starlette.requests import Request
        from starlette.responses import PlainTextResponse, RedirectResponse, Response
    except ImportError as exc:
        print(
            f"MCP server skipped: missing optional dependency ({exc.name}). "
            "Install with: pip install 'dismantlelab-rctl[mcp]'."
        )
        return None

    active_jwks_client = jwks_client or jwt.PyJWKClient(
        GOOGLE_JWKS_URL, cache_keys=True, timeout=10
    )

    async def _default_exchange_google_code(google_code: str) -> str:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as http_client:
            resp = await http_client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "code": google_code,
                    "client_id": google_client_id,
                    "client_secret": google_client_secret,
                    "redirect_uri": callback_url,
                    "grant_type": "authorization_code",
                },
                headers={"Accept": "application/json"},
            )
        if resp.status_code != 200:
            raise ValueError("Google token exchange failed")
        payload = resp.json()
        id_token = payload.get("id_token")
        if not isinstance(id_token, str) or not id_token:
            raise ValueError("Google token response missing id_token")
        return id_token

    exchange_google_code = token_exchange_fn or _default_exchange_google_code

    class GoogleOAuthMCPProvider:
        def __init__(self) -> None:
            self._clients: dict[str, Any] = {}
            self._pending_auth: dict[str, _PendingAuth] = {}
            self._auth_codes: dict[str, _StoredAuthCode] = {}
            self._access_tokens: dict[str, _StoredAccessToken] = {}
            self._refresh_tokens: dict[str, _StoredRefreshToken] = {}
            self._pairs: dict[str, tuple[str, str]] = {}

        def _prune(self, now: float) -> None:
            for key in [k for k, v in self._pending_auth.items() if v.expires_at <= now]:
                self._pending_auth.pop(key, None)
            for key in [k for k, v in self._auth_codes.items() if v.expires_at <= now]:
                self._auth_codes.pop(key, None)
            expired_pairs: set[str] = set()
            for key in [k for k, v in self._access_tokens.items() if v.expires_at <= now]:
                expired_pairs.add(self._access_tokens.pop(key).pair_id)
            for key in [k for k, v in self._refresh_tokens.items() if v.expires_at <= now]:
                expired_pairs.add(self._refresh_tokens.pop(key).pair_id)
            for pair_id in expired_pairs:
                acc_h, ref_h = self._pairs.get(pair_id, ("", ""))
                if acc_h not in self._access_tokens and ref_h not in self._refresh_tokens:
                    self._pairs.pop(pair_id, None)

        def _issue_pair(
            self,
            *,
            client_id_val: str,
            scopes: list[str],
            resource: str,
            subject: str,
        ) -> OAuthToken:
            now = int(time.time())
            raw_access = secrets.token_urlsafe(32)
            raw_refresh = secrets.token_urlsafe(32)
            access_hash = _hash_token(raw_access)
            refresh_hash = _hash_token(raw_refresh)
            pair_id = secrets.token_hex(16)

            self._access_tokens[access_hash] = _StoredAccessToken(
                client_id=client_id_val,
                scopes=list(scopes),
                expires_at=now + ACCESS_TOKEN_TTL_SECONDS,
                resource=resource,
                subject=subject,
                pair_id=pair_id,
            )
            self._refresh_tokens[refresh_hash] = _StoredRefreshToken(
                client_id=client_id_val,
                scopes=list(scopes),
                expires_at=now + REFRESH_TOKEN_TTL_SECONDS,
                subject=subject,
                resource=resource,
                pair_id=pair_id,
            )
            self._pairs[pair_id] = (access_hash, refresh_hash)
            return OAuthToken(
                access_token=raw_access,
                token_type="Bearer",
                expires_in=ACCESS_TOKEN_TTL_SECONDS,
                scope=" ".join(scopes),
                refresh_token=raw_refresh,
            )

        def _revoke_pair(self, pair_id: str) -> None:
            pair = self._pairs.pop(pair_id, None)
            if pair is None:
                return
            access_hash, refresh_hash = pair
            self._access_tokens.pop(access_hash, None)
            self._refresh_tokens.pop(refresh_hash, None)

        async def get_client(self, client_id: str) -> Any:
            return self._clients.get(client_id)

        async def register_client(self, client_info: Any) -> None:
            if len(self._clients) >= MAX_CLIENTS and client_info.client_id not in self._clients:
                raise RegistrationError(
                    error="invalid_client_metadata",
                    error_description="Maximum number of registered clients reached",
                )
            redirect_uris = client_info.redirect_uris or []
            if not redirect_uris or not all(
                _validate_client_redirect_uri(str(uri)) for uri in redirect_uris
            ):
                raise RegistrationError(
                    error="invalid_redirect_uri",
                    error_description="Redirect URIs must use HTTPS or loopback HTTP without fragments",
                )
            grant_types = set(client_info.grant_types or ["authorization_code"])
            if not grant_types.issubset({"authorization_code", "refresh_token"}):
                raise RegistrationError(
                    error="invalid_client_metadata",
                    error_description="Unsupported grant_types",
                )
            if client_info.scope:
                requested_scopes = set(client_info.scope.split())
                if not requested_scopes.issubset({MCP_SCOPE}):
                    raise RegistrationError(
                        error="invalid_client_metadata",
                        error_description="Requested scope is not supported",
                    )
            self._clients[client_info.client_id] = client_info

        async def authorize(self, client: Any, params: AuthorizationParams) -> str:
            now = time.time()
            self._prune(now)
            if len(self._pending_auth) >= MAX_PENDING_AUTH:
                raise AuthorizeError(
                    error="temporarily_unavailable",
                    error_description="Too many pending authorization requests",
                )
            if not params.code_challenge:
                raise AuthorizeError(
                    error="invalid_request",
                    error_description="PKCE code_challenge is required",
                )
            if params.scopes and not set(params.scopes).issubset({MCP_SCOPE}):
                raise AuthorizeError(
                    error="invalid_scope",
                    error_description="Unsupported scope requested",
                )
            if params.resource is not None:
                normalized_resource = params.resource.rstrip("/")
                if normalized_resource not in {public_url, resource_url}:
                    raise AuthorizeError(
                        error="invalid_target",
                        error_description="Invalid resource indicator",
                    )

            google_state = secrets.token_urlsafe(32)
            nonce = secrets.token_urlsafe(32)
            self._pending_auth[_hash_token(google_state)] = _PendingAuth(
                client_id=client.client_id,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                code_challenge=params.code_challenge,
                state=params.state,
                scopes=[MCP_SCOPE],
                resource=resource_url,
                nonce=nonce,
                expires_at=now + PENDING_AUTH_TTL_SECONDS,
            )
            query = urlencode(
                {
                    "client_id": google_client_id,
                    "redirect_uri": callback_url,
                    "response_type": "code",
                    "scope": "openid email",
                    "state": google_state,
                    "nonce": nonce,
                    "prompt": "select_account",
                }
            )
            return f"{GOOGLE_AUTH_URL}?{query}"

        async def handle_google_callback(self, request: Request) -> Response:
            now = time.time()
            self._prune(now)
            if request.query_params.get("error"):
                return PlainTextResponse("Google authorization was denied or failed.", status_code=400)
            google_state = request.query_params.get("state", "")
            google_code = request.query_params.get("code", "")
            if not google_state or not google_code:
                return PlainTextResponse("Missing OAuth callback parameters.", status_code=400)

            pending = self._pending_auth.pop(_hash_token(google_state), None)
            if pending is None or pending.expires_at <= now:
                return PlainTextResponse("Invalid or expired OAuth state.", status_code=400)

            try:
                id_token = await exchange_google_code(google_code)
                email = await asyncio.to_thread(
                    verify_google_id_token,
                    id_token,
                    client_id=google_client_id,
                    expected_nonce=pending.nonce,
                    allowed_emails=allowed_emails,
                    jwks_client=active_jwks_client,
                )
            except PermissionError:
                return PlainTextResponse(
                    "Access denied: Google account is not authorized for this MCP server.",
                    status_code=403,
                )
            except Exception:
                return PlainTextResponse("Google OAuth verification failed.", status_code=401)

            if len(self._auth_codes) >= MAX_AUTH_CODES:
                return PlainTextResponse("Too many pending authorization codes.", status_code=503)

            mcp_code = secrets.token_urlsafe(32)
            self._auth_codes[_hash_token(mcp_code)] = _StoredAuthCode(
                client_id=pending.client_id,
                redirect_uri=pending.redirect_uri,
                redirect_uri_provided_explicitly=pending.redirect_uri_provided_explicitly,
                code_challenge=pending.code_challenge,
                scopes=list(pending.scopes),
                resource=pending.resource,
                subject=email,
                expires_at=now + AUTH_CODE_TTL_SECONDS,
            )
            redirect_to = construct_redirect_uri(
                str(pending.redirect_uri),
                code=mcp_code,
                state=pending.state,
            )
            return RedirectResponse(redirect_to, status_code=302)

        async def load_authorization_code(self, client: Any, authorization_code: str) -> Any:
            record = self._auth_codes.get(_hash_token(authorization_code))
            if record is None or record.expires_at <= time.time():
                return None
            if record.client_id != client.client_id:
                return None
            return AuthorizationCode(
                code=authorization_code,
                scopes=list(record.scopes),
                expires_at=record.expires_at,
                client_id=record.client_id,
                code_challenge=record.code_challenge,
                redirect_uri=record.redirect_uri,
                redirect_uri_provided_explicitly=record.redirect_uri_provided_explicitly,
                resource=record.resource,
                subject=record.subject,
            )

        async def exchange_authorization_code(
            self, client: Any, authorization_code: AuthorizationCode
        ) -> OAuthToken:
            now = time.time()
            self._prune(now)
            record = self._auth_codes.pop(_hash_token(authorization_code.code), None)
            if record is None or record.expires_at <= now or record.client_id != client.client_id:
                raise TokenError(
                    error="invalid_grant",
                    error_description="Invalid or expired authorization code",
                )
            if len(self._access_tokens) >= MAX_TOKENS:
                raise TokenError(
                    error="invalid_grant",
                    error_description="Maximum active sessions reached",
                )
            return self._issue_pair(
                client_id_val=record.client_id,
                scopes=record.scopes,
                resource=record.resource,
                subject=record.subject,
            )

        async def load_refresh_token(self, client: Any, refresh_token: str) -> Any:
            record = self._refresh_tokens.get(_hash_token(refresh_token))
            if record is None or record.expires_at <= time.time():
                return None
            if record.client_id != client.client_id:
                return None
            return RefreshToken(
                token=refresh_token,
                client_id=record.client_id,
                scopes=list(record.scopes),
                expires_at=record.expires_at,
                subject=record.subject,
            )

        async def exchange_refresh_token(
            self, client: Any, refresh_token: RefreshToken, scopes: list[str]
        ) -> OAuthToken:
            now = time.time()
            self._prune(now)
            record = self._refresh_tokens.pop(_hash_token(refresh_token.token), None)
            if record is None or record.expires_at <= now or record.client_id != client.client_id:
                raise TokenError(
                    error="invalid_grant",
                    error_description="Invalid or expired refresh token",
                )
            granted_scopes = list(scopes) if scopes else list(record.scopes)
            if not set(granted_scopes).issubset(set(record.scopes)):
                self._revoke_pair(record.pair_id)
                raise TokenError(
                    error="invalid_scope",
                    error_description="Requested scope exceeds original grant",
                )
            self._revoke_pair(record.pair_id)
            return self._issue_pair(
                client_id_val=record.client_id,
                scopes=granted_scopes,
                resource=record.resource,
                subject=record.subject,
            )

        async def load_access_token(self, token: str) -> Any:
            now = time.time()
            token_hash = _hash_token(token)
            record = self._access_tokens.get(token_hash)
            if record is None:
                return None
            if record.expires_at <= now:
                self._revoke_pair(record.pair_id)
                return None
            return AccessToken(
                token=token,
                client_id=record.client_id,
                scopes=list(record.scopes),
                expires_at=record.expires_at,
                resource=record.resource,
                subject=record.subject,
            )

        async def revoke_token(self, token: Any) -> None:
            raw = getattr(token, "token", "")
            if not raw:
                return
            token_hash = _hash_token(raw)
            acc = self._access_tokens.get(token_hash)
            if acc is not None:
                self._revoke_pair(acc.pair_id)
                return
            ref = self._refresh_tokens.get(token_hash)
            if ref is not None:
                self._revoke_pair(ref.pair_id)

    provider = GoogleOAuthMCPProvider()
    auth_settings = AuthSettings(
        issuer_url=AnyHttpUrl(public_url),
        resource_server_url=AnyHttpUrl(resource_url),
        client_registration_options=ClientRegistrationOptions(
            enabled=True,
            valid_scopes=[MCP_SCOPE],
            default_scopes=[MCP_SCOPE],
        ),
        revocation_options=RevocationOptions(enabled=True),
        required_scopes=[MCP_SCOPE],
    )

    mcp_server = MCPServer(
        name="rctl",
        instructions="Authenticated remote shell execution over Google OAuth.",
        auth_server_provider=provider,
        auth=auth_settings,
    )

    @mcp_server.custom_route(GOOGLE_CALLBACK_PATH, methods=["GET"], include_in_schema=False)
    async def oauth_callback(request: Request) -> Response:
        return await provider.handle_google_callback(request)

    def _validate_command(command: str) -> str:
        if not isinstance(command, str) or not (1 <= len(command) <= MAX_COMMAND_LENGTH):
            raise ToolError(f"command must be 1..{MAX_COMMAND_LENGTH} characters (got {len(command) if isinstance(command, str) else 'non-string'})")
        return command

    def _invoke_start(command: str) -> str:
        try:
            return start_task_fn(command)
        except ToolError:
            raise
        except Exception as exc:
            detail = getattr(exc, "detail", None)
            if detail:
                raise ToolError(str(detail)) from exc
            raise

    async def _invoke_poll(task_id: str, wait: float) -> Dict[str, Any]:
        try:
            return await get_task_fn(task_id, wait)
        except ToolError:
            raise
        except Exception as exc:
            detail = getattr(exc, "detail", None)
            if detail:
                raise ToolError(str(detail)) from exc
            raise

    @mcp_server.tool()
    def exec_command(command: str) -> Dict[str, Any]:
        """Start a shell command or multiline script/heredoc (up to 131072 chars) asynchronously and return its task_id."""
        valid_cmd = _validate_command(command)
        return {"task_id": _invoke_start(valid_cmd)}

    @mcp_server.tool()
    async def get_task_status(task_id: str, wait: float = 0.0) -> Dict[str, Any]:
        """Poll incremental stdout/stderr and completion status for a running task."""
        if not _is_valid_uuid(task_id):
            raise ToolError("task_id must be a valid UUID")
        clamped_wait = max(0.0, min(float(wait), MAX_POLL_WAIT_SECONDS))
        return await _invoke_poll(task_id, clamped_wait)

    @mcp_server.tool()
    async def run_command(command: str, timeout: float = 60.0) -> Dict[str, Any]:
        """Execute a shell command or multiline script/heredoc (up to 131072 chars) and wait up to timeout seconds (max 300)."""
        valid_cmd = _validate_command(command)
        max_wait = max(1.0, min(float(timeout), MAX_RUN_TIMEOUT_SECONDS))
        task_id = _invoke_start(valid_cmd)
        deadline = time.monotonic() + max_wait
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        stdout_len = 0
        stderr_len = 0
        truncated = False
        last_cwd = ""

        while True:
            remaining = deadline - time.monotonic()
            wait_step = max(0.0, min(15.0, remaining))
            chunk = await _invoke_poll(task_id, wait_step)
            last_cwd = chunk.get("cwd", last_cwd)
            out = chunk.get("stdout", "")
            err = chunk.get("stderr", "")
            if out:
                room = MAX_TOOL_OUTPUT_CHARS - stdout_len
                if room > 0:
                    stdout_parts.append(out[:room])
                    stdout_len += min(len(out), room)
                if len(out) > room:
                    truncated = True
            if err:
                room = MAX_TOOL_OUTPUT_CHARS - stderr_len
                if room > 0:
                    stderr_parts.append(err[:room])
                    stderr_len += min(len(err), room)
                if len(err) > room:
                    truncated = True
            if chunk.get("completed"):
                return {
                    "task_id": task_id,
                    "completed": True,
                    "exit_code": chunk.get("exit_code"),
                    "stdout": "".join(stdout_parts),
                    "stderr": "".join(stderr_parts),
                    "cwd": last_cwd,
                    "truncated": truncated,
                }
            if time.monotonic() >= deadline:
                return {
                    "task_id": task_id,
                    "completed": False,
                    "exit_code": None,
                    "stdout": "".join(stdout_parts),
                    "stderr": "".join(stderr_parts),
                    "cwd": last_cwd,
                    "truncated": truncated,
                }

    if get_logs_fn is not None:
        @mcp_server.tool()
        def get_logs(source: str = "server", lines: int = 100) -> Dict[str, Any]:
            """Fetch recent redacted server or tunnel logs (source='server'|'tunnel', lines=1..500)."""
            try:
                return get_logs_fn(source, int(lines))
            except ValueError as exc:
                raise ToolError(str(exc)) from exc

    if upload_file_fn is not None:
        @mcp_server.tool()
        async def upload_file(remote_path: str, content_base64: str) -> Dict[str, Any]:
            """Upload a base64-encoded file (max 5 MiB decoded) to a relative path under SERVER_ROOT."""
            if not isinstance(content_base64, str):
                raise ToolError("content_base64 must be a string")
            compact = "".join(content_base64.split())
            max_encoded = ((MAX_MCP_FILE_BYTES + 2) // 3) * 4
            if len(compact) > max_encoded:
                raise ToolError(
                    f"File exceeds {MAX_MCP_FILE_BYTES} byte MCP limit; use rctl_cli upload for larger files"
                )
            try:
                data = base64.b64decode(compact, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise ToolError("content_base64 is not valid base64") from exc
            if len(data) > MAX_MCP_FILE_BYTES:
                raise ToolError(
                    f"File exceeds {MAX_MCP_FILE_BYTES} byte MCP limit; use rctl_cli upload for larger files"
                )
            try:
                normalized_path, size = await asyncio.to_thread(upload_file_fn, remote_path, data)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
            return {
                "status": "success",
                "path": normalized_path,
                "size": size,
                "sha256": hashlib.sha256(data).hexdigest(),
            }

    if download_file_fn is not None:
        @mcp_server.tool()
        async def download_file(remote_path: str, max_bytes: int = MAX_MCP_FILE_BYTES) -> Dict[str, Any]:
            """Download a file (max 5 MiB) from a relative path under SERVER_ROOT as base64."""
            limit = max(1, min(int(max_bytes), MAX_MCP_FILE_BYTES))
            try:
                normalized_path, data = await asyncio.to_thread(download_file_fn, remote_path, limit)
            except (FileNotFoundError, ValueError) as exc:
                raise ToolError(str(exc)) from exc
            return {
                "path": normalized_path,
                "size": len(data),
                "content_base64": base64.b64encode(data).decode("ascii"),
                "sha256": hashlib.sha256(data).hexdigest(),
            }

    parsed_public = urlparse(public_url)
    transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[parsed_public.netloc, "127.0.0.1:*", "localhost:*", "[::1]:*"],
        allowed_origins=[
            f"{parsed_public.scheme}://{parsed_public.netloc}",
            "http://127.0.0.1:*",
            "http://localhost:*",
            "http://[::1]:*",
        ],
    )
    mcp_app = mcp_server.streamable_http_app(
        streamable_http_path=MCP_PATH,
        stateless_http=False,
        max_request_body_size=MAX_MCP_REQUEST_BODY_SIZE,
        transport_security=transport_security,
    )
    oauth_paths = sorted(
        {
            getattr(route, "path", "")
            for route in mcp_app.routes
            if getattr(route, "path", "")
        }
    )
    mcp_app.state.rctl_oauth_provider = provider
    return (mcp_app, oauth_paths)
