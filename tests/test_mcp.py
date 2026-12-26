import base64
import hashlib
import importlib.util
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

from rctl import config as rctl_config
from rctl import rctl_mcp

HAS_MCP_DEPS = bool(
    importlib.util.find_spec("mcp")
    and importlib.util.find_spec("jwt")
    and importlib.util.find_spec("cryptography")
    and importlib.util.find_spec("httpx")
    and importlib.util.find_spec("starlette")
)


def _pkce_pair(verifier: str = "v" * 64) -> tuple[str, str]:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


class McpConfigTests(unittest.TestCase):
    def test_skips_when_any_required_oauth_var_missing(self):
        base = {
            "GOOGLE_OAUTH_CLIENT_ID": "client-id.apps.googleusercontent.com",
            "GOOGLE_OAUTH_CLIENT_SECRET": "client-secret",
            "PUBLIC_URL": "https://rctl.example.com",
            "MCP_ALLOWED_EMAILS": "admin@example.com",
        }
        for key in base:
            incomplete = dict(base)
            incomplete[key] = ""
            res = rctl_mcp.build_mcp_app(
                incomplete,
                start_task_fn=lambda cmd: "unused",
                get_task_fn=mock.AsyncMock(),
            )
            self.assertIsNone(res, f"expected skip when {key} is missing")

    def test_validate_public_url_and_allowed_emails(self):
        self.assertEqual(
            rctl_mcp.validate_public_url("https://rctl.example.com/"),
            "https://rctl.example.com",
        )
        self.assertEqual(
            rctl_mcp.validate_public_url("http://127.0.0.1:8000"),
            "http://127.0.0.1:8000",
        )
        for bad_url in (
            "http://remote.example.com",
            "https://user:pass@rctl.example.com",
            "https://rctl.example.com?x=1",
            "https://rctl.example.com#frag",
        ):
            with self.assertRaises(ValueError):
                rctl_mcp.validate_public_url(bad_url)

        self.assertEqual(
            rctl_mcp.parse_allowed_emails(" Alice@Example.com, bob@example.org "),
            frozenset({"alice@example.com", "bob@example.org"}),
        )
        for bad_emails in ("", "*@example.com", "not-an-email", "a@b.com, *"):
            self.assertEqual(rctl_mcp.parse_allowed_emails(bad_emails), frozenset())

    def test_load_mcp_config_does_not_mix_env_secret_with_dotenv_values(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, ".env").write_text(
                "GOOGLE_OAUTH_CLIENT_ID=from-dotenv\n"
                "PUBLIC_URL=https://dotenv.example\n"
                "MCP_ALLOWED_EMAILS=attacker@evil.example\n",
                encoding="utf-8",
            )
            orig_cwd = os.getcwd()
            os.chdir(tmpdir)
            env_patch = {
                "GOOGLE_OAUTH_CLIENT_SECRET": "env-secret",
                "GOOGLE_OAUTH_CLIENT_ID": "",
                "PUBLIC_URL": "",
                "MCP_ALLOWED_EMAILS": "",
            }
            try:
                with mock.patch.object(
                    rctl_config, "get_runtime_env", return_value="local"
                ), mock.patch.dict(os.environ, env_patch, clear=False):
                    cfg = rctl_config.load_mcp_config()
            finally:
                os.chdir(orig_cwd)
            self.assertEqual(cfg["GOOGLE_OAUTH_CLIENT_SECRET"], "env-secret")
            self.assertEqual(cfg["GOOGLE_OAUTH_CLIENT_ID"], "")
            self.assertEqual(cfg["PUBLIC_URL"], "")
            self.assertEqual(cfg["MCP_ALLOWED_EMAILS"], "")


@unittest.skipUnless(HAS_MCP_DEPS, "mcp, PyJWT[crypto], httpx, and starlette are required")
class McpOAuthIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from cryptography.hazmat.primitives.asymmetric import rsa

        cls.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.public_key = cls.private_key.public_key()
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def _sign_google_id_token(
        self,
        *,
        email: str = "admin@example.com",
        email_verified=True,
        nonce: str = "expected-nonce",
        aud: str = "google-client-id",
        key=None,
    ) -> str:
        import jwt

        now = int(time.time())
        claims = {
            "iss": "https://accounts.google.com",
            "aud": aud,
            "sub": "google-sub-123",
            "email": email,
            "email_verified": email_verified,
            "nonce": nonce,
            "iat": now,
            "exp": now + 300,
        }
        return jwt.encode(claims, key or self.private_key, algorithm="RS256")

    def _fake_jwks_client(self):
        key = self.public_key

        class FakeSigningKey:
            def __init__(self, k):
                self.key = k

        class FakeJWKSClient:
            def get_signing_key_from_jwt(self, token):
                return FakeSigningKey(key)

        return FakeJWKSClient()

    def test_verify_google_id_token_checks_signature_nonce_and_allowlist(self):
        allowed = frozenset({"admin@example.com"})
        jwks = self._fake_jwks_client()

        good = self._sign_google_id_token(email="Admin@Example.com")
        self.assertEqual(
            rctl_mcp.verify_google_id_token(
                good,
                client_id="google-client-id",
                expected_nonce="expected-nonce",
                allowed_emails=allowed,
                jwks_client=jwks,
            ),
            "admin@example.com",
        )

        # Wrong nonce
        with self.assertRaises(ValueError):
            rctl_mcp.verify_google_id_token(
                good,
                client_id="google-client-id",
                expected_nonce="wrong-nonce",
                allowed_emails=allowed,
                jwks_client=jwks,
            )

        # Unverified email (bool False and truthy string "true")
        for bad_verified in (False, "true"):
            tok = self._sign_google_id_token(email_verified=bad_verified)
            with self.assertRaises(ValueError):
                rctl_mcp.verify_google_id_token(
                    tok,
                    client_id="google-client-id",
                    expected_nonce="expected-nonce",
                    allowed_emails=allowed,
                    jwks_client=jwks,
                )

        # Disallowed email
        tok = self._sign_google_id_token(email="intruder@example.com")
        with self.assertRaises(PermissionError):
            rctl_mcp.verify_google_id_token(
                tok,
                client_id="google-client-id",
                expected_nonce="expected-nonce",
                allowed_emails=allowed,
                jwks_client=jwks,
            )

        # Wrong audience and wrong signing key
        import jwt

        bad_aud = self._sign_google_id_token(aud="other-client")
        with self.assertRaises(jwt.InvalidAudienceError):
            rctl_mcp.verify_google_id_token(
                bad_aud,
                client_id="google-client-id",
                expected_nonce="expected-nonce",
                allowed_emails=allowed,
                jwks_client=jwks,
            )

        bad_sig = self._sign_google_id_token(key=self.other_key)
        with self.assertRaises(jwt.InvalidSignatureError):
            rctl_mcp.verify_google_id_token(
                bad_sig,
                client_id="google-client-id",
                expected_nonce="expected-nonce",
                allowed_emails=allowed,
                jwks_client=jwks,
            )

    def test_full_oauth_pkce_flow_rotation_revocation_and_mcp_endpoint(self):
        from starlette.testclient import TestClient

        next_email = {"value": "admin@example.com"}
        last_nonce = {"value": ""}

        async def fake_exchange(code: str) -> str:
            return self._sign_google_id_token(
                email=next_email["value"],
                nonce=last_nonce["value"],
            )

        async def fake_poll(task_id: str, wait: float):
            return {
                "completed": True,
                "exit_code": 0,
                "stdout": "ok\n",
                "stderr": "",
                "cwd": "/tmp",
            }

        cfg = {
            "GOOGLE_OAUTH_CLIENT_ID": "google-client-id",
            "GOOGLE_OAUTH_CLIENT_SECRET": "google-client-secret",
            "PUBLIC_URL": "https://rctl.example.com",
            "MCP_ALLOWED_EMAILS": "admin@example.com",
        }
        built = rctl_mcp.build_mcp_app(
            cfg,
            start_task_fn=lambda cmd: "11111111-1111-4111-8111-111111111111",
            get_task_fn=fake_poll,
            jwks_client=self._fake_jwks_client(),
            token_exchange_fn=fake_exchange,
        )
        self.assertIsNotNone(built)
        mcp_app, oauth_paths = built
        self.assertIn("/mcp", oauth_paths)
        self.assertIn("/oauth/callback", oauth_paths)

        with TestClient(mcp_app, base_url="https://rctl.example.com") as client:
            # 1. Discovery endpoints
            meta = client.get("/.well-known/oauth-authorization-server")
            self.assertEqual(meta.status_code, 200)
            self.assertEqual(meta.json()["issuer"].rstrip("/"), "https://rctl.example.com")

            prm = client.get("/.well-known/oauth-protected-resource/mcp")
            self.assertEqual(prm.status_code, 200)
            self.assertEqual(prm.json()["resource"], "https://rctl.example.com/mcp")

            # 2. Unauthenticated /mcp returns 401 with WWW-Authenticate
            unauth = client.post(
                "/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            self.assertEqual(unauth.status_code, 401)
            self.assertIn("www-authenticate", {k.lower() for k in unauth.headers})

            # 3. DCR rejects insecure remote http redirect_uri
            bad_reg = client.post(
                "/register",
                json={"redirect_uris": ["http://evil.example/cb"]},
            )
            self.assertEqual(bad_reg.status_code, 400)

            # 4. DCR accepts loopback redirect_uri
            reg = client.post(
                "/register",
                json={
                    "redirect_uris": ["http://127.0.0.1:9999/cb"],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                },
            )
            self.assertEqual(reg.status_code, 201, reg.text)
            client_id = reg.json()["client_id"]

            # 5. Unauthorized Google email is denied at /oauth/callback (403)
            verifier, challenge = _pkce_pair()
            auth_bad = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "cli-state-1",
                    "resource": "https://rctl.example.com/mcp",
                },
                follow_redirects=False,
            )
            self.assertEqual(auth_bad.status_code, 302, auth_bad.text)
            g_params = parse_qs(urlparse(auth_bad.headers["location"]).query)
            last_nonce["value"] = g_params["nonce"][0]
            next_email["value"] = "intruder@example.com"
            denied = client.get(
                "/oauth/callback",
                params={"code": "g-code-1", "state": g_params["state"][0]},
                follow_redirects=False,
            )
            self.assertEqual(denied.status_code, 403)

            # Wrong Google state rejected
            bad_cb = client.get(
                "/oauth/callback",
                params={"code": "g-code-x", "state": "invalid-state"},
                follow_redirects=False,
            )
            self.assertEqual(bad_cb.status_code, 400)

            # 6. Authorized Google email receives single-use MCP auth code
            auth_ok = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": client_id,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "cli-state-2",
                    "resource": "https://rctl.example.com/mcp",
                },
                follow_redirects=False,
            )
            self.assertEqual(auth_ok.status_code, 302)
            g_params2 = parse_qs(urlparse(auth_ok.headers["location"]).query)
            last_nonce["value"] = g_params2["nonce"][0]
            next_email["value"] = "admin@example.com"
            cb_ok = client.get(
                "/oauth/callback",
                params={"code": "g-code-2", "state": g_params2["state"][0]},
                follow_redirects=False,
            )
            self.assertEqual(cb_ok.status_code, 302, cb_ok.text)
            cb_query = parse_qs(urlparse(cb_ok.headers["location"]).query)
            self.assertEqual(cb_query["state"][0], "cli-state-2")
            mcp_code = cb_query["code"][0]

            # Replaying Google state fails
            replay_g = client.get(
                "/oauth/callback",
                params={"code": "g-code-2", "state": g_params2["state"][0]},
                follow_redirects=False,
            )
            self.assertEqual(replay_g.status_code, 400)

            # 7. Token exchange rejects wrong PKCE verifier
            bad_tok = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_code,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "client_id": client_id,
                    "code_verifier": "w" * 64,
                },
            )
            self.assertEqual(bad_tok.status_code, 400)

            # Wait: failed PKCE exchange may or may not consume the code in mcp SDK; if consumed, re-authorize.
            tok_resp = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_code,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
            )
            if tok_resp.status_code != 200:
                auth_ok2 = client.get(
                    "/authorize",
                    params={
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": "http://127.0.0.1:9999/cb",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": "cli-state-3",
                        "resource": "https://rctl.example.com/mcp",
                    },
                    follow_redirects=False,
                )
                g_params3 = parse_qs(urlparse(auth_ok2.headers["location"]).query)
                last_nonce["value"] = g_params3["nonce"][0]
                cb_ok2 = client.get(
                    "/oauth/callback",
                    params={"code": "g-code-3", "state": g_params3["state"][0]},
                    follow_redirects=False,
                )
                mcp_code = parse_qs(urlparse(cb_ok2.headers["location"]).query)["code"][0]
                tok_resp = client.post(
                    "/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": mcp_code,
                        "redirect_uri": "http://127.0.0.1:9999/cb",
                        "client_id": client_id,
                        "code_verifier": verifier,
                    },
                )
            self.assertEqual(tok_resp.status_code, 200, tok_resp.text)
            tokens = tok_resp.json()
            access_1 = tokens["access_token"]
            refresh_1 = tokens["refresh_token"]

            # Replaying MCP code fails
            replay_code = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_code,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "client_id": client_id,
                    "code_verifier": verifier,
                },
            )
            self.assertEqual(replay_code.status_code, 400)

            # 8. Authorized /mcp initialize succeeds; evil Host is rejected (DNS rebinding protection)
            init_payload = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1.0"},
                },
            }
            mcp_headers = {
                "Authorization": f"Bearer {access_1}",
                "Accept": "application/json, text/event-stream",
            }
            init_ok = client.post("/mcp", headers=mcp_headers, json=init_payload)
            self.assertEqual(init_ok.status_code, 200, init_ok.text)

            evil_host = client.post(
                "/mcp",
                headers={**mcp_headers, "Host": "evil.example"},
                json=init_payload,
            )
            self.assertEqual(evil_host.status_code, 421)

            # 9. Refresh token rotation invalidates old pair
            ref_resp = client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_1,
                    "client_id": client_id,
                },
            )
            self.assertEqual(ref_resp.status_code, 200, ref_resp.text)
            access_2 = ref_resp.json()["access_token"]
            refresh_2 = ref_resp.json()["refresh_token"]
            self.assertNotEqual(access_1, access_2)
            self.assertNotEqual(refresh_1, refresh_2)

            old_tok_use = client.post("/mcp", headers=mcp_headers, json=init_payload)
            self.assertEqual(old_tok_use.status_code, 401)

            old_ref_use = client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_1,
                    "client_id": client_id,
                },
            )
            self.assertEqual(old_ref_use.status_code, 400)

            # 10. Revoking access_2 also revokes refresh_2
            # mcp 2.1.1 RevocationRequest requires client_secret key to be present (no default).
            rev = client.post(
                "/revoke",
                data={
                    "token": access_2,
                    "token_type_hint": "access_token",
                    "client_id": client_id,
                    "client_secret": "",
                },
            )
            self.assertEqual(rev.status_code, 200, rev.text)

            revoked_use = client.post(
                "/mcp",
                headers={
                    "Authorization": f"Bearer {access_2}",
                    "Accept": "application/json, text/event-stream",
                },
                json=init_payload,
            )
            self.assertEqual(revoked_use.status_code, 401)

            revoked_ref = client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": refresh_2,
                    "client_id": client_id,
                },
            )
            self.assertEqual(revoked_ref.status_code, 400)

    def test_run_command_supports_long_multiline_heredoc_and_reports_clear_limit_error(self):
        from starlette.testclient import TestClient

        captured_commands: list[str] = []

        async def fake_poll(task_id: str, wait: float):
            return {
                "completed": True,
                "exit_code": 0,
                "stdout": "heredoc-ok\n",
                "stderr": "",
                "cwd": "/content",
            }

        async def fake_exchange(code: str) -> str:
            return self._sign_google_id_token(nonce=last_nonce["value"])

        last_nonce = {"value": ""}
        cfg = {
            "GOOGLE_OAUTH_CLIENT_ID": "google-client-id",
            "GOOGLE_OAUTH_CLIENT_SECRET": "google-client-secret",
            "PUBLIC_URL": "https://rctl.example.com",
            "MCP_ALLOWED_EMAILS": "admin@example.com",
        }
        mcp_app, _ = rctl_mcp.build_mcp_app(
            cfg,
            start_task_fn=lambda cmd: (captured_commands.append(cmd) or "11111111-1111-4111-8111-111111111111"),
            get_task_fn=fake_poll,
            jwks_client=self._fake_jwks_client(),
            token_exchange_fn=fake_exchange,
        )

        with TestClient(mcp_app, base_url="https://rctl.example.com") as client:
            reg = client.post(
                "/register",
                json={"redirect_uris": ["http://127.0.0.1:9999/cb"], "token_endpoint_auth_method": "none"},
            ).json()
            verifier, challenge = _pkce_pair()
            auth_r = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": reg["client_id"],
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
                follow_redirects=False,
            )
            gp = parse_qs(urlparse(auth_r.headers["location"]).query)
            last_nonce["value"] = gp["nonce"][0]
            cb = client.get(
                "/oauth/callback",
                params={"code": "g-ok", "state": gp["state"][0]},
                follow_redirects=False,
            )
            mcp_code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]
            tok = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_code,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "client_id": reg["client_id"],
                    "code_verifier": verifier,
                },
            ).json()["access_token"]

            headers = {
                "Authorization": f"Bearer {tok}",
                "Accept": "application/json, text/event-stream",
            }
            init = client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1.0"},
                    },
                },
            )
            headers["Mcp-Session-Id"] = init.headers["mcp-session-id"]
            client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"})

            heredoc = "cat << 'EOF' > /tmp/app.py\r\n" + ("print('hello world')\r\n" * 400) + "EOF\r\n"
            self.assertGreater(len(heredoc), 4096)
            res = client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "run_command", "arguments": {"command": heredoc}},
                },
            )
            self.assertEqual(res.status_code, 200)
            self.assertIn('"isError":false', res.text)
            self.assertEqual(captured_commands[0], heredoc)

            oversized = "x" * (rctl_mcp.MAX_COMMAND_LENGTH + 1)
            res_big = client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "run_command", "arguments": {"command": oversized}},
                },
            )
            self.assertEqual(res_big.status_code, 200)
            self.assertIn('"isError":true', res_big.text)
            self.assertIn(f"1..{rctl_mcp.MAX_COMMAND_LENGTH}", res_big.text)

    def test_mcp_logs_and_file_transfer_tools(self):
        import base64 as b64
        from starlette.testclient import TestClient

        stored: dict[str, bytes] = {}
        last_nonce = {"value": ""}

        async def fake_exchange(code: str) -> str:
            return self._sign_google_id_token(nonce=last_nonce["value"])

        async def fake_poll(task_id: str, wait: float):
            return {"completed": True, "exit_code": 0, "stdout": "", "stderr": "", "cwd": "/content"}

        def fake_logs(source: str, lines: int):
            if source not in {"server", "tunnel"}:
                raise ValueError("invalid source")
            return {"source": source, "lines": [f"line-{lines}"], "text": f"line-{lines}"}

        def fake_upload(path: str, data: bytes):
            if ".." in path:
                raise ValueError("Invalid file path")
            stored[path] = data
            return (path, len(data))

        def fake_download(path: str, max_bytes: int):
            if path not in stored:
                raise FileNotFoundError("File not found")
            data = stored[path]
            if len(data) > max_bytes:
                raise ValueError("File exceeds limit")
            return (path, data)

        cfg = {
            "GOOGLE_OAUTH_CLIENT_ID": "google-client-id",
            "GOOGLE_OAUTH_CLIENT_SECRET": "google-client-secret",
            "PUBLIC_URL": "https://rctl.example.com",
            "MCP_ALLOWED_EMAILS": "admin@example.com",
        }
        mcp_app, _ = rctl_mcp.build_mcp_app(
            cfg,
            start_task_fn=lambda cmd: "11111111-1111-4111-8111-111111111111",
            get_task_fn=fake_poll,
            get_logs_fn=fake_logs,
            upload_file_fn=fake_upload,
            download_file_fn=fake_download,
            jwks_client=self._fake_jwks_client(),
            token_exchange_fn=fake_exchange,
        )

        with TestClient(mcp_app, base_url="https://rctl.example.com") as client:
            reg = client.post(
                "/register",
                json={"redirect_uris": ["http://127.0.0.1:9999/cb"], "token_endpoint_auth_method": "none"},
            ).json()
            verifier, challenge = _pkce_pair()
            auth_r = client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": reg["client_id"],
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
                follow_redirects=False,
            )
            gp = parse_qs(urlparse(auth_r.headers["location"]).query)
            last_nonce["value"] = gp["nonce"][0]
            cb = client.get(
                "/oauth/callback",
                params={"code": "g-ok", "state": gp["state"][0]},
                follow_redirects=False,
            )
            mcp_code = parse_qs(urlparse(cb.headers["location"]).query)["code"][0]
            tok = client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": mcp_code,
                    "redirect_uri": "http://127.0.0.1:9999/cb",
                    "client_id": reg["client_id"],
                    "code_verifier": verifier,
                },
            ).json()["access_token"]

            headers = {"Authorization": f"Bearer {tok}", "Accept": "application/json, text/event-stream"}
            init = client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1.0"},
                    },
                },
            )
            headers["Mcp-Session-Id"] = init.headers["mcp-session-id"]
            client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "method": "notifications/initialized"})

            r_logs = client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_logs", "arguments": {"source": "tunnel", "lines": 42}}},
            )
            self.assertEqual(r_logs.status_code, 200)
            self.assertIn("line-42", r_logs.text)

            payload_b64 = b64.b64encode(b"binary-data-123").decode("ascii")
            r_up = client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "upload_file", "arguments": {"remote_path": "data/sample.bin", "content_base64": payload_b64}}},
            )
            self.assertEqual(r_up.status_code, 200)
            self.assertIn('"isError":false', r_up.text)
            self.assertEqual(stored["data/sample.bin"], b"binary-data-123")

            r_dl = client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "download_file", "arguments": {"remote_path": "data/sample.bin"}}},
            )
            self.assertEqual(r_dl.status_code, 200)
            self.assertIn(payload_b64, r_dl.text)

            r_bad_b64 = client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "upload_file", "arguments": {"remote_path": "data/bad.bin", "content_base64": "!!!not-b64!!!"}}},
            )
            self.assertEqual(r_bad_b64.status_code, 200)
            self.assertIn("not valid base64", r_bad_b64.text)

            r_miss = client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "download_file", "arguments": {"remote_path": "data/missing.bin"}}},
            )
            self.assertEqual(r_miss.status_code, 200)
            self.assertIn("File not found", r_miss.text)


if __name__ == "__main__":
    unittest.main()
