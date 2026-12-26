import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from rctl import rctl_cli


class DummyResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class CliTests(unittest.TestCase):
    def setUp(self):
        self._orig_url = rctl_cli.SERVER_URL
        self._orig_token = rctl_cli.AUTH_TOKEN
        self._orig_project = rctl_cli.PROJECT_NAME
        self._orig_session = rctl_cli._http_session
        rctl_cli.SERVER_URL = "https://example.trycloudflare.com"
        rctl_cli.AUTH_TOKEN = "a" * 32
        rctl_cli.PROJECT_NAME = "demo"
        rctl_cli._http_session = None

    def tearDown(self):
        rctl_cli.SERVER_URL = self._orig_url
        rctl_cli.AUTH_TOKEN = self._orig_token
        rctl_cli.PROJECT_NAME = self._orig_project
        rctl_cli._http_session = self._orig_session

    def test_validate_server_url(self):
        self.assertEqual(
            rctl_cli.validate_server_url("https://example.com/"),
            "https://example.com",
        )
        self.assertEqual(
            rctl_cli.validate_server_url("http://127.0.0.1:8000"),
            "http://127.0.0.1:8000",
        )
        with self.assertRaises(ValueError):
            rctl_cli.validate_server_url("http://remote.example.com")
        with self.assertRaises(ValueError):
            rctl_cli.validate_server_url("https://user:pass@example.com")
        with self.assertRaises(ValueError):
            rctl_cli.validate_server_url("https://@example.com")
        with self.assertRaises(ValueError):
            rctl_cli.validate_server_url("https://example.com?foo=bar")
        with self.assertRaises(ValueError):
            rctl_cli.validate_server_url("https://example.com#frag")
        with self.assertRaises(ValueError):
            rctl_cli.validate_server_url("https://example.com\nX-Inject: 1")

    def test_validate_project_name_and_task_id(self):
        self.assertEqual(rctl_cli.validate_project_name("demo_1.0"), "demo_1.0")
        for bad in ("../exec", "tasks", "rctl", "CON", "proj.", "a/b"):
            with self.assertRaises(ValueError):
                rctl_cli.validate_project_name(bad)

        valid_id = "11111111-1111-4111-8111-111111111111"
        fake_session = mock.MagicMock()
        fake_session.post.return_value = DummyResponse(200, {"task_id": "../other"})
        with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
            self.assertIsNone(rctl_cli.send_command("echo hi", "https://example.trycloudflare.com/exec"))
        self.assertIsNone(rctl_cli.poll_task("../other", "https://example.trycloudflare.com"))
        self.assertTrue(rctl_cli._is_valid_task_id(valid_id))

    def test_poll_task_uses_session_and_long_poll_params(self):
        fake_session = mock.MagicMock()
        fake_session.get.side_effect = [
            DummyResponse(200, {"completed": False, "stdout": "hi\n", "stderr": "", "cwd": "/tmp"}),
            DummyResponse(200, {"completed": True, "exit_code": 0, "stdout": "", "stderr": "", "cwd": "/tmp"}),
        ]
        with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session), mock.patch.object(
            rctl_cli.time, "sleep"
        ) as mock_sleep:
            result = rctl_cli.poll_task(
                "11111111-1111-4111-8111-111111111111", "https://example.trycloudflare.com"
            )

        self.assertEqual(result, {"exit_code": 0, "cwd": "/tmp"})
        self.assertEqual(fake_session.get.call_count, 2)
        for call in fake_session.get.call_args_list:
            self.assertEqual(call.kwargs["params"], {"wait": rctl_cli.POLL_WAIT_SECONDS})
            self.assertEqual(call.kwargs["timeout"], rctl_cli.POLL_WAIT_SECONDS + 5)
            self.assertIs(call.kwargs["allow_redirects"], False)
        mock_sleep.assert_not_called()

    def test_poll_task_sleeps_only_on_immediate_empty_response(self):
        fake_session = mock.MagicMock()
        fake_session.get.side_effect = [
            DummyResponse(200, {"completed": False, "stdout": "", "stderr": "", "cwd": "/tmp"}),
            DummyResponse(200, {"completed": True, "exit_code": 0, "stdout": "", "stderr": "", "cwd": "/tmp"}),
        ]
        with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session), mock.patch.object(
            rctl_cli.time, "monotonic", side_effect=[10.0, 10.01, 10.51, 10.52]
        ), mock.patch.object(rctl_cli.time, "sleep") as mock_sleep:
            result = rctl_cli.poll_task(
                "22222222-2222-4222-8222-222222222222", "https://example.trycloudflare.com"
            )

        self.assertEqual(result["exit_code"], 0)
        mock_sleep.assert_called_once_with(rctl_cli.FALLBACK_POLL_INTERVAL_SECONDS)

    def test_poll_task_times_out_after_max_duration(self):
        fake_session = mock.MagicMock()
        fake_session.get.return_value = DummyResponse(
            200, {"completed": False, "stdout": "", "stderr": "", "cwd": "/tmp"}
        )
        orig_max = rctl_cli.MAX_POLL_DURATION_SECONDS
        rctl_cli.MAX_POLL_DURATION_SECONDS = 0.2
        try:
            with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session), mock.patch.object(
                rctl_cli.time, "monotonic", side_effect=[0.0, 0.3]
            ):
                result = rctl_cli.poll_task(
                    "33333333-3333-4333-8333-333333333333", "https://example.trycloudflare.com"
                )
        finally:
            rctl_cli.MAX_POLL_DURATION_SECONDS = orig_max
        self.assertIsNone(result)

    def test_sync_repository_excludes_secrets_and_uploads_via_session(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                with open("app.py", "w", encoding="utf-8") as f:
                    f.write("print('ok')\n")
                with open(".env", "w", encoding="utf-8") as f:
                    f.write("AUTH_TOKEN=secret\n")
                with open(".gitignore", "w", encoding="utf-8") as f:
                    f.write("ignored.txt\nlocal_cache/\n")
                with open("ignored.txt", "w", encoding="utf-8") as f:
                    f.write("nope\n")
                with open("ID_RSA", "w", encoding="utf-8") as f:
                    f.write("nope\n")
                with open(".netrc", "w", encoding="utf-8") as f:
                    f.write("nope\n")
                os.mkdir(".ssh")
                with open(os.path.join(".ssh", "config"), "w", encoding="utf-8") as f:
                    f.write("nope\n")
                os.mkdir(".streamlit")
                with open(os.path.join(".streamlit", "secrets.toml"), "w", encoding="utf-8") as f:
                    f.write("nope\n")
                os.mkdir("local_cache")
                with open(os.path.join("local_cache", "data.bin"), "w", encoding="utf-8") as f:
                    f.write("nope\n")
                os.mkdir(".git")
                with open(os.path.join(".git", "config"), "w", encoding="utf-8") as f:
                    f.write("[core]\n")

                captured_zip = {}

                def fake_post(url, files, headers, timeout, allow_redirects):
                    buf = files["file"][1]
                    captured_zip["bytes"] = buf.read()
                    captured_zip["url"] = url
                    captured_zip["headers"] = headers
                    captured_zip["allow_redirects"] = allow_redirects
                    return DummyResponse(200, {"status": "success"})

                fake_session = mock.MagicMock()
                fake_session.post.side_effect = fake_post

                with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
                    ok = rctl_cli.sync_repository()
            finally:
                os.chdir(orig_cwd)

        self.assertTrue(ok)
        self.assertIs(captured_zip["allow_redirects"], False)
        self.assertEqual(captured_zip["url"], "https://example.trycloudflare.com/upload/demo")
        with zipfile.ZipFile(io.BytesIO(captured_zip["bytes"]), "r") as zf:
            self.assertEqual(zf.namelist(), [".gitignore", "app.py"])

    def test_sync_repository_enforces_uncompressed_limit_and_valid_project_name(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_cwd = os.getcwd()
            orig_limit = rctl_cli.MAX_UPLOAD_BYTES
            os.chdir(tmpdir)
            try:
                with open("a.txt", "w", encoding="utf-8") as f:
                    f.write("A" * 20)
                with open("b.txt", "w", encoding="utf-8") as f:
                    f.write("B" * 20)
                rctl_cli.MAX_UPLOAD_BYTES = 30
                self.assertFalse(rctl_cli.sync_repository())
                rctl_cli.MAX_UPLOAD_BYTES = orig_limit
                rctl_cli.PROJECT_NAME = "../escape"
                self.assertFalse(rctl_cli.sync_repository())
            finally:
                rctl_cli.MAX_UPLOAD_BYTES = orig_limit
                os.chdir(orig_cwd)

    def test_send_command_refuses_redirects(self):
        fake_session = mock.MagicMock()
        fake_session.post.return_value = DummyResponse(307, {})
        with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
            task_id = rctl_cli.send_command("echo hi", "https://example.trycloudflare.com/exec")
        self.assertIsNone(task_id)
        self.assertIs(fake_session.post.call_args.kwargs["allow_redirects"], False)

    def test_poll_task_refuses_redirects(self):
        fake_session = mock.MagicMock()
        fake_session.get.return_value = DummyResponse(302, {})
        with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
            result = rctl_cli.poll_task(
                "44444444-4444-4444-8444-444444444444", "https://example.trycloudflare.com"
            )
        self.assertIsNone(result)
        self.assertIs(fake_session.get.call_args.kwargs["allow_redirects"], False)

    def test_sync_repository_refuses_redirects(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                with open("app.py", "w", encoding="utf-8") as f:
                    f.write("print('ok')\n")
                fake_session = mock.MagicMock()
                fake_session.post.return_value = DummyResponse(307, {})
                with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
                    ok = rctl_cli.sync_repository()
            finally:
                os.chdir(orig_cwd)
        self.assertFalse(ok)
        self.assertIs(fake_session.post.call_args.kwargs["allow_redirects"], False)

    def test_sanitize_terminal_output_strips_osc_and_controls(self):
        payload = "ok\x1b]52;c;ZXZpbA==\x07\x1b[31mred\x1b[0m\x1b[2J!\x1bP1$r\x1b\\\n"
        tty_out = rctl_cli._sanitize_terminal_output(payload, is_tty=True)
        self.assertEqual(tty_out, "ok\x1b[31mred\x1b[0m!\n")

        non_tty_out = rctl_cli._sanitize_terminal_output(payload, is_tty=False)
        self.assertEqual(non_tty_out, "okred!\n")

    def test_get_history_path_respects_posix_xdg_and_opt_out(self):
        orig_state = os.environ.get("XDG_STATE_HOME")
        orig_no_hist = os.environ.get("RCTL_NO_HISTORY")
        try:
            os.environ["XDG_STATE_HOME"] = "/tmp/custom-state"
            os.environ.pop("RCTL_NO_HISTORY", None)
            with mock.patch.object(rctl_cli.sys, "platform", "linux"), mock.patch.object(
                rctl_cli.os.path, "isabs", return_value=True
            ):
                self.assertEqual(
                    str(rctl_cli._get_history_path()).replace("\\", "/"),
                    "/tmp/custom-state/rctl/history",
                )

            os.environ["RCTL_NO_HISTORY"] = "1"
            with mock.patch.object(rctl_cli.sys, "platform", "linux"):
                self.assertIsNone(rctl_cli._get_history_path())
        finally:
            if orig_state is None:
                os.environ.pop("XDG_STATE_HOME", None)
            else:
                os.environ["XDG_STATE_HOME"] = orig_state
            if orig_no_hist is None:
                os.environ.pop("RCTL_NO_HISTORY", None)
            else:
                os.environ["RCTL_NO_HISTORY"] = orig_no_hist

    def test_parse_logs_args_and_validate_remote_file_path(self):
        self.assertEqual(rctl_cli._parse_logs_args([]), ("server", 100))
        self.assertEqual(rctl_cli._parse_logs_args(["tunnel", "--lines", "25"]), ("tunnel", 25))
        self.assertEqual(rctl_cli._parse_logs_args(["server", "50"]), ("server", 50))
        for bad in (["--lines"], ["--lines", "0"], ["--lines", "501"], ["unknown"]):
            with self.assertRaises(ValueError):
                rctl_cli._parse_logs_args(bad)

        self.assertEqual(rctl_cli._validate_remote_file_path("dir/file.txt"), "dir/file.txt")
        for bad_path in ("", "/etc/passwd", "../evil", "a\\b", "C:/x", "a:b", "dir/", "CON.txt"):
            with self.assertRaises(ValueError):
                rctl_cli._validate_remote_file_path(bad_path)

    def test_fetch_logs_upload_and_download_commands(self):
        fake_session = mock.MagicMock()

        # Logs
        fake_session.get.return_value = DummyResponse(200, {"source": "tunnel", "text": "ok\x1b]52;c;Z\x07\n"})
        with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
            self.assertTrue(rctl_cli.fetch_logs("tunnel", 20))
        self.assertEqual(fake_session.get.call_args.kwargs["params"], {"source": "tunnel", "lines": 20})
        self.assertIs(fake_session.get.call_args.kwargs["allow_redirects"], False)

        # Redirect refused on logs
        fake_session.get.return_value = DummyResponse(302, {})
        with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
            self.assertFalse(rctl_cli.fetch_logs("server", 10))

        with tempfile.TemporaryDirectory() as tmpdir:
            src_file = os.path.join(tmpdir, "in.bin")
            with open(src_file, "wb") as f:
                f.write(b"hello-transfer")
            fake_session.post.return_value = DummyResponse(200, {"status": "success", "path": "out/in.bin", "size": 14})
            with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
                self.assertTrue(rctl_cli.upload_file(src_file, "out/in.bin"))
            self.assertEqual(fake_session.post.call_args.kwargs["params"], {"path": "out/in.bin"})
            self.assertIs(fake_session.post.call_args.kwargs["allow_redirects"], False)

            class StreamResponse(DummyResponse):
                def iter_content(self, chunk_size=65536):
                    yield b"abc"
                    yield b"123"

            dst_file = os.path.join(tmpdir, "dl.bin")
            fake_session.get.return_value = StreamResponse(200, {})
            with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
                self.assertTrue(rctl_cli.download_file("out/dl.bin", dst_file))
            with open(dst_file, "rb") as f:
                self.assertEqual(f.read(), b"abc123")
            self.assertIs(fake_session.get.call_args.kwargs["allow_redirects"], False)

            # Enforce download size limit
            orig_limit = rctl_cli.MAX_UPLOAD_BYTES
            rctl_cli.MAX_UPLOAD_BYTES = 4
            dst_big = os.path.join(tmpdir, "big.bin")
            fake_session.get.return_value = StreamResponse(200, {})
            try:
                with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
                    self.assertFalse(rctl_cli.download_file("out/big.bin", dst_big))
                self.assertFalse(os.path.exists(dst_big))
            finally:
                rctl_cli.MAX_UPLOAD_BYTES = orig_limit


if __name__ == "__main__":
    unittest.main()
