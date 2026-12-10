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

    def test_poll_task_uses_session_and_long_poll_params(self):
        fake_session = mock.MagicMock()
        fake_session.get.side_effect = [
            DummyResponse(200, {"completed": False, "stdout": "hi\n", "stderr": "", "cwd": "/tmp"}),
            DummyResponse(200, {"completed": True, "exit_code": 0, "stdout": "", "stderr": "", "cwd": "/tmp"}),
        ]
        with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session), mock.patch.object(
            rctl_cli.time, "sleep"
        ) as mock_sleep:
            result = rctl_cli.poll_task("task-1", "https://example.trycloudflare.com")

        self.assertEqual(result, {"exit_code": 0, "cwd": "/tmp"})
        self.assertEqual(fake_session.get.call_count, 2)
        for call in fake_session.get.call_args_list:
            self.assertEqual(call.kwargs["params"], {"wait": rctl_cli.POLL_WAIT_SECONDS})
            self.assertEqual(call.kwargs["timeout"], rctl_cli.POLL_WAIT_SECONDS + 5)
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
            result = rctl_cli.poll_task("task-2", "https://example.trycloudflare.com")

        self.assertEqual(result["exit_code"], 0)
        mock_sleep.assert_called_once_with(rctl_cli.FALLBACK_POLL_INTERVAL_SECONDS)

    def test_sync_repository_excludes_secrets_and_uploads_via_session(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                with open("app.py", "w", encoding="utf-8") as f:
                    f.write("print('ok')\n")
                with open(".env", "w", encoding="utf-8") as f:
                    f.write("AUTH_TOKEN=secret\n")
                os.mkdir(".git")
                with open(os.path.join(".git", "config"), "w", encoding="utf-8") as f:
                    f.write("[core]\n")

                captured_zip = {}

                def fake_post(url, files, headers, timeout):
                    buf = files["file"][1]
                    captured_zip["bytes"] = buf.read()
                    captured_zip["url"] = url
                    captured_zip["headers"] = headers
                    return DummyResponse(200, {"status": "success"})

                fake_session = mock.MagicMock()
                fake_session.post.side_effect = fake_post

                with mock.patch.object(rctl_cli, "_get_session", return_value=fake_session):
                    ok = rctl_cli.sync_repository()
            finally:
                os.chdir(orig_cwd)

        self.assertTrue(ok)
        self.assertEqual(captured_zip["url"], "https://example.trycloudflare.com/upload/demo")
        with zipfile.ZipFile(io.BytesIO(captured_zip["bytes"]), "r") as zf:
            self.assertEqual(zf.namelist(), ["app.py"])


if __name__ == "__main__":
    unittest.main()
