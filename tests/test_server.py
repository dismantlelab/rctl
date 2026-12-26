import importlib
import importlib.util
import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

HAS_SERVER_DEPS = bool(
    importlib.util.find_spec("fastapi") and importlib.util.find_spec("nest_asyncio")
)


@unittest.skipUnless(HAS_SERVER_DEPS, "fastapi and nest_asyncio are required for server tests")
class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_auth = os.environ.get("AUTH_TOKEN")
        cls._test_token = "t0k3n-for-test-suite-0123456789ab"
        os.environ["AUTH_TOKEN"] = cls._test_token
        cls.server = importlib.import_module("rctl.rctl_server")
        from fastapi.testclient import TestClient

        cls.client = TestClient(cls.server.app)
        cls.headers = {"X-Auth-Token": cls._test_token}

    @classmethod
    def tearDownClass(cls):
        if cls._orig_auth is None:
            os.environ.pop("AUTH_TOKEN", None)
        else:
            os.environ["AUTH_TOKEN"] = cls._orig_auth

    def test_requires_auth_token(self):
        resp = self.client.get("/task/missing")
        self.assertEqual(resp.status_code, 401)

    def test_tail_cwd_parsing_with_large_stdout(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            task = self.server.Task("tail-test", "echo ok", tmpdir)
            # Wait for process to finish, then prepend > CWD_TAIL_BYTES before marker.
            task.proc.wait(timeout=5)
            task.check_status()
            payload = ("x" * (self.server.CWD_TAIL_BYTES * 2)) + f"\n{task.cwd_marker}{tmpdir}\n"
            with open(task.stdout_path, "wb") as f:
                f.write(payload.encode("utf-8"))
            task.cwd = "/nonexistent"
            task.cwd_parsed = False
            parsed = task.parse_cwd_from_tail()
            self.assertEqual(os.path.realpath(parsed), os.path.realpath(tmpdir))
            task.cleanup_files()

    def test_upload_extracts_without_repo_zip_and_validates_paths(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("hello.txt", "world")
        buf.seek(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            orig_root = self.server.SERVER_ROOT
            self.server.SERVER_ROOT = tmpdir
            try:
                resp = self.client.post(
                    "/upload/proj1",
                    headers=self.headers,
                    files={"file": ("repo.zip", buf, "application/zip")},
                )
                self.assertEqual(resp.status_code, 200)
                self.assertTrue(os.path.isfile(os.path.join(tmpdir, "proj1", "hello.txt")))
                self.assertFalse(os.path.exists(os.path.join(tmpdir, "proj1", "repo.zip")))
            finally:
                self.server.SERVER_ROOT = orig_root

    def test_upload_rejects_reserved_and_unsafe_project_names(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("hello.txt", "world")
        payload = buf.getvalue()

        for bad_name in ("tasks", "TASKS", "rctl", "CON", "nul.proj", "proj."):
            resp = self.client.post(
                f"/upload/{bad_name}",
                headers=self.headers,
                files={"file": ("repo.zip", io.BytesIO(payload), "application/zip")},
            )
            self.assertEqual(resp.status_code, 400, f"expected 400 for {bad_name}")

    def test_safe_extract_rejects_null_byte_symlink_dir_backslash_and_zip_bomb(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            dest_dir = os.path.join(tmpdir, "proj")

            # Literal backslash path (mutate ZipInfo because writestr converts os.sep on Windows)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("placeholder", "x")
            buf.seek(0)
            with zipfile.ZipFile(buf, "r") as zf:
                zf.infolist()[0].filename = "dir\\evil.txt"
                with self.assertRaises(ValueError):
                    self.server._safe_extract(zf, dest_dir)
            self.assertFalse(os.path.exists(dest_dir))

            # Actual null byte in filename (even though zipfile warns/truncates on write, patch ZipInfo)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("placeholder", "x")
            buf.seek(0)
            with zipfile.ZipFile(buf, "r") as zf:
                zf.infolist()[0].filename = "bad\x00name.txt"
                with self.assertRaises(ValueError):
                    self.server._safe_extract(zf, dest_dir)

            # Symlinked directory (ends with '/')
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                info = zipfile.ZipInfo("linkdir/")
                info.external_attr = (0o120777 << 16)
                zf.writestr(info, "")
            buf.seek(0)
            with zipfile.ZipFile(buf, "r") as zf:
                with self.assertRaises(ValueError):
                    self.server._safe_extract(zf, dest_dir)

            # Spoofed file_size header and honest oversized archive both fail safely.
            orig_limit = self.server.MAX_UPLOAD_BYTES
            self.server.MAX_UPLOAD_BYTES = 16
            try:
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("bomb.txt", "A" * 1024)
                buf.seek(0)
                with zipfile.ZipFile(buf, "r") as zf:
                    with self.assertRaises(ValueError):
                        self.server._safe_extract(zf, dest_dir)
                buf.seek(0)
                with zipfile.ZipFile(buf, "r") as zf:
                    zf.infolist()[0].file_size = 1
                    with self.assertRaises((ValueError, zipfile.BadZipFile)):
                        self.server._safe_extract(zf, dest_dir)
                self.assertFalse(os.path.exists(dest_dir))
            finally:
                self.server.MAX_UPLOAD_BYTES = orig_limit

    def test_start_cloudflare_tunnel_uses_env_token_loopback_ip_and_stops_cleanly(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_root = self.server.SERVER_ROOT
            orig_token = self.server.CF_TUNNEL_TOKEN
            orig_proc = self.server._tunnel_proc
            self.server.SERVER_ROOT = tmpdir
            self.server.CF_TUNNEL_TOKEN = "cf-secret-token"
            self.server._tunnel_proc = None
            fake_proc = mock.MagicMock()
            fake_proc.poll.return_value = None
            try:
                with mock.patch.object(
                    self.server, "ensure_cloudflared_binary", return_value="/bin/cloudflared"
                ), mock.patch.object(self.server.subprocess, "Popen", return_value=fake_proc) as mock_popen:
                    self.server.start_cloudflare_tunnel()
                    cmd = mock_popen.call_args.args[0]
                    env = mock_popen.call_args.kwargs["env"]
                    self.assertEqual(cmd, ["/bin/cloudflared", "tunnel", "run"])
                    self.assertNotIn("cf-secret-token", cmd)
                    self.assertEqual(env["TUNNEL_TOKEN"], "cf-secret-token")
                    self.assertNotIn("AUTH_TOKEN", env)
                    self.assertNotIn("CF_TUNNEL_TOKEN", env)
                    self.server.stop_cloudflare_tunnel()
                    fake_proc.terminate.assert_called_once()

                # Quick tunnel mode uses explicit 127.0.0.1 loopback.
                self.server.CF_TUNNEL_TOKEN = ""
                quick_proc = mock.MagicMock()
                quick_proc.poll.return_value = 0
                with mock.patch.object(
                    self.server, "ensure_cloudflared_binary", return_value="/bin/cloudflared"
                ), mock.patch.object(self.server.subprocess, "Popen", return_value=quick_proc) as mock_popen:
                    self.server.start_cloudflare_tunnel()
                    self.assertEqual(
                        mock_popen.call_args.args[0],
                        ["/bin/cloudflared", "tunnel", "--url", "http://127.0.0.1:8000"],
                    )
            finally:
                self.server.SERVER_ROOT = orig_root
                self.server.CF_TUNNEL_TOKEN = orig_token
                self.server._tunnel_proc = orig_proc

    def test_gc_tasks_evicts_unpolled_completed_tasks_to_reserve_slot(self):
        orig_tasks = dict(self.server.tasks)
        orig_max = self.server.MAX_TRACKED_TASKS
        self.server.tasks.clear()
        self.server.MAX_TRACKED_TASKS = 2
        try:
            for idx in range(2):
                fake_task = mock.MagicMock()
                fake_task.lock = self.server.threading.Lock()
                fake_task.completed = True
                fake_task.finished_time = self.server.time.time() - (10 - idx)
                self.server.tasks[f"t{idx}"] = fake_task

            self.server.gc_tasks(reserve_slot=True)
            self.assertEqual(len(self.server.tasks), 1)
            self.assertIn("t1", self.server.tasks)
        finally:
            self.server.tasks.clear()
            self.server.tasks.update(orig_tasks)
            self.server.MAX_TRACKED_TASKS = orig_max

    def test_task_terminates_when_output_file_limit_exceeded(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_limit = self.server.MAX_TASK_OUTPUT_FILE_BYTES
            self.server.MAX_TASK_OUTPUT_FILE_BYTES = 16
            try:
                task = self.server.Task("out-limit", "echo ok", tmpdir)
                fake_proc = mock.MagicMock()
                fake_proc.poll.return_value = None
                task.proc.wait(timeout=5)
                task._close_output_files()
                task.completed = False
                task.proc = fake_proc
                with open(task.stdout_path, "wb") as f:
                    f.write(b"X" * 64)
                with mock.patch.object(self.server, "_terminate_process_tree") as mock_kill:
                    task.check_status()
                mock_kill.assert_called_once_with(fake_proc)
                self.assertTrue(task.completed)
                self.assertTrue(task.output_truncated)
                self.assertEqual(task.exit_code, -9)
                task.cleanup_files()
            finally:
                self.server.MAX_TASK_OUTPUT_FILE_BYTES = orig_limit

    def test_validate_auth_token_rejects_placeholders_whitespace_and_low_entropy(self):
        for bad in (
            "",
            "short",
            " " * 32,
            " " + self._test_token,
            "replace-with-at-least-32-random-characters",
            "a" * 32,
        ):
            with self.assertRaises(RuntimeError):
                self.server._validate_auth_token(bad)
        self.assertEqual(self.server._validate_auth_token(self._test_token), self._test_token)

    def test_non_ascii_auth_header_returns_401(self):
        resp = self.client.get("/task/missing", headers={"X-Auth-Token": "\u00e9" * 32})
        self.assertEqual(resp.status_code, 401)

    def test_task_scrubs_env_and_cleans_up_on_popen_failure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_auth = os.environ.get("AUTH_TOKEN")
            orig_cf = os.environ.get("CF_TUNNEL_TOKEN")
            os.environ["AUTH_TOKEN"] = self._test_token
            os.environ["CF_TUNNEL_TOKEN"] = "cf-secret"
            try:
                with mock.patch.object(self.server.subprocess, "Popen", side_effect=OSError("boom")) as mp:
                    with self.assertRaises(OSError):
                        self.server.Task("fail-open", "echo ok", tmpdir)
                    env = mp.call_args.kwargs["env"]
                    self.assertNotIn("AUTH_TOKEN", env)
                    self.assertNotIn("CF_TUNNEL_TOKEN", env)
                self.assertFalse(os.path.exists(os.path.join(self.server.task_dir, "fail-open.stdout")))
                self.assertFalse(os.path.exists(os.path.join(self.server.task_dir, "fail-open.stderr")))
                self.assertFalse(os.path.exists(os.path.join(self.server.task_dir, "fail-open.sh")))
            finally:
                if orig_auth is None:
                    os.environ.pop("AUTH_TOKEN", None)
                else:
                    os.environ["AUTH_TOKEN"] = orig_auth
                if orig_cf is None:
                    os.environ.pop("CF_TUNNEL_TOKEN", None)
                else:
                    os.environ["CF_TUNNEL_TOKEN"] = orig_cf

    def test_task_posix_writes_normalized_script_file_for_long_heredocs(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            captured = {}

            def fake_popen(args, **kwargs):
                captured["args"] = args
                captured["kwargs"] = kwargs
                with open(args[1], "r", encoding="utf-8") as f:
                    captured["script"] = f.read()
                raise OSError("stop")

            heredoc = "cat << 'EOF' > out.py\r\n" + ("print('x')\r\n" * 500) + "EOF\r\n"
            with mock.patch.object(self.server.os, "name", "posix"), mock.patch.object(
                self.server.subprocess, "Popen", side_effect=fake_popen
            ):
                with self.assertRaises(OSError):
                    self.server.Task("heredoc-test", heredoc, tmpdir)

            self.assertEqual(captured["args"][0], "/bin/bash")
            self.assertIs(captured["kwargs"]["shell"], False)
            self.assertNotIn("\r\n", captured["script"])
            self.assertIn("__rctl_rc=$?", captured["script"])
            self.assertFalse(os.path.exists(captured["args"][1]))

    def test_logs_redaction_and_file_transfer_endpoints(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_root = self.server.SERVER_ROOT
            self.server.SERVER_ROOT = tmpdir
            try:
                # Server logs redact AUTH_TOKEN and bearer headers.
                self.server._append_server_log(f"INFO test: token={self._test_token} Authorization: Bearer secret123")
                logs_resp = self.client.get("/logs?source=server&lines=10", headers=self.headers)
                self.assertEqual(logs_resp.status_code, 200)
                self.assertNotIn(self._test_token, logs_resp.json()["text"])
                self.assertNotIn("secret123", logs_resp.json()["text"])

                # Tunnel log reads tail and redacts tokens.
                with open(os.path.join(tmpdir, "tunnel.log"), "w", encoding="utf-8") as f:
                    f.write("started --token abcdef\nline2\n")
                t_resp = self.client.get("/logs?source=tunnel&lines=5", headers=self.headers)
                self.assertEqual(t_resp.status_code, 200)
                self.assertNotIn("abcdef", t_resp.json()["text"])
                self.assertIn("line2", t_resp.json()["text"])

                # Upload & download single file inside SERVER_ROOT.
                up = self.client.post(
                    "/files/upload?path=sub/note.bin",
                    headers=self.headers,
                    files={"file": ("note.bin", io.BytesIO(b"payload-99"), "application/octet-stream")},
                )
                self.assertEqual(up.status_code, 200, up.text)
                dl = self.client.get("/files/download?path=sub/note.bin", headers=self.headers)
                self.assertEqual(dl.status_code, 200)
                self.assertEqual(dl.content, b"payload-99")
                self.assertEqual(dl.headers.get("x-content-type-options"), "nosniff")

                # Protected and traversal paths rejected.
                for bad in ("../outside.txt", ".env", "tasks/x.stdout", "tunnel.log", "cloudflared"):
                    r_up = self.client.post(
                        f"/files/upload?path={bad}",
                        headers=self.headers,
                        files={"file": ("x", io.BytesIO(b"1"), "application/octet-stream")},
                    )
                    self.assertEqual(r_up.status_code, 400, (bad, r_up.text))
                    r_dl = self.client.get(f"/files/download?path={bad}", headers=self.headers)
                    self.assertEqual(r_dl.status_code, 400, (bad, r_dl.text))
            finally:
                self.server.SERVER_ROOT = orig_root


if __name__ == "__main__":
    unittest.main()
