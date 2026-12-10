import importlib
import importlib.util
import io
import os
import tempfile
import unittest
import zipfile

HAS_SERVER_DEPS = bool(
    importlib.util.find_spec("fastapi") and importlib.util.find_spec("nest_asyncio")
)


@unittest.skipUnless(HAS_SERVER_DEPS, "fastapi and nest_asyncio are required for server tests")
class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._orig_auth = os.environ.get("AUTH_TOKEN")
        os.environ["AUTH_TOKEN"] = "t" * 32
        cls.server = importlib.import_module("rctl.rctl_server")
        from fastapi.testclient import TestClient

        cls.client = TestClient(cls.server.app)
        cls.headers = {"X-Auth-Token": "t" * 32}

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
            payload = ("x" * (self.server.CWD_TAIL_BYTES * 2)) + f"\n{self.server.CWD_MARKER}{tmpdir}\n"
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


if __name__ == "__main__":
    unittest.main()
