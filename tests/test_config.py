import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rctl import config as rctl_config
from rctl.config import load_config, load_auth_registry


class LoadConfigTests(unittest.TestCase):
    def test_reads_dotenv_from_repo_root(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, ".env").write_text(
                "PUBLIC_URL=https://example.com\nAUTH_TOKEN=" + "a" * 32 + "\nPROJECT_NAME=my-project\n",
                encoding="utf-8",
            )
            config = load_config(start_dir=tmpdir)
            self.assertEqual(config["SERVER_URL"], "https://example.com")
            self.assertEqual(len(config["AUTH_TOKEN"]), 32)
            self.assertEqual(config["PROJECT_NAME"], "my-project")

    def test_environment_variables_override_dotenv(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, ".env").write_text(
                "PUBLIC_URL=https://from-dotenv.com\nAUTH_TOKEN=" + "b" * 32 + "\nPROJECT_NAME=dotenv-project\n",
                encoding="utf-8",
            )
            os.environ["PUBLIC_URL"] = "https://from-env.com"
            os.environ["AUTH_TOKEN"] = "c" * 32
            os.environ["PROJECT_NAME"] = "env-project"
            try:
                config = load_config(start_dir=tmpdir)
            finally:
                os.environ.pop("PUBLIC_URL", None)
                os.environ.pop("AUTH_TOKEN", None)
                os.environ.pop("PROJECT_NAME", None)
            self.assertEqual(config["SERVER_URL"], "https://from-env.com")
            self.assertEqual(config["AUTH_TOKEN"], "c" * 32)
            self.assertEqual(config["PROJECT_NAME"], "env-project")

    def test_kaggle_dataset_secrets_respects_max_depth(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            shallow = Path(tmpdir, "a", "b", "rctl-secrets.json")
            shallow.parent.mkdir(parents=True)
            shallow.write_text('{"AUTH_TOKEN": "shallow-token"}', encoding="utf-8")

            deep_only_root = tempfile.TemporaryDirectory()
            try:
                deep = Path(deep_only_root.name, "1", "2", "3", "4", "5", "rctl-secrets.json")
                deep.parent.mkdir(parents=True)
                deep.write_text('{"AUTH_TOKEN": "too-deep"}', encoding="utf-8")

                orig_path = rctl_config.Path

                def fake_path(arg):
                    if arg == "/kaggle/input":
                        return orig_path(tmpdir)
                    return orig_path(arg)

                with mock.patch.object(rctl_config, "Path", side_effect=fake_path):
                    self.assertEqual(
                        rctl_config._load_kaggle_dataset_secrets("rctl-secrets.json"),
                        {"AUTH_TOKEN": "shallow-token"},
                    )

                def fake_deep_path(arg):
                    if arg == "/kaggle/input":
                        return orig_path(deep_only_root.name)
                    return orig_path(arg)

                with mock.patch.object(rctl_config, "Path", side_effect=fake_deep_path):
                    self.assertEqual(
                        rctl_config._load_kaggle_dataset_secrets("rctl-secrets.json"),
                        {},
                    )
            finally:
                deep_only_root.cleanup()


if __name__ == "__main__":
    unittest.main()
