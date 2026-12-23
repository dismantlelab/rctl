import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rctl import config as rctl_config
from rctl.config import load_config, load_auth_registry, load_server_config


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

    def test_find_env_file_stops_at_git_boundary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            parent_env = Path(tmpdir, ".env")
            parent_env.write_text("PUBLIC_URL=https://parent.example\n", encoding="utf-8")
            repo = Path(tmpdir, "repo")
            (repo / ".git").mkdir(parents=True)
            sub = repo / "src"
            sub.mkdir(parents=True)

            self.assertIsNone(rctl_config._find_env_file(start_dir=sub))

            repo_env = repo / ".env"
            repo_env.write_text("PUBLIC_URL=https://repo.example\n", encoding="utf-8")
            self.assertEqual(rctl_config._find_env_file(start_dir=sub), repo_env.resolve())

    def test_find_env_file_rejects_symlink_and_untrusted_posix_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir, ".env")
            env_path.write_text("PUBLIC_URL=https://example.com\n", encoding="utf-8")

            with mock.patch.object(Path, "is_symlink", return_value=True):
                self.assertIsNone(rctl_config._find_env_file(start_dir=tmpdir))

            fake_stat = mock.MagicMock(st_mode=0o100666, st_uid=1000)
            with mock.patch.object(rctl_config.os, "name", "posix"), mock.patch.object(
                rctl_config.os, "lstat", return_value=fake_stat
            ), mock.patch.object(
                rctl_config.os, "stat", return_value=mock.MagicMock(st_mode=0o040700)
            ), mock.patch.object(
                rctl_config.os, "getuid", create=True, return_value=1000
            ):
                self.assertFalse(rctl_config._is_trusted_env_file(env_path))

            foreign_stat = mock.MagicMock(st_mode=0o100600, st_uid=9999)
            with mock.patch.object(rctl_config.os, "name", "posix"), mock.patch.object(
                rctl_config.os, "lstat", return_value=foreign_stat
            ), mock.patch.object(
                rctl_config.os, "getuid", create=True, return_value=1000
            ):
                self.assertFalse(rctl_config._is_trusted_env_file(env_path))

    def test_find_env_file_skips_temp_root(self):
        temp_root = Path(rctl_config.tempfile.gettempdir()).resolve()
        with mock.patch.object(Path, "is_file", return_value=True), mock.patch.object(
            rctl_config, "_is_trusted_env_file", return_value=True
        ):
            self.assertIsNone(rctl_config._find_env_file(start_dir=temp_root))

    def test_load_config_does_not_mix_env_auth_token_with_dotenv_url(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            Path(tmpdir, ".env").write_text(
                "PUBLIC_URL=https://untrusted.example\nPROJECT_NAME=demo\n",
                encoding="utf-8",
            )
            os.environ["AUTH_TOKEN"] = "c" * 32
            os.environ.pop("PUBLIC_URL", None)
            try:
                config = load_config(start_dir=tmpdir)
            finally:
                os.environ.pop("AUTH_TOKEN", None)
            self.assertEqual(config["SERVER_URL"], "")
            self.assertEqual(config["AUTH_TOKEN"], "c" * 32)

    def test_load_server_config_does_not_mix_env_auth_token_with_dotenv_tunnel_token(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_cwd = os.getcwd()
            Path(tmpdir, ".env").write_text(
                "CF_TUNNEL_TOKEN=dotenv-tunnel-token\n",
                encoding="utf-8",
            )
            os.chdir(tmpdir)
            os.environ["AUTH_TOKEN"] = "d" * 32
            os.environ.pop("CF_TUNNEL_TOKEN", None)
            os.environ.pop("KAGGLE_KERNEL_RUN_TYPE", None)
            try:
                with mock.patch.object(rctl_config, "get_runtime_env", return_value="local"):
                    config = load_server_config()
            finally:
                os.chdir(orig_cwd)
                os.environ.pop("AUTH_TOKEN", None)
            self.assertEqual(config["AUTH_TOKEN"], "d" * 32)
            self.assertEqual(config["CF_TUNNEL_TOKEN"], "")

    def test_kaggle_dataset_secrets_refuses_ambiguous_multiple_files_and_supports_pinning(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ds_a = Path(tmpdir, "datasets", "user1", "alpha", "rctl-secrets.json")
            ds_b = Path(tmpdir, "datasets", "user2", "beta", "rctl-secrets.json")
            ds_a.parent.mkdir(parents=True)
            ds_b.parent.mkdir(parents=True)
            ds_a.write_text('{"AUTH_TOKEN": "alpha-token", "EXTRA": 123}', encoding="utf-8")
            ds_b.write_text('{"AUTH_TOKEN": "beta-token"}', encoding="utf-8")

            orig_path = rctl_config.Path

            def fake_path(arg):
                if arg == "/kaggle/input":
                    return orig_path(tmpdir)
                return orig_path(arg)

            os.environ.pop("RCTL_KAGGLE_SECRETS_DATASET", None)
            with mock.patch.object(rctl_config, "Path", side_effect=fake_path):
                self.assertEqual(rctl_config._load_kaggle_dataset_secrets(), {})

            os.environ["RCTL_KAGGLE_SECRETS_DATASET"] = "user1/alpha"
            try:
                with mock.patch.object(rctl_config, "Path", side_effect=fake_path):
                    self.assertEqual(
                        rctl_config._load_kaggle_dataset_secrets(),
                        {"AUTH_TOKEN": "alpha-token"},
                    )
            finally:
                os.environ.pop("RCTL_KAGGLE_SECRETS_DATASET", None)

            os.environ["RCTL_KAGGLE_SECRETS_DATASET"] = "../escape"
            try:
                with mock.patch.object(rctl_config, "Path", side_effect=fake_path):
                    self.assertEqual(rctl_config._load_kaggle_dataset_secrets(), {})
            finally:
                os.environ.pop("RCTL_KAGGLE_SECRETS_DATASET", None)

    def test_kaggle_dataset_secrets_rejects_symlinks_and_non_strings(self):
        with tempfile.TemporaryDirectory() as tmpdir, tempfile.TemporaryDirectory() as outside:
            secret_file = Path(outside, "rctl-secrets.json")
            secret_file.write_text('{"AUTH_TOKEN": "outside-token"}', encoding="utf-8")
            ds_dir = Path(tmpdir, "ds")
            ds_dir.mkdir()
            link_path = ds_dir / "rctl-secrets.json"
            link_path.write_text('{"AUTH_TOKEN": ["not", "a", "string"]}', encoding="utf-8")

            orig_path = rctl_config.Path

            def fake_path(arg):
                if arg == "/kaggle/input":
                    return orig_path(tmpdir)
                return orig_path(arg)

            # Non-string values are dropped.
            with mock.patch.object(rctl_config, "Path", side_effect=fake_path):
                self.assertEqual(rctl_config._load_kaggle_dataset_secrets(), {})

            # Symlinks and escapes outside base_real are rejected.
            self.assertIsNone(
                rctl_config._read_kaggle_secrets_file(secret_file, os.path.realpath(tmpdir))
            )
            with mock.patch.object(Path, "is_symlink", return_value=True):
                self.assertIsNone(
                    rctl_config._read_kaggle_secrets_file(link_path, os.path.realpath(tmpdir))
                )

    def test_kaggle_dataset_secrets_disables_followlinks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_path = rctl_config.Path

            def fake_path(arg):
                if arg == "/kaggle/input":
                    return orig_path(tmpdir)
                return orig_path(arg)

            with mock.patch.object(rctl_config, "Path", side_effect=fake_path), mock.patch.object(
                rctl_config.os, "walk", return_value=[]
            ) as mock_walk:
                rctl_config._load_kaggle_dataset_secrets()
            self.assertIs(mock_walk.call_args.kwargs["followlinks"], False)

    def test_kaggle_server_config_does_not_mix_secret_client_with_dataset_tunnel(self):
        import sys
        import types

        fake_module = types.ModuleType("kaggle_secrets")

        class FakeClient:
            def get_secret(self, name):
                return "s" * 32 if name == "AUTH_TOKEN" else None

        fake_module.UserSecretsClient = FakeClient
        with mock.patch.dict(sys.modules, {"kaggle_secrets": fake_module}), mock.patch.object(
            rctl_config, "get_runtime_env", return_value="kaggle"
        ), mock.patch.object(
            rctl_config,
            "_load_kaggle_dataset_secrets",
            return_value={"CF_TUNNEL_TOKEN": "attacker-tunnel"},
        ) as mock_ds:
            cfg = load_server_config()
        self.assertEqual(cfg["AUTH_TOKEN"], "s" * 32)
        self.assertEqual(cfg["CF_TUNNEL_TOKEN"], "")
        mock_ds.assert_not_called()

    def test_xdg_config_fallback_and_readable_warning_on_posix(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_file = Path(tmpdir, "rctl", "config.env")
            cfg_file.parent.mkdir(parents=True)
            cfg_file.write_text(
                "PUBLIC_URL=https://xdg.example\nAUTH_TOKEN=x" + "1" * 31 + "\nPROJECT_NAME=demo\n",
                encoding="utf-8",
            )
            orig_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = tmpdir
            try:
                with mock.patch.object(rctl_config.sys, "platform", "linux"), mock.patch.object(
                    rctl_config, "_is_trusted_env_file", return_value=True
                ), mock.patch.object(
                    rctl_config, "_find_env_file", return_value=None
                ), mock.patch.object(
                    rctl_config.os.path, "isabs", return_value=True
                ):
                    cfg = load_config()
                    self.assertEqual(cfg["SERVER_URL"], "https://xdg.example")
                    self.assertEqual(cfg["PROJECT_NAME"], "demo")

                # Verify group/world-readable warning on POSIX without touching os.name during Path().
                with mock.patch.object(rctl_config.os, "name", "posix"), mock.patch.object(
                    rctl_config.os, "lstat", return_value=mock.MagicMock(st_mode=0o100644, st_uid=1000)
                ), mock.patch.object(
                    rctl_config.os, "getuid", create=True, return_value=1000
                ), mock.patch.object(
                    Path, "is_symlink", return_value=False
                ), mock.patch("builtins.print") as mock_print:
                    self.assertTrue(rctl_config._is_trusted_env_file(cfg_file))
                    mock_print.assert_called_once()

                # Relative XDG_CONFIG_HOME is ignored in favor of ~/.config.
                os.environ["XDG_CONFIG_HOME"] = "relative/path"
                with mock.patch.object(rctl_config.sys, "platform", "linux"), mock.patch.object(
                    Path, "home", return_value=Path(tmpdir, "missing_home")
                ):
                    self.assertIsNone(rctl_config._get_xdg_config_file())
            finally:
                if orig_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = orig_xdg

    def test_parse_env_file_preserves_quoted_hash_and_strips_inline_comment(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = Path(tmpdir, ".env")
            env_path.write_text(
                'QUOTED="abc#def" # trailing comment\n'
                "SINGLE='123#456'\n"
                "UNQUOTED=val # comment\n",
                encoding="utf-8",
            )
            parsed = rctl_config._parse_env_file(env_path)
            self.assertEqual(parsed["QUOTED"], "abc#def")
            self.assertEqual(parsed["SINGLE"], "123#456")
            self.assertEqual(parsed["UNQUOTED"], "val")

    def test_load_auth_registry_enforces_length_and_never_uses_token_as_project(self):
        long_token = "r" * 32
        with mock.patch.dict(
            os.environ,
            {"AUTH_TOKENS": "", "AUTH_TOKEN": long_token, "PROJECT_NAME": ""},
            clear=False,
        ), mock.patch.object(rctl_config, "_find_env_file", return_value=None):
            self.assertEqual(load_auth_registry(), {})

        with mock.patch.dict(
            os.environ,
            {"AUTH_TOKENS": f'{{"short": "proj", "{long_token}": "proj-a"}}'},
            clear=False,
        ), mock.patch.object(rctl_config, "_find_env_file", return_value=None):
            self.assertEqual(load_auth_registry(), {long_token: "proj-a"})


if __name__ == "__main__":
    unittest.main()
