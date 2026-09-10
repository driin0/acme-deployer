"""compose.yaml as Docker Compose resolves it. Compose interpolates ${VAR} from
the environment of whatever runs it before looking at .env, and deploy tools
export generic names of their own — one in use sets PUID=1001 and PGID=1001 —
so the container user must come from names nothing else uses.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

COMPOSE = Path(__file__).resolve().parent.parent / "compose.yaml"

pytestmark = pytest.mark.skipif(shutil.which("docker") is None, reason="needs docker compose")


def _user(tmp_path, env_file, **shell):
    shutil.copy(COMPOSE, tmp_path / "compose.yaml")
    (tmp_path / ".env").write_text(env_file)
    env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", str(tmp_path)), **shell}
    result = subprocess.run(
        ["docker", "compose", "config", "--format", "json"],
        cwd=tmp_path, env=env, capture_output=True, text=True, check=True,
    )
    return json.loads(result.stdout)["services"]["web"]["user"]


def test_user_exported_by_the_deploying_shell_is_ignored(tmp_path):
    assert _user(tmp_path, "TRUSTED_HOSTS=localhost\n", PUID="1001", PGID="1001") == "1000:1000"


def test_user_comes_from_env_file(tmp_path):
    env_file = "ACME_DEPLOYER_UID=1023\nACME_DEPLOYER_GID=1023\n"
    assert _user(tmp_path, env_file, PUID="1001", PGID="1001") == "1023:1023"


def test_env_file_without_a_user_keeps_1000(tmp_path):
    assert _user(tmp_path, "TRUSTED_HOSTS=localhost\n") == "1000:1000"
