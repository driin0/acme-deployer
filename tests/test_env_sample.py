"""The .env.sample is copied to .env and read by Docker Compose or by
`docker run --env-file`. The latter keeps everything after the '=' as the
value, and Compose does the same when nothing precedes a '#' — so a comment on
an assignment line becomes the setting. These tests read the sample that way.
"""
import importlib
import re
from pathlib import Path

SAMPLE = Path(__file__).resolve().parent.parent / ".env.sample"

# `KEY=value`, or the same commented out for the reader to enable.
_ASSIGNMENT = re.compile(r"^(#\s*)?([A-Z][A-Z0-9_]*)=(.*)$")


def _assignments():
    for number, line in enumerate(SAMPLE.read_text(encoding="utf-8").splitlines(), 1):
        match = _ASSIGNMENT.match(line.strip())
        if match:
            yield number, match.group(1) is not None, match.group(2), match.group(3)


def test_no_assignment_carries_a_comment():
    offending = [f"line {n}: {name}" for n, _, name, value in _assignments() if "#" in value]
    assert offending == []


def test_sample_with_only_the_keys_filled_in_starts(monkeypatch, tmp_path):
    # What the README tells you to do: copy it, paste the two keys, start.
    for _, commented_out, name, value in _assignments():
        if not commented_out:
            monkeypatch.setenv(name, value)
    monkeypatch.setenv("ACME_SECRET_KEY", "Paf8MDLaz38aqWA2ik8xsygZu0aIbHyhX2o2E76r7tM=")
    monkeypatch.setenv("SESSION_SECRET_KEY", "test-real-secret-" + "x" * 40)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    import app.main
    importlib.reload(app.main)
