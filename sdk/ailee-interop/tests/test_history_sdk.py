"""Compatibility, portable package assets, and installed history SDK smoke."""
import hashlib
from importlib import resources
import json
import os
from pathlib import Path
import shutil

import pytest

from ailee_interop import __version__
from ailee_interop.cli import main


def test_history_version_and_legacy_cli(capsys):
    assert __version__ == "1.1.0"
    with pytest.raises(SystemExit) as result:
        main(["--version"])
    assert result.value.code == 0
    assert "ailee-interop 1.1.0" in capsys.readouterr().out
    with pytest.raises(SystemExit) as result:
        main(["--help"])
    assert result.value.code == 0
    help_text = capsys.readouterr().out
    for name in ["keygen", "verify-wire", "verify-public-bundle", "verify-opening",
                 "analyze-manifests", "conformance", "history"]:
        assert name in help_text


def test_packaged_snapshot_matches_manifest():
    package = resources.files("ailee_interop")
    manifest = json.loads(package.joinpath("_history_v47", "source_manifest.json").read_text())
    assert manifest["source_commit"] == "8078e9c0f6b24f661d1c7bba4d4c9f72ed35eac6"
    assert len(manifest["files"]) == 19
    for entry in manifest["files"]:
        path = package.joinpath(*Path(entry["packaged"]).parts[1:])
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["packaged_sha256"]
    # In a repository checkout, ensure the released pilots have not drifted.
    repo = Path(__file__).resolve().parents[3]
    if (repo / "pilots/interchange/contract.py").is_file():
        for entry in manifest["files"]:
            assert hashlib.sha256((repo / entry["source"]).read_bytes()).hexdigest() == entry["source_sha256"]


def test_installed_history_roundtrip():
    if not (os.environ.get("AILEE_VERIFY_BIN") and shutil.which("node") and shutil.which("ailee-interop")):
        if os.environ.get("AILEE_INTEROP_REQUIRE_HISTORY_TESTS") == "1":
            pytest.fail("required installed verifier, Node.js or SDK CLI unavailable")
        pytest.skip("installed-history gate requires external verifier and Node.js")
    from smoke_history import run_smoke
    run_smoke()
