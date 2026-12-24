"""Regression for the actual metadata checker, with isolated source fixtures."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/check-metadata.sh"
FILES = (
    "CMakeLists.txt", "pyproject.toml", "CITATION.cff", "api/config.py",
    "examples/WebServerDemo.cpp", "package.json",
    "src/ailee/protocol/RuntimeProtocol.cpp", "README.md", "requirements.txt", "LICENSE"
)
RUNTIME = "src/ailee/protocol/RuntimeProtocol.cpp"


class MetadataCheckTests(unittest.TestCase):
    def check_script(self, replacement=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in FILES:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            if replacement is not None:
                (root / RUNTIME).write_text(replacement, encoding="utf-8")
            return subprocess.run(["bash", str(SCRIPT)], cwd=root, text=True,
                                  capture_output=True, check=False)

    def test_real_repository_with_duplicate_matching_versions(self):
        result = self.check_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_conflicting_runtime_versions_rejected(self):
        result = self.check_script('state.version = "38.0.0";\nstate.version = "39.0.0";\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CONFLICTING", result.stdout)

    def test_missing_runtime_version_rejected(self):
        result = self.check_script("// no assignment\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NOT_FOUND_OR_INVALID", result.stdout)

    def test_malformed_second_assignment_rejected(self):
        result = self.check_script('state.version = "38.0.0";\nstate.version = "invalid";\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NOT_FOUND_OR_INVALID", result.stdout)
