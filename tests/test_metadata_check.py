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
    "examples/WebServerDemo.cpp", "package.json", "package-lock.json",
    "include/ailee/protocol/RuntimeProtocol.hpp", "api/routers/v37.py",
    "src/ailee/protocol/RuntimeProtocol.cpp", "README.md", "requirements.txt", "LICENSE"
)
RUNTIME = "src/ailee/protocol/RuntimeProtocol.cpp"


class MetadataCheckTests(unittest.TestCase):
    def check_script(self, replacement=None, other=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in FILES:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            if replacement is not None:
                (root / RUNTIME).write_text(replacement, encoding="utf-8")
            if other is not None:
                name, before, after = other
                file = root / name
                original = file.read_text()
                self.assertIn(before, original, f"Mutation target missing in {name}")
                file.write_text(original.replace(before, after, 1))
            return subprocess.run(["bash", str(SCRIPT)], cwd=root, text=True,
                                  capture_output=True, check=False)

    def test_real_repository_with_duplicate_matching_versions(self):
        result = self.check_script()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_conflicting_runtime_versions_rejected(self):
        result = self.check_script('state.version = "38.0.0";\nstate.version = "39.1.0";\n')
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

    def test_lockfile_root_package_drift_rejected(self):
        result = self.check_script(other=("package-lock.json", '"version": "39.1.0"', '"version": "38.0.0"'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CONFLICTING", result.stdout)

    def test_cmake_fallback_drift_rejected(self):
        result = self.check_script(other=("CMakeLists.txt", 'set(AILEE_PROTOCOL_VERSION "39.1.0")', 'set(AILEE_PROTOCOL_VERSION "38.0.0")'))
        self.assertNotEqual(result.returncode, 0)

    def test_runtime_header_drift_rejected(self):
        result = self.check_script(other=("include/ailee/protocol/RuntimeProtocol.hpp", 'version{"39.1.0"}', 'version{"38.0.0"}'))
        self.assertNotEqual(result.returncode, 0)

    def test_legacy_status_drift_rejected(self):
        result = self.check_script(other=("api/routers/v37.py", '"version": "39.1.0"', '"version": "38.0.0"'))
        self.assertNotEqual(result.returncode, 0)
