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
    def check_script(self, replacement=None, other=None, consistent_version=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in FILES:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            if consistent_version is not None:
                for name in FILES:
                    path = root / name
                    text = path.read_text(encoding="utf-8")
                    path.write_text(text.replace("42.0.0", consistent_version), encoding="utf-8")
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
        self.assertIn("All version numbers match: 42.0.0", result.stdout)

    def test_consistent_but_historical_version_rejected(self):
        result = self.check_script(consistent_version="41.0.0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Version mismatch detected", result.stdout)

    def test_historical_release_records_and_protocol_identifiers_remain(self):
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        release = (ROOT / "docs/RELEASE.md").read_text(encoding="utf-8")
        phase41a = (ROOT / "live-observer/research/phase41a/recovery.py").read_text(encoding="utf-8")
        phase41f = (ROOT / "live-observer/research/phase41f/contract.py").read_text(encoding="utf-8")
        phase41d = (ROOT / "live-observer/research/phase41d/contract.py").read_text(encoding="utf-8")
        phase41d_build = (ROOT / "live-observer/research/phase41d/build_native.sh").read_text(encoding="utf-8")
        phase42a = (ROOT / "live-observer/research/phase42a/transport.py").read_text(encoding="utf-8")

        for text in (changelog, readme):
            self.assertIn("v41.0.0", text)
            self.assertIn("v40.0.0", text)
        self.assertIn("Historical release candidate: 41.0.0", release)
        self.assertIn("Historical release candidate: 40.0.0", release)
        self.assertIn("a48d1cbc8f2295895fc4fec31a829018cee80ea3", phase41a)
        self.assertIn("3a194bb34ab5f3aa2e2a36e6d30b1ff919594047", phase41d)
        self.assertIn("EXPECTED=3a194bb34ab5f3aa2e2a36e6d30b1ff919594047", phase41d_build)
        self.assertIn("ailee-vcp-grant-v1", phase41f)
        self.assertIn("vcp-exec-receipt-v1", phase41d)
        self.assertIn("ambient-vcp-v4-hybrid-auth", phase42a)

    def test_conflicting_runtime_versions_rejected(self):
        result = self.check_script('state.version = "38.0.0";\nstate.version = "42.0.0";\n')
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
        result = self.check_script(other=("package-lock.json", '"version": "42.0.0"', '"version": "38.0.0"'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CONFLICTING", result.stdout)

    def test_cmake_fallback_drift_rejected(self):
        result = self.check_script(other=("CMakeLists.txt", 'set(AILEE_PROTOCOL_VERSION "42.0.0")', 'set(AILEE_PROTOCOL_VERSION "38.0.0")'))
        self.assertNotEqual(result.returncode, 0)

    def test_runtime_header_drift_rejected(self):
        result = self.check_script(other=("include/ailee/protocol/RuntimeProtocol.hpp", 'version{"42.0.0"}', 'version{"38.0.0"}'))
        self.assertNotEqual(result.returncode, 0)

    def test_legacy_status_drift_rejected(self):
        result = self.check_script(other=("api/routers/v37.py", '"version": "42.0.0"', '"version": "38.0.0"'))
        self.assertNotEqual(result.returncode, 0)
