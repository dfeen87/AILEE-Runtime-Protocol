"""Regression for the actual metadata checker, historical pins, independent SDK/verifier versions, and Phase 43 spec parity."""
import re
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
    "src/ailee/protocol/RuntimeProtocol.cpp", "src/build/BuildInfo.cpp", "README.md",
    "requirements.txt", "LICENSE"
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
                    path.write_text(text.replace("51.0.0", consistent_version), encoding="utf-8")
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
        self.assertIn("All version numbers match: 51.0.0", result.stdout)

    def test_consistent_but_historical_version_rejected(self):
        for hist in ("42.0.0", "43.0.0", "44.0.0", "47.0.0", "48.0.0", "50.0.0"):
            result = self.check_script(consistent_version=hist)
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
            self.assertIn("v50.0.0", text)
            self.assertIn("v48.0.0", text)
            self.assertIn("v47.0.0", text)
            self.assertIn("v44.0.0", text)
            self.assertIn("v43.0.0", text)
            self.assertIn("v42.0.0", text)
            self.assertIn("v41.0.0", text)
            self.assertIn("v40.0.0", text)
        self.assertIn("Historical release candidate: 50.0.0", release)
        self.assertIn("Historical release candidate: 48.0.0", release)
        self.assertIn("Historical release candidate: 47.0.0", release)
        self.assertIn("Historical release candidate: 44.0.0", release)
        self.assertIn("Historical release candidate: 43.0.0", release)
        self.assertIn("Historical release candidate: 42.0.0", release)
        self.assertIn("Historical release candidate: 41.0.0", release)
        self.assertIn("Historical release candidate: 40.0.0", release)
        self.assertIn("a48d1cbc8f2295895fc4fec31a829018cee80ea3", phase41a)
        self.assertIn("3a194bb34ab5f3aa2e2a36e6d30b1ff919594047", phase41d)
        self.assertIn("EXPECTED=3a194bb34ab5f3aa2e2a36e6d30b1ff919594047", phase41d_build)
        self.assertIn("ailee-vcp-grant-v1", phase41f)
        self.assertIn("vcp-exec-receipt-v1", phase41d)
        self.assertIn("ambient-vcp-v4-hybrid-auth", phase42a)

    def test_sdk_and_verifier_version_tracks_independent_of_repo_release(self):
        sdk_pyproject = (ROOT / "sdk/ailee-interop/pyproject.toml").read_text(encoding="utf-8")
        sdk_init = (ROOT / "sdk/ailee-interop/ailee_interop/__init__.py").read_text(encoding="utf-8")
        rust_cargo = (ROOT / "sdk/ailee-verify/Cargo.toml").read_text(encoding="utf-8")
        wire_spec = (ROOT / "spec/v1/WIRE_SPEC_V1.md").read_text(encoding="utf-8")
        sdk_version = re.search(r'(?m)^version = "(1\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"$', sdk_pyproject)
        self.assertIsNotNone(sdk_version, "SDK must retain stable v1 compatibility")
        self.assertIn(f'__version__ = "{sdk_version.group(1)}"', sdk_init)
        dockerfile = (ROOT / "sdk/ailee-interop/Dockerfile").read_text(encoding="utf-8")
        self.assertIn(f'org.opencontainers.image.version="{sdk_version.group(1)}"', dockerfile)
        # The standalone verifier intentionally advances to major 2 for the
        # service research interface. The interop SDK stays major 1, the
        # Runtime remains independently versioned, and Wire Spec v1 is frozen.
        rust_version = re.search(r'(?m)^version = "(2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"$', rust_cargo)
        self.assertIsNotNone(rust_version, "Rust verifier must retain its intended stable major-version 2 track")
        rust_lock = (ROOT / "sdk/ailee-verify/Cargo.lock").read_text(encoding="utf-8")
        locked_versions = re.findall(r'(?m)^\[\[package\]\]\nname = "ailee-verify"\nversion = "([^"\n]+)"$', rust_lock)
        self.assertEqual(locked_versions, [rust_version.group(1)], "Verifier manifest and lockfile must agree")
        rust_readme = (ROOT / "sdk/ailee-verify/README.md").read_text(encoding="utf-8")
        self.assertEqual(rust_readme.splitlines()[0], f"# `ailee-verify` (`v{rust_version.group(1)}`)")
        self.assertIn("anchored to `v42.0.0`", wire_spec)

    def test_phase43_spec_cddl_and_error_code_parity(self):
        err_doc = (ROOT / "spec/v1/ERROR_CODES.md").read_text(encoding="utf-8")
        codes = set()
        for py in list((ROOT / "sdk/ailee-interop/ailee_interop").glob("*.py")) + [ROOT / "conformance/v1/independent_fixture_audit.py"]:
            codes.update(re.findall(r"\b(?:ERR_[A-Z0-9_]+|HOLD_[A-Z0-9_]+|IDEMPOTENCY_CONFLICT|INCOMPLETE_HISTORY_HOLD)\b", py.read_text(encoding="utf-8")))
        missing = sorted(c for c in codes if c not in err_doc)
        self.assertEqual(missing, [], f"Error codes missing from spec/v1/ERROR_CODES.md: {missing}")

        cddl = (ROOT / "spec/v1/schema.cddl").read_text(encoding="utf-8")
        defs = re.findall(r"^([a-zA-Z0-9_-]+)\s*=", cddl, flags=re.M)
        self.assertGreaterEqual(len(defs), 57)
        self.assertEqual(len(defs), len(set(defs)), "Duplicate CDDL definitions in schema.cddl")
        for pat in re.findall(r'\.regexp\s+"((?:[^"\\]|\\.)*)"', cddl):
            re.compile(pat)
        stripped = re.sub(r";[^\n]*", "", cddl)
        stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', stripped)
        stack = []
        pairs = {"{": "}", "[": "]", "(": ")"}
        for ch in stripped:
            if ch in pairs:
                stack.append(pairs[ch])
            elif ch in pairs.values():
                self.assertTrue(stack and stack.pop() == ch, f"Unbalanced CDDL delimiter {ch}")
        self.assertEqual(stack, [], f"Unclosed CDDL delimiter: {stack}")

    def test_conflicting_runtime_versions_rejected(self):
        result = self.check_script('state.version = "38.0.0";\nstate.version = "51.0.0";\n')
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
        result = self.check_script(other=("package-lock.json", '"version": "51.0.0"', '"version": "38.0.0"'))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CONFLICTING", result.stdout)

    def test_cmake_fallback_drift_rejected(self):
        result = self.check_script(other=("CMakeLists.txt", 'set(AILEE_PROTOCOL_VERSION "51.0.0")', 'set(AILEE_PROTOCOL_VERSION "38.0.0")'))
        self.assertNotEqual(result.returncode, 0)

    def test_build_info_fallback_drift_rejected(self):
        result = self.check_script(other=(
            "src/build/BuildInfo.cpp",
            '#define AILEE_PROTOCOL_VERSION "51.0.0"',
            '#define AILEE_PROTOCOL_VERSION "44.0.0"',
        ))
        self.assertNotEqual(result.returncode, 0)

    def test_runtime_header_drift_rejected(self):
        result = self.check_script(other=("include/ailee/protocol/RuntimeProtocol.hpp", 'version{"51.0.0"}', 'version{"38.0.0"}'))
        self.assertNotEqual(result.returncode, 0)

    def test_legacy_status_drift_rejected(self):
        result = self.check_script(other=("api/routers/v37.py", '"version": "51.0.0"', '"version": "38.0.0"'))
        self.assertNotEqual(result.returncode, 0)
