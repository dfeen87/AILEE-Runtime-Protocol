"""Pinned engines and case locations for the two private distributions."""
import hashlib
import platform
import subprocess
from pathlib import Path

PINS = {
    ("Darwin", "arm64"): "1508259ebf757bda9a749b73780e608001855b3576f19b86200cd4d3bf6bd6a7",
    ("Linux", "aarch64"): "da0c986e78ce39c4d09387b875d2a6fd8bc0a601052050d226352d1aa94f68a8",
}


def check_engine():
    engine = Path(__file__).resolve().parent / "bin/ailee-verify"
    target = (platform.system(), platform.machine())
    if engine.is_symlink() or hashlib.sha256(engine.read_bytes()).hexdigest() != PINS.get(target):
        raise ValueError("Restore the reviewed Rust verifier for this platform before continuing.")
    version = subprocess.check_output([engine, "--version"], env={}, timeout=5).decode().strip()
    if version != "ailee-verify 2.6.0":
        raise ValueError("Restore the paired 2.6.0 verifier.")
    return version


def case_parent(name):
    base = ("Library/Application Support" if platform.system() == "Darwin" else "AILEE Cases")
    return Path.home() / base / name


def customer_launcher():
    return ("Start Connected Customer.command" if platform.system() == "Darwin"
            else './"Start Connected Customer.sh"')
