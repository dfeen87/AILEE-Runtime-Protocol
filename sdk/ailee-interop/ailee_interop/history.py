"""Public access to the bounded v47 history-interchange profile.

Parsing an envelope alone does not authenticate its evidence. Verified import
uses recipient-owned pinned trust and a separately installed Rust verifier.
This module is supported on POSIX platforms (Linux and macOS).
"""
from ._history_v47.interchange.contract import FORMAT_VERSION, InterchangeError, parse_package
from ._history_v47.interchange.exporter import export_package
from ._history_v47.interchange.importer import import_package
from ._history_v47.interchange.store import init_recipient, inspect_peer, pin_peer, register_local_trust

__all__ = [
    "FORMAT_VERSION", "InterchangeError", "parse_package", "export_package",
    "import_package", "init_recipient", "inspect_peer", "pin_peer",
    "register_local_trust",
]
