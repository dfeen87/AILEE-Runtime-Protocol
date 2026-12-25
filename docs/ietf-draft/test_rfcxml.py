"""Unit and negative validation tests for the IETF RFCXML v3 draft."""
from __future__ import annotations

from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DRAFT_DIR = REPO_ROOT / "docs" / "ietf-draft"
sys.path.insert(0, str(DRAFT_DIR))
import validate_rfcxml as vr  # noqa: E402


def test_ietf_draft_xml_validates_cleanly() -> None:
    res = vr.validate_rfcxml(DRAFT_DIR / "draft-feeney-ailee-federated-idempotency-00.xml")
    assert res["valid"] is True
    assert res["rfc_version"] == "3"
    assert res["unresolved_xrefs"] == 0
    assert res["reference_count"] >= len(vr.REQUIRED_REFS)
    assert res["section_count"] >= 8


def test_dangling_xref_target_rejected(tmp_path: Path) -> None:
    src = (DRAFT_DIR / "draft-feeney-ailee-federated-idempotency-00.xml").read_text(encoding="utf-8")
    broken = src.replace('target="RFC9942"', 'target="RFC999999-MISSING"', 1)
    p = tmp_path / "broken.xml"
    p.write_text(broken, encoding="utf-8")
    with pytest.raises(vr.RfcXmlError, match="ERR_RFCXML_UNRESOLVED_XREF"):
        vr.validate_rfcxml(p, run_xml2rfc_if_available=False)


def test_missing_reference_rejected(tmp_path: Path) -> None:
    src = (DRAFT_DIR / "draft-feeney-ailee-federated-idempotency-00.xml").read_text(encoding="utf-8")
    broken = src.replace('<xref target="RFC9964"/>', "", 1).replace('anchor="RFC9964"', 'anchor="RFC9964-RENAMED"', 1)
    p = tmp_path / "missing_ref.xml"
    p.write_text(broken, encoding="utf-8")
    with pytest.raises(vr.RfcXmlError, match="ERR_RFCXML_MISSING_REFS"):
        vr.validate_rfcxml(p, run_xml2rfc_if_available=False)
