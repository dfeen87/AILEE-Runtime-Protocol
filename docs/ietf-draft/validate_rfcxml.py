#!/usr/bin/env python3
"""Validate RFCXML v3 structure, cross-references, citations, and epistemic non-claims."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

REQUIRED_REFS = {
    "RFC2119",
    "RFC8174",
    "RFC8446",
    "RFC8949",
    "RFC9052",
    "RFC9162",
    "RFC9679",
    "RFC9942",
    "RFC9943",
    "RFC9964",
    "FIPS204",
    "I-D.ietf-scitt-scrapi",
    "C2SP-TLOG-WITNESS",
    "I-D.nikolaichuk-scitt-continuity-receipts",
}

REQUIRED_EPISTEMIC_MARKERS = (
    "private_workload_verified = false",
    "independence_proven",
    "TERMINAL_HOLD",
    "IDEMPOTENCY_CONFLICT",
)


class RfcXmlError(ValueError):
    """Raised when RFCXML v3 structural, reference, or epistemic checks fail."""


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1]


def validate_rfcxml(
    xml_path: str | Path,
    *,
    run_xml2rfc_if_available: bool = True,
    require_xml2rfc: bool = False,
) -> dict:
    p = Path(xml_path).resolve()
    raw = p.read_text(encoding="utf-8")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise RfcXmlError(f"ERR_XML_PARSE: {exc}") from exc

    if _local_tag(root.tag) != "rfc":
        raise RfcXmlError(f"ERR_RFCXML_ROOT: expected <rfc>, got <{_local_tag(root.tag)}>")
    if root.attrib.get("version") != "3":
        raise RfcXmlError("ERR_RFCXML_VERSION: <rfc version='3'> required (RFC 7991)")
    doc_name = root.attrib.get("docName", "")
    if not doc_name.startswith("draft-"):
        raise RfcXmlError(f"ERR_RFCXML_DOCNAME: invalid docName {doc_name!r}")

    top_children = {_local_tag(c.tag): c for c in root}
    for req_top in ("front", "middle", "back"):
        if req_top not in top_children:
            raise RfcXmlError(f"ERR_RFCXML_SECTION: missing <{req_top}> element")

    front = top_children["front"]
    front_tags = {_local_tag(c.tag) for c in front}
    for req_f in ("title", "author", "date", "abstract"):
        if req_f not in front_tags:
            raise RfcXmlError(f"ERR_RFCXML_FRONT: missing <{req_f}> in <front>")

    anchors: set[str] = set()
    ref_anchors: set[str] = set()
    xref_targets: list[str] = []
    section_count = 0

    for elem in root.iter():
        tname = _local_tag(elem.tag)
        anc = elem.attrib.get("anchor")
        if anc is not None:
            if not anc or anc in anchors:
                raise RfcXmlError(f"ERR_RFCXML_ANCHOR: empty or duplicate anchor {anc!r}")
            anchors.add(anc)
            if tname == "reference":
                ref_anchors.add(anc)
        if tname == "xref":
            tgt = elem.attrib.get("target")
            if not tgt:
                raise RfcXmlError("ERR_RFCXML_XREF: <xref> missing target attribute")
            xref_targets.append(tgt)
        if tname == "section":
            section_count += 1

    if section_count < 6:
        raise RfcXmlError(f"ERR_RFCXML_SECTIONS: expected >= 6 sections, found {section_count}")

    unresolved = sorted(set(xref_targets) - anchors)
    if unresolved:
        raise RfcXmlError(f"ERR_RFCXML_UNRESOLVED_XREF: dangling targets {unresolved}")

    missing_refs = sorted(REQUIRED_REFS - ref_anchors)
    if missing_refs:
        raise RfcXmlError(f"ERR_RFCXML_MISSING_REFS: missing required references {missing_refs}")

    for marker in REQUIRED_EPISTEMIC_MARKERS:
        if marker not in raw:
            raise RfcXmlError(f"ERR_EPISTEMIC_MISSING: draft missing required invariant marker {marker!r}")

    xml2rfc_ran = False
    if run_xml2rfc_if_available or require_xml2rfc:
        exe = shutil.which("xml2rfc")
        if exe is None:
            if require_xml2rfc:
                raise RfcXmlError("ERR_XML2RFC_MISSING: xml2rfc executable required")
        else:
            with tempfile.TemporaryDirectory(prefix="ailee-xml2rfc-") as td:
                proc = subprocess.run(
                    [exe, "--v3", "--text", "--html", "--no-network", "-p", td, str(p)],
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    raise RfcXmlError(f"ERR_XML2RFC: {proc.stderr.strip() or proc.stdout.strip()}")
                base = p.stem
                if not (Path(td) / f"{base}.txt").is_file() or not (Path(td) / f"{base}.html").is_file():
                    raise RfcXmlError("ERR_XML2RFC: rendered text/html outputs missing")
            xml2rfc_ran = True

    return {
        "schema": "ailee-44-rfcxml-validation-v1",
        "docName": doc_name,
        "rfc_version": "3",
        "section_count": section_count,
        "anchor_count": len(anchors),
        "reference_count": len(ref_anchors),
        "xref_count": len(xref_targets),
        "unresolved_xrefs": 0,
        "xml2rfc_ran": xml2rfc_ran,
        "valid": True,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate RFCXML v3 draft structure and references")
    ap.add_argument("--xml", default="docs/ietf-draft/draft-feeney-ailee-federated-idempotency-00.xml")
    ap.add_argument("--skip-xml2rfc", action="store_true")
    ap.add_argument("--require-xml2rfc", action="store_true")
    args = ap.parse_args(argv)
    try:
        res = validate_rfcxml(
            args.xml,
            run_xml2rfc_if_available=not args.skip_xml2rfc,
            require_xml2rfc=args.require_xml2rfc,
        )
    except RfcXmlError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    sys.stdout.write(json.dumps(res, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
