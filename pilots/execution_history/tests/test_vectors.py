"""Independent reference arithmetic, actual Node calls and exact public CBOR."""

import json

import pytest

from pilots.execution_history import producer, vectors
from pilots.execution_history.profile import ARTIFACT, canonical, check_history


def test_public_matrix_reproduces_every_byte_and_python_verdict():
    generated = vectors.files()
    assert set(generated) == {path.name for path in vectors.DESTINATION.iterdir()}
    for name, value in generated.items():
        assert value == (vectors.DESTINATION / name).read_bytes(), name
    manifest = json.loads(generated["manifest.json"])
    for case in manifest["cases"]:
        raw = generated[case["case"] + ".cbor"]
        if case["assertions"] == "ok":
            check_history(canonical(raw), vectors.HISTORY)
        else:
            with pytest.raises(ValueError):
                check_history(canonical(raw), vectors.HISTORY)


def test_every_public_maximum_input_matches_real_node_and_reference_bytes():
    history = canonical((vectors.DESTINATION / "max-events.cbor").read_bytes())
    for event, pair in zip(history["events"], vectors.PAIRS, strict=True):
        data, expected = vectors.reference(*pair)
        assert data == event["grant"]["request"]["input"]
        version, actual = producer._execute(ARTIFACT, data)
        assert actual == expected == event["receipt"]["output"]
        assert event["receipt"]["node_version"] == vectors.LABEL
        assert version.split(".")[0] in ("20", "22", "24", "26")
