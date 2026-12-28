import pytest
from pilots.mainnet import chain_view as cv
from . import interchange as i, lab, vectors


@pytest.fixture(scope="module")
def fixture(tmp_path_factory):
    root = tmp_path_factory.mktemp("audit")
    case = lab.cohort(root, 3)
    slot = root/"slot"
    slot.mkdir(mode=0o700)
    return case, lab.consent(case, slot)[0]


@pytest.mark.parametrize("attack", vectors.NATIVE+vectors.SIGNED)
def test_resigned_contradictions(fixture, attack):
    plan, pins, raw = vectors.issue(*fixture, attack)
    with pytest.raises(cv.ViewRefused):
        i.verify_package(plan, *pins, raw)


def test_parent_link(tmp_path):
    (tmp_path/"file").write_bytes(b"x")
    (tmp_path/"link").symlink_to(tmp_path)
    with pytest.raises((OSError, cv.ViewRefused)):
        i.read_file(tmp_path/"link"/"file", 10)
