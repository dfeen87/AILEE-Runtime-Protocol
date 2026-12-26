from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from pilots.execution_history.tests.operator_support import LocalOperator


@pytest.fixture
def local():
    with TemporaryDirectory() as directory:
        yield LocalOperator(Path(directory))
