"""Server-bound adapter for the single-add and versioned catalog histories."""
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from pilots.execution_history import operator, producer
from pilots.execution_history.profile import MAX_BYTES, PilotError, require
from pilots.runtime_execution import catalog_operator, journal


def _absolute(value: str) -> Path:
    path = Path(value)
    if not value or not path.is_absolute():
        raise ValueError("absolute configured path required")
    return path


def _check_state(path: Path) -> None:
    directory = path.parent.lstat()
    info = path.lstat()
    if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
            or stat.S_IMODE(directory.st_mode) != 0o700):
        raise ValueError("unsafe state directory")
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError("unsafe state file")


@dataclass(frozen=True)
class ExecutionService:
    state: Path
    executor: producer.Executor
    catalog: bool = False

    def execute(self, grant: bytes) -> bytes:
        require(type(grant) is bytes and 0 < len(grant) <= MAX_BYTES, "INVALID_GRANT")
        _check_state(self.state)
        if self.catalog:
            return journal.dispatch(self.state, grant, self.executor)
        return producer.dispatch(self.state, self.executor.scope.history_id, grant, self.executor)


def from_config(config: Mapping[str, str]) -> ExecutionService:
    """Load immutable server pins once; never initialize or replace the journal."""
    trust = _absolute(config["AILEE_RUNTIME_TRUST"])
    key = _absolute(config["AILEE_RUNTIME_EXECUTOR_KEY"])
    supplied_state = _absolute(config["AILEE_RUNTIME_STATE"])
    state = supplied_state.parent.resolve(strict=True) / supplied_state.name
    _check_state(state)
    mode = config.get("AILEE_RUNTIME_PROFILE", "single-add")
    if mode not in ("single-add", "catalog-v1"):
        raise ValueError("unsupported runtime profile")
    catalog = mode == "catalog-v1"
    loader = catalog_operator if catalog else operator
    scope, _ = loader.load_trust(trust, config["AILEE_RUNTIME_TRUST_SHA256"])
    require(scope.history_id is not None, "OPERATOR_REQUIRED")
    executor = producer.Executor(scope, operator.load_key(key, scope.executor))
    with producer._transaction(state) as db:
        if catalog:
            journal._load(db, scope.history_id, scope)
        else:
            producer._load(db, scope.history_id, scope)
    return ExecutionService(state, executor, catalog)
