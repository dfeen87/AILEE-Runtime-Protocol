"""The shared API authentication layer must not log credential fragments."""
import asyncio
import logging

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from api import auth


def test_auth_never_logs_credential_prefixes(monkeypatch, caplog):
    key = "f17a93c0" + "d" * 56
    attempted = "badcaf42" + "wrong"
    monkeypatch.delenv("AILEE_API_KEY", raising=False)
    monkeypatch.setattr(auth, "_api_key", None)
    monkeypatch.setattr(auth.secrets, "token_hex", lambda n: key)
    with caplog.at_level(logging.WARNING, logger=auth.logger.name):
        assert auth.init_api_key() == key
        credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=attempted)
        with pytest.raises(HTTPException) as exc:
            asyncio.run(auth.verify_api_key(credentials))
        assert exc.value.status_code == 401
    assert key[:8] not in caplog.text
    assert attempted[:8] not in caplog.text


@pytest.mark.parametrize("key,attempt,accepted", [
    ("ascii-key", "ascii-key", True),
    ("ascii-key", "\u00e9", False),
    ("\u00e9", "\u00e9", True),
    ("\u00e9", "e\u0301", False),
    ("\ud800", "\ud800", True),
    ("\ud800", "\ud801", False),
])
def test_bearer_exact_comparison_handles_unicode(monkeypatch, key, attempt, accepted):
    monkeypatch.setattr(auth, "_api_key", key)
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=attempt)
    if accepted:
        assert asyncio.run(auth.verify_api_key(credentials)) == attempt
    else:
        with pytest.raises(HTTPException) as exc:
            asyncio.run(auth.verify_api_key(credentials))
        assert exc.value.status_code == 401
