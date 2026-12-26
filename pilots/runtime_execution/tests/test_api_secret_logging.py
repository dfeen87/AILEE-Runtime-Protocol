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
