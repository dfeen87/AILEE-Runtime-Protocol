"""Opt-in execution of the fixed operator profile; no caller-selected authority."""
import os

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool
from api.auth import verify_api_key

router = APIRouter()
_MAX_GRANT_BYTES = 32768


def configure():
    enabled = os.environ.get("AILEE_RUNTIME_EXECUTION_ENABLED", "0")
    if enabled == "0":
        return None
    if enabled != "1":
        raise ValueError("invalid runtime execution opt-in")
    from pilots.runtime_execution.api_service import from_config
    return from_config(dict(os.environ))


@router.post("/runtime/execution")
async def execute(request: Request, _: str = Depends(verify_api_key)):
    service = getattr(request.app.state, "runtime_execution", None)
    if service is None:
        raise HTTPException(status_code=404, detail="Not found")
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/cbor":
        raise HTTPException(status_code=415, detail="Expected application/cbor")
    grant = bytearray()
    async for chunk in request.stream():
        if len(grant) + len(chunk) > _MAX_GRANT_BYTES:
            raise HTTPException(status_code=413, detail="Grant too large")
        grant.extend(chunk)
    from pilots.runtime_execution.api_service import PilotError
    try:
        result = await run_in_threadpool(service.execute, bytes(grant))
    except PilotError as exc:
        code = str(exc)
        if code in {"IDEMPOTENCY_CONFLICT", "UNRESOLVED_HOLD", "HISTORY_FULL"}:
            raise HTTPException(status_code=409, detail="Execution held or conflicted") from exc
        if code in {"INVALID_GRANT", "INVALID_REQUEST", "INVALID_SIGNATURE", "INVALID_INPUT", "INVALID_ID", "HISTORY_MISMATCH", "INVALID_CBOR", "UNAUTHORIZED_MODULE"}:
            raise HTTPException(status_code=403, detail="Grant rejected") from exc
        raise HTTPException(status_code=503, detail="Execution unavailable") from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Execution unavailable") from exc
    return Response(content=result, media_type="application/cbor", headers={"Cache-Control": "no-store"})
