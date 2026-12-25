"""
Transaction Router
Transaction submission and query endpoints for L2 blockchain
"""

import hashlib
import logging
import struct
import time
from datetime import datetime, timezone
from typing import List, Optional
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi import APIRouter, HTTPException, Query, Depends
from pydantic import BaseModel, ConfigDict, Field

from api.l2_client import get_ailee_client
from api.auth import verify_api_key
from api import database as db

router = APIRouter()
logger = logging.getLogger(__name__)


TRANSACTION_DOMAIN = b"AILEE/L2/Transaction/v1\x00"
MAX_AMOUNT = 2_100_000_000_000_000
MAX_AGE_MS = 300_000
MAX_FUTURE_MS = 15_000
MAX_MEMO_BYTES = 1000
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ADDRESS_PATTERN = r"^0[23][0-9a-f]{64}$"


class TransactionInput(BaseModel):
    """Version 1 signed L2 transaction envelope."""

    model_config = ConfigDict(extra="forbid", strict=True)

    version: int = Field(ge=1, le=1)
    from_address: str = Field(pattern=ADDRESS_PATTERN)
    to_address: str = Field(pattern=ADDRESS_PATTERN)
    amount: int = Field(gt=0, le=MAX_AMOUNT, description="Amount in satoshis")
    data: str = Field(default="", max_length=MAX_MEMO_BYTES)
    timestamp_ms: int = Field(gt=0, le=2**63 - 1, description="UTC Unix time in milliseconds")
    nonce: str = Field(pattern=r"^[0-9a-f]{32}$")
    signature: str = Field(pattern=r"^[0-9a-f]{128}$", description="Low-S compact secp256k1 signature")


class TransactionResponse(BaseModel):
    """Response model for submitted transaction"""
    tx_hash: str = Field(..., description="Transaction hash")
    from_address: str = Field(..., description="Sender address")
    to_address: str = Field(..., description="Recipient address")
    amount: int = Field(..., description="Amount transferred")
    status: str = Field(..., description="Transaction status")
    block_height: Optional[int] = Field(None, description="Block height (if confirmed)")
    timestamp: str = Field(..., description="Transaction timestamp (ISO 8601)")


class TransactionQuery(BaseModel):
    """Transaction query response model"""
    tx_hash: str = Field(..., description="Transaction hash")
    from_address: str = Field(..., description="Sender address")
    to_address: str = Field(..., description="Recipient address")
    amount: int = Field(..., description="Amount transferred")
    status: str = Field(..., description="Transaction status")
    block_height: Optional[int] = Field(None, description="Block height (if confirmed)")
    data: Optional[str] = Field(None, description="Transaction data/memo")
    timestamp: str = Field(..., description="Transaction timestamp (ISO 8601)")


class TransactionListResponse(BaseModel):
    """Response model for transaction list"""
    transactions: List[TransactionQuery]
    total_count: int = Field(..., description="Total number of transactions", ge=0)
    page: int = Field(..., description="Current page number", ge=1)
    page_size: int = Field(..., description="Number of items per page", ge=1)


def _transaction_digest(tx: TransactionInput) -> bytes:
    from_key = bytes.fromhex(tx.from_address)
    to_key = bytes.fromhex(tx.to_address)
    try:
        memo = tx.data.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise HTTPException(status_code=422, detail="Memo must be valid UTF-8") from exc
    if len(memo) > MAX_MEMO_BYTES:
        raise HTTPException(status_code=422, detail="Memo exceeds UTF-8 byte limit")

    envelope = (
        TRANSACTION_DOMAIN + from_key + to_key
        + struct.pack(">QQ", tx.amount, tx.timestamp_ms)
        + bytes.fromhex(tx.nonce) + struct.pack(">H", len(memo)) + memo
    )
    digest = hashlib.sha256(envelope).digest()

    signature = bytes.fromhex(tx.signature)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 0 < r < SECP256K1_ORDER or not 0 < s <= SECP256K1_ORDER // 2:
        raise HTTPException(status_code=401, detail="Invalid compact transaction signature")
    try:
        signer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), from_key)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), to_key)
        signer.verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    except (ValueError, InvalidSignature) as exc:
        raise HTTPException(status_code=401, detail="Invalid transaction signature or address") from exc
    return digest


@router.post("/submit", response_model=TransactionResponse)
async def submit_transaction(
    tx: TransactionInput,
    api_key: str = Depends(verify_api_key),
):
    """Submit a version 1 signed envelope to the authoritative L2 mempool."""
    if tx.from_address == tx.to_address:
        raise HTTPException(status_code=400, detail="Cannot send transaction to the same address")
    now_ms = time.time_ns() // 1_000_000
    if not now_ms - MAX_AGE_MS <= tx.timestamp_ms <= now_ms + MAX_FUTURE_MS:
        raise HTTPException(status_code=422, detail="Transaction timestamp outside admission window")

    tx_hash = _transaction_digest(tx).hex()
    timestamp = datetime.fromtimestamp(tx.timestamp_ms / 1000, tz=timezone.utc).isoformat(
        timespec="milliseconds"
    )
    client = get_ailee_client()
    cpp_response = await client.submit_transaction(tx.model_dump())
    if cpp_response and cpp_response.get("status") == "replay":
        raise HTTPException(status_code=409, detail="Transaction already submitted")
    if not cpp_response or cpp_response.get("status") != "accepted" or cpp_response.get("tx_hash") != tx_hash:
        raise HTTPException(status_code=503, detail="C++ mempool did not acknowledge the signed transaction")

    tx_data = {
        "tx_hash": tx_hash,
        "from_address": tx.from_address,
        "to_address": tx.to_address,
        "amount": tx.amount,
        "timestamp": timestamp,
        "status": "pending",
        "data": tx.data,
    }
    try:
        await db.insert_transaction(tx_data)
    except Exception:
        logger.exception("Could not persist accepted transaction %s", tx_hash)
        raise HTTPException(status_code=500, detail="Failed to persist accepted transaction")

    return TransactionResponse.model_validate(tx_data)


@router.get("/hash/{tx_hash}", response_model=TransactionQuery)
async def get_transaction(tx_hash: str):
    """
    Get Transaction by Hash
    
    Retrieves a transaction by its hash from the L2 blockchain.
    
    Args:
        tx_hash: Transaction hash to query
        
    Returns:
        Transaction details if found
    """
    try:
        # Query transaction from database
        tx_data = await db.get_transaction_by_hash(tx_hash)
        
        if tx_data:
            return TransactionQuery(
                tx_hash=tx_data["tx_hash"],
                from_address=tx_data["from_address"],
                to_address=tx_data["to_address"],
                amount=tx_data["amount"],
                status=tx_data["status"],
                block_height=tx_data.get("block_height"),
                data=tx_data.get("data"),
                timestamp=tx_data["timestamp"]
            )
        
        raise HTTPException(
            status_code=404,
            detail=f"Transaction not found: {tx_hash}"
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Failed to get transaction: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="Failed to get transaction"
        )


@router.get("/address/{address}", response_model=TransactionListResponse)
async def get_transactions_by_address(
    address: str,
    page: int = Query(default=1, ge=1, description="Page number"),
    page_size: int = Query(default=10, ge=1, le=100, description="Items per page")
):
    """
    Get Transactions by Address
    
    Retrieves all transactions for a specific address (sent or received).
    
    Args:
        address: Address to query
        page: Page number for pagination
        page_size: Number of items per page
        
    Returns:
        List of transactions involving the address
    """
    try:
        # Query transactions from database
        transactions_data, total_count = await db.get_transactions_by_address(
            address, page, page_size
        )
        
        # Convert to response model
        transactions = [
            TransactionQuery(
                tx_hash=tx["tx_hash"],
                from_address=tx["from_address"],
                to_address=tx["to_address"],
                amount=tx["amount"],
                status=tx["status"],
                block_height=tx.get("block_height"),
                data=tx.get("data"),
                timestamp=tx["timestamp"]
            )
            for tx in transactions_data
        ]
        
        return TransactionListResponse(
            transactions=transactions,
            total_count=total_count,
            page=page,
            page_size=page_size
        )
        
    except Exception as e:
        logger.error(f"Failed to get transactions for address: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="Failed to get transactions"
        )


@router.get("/list", response_model=TransactionListResponse)
async def list_transactions(
    page: int = Query(default=1, ge=1, description="Page number"),
    page_size: int = Query(default=10, ge=1, le=100, description="Items per page"),
    status: Optional[str] = Query(default=None, description="Filter by status (pending, confirmed, failed)")
):
    """
    List All Transactions
    
    Retrieves a paginated list of all transactions in the L2 blockchain.
    
    Args:
        page: Page number for pagination
        page_size: Number of items per page
        status: Optional status filter
        
    Returns:
        Paginated list of transactions
    """
    try:
        # Query transactions from database
        transactions_data, total_count = await db.get_transactions(
            page, page_size, status
        )
        
        # Convert to response model
        transactions = [
            TransactionQuery(
                tx_hash=tx["tx_hash"],
                from_address=tx["from_address"],
                to_address=tx["to_address"],
                amount=tx["amount"],
                status=tx["status"],
                block_height=tx.get("block_height"),
                data=tx.get("data"),
                timestamp=tx["timestamp"]
            )
            for tx in transactions_data
        ]
        
        return TransactionListResponse(
            transactions=transactions,
            total_count=total_count,
            page=page,
            page_size=page_size
        )
        
    except Exception as e:
        logger.error(f"Failed to list transactions: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="Failed to list transactions"
        )
