# Signed L2 transaction submission

Clients submit a version 1 transaction to the authenticated Python endpoint
at **POST /transactions/submit**. The API forwards the signed fields to the C++
runtime at **POST /api/transactions/submit**. The runtime verifies and queues
the same envelope and returns its own transaction ID.

| JSON field | Version 1 representation |
| --- | --- |
| version | Integer 1 |
| from_address | Lowercase hex of the sender's 33-byte compressed secp256k1 public key |
| to_address | Lowercase hex of a distinct 33-byte compressed secp256k1 public key |
| amount | Integer from 1 through 2,100,000,000,000,000 satoshis |
| timestamp_ms | Positive Unix timestamp in milliseconds as an integer |
| nonce | Lowercase hex of 16 bytes chosen by the signer |
| data | Optional memo of at most 1,000 UTF-8 bytes. Omission means empty bytes. |
| signature | Lowercase hex of the compact secp256k1 ECDSA signature, with 32-byte big-endian r followed by 32-byte big-endian low-S |

Sign the SHA-256 digest of the following concatenation as a prehashed ECDSA
message. The lowercase hex of that digest is the transaction ID.

1. ASCII bytes of `AILEE/L2/Transaction/v1` followed by one zero byte
2. Decoded sender and recipient keys, in that order
3. Amount and timestamp as separate unsigned 64-bit big-endian integers
4. Decoded 16-byte nonce
5. Memo length as an unsigned 16-bit big-endian integer, followed by the UTF-8 memo

Clients using alias addresses, implicit timestamps, detached public keys or
the previous signature format must move to version 1. The submission
endpoints reject those legacy fields and caller-supplied transaction IDs.

Admission accepts timestamps up to five minutes old and up to 15 seconds into
the future. A running node rejects a repeated ID during its admission window,
including after block processing. The pending queue is bounded. The producer
moves verified entries into its in-memory confirmation history and skips
expired entries. Replay tracking is local to one process and ends on restart.
The Python database records the submission. Its pending response asserts
mempool acceptance. Confirmation in this queue is local block processing.
