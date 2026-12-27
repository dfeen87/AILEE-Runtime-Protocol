use ailee_verify::bitcoin::{compact_bits_to_target, double_sha256};
use serde_json::{json, Value};
// Synthetic isolated easy-target headers over a dummy legacy transaction.
// These are not broadcast transactions and are never mainnet qualified.
pub fn proof(commitment: &str) -> (Value, String) {
    let bytes = hex::decode(commitment).unwrap();
    let mut tx = Vec::new();
    tx.extend(2u32.to_le_bytes());
    tx.push(1);
    tx.extend([0x11; 32]);
    tx.extend(0u32.to_le_bytes());
    tx.push(0);
    tx.extend(u32::MAX.to_le_bytes());
    tx.push(1);
    tx.extend(0u64.to_le_bytes());
    tx.push(34);
    tx.extend([0x6a, 0x20]);
    tx.extend(bytes);
    tx.extend(0u32.to_le_bytes());
    let merkle = double_sha256(&tx);
    let bits = 0x207f_ffffu32;
    let target = compact_bits_to_target(bits).unwrap();
    for nonce in 0..100_000u32 {
        let mut h = Vec::new();
        h.extend(1i32.to_le_bytes());
        h.extend([0u8; 32]);
        h.extend(merkle);
        h.extend(1_700_000_000u32.to_le_bytes());
        h.extend(bits.to_le_bytes());
        h.extend(nonce.to_le_bytes());
        let mut hash = double_sha256(&h);
        hash.reverse();
        if hash <= target {
            return (
                json!({"headers_hex":[hex::encode(h)],"anchor_header_index":0,"anchor_tx_hex":hex::encode(tx),
              "tx_index":0,"merkle_branch_hex":[],"commitment_hex":commitment,"required_confirmations":1}),
                hex::encode(hash),
            );
        }
    }
    panic!("synthetic header not found")
}
