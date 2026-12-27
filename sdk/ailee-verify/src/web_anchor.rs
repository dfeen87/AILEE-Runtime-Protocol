//! Exact, independent web digest selection over the existing offline verifier.
use crate::{web_compute::VerifiedReceipt, web_observation::WebCapture};
use ailee_verify::{
    bitcoin::verify_bitcoin_anchor_with_trusted_tip,
    error::{need, Result, VerifyError},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) const MAX_PROOF: u64 = 16 * 1024 * 1024;
const ERR: &str = "ERR_WEB_ANCHOR";
fn err(detail: &'static str) -> VerifyError {
    VerifyError::new(ERR, detail)
}

// This envelope carries evidence only. No claims of verification, publisher
// trust roots, paths, instructions or fallback tip are recognized.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    #[serde(deserialize_with = "bounded_hex_list::<_,10000>")]
    headers_hex: Vec<String>,
    anchor_tx_hex: String,
    #[serde(deserialize_with = "bounded_hex_list::<_,32>")]
    merkle_branch_hex: Vec<String>,
    commitment_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    anchor_header_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required_confirmations: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enforce_retarget: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_height: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    taproot_internal_key_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    taproot_metadata_hash_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_taproot_output_pubkey_hex: Option<String>,
}

fn proof_document(bytes: &[u8]) -> Result<Value> {
    need(
        bytes.len() as u64 <= MAX_PROOF,
        ERR,
        "anchor proof exceeds bound",
    )?;
    let p: Proof = crate::web_io::named(bytes).ok_or_else(|| err("invalid Bitcoin proof JSON"))?;
    let tx = p
        .anchor_tx_hex
        .strip_prefix("0x")
        .unwrap_or(&p.anchor_tx_hex);
    need(
        (1..=10_000).contains(&p.headers_hex.len())
            && p.headers_hex.iter().all(|s| s.len() == 160)
            && p.merkle_branch_hex.len() <= 32
            && p.merkle_branch_hex.iter().all(|s| s.len() == 64)
            && tx.len() <= 8_000_000
            && tx.bytes().all(|b| b.is_ascii_hexdigit())
            && (p.taproot_internal_key_hex.is_some()
                || (p.taproot_metadata_hash_hex.is_none()
                    && p.expected_taproot_output_pubkey_hex.is_none())),
        ERR,
        "anchor fields outside web proof bounds",
    )?;
    serde_json::to_value(p).map_err(|_| err("cannot encode anchor"))
}

#[derive(Clone, Copy)]
pub(crate) enum Tip<'a> {
    Unqualified,
    Mainnet(&'a str),
    Synthetic(&'a str),
}

pub(crate) fn bind_anchor(
    c: &WebCapture,
    computation: Option<&VerifiedReceipt>,
    target: &str,
    bytes: &[u8],
    tip: Tip<'_>,
    minimum: u64,
) -> Result<Value> {
    let report = c.report();
    let expected = match target {
        "body" => report["observation"]["body_sha256"]
            .as_str()
            .ok_or_else(|| err("missing body digest"))?,
        "observation" => report["observation_sha256"]
            .as_str()
            .ok_or_else(|| err("missing observation digest"))?,
        "computation" => {
            let receipt = computation.ok_or_else(|| err("no current evaluated computation"))?;
            need(
                receipt.matches_capture(c),
                ERR,
                "computation does not match current capture",
            )?;
            receipt.digest()
        }
        _ => return Err(err("unknown anchor binding target")),
    };
    let doc = proof_document(bytes)?;
    let mainnet = match tip {
        Tip::Mainnet(t) => Some(t),
        Tip::Unqualified => None,
        Tip::Synthetic(t) => {
            need(
                doc["headers_hex"].as_array().is_some_and(|h| h.len() == 1),
                ERR,
                "expected a single synthetic header",
            )?;
            let raw = ailee_verify::crypto::decode_hex_exact(
                doc["headers_hex"][0].as_str().unwrap_or(""),
                Some(80),
            )?;
            let header = ailee_verify::bitcoin::parse_header(&raw)?;
            let mut hash = header.hash_le;
            hash.reverse();
            need(
                header.bits == 0x207fffff && hex::encode(hash) == t,
                ERR,
                "synthetic tip mismatch",
            )?;
            None
        }
    };
    let proof = verify_bitcoin_anchor_with_trusted_tip(&doc, mainnet, minimum)?;
    need(
        proof["verified"] == true && proof["commitment_hex"] == expected,
        ERR,
        "proof commitment does not match selected evidence digest",
    )?;
    // The verifier checked the same commitment bytes. This does not bind the
    // body to a publisher or establish any order on the local execution clock.
    Ok(json!({
        "version": "ailee-web-anchor-binding/1",
        "assessment": if proof["mainnet_anchored"] == true { "digest_inclusion_at_caller_pinned_mainnet_tip" }
            else if matches!(tip,Tip::Synthetic(_)) {"digest_inclusion_at_pinned_synthetic_tip_only"}
            else { "digest_inclusion_in_supplied_unqualified_chain" },
        "synthetic_tip": match tip {Tip::Synthetic(t)=>Some(t),_=>None},
        "bitcoin_finality_verified":false,
        "binding_target": target,
        "expected_digest": expected,
        "current_observation_sha256": report["observation_sha256"],
        "digest_binding_verified": true,
        "native_anchor_verification": proof,
        "historical_capture_authenticated": false,
        "website_truth_verified": false,
        "historical_time_verified": false,
        "dual_clock_execution_history_verified": false,
        "operational_authority": false,
    }))
}

// The older standalone command accepts ancillary fields. Keep that behavior
// while refusing duplicate top-level fields before conversion to Value. All
// consumed proof fields are scalars or arrays of strings.
pub(crate) fn native_document(bytes: &[u8]) -> Result<Value> {
    use serde::de::{Deserializer, MapAccess, Visitor};
    struct Document;
    impl<'de> Visitor<'de> for Document {
        type Value = Value;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("anchor object")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut input: A,
        ) -> std::result::Result<Value, A::Error> {
            let mut map = serde_json::Map::new();
            while let Some(key) = input.next_key::<String>()? {
                if map.contains_key(&key) {
                    return Err(serde::de::Error::custom("duplicate anchor field"));
                }
                map.insert(key, input.next_value()?);
            }
            Ok(Value::Object(map))
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let doc = (&mut de)
        .deserialize_map(Document)
        .map_err(|_| VerifyError::new("ERR_SCHEMA", "invalid or duplicate anchor field"))?;
    de.end()
        .map_err(|_| VerifyError::new("ERR_SCHEMA", "trailing anchor data"))?;
    Ok(doc)
}

// Avoid enlarging an array of tiny strings into millions of allocations
// before applying the proof limits.
fn bounded_hex_list<'de, D: serde::Deserializer<'de>, const N: usize>(
    de: D,
) -> std::result::Result<Vec<String>, D::Error> {
    struct List<const N: usize>;
    impl<'de, const N: usize> serde::de::Visitor<'de> for List<N> {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("bounded array of hex strings")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut input: A,
        ) -> std::result::Result<Vec<String>, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = input.next_element()? {
                if items.len() == N {
                    return Err(serde::de::Error::custom("too many proof elements"));
                }
                items.push(item);
            }
            Ok(items)
        }
    }
    de.deserialize_seq(List::<N>)
}
