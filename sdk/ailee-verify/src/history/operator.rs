//! Operator trust comes exclusively from a local file and an out-of-band digest.
//! Reconstruct the only permitted policy here, independently of the producer.

use super::experimental_wasm::{ADD_DIGEST, ADD_EXPORT, MUL_DIGEST, MUL_EXPORT};
use super::{bytes, fields, message, read_cbor, text, Cbor, ROOT};
use crate::cbor::encode_cbor;
use crate::crypto::{decode_hex_exact, sha256_bytes, verify_ed25519};
use crate::error::{need, Result, VerifyError};
use serde_json::json;
use std::path::Path;

const TRUST: &str = "ERR_OPERATOR_TRUST";
const ARTIFACT: &str = "f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba";
const PUBLIC_TEST_KEYS: [&str; 3] = [
    ROOT,
    "46b490eaa855d7b89940268bc1b8513f261c6a95a3a011c9410256cc521c051a",
    "03252533bab9d9435ae5bfbb3e58d5271b519f72764da548fbd41000a9673e36",
];

pub(super) fn check_role(key: &[u8]) -> Result<()> {
    need(
        key.len() == 32 && !PUBLIC_TEST_KEYS.contains(&hex::encode(key).as_str()),
        TRUST,
        "public qualification identity or wrong key length",
    )
}

pub(super) struct Trust {
    policy: Vec<u8>,
    signature: Vec<u8>,
    roles: [Vec<u8>; 3],
    pub(super) catalog: bool,
}

impl Trust {
    pub(super) fn read(path: &Path, expected_hash: &str, history_id: &str) -> Result<Self> {
        Self::parse(read_cbor(path, 1024)?, expected_hash, history_id)
    }

    pub(super) fn parse(pins: Cbor, expected_hash: &str, history_id: &str) -> Result<Self> {
        need(
            hex::encode(sha256_bytes(&encode_cbor(&pins)?)) == expected_hash,
            TRUST,
            "local trust file differs from independent SHA-256 pin",
        )?;
        fields(
            &pins,
            &[
                "version",
                "history_id",
                "root",
                "issuer",
                "executor",
                "policy_digest",
                "policy_signature",
            ],
        )?;
        need(
            matches!(text(&pins, "version")?, "ailee-operator-trust/1" | "ailee-runtime-operator-trust/1")
                && text(&pins, "history_id")? == history_id,
            TRUST,
            "wrong trust version or history ID",
        )?;
        let catalog = text(&pins, "version")? == "ailee-runtime-operator-trust/1";
        let root = bytes(&pins, "root", 32)?;
        let issuer = bytes(&pins, "issuer", 32)?;
        let executor = bytes(&pins, "executor", 32)?;
        for key in [root, issuer, executor] {
            check_role(key)?;
        }
        need(
            root != issuer && root != executor && issuer != executor,
            TRUST,
            "duplicate key roles",
        )?;

        let profile = if catalog { "ailee-runtime-execution/operator-v1" } else { "ailee-execution-history/operator-v1" };
        let Cbor::Map(mut scope) = Cbor::from_json(&json!({
            "profile": profile,
            "history_id": history_id,
            "mode": "offline_operator",
            "network": "synthetic-offline",
            "epoch": 1,
            "max_events": 16,
            "algorithm": "Ed25519",
            "operation": "add",
            "abi": "i32le,i32le->i32le",
            "engine": "node:WebAssembly",
            "node_majors": [20,22,24,26],
            "limits": {"guest_pages": 0, "imports": 0, "calls": 1, "input_bytes": 8,
                       "output_bytes": 4, "timeout_ms": 3000}
        }))?
        else {
            return Err(VerifyError::new(TRUST, "policy construction failed"));
        };
        for (name, key) in [("root", root), ("issuer", issuer), ("executor", executor)] {
            scope.push((Cbor::Text(name.into()), Cbor::Bytes(key.to_vec())));
        }
        if catalog {
            scope.retain(|(key, _)| !matches!(key, Cbor::Text(s) if s == "operation"));
            scope.push((Cbor::Text("catalog_version".into()), Cbor::Text("ailee-bounded-i32/catalog-v1".into())));
            let mut modules = Vec::new();
            for (digest, export) in [(ADD_DIGEST, ADD_EXPORT), (MUL_DIGEST, MUL_EXPORT)] {
                modules.push(Cbor::Map(vec![
                    (Cbor::Text("sha256".into()), Cbor::Bytes(decode_hex_exact(digest, Some(32))?)),
                    (Cbor::Text("export".into()), Cbor::Text(export.into())),
                ]));
            }
            scope.push((Cbor::Text("catalog".into()), Cbor::Array(modules)));
        } else {
            scope.push((
                Cbor::Text("artifact_sha256".into()),
                Cbor::Bytes(decode_hex_exact(ARTIFACT, Some(32))?),
            ));
        }
        let policy = message("policy", &Cbor::Map(scope))?;
        need(
            sha256_bytes(&policy) == bytes(&pins, "policy_digest", 32)?,
            TRUST,
            "local policy differs from allowed offline scope",
        )?;
        let signature = bytes(&pins, "policy_signature", 64)?;
        verify_ed25519(root, &policy, signature)?;
        Ok(Self {
            policy,
            signature: signature.to_vec(),
            roles: [root, issuer, executor].map(|k| k.to_vec()),
            catalog,
        })
    }

    pub(super) fn witness_key(&self, pin: &str) -> Result<Vec<u8>> {
        need(
            pin.len() == 64,
            TRUST,
            "expected a 32-byte witness public key",
        )?;
        let public = decode_hex_exact(pin, Some(32))?;
        check_role(&public)?;
        need(
            hex::encode(&public) == pin && !self.roles.contains(&public),
            TRUST,
            "expected a separate witness key in lowercase hex",
        )?;
        Ok(public)
    }

    pub(super) fn check(&self, policy: &[u8], signature: &[u8]) -> Result<()> {
        need(
            self.policy == policy && self.signature == signature,
            TRUST,
            "bundle does not match independently pinned operator policy and roles",
        )
    }
}
