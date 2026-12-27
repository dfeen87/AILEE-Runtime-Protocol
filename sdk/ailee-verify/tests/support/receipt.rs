use serde_json::{json, Value};
use sha2::{Digest, Sha256};
pub fn typed(v: &Value, fields: &[&str]) -> String {
    format!(
        "{{{}}}",
        fields
            .iter()
            .map(|k| format!("\"{}\":{}", k, v[k]))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn domain(label: &str, bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(format!("ailee-web-compute/1/{label}\0").as_bytes());
    h.update(bytes);
    hex::encode(h.finalize())
}
pub fn coherent_rehash(v: &mut Value) {
    let request = typed(
        &v["request"],
        &[
            "workload",
            "policy_sha256",
            "body_sha256",
            "body_bytes",
            "chunk_bytes",
        ],
    );
    let result = typed(
        &v["result"],
        &[
            "byte_count",
            "ascii_printable_bytes",
            "ascii_whitespace_bytes",
            "non_ascii_bytes",
            "line_feed_count",
            "nul_bytes",
            "distinct_byte_values",
            "utf8_valid",
            "byte_histogram",
            "chunk_count",
            "chunk_root_sha256",
        ],
    );
    v["request_sha256"] = json!(domain("request", request.as_bytes()));
    v["result_sha256"] = json!(domain("result", result.as_bytes()));
    let mut joined = hex::decode(v["request_sha256"].as_str().unwrap()).unwrap();
    joined.extend(hex::decode(v["result_sha256"].as_str().unwrap()).unwrap());
    v["receipt_sha256"] = json!(domain("receipt", &joined));
}
