//! A closed evidence contract. Neither filenames nor CLI options come from a peer.
use super::*;
use serde::de::{Error, MapAccess, Visitor};

type Fields = BTreeMap<String, String>;

fn unique<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Fields, D::Error> {
    struct Map;
    impl<'de> Visitor<'de> for Map {
        type Value = Fields;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("unique commitment names")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> std::result::Result<Fields, A::Error> {
            let mut out = Fields::new();
            while let Some((k, v)) = m.next_entry::<String, String>()? {
                if out.insert(k, v).is_some() {
                    return Err(A::Error::custom("duplicate commitment"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Map)
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(in crate::economy) struct Manifest {
    pub driver: String,
    #[serde(deserialize_with = "unique")]
    pub files: Fields,
    #[serde(deserialize_with = "unique")]
    pub pins: Fields,
}

impl Manifest {
    pub fn commitment(&self) -> Result<String> {
        Ok(hash(&raw_json(&value(self)?)?))
    }

    pub fn predicate(&self) -> Result<&'static str> {
        let (files, pins): (&[&str], &[&str]) = match self.driver.as_str() {
            "history" => (
                &["history", "trust"],
                &["history_id", "trust_sha256", "witness_key"],
            ),
            "web" => (&["graph", "policies", "origin", "mirror"], &["graph"]),
            "custody" => (
                &["chain"],
                &[
                    "custodian_key",
                    "custodian_id",
                    "run_id",
                    "peer_id",
                    "enrollment_digest",
                    "retained_digest",
                    "retained_seq",
                    "expected_head_seq",
                    "expected_head_digest",
                ],
            ),
            "reuse" => (&["snapshot", "receipt"], &["body", "chunk"]),
            "collective" => (
                &["plan", "package", "inclusion"],
                &["policy", "commitment", "review", "tip"],
            ),
            _ => return Err("unknown verification profile".into()),
        };
        check(
            files.len() == self.files.len()
                && files
                    .iter()
                    .all(|k| self.files.get(*k).is_some_and(|v| digest(v))),
            "missing, extra or invalid evidence hash",
        )?;
        check(
            pins.len() == self.pins.len() && pins.iter().all(|k| self.pins.contains_key(*k)),
            "wrong policy fields",
        )?;
        for (k, s) in &self.pins {
            let valid = match k.as_str() {
                "history_id" => {
                    s.len() == 32
                        && s.bytes()
                            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                }
                "custodian_id" | "peer_id" => {
                    valid_name(s) && s.len() <= 32 && s.as_bytes()[0].is_ascii_lowercase()
                }
                "retained_seq" | "expected_head_seq" => s
                    .parse::<u64>()
                    .is_ok_and(|n| (1..=10000).contains(&n) && n.to_string() == *s),
                "chunk" => s.parse::<u32>().is_ok_and(|n| {
                    (256..=65536).contains(&n) && n.is_power_of_two() && n.to_string() == *s
                }),
                _ => digest(s),
            };
            check(valid, "invalid driver pin")?;
        }
        if self.driver == "history" {
            check(
                self.pins["trust_sha256"] == self.files["trust"],
                "history trust digest mismatch",
            )?;
        }
        if self.driver == "custody" {
            check(
                self.pins["retained_seq"].parse::<u64>()?
                    <= self.pins["expected_head_seq"].parse::<u64>()?,
                "custody sequence",
            )?;
        }
        work::predicate(&self.driver)
    }
}
