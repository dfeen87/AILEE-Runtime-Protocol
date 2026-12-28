//! Only these typed verification profiles are reachable, never arbitrary CLI/paths.
use super::*;
pub(super) fn predicate(driver: &str) -> Result<&'static str> {
    match driver {
        "history" => Ok("replay_verified"),
        "web" => Ok("graph_verified"),
        "reuse" => Ok("local_deterministic_output_matched"),
        "custody" => Ok("custody_chain_verified"),
        "collective" => Ok("bitcoin_inclusion_verified"),
        _ => Err("no such driver".into()),
    }
}

impl Task {
    pub fn replay(&self, dir: &Path) -> Result<String> {
        id("native-report", &self.native_report(dir, 64 * 1024 * 1024)?)
    }

    pub(super) fn native_report(&self, dir: &Path, mut remaining: u64) -> Result<Value> {
        let root = dir.canonicalize()?;
        // Replay precisely the bytes we pinned, even if a supplier replaces
        // files in the inbound directory after the first bounded read.
        let staged = tempfile::Builder::new()
            .prefix("ailee-work-")
            .permissions(
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
            )
            .tempdir()?;
        let private = staged.path().canonicalize()?;
        let mut used = BTreeSet::new();
        let mut file = |name: &'static str| -> Result<String> {
            let path = root.join(name);
            let data = read_bounded(&path, remaining.min(16 * 1024 * 1024), true)?;
            remaining -= data.len() as u64;
            check(
                self.files.get(name) == Some(&hash(&data)),
                "customer evidence pin failed",
            )?;
            let path = private.join(name);
            fs::write(&path, data)?;
            used.insert(name);
            Ok(path.to_str().ok_or("path")?.into())
        };
        let mut pins = BTreeSet::new();
        let mut pin = |name: &'static str| -> Result<String> {
            pins.insert(name);
            let p = self.pins.get(name).ok_or("missing policy pin")?;
            check(
                !p.is_empty() && p.len() <= 256 && !p.starts_with('-'),
                "pin",
            )?;
            Ok(p.clone())
        };
        let mut args = vec!["ailee-verify".to_string()];
        macro_rules! add {($($x:expr),*)=>{$(args.push($x.into());)*};}
        let field = predicate(&self.driver)?;
        match self.driver.as_str() {
            "history" => {
                add!(
                    "verify-history-interchange",
                    "--package",
                    file("history")?,
                    "--history-id",
                    pin("history_id")?,
                    "--trust",
                    file("trust")?,
                    "--trust-sha256",
                    pin("trust_sha256")?,
                    "--witness-key",
                    pin("witness_key")?
                );
            }
            "web" => {
                add!(
                    "verify-web-graph",
                    "--graph",
                    file("graph")?,
                    "--pins",
                    file("policies")?,
                    "--package",
                    format!("origin={}", file("origin")?),
                    "--package",
                    format!("mirror={}", file("mirror")?),
                    "--expected-graph-sha256",
                    pin("graph")?
                );
            }
            "reuse" => {
                add!(
                    "verify-web-computation",
                    "--snapshot",
                    file("snapshot")?,
                    "--receipt",
                    file("receipt")?,
                    "--expected-sha256",
                    pin("body")?,
                    "--chunk-bytes",
                    pin("chunk")?
                );
            }
            "custody" => {
                add!("verify-custody-chain", "--receipts", file("chain")?);
                for k in [
                    "custodian_key",
                    "custodian_id",
                    "run_id",
                    "peer_id",
                    "enrollment_digest",
                    "retained_digest",
                    "retained_seq",
                    "expected_head_seq",
                    "expected_head_digest",
                ] {
                    add!(format!("--{}", k.replace('_', "-")), pin(k)?);
                }
            }
            "collective" => {
                add!(
                    "verify-collective-package",
                    "--plan",
                    file("plan")?,
                    "--package",
                    file("package")?,
                    "--policy-pin",
                    pin("policy")?,
                    "--commitment-pin",
                    pin("commitment")?,
                    "--review-pin",
                    pin("review")?,
                    "--regtest-proof",
                    file("inclusion")?,
                    "--trusted-regtest-tip",
                    pin("tip")?
                );
            }
            _ => return Err("no such driver".into()),
        };
        check(
            self.files.len() == used.len() && self.pins.len() == pins.len(),
            "extraneous inputs",
        )?;
        let command = crate::Cli::try_parse_from(args)
            .map_err(|_| "invalid driver parameters")?
            .cmd;
        let report = crate::run_verification(command)?;
        check(report[field] == true, "work predicate false")?;
        Ok(report)
    }
}
