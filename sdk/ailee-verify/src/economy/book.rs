//! Single-writer, replay-on-open private journal. All derived indexes are ephemeral.
use super::*;
use rusqlite::{Connection, OpenFlags};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Event {
    pub seq: usize,
    pub prev: String,
    pub kind: String,
    pub scope: String,
    pub payload: Value,
    pub tip: Option<Value>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Signed {
    pub event: Event,
    pub signature: String,
}

#[derive(Clone, Copy, PartialEq)]
enum Access {
    Initialize,
    Inspect,
    Update,
}

pub(super) struct Book {
    pub me: Identity,
    key: SigningKey,
    db: Connection,
    pub log: Vec<Signed>,
    pub head: String,
}
pub(super) fn home() -> Result<PathBuf> {
    let p = PathBuf::from(
        env::var_os("AILEE_HOME").ok_or("set AILEE_HOME to an absolute private directory")?,
    );
    check(p.is_absolute(), "absolute home required")?;
    // Resolve platform aliases such as /var on macOS before SQLite NOFOLLOW.
    // The final operator directory itself must never be a link.
    let parent = p.parent().ok_or("operator parent")?.canonicalize()?;
    Ok(parent.join(p.file_name().ok_or("operator directory")?))
}
fn private(p: &Path) -> Result<()> {
    let m = fs::symlink_metadata(p)?;
    check(
        !m.is_symlink()
            && m.permissions().mode() & 0o077 == 0
            && m.uid() == rustix::process::geteuid().as_raw(),
        "unsafe operator permissions",
    )
}
impl Book {
    pub fn init(principal: String, network: String) -> Result<Value> {
        net(&network)?;
        check(valid_name(&principal), "operator name")?;
        let p = home()?;
        // Only expose a new home once the key and signed genesis are complete.
        // A plain rename can silently replace an existing empty directory.
        #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
        {
            use rustix::fs::{renameat_with, RenameFlags, CWD};
            let parent = p.parent().ok_or("operator parent")?;
            let staged = tempfile::Builder::new()
                .prefix(".ailee-init-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(parent)?;
            let identity = Self::initialize(staged.path(), principal, network)?;
            renameat_with(CWD, staged.path(), CWD, &p, RenameFlags::NOREPLACE)?;
            // The temporary path no longer belongs to this operation.
            let _ = staged.keep();
            Ok(identity)
        }
        #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&p)?;
            Self::initialize(&p, principal, network)
        }
    }
    fn initialize(p: &Path, principal: String, network: String) -> Result<Value> {
        let mut key = [0; 32];
        getrandom::getrandom(&mut key).map_err(|_| "OS randomness unavailable")?;
        let signer = SigningKey::from_bytes(&key);
        let me = Identity {
            principal,
            network,
            key: hex::encode(signer.verifying_key().as_bytes()),
        };
        let mut file = fs::OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(p.join("operator"))?;
        file.write_all(&serde_json::to_vec(&(&me, key))?)?;
        file.sync_all()?;
        let path = p.join("book.sqlite");
        fs::OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(&path)?;
        let db = Connection::open(path)?;
        db.execute_batch("CREATE TABLE entries(seq INTEGER PRIMARY KEY, body BLOB NOT NULL);
        CREATE TRIGGER no_update BEFORE UPDATE ON entries BEGIN SELECT RAISE(ABORT,'immutable'); END;
        CREATE TRIGGER no_delete BEFORE DELETE ON entries BEGIN SELECT RAISE(ABORT,'immutable'); END;")?;
        drop(db);
        Self::open(p, Access::Initialize, |b| {
            b.append("init", "", &me, None)?;
            value(&me)
        })
    }
    pub fn with(f: impl FnOnce(&mut Self) -> Result<Value>) -> Result<Value> {
        Self::open(&home()?, Access::Update, f)
    }
    pub fn inspect(f: impl FnOnce(&Self) -> Result<Value>) -> Result<Value> {
        Self::open(&home()?, Access::Inspect, |b| f(b))
    }
    fn open(p: &Path, access: Access, f: impl FnOnce(&mut Self) -> Result<Value>) -> Result<Value> {
        private(p)?;
        private(&p.join("operator"))?;
        private(&p.join("book.sqlite"))?;
        let (me, seed): (Identity, [u8; 32]) = load(&p.join("operator"))?;
        let key = SigningKey::from_bytes(&seed);
        check(
            hex::encode(key.verifying_key().as_bytes()) == me.key,
            "wrong signer",
        )?;
        let reading = access == Access::Inspect;
        let mode = if reading {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        } else {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        };
        let db = Connection::open_with_flags(
            p.join("book.sqlite"),
            mode | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        if reading {
            db.busy_timeout(std::time::Duration::from_secs(2))?;
            db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN;")?;
        } else {
            db.busy_timeout(std::time::Duration::from_secs(15))?;
            db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; BEGIN IMMEDIATE;")?;
        }
        let mut head = id("genesis", &me)?;
        let mut log = vec![];
        {
            let mut stmt = db.prepare("SELECT seq,body FROM entries ORDER BY seq")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let buf: Vec<u8> = row.get(1)?;
                let s: Signed = serde_json::from_slice(&buf)?;
                check(
                    s.event.seq == log.len() + 1
                        && s.event.seq as i64 == row.get::<_, i64>(0)?
                        && s.event.prev == head,
                    "broken journal",
                )?;
                verify(&me.key, "event", &s.event, &s.signature)?;
                head = id("link", &s)?;
                log.push(s);
            }
        }
        if access != Access::Initialize {
            let origin = &log.first().ok_or("missing journal genesis")?.event;
            check(
                origin.kind == "init" && origin.payload == value(&me)?,
                "wrong journal identity",
            )?;
        }
        let mut b = Self {
            me,
            key,
            db,
            log,
            head,
        };
        let result = f(&mut b)?;
        b.db.execute_batch("COMMIT")?;
        Ok(result)
    }
    pub fn sign(&self, label: &str, v: &impl Serialize) -> Result<String> {
        Ok(hex::encode(self.key.sign(&bytes(label, v)?).to_bytes()))
    }
    pub fn append(
        &mut self,
        kind: &str,
        scope: &str,
        payload: &impl Serialize,
        tip: Option<Value>,
    ) -> Result<()> {
        let event = Event {
            seq: self.log.len() + 1,
            prev: self.head.clone(),
            kind: kind.into(),
            scope: scope.into(),
            payload: value(payload)?,
            tip,
        };
        let signature = self.sign("event", &event)?;
        let signed = Signed { event, signature };
        self.db.execute(
            "INSERT INTO entries VALUES (?1,?2)",
            rusqlite::params![signed.event.seq as i64, serde_json::to_vec(&signed)?],
        )?;
        self.head = id("link", &signed)?;
        self.log.push(signed);
        Ok(())
    }
    pub fn last(&self, kind: &str, scope: &str) -> Option<&Value> {
        self.log
            .iter()
            .rev()
            .find(|s| s.event.kind == kind && s.event.scope == scope)
            .map(|s| &s.event.payload)
    }
    pub fn registration(&self) -> Result<Registration> {
        let r: Registration = serde_json::from_value(
            self.last("register", "")
                .ok_or("registration required")?
                .clone(),
        )?;
        r.validate(&self.me.network)?;
        check(r.identity == self.me, "identity mismatch")?;
        Ok(r)
    }
    pub fn enroll(&mut self, address: String, rotate: bool) -> Result<Value> {
        destination(&self.me.network, &address)?;
        let generation = match self.last("register", "") {
            None => 1,
            Some(_) => {
                check(rotate, "explicit rotation required")?;
                self.registration()?
                    .generation
                    .checked_add(1)
                    .ok_or("generation")?
            }
        };
        let r = Registration {
            identity: self.me.clone(),
            generation,
            signature: self.sign("registration", &(&self.me, generation, &address))?,
            address,
        };
        self.append("register", "", &r, None)?;
        value(&r)
    }
    pub fn matches(&self, r: &Registration) -> Result<()> {
        check(&self.registration()? == r, "stale or unregistered operator")
    }
    pub fn authority(&self, t: &Terms) -> Result<()> {
        self.matches(&t.customer)?;
        for r in t.members() {
            check(
                self.last("admit", &r.identity.principal) == Some(&value(r)?),
                "unapproved or stale generation",
            )?;
        }
        Ok(())
    }
    pub fn reserved(&self, t: &Terms, pin: &str) -> Result<()> {
        check(
            self.last("reserve", &t.funding) == Some(&json!(pin)),
            "funding not reserved",
        )
    }
    pub fn graph(&self) -> Result<Value> {
        let mut prev = hash(b"AILEE_DUAL_CLOCK_JOURNAL_GENESIS_V39B");
        let mut journal = vec![];
        let mut edges = vec![];
        for s in &self.log {
            let e = &s.event;
            let link = id("link", s)?;
            let (state, report) = if e.kind == exchange::EVENT {
                (
                    e.payload.pointer("/change/state"),
                    e.payload.pointer("/change/data/claim/report"),
                )
            } else {
                (e.payload.get("state"), e.payload.get("report"))
            };
            edges.push(
                json!({"tick":e.seq,"parent":e.prev,"node":link,"kind":e.kind,"request":e.scope,
                         "checkpoint":e.payload.get("root"),"state":state,
                         "report":report,"txid":e.payload.get("txid"),"net_sat":e.payload.get("net_sat")}),
            );
            if let Some(t) = &e.tip {
                let seq = journal.len() + 1;
                let tick = e.seq;
                let height = t["blocks"].as_u64().ok_or("height")?;
                let block = t["bestblockhash"].as_str().ok_or("block")?;
                let parent = t["parent"].as_str().ok_or("parent")?;
                let work = t["chainwork"].as_str().ok_or("work")?;
                let network = &self.me.network;
                let entry=hash(format!("AILEE_OBS_V1|{prev}|{seq}|core|{seq}|{tick}|{height}|{block}|{parent}|{work}|1|{network}|1|VALIDATED|OBSERVED|{link}").as_bytes());
                journal.push(json!({"prev_entry_hash":prev,"entry_hash":entry,"journal_seq":seq,"source":"core","source_seq":seq,
                    "observed_at_fast_tick":tick,"block":{"height":height,"block_hash":block,"prev_block_hash":parent,
                    "chainwork":work,"confirmations":1,"chain_name":network,"connected":true},
                    "validation_status":"VALIDATED","freshness":"OBSERVED","detail":link}));
                prev = entry;
            }
        }
        let bundle = json!({"journal_entries":journal});
        let clock = if journal.is_empty() {
            Value::Null
        } else {
            // A rejected observation projection cannot veto the local journal commit.
            // Preserve the exact bundle for independent strict replay.
            match ailee_verify::dual_clock::verify_dual_clock_bundle(&bundle) {
                Ok(report) => report,
                Err(e) => {
                    json!({"verified":false,"bundle_consistency_verified":false,"error":e.code})
                }
            }
        };
        let earned = if clock["verified"] == true {
            self.balance()?["confirmed_sat"].clone()
        } else {
            json!(0)
        };
        Ok(
            json!({"head":self.head,"edges":edges,"clock":clock,"dual_clock":bundle,
                "earned_sat":earned,"last_observation_only":true,"live_settlement_checked":false}),
        )
    }
}

pub fn verify_journal(path: &Path, key: &str, head: &str) -> Result<Value> {
    let log: Vec<Signed> = load(path)?;
    verify_log(&log, key, head)
}

pub(super) fn verify_log(log: &[Signed], key: &str, head: &str) -> Result<Value> {
    let first = &log.first().ok_or("empty history")?.event;
    let me: Identity = serde_json::from_value(first.payload.clone())?;
    check(first.kind == "init" && me.key == key, "identity pin")?;
    let mut prev = id("genesis", &me)?;
    for (index, s) in log.iter().enumerate() {
        check(
            s.event.seq == index + 1 && s.event.prev == prev,
            "disconnected events",
        )?;
        verify(key, "event", &s.event, &s.signature)?;
        prev = id("link", s)?;
    }
    check(prev == head, "truncated or different history")?;
    exchange::check_history(&me, log)?;
    Ok(json!({"verified":true,"head":prev,"events":log.len(),"global_non_equivocation":false}))
}

#[cfg(test)]
mod exchange_tests {
    use super::*;
    #[test]
    fn projected_batch_observations_remain_separate_from_exchange_work() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        // macOS TMPDIR may contain the /var -> /private/var platform alias.
        // Match the production home() path resolution before SQLite NOFOLLOW.
        let path = dir.path().canonicalize().unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Book::initialize(&path, "fixture".into(), "regtest".into()).unwrap();
        // Synthetic observations only. No wallet or RPC.
        Book::open(&path,Access::Update,|b|{
            let pin="ab".repeat(32);
            b.append("claim",&pin,&json!({"signature":"private-test-data"}),None)?;
            b.append("position",&pin,&json!({"state":"pending","net_sat":30,"txid":"cd".repeat(32),"funding":"private-test-data"}),
                Some(json!({"blocks":100,"bestblockhash":"11".repeat(32)})))?;
            b.append("tick","",&0,None)?;
            Ok(Value::Null)
        }).unwrap();
        let v = Book::open(&path, Access::Inspect, |b| exchange::inbox_view(b)).unwrap();
        assert_eq!(v["tick"], 4);
        assert_eq!(v["last_bitcoin_observation"]["tick"], 3);
        assert_eq!(v["native_settlement_records"][0]["state"], "pending");
        assert_eq!(v["native_settlement_records"][1]["state"], "claim_signed");
        assert_eq!(v["orders"], json!([]));
        assert_eq!(v["earned_sat"], 0);
        assert_eq!(v["live_settlement_checked"], false);
        assert!(!v.to_string().contains("private-test-data"));
    }
}

#[cfg(test)]
mod clock_review {
    use super::*;

    fn fixture(f: impl FnOnce(&mut Book) -> Result<Value>) -> Result<Value> {
        let d = tempfile::tempdir()?;
        let path = d.path().canonicalize()?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Book::initialize(&path, "clock".into(), "regtest".into())?;
        Book::open(&path, Access::Update, f)
    }
    fn tip(work: u8) -> Value {
        json!({"blocks":123,"bestblockhash":format!("{work:064x}"),"parent":"ab".repeat(32),"chainwork":format!("{work:064x}")})
    }
    #[test]
    fn graph_excludes_unconfirmed_and_superseded_positions() {
        fixture(|b| {
            for (state, earned) in [
                ("claimable", 0),
                ("pending", 0),
                ("confirmed", 30),
                ("quarantined", 0),
            ] {
                b.append(
                    "position",
                    "batch",
                    &json!({"state":state,"net_sat":30,"expenses_sat":1}),
                    Some(tip(10)),
                )?;
                assert_eq!(b.graph()?["earned_sat"], earned, "{state}");
            }
            Ok(Value::Null)
        })
        .unwrap();
    }
    #[test]
    fn inconsistent_observations_cannot_block_local_tick() {
        fixture(|b| {
            for work in [10, 9] {
                b.append("test", "", &0, Some(tip(work)))?;
            }
            b.append("tick", "", &0, None)?;
            let view = b.graph()?;
            assert_eq!(view["edges"][3]["kind"], "tick");
            assert_eq!(view["clock"]["verified"], false);
            assert_eq!(view["earned_sat"], 0);
            assert!(
                ailee_verify::dual_clock::verify_dual_clock_bundle(&view["dual_clock"]).is_err()
            );
            Ok(Value::Null)
        })
        .unwrap();
    }
    #[test]
    fn inclusion_flag_without_proof_is_not_verified() {
        let v = ailee_verify::dual_clock::verify_dual_clock_bundle(&json!({"checkpoints":[{
            "state":"EXTERNALLY_OBSERVED","anchor_inclusion_verified":true,
            "settlement_txid":"12".repeat(32),"settlement_block_hash":"13".repeat(32)
        }]}))
        .unwrap();
        assert_eq!(v["verified"], false);
        assert_eq!(v["unverified_settlement_claims"], 0);
    }
}
