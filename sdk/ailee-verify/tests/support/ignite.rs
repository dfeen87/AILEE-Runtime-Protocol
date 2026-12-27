use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

pub fn cli(p: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ailee-verify"));
    c.current_dir(p).env_clear().env("PATH", "");
    c
}
pub fn ok(c: &mut Command) -> Value {
    let r = c.output().unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    serde_json::from_slice(&r.stdout).unwrap()
}
pub fn refused(c: &mut Command) {
    let r = c.output().unwrap();
    assert!(
        matches!(r.status.code(), Some(1 | 2)) && r.stdout.is_empty() && !r.stderr.is_empty(),
        "{c:?}"
    );
}
pub fn save(p: &Path, v: &Value) {
    fs::write(p, v.to_string()).unwrap()
}
pub fn load(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}

pub fn prepare(p: &Path, run: u64, number: u64, previous: Option<&str>) {
    let ctx = json!({"repository":"fixture/ignite","repository_id":0,"owner_id":0,
        "git_ref":"refs/heads/main","commit":"b".repeat(40),"workflow":".github/workflows/ci.yml",
        "run_id":run,"attempt":1,"run_number":number,"event":"synthetic",
        "build":"success","heartbeat":"success","promotion_check":"success",
        "site_sha256":"a".repeat(64),"predecessor_sha256":previous});
    save(&p.join("context"), &ctx);
    fs::write(
        p.join("hb"),
        include_bytes!("../fixtures/ignite-v1/heartbeat.json"),
    )
    .unwrap();
    let q = match run {
        98765 => include_str!("../fixtures/ignite-v1/qualification.json"),
        98766 => include_str!("../fixtures/ignite-v1/qualification-98766.json"),
        _ => panic!("unknown fixture"),
    };
    fs::write(p.join("q"), q).unwrap();
}
pub fn stage(p: &Path) -> Command {
    let mut c = cli(p);
    c.args([
        "export-ignite-beacon",
        "--heartbeat",
        "hb",
        "--qualification",
        "q",
        "--directory",
        ".",
        "--fixture-context",
        "context",
    ]);
    c
}
