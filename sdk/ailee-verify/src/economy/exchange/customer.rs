//! One guided, local Web template. The signed order carries the acceptance rule.
//! No script, endpoint, path, prose or verdict is supplied by a counterparty.
use super::*;
use crate::economy::onboarding::{menu_choice, prompt};
use crate::explorer::terminal_text;
use std::{
    io::{BufRead, Write},
    os::unix::fs::PermissionsExt,
};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(in crate::economy) enum Criterion {
    CompareBodies,
    RequireEqualBodies,
}

impl Criterion {
    pub(super) fn description(self) -> &'static str {
        match self {
            Self::CompareBodies => {
                "Report whether the two archived response bodies match. Either outcome qualifies."
            }
            Self::RequireEqualBodies => {
                "Require the two archived response bodies to match byte for byte."
            }
        }
    }

    pub(super) fn check(self, report: &Value) -> Result<()> {
        let link = &report["links"][0];
        check(
            report["graph_verified"] == true
                && report["verified_node_count"] == 2
                && report["verified_link_count"] == 1
                && link["link_verified"] == true
                && link["left_id"] == "mirror"
                && link["right_id"] == "origin"
                && link["same_body"].is_boolean(),
            "complete two-package comparison required",
        )?;
        check(
            self == Self::CompareBodies || link["same_body"] == true,
            "archived bodies differ",
        )
    }

    pub(super) fn summary(self, p: &Packet, native: &Value, report: &str) -> Result<String> {
        self.check(native)?;
        let link = &native["links"][0];
        let outcome = if link["same_body"] == true {
            "match byte for byte"
        } else {
            "differ"
        };
        let urls = if link["same_url"] == true {
            "the same"
        } else {
            "different"
        };
        let bytes = |id: &str| -> Result<u64> {
            native["nodes"]
                .as_array()
                .and_then(|a| a.iter().find(|n| n["id"] == id))
                .and_then(|n| n["body_bytes"].as_u64())
                .ok_or_else(|| "missing body length".into())
        };
        let criterion = self.description();
        let order = &p.order;
        Ok(format!(
            "Web publication integrity comparison

The archived response bodies {outcome}.
Origin {} bytes | Mirror {} bytes | Recorded URLs are {urls}.

Criterion met. {criterion}
The recipient checked the requester and provider signatures, the approved
order, all four file hashes, the two packages and body commitments, both
computation receipts and the comparison link. The independently replayed
report matched the signed delivery.

This checks archived bytes only. It cannot establish the live page, the
publisher's identity or the truth of the content, capture time or authenticity,
original execution, independent administration or Bitcoin finality.

Unpaid rehearsal | quote {} sat | ceiling {} sat | dispatch before Unix {}
No funding, settlement or earnings were verified.

Order  {}
Report {report}
",
            bytes("origin")?,
            bytes("mirror")?,
            order.quote_sat,
            order.max_quote_sat,
            order.expires_at,
            p.pin
        ))
    }
}

// Stage the exact approved input bytes before preview. Only constant aliases and
// private paths reach native graph creation, including during interactive use.
fn prepare(root: &Path, paths: [String; 3], rule: Criterion) -> Result<Manifest> {
    let dir = root.join("evidence");
    fs::create_dir(&dir)?;
    let mut files = BTreeMap::new();
    for (name, path) in ["origin", "mirror", "policies"].into_iter().zip(paths) {
        let limit = if name == "policies" {
            32768
        } else {
            16 * 1024 * 1024
        };
        let data = read_bounded(Path::new(&path), limit, false)?;
        files.insert(name.to_owned(), hash(&data));
        fs::write(dir.join(name), data)?;
    }
    let path = |name: &str| {
        dir.join(name)
            .to_str()
            .map(str::to_owned)
            .ok_or("invalid local path")
    };
    let command = crate::Cli::try_parse_from([
        "ailee-verify",
        "export-web-graph",
        "--pins",
        &path("policies")?,
        "--package",
        &format!("origin={}", path("origin")?),
        "--package",
        &format!("mirror={}", path("mirror")?),
        "--link",
        "origin:mirror",
        "--output",
        &path("graph")?,
    ])
    .map_err(|_| "graph input")?
    .cmd;
    let graph = crate::run_verification(command)?;
    files.insert(
        "graph".into(),
        hash(&read_bounded(&dir.join("graph"), 16384, false)?),
    );
    let pins = BTreeMap::from([(
        "graph".into(),
        graph["graph_sha256"].as_str().ok_or("graph")?.to_owned(),
    )]);
    let manifest = Manifest {
        driver: "web".into(),
        files,
        pins,
    };
    let task = manifest.task(String::new());
    rule.check(&task.native_report(&dir, 64 * 1024 * 1024)?)?;
    fs::write(root.join("manifest.json"), raw_json(&value(&manifest)?)?)?;
    Ok(manifest)
}

fn stage(path: &Path) -> Result<(tempfile::TempDir, PathBuf)> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let target = parent.join(path.file_name().ok_or("output directory")?);
    check(
        !parent.starts_with(book::home()?.canonicalize()?) && !target.try_exists()?,
        "use a fresh output directory",
    )?;
    Ok((
        tempfile::Builder::new()
            .prefix(".ailee-request-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)?,
        target,
    ))
}

#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn finish(staged: tempfile::TempDir, target: &Path) -> Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, staged.path(), CWD, target, RenameFlags::NOREPLACE)?;
    let _ = staged.keep();
    Ok(())
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn finish(staged: tempfile::TempDir, target: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(target)?;
    for entry in fs::read_dir(staged.path())? {
        let entry = entry?;
        fs::rename(entry.path(), target.join(entry.file_name()))?;
    }
    Ok(())
}

struct Request {
    buyer: String,
    provider: String,
    ad: Value,
    ceiling: u64,
    deadline: u64,
    rule: Criterion,
}

impl Request {
    fn sign(self, root: &Path, manifest: &Manifest, trust: PathBuf) -> Result<Value> {
        let mut nonce = [0; 32];
        getrandom::getrandom(&mut nonce).map_err(|_| "request identifier")?;
        let listing = json!({"kind":"request","entry":{"request_id":hex::encode(nonce),
            "driver":"web","opt_in":true,"evidence_sha256":manifest.commitment()?,
            "expires_at":self.deadline,"max_quote_sat":self.ceiling}});
        let ctx = Context {
            trust,
            at: onboarding::unix_now()?,
        };
        let path = root.join("request.json");
        fs::write(&path, raw_json(&listing)?)?;
        let feed = root.join("feed.json");
        Book::with(|b| {
            check(
                b.me.key == self.buyer && b.me.network == "regtest",
                "requester changed",
            )?;
            let request = discovery::sign_listing(b, &path, ctx.at)?;
            fs::write(path, raw_json(&request)?)?;
            fs::write(&feed, raw_json(&json!([request, self.ad]))?)?;
            let packet =
                Packet::propose(b, &feed, &root.join("manifest.json"), &ctx, Some(self.rule))?;
            check(
                packet.order.provider_id == self.provider
                    && packet.order.manifest == *manifest
                    && packet.order.expires_at == self.deadline,
                "changed proposal",
            )?;
            fs::write(root.join("proposal.json"), raw_json(&value(&packet)?)?)?;
            fs::write(root.join("order.pin"), format!("{}\n", packet.pin))?;
            Jobs::load(b)?.commit(b, &packet.pin.clone(), ctx.at, Change::Proposed(packet))
        })
    }
}

pub(in crate::economy) fn requester(
    trust: Option<&Path>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    macro_rules! ask {
        ($label:expr,$limit:expr) => {{
            match prompt(input, out, $label, $limit)? {
                Some(v) if !v.is_empty() => v,
                _ => {
                    writeln!(out, "Cancelled.")?;
                    return Ok(());
                }
            }
        }};
    }
    writeln!(
        out,
        "\nCUSTOMER SERVICES  /  Offline practice\nCompare two saved web archives. No live fetch, sending or payment.\nFor private pairing, use pilot customer in a separate terminal."
    )?;
    writeln!(
        out,
        "1  Prepare a signed Web comparison request (regtest identity needed)\n2  Replay a signed delivery and read its summary"
    )?;
    let Some(action) = menu_choice(input, out, "Customer choice: ", 2, "1 prepares a local comparison. 2 checks the delivery against retained files.\nUse the same independent role keys.")? else {
        return Ok(());
    };
    if action.is_empty() || action == "0" {
        return Ok(());
    }
    if !matches!(action.as_str(), "1" | "2") {
        writeln!(out, "Reopen C and choose 1 or 2. H explains both.")?;
        return Ok(());
    }
    let buyer = if action == "1" {
        let Ok(me) = Book::inspect(|b| {
            check(b.me.network == "regtest", "practice only")?;
            value(&b.me.key)
        }) else {
            writeln!(
                out,
                "Set up a disposable regtest requester with option 2 first."
            )?;
            return Ok(());
        };
        writeln!(
            out,
            "Have the signed listing, role keys, both archives and policies ready."
        )?;
        Some(me.as_str().ok_or("requester")?.to_owned())
    } else {
        writeln!(
            out,
            "Use your approved keys, signed delivery, order.pin and evidence folder."
        )?;
        None
    };
    let trust = match trust {
        Some(path) => path.to_owned(),
        None => PathBuf::from(ask!("Your independently approved role file: ", 4096)),
    };
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) && !discovery::valid_trust_file(&trust) {
        writeln!(
            out,
            "Cannot read approved role keys. Check the JSON file and retry C."
        )?;
        return Ok(());
    }
    if action == "2" {
        let path = onboarding::input_file(input, out, "Signed delivery file: ")?;
        let approved = onboarding::input_file(input, out, "Your original order.pin file: ")?;
        let evidence = ask!("Your retained evidence folder: ", 4096);
        if std::io::IsTerminal::is_terminal(&std::io::stdin()) && !Path::new(&evidence).is_dir() {
            writeln!(
                out,
                "Evidence folder unavailable. Check the original folder and retry C."
            )?;
            return Ok(());
        }
        if ask!("Type replay to check the archived bytes: ", 16) != "replay" {
            return Ok(());
        }
        let result = (|| -> Result<Value> {
            let pin = String::from_utf8(read_bounded(Path::new(&approved), 65, false)?)?
                .trim_end()
                .to_string();
            let ctx = Context {
                trust,
                at: onboarding::unix_now()?,
            };
            let packet: Packet = read(Path::new(&path))?;
            check(
                packet.order.publication.is_some(),
                "not a customer Web order",
            )?;
            delivery::replay(packet, &Decision { pin, ctx }, Path::new(&evidence), false)
        })();
        match result {
            Ok(v) => {
                let summary=v["publication_summary"].as_str().ok_or("summary")?;
                // Wrap this display only. The native JSON and signed result stay intact.
                if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                    for line in summary.lines() {
                        let mut width=0;
                        for word in line.split_whitespace() {
                            if width>0 && width+word.len()+1>78 {
                                writeln!(out)?;
                                width=0;
                            }
                            if width>0 {write!(out," ")?; width+=1;}
                            write!(out,"{word}")?;
                            width+=word.len();
                        }
                        writeln!(out)?;
                    }
                    writeln!(out,"Keep the signed delivery, original evidence and independent order pin.")?;
                } else {
                    writeln!(out,"{summary}")?;
                }
            }
            Err(_) => writeln!(out, "Unverified delivery. Check the signed file, retained order,\nevidence and role approvals.")?,
        }
        return Ok(());
    }

    let buyer = buyer.ok_or("requester unavailable")?;
    let ad = ask!("Signed provider listing file: ", 4096);
    let now = onboarding::unix_now()?;
    let Ok((ad, provider, quote, expiry)) = discovery::publication_ad(Path::new(&ad), &trust, now)
    else {
        writeln!(
            out,
            "No eligible Web offer. Check the listing, trust and expiry."
        )?;
        return Ok(());
    };
    if discovery::exchange_roles(&trust, &buyer, &provider).is_err() {
        writeln!(
            out,
            "The requester and provider must be approved separately."
        )?;
        return Ok(());
    }
    let minutes = (expiry - now) / 60;
    writeln!(out,"Provider {provider}\nIndicative quote {quote} sat. No payment or deposit. Offer has {minutes} full minutes left.")?;
    let Ok(ceiling) = ask!("Maximum indicative price (whole sat): ", 16).parse::<u64>() else {
        writeln!(out, "Invalid price ceiling.")?;
        return Ok(());
    };
    if !(quote..=MONEY).contains(&ceiling) {
        writeln!(out, "Price ceiling outside the eligible range.")?;
        return Ok(());
    }
    let Ok(window) = ask!("Dispatch deadline in whole minutes from now: ", 5).parse::<u64>() else {
        writeln!(out, "Invalid deadline.")?;
        return Ok(());
    };
    if !(1..=minutes.min(10080)).contains(&window) {
        writeln!(out, "Deadline must fit the provider offer.")?;
        return Ok(());
    }
    let deadline = now + window * 60;
    writeln!(out, "Both packages and the link must replay completely.")?;
    writeln!(
        out,
        "1  {}\n2  {}",
        Criterion::CompareBodies.description(),
        Criterion::RequireEqualBodies.description()
    )?;
    let rule = match ask!("Choose acceptance rule: ", 4).as_str() {
        "1" => Criterion::CompareBodies,
        "2" => Criterion::RequireEqualBodies,
        _ => {
            writeln!(out, "Invalid rule.")?;
            return Ok(());
        }
    };
    writeln!(out,"Use only archives you may process and share with this provider. No live fetch. Raw content may be private.")?;
    if ask!("Type approved to confirm permission: ", 16) != "approved" {
        return Ok(());
    }
    let paths = [
        ask!("Origin archive: ", 4096),
        ask!("Mirror archive: ", 4096),
        ask!("Your approved package policies: ", 4096),
    ];
    let path = ask!("New private request folder outside AILEE_HOME: ", 4096);
    let Ok((staged, target)) = stage(Path::new(&path)) else {
        writeln!(out, "Choose a new folder outside your identity directory.")?;
        return Ok(());
    };
    let Ok(manifest) = prepare(staged.path(), paths, rule) else {
        writeln!(
            out,
            "Evidence incomplete, unapproved or inconsistent with the rule. No request signed."
        )?;
        return Ok(());
    };
    writeln!(out,"\nReview Web publication integrity comparison\nRequester {buyer}\nProvider  {provider}\nTwo approved archives | {}\nQuote {quote} sat | ceiling {ceiling} sat | dispatch before {deadline} Unix seconds\nLocal folder {}",rule.description(),terminal_text(&target.to_string_lossy()))?;
    writeln!(
        out,
        "Signing creates a proposal only. No acceptance, publication, dispatch or payment."
    )?;
    if ask!("Type prepare to sign and save locally: ", 16) != "prepare" {
        writeln!(out, "Cancelled. No request signed.")?;
        return Ok(());
    }
    let request = Request {
        buyer,
        provider,
        ad,
        ceiling,
        deadline,
        rule,
    };
    let Ok(packet) = request.sign(staged.path(), &manifest, trust) else {
        writeln!(
            out,
            "Could not prepare the request. Recheck the offer, clock, identity and inbox."
        )?;
        return Ok(());
    };
    if finish(staged, &target).is_err() {
        writeln!(out,"Order {} committed. Folder export failed. Recover the proposal from I then 4. Preserve the source archives.",packet["pin"])?;
    } else {
        writeln!(out,"Prepared proposal.json and evidence for private review. Keep order.pin and the original inputs separately. Nothing sent.")?;
    }
    Ok(())
}
