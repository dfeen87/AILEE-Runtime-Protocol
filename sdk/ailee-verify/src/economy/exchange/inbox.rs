//! One local inbox action per menu selection. No connection or dispatch path.
use super::*;
use crate::economy::onboarding::{menu_choice, prompt};
use crate::explorer::terminal_text;
use std::io::{BufRead, Write};

fn summary(out: &mut impl Write, v: &Value) -> Result<()> {
    let orders = v["orders"].as_array().ok_or("orders")?;
    writeln!(
        out,
        "{} | local tick {} | journal verified",
        v["network"].as_str().ok_or("network")?,
        v["tick"]
    )?;
    writeln!(
        out,
        "Operator  {}",
        v["operator"].as_str().ok_or("identity")?
    )?;
    if orders.is_empty() {
        writeln!(
            out,
            "No local orders. Import requires independent approval."
        )?;
    } else {
        writeln!(
            out,
            "Local orders, latest first. Times are recorded reference seconds."
        )?;
        for j in orders.iter().take(10) {
            writeln!(
                out,
                "  {}  {}  |  {} sat quote  |  tick {}  |  expires {}",
                j["driver"].as_str().ok_or("driver")?,
                j["state"].as_str().ok_or("state")?,
                j["quote_sat"],
                j["tick"],
                j["expires_at"]
            )?;
            writeln!(out, "    Order     {}", j["pin"].as_str().ok_or("pin")?)?;
            writeln!(
                out,
                "    Evidence  {}",
                j["evidence_sha256"].as_str().ok_or("manifest")?
            )?;
            if let Some(digest) = j["report"].as_str() {
                writeln!(out, "    Report    {digest}")?;
            }
            if j["state"] == "indeterminate" {
                writeln!(
                    out,
                    "    Outcome unknown. Preserve the journal. Do not retry."
                )?;
            }
        }
        if orders.len() > 10 {
            writeln!(
                out,
                "Showing 10 of {}. Run service exchange inbox for all records.",
                orders.len()
            )?;
        }
    }
    let records = v["native_settlement_records"]
        .as_array()
        .ok_or("settlements")?;
    writeln!(
        out,
        "Native settlement history | last local observations only.\nPending and claimable amounts are unconfirmed."
    )?;
    if records.is_empty() {
        writeln!(
            out,
            "No settlement records. Live payment status unverified."
        )?;
    }
    for r in records.iter().take(5) {
        writeln!(
            out,
            "  Tick {}  {}  batch {}",
            r["tick"], r["state"], r["batch"]
        )?;
    }
    if records.len() > 5 {
        writeln!(out, "Showing 5 of {}. See rewards history.", records.len())?;
    }
    let tip = &v["last_bitcoin_observation"];
    if tip.is_null() {
        writeln!(
            out,
            "No Bitcoin observation recorded. Local ticks remain available."
        )?;
    } else {
        writeln!(
            out,
            "Last recorded Bitcoin observation at tick {} | height {} | {} | no live check",
            tip["tick"], tip["height"], tip["hash"]
        )?;
    }
    Ok(())
}

fn destination_path(path: &Path) -> Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let file = path.file_name().ok_or("filename")?;
    check(
        !parent.starts_with(book::home()?.canonicalize()?),
        "private output",
    )?;
    check(parent.is_dir() && !path.try_exists()?, "expected new file")?;
    Ok(parent.join(file))
}

fn export(path: &Path, packet: &Packet) -> Result<()> {
    let dest = destination_path(path)?;
    let mut temp = tempfile::NamedTempFile::new_in(dest.parent().ok_or("parent")?)?;
    temp.write_all(&raw_json(&value(packet)?)?)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(dest)?;
    Ok(())
}

pub(in crate::economy) fn dashboard(
    trust: Option<&Path>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    writeln!(out, "\nSERVICE INBOX  /  Offline signed files")?;
    writeln!(
        out,
        "Use S for paired requests. These regtest orders are unpaid practice."
    )?;
    match run(Command::Inbox) {
        Ok(v)=>summary(out,&v)?,
        Err(_)=>writeln!(out,"Local records unavailable. Use dashboard 2 to select your identity.\nInspection and independent replay work without an identity.")?,
    }
    writeln!(out, "\n1  Inspect a signed file and check its scope\n2  Import a proposal for review only\n3  Review a delivery as the requester\n4  Export a local message to a new file\n5  Replay a receipt against retained evidence")?;
    // EOF, blank input or an unfinished line cancels. Propagate input errors so
    // remaining bytes of a malformed prompt cannot become dashboard commands.
    macro_rules! ask {
        ($label:expr,$limit:expr) => {{
            loop {
                let Some(v) = prompt(input, out, $label, $limit)? else { return Ok(()) };
                match v.to_ascii_lowercase().as_str() {
                    "" | "0" | "b" | "back" | "cancel" => {
                        writeln!(out, "Cancelled. No change.")?;
                        return Ok(())
                    }
                    "x" | "exit" => return Err(crate::economy::onboarding::Exit.into()),
                    "h" | "help" | "?" => writeln!(out, "Use your own local files and independent pins. Prefix literal filenames like 0 with ./ or use absolute paths. 0 returns without approval.")?,
                    _ => break v,
                }
            }
        }};
    }
    let Some(action) = menu_choice(input, out, "Inbox action: ", 5, "Start with 1 to check a signed message. 2 admits a proposal for review.\n3 records a review. 4 writes a new file. 5 replays retained evidence.\nFor private paired work use dashboard 12.")? else {
        return Ok(());
    };
    if action.is_empty() || action == "0" {
        return Ok(());
    }
    if action == "4" {
        let pin = ask!("Local order pin: ", 64);
        if !digest(&pin) {
            writeln!(
                out,
                "Use a 64-character lowercase order pin from your local inbox."
            )?;
            return Ok(());
        }
        let packet = match run(Command::Export { pin })
            .and_then(|v| Ok(serde_json::from_value::<Packet>(v)?))
        {
            Ok(p) => p,
            Err(_) => {
                writeln!(out, "No export available for that order.")?;
                return Ok(());
            }
        };
        writeln!(
            out,
            "Export {} for {} | {} | includes file hashes, policy pins and public keys.",
            value(&packet.stage())?,
            packet.order.manifest.driver,
            packet.pin
        )?;
        let path = ask!("New file outside AILEE_HOME: ", 4096);
        if destination_path(Path::new(&path)).is_err() {
            writeln!(
                out,
                "Export failed. Choose an unused filename outside AILEE_HOME."
            )?;
            return Ok(());
        }
        writeln!(out, "Local destination {}", terminal_text(&path))?;
        if ask!("Type export to save: ", 16) == "export" {
            match export(Path::new(&path), &packet) {
                Ok(()) => writeln!(out, "Message exported locally. Nothing published.")?,
                Err(_) => writeln!(
                    out,
                    "Export failed. Choose an unused file outside AILEE_HOME."
                )?,
            }
        }
        return Ok(());
    }
    if !matches!(action.as_str(), "1" | "2" | "3" | "5") {
        writeln!(out, "Reopen I and choose 1 through 5 or H for help.")?;
        return Ok(());
    }
    writeln!(
        out,
        "{}",
        match action.as_str() {
            "1" => "Use a signed exchange JSON file and independently approved role keys.",
            "2" => "Have the signed proposal, trusted keys and original order pin ready.",
            "3" => "Replay a delivery and record a signed review only after confirmation.",
            _ => "Use the signed delivery, trusted keys, original pin and retained evidence.",
        }
    )?;
    let path = ask!("Signed message path: ", 4096);
    let Ok(packet) = read::<Packet>(Path::new(&path)).and_then(|p| {
        p.authenticate()?;
        Ok(p)
    }) else {
        writeln!(
            out,
            "Unverified message. Choose a readable signed exchange file in I. No change."
        )?;
        return Ok(());
    };
    let trust = match trust {
        Some(p) => p.to_owned(),
        None => PathBuf::from(ask!("Independent role trust file: ", 4096)),
    };
    if discovery::exchange_roles(
        &trust,
        &packet.order.requester_key,
        &packet.order.provider_id,
    )
    .is_err()
    {
        writeln!(
            out,
            "Unverified message. Check the independent trust file and role keys. No change."
        )?;
        return Ok(());
    }
    let Some(at) =
        crate::economy::onboarding::reference_time(&ask!("Reference Unix seconds or now: ", 20))?
    else {
        writeln!(out, "Invalid time. Reopen I and use whole Unix seconds.")?;
        return Ok(());
    };
    let ctx = Context { trust, at };
    let o = &packet.order;
    writeln!(
        out,
        "Authenticated {} | {} | expires {} (Unix seconds)\nPractice quote {} sat | ceiling {} sat",
        value(&packet.stage())?,
        o.manifest.driver,
        o.expires_at,
        o.quote_sat,
        o.max_quote_sat
    )?;
    writeln!(
        out,
        "Requester {}\nProvider  {}\nOrder     {}\nManifest  {}\nRequires  {} = true",
        o.requester_key, o.provider_id, packet.pin, o.evidence_sha256, o.required_true
    )?;
    if let Some(rule) = o.publication {
        writeln!(
            out,
            "Web publication integrity comparison\n{}",
            rule.description()
        )?;
    }
    if at < packet.latest() || at >= o.expires_at {
        writeln!(out, "Outside dispatch window. Historical replay only.")?;
    }
    if let Some(d) = &packet.delivery {
        writeln!(
            out,
            "Claimed report (evidence unverified until replay)\n  {}",
            d.claim.report
        )?;
    }
    if action == "1" {
        writeln!(
            out,
            "Approved inputs in the signed order\n{}",
            serde_json::to_string_pretty(&o.manifest)?
        )?;
        return Ok(());
    }
    let pin = ask!("Independently retained order pin:\n> ", 64);
    if pin != packet.pin {
        writeln!(out, "Approval mismatch. No change.")?;
        return Ok(());
    }
    let decision = Decision { pin, ctx };
    if action == "2" {
        if packet.stage() != State::Proposed || !(o.issued_at..o.expires_at).contains(&at) {
            writeln!(out, "Only an active proposal can be imported.")?;
            return Ok(());
        }
        let Ok(min_quote_sat) =
            ask!("Local minimum quote (sat, use 00 for a zero floor): ", 16).parse::<u64>()
        else {
            writeln!(out, "Enter a whole minimum quote. Nothing admitted.")?;
            return Ok(());
        };
        if min_quote_sat > o.quote_sat {
            writeln!(out, "Quote is below your minimum. Nothing admitted.")?;
            return Ok(());
        }
        let Ok(max_input_bytes @ 1..=67108864) =
            ask!("Total evidence byte limit: ", 8).parse::<u64>()
        else {
            writeln!(out, "Use 1 through 67108864 bytes. Nothing admitted.")?;
            return Ok(());
        };
        writeln!(out,"Minimum {min_quote_sat} sat | up to {max_input_bytes} input bytes.\nImport only. No acceptance or execution.")?;
        if ask!("Type import to admit: ", 16) == "import" {
            match admit(
                packet,
                decision,
                Policy {
                    min_quote_sat,
                    max_input_bytes,
                },
            ) {
                Ok(_) => writeln!(
                    out,
                    "Admitted locally. Agreement and authorization remain separate."
                )?,
                Err(_) => writeln!(
                    out,
                    "Admission failed. Check the operator, limits, trust and existing orders."
                )?,
            }
        }
    } else {
        if packet.delivery.is_none() {
            writeln!(out, "No delivery in this message.")?;
            return Ok(());
        }
        let evidence = ask!("Local evidence directory: ", 4096);
        if !Path::new(&evidence).is_dir() {
            writeln!(
                out,
                "Choose an existing local evidence directory. No check run."
            )?;
            return Ok(());
        }
        let review = action == "3";
        let word = if review { "review" } else { "replay" };
        if review {
            writeln!(out, "A matching replay records a signed local review.")?;
        }
        if ask!(&format!("Type {word} to verify offline: "), 16) == word {
            match delivery::replay(packet, &decision, Path::new(&evidence), review) {
                Ok(v) => {
                    let digest = v["report"].as_str().ok_or("report unavailable")?;
                    writeln!(out, "\nReplay verified\nReport commitment\n  {digest}")?;
                    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                        if review {
                            writeln!(out,"Signed local review recorded. Use I then 4 to export a message.")?;
                        } else {
                            writeln!(out,"Evidence checked only. No signed review recorded.\nUse I then 3 to review as the requester.")?;
                        }
                    } else {
                        writeln!(out,"local review recorded = {review}")?;
                    }
                }
                Err(_) => writeln!(out, "Replay or review failed. Check evidence, trust and local authorization.\nInspect the Inbox before continuing.")?,
            }
        }
    }
    Ok(())
}
