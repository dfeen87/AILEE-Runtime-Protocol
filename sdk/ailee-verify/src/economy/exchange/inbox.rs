//! One local inbox action per menu selection. No connection or dispatch path.
use super::*;
use crate::explorer::{prompt, terminal_text};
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
        "Native settlement history | separate batches | last local observations only. Pending and claimable amounts are unconfirmed."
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

fn export(path: &Path, packet: &Packet) -> Result<()> {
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
    let mut temp = tempfile::NamedTempFile::new_in(&parent)?;
    temp.write_all(&raw_json(&value(packet)?)?)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(parent.join(file))?;
    Ok(())
}

pub(in crate::economy) fn dashboard(
    trust: Option<&Path>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    writeln!(out, "\nSERVICE INBOX | offline | unpaid regtest rehearsals")?;
    match run(Command::Inbox) {
        Ok(v)=>summary(out,&v)?,
        Err(_)=>writeln!(out,"Local orders and settlement records unavailable. Check the private identity and journal. File inspection and independent replay still work.")?,
    }
    writeln!(
        out,
        "A proposal grants no authority. Rehearsals create no earnings."
    )?;
    writeln!(
        out,
        "1  Inspect signed file     2  Import proposal     3  Review as requester"
    )?;
    writeln!(
        out,
        "4  Export local message    5  Replay receipt       0  Back"
    )?;
    // EOF, blank input or an unfinished line cancels. Propagate input errors so
    // remaining bytes of a malformed prompt cannot become dashboard commands.
    macro_rules! ask {
        ($label:expr,$limit:expr) => {{
            match prompt(input, out, $label, $limit)? {
                Some(v) if !v.is_empty() => v,
                _ => return Ok(()),
            }
        }};
    }
    let action = ask!("Inbox action: ", 8);
    if action == "4" {
        let pin = ask!("Local order pin: ", 64);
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
        return Ok(());
    }
    let path = ask!("Signed message path: ", 4096);
    let trust = match trust {
        Some(p) => p.to_owned(),
        None => PathBuf::from(ask!("Independent role trust file: ", 4096)),
    };
    let Ok(at) = ask!("Reference Unix seconds: ", 20).parse() else {
        writeln!(out, "Invalid time.")?;
        return Ok(());
    };
    let ctx = Context { trust, at };
    let Ok(packet) = read::<Packet>(Path::new(&path)).and_then(|p| {
        p.trusted(&ctx)?;
        Ok(p)
    }) else {
        writeln!(
            out,
            "Unverified message. Check the file, signatures and independent role keys. No change."
        )?;
        return Ok(());
    };
    let o = &packet.order;
    writeln!(
        out,
        "Authenticated {} | {} | {} sat, ceiling {} | expires {}",
        value(&packet.stage())?,
        o.manifest.driver,
        o.quote_sat,
        o.max_quote_sat,
        o.expires_at
    )?;
    writeln!(
        out,
        "Requester {}\nProvider  {}\nOrder     {}\nManifest  {}\nRequires  {} = true",
        o.requester_key, o.provider_id, packet.pin, o.evidence_sha256, o.required_true
    )?;
    if let Some(rule) = o.publication {
        writeln!(
            out,
            "Web publication integrity comparison | {}",
            rule.description()
        )?;
    }
    if at < packet.latest() || at >= o.expires_at {
        writeln!(out, "Outside dispatch window. Historical replay only.")?;
    }
    if let Some(d) = &packet.delivery {
        writeln!(
            out,
            "Claimed report {} | evidence unverified until replay",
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
    let pin = ask!("Independently retained order pin: ", 64);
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
        let (Ok(min_quote_sat), Ok(max_input_bytes)) = (
            ask!("Local minimum quote (sat): ", 16).parse(),
            ask!("Total evidence byte limit: ", 8).parse(),
        ) else {
            writeln!(out, "Invalid local policy.")?;
            return Ok(());
        };
        writeln!(out,"Admit at a minimum of {min_quote_sat} sat and up to {max_input_bytes} input bytes. No acceptance or execution.")?;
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
        let review = action == "3";
        let word = if review { "review" } else { "replay" };
        if review {
            writeln!(out, "A matching replay records a signed local review.")?;
        }
        if ask!(&format!("Type {word} to verify offline: "), 16) == word {
            match delivery::replay(packet, &decision, Path::new(&evidence), review) {
                Ok(v) => writeln!(out, "Replay verified | {} | local review recorded = {review}", v["report"])?,
                Err(_) => writeln!(out, "Replay or review failed. Check evidence, trust and local authorization. Inspect the inbox before continuing.")?,
            }
        }
    }
    Ok(())
}
