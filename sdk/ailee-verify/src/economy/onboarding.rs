//! Guided setup over the existing local identity and receiving registration.
//! Only a confirmed directory check uses HTTPS. No publication, work or payments.
use super::*;
use std::io::{BufRead, Write};

fn location() -> Result<Option<PathBuf>> {
    if env::var_os("AILEE_HOME").is_none() {
        return Ok(None);
    }
    book::home().map(Some).map_err(|_| {
        "Set AILEE_HOME to an absolute operator path with an existing parent. For a new identity, leave the final directory uncreated.".into()
    })
}

fn exists(p: &Path) -> Result<bool> {
    match fs::symlink_metadata(p) {
        Ok(_) => Ok(true), // Existing invalid state must fail, never be reset.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub fn status() -> Result<Value> {
    let path = location()?;
    let initialized = match &path {
        Some(p) => exists(p)?,
        None => false,
    };
    if !initialized {
        return Ok(json!({
            "version":"ailee-operator-status/1",
            "home_configured":path.is_some(),
            "identity_initialized":false,
            "network":null,"operator":null,"operator_public_key":null,"registration_authenticated":false,
            "control_proven":false,"reward_observations_recorded":null,"rewards":null,"bitcoin_wallet_balance_sat":null,
            "directory_checked":false,"mainnet_broadcast_enabled":false,
            "work_authorized":false,"funding_verified":false
        }));
    }
    Book::inspect(verified_status).map_err(|_| {
        "Cannot verify AILEE_HOME. Check the original path, owner-only permissions (directory 700, files 600), and journal availability. Preserve incomplete state and recover the complete identity from a trusted backup.".into()
    })
}

fn verified_status(b: &Book) -> Result<Value> {
    net(&b.me.network)?;
    check(valid_name(&b.me.principal), "invalid operator name")?;
    let (registered, controlled) = if b.last("register", "").is_some() {
        let registration = b.registration()?;
        (
            true,
            b.last("control", &id("control", &registration)?).is_some(),
        )
    } else {
        (false, false)
    };
    Ok(json!({
        "version":"ailee-operator-status/1",
        "home_configured":true,"identity_initialized":true,
        "network":b.me.network,"operator":b.me.principal,"operator_public_key":b.me.key,
        "registration_authenticated":registered,"control_proven":controlled,
        "reward_observations_recorded":b.log.iter().any(|s| s.event.kind == "position"),
        "rewards":b.balance()?,"bitcoin_wallet_balance_sat":null,
        "directory_checked":false,"mainnet_broadcast_enabled":false,
        "work_authorized":false,"funding_verified":false
    }))
}

fn same_operator(book: &Book, report: &Value) -> Result<()> {
    check(
        book.me.principal == report["operator"]
            && book.me.network == report["network"]
            && book.me.key == report["operator_public_key"],
        "operator changed during setup. Check AILEE_HOME and start again",
    )
}

pub fn run(input: &mut impl BufRead, out: &mut impl Write) -> Result<()> {
    use crate::explorer::prompt;
    writeln!(out, "AILEE VERIFY | Guided operator setup")?;
    writeln!(
        out,
        "Local AILEE identity only. No wallet keys, deposits, payments or publication."
    )?;
    let Some(path) = location()? else {
        writeln!(
            out,
            "Choose your private operator directory before continuing."
        )?;
        writeln!(
            out,
            "For a NEW identity only: export AILEE_HOME=\"$HOME/.ailee\""
        )?;
        writeln!(
            out,
            "For an existing identity, keep its original AILEE_HOME."
        )?;
        writeln!(out, "Then run ailee-verify onboard again.")?;
        return Ok(());
    };
    let mut current = status()?;
    if current["identity_initialized"] == false {
        let Some(principal) = prompt(
            input,
            out,
            "Operator name (1-64 lowercase letters, digits or hyphens, Enter to cancel): ",
            64,
        )?
        else {
            return Ok(());
        };
        if principal.is_empty() {
            return Ok(());
        }
        check(
            valid_name(&principal),
            "invalid operator name. Use lowercase letters, digits or hyphens",
        )?;
        let Some(network) = prompt(
            input,
            out,
            "Network (regtest for practice or mainnet, Enter to cancel): ",
            16,
        )?
        else {
            return Ok(());
        };
        if network.is_empty() {
            return Ok(());
        }
        net(&network).map_err(|_| "Choose regtest or mainnet. No identity created.")?;
        writeln!(
            out,
            "New operator {principal} ({network}) in {}",
            crate::explorer::terminal_text(&path.to_string_lossy()).replace('\n', "\\n")
        )?;
        let Some(confirm) = prompt(
            input,
            out,
            "Type create to save this identity, or Enter to cancel: ",
            16,
        )?
        else {
            return Ok(());
        };
        if confirm != "create" {
            writeln!(out, "Cancelled. Nothing created.")?;
            return Ok(());
        }
        check(
            book::home()? == path,
            "AILEE_HOME changed. Check the path and start again",
        )?;
        let identity = Book::init(principal, network).map_err(|_| "Could not initialize AILEE_HOME. Check available space, parent permissions and whether the directory already exists. Preserve any existing files.")?;
        writeln!(out, "Private operator identity created. You can resume with ailee-verify onboard using this same AILEE_HOME.")?;
        current = status()?;
        check(
            identity["key"] == current["operator_public_key"],
            "operator changed during setup",
        )?;
    } else {
        writeln!(
            out,
            "Existing operator verified. Identity will not be replaced."
        )?;
    }
    if current["registration_authenticated"] == false {
        writeln!(
            out,
            "Operator {} ({}) | Public service key {}",
            current["operator"].as_str().ok_or("operator")?,
            current["network"].as_str().ok_or("network")?,
            current["operator_public_key"].as_str().ok_or("key")?
        )?;
        let Some(choice) = prompt(
            input,
            out,
            "Optional. Type register to add a public Bitcoin receiving address, or Enter to skip: ",
            16,
        )?
        else {
            return Ok(());
        };
        if choice == "register" {
            let Some(address) = prompt(
                input, out,
                "Public native P2WPKH receiving address (Enter to cancel, never a password, seed or key): ", 128,
            )? else { return Ok(()); };
            if address.is_empty() {
                writeln!(out, "Registration cancelled. Identity preserved.")?;
                return Ok(());
            }
            // Recheck the selected identity inside the single-writer transaction.
            // Do not echo a rejected input or silently rotate a registration.
            current = Book::with(|b| {
                same_operator(b, &current)?;
                destination(&b.me.network, &address).map_err(|_| "Use a canonical public native P2WPKH address for the selected network. Resume with ailee-verify onboard.")?;
                b.enroll(address, false)?;
                verified_status(b)
            })?;
            writeln!(
                out,
                "Receiving address registered locally. Wallet control remains unproven."
            )?;
        } else {
            writeln!(
                out,
                "Registration skipped. Resume later with ailee-verify onboard."
            )?;
        }
    } else {
        writeln!(out, "Existing receiving registration preserved.")?;
    }
    summary(out, &current)?;
    rewards_summary(out, &current)?;
    writeln!(
        out,
        "Next, open ailee-verify dashboard and choose 8 then 1 to verify the offline example."
    )?;
    writeln!(
        out,
        "No work is authorized or funded by this setup. Rewards are last-observed local records."
    )?;
    Ok(())
}

const DIRECTORY: &str = "https://dfeen87.github.io/AILEE-Service-Directory/feed.json";
const MENU: &str = "\nAILEE VERIFY | Operator dashboard\n\
1. Operator status, rewards and last directory check\n\
2. Set up or resume a local identity\n\
3. Check the public directory (HTTPS, confirmation required)\n\
4. View local reward records\n\
5. Check a saved signed catalog (offline)\n\
6. How to participate, publish or renew\n\
7. Sign and export a provider listing (local file only)\n\
8. Verify evidence offline (start here for the tutorial)\n\
9. Open AILEE Operator Control Center (optional graphical dashboard)\n\
10. Customer services (C) — prepare a Web comparison or read a delivery\n\
11. Service inbox (I) — offline orders, deliveries and settlement records\n\
0. Exit";

fn listing_guide(out: &mut impl Write) -> Result<()> {
    writeln!(
        out,
        "Optional submission instructions: https://github.com/dfeen87/AILEE-Service-Directory"
    )?;
    writeln!(out, "Review the network, public key, prices, capacity and expiry. Share only the signed JSON file. Keep AILEE_HOME private.")?;
    writeln!(out, "To renew, use 7 with the same identity and a new filename. Request replacement of the old listing before expiry. Duplicate provider keys invalidate a feed.")?;
    writeln!(out, "To stop advertising, withhold renewal and request removal. Copies may persist. Existing agreements remain separate.")?;
    Ok(())
}

fn summary(out: &mut impl Write, s: &Value) -> Result<()> {
    if s["identity_initialized"] == false {
        writeln!(
            out,
            "Operator identity: not initialized. Choose 2 for setup or 8 for offline verification."
        )?;
        if s["home_configured"] == false {
            writeln!(out, "AILEE_HOME: not configured")?;
        }
    } else {
        let principal = s["operator"].as_str().ok_or("operator name unavailable")?;
        let network = s["network"].as_str().ok_or("network unavailable")?;
        writeln!(
            out,
            "Operator: {} ({})",
            crate::explorer::terminal_text(principal),
            crate::explorer::terminal_text(network)
        )?;
        writeln!(
            out,
            "Receiving registration: {}",
            if s["registration_authenticated"] == true {
                "authenticated (address hidden)"
            } else {
                "not registered"
            }
        )?;
        writeln!(
            out,
            "Wallet control: {}",
            if s["control_proven"] == true {
                "locally recorded witness"
            } else {
                "unproven"
            }
        )?;
    }
    writeln!(
        out,
        "Mainnet broadcast: disabled; setup does not authorize work."
    )?;
    Ok(())
}

fn rewards_summary(out: &mut impl Write, s: &Value) -> Result<()> {
    writeln!(out, "Bitcoin wallet balance: unknown (no wallet access)")?;
    let b = &s["rewards"];
    if b.is_null() {
        writeln!(out, "Rewards unavailable: no initialized local identity.")?;
        return Ok(());
    }
    let network = s["network"].as_str().ok_or("network unavailable")?;
    writeln!(out, "Local reward records ({network})")?;
    if network == "regtest" {
        writeln!(out, "Regtest amounts have no real-world value.")?;
    }
    if s["reward_observations_recorded"] != true {
        writeln!(
            out,
            "No reward observations recorded. No earnings verified here."
        )?;
        return Ok(());
    }
    for (label, field) in [
        ("Confirmed", "confirmed_sat"),
        ("Pending", "pending_sat"),
        ("Quarantined", "quarantined_sat"),
        ("Recorded expenses", "expenses_sat"),
    ] {
        writeln!(
            out,
            "{label}: {} sat",
            b[field].as_u64().ok_or("reward value unavailable")?
        )?;
    }
    writeln!(
        out,
        "Last observation only. Confirmed is the last recorded settlement state. Pending includes claimable amounts. Quarantined amounts are excluded from net rewards."
    )?;
    Ok(())
}

// The directory is a single opt-in public discovery endpoint, not a
// trust root, payment endpoint, peer connection, or execution scheduler.
pub fn dashboard(
    trust: Option<&Path>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    use crate::explorer::prompt;
    writeln!(
        out,
        "Offline by default. Only option 3 can connect, after confirmation. No automatic work or payments."
    )?;
    let mut directory = DirectoryState::NotChecked;
    for _ in 0..128 {
        writeln!(out, "{MENU}")?;
        let Some(action) = prompt(input, out, "Select: ", 16)? else {
            return Ok(());
        };
        match action.as_str() {
            "0" => return Ok(()),
            "1" => {
                match status() {
                    Ok(s) => {
                        summary(out, &s)?;
                        rewards_summary(out, &s)?;
                        directory.display(out, Some(&s))?;
                    }
                    Err(_) => {
                        writeln!(out, "Local operator status unavailable; inspect AILEE_HOME and permissions.")?;
                        directory.display(out, Some(&Value::Null))?;
                    }
                }
            }
            "2" => {
                // Keep a failed setup from becoming a new identity or a
                // directory observation. End on errors or invalid inputs.
                run(input, out)?;
            }
            "3" | "5" => {
                let local_path = if let Some(path) = trust {
                    path.to_path_buf()
                } else {
                    let Some(path) = prompt(
                        input,
                        out,
                        "Path to independently authenticated trusted-keys.json (Enter to cancel): ",
                        4096,
                    )?
                    else {
                        return Ok(());
                    };
                    if path.is_empty() {
                        continue;
                    }
                    PathBuf::from(path)
                };
                let source = if action == "3" {
                    "public HTTPS directory"
                } else {
                    "offline catalog"
                };
                let result = if action == "3" {
                    writeln!(out, "One read-only request to {DIRECTORY}")?;
                    let Some(choice) =
                        prompt(input, out, "Fetch directory now? Type connect: ", 16)?
                    else {
                        return Ok(());
                    };
                    if choice != "connect" {
                        continue;
                    }
                    discovery::plan_url(DIRECTORY, &local_path, unix_now()?)
                } else {
                    let Some(path) = prompt(
                        input,
                        out,
                        "Local signed feed JSON path (Enter to cancel): ",
                        4096,
                    )?
                    else {
                        return Ok(());
                    };
                    if path.is_empty() {
                        continue;
                    }
                    let Some(at) = prompt(
                        input,
                        out,
                        "Reference Unix seconds for expiry (Enter to cancel): ",
                        20,
                    )?
                    else {
                        return Ok(());
                    };
                    if at.is_empty() {
                        continue;
                    }
                    let Ok(at) = at.parse::<u64>() else {
                        directory = DirectoryState::Failed {
                            source,
                            checked_at: unix_now()?,
                        };
                        writeln!(out, "Invalid reference time. Use whole Unix seconds. Previous observation cleared.")?;
                        continue;
                    };
                    discovery::plan_signed(Path::new(&path), &local_path, at)
                };
                let checked_at = unix_now()?;
                match result {
                    Ok(plan) => {
                        directory = DirectoryState::checked(source, checked_at, &plan)?;
                        directory.display(out, None)?;
                        preview_proposals(out, &plan)?;
                        writeln!(out, "No work authorized, funding unverified. Discovery credits no earnings and moves no funds.")?;
                    }
                    Err(_) => {
                        directory = DirectoryState::Failed { source, checked_at };
                        writeln!(out, "Catalog not verified. Check readable JSON files, network, issue time and independently trusted role keys. No plan retained.")?;
                        if action == "3" {
                            writeln!(
                                out,
                                "Check connectivity or use 5 to replay a saved feed offline."
                            )?;
                        } else {
                            writeln!(out, "Use a JSON array with one listing per provider. Unknown issuers fail the entire check.")?;
                        }
                    }
                }
            }
            "4" => match status() {
                Ok(s) => rewards_summary(out, &s)?,
                Err(_) => writeln!(
                    out,
                    "Rewards unavailable; local identity or journal could not be verified."
                )?,
            },
            "10" | "C" | "c" => exchange::requester(trust, input, out)?,
            "11" | "I" | "i" => {
                directory.display(out, None)?;
                if let DirectoryState::Checked { proposals, .. } = &directory {
                    preview_proposals(out, proposals)?;
                }
                exchange::dashboard(trust, input, out)?;
            }
            "7" => listing_wizard(input, out)?,
            "8" => verification_wizard(input, out)?,
            "9" => {
                writeln!(out, "Opening the optional private graphical dashboard. No automatic work or payments.")?;
                out.flush()?;
                if let Err(err) = crate::control_window::launch(Default::default()) {
                    writeln!(out, "{}", err)?;
                }
            }
            "6" => {
                writeln!(
                    out,
                    "Directory: https://dfeen87.github.io/AILEE-Service-Directory/"
                )?;
                writeln!(out, "Verify issuer public keys independently before discovery. Never import trust from a feed automatically.")?;
                listing_guide(out)?;
                writeln!(out, "Five drivers: history, custody, web, reuse, collective. Use ailee-verify --help for advanced verification.")?;
                writeln!(out, "Matches are proposals only. Paid service needs a separate agreement, customer funding, verified delivery, acceptance and settlement. No operator deposit.")?;
                writeln!(
                    out,
                    "Bitcoin checkpoints establish separate evidence. They do not create earnings."
                )?;
            }
            _ => writeln!(
                out,
                "Choose a menu number, C for customer services or I for inbox."
            )?,
        }
    }
    writeln!(
        out,
        "Session action limit reached. Reopen the dashboard to continue."
    )?;
    Ok(())
}

// Keep terminal output short. The advanced commands retain the full native JSON.
fn preview_proposals(out: &mut impl Write, plan: &Value) -> Result<()> {
    const LIMIT: usize = 5;
    let proposals = plan["matches"].as_array().ok_or("matches unavailable")?;
    for m in proposals.iter().take(LIMIT) {
        writeln!(
            out,
            "Proposed {} at {} sat, expires {} (Unix seconds)",
            m["driver"].as_str().ok_or("driver")?,
            m["proposed_quote_sat"].as_u64().ok_or("quote")?,
            m["expires_at"].as_u64().ok_or("expiry")?
        )?;
        writeln!(
            out,
            "  Request  {}",
            m["request_id"].as_str().ok_or("request")?
        )?;
        writeln!(
            out,
            "  Provider {}",
            m["provider_id"].as_str().ok_or("provider")?
        )?;
    }
    if proposals.len() > LIMIT {
        writeln!(
            out,
            "Showing the first {LIMIT} of {} proposals.",
            proposals.len()
        )?;
    }
    Ok(())
}

pub(super) fn unix_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

fn listing_wizard(input: &mut impl BufRead, out: &mut impl Write) -> Result<()> {
    use crate::explorer::prompt;
    let current = status()?;
    if current["identity_initialized"] != true {
        writeln!(out, "Initialize a local operator first (menu option 2).")?;
        return Ok(());
    }
    writeln!(
        out,
        "Prepare a nonbinding signed public capability offer. No payment or publication."
    )?;
    writeln!(out, "Drivers: history, custody, web, reuse, collective. Enter a blank line at any prompt to cancel.")?;
    let Some(selected) = prompt(
        input,
        out,
        "Comma-separated drivers (Enter to cancel): ",
        64,
    )?
    else {
        return Ok(());
    };
    if selected.is_empty() {
        return Ok(());
    }
    let mut chosen = Vec::new();
    for driver in selected.split(',').map(str::trim) {
        check(
            matches!(
                driver,
                "history" | "custody" | "web" | "reuse" | "collective"
            ) && !chosen.contains(&driver),
            "invalid or duplicate driver. Reopen option 7 and list each driver once",
        )?;
        chosen.push(driver);
    }
    let mut offers = Vec::new();
    for driver in chosen {
        let Some(quote) = prompt(
            input,
            out,
            &format!("Indicative satoshis per {driver} job (positive whole number): "),
            16,
        )?
        else {
            return Ok(());
        };
        if quote.is_empty() {
            return Ok(());
        }
        let quote: u64 = quote.parse().map_err(|_| "invalid quote")?;
        check((1..=MONEY).contains(&quote), "quote out of range")?;
        offers.push((driver.to_owned(), quote));
    }
    let Some(capacity) = prompt(input, out, "Combined available job slots (1-128): ", 3)? else {
        return Ok(());
    };
    if capacity.is_empty() {
        return Ok(());
    }
    let capacity: u16 = capacity.parse().map_err(|_| "invalid capacity")?;
    check((1..=128).contains(&capacity), "capacity out of range")?;
    let Some(hours) = prompt(input, out, "Offer lifetime in hours (1-168): ", 3)? else {
        return Ok(());
    };
    if hours.is_empty() {
        return Ok(());
    }
    let hours: u64 = hours.parse().map_err(|_| "invalid lifetime")?;
    check((1..=168).contains(&hours), "lifetime out of range")?;
    let Some(path) = prompt(
        input,
        out,
        "New local output file path (Enter to cancel): ",
        4096,
    )?
    else {
        return Ok(());
    };
    if path.is_empty() {
        return Ok(());
    }
    let path = PathBuf::from(path);
    if exists(&path)? {
        writeln!(out, "Output already exists. Nothing overwritten.")?;
        return Ok(());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()
        .map_err(|_| "Choose a new filename in an existing directory")?;
    if parent.starts_with(book::home()?.canonicalize()?) {
        writeln!(
            out,
            "Choose an output folder outside AILEE_HOME. No listing exported."
        )?;
        return Ok(());
    }
    let path = parent.join(path.file_name().ok_or("Choose a filename")?);
    writeln!(
        out,
        "Output file: {}",
        crate::explorer::terminal_text(&path.to_string_lossy()).replace('\n', "\\n")
    )?;
    writeln!(
        out,
        "Public service key: {}",
        current["operator_public_key"].as_str().ok_or("key")?
    )?;
    writeln!(
        out,
        "Review: {capacity} combined slots, {hours} hours, network {}.",
        crate::explorer::terminal_text(current["network"].as_str().ok_or("network")?)
    )?;
    for (driver, quote) in &offers {
        writeln!(out, "  {driver}: {quote} sat per job")?;
    }
    writeln!(out, "The listing includes the public service identity key, network and terms, never the receiving address or signer secret.")?;
    let Some(confirm) = prompt(
        input,
        out,
        "Type export to sign and save locally, or Enter to cancel: ",
        16,
    )?
    else {
        return Ok(());
    };
    if confirm != "export" {
        writeln!(out, "Cancelled; no signed listing exported.")?;
        return Ok(());
    }
    let now = unix_now()?;
    let expiry = now.checked_add(hours * 3600).ok_or("expiry")?;
    let signed = Book::inspect(|book| {
        same_operator(book, &current)?;
        discovery::sign_provider(book, offers, capacity, expiry, now)
    })?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|_| {
        "Cannot create an export. Check output directory permissions and available space."
    })?;
    serde_json::to_writer_pretty(&mut temp, &signed)?;
    temp.write_all(b"\n")?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(&path)
        .map_err(|_| "cannot create new output file")?;
    writeln!(
        out,
        "Signed listing exported locally. Issued {now}, expires {expiry} (Unix seconds)."
    )?;
    listing_guide(out)?;
    writeln!(
        out,
        "No listing published, work accepted, or Bitcoin spent."
    )?;
    Ok(())
}

// A session-local observation summary only. It never carries an executable
// plan or a payment claim. Failure replaces the prior result, not merely a badge.
enum DirectoryState {
    NotChecked,
    Failed {
        source: &'static str,
        checked_at: u64,
    },
    Checked {
        source: &'static str,
        checked_at: u64,
        reference_time: u64,
        network: String,
        listings: u64,
        proposed_providers: Vec<String>,
        proposals: Value,
        unmatched: usize,
    },
}
impl DirectoryState {
    fn checked(source: &'static str, checked_at: u64, plan: &Value) -> Result<Self> {
        check(
            plan["catalog_authenticity_verified"] == true,
            "unauthenticated catalog",
        )?;
        let proposed_providers = plan["matches"]
            .as_array()
            .ok_or("matches")?
            .iter()
            .map(|m| {
                m["provider_id"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or("provider")
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(Self::Checked {
            source,
            checked_at,
            reference_time: plan["as_of"].as_u64().ok_or("reference time")?,
            network: plan["network"].as_str().ok_or("network")?.to_owned(),
            listings: plan["authenticated_listing_count"]
                .as_u64()
                .ok_or("listing count")?,
            proposed_providers,
            proposals: json!({"matches":plan["matches"]}),
            unmatched: plan["unmatched"].as_array().ok_or("unmatched")?.len(),
        })
    }
    fn display(&self, out: &mut impl Write, operator: Option<&Value>) -> Result<()> {
        match self {
            Self::NotChecked => {
                writeln!(out, "Connectivity: directory not checked in this session.")?
            }
            Self::Failed { source, checked_at } => {
                writeln!(out, "Connectivity: last {source} check failed at Unix time {checked_at}. No verified observation retained.")?;
            }
            Self::Checked {
                source,
                checked_at,
                reference_time,
                network,
                listings,
                proposed_providers,
                unmatched,
                ..
            } => {
                if *listings == 0 {
                    writeln!(out, "Empty catalog ({source}, {network}) at {checked_at}. Expiry reference {reference_time} (Unix seconds).")?;
                    writeln!(out, "There were no signatures to verify. Availability and demand remain unknown.")?;
                    return Ok(());
                }
                writeln!(
                    out,
                    "Last observation: {source}, last signature check succeeded ({network})."
                )?;
                writeln!(out, "Local check time: {checked_at}; expiry reference time: {reference_time} (Unix seconds).")?;
                let age = unix_now()?.checked_sub(*checked_at);
                match age {
                    Some(age) => writeln!(
                        out,
                        "Local elapsed age: {age}s; not proof of feed freshness."
                    )?,
                    None => writeln!(out, "Local clock moved backwards; observation age unknown.")?,
                }
                writeln!(
                    out,
                    "Authenticated listings (including expired): {listings}"
                )?;
                writeln!(
                    out,
                    "Catalog proposals at reference time: {} | Unmatched requests: {unmatched}",
                    proposed_providers.len()
                )?;
                if let Some(s) = operator {
                    let key = s["operator_public_key"]
                        .as_str()
                        .filter(|_| s["network"].as_str() == Some(network.as_str()));
                    if let Some(key) = key {
                        let count = proposed_providers
                            .iter()
                            .filter(|p| p.as_str() == key)
                            .count();
                        writeln!(
                            out,
                            "Proposals for this operator at reference time: {count}"
                        )?;
                    } else {
                        writeln!(out, "Operator-specific proposals: unavailable (no matching local identity).")?;
                    }
                } else {
                    writeln!(out, "Choose 1 for your operator's proposals. Use service discover-signed for the full offline plan.")?;
                }
                writeln!(out, "Independent freshness and administration: unverified. No active peer connection or authorized work.")?;
            }
        }
        Ok(())
    }
}

fn verification_wizard(input: &mut impl BufRead, out: &mut impl Write) -> Result<()> {
    use crate::explorer::prompt;
    writeln!(
        out,
        "GUIDED FIRST VERIFICATION | Native offline web evidence replay"
    )?;
    writeln!(
        out,
        "1. Built-in synthetic tutorial (no files, network or identity required)"
    )?;
    writeln!(
        out,
        "2. Replay your own saved snapshot and byte-profile receipt"
    )?;
    writeln!(out, "0. Return to dashboard")?;
    let Some(choice) = prompt(input, out, "Select: ", 8)? else {
        return Ok(());
    };
    let result = match choice.as_str() {
        "1" => {
            // Existing frozen synthetic test evidence. Its known digest is
            // bundled alongside it; this is a tutorial, not an independent pin.
            const SNAPSHOT: &[u8] =
                include_bytes!("../../tests/fixtures/web-observation-v1/synthetic-snapshot.json");
            const RECEIPT: &[u8] = include_bytes!(
                "../../tests/fixtures/web-observation-v1/byte-profile-256-receipt.json"
            );
            const PIN: &str = "92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796";
            writeln!(out, "Synthetic fixture: expected body digest is bundled for demonstration, not independently sourced.")?;
            crate::web_observation::snapshot_bytes(SNAPSHOT, Some(PIN)).and_then(|capture| {
                crate::web_compute::replay_bytes(&capture, RECEIPT, 256)
                    .and_then(|receipt| receipt.assessment(&capture, "independently_replayed_here"))
            })
        }
        "2" => {
            let Some(path) = prompt(
                input,
                out,
                "Saved web snapshot JSON (Enter to cancel): ",
                4096,
            )?
            else {
                return Ok(());
            };
            if path.is_empty() {
                return Ok(());
            }
            let Some(receipt) = prompt(
                input,
                out,
                "Saved deterministic computation receipt JSON (Enter to cancel): ",
                4096,
            )?
            else {
                return Ok(());
            };
            if receipt.is_empty() {
                return Ok(());
            }
            let Some(pin) = prompt(
                input,
                out,
                "Expected body SHA-256 from your independently retained source: ",
                64,
            )?
            else {
                return Ok(());
            };
            if pin.is_empty() {
                return Ok(());
            }
            if !digest(&pin) {
                writeln!(
                    out,
                    "Expected a 64-character lowercase hex digest; no replay performed."
                )?;
                return Ok(());
            }
            let Some(chunk) = prompt(
                input,
                out,
                "Expected chunk bytes (power of two, 256-65536): ",
                5,
            )?
            else {
                return Ok(());
            };
            if chunk.is_empty() {
                return Ok(());
            }
            let Ok(chunk) = chunk.parse::<u32>() else {
                writeln!(out, "Invalid chunk size; no replay performed.")?;
                return Ok(());
            };
            if crate::web_compute::validate_chunk(chunk).is_err() {
                writeln!(
                    out,
                    "Invalid chunk size. Choose a power of two from 256 through 65536."
                )?;
                return Ok(());
            }
            crate::web_compute::verify_snapshot_computation(
                Path::new(&path),
                Some(&pin),
                Path::new(&receipt),
                chunk,
            )
        }
        "0" => return Ok(()),
        _ => {
            writeln!(out, "No verification selected.")?;
            return Ok(());
        }
    };
    match result {
        Ok(report) => {
            check(
                report["local_deterministic_output_matched"] == true
                    && report["independent_replay_performed_this_action"] == true
                    && report["input_observation_report"]["body_digest_matched"] == true
                    && report["input_observation_report"]["independent_content_digest_matched"]
                        == true,
                "verification report did not qualify",
            )?;
            writeln!(out, "PASS: snapshot bytes match the expected digest; deterministic receipt independently replayed here.")?;
            let receipt = report["receipt"]["receipt_sha256"]
                .as_str()
                .ok_or("receipt digest unavailable")?;
            writeln!(
                out,
                "Receipt SHA-256: {}",
                crate::explorer::terminal_text(receipt)
            )?;
            writeln!(
                out,
                "Verified: exact bytes and the selected deterministic computation."
            )?;
            writeln!(out, "Not established: pin-source independence, historical capture, publisher claims, physical execution or Bitcoin anchoring.")?;
            writeln!(out, "No authority, payment, or earnings established. This is a local evidence verification.")?;
            writeln!(
                out,
                "Next, choose 2 for local setup, 5 for a saved catalog, or 0 to exit."
            )?;
        }
        Err(_) => {
            writeln!(out, "Verification did not qualify. Check the snapshot (up to 2 MiB), receipt (up to 32 KiB), expected digest and chunk size. No success receipt or earnings recorded.")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reward_buckets_are_distinct_and_incomplete_data_has_no_zero_fallback() {
        let mut report = json!({
            "network":"regtest","reward_observations_recorded":true,
            "rewards":{"confirmed_sat":40,"pending_sat":30,"quarantined_sat":20,"expenses_sat":10}
        });
        let mut output = Vec::new();
        rewards_summary(&mut output, &report).unwrap();
        let text = String::from_utf8(output).unwrap();
        for expected in [
            "Confirmed: 40 sat",
            "Pending: 30 sat",
            "Quarantined: 20 sat",
            "Recorded expenses: 10 sat",
            "no real-world value",
            "wallet balance: unknown",
        ] {
            assert!(text.contains(expected));
        }
        report["rewards"]["confirmed_sat"] = Value::Null;
        let mut output = Vec::new();
        assert!(rewards_summary(&mut output, &report).is_err());
        assert!(!String::from_utf8(output).unwrap().contains("Confirmed: 0"));
    }

    #[test]
    fn proposal_preview_is_bounded_without_dropping_counts() {
        let proposals = vec![
            json!({"driver":"web","proposed_quote_sat":5,"expires_at":40,
            "request_id":"aa".repeat(32),"provider_id":"bb".repeat(32)});
            128
        ];
        let mut output = Vec::new();
        preview_proposals(&mut output, &json!({"matches":proposals})).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text.matches("Proposed web at 5 sat").count(), 5);
        assert!(text.contains("first 5 of 128"));
    }
}
