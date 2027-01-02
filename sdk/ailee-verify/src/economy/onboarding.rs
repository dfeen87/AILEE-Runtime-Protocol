//! Guided setup over the existing local identity and receiving registration.
//! Only a confirmed directory check uses HTTPS. No publication, work or payments.
use super::*;
use crate::terminal_config::{self, Selection};
use std::io::{BufRead, IsTerminal, Write};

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

fn setup_identity(
    input: &mut impl BufRead,
    out: &mut impl Write,
    legacy_registration: bool,
) -> Result<()> {
    if legacy_registration {
        writeln!(out, "Guided operator setup\n{CONTROLS}")?;
    }
    writeln!(
        out,
        "Local AILEE identity only. No wallet keys, deposits, payments or publication."
    )?;
    let path = location()?.ok_or("Choose a local identity folder first.")?;
    let mut current = status()?;
    if current["identity_initialized"] == false {
        if terminal_config::load(IDENTITY_PREF)
            .ok()
            .flatten()
            .is_some_and(|s| s.path == path)
        {
            writeln!(out,"The remembered identity is missing. Restore its original folder. No replacement created.")?;
            return Ok(());
        }
        let principal = validated(
            input,
            out,
            "Operator name (1-64 lowercase letters, digits or hyphens): ",
            64,
            valid_name,
            "invalid operator name. Use lowercase letters, digits or hyphens",
        )?;
        let network = validated(
            input,
            out,
            "Identity network · 1 regtest for practice, 2 mainnet for the public directory.\nFree listing setup does not access Bitcoin or a wallet.\nNetwork (regtest for practice, or mainnet): ",
            16,
            |v| matches!(v,"1"|"2") || net(v).is_ok(),
            "Choose regtest or mainnet. No identity created",
        )?;
        let network = match network.as_str() {
            "1" => "regtest",
            "2" => "mainnet",
            v => v,
        };
        writeln!(
            out,
            "New operator {principal} ({network})\n  {}",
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
        let identity = Book::init(principal, network.to_owned()).map_err(|_| "Could not initialize AILEE_HOME. Check available space, parent permissions and whether the directory already exists. Preserve any existing files.")?;
        writeln!(out, "Private operator identity created. Keep the folder safe.\nUse ailee-verify onboard to resume.")?;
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
    if !legacy_registration {
        return Ok(());
    }
    if current["registration_authenticated"] == false {
        writeln!(
            out,
            "Operator {} ({}) | Public service key\n  {}",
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
const MENU: &str = "
AILEE VERIFY  /  Operator dashboard                         Local beta
On this computer
 1. View status and last directory check        Readiness checklist
 2. Resume or set up a local identity
 4. Review local reward records                 Payment research only

Private pairing  /  one customer via a private route
12. Serve free checks in this terminal     S    ailee-verify serve
 9. Open AILEE Operator Control Center          Find or launch the companion

Offline evidence and signed files
 8. Verify web evidence                         Start with the sample
10. Customer services                      C    Prepare or replay a comparison
11. Service Inbox                          I    Inspect orders and receipts

Public listings  /  link a free offer with S then 4
 3. Check the public directory                  HTTPS with confirmation
 5. Check a saved directory                     Offline
 6. Learn how listings work
 7. Sign a listing and save it locally        Free or priced

H Help    0 / X Exit";

const CONTROLS: &str = "Enter / 0 / B Back    H Help    X Exit";
const HELP: &str = "
Where to start
  Try 8 then 1 to check a sample without files or setup.
  Use 12 or S to prepare a private free check. The customer opens a separate terminal.
  Use 9 to locate the optional Ready kit, launch graphical controls or remember its folder.
  Use 2 for local orders, reward records and signed listings.
  Use C and I for exchanged files. Use 3 or 5 to check a directory.
  A listing never opens a connection or accepts a job.

Enter shows the dashboard after a result. Or type the next choice directly.
At a step, Enter cancels unless a default is shown. B, 0 and Cancel go back.
H explains the step. X exits. The :back, :help and :exit forms also work.";

fn listing_guide(out: &mut impl Write) -> Result<()> {
    writeln!(
        out,
        "Optional submission instructions\nhttps://github.com/dfeen87/AILEE-Service-Directory"
    )?;
    writeln!(
        out,
        "Check the public key, network, prices, capacity and expiry.
Share only the signed JSON. Keep your identity folder private."
    )?;
    writeln!(
        out,
        "To renew, use 7 with the same identity and a new filename.
Request replacement before expiry. Duplicate keys invalidate the feed."
    )?;
    writeln!(
        out,
        "To stop listing, request removal and skip renewal. Copies may persist.
Existing agreements remain separate."
    )?;
    Ok(())
}

fn checklist(
    out: &mut impl Write,
    s: Option<&Value>,
    kit: Option<&Path>,
    case: Option<&Path>,
) -> Result<()> {
    use crate::{control_window as cw, explorer::terminal_text};
    writeln!(out, "\nOperator readiness  /  Private checks")?;
    match s {
        Some(s) if s["identity_initialized"]==true => writeln!(out,"[OK] Signing identity · {} ({})",terminal_text(s["operator"].as_str().unwrap_or("")),s["network"].as_str().unwrap_or(""))?,
        Some(_) => writeln!(out,"[Optional] No signing identity selected. Dashboard 2 → 1 resumes one. Unlisted pairs use case keys.")?,
        None => writeln!(out,"[Check] Signing identity unavailable. Preserve the original folder and journal. Dashboard 2 → 1 rechecks them.")?,
    }
    let root = cw::current(kit);
    match &root {
        Ok(path) => writeln!(
            out,
            "[OK] Ready 2.9.0 companion manifest and paired verifier 2.6.0 matched · {}",
            display_path(path)
        )?,
        Err(e) => writeln!(
            out,
            "[Setup] {} Choose S in dashboard or run ailee-verify serve to locate Ready.",
            terminal_text(e)
        )?,
    }
    let py = cw::python();
    match &py {
        Ok((_, version)) => writeln!(out, "[OK] {version}")?,
        Err(e) => writeln!(out, "[Setup] {} Choose S for setup.", terminal_text(e))?,
    }
    writeln!(out,"[Local] Terminal serving needs no browser. Use a local browser for graphical controls.\n[Optional] Directory · 5 checks a saved feed, 3 requests HTTPS confirmation, 7 signs a local file. A published listing cannot establish customer presence.")?;
    let mut observed = false;
    if let Some(case) = case {
        if let (Ok(path), Ok((py, _))) = (&root, &py) {
            match cw::case_lines(path, py, case) {
                Ok(rows) => {
                    for (label, text) in rows {
                        writeln!(
                            out,
                            "  {} · {}",
                            terminal_text(&label),
                            terminal_text(&text)
                        )?;
                    }
                    observed = true;
                }
                Err(e) => writeln!(out, "[Check] {e}")?,
            }
        }
    }
    if !observed {
        writeln!(out,"[Private] No open case inspected; readiness is not a live customer connection. S → 1 opens or resumes a pair. Compare all four groups and confirm on both sides.\n[Services] Live offers unknown. After pairing choose 1 for web, history, custody, reuse or collective.\n[Limits] One active job, up to 5 reservations, 262,144 bytes each and 1,048,576 total per case. Review before ENABLE.")?;
    }
    writeln!(out,"Every request needs approval. No public dispatch, wallet access or payment verification.\n")?;
    Ok(())
}

pub fn human(kit: Option<&Path>, case: Option<&Path>, out: &mut impl Write) -> Result<()> {
    let identity = terminal_status();
    checklist(out, identity.as_ref().ok(), kit, case)?;
    DirectoryState::NotChecked.display(out, None)?;
    if let Ok(s) = identity {
        summary(out, &s)?;
    }
    Ok(())
}

fn summary(out: &mut impl Write, s: &Value) -> Result<()> {
    if s["identity_initialized"] == false {
        writeln!(
            out,
            "No verified identity selected. Use 2 to resume or set up a folder."
        )?;
        if s["home_configured"] == false {
            writeln!(
                out,
                "An existing identity may still be on disk. No folder is configured."
            )?;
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
        "Mainnet broadcast: disabled. Setup grants no work permission."
    )?;
    Ok(())
}

fn rewards_summary(out: &mut impl Write, s: &Value) -> Result<()> {
    writeln!(out, "Bitcoin wallet balance: unknown (no wallet access)")?;
    let b = &s["rewards"];
    if b.is_null() {
        writeln!(
            out,
            "Rewards unavailable. Use 2 to select a verified identity."
        )?;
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
        "Last observation only. Pending includes claimable amounts.\nQuarantined amounts are excluded from net rewards."
    )?;
    Ok(())
}

// The directory is a single opt-in public discovery endpoint, not a
// trust root, payment endpoint, peer connection, or execution scheduler.
fn dashboard_loop(
    trust: Option<&Path>,
    mut companion: Option<PathBuf>,
    port: Option<u16>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    let interactive = std::io::stdin().is_terminal();
    let explicit_home = env::var_os("AILEE_HOME").is_some();
    if !explicit_home {
        match restore() {
            Ok(true) => writeln!(out, "Resumed the saved identity. Choose 1 to review it.")?,
            Ok(false) => writeln!(
                out,
                "No identity selected. Try 8 for a sample or S for free checks."
            )?,
            Err(_) => writeln!(
                out,
                "Saved identity unavailable or changed. Use 2 to locate the original."
            )?,
        }
    }
    let mut directory = DirectoryState::NotChecked;
    let mut show = true;
    let mut result = false;
    for _ in 0..128 {
        if show {
            writeln!(out, "{MENU}")?;
            show = false;
        }
        let label = if result {
            "\nEnter to return to dashboard  |  Next 1-12 / C I S  |  H Help  X Exit: "
        } else {
            "Select: "
        };
        let Some(action) = crate::explorer::prompt(input, out, label, 16)? else {
            return Ok(());
        };
        let action = action.trim().to_ascii_lowercase();
        match action.as_str() {
            "0" | "x" | "exit" | ":exit" | "q" | "quit" => return Ok(()),
            "" | "b" | ":back" | "back" | "cancel" | ":cancel" => {
                show = result;
                result = false;
                continue;
            }
            _ => (),
        }
        let step = (|| -> Result<()> {
            match action.as_str() {
                "h" | "help" | ":help" | "?" => writeln!(out, "{HELP}")?,
                "12" | "s" | "serve" => {
                    writeln!(out, "Opening the private operator. X returns here. Each role consents separately.")?;
                    out.flush()?;
                    if interactive {
                        let Some((found, _)) =
                            crate::control_window::guide(companion.as_deref(), input, out)?
                        else {
                            return Err(Back.into());
                        };
                        companion = Some(found);
                    }
                    match crate::control_window::from_dashboard(companion.as_deref(), port, "serve")
                    {
                        Err(err) => writeln!(
                            out,
                            "{}\nUse 9 to select the matching Ready kit.",
                            crate::explorer::terminal_text(&err)
                        )?,
                        Ok(()) => writeln!(out, "Back at the operator dashboard.")?,
                    }
                }
                "1" => {
                    writeln!(out,"\nOperator status  /  Local records\nPrivate pairing has separate cases. Use S to check a case.")?;
                    let record = status();
                    checklist(out, record.as_ref().ok(), companion.as_deref(), None)?;
                    match record {
                        Ok(s) => {
                            summary(out, &s)?;
                            if s["identity_initialized"] == true {
                                rewards_summary(out, &s)?;
                            }
                            directory.display(out, Some(&s))?;
                        }
                        Err(_) => {
                            writeln!(
                                out,
                                "Status unavailable. Check folder permissions and reselect with 2."
                            )?;
                            directory.display(out, Some(&Value::Null))?;
                        }
                    }
                }
                "2" => {
                    // Keep a failed setup from becoming a new identity or a
                    // directory observation. End on errors or invalid inputs.
                    if interactive || !explicit_home {
                        select_identity(input, out)?;
                        directory = DirectoryState::NotChecked;
                    } else {
                        setup_identity(input, out, true)?;
                    }
                }
                "3" | "5" => {
                    if action == "3" {
                        writeln!(
                            out,
                            "
Public directory  /  One read-only HTTPS request
{DIRECTORY}
You will confirm before connecting. No work is accepted."
                        )?;
                    } else {
                        writeln!(
                            out,
                            "
Saved directory  /  Offline
Have the signed feed and a separate file of trusted keys ready.
Check expiration now or at a time you specify."
                        )?;
                    }
                    writeln!(
                        out,
                        "Use issuer keys you verified independently. Never take them from the feed.
{CONTROLS}"
                    )?;
                    let source = if action == "3" {
                        "public HTTPS directory"
                    } else {
                        "offline catalog"
                    };
                    let local_path = if let Some(path) = trust {
                        path.to_path_buf()
                    } else {
                        let Some(path) = prompt(
                            input,
                            out,
                            "Trusted keys file (for example trusted-keys.json): ",
                            4096,
                        )?
                        else {
                            return Ok(());
                        };
                        PathBuf::from(path)
                    };
                    if interactive && !discovery::valid_trust_file(&local_path) {
                        directory = DirectoryState::Failed {
                            source,
                            checked_at: unix_now()?,
                        };
                        writeln!(out, "Cannot read trusted role keys. Check the JSON file and try {action} again.")?;
                        return Ok(());
                    }
                    let result = if action == "3" {
                        let Some(choice) =
                            prompt(input, out, "Fetch directory now? Type connect: ", 16)?
                        else {
                            return Ok(());
                        };
                        if choice != "connect" {
                            writeln!(
                                out,
                                "No connection made. Only the word connect starts the check."
                            )?;
                            return Ok(());
                        }
                        discovery::dashboard_plan(None, DIRECTORY, &local_path, unix_now()?)
                    } else {
                        let Some(path) =
                            prompt(input, out, "Saved signed feed file (JSON): ", 4096)?
                        else {
                            return Ok(());
                        };
                        if interactive && !Path::new(&path).is_file() {
                            directory = DirectoryState::Failed {
                                source,
                                checked_at: unix_now()?,
                            };
                            writeln!(
                                out,
                                "File unavailable. Check the feed location and retry 5."
                            )?;
                            return Ok(());
                        }
                        let Some(at) = prompt(
                            input,
                            out,
                            "Check expiry at (type now or whole Unix seconds): ",
                            20,
                        )?
                        else {
                            return Ok(());
                        };
                        let Some(at) = reference_time(&at)? else {
                            directory = DirectoryState::Failed {
                                source,
                                checked_at: unix_now()?,
                            };
                            writeln!(out, "Invalid reference time. Use whole Unix seconds. Previous observation cleared.")?;
                            return Ok(());
                        };
                        discovery::dashboard_plan(
                            Some(Path::new(&path)),
                            DIRECTORY,
                            &local_path,
                            at,
                        )
                    };
                    let checked_at = unix_now()?;
                    match result {
                        Ok(plan) => {
                            directory = DirectoryState::checked(source, checked_at, &plan)?;
                            directory.display(out, None)?;
                            preview_proposals(out, &plan)?;
                            writeln!(
                                out,
                                "No work authorized, funding unverified. No funds moved."
                            )?;
                        }
                        Err(_) => {
                            directory = DirectoryState::Failed { source, checked_at };
                            writeln!(out, "Catalog not verified. No plan retained.\nCheck the JSON files, network, issue time and trusted role keys.")?;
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
                "4" => {
                    writeln!(out,"\nPayment research  /  Saved observations only\nFree checks and optional tip notes are separate. View them with S.")?;
                    match status() {
                        Ok(s) => rewards_summary(out, &s)?,
                        Err(_) => writeln!(
                    out,
                    "Rewards unavailable. Check your identity with 2 and the local journal."
                )?,
                    }
                }
                "10" | "c" => exchange::requester(trust, input, out)?,
                "11" | "i" => {
                    if let DirectoryState::Checked { proposals, .. } = &directory {
                        writeln!(out, "Previous directory check / proposals only")?;
                        directory.display(out, None)?;
                        preview_proposals(out, proposals)?;
                    }
                    exchange::dashboard(trust, input, out)?;
                }
                "7" => listing_wizard(input, out)?,
                "8" => verification_wizard(input, out)?,
                "9" => companion_menu(&mut companion, port, input, out)?,
                "6" => {
                    writeln!(out, "\nPublic listings  /  Optional discovery\nA listing advertises capability.\nPrivate availability is managed in S or the paired graphical view.\nCheck a directory with 3 online or 5 offline using independent keys.\nUse 7 to sign a local file. Nothing is uploaded by this terminal.\n")?;
                    listing_guide(out)?;
                    writeln!(out, "\nProposals are suggestions. No deposits, work or payments here.\nBitcoin checkpoints are separate evidence and establish no earnings.")?;
                }
                _ => {
                    writeln!(out, "Choose 1-12, C, I or S. H explains where to start.")?;
                    return Err(Retry.into());
                }
            }
            Ok(())
        })();
        match step {
            Err(e) if e.is::<Retry>() => continue,
            Err(e) if e.is::<Back>() => {
                show = true;
                result = false;
            }
            Err(e) => return Err(e),
            Ok(()) => {
                show = !interactive;
                result = interactive;
            }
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

// Retry only local input validation. I/O failures and partial lines still
// terminate the session and can never turn an unread suffix into a decision.
fn validated(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
    limit: usize,
    valid: impl Fn(&str) -> bool,
    reason: &str,
) -> Result<String> {
    for _ in 0..128 {
        let v = prompt(input, out, label, limit)?.ok_or(Exit)?;
        if valid(&v) {
            return Ok(v);
        }
        if !std::io::stdin().is_terminal() {
            return Err(reason.to_owned().into());
        }
        writeln!(out, "{reason}.\nTry again or use B to go back.")?;
    }
    Err("Too many attempts. Reopen the menu.".into())
}

fn whole(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
    limit: usize,
    max: u64,
) -> Result<u64> {
    Ok(validated(
        input,
        out,
        label,
        limit,
        |v| v.parse::<u64>().is_ok_and(|n| (1..=max).contains(&n)),
        &format!("Use a whole number from 1 through {max}"),
    )?
    .parse()?)
}

pub(super) fn input_file(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
) -> Result<String> {
    validated(
        input,
        out,
        label,
        4096,
        |v| !std::io::stdin().is_terminal() || Path::new(v).is_file(),
        "File unavailable. Check its location and permissions",
    )
}

fn listing_wizard(input: &mut impl BufRead, out: &mut impl Write) -> Result<()> {
    let mut current = status().unwrap_or(Value::Null);
    if current["identity_initialized"] != true {
        writeln!(out, "Listing export  /  Local file only\nA service identity signs the listing. Choose 2 on the dashboard to set one up, or use 1 below.\nFor unlisted private free checks, use S directly.")?;
        if menu_choice(input,out,"1  Select a signing identity now and return to this listing\nIdentity (0 Back): ",1,"Directory signatures need a local identity. Unlisted pairs use separate case keys. No wallet or account is required.")?.is_none() {return Ok(())}
        select_identity(input, out)?;
        current = status().unwrap_or(Value::Null);
        if current["identity_initialized"] != true {
            return Ok(());
        }
    }
    writeln!(
        out,
        "Listing export  /  Local file only\n1  Free verification for all selected drivers  (no required compensation)\n2  Historical indicative quotes in sats\n0  Back    H Help    X Exit\nReview capacity and expiry before signing. No upload."
    )?;
    writeln!(
        out,
        "Drivers: history, custody, web, reuse, collective. Example: history,web.\n{CONTROLS}"
    )?;
    // A driver list at the first prompt keeps the pre-existing priced script syntax.
    let first = prompt(
        input,
        out,
        "Choose 1 or 2 (legacy driver list for quotes): ",
        64,
    )?
    .ok_or(Exit)?;
    let free = first == "1" || first.eq_ignore_ascii_case("free");
    let valid_drivers = |v: &str| {
        let mut chosen = Vec::new();
        for d in v.split(',').map(str::trim) {
            if !matches!(d, "history" | "custody" | "web" | "reuse" | "collective")
                || chosen.contains(&d)
            {
                return false;
            }
            chosen.push(d);
        }
        true
    };
    let reason = "invalid or duplicate driver. List each driver once, for example history,web";
    let selected = if free || first == "2" {
        validated(
            input,
            out,
            "Comma-separated drivers: ",
            64,
            valid_drivers,
            reason,
        )?
    } else if valid_drivers(&first) {
        first
    } else {
        if std::io::stdin().is_terminal() {
            writeln!(
                out,
                "Choose 1 for free or 2 for quotes. Reopen 7 to try again."
            )?;
            return Ok(());
        }
        return Err(reason.into());
    };
    let chosen = selected.split(',').map(str::trim);
    let mut offers = Vec::new();
    for driver in chosen {
        let quote = if free {
            0
        } else {
            whole(
                input,
                out,
                &format!("Indicative satoshis per {driver} job (positive whole number): "),
                16,
                MONEY,
            )?
        };
        offers.push((driver.to_owned(), quote));
    }
    let capacity = whole(input, out, "Combined available job slots (1-128): ", 3, 128)? as u16;
    let hours = whole(input, out, "Offer lifetime in hours (1-168): ", 3, 168)?;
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
        "Public service key\n  {}",
        current["operator_public_key"].as_str().ok_or("key")?
    )?;
    writeln!(
        out,
        "Review: {capacity} combined slots, {hours} hours, network {}.",
        crate::explorer::terminal_text(current["network"].as_str().ok_or("network")?)
    )?;
    if free {
        writeln!(out,"FREE · Required fee 0 sat. Optional tips are separate, never required and excluded from this listing.\nA listing does not put you online. Use S then 4 with this file and signing folder to pair.")?;
    }
    for (driver, quote) in &offers {
        writeln!(out, "  {driver}: {quote} sat per job")?;
    }
    writeln!(out, "Only your public key, network and terms appear in the listing.\nKeep your private folder and receiving details separate.")?;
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
        "Signed listing exported locally.\nIssued {now}, expires {expiry} (Unix seconds)."
    )?;
    if std::io::stdin().is_terminal() {
        writeln!(out, "Choose 6 for sharing and renewal guidance.")?;
    } else {
        listing_guide(out)?;
    }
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
        providers: Value,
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
            providers: plan["dashboard_providers"].clone(),
            proposed_providers,
            proposals: json!({"matches":plan["matches"]}),
            unmatched: plan["unmatched"].as_array().ok_or("unmatched")?.len(),
        })
    }
    fn display(&self, out: &mut impl Write, operator: Option<&Value>) -> Result<()> {
        match self {
            Self::NotChecked => writeln!(out, "Public directory not checked in this session.")?,
            Self::Failed { source, checked_at } => {
                writeln!(out, "Directory: last {source} check failed at Unix time {checked_at}.\nNo verified observation retained.")?;
            }
            Self::Checked {
                source,
                checked_at,
                reference_time,
                network,
                listings,
                providers,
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
                        match providers.as_array().and_then(|rows|rows.iter().find(|r|r["provider_id"]==key)){
                            Some(row)=>{
                                let expiry=row["expires_at"].as_u64().ok_or("invalid expiry")?;
                                let state=if row["opt_in"]!=true {"opted out"} else if expiry<=*reference_time {"expired"} else if row["capacity"]==0 {"no capacity"} else {"listed"};
                                let services:Vec<_>=row["offers"].as_array().ok_or("offers")?.iter().filter_map(|o|o["driver"].as_str()).collect();
                                writeln!(out,"Selected identity · {state} in {source} at reference time · {} · capacity {} · expiry {expiry}",services.join(", "),row["capacity"])?;
                                if expiry<=unix_now()? {writeln!(out,"Expiry has passed. Use 7 to prepare a fresh listing.")?;}
                            }
                            None=>writeln!(out,"Selected identity absent from this snapshot. Use 7 to sign a local listing.")?,
                        }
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
                    writeln!(out, "Choose 1 for your operator's proposals.\nUse service discover-signed for the full offline plan.")?;
                }
                writeln!(out, "Independent freshness and administration: unverified.\nDirectory checks open no peer connection.")?;
            }
        }
        Ok(())
    }
}

fn verification_wizard(input: &mut impl BufRead, out: &mut impl Write) -> Result<()> {
    writeln!(
        out,
        "Offline web evidence  /  Verify saved bytes and repeat a computation"
    )?;
    writeln!(
        out,
        "1  Try the built-in sample. No files, network or identity needed."
    )?;
    writeln!(out, "2  Replay a saved snapshot and byte-profile receipt")?;
    let Some(choice) = menu_choice(input, out, "Evidence choice: ", 2, "Choose 1 for a sample or 2 with your snapshot, receipt, independent body digest and chunk size.")? else {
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
            writeln!(
                out,
                "Synthetic fixture: expected body digest is bundled with this sample."
            )?;
            crate::web_observation::snapshot_bytes(SNAPSHOT, Some(PIN)).and_then(|capture| {
                crate::web_compute::replay_bytes(&capture, RECEIPT, 256)
                    .and_then(|receipt| receipt.assessment(&capture, "independently_replayed_here"))
            })
        }
        "2" => {
            let path = input_file(input, out, "Saved web snapshot JSON: ")?;
            let receipt = input_file(input, out, "Saved byte-profile receipt JSON: ")?;
            let Some(pin) = prompt(
                input,
                out,
                "Expected body SHA-256 from your independently retained source\n> ",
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
            writeln!(
                out,
                "No verification selected. Reopen 8 and choose 1, 2 or 0."
            )?;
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
            writeln!(out, "PASS: snapshot bytes match the expected digest.\nPASS: deterministic receipt independently replayed here.")?;
            let receipt = report["receipt"]["receipt_sha256"]
                .as_str()
                .ok_or("receipt digest unavailable")?;
            writeln!(
                out,
                "Receipt SHA-256\n  {}",
                crate::explorer::terminal_text(receipt)
            )?;
            writeln!(
                out,
                "The result covers the saved bytes and this computation only."
            )?;
            writeln!(out, "This check cannot establish an independent digest source, capture time,\npublisher claims, physical execution or Bitcoin anchoring.")?;
            writeln!(out, "No authority, payment, or earnings established.")?;
            writeln!(
                out,
                "Next, choose 8 then 2 for your own files or S to offer private checks."
            )?;
        }
        Err(_) => {
            writeln!(out, "Verification did not qualify. Check the snapshot (up to 2 MiB),\nreceipt (up to 32 KiB), digest and chunk size. Return with 8 then 2.")?;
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

// Navigation unwinds a wizard without acknowledging a second, empty result.
#[derive(Debug, thiserror::Error)]
#[error("Back")]
struct Back;
#[derive(Debug, thiserror::Error)]
#[error("Retry selection")]
struct Retry;
#[derive(Debug, thiserror::Error)]
#[error("Leaving operator menu")]
pub(super) struct Exit;

fn finish(result: Result<()>) -> Result<()> {
    match result {
        Err(e) if e.is::<Exit>() || e.is::<Back>() => Ok(()),
        other => other,
    }
}

pub fn run(input: &mut impl BufRead, out: &mut impl Write) -> Result<()> {
    if env::var_os("AILEE_HOME").is_some() {
        return finish(setup_identity(input, out, true));
    }
    if restore().is_err() {
        writeln!(
            out,
            "Saved identity unavailable. Select the original folder. Nothing recreated."
        )?;
    }
    finish(select_identity(input, out))
}

pub fn dashboard(
    trust: Option<&Path>,
    companion: Option<PathBuf>,
    port: Option<u16>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    finish(dashboard_loop(trust, companion, port, input, out))
}

pub(super) fn menu_choice(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
    last: u8,
    help: &str,
) -> Result<Option<String>> {
    writeln!(out, "{CONTROLS}")?;
    for _ in 0..128 {
        let Some(v) = crate::explorer::prompt(input, out, label, 16)? else {
            return Err(Exit.into());
        };
        match v.trim().to_ascii_lowercase().as_str() {
            "h" | "help" | ":help" | "?" => writeln!(out, "{help}")?,
            "" | "0" | "b" | "back" | "cancel" | ":back" | ":cancel" => return Err(Back.into()),
            "q" | "quit" | "x" | "exit" | ":exit" => return Err(Exit.into()),
            n if n.len() == 1 && n.parse::<u8>().is_ok_and(|x| x <= last) => {
                return Ok(Some(n.into()))
            }
            _ => writeln!(out, "Choose 1-{last}, H for help or 0 to go back.")?,
        }
    }
    Err("Too many attempts. Reopen the menu.".into())
}

pub(super) fn reference_time(value: &str) -> Result<Option<u64>> {
    if value.eq_ignore_ascii_case("now") {
        Ok(Some(unix_now()?))
    } else {
        Ok(value.parse().ok())
    }
}

fn expanded(path: String) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = env::var("HOME") {
            return format!("{home}/{rest}");
        }
    }
    path
}

pub(super) fn prompt(
    input: &mut impl BufRead,
    out: &mut impl Write,
    label: &str,
    limit: usize,
) -> Result<Option<String>> {
    for _ in 0..128 {
        let Some(v) = crate::explorer::prompt(input, out, label, limit.max(16))? else {
            return Err(Exit.into());
        };
        let word = v.trim().to_ascii_lowercase();
        // Scripts can still supply names such as "b" and "help". The offline
        // Inbox has always reserved bare controls, even for piped input.
        let bare = std::io::stdin().is_terminal() || v == "0";
        match word.as_str() {
            ":help" | "h" | "help" | "?" if bare || word == ":help" => {
                let hint = if limit == 4096 {
                    "Use a local path, including spaces. Start with ~/ for your home.\nUse ./ before a filename like 0. Do not paste keys or passwords."
                } else if label.contains("Type ") {
                    "Check the details above. Only the exact confirmation word proceeds."
                } else if label.contains("pin") || label.contains("SHA-256") {
                    "Use the 64 lowercase hex characters from your independent copy."
                } else if label.contains("Unix") {
                    "Type now for this clock or enter whole seconds since 1970 UTC."
                } else {
                    "Use the format shown. Enter cancels unless a default is shown."
                };
                writeln!(
                    out,
                    "{hint}\nB cancels this step. X exits. Saved records remain."
                )?;
            }
            "b" | "0" | "back" | "cancel" | ":back" | ":cancel"
                if bare || word.starts_with(':') =>
            {
                writeln!(out, "Cancelled. No change.")?;
                return Err(Back.into());
            }
            "" if !label.contains("Enter to skip") => return Err(Back.into()),
            "x" | "exit" | "q" | "quit" | ":exit" if bare || word == ":exit" => {
                return Err(Exit.into())
            }
            _ if v.len() > limit && !bare => return Err("Input too long. Reopen the menu.".into()),
            _ if v.len() > limit => writeln!(out, "Use at most {limit} bytes. B cancels.")?,
            _ if limit == 4096 && bare => return Ok(Some(expanded(v))),
            _ => return Ok(Some(v)),
        }
    }
    Err("Too many attempts. Reopen the menu.".into())
}

const IDENTITY_PREF: &str = "identity.json";

fn display_path(path: &Path) -> String {
    crate::explorer::terminal_text(&path.to_string_lossy()).replace('\n', "\\n")
}

// The interactive CLI is single-threaded. Scope the selection to this process.
// A failed or cancelled choice restores the previous home, including absence.
struct HomeGuard(Option<std::ffi::OsString>);
impl HomeGuard {
    fn select(path: &Path) -> Self {
        let prior = env::var_os("AILEE_HOME");
        env::set_var("AILEE_HOME", path);
        Self(prior)
    }
    fn keep(mut self) {
        self.0 = env::var_os("AILEE_HOME");
    }
}
impl Drop for HomeGuard {
    fn drop(&mut self) {
        match &self.0 {
            Some(old) => env::set_var("AILEE_HOME", old),
            None => env::remove_var("AILEE_HOME"),
        }
    }
}

fn restore() -> Result<bool> {
    if env::var_os("AILEE_HOME").is_some() {
        return Ok(false);
    }
    let Some(saved) = terminal_config::load(IDENTITY_PREF)? else {
        return Ok(false);
    };
    let prior = HomeGuard::select(&saved.path);
    let current = status()?;
    check(
        current["identity_initialized"] == true
            && current["operator_public_key"].as_str()
                == Some(
                    saved
                        .public_key
                        .as_deref()
                        .ok_or("Missing saved public key")?,
                ),
        "Saved identity missing or changed. Use dashboard option 2 to verify the original folder.",
    )?;
    prior.keep();
    Ok(true)
}

pub fn terminal_status() -> Result<Value> {
    restore()?;
    status()
}

fn select_identity(input: &mut impl BufRead, out: &mut impl Write) -> Result<()> {
    writeln!(
        out,
        "\nLocal identity  /  Free checks need no setup\nUnlisted private checks use case keys. A directory listing needs a signing identity.\nChoose the private folder with operator and book.sqlite. Never paste keys.\nIf you have used AILEE before, try 1 first. Use 2 only for a genuinely new identity."
    )?;
    writeln!(
        out,
        "1  Resume an existing identity\n2  Create in a new folder of your choice"
    )?;
    let suggested = env::var_os("AILEE_HOME").map(PathBuf::from).or_else(|| {
        let path = PathBuf::from(env::var_os("HOME")?).join(".ailee");
        (path.is_absolute() && path.is_dir()).then_some(path)
    });
    if let Some(ref p) = suggested {
        writeln!(
            out,
            "3  Review this folder (existing only)\n   {}",
            display_path(p)
        )?;
    }
    let default = env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".ailee"))
        .filter(|p| {
            p.is_absolute()
                && !p.exists()
                && suggested.is_none()
                && matches!(terminal_config::load(IDENTITY_PREF), Ok(None))
        });
    if default.is_some() {
        writeln!(out, "3  Create in ~/.ailee (review before saving)")?;
    }
    let last = if suggested.is_some() || default.is_some() {
        3
    } else {
        2
    };
    let Some(choice) = menu_choice(input, out, "Identity choice: ",last,
        "Existing files are never replaced. Creation requires the word create.\nSaving remembers a path and public key. No private keys are copied.")? else {return Ok(())};
    let create = choice == "2" || (choice == "3" && default.is_some());
    let path = match choice.as_str() {
        "0" | "" => return Ok(()),
        "3" => suggested.or(default).ok_or("No suggested folder")?,
        "1" | "2" => {
            let Some(line) = prompt(input, out, "Absolute folder path (~/ accepted): ", 4096)?
            else {
                return Ok(());
            };
            if matches!(line.as_str(), "" | "0" | "back" | "cancel") {
                return Ok(());
            }
            PathBuf::from(line)
        }
        _ => {
            writeln!(out, "Choose a listed number in option 2.")?;
            return Ok(());
        }
    };
    if !path.is_absolute()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        writeln!(
            out,
            "Use an absolute folder path without .. components. Nothing changed."
        )?;
        return Ok(());
    }
    let prior = HomeGuard::select(&path);
    let Ok(path) = book::home() else {
        writeln!(
            out,
            "Choose an absolute path with an existing parent. Nothing changed."
        )?;
        return Ok(());
    };
    if create {
        if exists(&path)? {
            writeln!(
                out,
                "Folder already exists. Nothing replaced. Use 2 then 1 to resume."
            )?;
            return Ok(());
        }
        setup_identity(input, out, false)?;
        if !exists(&path)? {
            return Ok(());
        }
    }
    let s = match status() {
        Ok(s) if s["identity_initialized"] == true => s,
        _ => {
            writeln!(out, "Cannot verify this identity. Nothing recreated.\nCheck the operator and book.sqlite files and private permissions. Retry 2.")?;
            return Ok(());
        }
    };
    writeln!(out, "Verified folder\n  {}", display_path(&path))?;
    summary(out, &s)?;
    writeln!(
        out,
        "Public service key\n  {}",
        s["operator_public_key"]
            .as_str()
            .ok_or("missing public key")?
    )?;
    writeln!(out,"1  Use for this terminal session\n2  Remember the path and public key in ~/.ailee-terminal for future terminals")?;
    writeln!(
        out,
        "An explicit AILEE_HOME takes priority on the next launch."
    )?;
    let Some(apply) = menu_choice(input,out,"Selection (0 Back): ",2,"2 remembers this selection for dashboard, onboard and operator-status only. No shell files change.")? else {return Ok(())};
    match apply.as_str() {
        "1" => (),
        "2" => {
            let selected = Selection {
                path: path.clone(),
                public_key: s["operator_public_key"].as_str().map(str::to_owned),
            };
            if terminal_config::save(IDENTITY_PREF, selected).is_err() {
                writeln!(out, "Cannot save settings. Check HOME and owner-only permissions. Using this session only.")?;
            } else {
                writeln!(out, "Saved the verified identity selection.")?;
            }
        }
        _ => {
            writeln!(out, "Previous selection preserved.")?;
            return Ok(());
        }
    }
    prior.keep();
    writeln!(
        out,
        "Identity active. No work authorized.\nChoose 1 to review status or 7 to prepare a listing."
    )?;
    Ok(())
}

fn companion_menu(
    selected: &mut Option<PathBuf>,
    port: Option<u16>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<()> {
    use crate::control_window;
    writeln!(out, "\nControl Center  /  Local private review")?;
    writeln!(out,"No customer connected by this menu. Options 1 and 2 prepare one private case.\nThe customer starts and consents separately from the matching Ready folder:\nStart Connected Customer.command (Mac) or Start Connected Customer.sh (Linux). Opening a dashboard does not accept work.")?;
    writeln!(
        out,
        "Option 3 is a same-computer practice dashboard only. It receives no paired requests."
    )?;
    let mut locate = false;
    let mut show = true;
    for _ in 0..32 {
        if locate {
            writeln!(
                out,
                "Paste the full path to the extracted Ready folder or its pilot subfolder, not the ZIP file.\nExample: ~/Downloads/Ready. Nothing is saved until you choose 5.\n{CONTROLS}"
            )?;
            let Some(line) = prompt(
                input,
                out,
                "Full Ready or pilot folder path (~/ accepted): ",
                4096,
            )?
            else {
                return Ok(());
            };
            if matches!(line.as_str(), "" | "0" | "cancel" | "back") {
                return Ok(());
            }
            let candidate = control_window::folder(&line)?;
            match control_window::verified(Some(&candidate)) {
                Ok(root) => *selected = Some(root),
                Err(e) => {
                    writeln!(out, "{e}")?;
                    continue;
                }
            }
            locate = false;
            show = true;
        }
        let root = match control_window::verified(selected.as_deref()) {
            Ok(path) => path,
            Err(e) => {
                writeln!(out, "{e}")?;
                if !std::io::stdin().is_terminal() && env::var_os("HOME").is_none() {
                    return Ok(());
                }
                locate = true;
                continue;
            }
        };
        if show {
            writeln!(out, "Verified pilot files (checked against the trusted manifest)\n  {}", display_path(&root))?;
            if !root.join("platform_support.py").is_file() {
                writeln!(
                    out,
                    "Earlier companion. Choose 4 for the Ready kit before using 1 or 2."
                )?;
            } else {
                writeln!(out, "Ready 2.9.0 companion · paired verifier 2.6.0 · private beta")?;
            }
            if let Err(e) = control_window::python() {
                writeln!(out, "{e} Return to S for guided setup.")?;
            }
            writeln!(out,"1  Paired graphical operator — prepare a private customer session\n2  Guided terminal — prepare the same private workflow without a browser\n3  Practice dashboard — same-computer view; no customer connection\n4  Locate a different kit\n5  Remember this verified folder — no launch or work authorization")?;
            show = false;
        }
        let Some(choice) = menu_choice(input,out,"Open (0 Back): ",5,"1 and 2 start the operator role only. The customer starts separately. 3 is local practice. 5 saves the verified path only. Exit the child to return.")? else {return Ok(())};
        let mode = match choice.as_str() {
            "1" => "operator",
            "2" => "serve",
            "3" => "window",
            "4" => {
                locate = true;
                continue;
            }
            "5" => {
                if terminal_config::save(
                    "companion.json",
                    Selection {
                        path: root,
                        public_key: None,
                    },
                )
                .is_ok()
                {
                    writeln!(
                        out,
                        "Saved companion location for future terminals. Files are rechecked at launch.\nChoose 1, 2 or 3 to open a workflow; 0 returns to the dashboard. No case started."
                    )?;
                } else {
                    writeln!(
                        out,
                        "Cannot save companion. Check HOME and private folder permissions."
                    )?;
                }
                continue;
            }
            "0" | "" => return Ok(()),
            _ => {
                writeln!(out, "Choose a listed number or 0.")?;
                continue;
            }
        };
        writeln!(
            out,
            "Launching {mode}. Use Control-C or Exit in the role to return here."
        )?;
        out.flush()?;
        if let Err(e) = control_window::from_dashboard(Some(&root), port, mode) {
            writeln!(out, "{}", crate::explorer::terminal_text(&e))?;
        }
        writeln!(out, "Back at the operator dashboard.")?;
        return Ok(());
    }
    writeln!(out, "Reopen option 9 to continue.")?;
    Ok(())
}
