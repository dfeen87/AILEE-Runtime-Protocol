//! Guided setup over the existing local identity and receiving registration.
//! Nothing here publishes, discovers, accepts, claims, signs a spend, or broadcasts.
use super::*;
use std::io::{BufRead, Write};

fn location() -> Result<Option<PathBuf>> {
    if env::var_os("AILEE_HOME").is_none() {
        return Ok(None);
    }
    Ok(Some(book::home()?))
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
            "network":null,"operator":null,"registration_authenticated":false,
            "control_proven":false,"rewards":null,"bitcoin_wallet_balance_sat":null,
            "directory_checked":false,"mainnet_broadcast_enabled":false,
            "work_authorized":false,"funding_verified":false
        }));
    }
    Book::with(|b| {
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
            "network":b.me.network,"operator":b.me.principal,
            "registration_authenticated":registered,"control_proven":controlled,
            "rewards":b.balance()?,"bitcoin_wallet_balance_sat":null,
            "directory_checked":false,"mainnet_broadcast_enabled":false,
            "work_authorized":false,"funding_verified":false
        }))
    })
}

fn emit(out: &mut impl Write, report: &Value) -> Result<()> {
    writeln!(
        out,
        "{}",
        crate::explorer::terminal_text(&serde_json::to_string_pretty(report)?)
    )?;
    Ok(())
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
    if !exists(&path)? {
        let Some(principal) = prompt(
            input,
            out,
            "Operator name (lowercase letters, digits, hyphens): ",
            64,
        )?
        else {
            return Ok(());
        };
        check(valid_name(&principal), "invalid operator name")?;
        let Some(network) = prompt(input, out, "Network (mainnet or regtest): ", 16)? else {
            return Ok(());
        };
        net(&network)?;
        let Some(confirm) = prompt(
            input,
            out,
            "Create a NEW private identity in the configured directory? Type create: ",
            16,
        )?
        else {
            return Ok(());
        };
        if confirm != "create" {
            writeln!(out, "Cancelled; nothing created.")?;
            return Ok(());
        }
        Book::init(principal, network)?;
        writeln!(out, "Private operator identity created.")?;
    } else {
        // Validate the existing journal before offering registration.
        status()?;
        writeln!(
            out,
            "Existing operator verified; identity will not be replaced."
        )?;
    }
    let report = status()?;
    if report["registration_authenticated"] == false {
        let Some(choice) = prompt(
            input,
            out,
            "Register a public Bitcoin receiving address now? Type register, or Enter to skip: ",
            16,
        )?
        else {
            return Ok(());
        };
        if choice == "register" {
            let Some(address) = prompt(
                input,
                out,
                "Public native P2WPKH receiving address (not a password, seed or key): ",
                128,
            )?
            else {
                return Ok(());
            };
            // Never echo the address or a rejected input. The same existing
            // registration checks enforce the network and non-rotation.
            Book::with(|b| {
                destination(&b.me.network, &address)?;
                b.enroll(address, false)?;
                Ok(Value::Null)
            })?;
            writeln!(
                out,
                "Receiving address registered locally; wallet control remains unproven."
            )?;
        }
    } else {
        writeln!(out, "Existing receiving registration preserved.")?;
    }
    emit(out, &status()?)?;
    writeln!(
        out,
        "Next: use service discover-url with your independently trusted issuer keys."
    )?;
    writeln!(
        out,
        "No work is authorized or funded by this setup. Rewards are last-observed local records."
    )?;
    Ok(())
}
