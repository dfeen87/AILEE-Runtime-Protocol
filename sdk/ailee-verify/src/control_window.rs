//! Optional local companion launcher. No network installation or wallet access.
use clap::Args;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const SETUP: &str = "The optional AILEE Operator Control Center was not found.\nThe terminal dashboard remains available. Choose 9 to find the kit.";

#[derive(Args, Default, Debug)]
pub(crate) struct WindowArgs {
    /// Absolute path to a locally installed, reviewed Control Center package.
    #[arg(long)]
    companion: Option<PathBuf>,
    /// Also open the paired local rehearsal customer.
    #[arg(long)]
    customer: bool,
    /// Dedicated private case folder; reuse to recover.
    #[arg(long)]
    case: Option<PathBuf>,
    /// Initial local customer evidence folder.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Explicitly read an existing native journal.
    #[arg(long)]
    native_home: Option<PathBuf>,
    /// Print the private links instead of launching a browser.
    #[arg(long)]
    no_open: bool,
}

fn installed(root: &Path) -> bool {
    root.join("control_center.py").is_file()
        && root.join("CONTROL_CENTER.md").is_file()
        && root.join("CONTROL_CENTER.sha256").is_file()
        && root.join("bin/ailee-verify").is_file()
}

fn companion(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if !path.is_absolute() {
            return Err("Use an absolute path to a reviewed Control Center package.".into());
        }
        let root = path.canonicalize().map_err(|_| SETUP.to_owned())?;
        return installed(&root).then_some(root).ok_or_else(|| SETUP.into());
    }
    let executable = std::env::current_exe().map_err(|_| SETUP.to_owned())?;
    let bin = executable
        .parent()
        .filter(|p| p.file_name().is_some_and(|n| n == "bin"));
    let root = bin.and_then(Path::parent).ok_or_else(|| SETUP.to_owned())?;
    if installed(&root.join("pilot")) {
        Ok(root.join("pilot"))
    } else if installed(root) {
        Ok(root.to_path_buf())
    } else {
        Err(SETUP.into())
    }
}

/// Replace this explicitly invoked CLI with the optional local launcher. This
/// preserves the existing launcher process/signal semantics. Never load from CWD,
/// download dependencies, or implicitly select the caller's native wallet journal.
pub(crate) fn launch(args: WindowArgs) -> Result<(), String> {
    let root = companion(args.companion.as_deref())?;
    let mut command = Command::new("python3");
    command
        .arg("-EB")
        .arg(root.join("control_center.py"))
        .arg("window")
        .current_dir(&root)
        .env_remove("AILEE_HOME")
        .env_remove("AILEE_CORE_DIR")
        .env_remove("AILEE_CORE_PORT")
        .env_remove("AILEE_CORE_CLI");
    if args.customer {
        command.arg("--customer");
    }
    if args.no_open {
        command.arg("--no-open");
    }
    for (flag, value) in [
        ("--case", args.case),
        ("--input", args.input),
        ("--native-home", args.native_home),
    ] {
        if let Some(path) = value {
            if !path.is_absolute() {
                return Err(format!("{flag} requires an absolute path."));
            }
            command.arg(flag).arg(path);
        }
    }
    Err(format!("Unable to launch the optional Control Center: {}. See CONTROL_CENTER.md for prerequisites.", command.exec()))
}

#[derive(Args, Default, Debug)]
pub(crate) struct ServeArgs {
    /// Absolute path to the reviewed private pilot folder (normally bundled).
    #[arg(long)]
    companion: Option<PathBuf>,
    /// Dedicated operator case. Reopen this same directory after interruption.
    #[arg(long)]
    case: Option<PathBuf>,
    /// Loopback relay port shared with the local pilot customer (default 8787).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1024..))]
    port: Option<u16>,
}

// Pins cover the published pilot and the reviewed guided companion respectively.
// Never treat a checksum manifest supplied by an unknown folder as a trust root.
const RELEASE: &str = "dc163866ba4ea9dc1b50f706041b27a41aba690582764e38f671de8c80b2b70d";
const GUIDED: &str = "3696be36a87cbb21cbe13183b1e878c3db7fb9b58e6c25fc94d9ee8c543cd7a8";
const INVALID: &str = "Cannot verify the pilot. Select the original extracted kit or its pilot folder. No case opened.";

pub(crate) fn verified(explicit: Option<&Path>) -> Result<PathBuf, String> {
    use ailee_verify::{crypto::sha256_hex, files::read_bounded};
    let saved = if explicit.is_none() {
        crate::terminal_config::load("companion.json")?.map(|s| s.path)
    } else {
        None
    };
    let selected = explicit.or(saved.as_deref());
    let nested = selected
        .filter(|p| p.is_absolute() && installed(&p.join("pilot")))
        .map(|p| p.join("pilot"));
    let root = companion(nested.as_deref().or(selected))?;
    let bytes =
        read_bounded(&root.join("CONTROL_CENTER.sha256"), 65536, true).map_err(|_| INVALID)?;
    let hash = sha256_hex(&bytes);
    if !matches!(hash.as_str(), RELEASE | GUIDED) {
        return Err(INVALID.into());
    }
    let mut names = std::collections::BTreeSet::new();
    for line in std::str::from_utf8(&bytes).map_err(|_| INVALID)?.lines() {
        let (expected, name) = line.split_once("  ").ok_or(INVALID)?;
        let data = read_bounded(&root.join(name), 32 * 1024 * 1024, true).map_err(|_| INVALID)?;
        if sha256_hex(&data) != expected {
            return Err(INVALID.into());
        }
        names.insert(name);
    }
    // Unknown importable modules and stale bytecode must not enter the launch.
    for entry in std::fs::read_dir(&root).map_err(|_| INVALID)? {
        let e = entry.map_err(|_| INVALID)?;
        let name = e.file_name();
        let name = name.to_str().ok_or(INVALID)?;
        if !names.contains(name)
            && !matches!(
                name,
                "CONTROL_CENTER.sha256"
                    | ".DS_Store"
                    | "bin"
                    | "fixtures"
                    | "intake"
                    | "native"
                    | "pilot-handoff"
                    | "tests"
                    | "ui"
            )
        {
            return Err(INVALID.into());
        }
    }
    if hash == RELEASE && root.join("guided.py").exists() {
        return Err(INVALID.into());
    }
    Ok(root)
}

fn role(root: &Path, mode: &str, port: Option<u16>) -> Result<Command, String> {
    if mode == "serve" && !root.join("guided.py").is_file() {
        return Err("This published pilot supports pilot operator. Select the Guided Operator kit in option 9 for serve. No case opened.".into());
    }
    let mut command = Command::new(root.join("ailee-verify"));
    if mode == "window" {
        command.arg("window");
    } else {
        command.args(["pilot", mode]);
        if let Some(port) = port {
            command.arg("--port").arg(port.to_string());
        }
    }
    for key in [
        "AILEE_HOME",
        "AILEE_CORE_DIR",
        "AILEE_CORE_PORT",
        "AILEE_CORE_CLI",
    ] {
        command.env_remove(key);
    }
    Ok(command)
}

pub(crate) fn serve(args: ServeArgs) -> Result<(), String> {
    let root = verified(args.companion.as_deref()).map_err(|e| {
        if e == SETUP {
            format!("{e} No case opened.")
        } else if e == INVALID {
            format!("{e} Use dashboard 9 to change the folder.")
        } else {
            format!("{e} Use dashboard 9 to select the verified kit. No case opened.")
        }
    })?;
    let mut command = role(&root, "serve", args.port)?;
    if let Some(path) = args.case {
        command.arg("--case").arg(path);
    }
    Err(format!(
        "Cannot start the private pilot. Check the kit permissions. {}",
        command.exec()
    ))
}

extern "C" fn keep_dashboard(_: libc::c_int) {}

/// The child stays in the terminal's foreground process group. A caught handler
/// resets on exec, so Control-C still reaches the pilot during pairing and work.
pub(crate) fn from_dashboard(
    path: Option<&Path>,
    port: Option<u16>,
    mode: &str,
) -> Result<(), String> {
    let root = verified(path).map_err(|e| format!("{e} Locate the kit with 9. No case opened."))?;
    let mut cmd = role(&root, mode, port)?;
    // SAFETY: the dashboard is single-threaded. Install a no-op C handler only
    // for the synchronous child lifetime and restore the exact old disposition.
    let result = unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        let mut handler: libc::sigaction = std::mem::zeroed();
        handler.sa_sigaction = keep_dashboard as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut handler.sa_mask);
        if libc::sigaction(libc::SIGINT, &handler, &mut old) != 0 {
            return Err("Cannot prepare terminal. No case opened.".into());
        }
        let result = cmd.status();
        if libc::sigaction(libc::SIGINT, &old, std::ptr::null_mut()) != 0 {
            return Err("Reopen the dashboard to reset terminal controls.".into());
        }
        result
    };
    match result {
        Ok(status) if status.success() => Ok(()),
        Ok(_) => {
            Err("Role stopped. Preserve the case and check its status before retrying.".into())
        }
        Err(e) => Err(format!("Launch failed. Check kit permissions. {e}")),
    }
}
