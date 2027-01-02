//! Optional local companion launcher. No network installation or wallet access.
use clap::Args;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const SETUP: &str = "The optional AILEE Operator Control Center was not found.\nCargo installs the verifier CLI only; the graphical companion is separate.\nThe terminal dashboard remains available. Run ailee-verify dashboard, then choose 9.\nExtract the complete Ready 2.9.0 folder for your platform; select that folder (not the ZIP file).\nOfficial release: https://github.com/dfeen87/AILEE-Runtime-Protocol/releases/tag/ailee-verify-v2.9.0";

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
    let root = verified(args.companion.as_deref())?;
    let mut command = python_command(&root, &python()?.0, "control_center.py")?;
    command.arg("window").current_dir(&root);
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
    /// Allow optional disposable regtest tip details after replay. No wallet access.
    #[arg(long)]
    regtest_tips: bool,
    /// Loopback relay port shared with the local pilot customer (default 8787).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1024..))]
    port: Option<u16>,
}

// Preserve published companion pins. The staged build adds a separate exact manifest pin.
// Never treat a checksum manifest supplied by an unknown folder as a trust root.
const RELEASE: &str = "dc163866ba4ea9dc1b50f706041b27a41aba690582764e38f671de8c80b2b70d";
const GUIDED: &str = "3696be36a87cbb21cbe13183b1e878c3db7fb9b58e6c25fc94d9ee8c543cd7a8";
const CONNECTED: &str = "c5f6f6a780b1ecf0f5e9d4b359296d3cbcf926202fb03eb46c97e4b13967c422";
const MAC: &str = "1bc7af83433461acd729e6b578ba554f344221c0ca4d2804de1a3fb7a55d681d";
const LINUX: &str = "243911285ef0698eedd80a05ed856aebd1e7c11c33d8035c1711e22683fec6ed";

fn target() -> Result<(&'static str, &'static str), String> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Ok(("Ready-macOS-arm64.zip", MAC))
    } else if cfg!(all(
        target_os = "linux",
        target_arch = "aarch64",
        target_env = "gnu"
    )) {
        Ok(("Ready-Linux-aarch64.zip", LINUX))
    } else {
        Err("Private pairing requires Apple Silicon macOS or Ubuntu 24.04 ARM64. Use dashboard 8 for offline examples.".into())
    }
}

const INVALID: &str = "Cannot verify the pilot files against the trusted manifest. Select a fresh extraction of the original Ready kit (or its pilot folder). No case opened.";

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
    let (kit, pin) = target()?;
    if hash != pin
        && !(cfg!(target_os = "macos") && matches!(hash.as_str(), RELEASE | GUIDED | CONNECTED))
    {
        if matches!(hash.as_str(), MAC | LINUX | RELEASE | GUIDED | CONNECTED) {
            return Err(format!(
                "Different platform. Extract {kit} and choose its Ready folder. No case opened."
            ));
        }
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
    use std::os::unix::fs::PermissionsExt;
    if std::fs::metadata(root.join("bin/ailee-verify"))
        .map_err(|_| INVALID)?
        .permissions()
        .mode()
        & 0o111
        == 0
    {
        return Err("Engine is not executable. Re-extract the original ZIP with unzip preserving permissions.".into());
    }
    Ok(root)
}

// Resolve the same interpreter for status and the actual launch. The probe
// disables the working directory and bytecode and never imports the companion.
pub(crate) fn python() -> Result<(PathBuf, String), String> {
    use std::process::Stdio;
    let probe = r#"import sys
if sys.version_info < (3,11): sys.exit(2)
import sqlite3,fcntl,ssl,webbrowser
try:
 import cryptography
 from cryptography.hazmat.primitives.asymmetric import ed25519,x25519
 from cryptography.hazmat.primitives.ciphers.aead import AESGCM
 from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except (ImportError,OSError): sys.exit(3)
print('Python',sys.version.split()[0],'/ cryptography',cryptography.__version__,'/ SQLite',sqlite3.sqlite_version)"#;
    let mut missing = false;
    let bins: &[&str] = if cfg!(target_os = "macos") {
        &[
            "python3",
            "/usr/local/bin/python3",
            "/opt/homebrew/bin/python3",
        ]
    } else {
        &["python3", "/usr/local/bin/python3", "/usr/bin/python3"]
    };
    let candidates: Vec<PathBuf> = match std::env::var_os("AILEE_PYTHON") {
        Some(p) if Path::new(&p).is_absolute() => vec![p.into()],
        Some(_) => {
            return Err(
                "Use an absolute path for AILEE_PYTHON or clear it to check python3.".into(),
            )
        }
        None => bins.iter().map(PathBuf::from).collect(),
    };
    for bin in candidates {
        if let Ok(r) = Command::new(&bin)
            .args(["-EBP", "-c", probe])
            .stdin(Stdio::null())
            .output()
        {
            if r.status.success() && r.stdout.starts_with(b"Python ") {
                return Ok((
                    bin,
                    crate::explorer::terminal_text(String::from_utf8_lossy(&r.stdout).trim()),
                ));
            }
            missing |= r.status.code() == Some(3);
        }
    }
    let need = if missing {
        "Missing usable Python cryptography package"
    } else {
        "Missing usable Python 3.11+ with SQLite, SSL and cryptography"
    };
    Err(format!("{need}. Choose P for an existing compatible python3 or ask your administrator for an approved environment. No case opened."))
}

fn python_command(root: &Path, py: &Path, script: &str) -> Result<Command, String> {
    let mut cmd = Command::new(py);
    cmd.arg("-EB").arg(root.join(script));
    cmd.env("AILEE_READY_MANIFEST", "checked");
    cmd.env(
        "AILEE_PAIR_VERIFIER",
        std::env::current_exe().map_err(|_| INVALID)?,
    );
    for key in [
        "AILEE_HOME",
        "AILEE_CORE_DIR",
        "AILEE_CORE_PORT",
        "AILEE_CORE_CLI",
    ] {
        cmd.env_remove(key);
    }
    Ok(cmd)
}

// Preserve the existing wrapper's argument syntax. Resolve the companion
// beside this binary, even if a preference points to another installation.
pub(crate) fn dispatch(args: Vec<std::ffi::OsString>, control: bool) -> ! {
    let launch = || -> Result<(), String> {
        let root = verified(Some(&companion(None)?))?;
        if !root.join("platform_support.py").is_file() {
            return Err(INVALID.into());
        }
        let mut cmd = python_command(
            &root,
            &python()?.0,
            if control {
                "control_center.py"
            } else {
                "connect.py"
            },
        )?;
        if control {
            cmd.arg("control");
        }
        Err(cmd.args(args).exec().to_string())
    };
    if let Err(e) = launch() {
        eprintln!(
            "{} Use ailee-verify serve for guided setup.",
            crate::explorer::terminal_text(&e)
        );
    }
    std::process::exit(1)
}

fn role(root: &Path, py: &Path, mode: &str, port: Option<u16>) -> Result<Command, String> {
    if mode != "window" && !root.join("platform_support.py").is_file() {
        return Err(
            "Older companion. For paired readiness choose the Ready kit with dashboard 9.".into(),
        );
    }
    let mut cmd = python_command(
        root,
        py,
        if mode == "window" {
            "control_center.py"
        } else {
            "connect.py"
        },
    )?;
    cmd.arg(mode);
    if let Some(port) = port.filter(|_| mode != "window") {
        cmd.arg("--port").arg(port.to_string());
    }
    Ok(cmd)
}
pub(crate) fn current(path: Option<&Path>) -> Result<PathBuf, String> {
    let root = verified(path)?;
    if !root.join("platform_support.py").is_file() {
        return Err(format!("Earlier companion selected. Extract {} and choose Ready for this session. Saved settings are unchanged.",target()?.0));
    }
    Ok(root)
}

pub(crate) fn case_lines(
    root: &Path,
    py: &Path,
    case: &Path,
) -> Result<Vec<(String, String)>, String> {
    let err = "No current operator snapshot. Reopen the original operator folder and port with serve --case or check its open terminal.";
    if !case.is_absolute() {
        return Err("Use the absolute path printed in the open operator terminal.".into());
    }
    let output = role(root, py, "control", None)?
        .args(["status", "--case"])
        .arg(case)
        .output()
        .map_err(|_| err)?;
    if !output.status.success() {
        return Err(err.into());
    }
    let view: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|_| err)?;
    if view["role"] != "operator" {
        return Err("Select the operator case, not the customer folder.".into());
    }
    serde_json::from_value(view["readiness"].clone()).map_err(|_| err.into())
}

fn visible() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    if !home.is_absolute() {
        return None;
    }
    ["Downloads/Ready", "Desktop/Ready", "Ready"]
        .into_iter()
        .map(|d| home.join(d))
        .find(|d| installed(&d.join("pilot")))
}
pub(crate) fn folder(line: &str) -> Result<PathBuf, String> {
    let line = line.trim_matches('"').trim_matches('\'');
    if let Some(rest) = line.strip_prefix("~/") {
        Ok(PathBuf::from(std::env::var_os("HOME").ok_or("HOME unavailable")?).join(rest))
    } else {
        Ok(PathBuf::from(line))
    }
}

/// Keep the original port and case. Location changes are one launch only.
/// Read exactly one line at a time so exec inherits any subsequent answers.
pub(crate) fn guide(
    explicit: Option<&Path>,
    input: &mut impl std::io::BufRead,
    out: &mut impl std::io::Write,
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let pending = std::cell::RefCell::new(None);
    let check = |path: Option<&Path>| {
        let root = current(path)?;
        *pending.borrow_mut() = Some(root.clone());
        let (py, _) = python()?;
        Ok::<_, String>((root, py))
    };
    let reason = match check(explicit) {
        Ok(root) => return Ok(Some(root)),
        Err(e) => e,
    };
    let (kit, manifest) = target()?;
    let prompt = |input: &mut dyn std::io::BufRead, out: &mut dyn std::io::Write, label: &str| {
        crate::explorer::prompt(&mut &mut *input, &mut &mut *out, label, 4096)
            .map_err(|_| "Incomplete setup input. No case opened.".to_string())?
            .map(|s| s.trim().to_owned())
            .ok_or_else(|| reason.clone())
    };
    let print =
        |out: &mut dyn std::io::Write, s: &str| writeln!(out, "{s}").map_err(|e| e.to_string());
    let explain = |out: &mut dyn std::io::Write, e: &str| {
        print(
            out,
            if e == SETUP {
                "Companion not found. The verifier CLI is installed; select the separately extracted Ready kit below."
            } else {
                e
            },
        )
    };
    explain(out, &reason)?;
    print(
        out,
        &format!(
            "Serve setup  /  No case opened. Existing settings are unchanged.
Get {kit} (Ready 2.9.0) and SHA256SUMS from the official 2.9.0 release or private reviewer.
Verify the ZIP against the separately trusted checksum. Extract the whole Ready folder.
Choose 1 and paste the full folder path, not the ZIP file (for example ~/Downloads/Ready).
Python 3.11+ with cryptography is required. No automatic download or installation.
This prepares one private customer session only. A listing or ready kit does not mean a customer is connected.
Case keys are separate. Only a signed directory listing needs an operator identity."
        ),
    )?;
    let mut locating = false;
    for _ in 0..64 {
        let suggested = visible();
        if !locating {
            if let Some(path) = &suggested {
                print(
                    out,
                    &format!(
                        "4  Use once · {} (verify before launch)",
                        crate::explorer::terminal_text(&path.to_string_lossy()).replace('\n', " ")
                    ),
                )?;
            } else {
                print(
                    out,
                    "4  Check Downloads/Ready, Desktop/Ready or ~/Ready again",
                )?;
            }
        }
        let label = if locating {
            "Paste the full path to the extracted Ready or pilot folder (~/ accepted, not the ZIP file)\nB Back  H Help  X Exit\n> "
        } else {
            "1  Locate extracted kit     2  Retry original location     3  Check beside this CLI\nP  Select Python for this session\n0 / B Back   H Help   X Exit\n> "
        };
        let line = prompt(input, out, label)?;
        let found = match line.to_ascii_lowercase().trim_start_matches(':') {
            "h" | "help" | "?" => {
                let tool = if cfg!(target_os = "macos") {
                    "shasum -a 256"
                } else {
                    "sha256sum"
                };
                print(out,&format!("Offline transfer · Ask the reviewer for {kit}. In its folder run {tool} {kit} and compare the full digest with the trusted SHA256SUMS. Stop on mismatch. Extract with unzip. Choose 1 and paste the absolute Ready or pilot folder. Files are verified before launch. No automatic save. Dashboard 9 then 5 can remember a verified folder.\nExpected pilot manifest SHA-256 {manifest}"))?;
                continue;
            }
            "" | "0" | "b" | "back" | "cancel" if locating => {
                locating = false;
                continue;
            }
            "" | "0" | "b" | "back" | "cancel" | "x" | "exit" | "q" | "quit" => return Ok(None),
            _ if locating => {
                let path = folder(&line)?;
                check(Some(&path))
            }
            "1" => {
                locating = true;
                continue;
            }
            "2" => check(explicit),
            "4" => match suggested {
                Some(path) => check(Some(&path)),
                None => Err(
                    "No Ready folder found. Extract the ZIP first or choose 1 to enter a folder."
                        .into(),
                ),
            },
            "p" => {
                let path = prompt(
                    input,
                    out,
                    "Absolute path to trusted python3 · B Back · X Exit\n> ",
                )?;
                match path.to_lowercase().as_str() {
                    "b" | "back" | "" | "0" | "cancel" => continue,
                    "x" | "exit" => return Ok(None),
                    _ => (),
                }
                let py = folder(&path)?;
                if !py.is_absolute() || !py.is_file() {
                    print(out, "Choose an existing absolute python3 executable.")?;
                    continue;
                }
                std::env::set_var("AILEE_PYTHON", py);
                let retry = pending.borrow().clone();
                check(retry.as_deref().or(explicit))
            }
            "3" => companion(None).and_then(|root| check(Some(&root))),
            _ => {
                print(out, "Choose 1–4 or P. H explains the requirements.")?;
                continue;
            }
        };
        match found {
            Ok(root) => {
                print(out, "Verified pilot files. Continuing this session only; customer consent is still required.")?;
                return Ok(Some(root));
            }
            Err(e) => explain(out, &e)?,
        }
    }
    Err("Setup limit reached. No case opened.".into())
}

pub(crate) fn serve(args: ServeArgs) -> Result<(), String> {
    use std::os::fd::AsFd;
    let fd = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| e.to_string())?;
    let mut input = std::io::BufReader::with_capacity(1, std::fs::File::from(fd));
    let Some((root, py)) = guide(
        args.companion.as_deref(),
        &mut input,
        &mut std::io::stdout().lock(),
    )?
    else {
        return Ok(());
    };
    let mut command = role(&root, &py, "serve", args.port)?;
    if args.regtest_tips {
        command.arg("--regtest-tips");
    }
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
    let mut cmd = role(&root, &python()?.0, mode, port)?;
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
