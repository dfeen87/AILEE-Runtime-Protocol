//! Optional local companion launcher. No network installation or wallet access.
use clap::Args;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const SETUP: &str = "The optional AILEE Operator Control Center is not installed beside this executable. Extract the reviewed Control Center package, or use: ailee-verify window --companion /absolute/path/to/AILEE-Control-Center. The terminal dashboard remains available.";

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
    if installed(root) {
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
