mod supervisor;

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use microbox_core::{
    NetworkMode, Profile, default_home_dir, default_profile_path, default_state_dir,
    parse_mount_arg, parse_profile_kdl, validate_profile, validate_profile_name,
};

use crate::supervisor::{
    SupervisorError, build_launch_spec, ensure_machine_id, probe_host_etc,
    probe_host_timezone_link, spawn_and_wait_vmm,
};

#[derive(Debug, Parser)]
#[command(
    name = "microbox",
    about = "Hardware-isolated KVM microVM sandbox runner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run a command inside a microVM profile.
    Run(RunArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliNetworkMode {
    None,
    Internet,
    Allowlist,
}

impl From<CliNetworkMode> for NetworkMode {
    fn from(mode: CliNetworkMode) -> Self {
        match mode {
            CliNetworkMode::None => NetworkMode::None,
            CliNetworkMode::Internet => NetworkMode::Internet,
            CliNetworkMode::Allowlist => NetworkMode::Allowlist,
        }
    }
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Profile name (loads ~/.config/microbox/profiles/<profile>.kdl if present).
    profile: String,

    /// Mount a host directory into the guest (<host>:<guest>[:ro|:rw]).
    #[arg(long = "mount", value_name = "HOST:GUEST[:ro|:rw]")]
    mounts: Vec<String>,

    /// Guest working directory inside the sandbox.
    #[arg(long, value_name = "PATH")]
    workdir: Option<PathBuf>,

    /// Number of vCPUs (1..=64).
    #[arg(long, value_name = "N")]
    vcpus: Option<u8>,

    /// Guest memory in MiB (128..=65536).
    #[arg(long, value_name = "MIB")]
    memory: Option<u32>,

    /// Network mode (none, internet, allowlist).
    #[arg(long, value_name = "MODE")]
    net: Option<CliNetworkMode>,

    /// Path to the static microbox-init binary.
    #[arg(long, value_name = "PATH")]
    init: Option<PathBuf>,

    /// Path to the microbox-vmm binary.
    #[arg(long, value_name = "PATH")]
    vmm: Option<PathBuf>,

    /// Command and arguments to run inside the guest (after --).
    #[arg(last = true, value_name = "CMD")]
    cmd: Vec<String>,
}

fn resolve_binary(
    name: &str,
    cli_override: Option<PathBuf>,
    env_var: &str,
) -> Result<PathBuf, SupervisorError> {
    if let Some(path) = cli_override {
        if path.is_file() {
            return Ok(path);
        }
        return Err(SupervisorError::BinaryNotFound(format!(
            "{name} at `{}`",
            path.display()
        )));
    }

    if let Some(val) = std::env::var_os(env_var).filter(|v| !v.is_empty()) {
        let path = PathBuf::from(val);
        if path.is_file() {
            return Ok(path);
        }
        return Err(SupervisorError::BinaryNotFound(format!(
            "{name} from {env_var} at `{}`",
            path.display()
        )));
    }

    if let Ok(current_exe) = std::env::current_exe()
        && let Some(dir) = current_exe.parent()
    {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }

    Err(SupervisorError::BinaryNotFound(format!(
        "{name} (checked sibling of microbox; pass --{} or set {env_var})",
        name.trim_start_matches("microbox-")
    )))
}

fn load_or_synthesize_profile(args: &RunArgs) -> Result<Profile, SupervisorError> {
    validate_profile_name(&args.profile)?;
    let profile_path = default_profile_path(&args.profile)?;

    match fs::read_to_string(&profile_path) {
        Ok(contents) => Ok(parse_profile_kdl(&args.profile, &contents)?),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if args.cmd.is_empty() {
                return Err(SupervisorError::Io {
                    context: format!(
                        "read profile `{}` (pass `-- <cmd...>` to run without a profile file)",
                        profile_path.display()
                    ),
                    source: err,
                });
            }
            Ok(Profile::with_defaults(&args.profile))
        }
        Err(err) => Err(SupervisorError::Io {
            context: format!("read profile `{}`", profile_path.display()),
            source: err,
        }),
    }
}

fn run_command(args: RunArgs) -> Result<i32, SupervisorError> {
    let mut profile = load_or_synthesize_profile(&args)?;

    for raw_mount in &args.mounts {
        profile.mounts.push(parse_mount_arg(raw_mount)?);
    }
    if let Some(workdir) = args.workdir {
        profile.workdir = Some(workdir);
    }
    if let Some(vcpus) = args.vcpus {
        profile.vcpus = vcpus;
    }
    if let Some(memory) = args.memory {
        profile.memory_mib = memory;
    }
    if let Some(net) = args.net {
        profile.network = net.into();
    }
    if !args.cmd.is_empty() {
        profile.command = args.cmd;
    }

    validate_profile(&profile)?;

    if profile.network != NetworkMode::None {
        eprintln!(
            "note: networking is disabled in M1 (offline mode); M2b adds isolated networking"
        );
    }

    let vmm_bin = resolve_binary("microbox-vmm", args.vmm, "MICROBOX_VMM")?;
    let init_bin = resolve_binary("microbox-init", args.init, "MICROBOX_INIT")?;

    let home_dir = match profile.home {
        Some(ref dir) => dir.clone(),
        None => default_home_dir(&profile.name)?,
    };
    fs::create_dir_all(&home_dir).map_err(|e| SupervisorError::Io {
        context: format!("create home directory `{}`", home_dir.display()),
        source: e,
    })?;
    let state_dir = default_state_dir(&profile.name)?;
    let machine_id = ensure_machine_id(&state_dir)?;
    let host_etc = probe_host_etc();
    let host_tz = probe_host_timezone_link();

    let spec = build_launch_spec(
        &profile,
        &home_dir,
        &machine_id,
        init_bin,
        host_tz,
        &host_etc,
    )?;

    spawn_and_wait_vmm(&vmm_bin, &spec)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => match run_command(args) {
            Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
            Err(err) => {
                eprintln!("microbox: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_run_with_overrides_and_command() {
        let cli = Cli::try_parse_from([
            "microbox",
            "run",
            "devbox",
            "--mount",
            "/tmp/a:/workspace:ro",
            "--workdir",
            "/workspace",
            "--vcpus",
            "4",
            "--memory",
            "4096",
            "--net",
            "internet",
            "--",
            "/usr/bin/sh",
            "-c",
            "echo hi",
        ])
        .expect("parse CLI");

        let Commands::Run(args) = cli.command;
        assert_eq!(args.profile, "devbox");
        assert_eq!(args.mounts, vec!["/tmp/a:/workspace:ro"]);
        assert_eq!(args.workdir, Some(PathBuf::from("/workspace")));
        assert_eq!(args.vcpus, Some(4));
        assert_eq!(args.memory, Some(4096));
        assert!(matches!(args.net, Some(CliNetworkMode::Internet)));
        assert_eq!(args.cmd, vec!["/usr/bin/sh", "-c", "echo hi"]);
    }
}
