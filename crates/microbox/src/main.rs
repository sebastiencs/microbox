mod audio_bridge;
mod desktop;
mod flatpak;
mod net_pasta;
mod net_proxy;
mod portal_bridge;
mod pw_bridge;
mod pw_portal;
mod ring_accept;
mod session_client;
mod session_daemon;
mod supervisor;
mod theme;
mod tray_bridge;
mod wayland_ctx;
mod wayland_dnd_proxy;

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use microbox_core::{
    ClipboardPolicy, ExplicitProfileFields, GpuBackend, NetworkMode, Profile, ProfileError,
    RootfsMode, SANDBOX_HOME, SessionInfo, VmmLaunchSpec, apply_desktop_preset, default_home_dir,
    default_profile_path, default_runtime_dir, default_state_dir, parse_mount_arg,
    parse_profile_kdl_with_explicit, profile_audio_path, profile_grants_dir, profile_log_path,
    profile_passt_path, profile_portal_path, profile_proxy_path, profile_pw_path,
    profile_socket_path, profile_vsock_path, profile_wayland_path, validate_flatpak_app_id,
    validate_normalized_abs_path, validate_profile, validate_profile_name,
};

use crate::session_client::{
    build_exec_params, query_session_status, run_exec_over_socket, stop_session,
};
use crate::session_daemon::run_supervisor;
use crate::supervisor::{
    HostUserSharePaths, SupervisorError, build_launch_spec, create_spec_memfd, ensure_machine_id,
    io_err, probe_host_etc, probe_host_timezone_link, probe_host_user_share,
};

const SUPERVISOR_WAIT_TIMEOUT: Duration = Duration::from_secs(10);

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
    /// Run a command inside a microVM profile (auto-attaches if already running).
    Run(RunArgs),
    /// Execute a command inside an already-running Session VM.
    Exec(ExecArgs),
    /// List active Session VMs.
    Ps,
    /// Stop a running Session VM.
    Stop(StopArgs),
    /// Generate an XDG .desktop launcher for a profile.
    Desktop(DesktopArgs),
    /// Internal per-profile Session VM supervisor daemon.
    #[command(name = "__supervisor", hide = true)]
    Supervisor(SupervisorArgs),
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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliClipboardPolicy {
    FocusedPaste,
    Bidirectional,
    Disabled,
}

impl From<CliClipboardPolicy> for ClipboardPolicy {
    fn from(policy: CliClipboardPolicy) -> Self {
        match policy {
            CliClipboardPolicy::FocusedPaste => ClipboardPolicy::FocusedPaste,
            CliClipboardPolicy::Bidirectional => ClipboardPolicy::Bidirectional,
            CliClipboardPolicy::Disabled => ClipboardPolicy::Disabled,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliGpuBackend {
    Venus,
    Drm,
}

impl From<CliGpuBackend> for GpuBackend {
    fn from(backend: CliGpuBackend) -> Self {
        match backend {
            CliGpuBackend::Venus => GpuBackend::Venus,
            CliGpuBackend::Drm => GpuBackend::Drm,
        }
    }
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Profile name (loads ~/.config/microbox/profiles/<profile>.kdl if present).
    profile: String,

    /// Run an installed Flatpak app (e.g. `com.spotify.Client`) inside the sandbox.
    #[arg(long, value_name = "APP_ID")]
    flatpak: Option<String>,

    /// Mount a host directory into the guest (<host>:<guest>[:ro|:rw]).
    #[arg(long = "mount", value_name = "HOST:GUEST[:ro|:rw]")]
    mounts: Vec<String>,

    /// Guest working directory inside the sandbox.
    #[arg(long, value_name = "PATH")]
    workdir: Option<PathBuf>,

    /// Number of vCPUs (1..=255).
    #[arg(long, value_name = "N")]
    vcpus: Option<u8>,

    /// Guest memory in MiB (>= 128).
    #[arg(long, value_name = "MIB")]
    memory: Option<u32>,

    /// Network mode (none, internet, allowlist).
    #[arg(long, value_name = "MODE")]
    net: Option<CliNetworkMode>,

    /// Allowlisted host or `*.domain` pattern for `--net allowlist` (repeatable).
    #[arg(long = "allow-host", value_name = "PATTERN")]
    allow_hosts: Vec<String>,

    /// Enable the full desktop stack (Wayland, GPU, audio, portals, user fonts/themes) with host CPU/RAM defaults.
    #[arg(long)]
    desktop: bool,

    /// Enable sandboxed Wayland display forwarding (wp_security_context_v1 + virtio-gpu).
    #[arg(long)]
    wayland: bool,

    /// Enable GPU acceleration (virtio-gpu Venus + Zink by default; see --gpu-backend).
    #[arg(long)]
    gpu: bool,

    /// GPU acceleration backend (venus, drm).
    #[arg(long = "gpu-backend", value_name = "BACKEND")]
    gpu_backend: Option<CliGpuBackend>,

    /// Clipboard and drag-and-drop policy (focused-paste, bidirectional, disabled).
    #[arg(long, value_name = "MODE")]
    clipboard: Option<CliClipboardPolicy>,

    /// Enable sandboxed PulseAudio/PipeWire audio output forwarding over vsock.
    #[arg(long)]
    audio: bool,

    /// Allow microphone capture inside the sandbox (requires --audio).
    #[arg(long)]
    microphone: bool,

    /// Allow guest apps to request opening http(s) URLs on the host via xdg-open.
    #[arg(long = "open-uri")]
    open_uri: bool,

    /// Forward guest desktop notifications to the host session bus.
    #[arg(long)]
    notifications: bool,

    /// Enable host file chooser grants for opening and saving files.
    #[arg(long = "file-chooser")]
    file_chooser: bool,

    /// Mount host user fonts (~/.local/share/fonts) read-only into the sandbox.
    #[arg(long = "user-fonts")]
    user_fonts: bool,

    /// Mount host user themes/icons (~/.local/share/{themes,icons}) read-only into the sandbox.
    #[arg(long = "user-themes")]
    user_themes: bool,

    /// Enable rootless Xwayland inside the guest (requires --wayland).
    #[arg(long)]
    xwayland: bool,

    /// Allow sandboxed camera access via PipeWire portal and cross-domain bridge (requires --wayland).
    #[arg(long)]
    camera: bool,

    /// Allow sandboxed screen-cast access via PipeWire portal and cross-domain bridge (requires --wayland).
    #[arg(long = "screen-cast")]
    screen_cast: bool,

    /// Stage a host file into /run/microbox-grants and append its guest path to the command (repeatable).
    #[arg(long = "grant", value_name = "HOST_FILE")]
    grants: Vec<PathBuf>,

    /// Treat trailing arguments (after --) as host files to stage into /run/microbox-grants.
    #[arg(long = "stage-files")]
    stage_files: bool,

    /// Path to the static microbox-wl-proxy binary.
    #[arg(long = "wl-proxy", value_name = "PATH")]
    wl_proxy: Option<PathBuf>,

    /// Path to the static microbox-portal binary.
    #[arg(long = "portal", value_name = "PATH")]
    portal: Option<PathBuf>,

    /// Path to the static microbox-xwm binary.
    #[arg(long = "xwm", value_name = "PATH")]
    xwm: Option<PathBuf>,

    /// Path to the static microbox-pw-proxy binary.
    #[arg(long = "pw-proxy", value_name = "PATH")]
    pw_proxy: Option<PathBuf>,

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

#[derive(Debug, Args)]
struct ExecArgs {
    /// Profile name of the running Session VM.
    profile: String,

    /// Guest working directory inside the sandbox.
    #[arg(long, value_name = "PATH")]
    workdir: Option<PathBuf>,

    /// Command and arguments to run inside the guest (after --).
    #[arg(last = true, required = true, value_name = "CMD")]
    cmd: Vec<String>,
}

#[derive(Debug, Args)]
struct StopArgs {
    /// Profile name of the running Session VM.
    profile: String,

    /// Immediately kill microbox-vmm (SIGKILL) instead of requesting graceful shutdown.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct DesktopArgs {
    /// Profile name to launch.
    profile: String,

    /// Import metadata (Name, Icon, Comment, Categories, StartupWMClass, MimeType) from an existing .desktop file.
    #[arg(long, value_name = "PATH_OR_NAME")]
    from: Option<PathBuf>,

    /// Override the desktop entry Name.
    #[arg(long, value_name = "NAME")]
    name: Option<String>,

    /// Override the desktop entry Icon.
    #[arg(long, value_name = "ICON")]
    icon: Option<String>,

    /// Output .desktop file path (defaults to $XDG_DATA_HOME/applications/microbox-<profile>.desktop).
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct SupervisorArgs {
    #[arg(long)]
    profile: String,

    #[arg(long)]
    vmm: PathBuf,

    #[arg(long)]
    spec_fd: RawFd,

    #[arg(long = "allow-host")]
    allow_hosts: Vec<String>,

    #[arg(long)]
    microphone: bool,

    #[arg(long)]
    ready_fd: Option<RawFd>,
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

fn load_or_synthesize_profile(
    args: &RunArgs,
) -> Result<(Profile, ExplicitProfileFields), SupervisorError> {
    validate_profile_name(&args.profile)?;
    let profile_path = default_profile_path(&args.profile)?;

    match fs::read_to_string(&profile_path) {
        Ok(contents) => Ok(parse_profile_kdl_with_explicit(&args.profile, &contents)?),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if (args.cmd.is_empty() || args.stage_files) && args.flatpak.is_none() {
                return Err(SupervisorError::Io {
                    context: format!(
                        "read profile `{}` (pass `-- <cmd...>` to run without a profile file)",
                        profile_path.display()
                    ),
                    source: err,
                });
            }
            Ok((
                Profile::with_defaults(&args.profile),
                ExplicitProfileFields::default(),
            ))
        }
        Err(err) => Err(SupervisorError::Io {
            context: format!("read profile `{}`", profile_path.display()),
            source: err,
        }),
    }
}

fn map_not_running(profile: &str, err: SupervisorError) -> SupervisorError {
    match &err {
        SupervisorError::Io { source, .. }
            if matches!(
                source.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            SupervisorError::SessionNotRunning(profile.to_string())
        }
        _ => err,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadyPipeOutcome {
    Ready,
    Eof,
    TimedOut,
}

fn create_ready_pipe() -> Result<(OwnedFd, OwnedFd), SupervisorError> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io_err(
            "create supervisor ready pipe",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: `pipe2` succeeded and returned two newly opened file descriptors.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let mut write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    if write_fd.as_raw_fd() < 3 {
        let duped = unsafe { libc::fcntl(write_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if duped < 0 {
            return Err(io_err(
                "relocate supervisor ready write fd",
                io::Error::last_os_error(),
            ));
        }
        write_fd = unsafe { OwnedFd::from_raw_fd(duped) };
    }
    Ok((read_fd, write_fd))
}

fn wait_for_ready_pipe(read_fd: RawFd, deadline: Instant) -> io::Result<ReadyPipeOutcome> {
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(ReadyPipeOutcome::TimedOut);
        };
        if remaining.is_zero() {
            return Ok(ReadyPipeOutcome::TimedOut);
        }
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd: read_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(ReadyPipeOutcome::TimedOut);
        }
        if pfd.revents != 0 {
            let mut buf = [0u8; 64];
            loop {
                let n = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    return Ok(ReadyPipeOutcome::Ready);
                }
                if n == 0 {
                    return Ok(ReadyPipeOutcome::Eof);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }
    }
}

fn spawn_detached_supervisor(
    profile_name: &str,
    vmm_bin: &Path,
    spec: &VmmLaunchSpec,
    sock_path: &Path,
    allow_hosts: &[String],
    allow_microphone: bool,
) -> Result<(), SupervisorError> {
    let memfd = create_spec_memfd(spec)?;
    let (read_fd, write_fd) = create_ready_pipe()?;
    let write_raw = write_fd.as_raw_fd();
    let current_exe =
        std::env::current_exe().map_err(|e| io_err("resolve current executable", e))?;

    let mut cmd = Command::new(&current_exe);
    cmd.arg("__supervisor")
        .arg("--profile")
        .arg(profile_name)
        .arg("--vmm")
        .arg(vmm_bin)
        .arg("--spec-fd")
        .arg(memfd.as_raw_fd().to_string())
        .arg("--ready-fd")
        .arg(write_raw.to_string());
    for host in allow_hosts {
        cmd.arg(format!("--allow-host={host}"));
    }
    if allow_microphone {
        cmd.arg("--microphone");
    }
    let sup_log_path = sock_path.with_extension("supervisor.log");
    if let Some(parent) = sup_log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let sup_stderr = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&sup_log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(sup_stderr);

    // SAFETY: `setsid()` and `fcntl(F_SETFD)` are async-signal-safe; `setsid()` detaches the
    // daemon into its own session and `F_SETFD` exposes the readiness pipe write end across exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(write_raw, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut supervisor_child = cmd
        .spawn()
        .map_err(|e| io_err(format!("spawn supervisor `{}`", current_exe.display()), e))?;
    drop(memfd);
    drop(write_fd);

    let deadline = Instant::now() + SUPERVISOR_WAIT_TIMEOUT;
    match wait_for_ready_pipe(read_fd.as_raw_fd(), deadline) {
        Ok(ReadyPipeOutcome::Ready) => Ok(()),
        Ok(ReadyPipeOutcome::Eof) => {
            let status = supervisor_child
                .wait()
                .map_err(|e| io_err("wait for supervisor", e))?;
            if !status.success() {
                let details = fs::read_to_string(&sup_log_path)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                return Err(SupervisorError::Protocol(match details {
                    Some(msg) => format!("supervisor exited prematurely with {status}:\n{msg}"),
                    None => format!("supervisor exited prematurely with {status}"),
                }));
            }
            // Exit 0 means a concurrent `run` won the flock race; wait for its `.sock`.
            loop {
                match UnixStream::connect(sock_path) {
                    Ok(_probe) => return Ok(()),
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        ) => {}
                    Err(err) => {
                        return Err(io_err(format!("connect to `{}`", sock_path.display()), err));
                    }
                }

                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    return Err(SupervisorError::SessionStartupTimeout(
                        profile_name.to_string(),
                    ));
                };
                if remaining.is_zero() {
                    return Err(SupervisorError::SessionStartupTimeout(
                        profile_name.to_string(),
                    ));
                }
                thread::sleep(remaining.min(Duration::from_millis(2)));
            }
        }
        Ok(ReadyPipeOutcome::TimedOut) => Err(SupervisorError::SessionStartupTimeout(
            profile_name.to_string(),
        )),
        Err(e) => Err(io_err("wait for supervisor readiness pipe", e)),
    }
}

fn stage_cli_files(
    grants_dir: &Path,
    profile_name: &str,
    files: &[PathBuf],
    command: &mut Vec<String>,
) -> Result<(), SupervisorError> {
    if files.is_empty() {
        return Ok(());
    }
    if !grants_dir.is_dir() {
        return Err(SupervisorError::Protocol(format!(
            "cannot stage files into running session `{profile_name}`: file-chooser is not enabled on this profile"
        )));
    }
    for host_path in files {
        let (_staged_name, guest_path) =
            portal_bridge::stage_granted_open_file(grants_dir, host_path)?;
        command.push(guest_path.to_string_lossy().into_owned());
    }
    Ok(())
}

fn run_command(args: RunArgs) -> Result<i32, SupervisorError> {
    let passed_boot_overrides = args.desktop
        || args.flatpak.is_some()
        || args.vcpus.is_some()
        || args.memory.is_some()
        || !args.mounts.is_empty()
        || args.net.is_some()
        || !args.allow_hosts.is_empty()
        || args.wayland
        || args.gpu
        || args.gpu_backend.is_some()
        || args.clipboard.is_some()
        || args.audio
        || args.microphone
        || args.open_uri
        || args.notifications
        || args.file_chooser
        || args.user_fonts
        || args.user_themes
        || args.xwayland
        || args.camera
        || args.screen_cast;
    let (mut profile, explicit) = load_or_synthesize_profile(&args)?;

    if args.desktop {
        apply_desktop_preset(
            &mut profile,
            explicit.vcpus || args.vcpus.is_some(),
            explicit.memory_mib || args.memory.is_some(),
        );
    }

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
    profile
        .allow_hosts
        .extend(args.allow_hosts.iter().map(|h| h.to_ascii_lowercase()));
    if args.wayland {
        profile.wayland = true;
    }
    if args.gpu {
        profile.gpu = true;
    }
    if let Some(backend) = args.gpu_backend {
        profile.gpu_backend = backend.into();
    }
    if let Some(cb) = args.clipboard {
        profile.clipboard = cb.into();
    }
    if args.audio {
        profile.audio = true;
    }
    if args.microphone {
        profile.microphone = true;
    }
    if args.open_uri {
        profile.open_uri = true;
    }
    if args.notifications {
        profile.notifications = true;
    }
    if args.file_chooser {
        profile.file_chooser = true;
    }
    if args.user_fonts {
        profile.user_fonts = true;
    }
    if args.user_themes {
        profile.user_themes = true;
    }
    if args.xwayland {
        profile.xwayland = true;
    }
    if args.camera {
        profile.camera = true;
    }
    if args.screen_cast {
        profile.screen_cast = true;
    }
    if let Some(flatpak) = args.flatpak {
        profile.flatpak = Some(flatpak);
    }
    let mut files_to_stage = args.grants;
    if args.stage_files {
        files_to_stage.extend(args.cmd.iter().map(PathBuf::from));
    } else if !args.cmd.is_empty() {
        profile.command = args.cmd;
    }

    let mut resolved_flatpak = None;
    if let Some(ref app_id) = profile.flatpak {
        validate_flatpak_app_id(app_id)?;
        if matches!(profile.rootfs, RootfsMode::Custom(_)) {
            return Err(ProfileError::InvalidValue {
                field: "flatpak",
                reason: "flatpak cannot be combined with a custom rootfs".to_string(),
            }
            .into());
        }
        let resolved = flatpak::resolve_flatpak_app(app_id)?;
        if profile.command.is_empty() {
            profile.command = vec![resolved.command.clone()];
        }
        resolved_flatpak = Some(resolved);
    }

    validate_profile(&profile)?;

    for host_file in &files_to_stage {
        let meta = fs::metadata(host_file)
            .map_err(|e| io_err(format!("stat granted file `{}`", host_file.display()), e))?;
        if !meta.file_type().is_file() {
            return Err(SupervisorError::Protocol(format!(
                "granted path `{}` is not a regular file",
                host_file.display()
            )));
        }
    }

    let runtime_dir = default_runtime_dir(unsafe { libc::geteuid() });
    let sock_path = profile_socket_path(&runtime_dir, &profile.name)?;
    let grants_dir_path = profile_grants_dir(&runtime_dir, &profile.name)?;

    let exec_workdir = profile
        .workdir
        .clone()
        .unwrap_or_else(|| PathBuf::from(SANDBOX_HOME));
    let mut exec_params =
        build_exec_params(profile.command.clone(), exec_workdir, profile.env.clone());

    if UnixStream::connect(&sock_path).is_ok() {
        if passed_boot_overrides {
            eprintln!(
                "note: attaching to running session `{}`; --desktop/--flatpak/--vcpus/--memory/--mount/--net/--allow-host/--wayland/--gpu/--gpu-backend/--clipboard/--audio/--microphone/--open-uri/--notifications/--file-chooser/--user-fonts/--user-themes/--xwayland/--camera/--screen-cast apply only on initial VM boot",
                profile.name
            );
        }
        stage_cli_files(
            &grants_dir_path,
            &profile.name,
            &files_to_stage,
            &mut exec_params.command,
        )?;
        return run_exec_over_socket(&sock_path, exec_params);
    }

    if !files_to_stage.is_empty() {
        profile.file_chooser = true;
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
    let host_theme = profile.wayland.then(theme::probe_host_theme);
    let host_user_share = if profile.user_fonts || profile.user_themes {
        probe_host_user_share()
    } else {
        HostUserSharePaths::default()
    };

    let vsock_path = profile_vsock_path(&runtime_dir, &profile.name)?;
    let log_path = profile_log_path(&runtime_dir, &profile.name)?;
    let passt_socket = (profile.network == NetworkMode::Internet)
        .then(|| profile_passt_path(&runtime_dir, &profile.name))
        .transpose()?;
    let proxy_socket = (profile.network == NetworkMode::Allowlist)
        .then(|| profile_proxy_path(&runtime_dir, &profile.name))
        .transpose()?;
    let (wayland_socket, wl_proxy_bin) = if profile.wayland {
        wayland_ctx::resolve_host_wayland_socket()?;
        let wl_proxy = resolve_binary("microbox-wl-proxy", args.wl_proxy, "MICROBOX_WL_PROXY")?;
        let wl_sock = profile_wayland_path(&runtime_dir, &profile.name)?;
        (Some(wl_sock), Some(wl_proxy))
    } else {
        (None, None)
    };
    if profile.audio {
        audio_bridge::resolve_host_pulse_socket()?;
    }
    let audio_socket = profile
        .audio
        .then(|| profile_audio_path(&runtime_dir, &profile.name))
        .transpose()?;
    let portal_enabled = profile.open_uri || profile.notifications || profile.file_chooser;
    let dbus_portal_enabled = profile.wayland || portal_enabled;
    let portal_bin = dbus_portal_enabled
        .then(|| resolve_binary("microbox-portal", args.portal, "MICROBOX_PORTAL"))
        .transpose()?;
    let portal_socket = dbus_portal_enabled
        .then(|| profile_portal_path(&runtime_dir, &profile.name))
        .transpose()?;
    let grants_dir = profile
        .file_chooser
        .then(|| profile_grants_dir(&runtime_dir, &profile.name))
        .transpose()?;
    let xwm_bin = profile
        .xwayland
        .then(|| resolve_binary("microbox-xwm", args.xwm, "MICROBOX_XWM"))
        .transpose()?;
    let pw_socket = (profile.camera || profile.screen_cast)
        .then(|| profile_pw_path(&runtime_dir, &profile.name))
        .transpose()?;
    let pw_proxy_bin = (profile.camera || profile.screen_cast)
        .then(|| resolve_binary("microbox-pw-proxy", args.pw_proxy, "MICROBOX_PW_PROXY"))
        .transpose()?;

    let spec = build_launch_spec(
        &profile,
        &home_dir,
        &machine_id,
        init_bin,
        host_tz,
        &host_etc,
        true,
        Some(vsock_path),
        Some(log_path),
        passt_socket,
        proxy_socket,
        wayland_socket,
        wl_proxy_bin,
        audio_socket,
        portal_socket,
        grants_dir,
        host_theme,
        portal_bin,
        xwm_bin,
        &host_user_share,
        resolved_flatpak.as_ref(),
        pw_socket,
        pw_proxy_bin,
    )?;

    spawn_detached_supervisor(
        &profile.name,
        &vmm_bin,
        &spec,
        &sock_path,
        &profile.allow_hosts,
        profile.microphone,
    )?;
    stage_cli_files(
        &grants_dir_path,
        &profile.name,
        &files_to_stage,
        &mut exec_params.command,
    )?;
    run_exec_over_socket(&sock_path, exec_params)
}

fn exec_command(args: ExecArgs) -> Result<i32, SupervisorError> {
    validate_profile_name(&args.profile)?;
    if args.cmd.is_empty() || args.cmd[0].is_empty() {
        return Err(ProfileError::InvalidValue {
            field: "command",
            reason: "command must not be empty".to_string(),
        }
        .into());
    }
    let workdir = match args.workdir {
        Some(path) => {
            validate_normalized_abs_path(&path, "workdir")?;
            path
        }
        None => PathBuf::from(SANDBOX_HOME),
    };

    let runtime_dir = default_runtime_dir(unsafe { libc::geteuid() });
    let sock_path = profile_socket_path(&runtime_dir, &args.profile)?;
    let params = build_exec_params(args.cmd, workdir, BTreeMap::new());
    run_exec_over_socket(&sock_path, params).map_err(|err| map_not_running(&args.profile, err))
}

fn ps_command() -> Result<(), SupervisorError> {
    println!(
        "{:<16} {:<12} {:<10} {}",
        "PROFILE", "SUPERVISOR", "VMM", "PROCS"
    );

    let runtime_dir = default_runtime_dir(unsafe { libc::geteuid() });
    let entries = match fs::read_dir(&runtime_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(io_err(
                format!("read runtime directory `{}`", runtime_dir.display()),
                err,
            ));
        }
    };

    let mut sessions: Vec<SessionInfo> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_err("read runtime directory entry", e))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("sock") {
            continue;
        }
        match query_session_status(&path) {
            Ok(info) => sessions.push(info),
            Err(SupervisorError::Io { ref source, .. })
                if matches!(
                    source.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) => {}
            Err(err) => {
                eprintln!("warning: query `{}`: {err}", path.display());
            }
        }
    }

    sessions.sort_by(|a, b| a.profile.cmp(&b.profile));
    for info in sessions {
        println!(
            "{:<16} {:<12} {:<10} {}",
            info.profile,
            info.supervisor_pid,
            info.vmm_pid,
            info.active_procs.len()
        );
    }

    Ok(())
}

fn stop_command(args: StopArgs) -> Result<(), SupervisorError> {
    validate_profile_name(&args.profile)?;
    let runtime_dir = default_runtime_dir(unsafe { libc::geteuid() });
    let sock_path = profile_socket_path(&runtime_dir, &args.profile)?;
    stop_session(&sock_path, args.force).map_err(|err| map_not_running(&args.profile, err))
}

fn desktop_command(args: DesktopArgs) -> Result<(), SupervisorError> {
    let microbox_bin =
        std::env::current_exe().map_err(|e| io_err("resolve current executable", e))?;
    let opts = desktop::DesktopEntryOptions {
        profile: args.profile,
        microbox_bin,
        from: args.from,
        name: args.name,
        icon: args.icon,
    };
    let written = desktop::write_desktop_entry(&opts, args.out.as_deref())?;
    println!("{}", written.display());
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Run(args) => run_command(args),
        Commands::Exec(args) => exec_command(args),
        Commands::Ps => ps_command().map(|()| 0),
        Commands::Stop(args) => stop_command(args).map(|()| 0),
        Commands::Desktop(args) => desktop_command(args).map(|()| 0),
        Commands::Supervisor(args) => run_supervisor(
            &args.profile,
            &args.vmm,
            args.spec_fd,
            args.allow_hosts,
            args.microphone,
            args.ready_fd,
        )
        .map(|()| 0),
    };

    match result {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(err) => {
            eprintln!("microbox: {err}");
            ExitCode::FAILURE
        }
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
            "--flatpak",
            "com.spotify.Client",
            "--mount",
            "/tmp/a:/workspace:ro",
            "--workdir",
            "/workspace",
            "--vcpus",
            "4",
            "--memory",
            "4096",
            "--net",
            "allowlist",
            "--allow-host",
            "api.anthropic.com",
            "--allow-host",
            "*.github.com",
            "--wayland",
            "--gpu",
            "--gpu-backend",
            "drm",
            "--clipboard",
            "bidirectional",
            "--audio",
            "--microphone",
            "--open-uri",
            "--notifications",
            "--file-chooser",
            "--user-fonts",
            "--user-themes",
            "--xwayland",
            "--camera",
            "--screen-cast",
            "--wl-proxy",
            "/usr/libexec/microbox-wl-proxy",
            "--portal",
            "/usr/libexec/microbox-portal",
            "--xwm",
            "/usr/libexec/microbox-xwm",
            "--pw-proxy",
            "/usr/libexec/microbox-pw-proxy",
            "--",
            "/usr/bin/sh",
            "-c",
            "echo hi",
        ])
        .expect("parse CLI");

        let Commands::Run(args) = cli.command else {
            panic!("expected Commands::Run");
        };
        assert_eq!(args.profile, "devbox");
        assert_eq!(args.flatpak.as_deref(), Some("com.spotify.Client"));
        assert_eq!(args.mounts, vec!["/tmp/a:/workspace:ro"]);
        assert_eq!(args.workdir, Some(PathBuf::from("/workspace")));
        assert_eq!(args.vcpus, Some(4));
        assert_eq!(args.memory, Some(4096));
        assert!(matches!(args.net, Some(CliNetworkMode::Allowlist)));
        assert_eq!(args.allow_hosts, vec!["api.anthropic.com", "*.github.com"]);
        assert!(args.wayland);
        assert!(args.gpu);
        assert!(matches!(args.gpu_backend, Some(CliGpuBackend::Drm)));
        assert_eq!(GpuBackend::from(args.gpu_backend.unwrap()), GpuBackend::Drm);
        assert!(args.audio);
        assert!(args.microphone);
        assert!(args.open_uri);
        assert!(args.notifications);
        assert!(args.file_chooser);
        assert!(args.user_fonts);
        assert!(args.user_themes);
        assert!(args.xwayland);
        assert!(args.camera);
        assert!(args.screen_cast);
        assert!(matches!(
            args.clipboard,
            Some(CliClipboardPolicy::Bidirectional)
        ));
        assert_eq!(
            ClipboardPolicy::from(args.clipboard.unwrap()),
            ClipboardPolicy::Bidirectional
        );
        assert_eq!(
            args.wl_proxy,
            Some(PathBuf::from("/usr/libexec/microbox-wl-proxy"))
        );
        assert_eq!(
            args.portal,
            Some(PathBuf::from("/usr/libexec/microbox-portal"))
        );
        assert_eq!(
            args.xwm,
            Some(PathBuf::from("/usr/libexec/microbox-xwm"))
        );
        assert_eq!(
            args.pw_proxy,
            Some(PathBuf::from("/usr/libexec/microbox-pw-proxy"))
        );
        assert_eq!(args.cmd, vec!["/usr/bin/sh", "-c", "echo hi"]);
        assert!(!args.desktop);

        let desktop_cli =
            Cli::try_parse_from(["microbox", "run", "gui", "--desktop", "--", "firefox"])
                .expect("parse run --desktop");
        let Commands::Run(desktop_args) = desktop_cli.command else {
            panic!("expected Commands::Run");
        };
        assert!(desktop_args.desktop);
        assert_eq!(desktop_args.profile, "gui");
        assert_eq!(desktop_args.cmd, vec!["firefox"]);
        assert!(desktop_args.grants.is_empty());
        assert!(!desktop_args.stage_files);

        let grant_cli = Cli::try_parse_from([
            "microbox",
            "run",
            "gui",
            "--grant",
            "/tmp/one.txt",
            "--grant",
            "/tmp/two.txt",
            "--stage-files",
            "--",
            "/tmp/three.txt",
        ])
        .expect("parse run --grant --stage-files");
        let Commands::Run(grant_args) = grant_cli.command else {
            panic!("expected Commands::Run");
        };
        assert_eq!(
            grant_args.grants,
            vec![PathBuf::from("/tmp/one.txt"), PathBuf::from("/tmp/two.txt")]
        );
        assert!(grant_args.stage_files);
        assert_eq!(grant_args.cmd, vec!["/tmp/three.txt"]);
    }

    #[test]
    fn stage_cli_files_stages_and_checks_grants_dir() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-stage-cli-{}-{nanos}",
            std::process::id()
        ));
        let host_dir = root.join("host");
        let grants_dir = root.join("grants");
        fs::create_dir_all(&host_dir).unwrap();
        let missing_grants = root.join("missing-grants");

        let file_a = host_dir.join("a.txt");
        fs::write(&file_a, b"alpha").unwrap();

        let mut cmd = vec!["cat".to_string()];
        // Empty files slice is a no-op even if grants_dir does not exist.
        stage_cli_files(&missing_grants, "gui", &[], &mut cmd).expect("empty files is ok");
        assert_eq!(cmd, vec!["cat"]);

        // Non-empty files with missing grants_dir fails cleanly.
        let err = stage_cli_files(&missing_grants, "gui", &[file_a.clone()], &mut cmd)
            .expect_err("missing grants_dir must error");
        assert!(
            err.to_string()
                .contains("file-chooser is not enabled on this profile")
        );

        fs::create_dir_all(&grants_dir).unwrap();
        stage_cli_files(&grants_dir, "gui", &[file_a], &mut cmd).expect("stage file");
        assert_eq!(cmd.len(), 2);
        assert_eq!(cmd[0], "cat");
        assert!(cmd[1].starts_with("/run/microbox-grants/"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_parses_exec_ps_and_stop_subcommands() {
        let exec_cli = Cli::try_parse_from([
            "microbox",
            "exec",
            "devbox",
            "--workdir",
            "/workspace",
            "--",
            "/usr/bin/id",
            "-u",
        ])
        .expect("parse exec");
        let Commands::Exec(exec_args) = exec_cli.command else {
            panic!("expected Commands::Exec");
        };
        assert_eq!(exec_args.profile, "devbox");
        assert_eq!(exec_args.workdir, Some(PathBuf::from("/workspace")));
        assert_eq!(exec_args.cmd, vec!["/usr/bin/id", "-u"]);

        let ps_cli = Cli::try_parse_from(["microbox", "ps"]).expect("parse ps");
        assert!(matches!(ps_cli.command, Commands::Ps));

        let stop_cli = Cli::try_parse_from(["microbox", "stop", "devbox"]).expect("parse stop");
        let Commands::Stop(stop_args) = stop_cli.command else {
            panic!("expected Commands::Stop");
        };
        assert_eq!(stop_args.profile, "devbox");
        assert!(!stop_args.force);

        let force_stop_cli = Cli::try_parse_from(["microbox", "stop", "devbox", "--force"])
            .expect("parse stop --force");
        let Commands::Stop(force_stop_args) = force_stop_cli.command else {
            panic!("expected Commands::Stop");
        };
        assert_eq!(force_stop_args.profile, "devbox");
        assert!(force_stop_args.force);

        let sup_cli = Cli::try_parse_from([
            "microbox",
            "__supervisor",
            "--profile",
            "devbox",
            "--vmm",
            "/usr/bin/microbox-vmm",
            "--spec-fd",
            "5",
            "--allow-host=api.anthropic.com",
            "--allow-host=*.github.com",
        ])
        .expect("parse __supervisor");
        let Commands::Supervisor(sup_args) = sup_cli.command else {
            panic!("expected Commands::Supervisor");
        };
        assert_eq!(sup_args.profile, "devbox");
        assert_eq!(sup_args.vmm, PathBuf::from("/usr/bin/microbox-vmm"));
        assert_eq!(sup_args.spec_fd, 5);
        assert_eq!(
            sup_args.allow_hosts,
            vec!["api.anthropic.com", "*.github.com"]
        );
        assert!(!sup_args.microphone);

        let sup_mic_cli = Cli::try_parse_from([
            "microbox",
            "__supervisor",
            "--profile",
            "devbox",
            "--vmm",
            "/usr/bin/microbox-vmm",
            "--spec-fd",
            "5",
            "--microphone",
        ])
        .expect("parse __supervisor --microphone");
        let Commands::Supervisor(sup_mic_args) = sup_mic_cli.command else {
            panic!("expected Commands::Supervisor");
        };
        assert!(sup_mic_args.microphone);
    }

    #[test]
    fn cli_parses_desktop_subcommand() {
        let minimal = Cli::try_parse_from(["microbox", "desktop", "browser"])
            .expect("parse minimal desktop");
        let Commands::Desktop(min_args) = minimal.command else {
            panic!("expected Commands::Desktop");
        };
        assert_eq!(min_args.profile, "browser");
        assert_eq!(min_args.from, None);
        assert_eq!(min_args.name, None);
        assert_eq!(min_args.icon, None);
        assert_eq!(min_args.out, None);

        let full = Cli::try_parse_from([
            "microbox",
            "desktop",
            "browser",
            "--from",
            "firefox.desktop",
            "--name",
            "Sandboxed Firefox",
            "--icon",
            "firefox",
            "--out",
            "/tmp/microbox-browser.desktop",
        ])
        .expect("parse full desktop");
        let Commands::Desktop(full_args) = full.command else {
            panic!("expected Commands::Desktop");
        };
        assert_eq!(full_args.profile, "browser");
        assert_eq!(full_args.from, Some(PathBuf::from("firefox.desktop")));
        assert_eq!(full_args.name.as_deref(), Some("Sandboxed Firefox"));
        assert_eq!(full_args.icon.as_deref(), Some("firefox"));
        assert_eq!(
            full_args.out,
            Some(PathBuf::from("/tmp/microbox-browser.desktop"))
        );
    }

    #[test]
    fn ready_pipe_detects_signal_eof_and_timeout() {
        use std::io::Write;

        let (read_fd, write_fd) = create_ready_pipe().expect("create ready pipe");
        let mut write_file = fs::File::from(write_fd);
        write_file.write_all(b"1\n").expect("write ready byte");
        drop(write_file);
        let outcome = wait_for_ready_pipe(
            read_fd.as_raw_fd(),
            Instant::now() + Duration::from_secs(1),
        )
        .expect("wait ready");
        assert_eq!(outcome, ReadyPipeOutcome::Ready);

        let (read_fd, write_fd) = create_ready_pipe().expect("create ready pipe");
        drop(write_fd);
        let outcome = wait_for_ready_pipe(
            read_fd.as_raw_fd(),
            Instant::now() + Duration::from_secs(1),
        )
        .expect("wait eof");
        assert_eq!(outcome, ReadyPipeOutcome::Eof);

        let (read_fd, _write_fd) = create_ready_pipe().expect("create ready pipe");
        let outcome = wait_for_ready_pipe(
            read_fd.as_raw_fd(),
            Instant::now() + Duration::from_millis(10),
        )
        .expect("wait timeout");
        assert_eq!(outcome, ReadyPipeOutcome::TimedOut);
    }
}
