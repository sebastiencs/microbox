mod amdgpu_virtio;
mod audio_bridge;
mod desktop;
mod doctor;
mod flatpak;
mod net_pasta;
mod net_proxy;
mod portal_bridge;
mod pw_bridge;
mod pw_portal;
mod ring_accept;
mod session_client;
mod session_daemon;
mod setup;
mod supervisor;
mod theme;
mod tray_bridge;
mod venus_icd;
mod wayland_ctx;
mod wayland_dnd_proxy;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use microbox_core::{
    ClipboardPolicy, ExplicitProfileFields, GpuBackend, MountAccess, MountSpec, NetworkMode,
    Profile, ProfileError, RootfsMode, SANDBOX_HOME, SessionInfo, VmmLaunchSpec,
    apply_desktop_preset, default_home_dir, default_profile_path, default_runtime_dir,
    default_state_dir, parse_mount_arg, parse_profile_kdl_with_explicit, profile_audio_path,
    profile_grants_dir, profile_log_path, profile_passt_path, profile_portal_path,
    profile_proxy_path, profile_pw_path, profile_socket_path, profile_vsock_path,
    profile_wayland_path, validate_flatpak_app_id, validate_normalized_abs_path, validate_profile,
    validate_profile_name,
};

use crate::session_client::{
    build_exec_params, build_exec_params_with_options, query_session_status, run_exec_over_socket,
    run_exec_over_socket_with_options, stop_session,
};
use crate::session_daemon::run_supervisor;
use crate::supervisor::{
    HostUserSharePaths, SupervisorError, build_launch_spec, create_spec_memfd, ensure_machine_id,
    ensure_secrets_key, io_err, probe_host_etc, probe_host_timezone_link, probe_host_user_share,
};

const SUPERVISOR_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const GUEST_APPIMAGE_MOUNT_DIR: &str = "/opt/microbox-appimage";

#[derive(Debug, Parser)]
#[command(
    name = "microbox",
    version,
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
    /// Show or follow the VM or supervisor log for a profile.
    Logs(LogsArgs),
    /// Generate an XDG .desktop launcher for a profile.
    Desktop(DesktopArgs),
    /// Check host prerequisites and helper binaries.
    Doctor,
    /// Set up optional GPU acceleration bundles (Venus ICD, AMD DRM native context).
    Setup(SetupArgs),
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

    /// Override the auto-derived profile name when launching a direct .AppImage path.
    #[arg(long = "profile", value_name = "NAME")]
    profile_override: Option<String>,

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

    /// Allow egress to LAN/Tailscale private IP ranges (RFC1918, CGNAT, ULA) in `--net internet` mode.
    #[arg(long = "allow-lan")]
    allow_lan: bool,

    /// Set an environment variable inside the guest (`KEY=VAL`, repeatable).
    #[arg(long = "env", short = 'e', value_name = "KEY=VAL")]
    env_vars: Vec<String>,

    /// Enable the full desktop stack (Wayland, GPU, audio, portals, user fonts/themes) with host CPU/RAM defaults.
    #[arg(long)]
    desktop: bool,

    /// Disable the default desktop preset for ad-hoc runs and boot a minimal headless CLI sandbox.
    #[arg(long, alias = "headless", conflicts_with = "desktop")]
    cli: bool,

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

    /// Disable sandboxed Wayland display forwarding (overrides --desktop and profile settings).
    #[arg(long = "no-wayland", conflicts_with = "wayland")]
    no_wayland: bool,

    /// Disable GPU acceleration (overrides --desktop and profile settings).
    #[arg(long = "no-gpu", conflicts_with = "gpu")]
    no_gpu: bool,

    /// Disable audio forwarding (overrides --desktop and profile settings).
    #[arg(long = "no-audio", conflicts_with = "audio")]
    no_audio: bool,

    /// Disable microphone capture (overrides profile settings).
    #[arg(long = "no-microphone", conflicts_with = "microphone")]
    no_microphone: bool,

    /// Disable host URL opening via xdg-open (overrides --desktop and profile settings).
    #[arg(long = "no-open-uri", conflicts_with = "open_uri")]
    no_open_uri: bool,

    /// Disable desktop notification forwarding (overrides --desktop and profile settings).
    #[arg(long = "no-notifications", conflicts_with = "notifications")]
    no_notifications: bool,

    /// Disable host file chooser grants (overrides --desktop and profile settings).
    #[arg(long = "no-file-chooser", conflicts_with = "file_chooser")]
    no_file_chooser: bool,

    /// Disable mounting host user fonts (overrides --desktop and profile settings).
    #[arg(long = "no-user-fonts", conflicts_with = "user_fonts")]
    no_user_fonts: bool,

    /// Disable mounting host user themes/icons (overrides --desktop and profile settings).
    #[arg(long = "no-user-themes", conflicts_with = "user_themes")]
    no_user_themes: bool,

    /// Disable rootless Xwayland inside the guest (overrides --desktop and profile settings).
    #[arg(long = "no-xwayland", conflicts_with = "xwayland")]
    no_xwayland: bool,

    /// Disable camera portal access (overrides profile settings).
    #[arg(long = "no-camera", conflicts_with = "camera")]
    no_camera: bool,

    /// Disable screen-cast portal access (overrides profile settings).
    #[arg(long = "no-screen-cast", conflicts_with = "screen_cast")]
    no_screen_cast: bool,

    /// Block egress to LAN/Tailscale private IP ranges (overrides profile settings).
    #[arg(long = "no-allow-lan", conflicts_with = "allow_lan")]
    no_allow_lan: bool,

    /// Stage a host file into /run/microbox-grants and append its guest path to the command (repeatable).
    #[arg(long = "grant", value_name = "HOST_FILE")]
    grants: Vec<PathBuf>,

    /// Treat trailing arguments (after --) as host files to stage into /run/microbox-grants.
    #[arg(long = "stage-files")]
    stage_files: bool,

    /// Detach once the guest process starts, keeping the VM alive until it exits.
    #[arg(short = 'd', long, conflicts_with = "interactive")]
    detach: bool,

    /// Force interactive TTY/stdin forwarding even for desktop (Wayland) launches.
    #[arg(short = 'i', long, conflicts_with = "detach")]
    interactive: bool,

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

    /// Set an environment variable inside the guest (`KEY=VAL`, repeatable).
    #[arg(long = "env", short = 'e', value_name = "KEY=VAL")]
    env_vars: Vec<String>,

    /// Command and arguments to run inside the guest (after --).
    #[arg(last = true, required = true, value_name = "CMD")]
    cmd: Vec<String>,
}

#[derive(Debug, Args)]
struct LogsArgs {
    /// Profile name.
    profile: String,
    /// Show the host supervisor log instead of the guest VM log.
    #[arg(long)]
    supervisor: bool,
    /// Follow appended log output until interrupted.
    #[arg(short = 'f', long)]
    follow: bool,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SetupTarget {
    Gpu,
    VenusIcd,
    AmdgpuVirtio,
}

#[derive(Debug, Args)]
struct SetupArgs {
    /// Component to set up (default: gpu auto-detect).
    #[arg(value_enum, default_value_t = SetupTarget::Gpu)]
    target: SetupTarget,

    /// Show what would be installed without modifying disk.
    #[arg(long)]
    dry_run: bool,

    /// Reinstall even if the component is already healthy.
    #[arg(long)]
    force: bool,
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

    #[arg(long)]
    virglrenderer_lib_dir: Option<PathBuf>,
}

fn parse_env_arg(raw: &str) -> Result<(String, String), SupervisorError> {
    let Some((key, val)) = raw.split_once('=') else {
        return Err(ProfileError::InvalidValue {
            field: "env",
            reason: format!("expected KEY=VAL, got `{raw}`"),
        }
        .into());
    };
    if key.is_empty()
        || key
            .chars()
            .any(|c| c == '\0' || c.is_whitespace() || c.is_control())
    {
        return Err(ProfileError::InvalidValue {
            field: "env",
            reason: format!("invalid environment variable name `{key}`"),
        }
        .into());
    }
    if val.contains('\0') {
        return Err(ProfileError::InvalidValue {
            field: "env",
            reason: format!("environment variable `{key}` value must not contain NUL"),
        }
        .into());
    }
    Ok((key.to_string(), val.to_string()))
}

fn resolve_binary_in(
    name: &str,
    cli_override: Option<PathBuf>,
    env_var_name: &str,
    env_override: Option<OsString>,
    exe_dir: Option<&Path>,
    path_env: Option<&OsStr>,
    libexec_dir: &Path,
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

    if let Some(val) = env_override.filter(|v| !v.is_empty()) {
        let path = PathBuf::from(val);
        if path.is_file() {
            return Ok(path);
        }
        return Err(SupervisorError::BinaryNotFound(format!(
            "{name} from {env_var_name} at `{}`",
            path.display()
        )));
    }

    if let Some(dir) = exe_dir {
        let sibling = dir.join(name);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }

    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    let libexec_candidate = libexec_dir.join(name);
    if libexec_candidate.is_file() {
        return Ok(libexec_candidate);
    }

    Err(SupervisorError::BinaryNotFound(format!(
        "{name} (checked sibling of microbox, $PATH, and {}; pass --{} or set {env_var_name})",
        libexec_dir.display(),
        name.trim_start_matches("microbox-")
    )))
}

fn resolve_binary(
    name: &str,
    cli_override: Option<PathBuf>,
    env_var: &str,
) -> Result<PathBuf, SupervisorError> {
    let exe = std::env::current_exe().ok();
    let exe_dir = exe.as_deref().and_then(|p| p.parent());
    let env_override = std::env::var_os(env_var);
    let path_env = std::env::var_os("PATH");
    resolve_binary_in(
        name,
        cli_override,
        env_var,
        env_override,
        exe_dir,
        path_env.as_deref(),
        Path::new("/usr/libexec/microbox"),
    )
}

fn is_appimage_trailing_metadata_token(tok: &str) -> bool {
    if matches!(
        tok,
        "x86"
            | "x64"
            | "amd64"
            | "aarch64"
            | "arm64"
            | "armhf"
            | "armv7l"
            | "i386"
            | "i686"
            | "linux"
            | "gnu"
            | "musl"
            | "glibc"
            | "appimage"
            | "portable"
            | "bin"
            | "release"
            | "stable"
            | "beta"
            | "alpha"
            | "rc"
            | "pre"
            | "nightly"
            | "dev"
            | "next"
            | "conda"
    ) {
        return true;
    }

    for prefix in ["beta", "alpha", "rc", "pre", "dev", "build", "rev", "py"] {
        if let Some(rest) = tok.strip_prefix(prefix) {
            let rest = rest.strip_prefix('.').unwrap_or(rest);
            if !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && rest.bytes().any(|b| b.is_ascii_digit())
            {
                return true;
            }
        }
    }

    let v = tok
        .strip_prefix('v')
        .or_else(|| tok.strip_prefix('r'))
        .unwrap_or(tok);
    if !v.is_empty()
        && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && v.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }

    let bytes = v.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 || i >= bytes.len() || bytes[i] != b'.' {
        return false;
    }
    i += 1;
    let after_dot = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i > after_dot
        && bytes[i..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.')
}

fn derive_appimage_profile_name(stem: &str) -> String {
    let normalized: String = stem
        .chars()
        .map(|c| {
            let lower = c.to_ascii_lowercase();
            if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '.' {
                lower
            } else {
                '-'
            }
        })
        .collect();

    let mut tokens: Vec<&str> = normalized
        .split('-')
        .map(|p| p.trim_matches('.'))
        .filter(|p| !p.is_empty())
        .collect();

    while let Some(&last) = tokens.last() {
        if tokens.len() > 1 && is_appimage_trailing_metadata_token(last) {
            tokens.pop();
            continue;
        }
        if let Some((head, tail)) = last.rsplit_once('.') {
            let head = head.trim_end_matches('.');
            if !head.is_empty() && is_appimage_trailing_metadata_token(tail) {
                let idx = tokens.len() - 1;
                tokens[idx] = head;
                continue;
            }
        }
        break;
    }

    let mut profile_name = tokens
        .join("-")
        .trim_matches(|c| c == '.' || c == '-')
        .to_string();

    if profile_name.len() > 64 {
        profile_name.truncate(64);
        profile_name = profile_name.trim_matches(|c| c == '.' || c == '-').to_string();
    }
    if profile_name.is_empty() || profile_name == "." || profile_name == ".." {
        profile_name = "appimage".to_string();
    }
    profile_name
}

fn resolve_appimage_file(path: &Path) -> Result<(PathBuf, String), SupervisorError> {
    let canonical_path = fs::canonicalize(path)
        .map_err(|e| io_err(format!("resolve AppImage `{}`", path.display()), e))?;
    let meta = fs::metadata(&canonical_path)
        .map_err(|e| io_err(format!("stat AppImage `{}`", canonical_path.display()), e))?;
    if !meta.file_type().is_file() {
        return Err(SupervisorError::Protocol(format!(
            "AppImage path `{}` is not a regular file",
            canonical_path.display()
        )));
    }

    let filename = canonical_path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && !s.contains('\0') && !s.contains('/'))
        .map(str::to_string)
        .ok_or_else(|| {
            SupervisorError::Protocol(format!(
                "invalid AppImage filename in `{}`",
                canonical_path.display()
            ))
        })?;

    Ok((canonical_path, filename))
}

fn detect_appimage_arg(raw: &str) -> Result<Option<(String, PathBuf, String)>, SupervisorError> {
    if !raw.to_ascii_lowercase().ends_with(".appimage") {
        return Ok(None);
    }

    let (canonical_path, filename) = resolve_appimage_file(Path::new(raw))?;

    let stem = if filename.len() >= ".appimage".len()
        && filename.as_bytes()[filename.len() - ".appimage".len()..]
            .eq_ignore_ascii_case(b".appimage")
    {
        &filename[..filename.len() - ".appimage".len()]
    } else {
        filename.as_str()
    };

    let profile_name = derive_appimage_profile_name(stem);
    validate_profile_name(&profile_name)?;

    Ok(Some((profile_name, canonical_path, filename)))
}

fn resolve_run_appimage_launch(
    args: &mut RunArgs,
) -> Result<Option<(PathBuf, String)>, SupervisorError> {
    if let Some((derived_profile, host_path, filename)) = detect_appimage_arg(&args.profile)? {
        if let Some(ref custom) = args.profile_override {
            validate_profile_name(custom)?;
            args.profile = custom.clone();
        } else {
            args.profile = derived_profile;
            eprintln!(
                "microbox: using profile '{}' (override with --profile <name>)",
                args.profile
            );
        }
        Ok(Some((host_path, filename)))
    } else if args.profile_override.is_some() {
        Err(SupervisorError::Protocol(
            "--profile can only be used when launching a direct .AppImage path".to_string(),
        ))
    } else {
        Ok(None)
    }
}

fn stage_single_appimage(
    state_dir: &Path,
    host_appimage: &Path,
    filename: &str,
) -> Result<PathBuf, SupervisorError> {
    let stage_dir = state_dir.join("appimage");
    fs::create_dir_all(&stage_dir)
        .map_err(|e| io_err(format!("create AppImage stage dir `{}`", stage_dir.display()), e))?;
    fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        io_err(
            format!("chmod AppImage stage dir `{}`", stage_dir.display()),
            e,
        )
    })?;

    for entry in fs::read_dir(&stage_dir)
        .map_err(|e| io_err(format!("read AppImage stage dir `{}`", stage_dir.display()), e))?
    {
        let entry = entry.map_err(|e| {
            io_err(
                format!("read AppImage stage entry in `{}`", stage_dir.display()),
                e,
            )
        })?;
        let entry_path = entry.path();
        let ft = entry.file_type().map_err(|e| {
            io_err(
                format!("stat AppImage stage entry `{}`", entry_path.display()),
                e,
            )
        })?;
        if ft.is_dir() {
            fs::remove_dir_all(&entry_path).map_err(|e| {
                io_err(
                    format!("remove stale AppImage stage dir `{}`", entry_path.display()),
                    e,
                )
            })?;
        } else {
            fs::remove_file(&entry_path).map_err(|e| {
                io_err(
                    format!("remove stale AppImage stage file `{}`", entry_path.display()),
                    e,
                )
            })?;
        }
    }

    let dest = stage_dir.join(filename);
    let host_meta = fs::metadata(host_appimage)
        .map_err(|e| io_err(format!("stat AppImage `{}`", host_appimage.display()), e))?;
    let mode = host_meta.permissions().mode();
    let linked = (mode & 0o500 == 0o500) && fs::hard_link(host_appimage, &dest).is_ok();
    if !linked {
        fs::copy(host_appimage, &dest).map_err(|e| {
            io_err(
                format!(
                    "copy AppImage `{}` to `{}`",
                    host_appimage.display(),
                    dest.display()
                ),
                e,
            )
        })?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))
            .map_err(|e| io_err(format!("chmod staged AppImage `{}`", dest.display()), e))?;
    }

    Ok(stage_dir)
}

fn load_or_synthesize_profile(
    args: &RunArgs,
) -> Result<(Profile, ExplicitProfileFields, bool), SupervisorError> {
    validate_profile_name(&args.profile)?;
    let profile_path = default_profile_path(&args.profile)?;

    match fs::read_to_string(&profile_path) {
        Ok(contents) => {
            let (profile, explicit) = parse_profile_kdl_with_explicit(&args.profile, &contents)?;
            Ok((profile, explicit, true))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok((
            Profile::with_defaults(&args.profile),
            ExplicitProfileFields::default(),
            false,
        )),
        Err(err) => Err(SupervisorError::Io {
            context: format!("read profile `{}`", profile_path.display()),
            source: err,
        }),
    }
}

fn resolve_run_profile_defaults(
    profile: &mut Profile,
    explicit: ExplicitProfileFields,
    from_kdl: bool,
    args: &RunArgs,
    auto_detected_flatpak: bool,
    appimage_filename: Option<&str>,
) -> Result<Vec<PathBuf>, SupervisorError> {
    if !from_kdl
        && args.flatpak.is_none()
        && profile.flatpak.is_none()
        && auto_detected_flatpak
    {
        profile.flatpak = Some(profile.name.clone());
    }

    if args.desktop || (!from_kdl && !args.cli) {
        apply_desktop_preset(
            profile,
            explicit.vcpus || args.vcpus.is_some(),
            explicit.memory_mib || args.memory.is_some(),
        );
    }

    for raw_mount in &args.mounts {
        profile.mounts.push(parse_mount_arg(raw_mount)?);
    }
    for raw_env in &args.env_vars {
        let (k, v) = parse_env_arg(raw_env)?;
        profile.env.insert(k, v);
    }
    if let Some(ref workdir) = args.workdir {
        profile.workdir = Some(workdir.clone());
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
    if args.allow_lan {
        profile.allow_lan = true;
    }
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
    apply_negation_flags(profile, args);
    if let Some(ref flatpak) = args.flatpak {
        profile.flatpak = Some(flatpak.clone());
    }
    if appimage_filename.is_some() && profile.flatpak.is_some() {
        return Err(SupervisorError::Protocol(
            "direct .AppImage launch cannot be combined with Flatpak".to_string(),
        ));
    }

    let guest_appimage_exe =
        appimage_filename.map(|filename| format!("{GUEST_APPIMAGE_MOUNT_DIR}/{filename}"));

    let mut files_to_stage = args.grants.clone();
    if args.stage_files {
        files_to_stage.extend(args.cmd.iter().map(PathBuf::from));
        if let Some(exe) = guest_appimage_exe
            && (!from_kdl || profile.command.is_empty())
        {
            profile.command = vec![exe];
        }
    } else if let Some(exe) = guest_appimage_exe {
        if !args.cmd.is_empty() {
            profile.command = std::iter::once(exe)
                .chain(args.cmd.iter().cloned())
                .collect();
        } else if !from_kdl || profile.command.is_empty() {
            profile.command = vec![exe];
        }
    } else if !args.cmd.is_empty() {
        profile.command = args.cmd.clone();
    }

    Ok(files_to_stage)
}

fn finalize_run_profile_command(profile: &mut Profile, from_kdl: bool) {
    if profile.command.is_empty() && !from_kdl {
        profile.command = vec![profile.name.clone()];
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
    virglrenderer_lib_dir: Option<&Path>,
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
    if let Some(dir) = virglrenderer_lib_dir {
        cmd.arg("--virglrenderer-lib-dir").arg(dir);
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

fn apply_negation_flags(profile: &mut Profile, args: &RunArgs) {
    if args.no_wayland {
        profile.wayland = false;
        if !args.xwayland {
            profile.xwayland = false;
        }
        if !args.camera {
            profile.camera = false;
        }
        if !args.screen_cast {
            profile.screen_cast = false;
        }
    }
    if args.no_gpu {
        profile.gpu = false;
    }
    if args.no_audio {
        profile.audio = false;
        if !args.microphone {
            profile.microphone = false;
        }
    }
    if args.no_microphone {
        profile.microphone = false;
    }
    if args.no_open_uri {
        profile.open_uri = false;
    }
    if args.no_notifications {
        profile.notifications = false;
    }
    if args.no_file_chooser {
        profile.file_chooser = false;
    }
    if args.no_user_fonts {
        profile.user_fonts = false;
    }
    if args.no_user_themes {
        profile.user_themes = false;
    }
    if args.no_xwayland {
        profile.xwayland = false;
    }
    if args.no_camera {
        profile.camera = false;
    }
    if args.no_screen_cast {
        profile.screen_cast = false;
    }
    if args.no_allow_lan {
        profile.allow_lan = false;
    }
}

fn run_command(mut args: RunArgs) -> Result<i32, SupervisorError> {
    let passed_boot_overrides = args.desktop
        || args.cli
        || args.flatpak.is_some()
        || args.vcpus.is_some()
        || args.memory.is_some()
        || !args.mounts.is_empty()
        || args.net.is_some()
        || !args.allow_hosts.is_empty()
        || args.allow_lan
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
        || args.screen_cast
        || args.no_wayland
        || args.no_gpu
        || args.no_audio
        || args.no_microphone
        || args.no_open_uri
        || args.no_notifications
        || args.no_file_chooser
        || args.no_user_fonts
        || args.no_user_themes
        || args.no_xwayland
        || args.no_camera
        || args.no_screen_cast
        || args.no_allow_lan;
    let mut appimage_launch = resolve_run_appimage_launch(&mut args)?;

    let (mut profile, explicit, from_kdl) = load_or_synthesize_profile(&args)?;
    if appimage_launch.is_none()
        && let Some(ref kdl_appimage) = profile.appimage
    {
        appimage_launch = Some(resolve_appimage_file(kdl_appimage)?);
    }
    let auto_detected_flatpak = !from_kdl
        && args.flatpak.is_none()
        && profile.flatpak.is_none()
        && appimage_launch.is_none()
        && flatpak::is_installed_flatpak(&profile.name);
    let files_to_stage = resolve_run_profile_defaults(
        &mut profile,
        explicit,
        from_kdl,
        &args,
        auto_detected_flatpak,
        appimage_launch.as_ref().map(|(_, f)| f.as_str()),
    )?;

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
    finalize_run_profile_command(&mut profile, from_kdl);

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
    let desktop_non_interactive = profile.wayland && !args.interactive;
    let mut exec_params = build_exec_params_with_options(
        profile.command.clone(),
        exec_workdir,
        profile.env.clone(),
        desktop_non_interactive,
        args.detach,
    );
    let send_stdin = !args.detach && !desktop_non_interactive;

    if UnixStream::connect(&sock_path).is_ok() {
        if let Some((_, ref filename)) = appimage_launch {
            let staged = default_state_dir(&profile.name)?
                .join("appimage")
                .join(filename);
            if !staged.is_file() {
                return Err(SupervisorError::Protocol(format!(
                    "profile `{}` is already running without staged AppImage `{filename}`; stop it first with `microbox stop {}`",
                    profile.name, profile.name
                )));
            }
        }
        if passed_boot_overrides {
            eprintln!(
                "note: attaching to running session `{}`; --desktop/--cli/--flatpak/--vcpus/--memory/--mount/--net/--allow-host/--wayland/--gpu/--gpu-backend/--clipboard/--audio/--microphone/--open-uri/--notifications/--file-chooser/--user-fonts/--user-themes/--xwayland/--camera/--screen-cast/--no-* apply only on initial VM boot",
                profile.name
            );
        }
        stage_cli_files(
            &grants_dir_path,
            &profile.name,
            &files_to_stage,
            &mut exec_params.command,
        )?;
        return run_exec_over_socket_with_options(&sock_path, exec_params, send_stdin);
    }

    let gpu_backend_explicit = explicit.gpu_backend || args.gpu_backend.is_some();
    let gpu_res = amdgpu_virtio::resolve_for_boot(&mut profile, gpu_backend_explicit);
    if let Some(ref warn) = gpu_res.warning {
        eprintln!("{warn}");
    }
    let venus_res = venus_icd::resolve_for_boot(&profile);
    if let Some(ref warn) = venus_res.warning {
        eprintln!("{warn}");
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
    if let Some((host_path, filename)) = appimage_launch {
        let stage_dir = stage_single_appimage(&state_dir, &host_path, &filename)?;
        if !profile
            .mounts
            .iter()
            .any(|m| m.guest == Path::new(GUEST_APPIMAGE_MOUNT_DIR))
        {
            profile.mounts.push(MountSpec {
                host: stage_dir,
                guest: PathBuf::from(GUEST_APPIMAGE_MOUNT_DIR),
                access: MountAccess::Ro,
            });
        }
    }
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
        wayland_ctx::resolve_host_wayland_socket().map_err(|err| {
            if !from_kdl && !args.wayland && !args.desktop {
                match err {
                    SupervisorError::Protocol(msg) => SupervisorError::Protocol(format!(
                        "{msg} (hint: pass --cli for a headless terminal sandbox, or --no-wayland)"
                    )),
                    other => SupervisorError::Protocol(format!(
                        "{other} (hint: pass --cli for a headless terminal sandbox, or --no-wayland)"
                    )),
                }
            } else {
                err
            }
        })?;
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

    let mut spec = build_launch_spec(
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
    if dbus_portal_enabled {
        spec.secrets_key_path = Some(ensure_secrets_key(&state_dir)?);
    }
    if let Some(ref bundle) = gpu_res.bundle {
        amdgpu_virtio::apply_guest_bundle(&mut spec, &mut exec_params.env, bundle);
    }
    if let Some(ref bundle) = venus_res.bundle {
        venus_icd::apply_guest_bundle(&mut spec, bundle);
    }

    spawn_detached_supervisor(
        &profile.name,
        &vmm_bin,
        &spec,
        &sock_path,
        &profile.allow_hosts,
        profile.microphone,
        gpu_res
            .bundle
            .as_ref()
            .map(|b| b.virglrenderer_lib_dir.as_path()),
    )?;
    stage_cli_files(
        &grants_dir_path,
        &profile.name,
        &files_to_stage,
        &mut exec_params.command,
    )?;
    run_exec_over_socket_with_options(&sock_path, exec_params, send_stdin)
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

    let mut env = BTreeMap::new();
    for raw_env in &args.env_vars {
        let (k, v) = parse_env_arg(raw_env)?;
        env.insert(k, v);
    }

    let runtime_dir = default_runtime_dir(unsafe { libc::geteuid() });
    let sock_path = profile_socket_path(&runtime_dir, &args.profile)?;
    let params = build_exec_params(args.cmd, workdir, env);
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

fn maybe_reopen_or_rewind_log(
    log_path: &Path,
    file: &mut fs::File,
    ino: &mut u64,
    pos: &mut u64,
) -> Result<bool, SupervisorError> {
    if let Ok(meta) = fs::metadata(log_path)
        && meta.ino() != *ino
    {
        if let Ok(reopened) = fs::File::open(log_path) {
            let reopened_ino = reopened
                .metadata()
                .map(|m| m.ino())
                .unwrap_or_else(|_| meta.ino());
            *file = reopened;
            *ino = reopened_ino;
            *pos = 0;
            return Ok(true);
        }
    } else if file
        .metadata()
        .map_err(|e| io_err(format!("stat log `{}`", log_path.display()), e))?
        .len()
        < *pos
    {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| io_err(format!("seek log `{}`", log_path.display()), e))?;
        *pos = 0;
        return Ok(true);
    }
    Ok(false)
}

fn run_logs(args: LogsArgs) -> Result<(), SupervisorError> {
    validate_profile_name(&args.profile)?;
    let runtime_dir = default_runtime_dir(unsafe { libc::geteuid() });
    let log_path = if args.supervisor {
        profile_socket_path(&runtime_dir, &args.profile)?.with_extension("supervisor.log")
    } else {
        profile_log_path(&runtime_dir, &args.profile)?
    };
    let mut file = fs::File::open(&log_path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            io_err(
                format!(
                    "log file `{}` not found (has profile `{}` been started?)",
                    log_path.display(),
                    args.profile
                ),
                e,
            )
        } else {
            io_err(format!("open log file `{}`", log_path.display()), e)
        }
    })?;

    let mut pos: u64 = 0;
    let mut ino: u64 = file
        .metadata()
        .map_err(|e| io_err(format!("stat log `{}`", log_path.display()), e))?
        .ino();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut buf = [0u8; 8192];
    loop {
        match file.read(&mut buf) {
            Ok(0) => {
                if let Err(err) = out.flush() {
                    if err.kind() == io::ErrorKind::BrokenPipe {
                        return Ok(());
                    }
                    return Err(io_err("flush stdout", err));
                }
                if !args.follow {
                    return Ok(());
                }
                if maybe_reopen_or_rewind_log(&log_path, &mut file, &mut ino, &mut pos)? {
                    continue;
                }
                thread::sleep(Duration::from_millis(100));
            }
            Ok(n) => {
                pos += n as u64;
                if let Err(err) = out.write_all(&buf[..n]) {
                    if err.kind() == io::ErrorKind::BrokenPipe {
                        return Ok(());
                    }
                    return Err(io_err("write log output to stdout", err));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(io_err(
                    format!("read log file `{}`", log_path.display()),
                    err,
                ));
            }
        }
    }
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
        Commands::Logs(args) => run_logs(args).map(|()| 0),
        Commands::Desktop(args) => desktop_command(args).map(|()| 0),
        Commands::Doctor => Ok(doctor::run_doctor()),
        Commands::Setup(args) => setup::run_setup(args.target, args.dry_run, args.force),
        Commands::Supervisor(args) => run_supervisor(
            &args.profile,
            &args.vmm,
            args.spec_fd,
            args.allow_hosts,
            args.microphone,
            args.ready_fd,
            args.virglrenderer_lib_dir,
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
    fn cli_version_flags_display_package_version() {
        for flag in ["--version", "-V"] {
            let err = Cli::try_parse_from(["microbox", flag]).unwrap_err();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
            assert!(err.to_string().contains(env!("CARGO_PKG_VERSION")));
        }
    }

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

        let lan_cli = Cli::try_parse_from([
            "microbox",
            "run",
            "lanbox",
            "--allow-lan",
            "--",
            "/usr/bin/sh",
        ])
        .expect("parse run --allow-lan");
        let Commands::Run(lan_args) = lan_cli.command else {
            panic!("expected Commands::Run");
        };
        assert!(lan_args.allow_lan);
        assert!(!lan_args.no_allow_lan);

        let no_lan_cli = Cli::try_parse_from([
            "microbox",
            "run",
            "lanbox",
            "--no-allow-lan",
            "--",
            "/usr/bin/sh",
        ])
        .expect("parse run --no-allow-lan");
        let Commands::Run(no_lan_args) = no_lan_cli.command else {
            panic!("expected Commands::Run");
        };
        assert!(no_lan_args.no_allow_lan);
        let mut no_lan_profile = Profile::with_defaults("lanbox");
        no_lan_profile.allow_lan = true;
        apply_negation_flags(&mut no_lan_profile, &no_lan_args);
        assert!(!no_lan_profile.allow_lan);

        assert!(
            Cli::try_parse_from([
                "microbox",
                "run",
                "lanbox",
                "--allow-lan",
                "--no-allow-lan",
                "--",
                "/usr/bin/sh",
            ])
            .is_err()
        );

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

        let doctor_cli = Cli::try_parse_from(["microbox", "doctor"]).expect("parse doctor");
        assert!(matches!(doctor_cli.command, Commands::Doctor));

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
        assert_eq!(sup_args.virglrenderer_lib_dir, None);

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
            "--virglrenderer-lib-dir",
            "/opt/amdgpu-virtio/virglrenderer",
        ])
        .expect("parse __supervisor --microphone --virglrenderer-lib-dir");
        let Commands::Supervisor(sup_mic_args) = sup_mic_cli.command else {
            panic!("expected Commands::Supervisor");
        };
        assert!(sup_mic_args.microphone);
        assert_eq!(
            sup_mic_args.virglrenderer_lib_dir,
            Some(PathBuf::from("/opt/amdgpu-virtio/virglrenderer"))
        );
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
    fn cli_parses_setup_command_defaults_and_flags() {
        let setup_default_cli = Cli::try_parse_from(["microbox", "setup"]).expect("parse setup");
        let Commands::Setup(setup_default_args) = setup_default_cli.command else {
            panic!("expected Commands::Setup");
        };
        assert_eq!(setup_default_args.target, SetupTarget::Gpu);
        assert!(!setup_default_args.dry_run);
        assert!(!setup_default_args.force);

        let setup_venus_cli =
            Cli::try_parse_from(["microbox", "setup", "venus-icd", "--dry-run"])
                .expect("parse setup venus-icd --dry-run");
        let Commands::Setup(setup_venus_args) = setup_venus_cli.command else {
            panic!("expected Commands::Setup");
        };
        assert_eq!(setup_venus_args.target, SetupTarget::VenusIcd);
        assert!(setup_venus_args.dry_run);
        assert!(!setup_venus_args.force);

        let setup_amd_cli =
            Cli::try_parse_from(["microbox", "setup", "amdgpu-virtio", "--force"])
                .expect("parse setup amdgpu-virtio --force");
        let Commands::Setup(setup_amd_args) = setup_amd_cli.command else {
            panic!("expected Commands::Setup");
        };
        assert_eq!(setup_amd_args.target, SetupTarget::AmdgpuVirtio);
        assert!(!setup_amd_args.dry_run);
        assert!(setup_amd_args.force);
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

    #[test]
    fn parse_env_arg_validates_key_value() {
        assert_eq!(
            parse_env_arg("FOO=bar").expect("valid FOO=bar"),
            ("FOO".to_string(), "bar".to_string())
        );
        assert_eq!(
            parse_env_arg("FOO=a=b").expect("valid FOO=a=b"),
            ("FOO".to_string(), "a=b".to_string())
        );
        assert_eq!(
            parse_env_arg("FOO=").expect("valid empty value"),
            ("FOO".to_string(), String::new())
        );

        assert!(parse_env_arg("FOO").is_err(), "missing '=' must fail");
        assert!(parse_env_arg("=bar").is_err(), "empty key must fail");
        assert!(parse_env_arg("FOO\0=bar").is_err(), "NUL in key must fail");
        assert!(parse_env_arg("FOO=bar\0baz").is_err(), "NUL in val must fail");
        assert!(
            parse_env_arg("FOO BAR=baz").is_err(),
            "whitespace in key must fail"
        );
        assert!(
            parse_env_arg("FOO\n=baz").is_err(),
            "control char in key must fail"
        );
    }

    #[test]
    fn cli_parses_no_flags_env_and_logs() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        let run_cli = Cli::try_parse_from([
            "microbox",
            "run",
            "gui",
            "--desktop",
            "--no-xwayland",
            "--no-gpu",
            "-e",
            "FOO=bar",
            "--env",
            "BAZ=qux=1",
            "--",
            "firefox",
        ])
        .expect("parse run with --no-* and -e");
        let Commands::Run(run_args) = run_cli.command else {
            panic!("expected Commands::Run");
        };
        assert!(run_args.desktop);
        assert!(run_args.no_xwayland);
        assert!(run_args.no_gpu);
        assert!(!run_args.no_wayland);
        assert_eq!(run_args.env_vars, vec!["FOO=bar", "BAZ=qux=1"]);

        let mut profile = Profile::with_defaults("gui");
        apply_desktop_preset(&mut profile, false, false);
        profile.command = vec!["firefox".to_string()];
        apply_negation_flags(&mut profile, &run_args);
        assert!(!profile.xwayland);
        assert!(!profile.gpu);
        assert!(profile.wayland);
        validate_profile(&profile).expect("desktop with --no-xwayland --no-gpu validates");

        let no_wl_cli = Cli::try_parse_from([
            "microbox",
            "run",
            "gui",
            "--desktop",
            "--no-wayland",
            "--",
            "sh",
        ])
        .expect("parse run --desktop --no-wayland");
        let Commands::Run(no_wl_args) = no_wl_cli.command else {
            panic!("expected Commands::Run");
        };
        let mut no_wl_profile = Profile::with_defaults("gui");
        apply_desktop_preset(&mut no_wl_profile, false, false);
        no_wl_profile.command = vec!["sh".to_string()];
        no_wl_profile.camera = true;
        no_wl_profile.screen_cast = true;
        apply_negation_flags(&mut no_wl_profile, &no_wl_args);
        assert!(!no_wl_profile.wayland);
        assert!(!no_wl_profile.xwayland);
        assert!(!no_wl_profile.camera);
        assert!(!no_wl_profile.screen_cast);
        validate_profile(&no_wl_profile).expect("--desktop --no-wayland validates cleanly");

        let exec_cli =
            Cli::try_parse_from(["microbox", "exec", "devbox", "-e", "A=1", "--", "env"])
                .expect("parse exec -e");
        let Commands::Exec(exec_args) = exec_cli.command else {
            panic!("expected Commands::Exec");
        };
        assert_eq!(exec_args.profile, "devbox");
        assert_eq!(exec_args.env_vars, vec!["A=1"]);
        assert_eq!(exec_args.cmd, vec!["env"]);

        let logs_cli =
            Cli::try_parse_from(["microbox", "logs", "demo", "--supervisor", "--follow"])
                .expect("parse logs");
        let Commands::Logs(logs_args) = logs_cli.command else {
            panic!("expected Commands::Logs");
        };
        assert_eq!(logs_args.profile, "demo");
        assert!(logs_args.supervisor);
        assert!(logs_args.follow);

        let logs_short_cli =
            Cli::try_parse_from(["microbox", "logs", "demo", "-f"]).expect("parse logs -f");
        let Commands::Logs(logs_short_args) = logs_short_cli.command else {
            panic!("expected Commands::Logs");
        };
        assert_eq!(logs_short_args.profile, "demo");
        assert!(!logs_short_args.supervisor);
        assert!(logs_short_args.follow);

        assert!(
            Cli::try_parse_from(["microbox", "run", "gui", "--gpu", "--no-gpu", "--", "sh"])
                .is_err(),
            "--gpu and --no-gpu must conflict"
        );
        assert!(
            Cli::try_parse_from([
                "microbox",
                "run",
                "gui",
                "--wayland",
                "--no-wayland",
                "--",
                "sh",
            ])
            .is_err(),
            "--wayland and --no-wayland must conflict"
        );
    }

    #[test]
    fn resolve_binary_falls_back_to_path_dirs() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-resolve-bin-{}-{nanos}",
            std::process::id()
        ));
        let sibling_dir = root.join("sibling");
        let path_dir_1 = root.join("path1");
        let path_dir_2 = root.join("path2");
        let libexec_dir = root.join("libexec");
        fs::create_dir_all(&sibling_dir).unwrap();
        fs::create_dir_all(&path_dir_1).unwrap();
        fs::create_dir_all(&path_dir_2).unwrap();
        fs::create_dir_all(&libexec_dir).unwrap();

        let path_bin = path_dir_2.join("microbox-vmm");
        fs::write(&path_bin, b"#!/bin/sh\n").unwrap();
        let libexec_bin = libexec_dir.join("microbox-vmm");
        fs::write(&libexec_bin, b"#!/bin/sh\n").unwrap();

        let joined_path = std::env::join_paths([&path_dir_1, &path_dir_2]).unwrap();
        let found = resolve_binary_in(
            "microbox-vmm",
            None,
            "MICROBOX_VMM",
            None,
            Some(&sibling_dir),
            Some(&joined_path),
            &libexec_dir,
        )
        .expect("should fall back to $PATH");
        assert_eq!(found, path_bin);

        // When $PATH does not contain the binary, fall back to libexec_dir.
        let found_libexec = resolve_binary_in(
            "microbox-vmm",
            None,
            "MICROBOX_VMM",
            None,
            Some(&sibling_dir),
            Some(path_dir_1.as_os_str()),
            &libexec_dir,
        )
        .expect("should fall back to libexec_dir");
        assert_eq!(found_libexec, libexec_bin);

        // When missing everywhere, error message mentions $PATH and libexec dir.
        let err = resolve_binary_in(
            "microbox-init",
            None,
            "MICROBOX_INIT",
            None,
            Some(&sibling_dir),
            Some(path_dir_1.as_os_str()),
            &libexec_dir,
        )
        .expect_err("missing binary should error");
        let msg = err.to_string();
        assert!(msg.contains("$PATH"), "unexpected error message: {msg}");
        assert!(
            msg.contains(&libexec_dir.display().to_string()),
            "unexpected error message: {msg}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_parses_cli_detach_and_interactive_flags() {
        use clap::CommandFactory;
        Cli::command().debug_assert();

        let firefox_cli = Cli::try_parse_from(["microbox", "run", "firefox"])
            .expect("parse bare microbox run firefox");
        let Commands::Run(firefox_args) = firefox_cli.command else {
            panic!("expected Commands::Run");
        };
        assert_eq!(firefox_args.profile, "firefox");
        assert!(firefox_args.cmd.is_empty());
        assert!(!firefox_args.cli);
        assert!(!firefox_args.detach);
        assert!(!firefox_args.interactive);

        let spotify_cli = Cli::try_parse_from(["microbox", "run", "com.spotify.Client"])
            .expect("parse bare microbox run com.spotify.Client");
        let Commands::Run(spotify_args) = spotify_cli.command else {
            panic!("expected Commands::Run");
        };
        assert_eq!(spotify_args.profile, "com.spotify.Client");
        assert!(spotify_args.cmd.is_empty());

        let cli_flag = Cli::try_parse_from(["microbox", "run", "dev", "--cli", "--", "bash"])
            .expect("parse --cli");
        let Commands::Run(cli_args) = cli_flag.command else {
            panic!("expected Commands::Run");
        };
        assert!(cli_args.cli);
        assert_eq!(cli_args.cmd, vec!["bash"]);

        let headless_alias =
            Cli::try_parse_from(["microbox", "run", "dev", "--headless", "--", "bash"])
                .expect("parse --headless alias");
        let Commands::Run(headless_args) = headless_alias.command else {
            panic!("expected Commands::Run");
        };
        assert!(headless_args.cli);

        for flag in ["-d", "--detach"] {
            let parsed = Cli::try_parse_from(["microbox", "run", flag, "com.spotify.Client"])
                .expect("parse detach flag");
            let Commands::Run(run_args) = parsed.command else {
                panic!("expected Commands::Run");
            };
            assert!(run_args.detach);
            assert!(!run_args.interactive);
        }

        for flag in ["-i", "--interactive"] {
            let parsed = Cli::try_parse_from(["microbox", "run", flag, "firefox"])
                .expect("parse interactive flag");
            let Commands::Run(run_args) = parsed.command else {
                panic!("expected Commands::Run");
            };
            assert!(run_args.interactive);
            assert!(!run_args.detach);
        }

        assert!(
            Cli::try_parse_from(["microbox", "run", "dev", "--desktop", "--cli", "--", "bash"])
                .is_err(),
            "--desktop and --cli must conflict"
        );
        assert!(
            Cli::try_parse_from(["microbox", "run", "dev", "--desktop", "--headless", "--", "bash"])
                .is_err(),
            "--desktop and --headless must conflict"
        );
        assert!(
            Cli::try_parse_from(["microbox", "run", "-d", "-i", "firefox"]).is_err(),
            "-d and -i must conflict"
        );
        assert!(
            Cli::try_parse_from(["microbox", "run", "--detach", "--interactive", "firefox"])
                .is_err(),
            "--detach and --interactive must conflict"
        );

        let appimage_override =
            Cli::try_parse_from(["microbox", "run", "--profile", "work", "./MyApp.AppImage"])
                .expect("parse --profile override for AppImage");
        let Commands::Run(appimage_override_args) = appimage_override.command else {
            panic!("expected Commands::Run");
        };
        assert_eq!(appimage_override_args.profile, "./MyApp.AppImage");
        assert_eq!(
            appimage_override_args.profile_override.as_deref(),
            Some("work")
        );
    }

    #[test]
    fn resolve_run_profile_defaults_handles_adhoc_desktop_cli_flatpak_and_kdl() {
        // 1. Ad-hoc `microbox run firefox`: gets desktop preset + command = ["firefox"].
        let Cli {
            command: Commands::Run(firefox_args),
        } = Cli::try_parse_from(["microbox", "run", "firefox"]).unwrap()
        else {
            panic!("expected Run");
        };
        let mut firefox_profile = Profile::with_defaults(&firefox_args.profile);
        let staged = resolve_run_profile_defaults(
            &mut firefox_profile,
            ExplicitProfileFields::default(),
            false,
            &firefox_args,
            false,
            None,
        )
        .expect("resolve ad-hoc firefox");
        assert!(staged.is_empty());
        finalize_run_profile_command(&mut firefox_profile, false);
        assert!(firefox_profile.wayland);
        assert!(firefox_profile.gpu);
        assert!(firefox_profile.audio);
        assert!(firefox_profile.xwayland);
        assert_eq!(firefox_profile.command, vec!["firefox"]);
        assert_eq!(firefox_profile.flatpak, None);
        validate_profile(&firefox_profile).expect("ad-hoc firefox validates");

        // 1b. Ad-hoc `microbox run firefox --stage-files -- ./doc.pdf`: still gets command = ["firefox"].
        let Cli {
            command: Commands::Run(firefox_stage_args),
        } = Cli::try_parse_from(["microbox", "run", "firefox", "--stage-files", "--", "./doc.pdf"])
            .unwrap()
        else {
            panic!("expected Run");
        };
        let mut firefox_stage_profile = Profile::with_defaults(&firefox_stage_args.profile);
        let staged_docs = resolve_run_profile_defaults(
            &mut firefox_stage_profile,
            ExplicitProfileFields::default(),
            false,
            &firefox_stage_args,
            false,
            None,
        )
        .expect("resolve ad-hoc firefox --stage-files");
        assert_eq!(staged_docs, vec![PathBuf::from("./doc.pdf")]);
        finalize_run_profile_command(&mut firefox_stage_profile, false);
        assert_eq!(firefox_stage_profile.command, vec!["firefox"]);
        validate_profile(&firefox_stage_profile).expect("ad-hoc firefox --stage-files validates");

        // 2. Ad-hoc `microbox run dev --cli -- bash`: stays headless with command = ["bash"].
        let Cli {
            command: Commands::Run(cli_args),
        } = Cli::try_parse_from(["microbox", "run", "dev", "--cli", "--", "bash"]).unwrap()
        else {
            panic!("expected Run");
        };
        let mut cli_profile = Profile::with_defaults(&cli_args.profile);
        resolve_run_profile_defaults(
            &mut cli_profile,
            ExplicitProfileFields::default(),
            false,
            &cli_args,
            false,
            None,
        )
        .expect("resolve ad-hoc --cli");
        finalize_run_profile_command(&mut cli_profile, false);
        assert!(!cli_profile.wayland);
        assert!(!cli_profile.gpu);
        assert!(!cli_profile.audio);
        assert_eq!(cli_profile.command, vec!["bash"]);
        validate_profile(&cli_profile).expect("ad-hoc --cli validates");

        // 3. Ad-hoc Flatpak auto-detection sets profile.flatpak + desktop preset.
        let Cli {
            command: Commands::Run(fp_args),
        } = Cli::try_parse_from(["microbox", "run", "com.spotify.Client"]).unwrap()
        else {
            panic!("expected Run");
        };
        let mut fp_profile = Profile::with_defaults(&fp_args.profile);
        resolve_run_profile_defaults(
            &mut fp_profile,
            ExplicitProfileFields::default(),
            false,
            &fp_args,
            true,
            None,
        )
        .expect("resolve ad-hoc flatpak");
        assert!(fp_profile.wayland);
        assert_eq!(fp_profile.flatpak.as_deref(), Some("com.spotify.Client"));
        // Simulates Flatpak metadata command population before finalize_run_profile_command.
        fp_profile.command = vec!["spotify".to_string()];
        finalize_run_profile_command(&mut fp_profile, false);
        assert_eq!(fp_profile.command, vec!["spotify"]);

        // 4. Existing KDL profile is not mutated to desktop by default.
        let Cli {
            command: Commands::Run(kdl_args),
        } = Cli::try_parse_from(["microbox", "run", "mykdl"]).unwrap()
        else {
            panic!("expected Run");
        };
        let mut kdl_profile = Profile::with_defaults("mykdl");
        kdl_profile.command = vec!["sh".to_string()];
        resolve_run_profile_defaults(
            &mut kdl_profile,
            ExplicitProfileFields::default(),
            true,
            &kdl_args,
            true,
            None,
        )
        .expect("resolve existing KDL profile");
        finalize_run_profile_command(&mut kdl_profile, true);
        assert!(!kdl_profile.wayland);
        assert!(!kdl_profile.gpu);
        assert_eq!(kdl_profile.flatpak, None);
        assert_eq!(kdl_profile.command, vec!["sh"]);

        // 5. Existing KDL profile with no command is not filled by ad-hoc fallback.
        let mut empty_kdl_profile = Profile::with_defaults("mykdl");
        resolve_run_profile_defaults(
            &mut empty_kdl_profile,
            ExplicitProfileFields::default(),
            true,
            &kdl_args,
            false,
            None,
        )
        .expect("resolve empty KDL profile");
        finalize_run_profile_command(&mut empty_kdl_profile, true);
        assert!(empty_kdl_profile.command.is_empty());
        assert!(validate_profile(&empty_kdl_profile).is_err());

        // 6. Direct AppImage launch sets /opt/microbox-appimage/<file> + trailing args and rejects Flatpak.
        let Cli {
            command: Commands::Run(appimage_args),
        } = Cli::try_parse_from(["microbox", "run", "myapp", "--", "--no-sandbox"]).unwrap()
        else {
            panic!("expected Run");
        };
        let mut appimage_profile = Profile::with_defaults(&appimage_args.profile);
        resolve_run_profile_defaults(
            &mut appimage_profile,
            ExplicitProfileFields::default(),
            false,
            &appimage_args,
            false,
            Some("MyApp.AppImage"),
        )
        .expect("resolve direct AppImage");
        assert!(appimage_profile.wayland);
        assert_eq!(
            appimage_profile.command,
            vec!["/opt/microbox-appimage/MyApp.AppImage", "--no-sandbox"]
        );

        let Cli {
            command: Commands::Run(appimage_fp_args),
        } = Cli::try_parse_from(["microbox", "run", "myapp", "--flatpak", "com.example.App"])
            .unwrap()
        else {
            panic!("expected Run");
        };
        let mut appimage_fp_profile = Profile::with_defaults(&appimage_fp_args.profile);
        assert!(
            resolve_run_profile_defaults(
                &mut appimage_fp_profile,
                ExplicitProfileFields::default(),
                false,
                &appimage_fp_args,
                false,
                Some("MyApp.AppImage"),
            )
            .is_err()
        );

        // 7. KDL profile with `appimage` defaults `command` to `/opt/microbox-appimage/<file>`
        //    when omitted, and preserves explicit KDL `command` when `args.cmd` is empty.
        let Cli {
            command: Commands::Run(kdl_app_args),
        } = Cli::try_parse_from(["microbox", "run", "obsidian"]).unwrap()
        else {
            panic!("expected Run");
        };
        let mut kdl_app_profile = Profile::with_defaults("obsidian");
        kdl_app_profile.appimage = Some(PathBuf::from("/opt/apps/Obsidian.AppImage"));
        resolve_run_profile_defaults(
            &mut kdl_app_profile,
            ExplicitProfileFields::default(),
            true,
            &kdl_app_args,
            false,
            Some("Obsidian.AppImage"),
        )
        .expect("resolve KDL appimage without command");
        assert_eq!(
            kdl_app_profile.command,
            vec!["/opt/microbox-appimage/Obsidian.AppImage"]
        );

        let mut kdl_app_explicit_cmd = Profile::with_defaults("obsidian");
        kdl_app_explicit_cmd.appimage = Some(PathBuf::from("/opt/apps/Obsidian.AppImage"));
        kdl_app_explicit_cmd.command = vec![
            "/opt/microbox-appimage/Obsidian.AppImage".to_string(),
            "--no-sandbox".to_string(),
        ];
        resolve_run_profile_defaults(
            &mut kdl_app_explicit_cmd,
            ExplicitProfileFields::default(),
            true,
            &kdl_app_args,
            false,
            Some("Obsidian.AppImage"),
        )
        .expect("resolve KDL appimage preserving explicit command");
        assert_eq!(
            kdl_app_explicit_cmd.command,
            vec!["/opt/microbox-appimage/Obsidian.AppImage", "--no-sandbox"]
        );

        let Cli {
            command: Commands::Run(kdl_app_stage_args),
        } = Cli::try_parse_from(["microbox", "run", "obsidian", "--stage-files", "--", "./note.md"])
            .unwrap()
        else {
            panic!("expected Run");
        };
        let mut kdl_app_stage_profile = Profile::with_defaults("obsidian");
        kdl_app_stage_profile.appimage = Some(PathBuf::from("/opt/apps/Obsidian.AppImage"));
        kdl_app_stage_profile.command = vec![
            "/opt/microbox-appimage/Obsidian.AppImage".to_string(),
            "--enable-features=UseOzonePlatform".to_string(),
        ];
        let staged_kdl = resolve_run_profile_defaults(
            &mut kdl_app_stage_profile,
            ExplicitProfileFields::default(),
            true,
            &kdl_app_stage_args,
            false,
            Some("Obsidian.AppImage"),
        )
        .expect("resolve KDL appimage with --stage-files preserving explicit command");
        assert_eq!(staged_kdl, vec![PathBuf::from("./note.md")]);
        assert_eq!(
            kdl_app_stage_profile.command,
            vec![
                "/opt/microbox-appimage/Obsidian.AppImage",
                "--enable-features=UseOzonePlatform",
            ]
        );
    }

    #[test]
    fn detect_appimage_arg_derives_profile_and_rejects_missing() {
        assert_eq!(
            detect_appimage_arg("firefox").expect("non-appimage name"),
            None
        );
        assert_eq!(
            detect_appimage_arg("com.spotify.Client").expect("flatpak id"),
            None
        );

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-detect-appimage-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();

        let appimage_path = root.join("My Cool App-1.2.AppImage");
        fs::write(&appimage_path, b"appimage-bytes").unwrap();

        let detected = detect_appimage_arg(appimage_path.to_str().unwrap())
            .expect("detect existing AppImage")
            .expect("expected Some for .AppImage");
        assert_eq!(detected.0, "my-cool-app");
        assert_eq!(detected.1, fs::canonicalize(&appimage_path).unwrap());
        assert_eq!(detected.2, "My Cool App-1.2.AppImage");

        let missing_path = root.join("Missing.AppImage");
        assert!(
            detect_appimage_arg(missing_path.to_str().unwrap()).is_err(),
            "missing AppImage must error"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn derive_appimage_profile_name_strips_versions_and_arch_and_keeps_base_name() {
        assert_eq!(derive_appimage_profile_name("Obsidian-1.7.7"), "obsidian");
        assert_eq!(derive_appimage_profile_name("Obsidian-1.8.0"), "obsidian");
        assert_eq!(
            derive_appimage_profile_name("Obsidian-1.7.7-x86_64"),
            "obsidian"
        );
        assert_eq!(
            derive_appimage_profile_name("Cursor-0.45.2-x86_64"),
            "cursor"
        );
        assert_eq!(
            derive_appimage_profile_name("vscodium_1.85.1-1702421295_amd64"),
            "vscodium"
        );
        assert_eq!(
            derive_appimage_profile_name("Godot_v4.3-stable_linux.x86_64"),
            "godot"
        );
        assert_eq!(
            derive_appimage_profile_name("App-1.0.0-beta.2-linux-x86_64"),
            "app"
        );
        assert_eq!(derive_appimage_profile_name("App-1.0.0rc1"), "app");
        assert_eq!(derive_appimage_profile_name("App-2.0.0beta2"), "app");
        assert_eq!(derive_appimage_profile_name("App-1.2.3a1"), "app");
        assert_eq!(derive_appimage_profile_name("App-1.2.3-rc1"), "app");
        assert_eq!(
            derive_appimage_profile_name("FreeCAD_1.0.0-conda-Linux-x86_64-py311"),
            "freecad"
        );
        assert_eq!(
            derive_appimage_profile_name("1Password-8.10.2-x86_64"),
            "1password"
        );
        assert_eq!(derive_appimage_profile_name("app.amd64"), "app");
        assert_eq!(derive_appimage_profile_name("app..amd64"), "app");
        assert_eq!(derive_appimage_profile_name("app.linux.x86_64"), "app");
        assert_eq!(derive_appimage_profile_name("7zip"), "7zip");
        assert_eq!(derive_appimage_profile_name("2048"), "2048");
        assert_eq!(derive_appimage_profile_name("Blender3D"), "blender3d");
        assert_eq!(derive_appimage_profile_name("..."), "appimage");
        assert_eq!(derive_appimage_profile_name("🚀"), "appimage");
        assert_eq!(derive_appimage_profile_name("Café-2.0"), "caf");

        let long_stem = format!("{}-1.0.0-x86_64", "a".repeat(80));
        let truncated = derive_appimage_profile_name(&long_stem);
        assert!(truncated.len() <= 64);
        assert!(!truncated.ends_with('.'));
        assert!(!truncated.ends_with('-'));
        validate_profile_name(&truncated).expect("truncated profile name validates");

        let dotted_long_stem = format!("{}.{}", "a".repeat(63), "b".repeat(10));
        let dotted_truncated = derive_appimage_profile_name(&dotted_long_stem);
        assert!(dotted_truncated.len() <= 64);
        assert!(!dotted_truncated.ends_with('.'));
        assert!(!dotted_truncated.ends_with('-'));
        validate_profile_name(&dotted_truncated).expect("dotted truncated profile name validates");
    }

    #[test]
    fn resolve_run_appimage_launch_handles_override_and_rejects_non_appimage() {
        let Cli {
            command: Commands::Run(mut non_appimage_args),
        } = Cli::try_parse_from(["microbox", "run", "--profile", "work", "firefox"]).unwrap()
        else {
            panic!("expected Run");
        };
        let err = resolve_run_appimage_launch(&mut non_appimage_args)
            .expect_err("--profile on non-AppImage must error");
        assert!(
            err.to_string()
                .contains("--profile can only be used when launching a direct .AppImage path")
        );

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-resolve-appimage-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let appimage_path = root.join("Obsidian-1.8.0-x86_64.AppImage");
        fs::write(&appimage_path, b"appimage-bytes").unwrap();

        let Cli {
            command: Commands::Run(mut auto_args),
        } = Cli::try_parse_from(["microbox", "run", appimage_path.to_str().unwrap()]).unwrap()
        else {
            panic!("expected Run");
        };
        let launched = resolve_run_appimage_launch(&mut auto_args)
            .expect("resolve auto-derived AppImage")
            .expect("expected Some");
        assert_eq!(auto_args.profile, "obsidian");
        assert_eq!(launched.1, "Obsidian-1.8.0-x86_64.AppImage");

        let Cli {
            command: Commands::Run(mut override_args),
        } = Cli::try_parse_from([
            "microbox",
            "run",
            "--profile",
            "work",
            appimage_path.to_str().unwrap(),
        ])
        .unwrap()
        else {
            panic!("expected Run");
        };
        let launched_override = resolve_run_appimage_launch(&mut override_args)
            .expect("resolve overridden AppImage")
            .expect("expected Some");
        assert_eq!(override_args.profile, "work");
        assert_eq!(launched_override.1, "Obsidian-1.8.0-x86_64.AppImage");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stage_single_appimage_isolates_file_and_sets_exec_bit() {

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-stage-appimage-{}-{nanos}",
            std::process::id()
        ));
        let host_dir = root.join("host");
        let state_dir = root.join("state");
        fs::create_dir_all(&host_dir).unwrap();

        // Pre-populate stage_dir with stale file and directory.
        let stage_dir_pre = state_dir.join("appimage");
        fs::create_dir_all(stage_dir_pre.join("stale-dir")).unwrap();
        fs::write(stage_dir_pre.join("stale-dir/nested.txt"), b"old").unwrap();
        fs::write(stage_dir_pre.join("old.AppImage"), b"old").unwrap();

        // 1. Executable host AppImage is hardlinked (same inode) and stale entries removed.
        let exec_app = host_dir.join("ExecApp.AppImage");
        fs::write(&exec_app, b"exec-appimage").unwrap();
        fs::set_permissions(&exec_app, fs::Permissions::from_mode(0o755)).unwrap();

        let stage_dir = stage_single_appimage(&state_dir, &exec_app, "ExecApp.AppImage")
            .expect("stage executable AppImage");
        assert_eq!(stage_dir, stage_dir_pre);
        assert!(!stage_dir.join("stale-dir").exists());
        assert!(!stage_dir.join("old.AppImage").exists());

        let staged_exec = stage_dir.join("ExecApp.AppImage");
        assert!(staged_exec.is_file());
        assert_eq!(
            fs::metadata(&staged_exec).unwrap().ino(),
            fs::metadata(&exec_app).unwrap().ino()
        );

        // 2. Non-executable (0o644) host AppImage is copied with 0o755 without mutating host mode.
        let non_exec_app = host_dir.join("NonExecApp.AppImage");
        fs::write(&non_exec_app, b"non-exec-appimage").unwrap();
        fs::set_permissions(&non_exec_app, fs::Permissions::from_mode(0o644)).unwrap();

        let stage_dir_2 = stage_single_appimage(&state_dir, &non_exec_app, "NonExecApp.AppImage")
            .expect("stage non-executable AppImage");
        assert!(!stage_dir_2.join("ExecApp.AppImage").exists());

        let staged_non_exec = stage_dir_2.join("NonExecApp.AppImage");
        assert_eq!(
            fs::metadata(&staged_non_exec).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&non_exec_app).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(fs::read(&staged_non_exec).unwrap(), b"non-exec-appimage");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn maybe_reopen_or_rewind_log_handles_truncation_and_replacement() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-log-follow-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let log_path = root.join("vm.log");

        fs::write(&log_path, b"first-boot-output\n").unwrap();
        let mut file = fs::File::open(&log_path).unwrap();
        let mut ino = file.metadata().unwrap().ino();
        let mut buf = String::new();
        let n = file.read_to_string(&mut buf).unwrap();
        let mut pos = n as u64;
        assert_eq!(buf, "first-boot-output\n");

        // No change yet -> returns Ok(false).
        assert!(!maybe_reopen_or_rewind_log(&log_path, &mut file, &mut ino, &mut pos).unwrap());

        // 1. Truncate in place and write shorter content -> rewinds to offset 0.
        fs::write(&log_path, b"reboot\n").unwrap();
        assert!(maybe_reopen_or_rewind_log(&log_path, &mut file, &mut ino, &mut pos).unwrap());
        assert_eq!(pos, 0);
        buf.clear();
        let n = file.read_to_string(&mut buf).unwrap();
        pos += n as u64;
        assert_eq!(buf, "reboot\n");

        // 2. Replace log file with a new inode -> reopens new file from offset 0.
        let rotated_path = root.join("vm.log.new");
        fs::write(&rotated_path, b"replaced-log-file-content\n").unwrap();
        let expected_ino = fs::metadata(&rotated_path).unwrap().ino();
        assert_ne!(expected_ino, ino);
        fs::rename(&rotated_path, &log_path).unwrap();

        assert!(maybe_reopen_or_rewind_log(&log_path, &mut file, &mut ino, &mut pos).unwrap());
        assert_eq!(ino, expected_ino);
        assert_eq!(pos, 0);
        buf.clear();
        file.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "replaced-log-file-content\n");

        let _ = fs::remove_dir_all(&root);
    }
}
