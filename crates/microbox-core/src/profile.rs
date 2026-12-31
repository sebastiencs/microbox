use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::spec::SANDBOX_HOME;

const MIN_VCPUS: u8 = 1;
const MAX_VCPUS: u8 = u8::MAX;
const DEFAULT_VCPUS: u8 = 2;

const MIN_MEMORY_MIB: u32 = 128;
const MAX_MEMORY_MIB: u32 = u32::MAX;
const DEFAULT_MEMORY_MIB: u32 = 2048;

const RESERVED_MOUNT_PREFIXES: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/sys", "/dev", "/tmp", "/run",
    "/newroot", "/oldroot",
];

#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    #[error("KDL parse error: {0}")]
    KdlParse(String),
    #[error("unknown profile directive `{0}`")]
    UnknownDirective(String),
    #[error("duplicate profile directive `{0}`")]
    DuplicateDirective(String),
    #[error("invalid value for `{field}`: {reason}")]
    InvalidValue { field: &'static str, reason: String },
    #[error("invalid mount specification `{raw}`: {reason}")]
    InvalidMount { raw: String, reason: String },
    #[error("duplicate guest mount target `{0}`")]
    DuplicateMountTarget(PathBuf),
    #[error("reserved guest mount target `{0}`")]
    ReservedMountTarget(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MountAccess {
    Ro,
    Rw,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountSpec {
    pub host: PathBuf,
    pub guest: PathBuf,
    pub access: MountAccess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RootfsMode {
    HostFiltered,
    Custom(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkMode {
    None,
    Internet,
    Allowlist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GpuBackend {
    #[default]
    Venus,
    Drm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClipboardPolicy {
    #[default]
    FocusedPaste,
    Bidirectional,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub command: Vec<String>,
    pub workdir: Option<PathBuf>,
    pub vcpus: u8,          // default: 2, bounds: 1..=255
    pub memory_mib: u32,    // default: 2048, bounds: 128..=u32::MAX
    pub rootfs: RootfsMode, // default: HostFiltered
    pub flatpak: Option<String>,
    pub appimage: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub mounts: Vec<MountSpec>,
    pub env: BTreeMap<String, String>,
    pub network: NetworkMode, // default: Internet
    pub allow_hosts: Vec<String>,
    pub allow_lan: bool,            // default: false
    pub wayland: bool,              // default: false
    pub gpu: bool,                  // default: false
    pub gpu_backend: GpuBackend,    // default: Venus
    pub clipboard: ClipboardPolicy, // default: FocusedPaste
    pub audio: bool,                // default: false
    pub microphone: bool,           // default: false
    pub open_uri: bool,             // default: false
    pub notifications: bool,        // default: false
    pub file_chooser: bool,         // default: false
    pub user_fonts: bool,           // default: false
    pub user_themes: bool,          // default: false
    pub xwayland: bool,             // default: false
    pub camera: bool,               // default: false
    pub screen_cast: bool,          // default: false
}

impl Profile {
    /// Creates a new `Profile` with default resource limits, `HostFiltered` rootfs, and `NetworkMode::Internet`.
    pub fn with_defaults(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            command: Vec::new(),
            workdir: None,
            vcpus: DEFAULT_VCPUS,
            memory_mib: DEFAULT_MEMORY_MIB,
            rootfs: RootfsMode::HostFiltered,
            flatpak: None,
            appimage: None,
            home: None,
            mounts: Vec::new(),
            env: BTreeMap::new(),
            network: NetworkMode::Internet,
            allow_hosts: Vec::new(),
            allow_lan: false,
            wayland: false,
            gpu: false,
            gpu_backend: GpuBackend::Venus,
            clipboard: ClipboardPolicy::FocusedPaste,
            audio: false,
            microphone: false,
            open_uri: false,
            notifications: false,
            file_chooser: false,
            user_fonts: false,
            user_themes: false,
            xwayland: false,
            camera: false,
            screen_cast: false,
        }
    }
}

/// Tracks which resource and GPU backend fields were explicitly set in a KDL profile.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExplicitProfileFields {
    pub vcpus: bool,
    pub memory_mib: bool,
    pub gpu_backend: bool,
}

/// Returns the host's available logical CPU count, clamped to `1..=255` (fallback `2`).
pub fn host_vcpus() -> u8 {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(usize::from(MIN_VCPUS), usize::from(MAX_VCPUS)) as u8)
        .unwrap_or(DEFAULT_VCPUS)
}

/// Parses the `MemTotal:` line from `/proc/meminfo` (in KiB) into MiB, clamped to `128..=u32::MAX`.
pub fn parse_meminfo_total_mib(meminfo: &str) -> Option<u32> {
    for line in meminfo.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib = rest.split_whitespace().next()?.parse::<u64>().ok()?;
        return Some(
            (kib / 1024).clamp(u64::from(MIN_MEMORY_MIB), u64::from(MAX_MEMORY_MIB)) as u32,
        );
    }
    None
}

/// Returns the host's total physical memory in MiB from `/proc/meminfo` (fallback `2048`).
pub fn host_memory_mib() -> u32 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_meminfo_total_mib(&s))
        .unwrap_or(DEFAULT_MEMORY_MIB)
}

/// Enables the full desktop stack on `profile` and defaults `vcpus`/`memory_mib` to host capacity unless explicitly overridden.
pub fn apply_desktop_preset(profile: &mut Profile, vcpus_explicit: bool, memory_explicit: bool) {
    profile.wayland = true;
    profile.gpu = true;
    profile.audio = true;
    profile.open_uri = true;
    profile.notifications = true;
    profile.file_chooser = true;
    profile.user_fonts = true;
    profile.user_themes = true;
    profile.xwayland = true;
    if !vcpus_explicit {
        profile.vcpus = host_vcpus();
    }
    if !memory_explicit {
        profile.memory_mib = host_memory_mib();
    }
}

/// Validates that `name` is non-empty, at most 64 bytes, not `.` or `..`, and contains only `[a-zA-Z0-9._-]`.
pub fn validate_profile_name(name: &str) -> Result<(), ProfileError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(ProfileError::InvalidValue {
            field: "name",
            reason: "profile name must not be empty, `.`, or `..`".to_string(),
        });
    }
    if name.len() > 64 {
        return Err(ProfileError::InvalidValue {
            field: "name",
            reason: "profile name must be at most 64 characters".to_string(),
        });
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(ProfileError::InvalidValue {
            field: "name",
            reason: "profile name may only contain [a-zA-Z0-9._-]".to_string(),
        });
    }
    Ok(())
}

/// Validates that `path` is absolute and contains no `.` or `..` components.
pub fn validate_normalized_abs_path(path: &Path, field: &'static str) -> Result<(), ProfileError> {
    if !path.is_absolute() {
        return Err(ProfileError::InvalidValue {
            field,
            reason: format!("path `{}` must be absolute", path.display()),
        });
    }
    if path
        .to_str()
        .is_some_and(|s| s.split('/').any(|seg| seg == "." || seg == ".."))
        || path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
    {
        return Err(ProfileError::InvalidValue {
            field,
            reason: format!("path `{}` must not contain `.` or `..`", path.display()),
        });
    }
    Ok(())
}

fn validate_guest_mount_target(guest: &Path) -> Result<(), ProfileError> {
    validate_normalized_abs_path(guest, "mount.guest")?;
    if guest == Path::new("/")
        || guest == Path::new("/home")
        || guest == Path::new(SANDBOX_HOME)
        || RESERVED_MOUNT_PREFIXES.iter().any(|p| guest.starts_with(p))
    {
        return Err(ProfileError::ReservedMountTarget(guest.to_path_buf()));
    }
    Ok(())
}

/// Parses a CLI `--mount` specification `<host>:<guest>[:ro|:rw]` (default `:rw`).
pub fn parse_mount_arg(raw: &str) -> Result<MountSpec, ProfileError> {
    let parts: Vec<&str> = raw.split(':').collect();
    let (host_str, guest_str, access) = match parts.as_slice() {
        [host, guest] => (*host, *guest, MountAccess::Rw),
        [host, guest, mode] => {
            let access = match *mode {
                "ro" => MountAccess::Ro,
                "rw" => MountAccess::Rw,
                other => {
                    return Err(ProfileError::InvalidMount {
                        raw: raw.to_string(),
                        reason: format!("unknown mount access mode `{other}` (expected ro or rw)"),
                    });
                }
            };
            (*host, *guest, access)
        }
        _ => {
            return Err(ProfileError::InvalidMount {
                raw: raw.to_string(),
                reason: "expected `<host>:<guest>[:ro|:rw]`".to_string(),
            });
        }
    };

    if host_str.is_empty() || guest_str.is_empty() {
        return Err(ProfileError::InvalidMount {
            raw: raw.to_string(),
            reason: "host and guest paths must not be empty".to_string(),
        });
    }

    let host_path = Path::new(host_str);
    let host = if host_path.is_absolute() {
        host_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| ProfileError::InvalidMount {
                raw: raw.to_string(),
                reason: format!("failed to resolve current directory: {e}"),
            })?
            .join(host_path)
    };

    let guest = PathBuf::from(guest_str);
    validate_guest_mount_target(&guest)?;

    Ok(MountSpec {
        host,
        guest,
        access,
    })
}

/// Validates a Flatpak application ID (non-empty, `<= 255` bytes, contains `.`, no leading/trailing `.`, no `..`, only `[A-Za-z0-9._-]`).
pub fn validate_flatpak_app_id(app_id: &str) -> Result<(), ProfileError> {
    if app_id.is_empty()
        || app_id.len() > 255
        || !app_id.contains('.')
        || app_id.starts_with('.')
        || app_id.ends_with('.')
        || app_id.contains("..")
        || !app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ProfileError::InvalidValue {
            field: "flatpak",
            reason: format!(
                "invalid flatpak app id `{app_id}` (expected reverse-DNS identifier like `com.example.App`)"
            ),
        });
    }
    Ok(())
}

/// Validates a lowercase host or wildcard-subdomain allowlist pattern (e.g. `api.anthropic.com` or `*.github.com`).
pub fn validate_allow_host_pattern(pattern: &str) -> Result<(), ProfileError> {
    let suffix = pattern.strip_prefix("*.").unwrap_or(pattern);
    if suffix.is_empty()
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.contains("..")
        || !suffix
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-'))
        || suffix
            .split('.')
            .any(|label| label.starts_with('-') || label.ends_with('-'))
    {
        return Err(ProfileError::InvalidValue {
            field: "allow-hosts",
            reason: format!(
                "invalid host pattern `{pattern}` (expected RFC 1123 hostname or `*.domain`)"
            ),
        });
    }
    Ok(())
}

/// Validates a fully populated `Profile` before launching a VM.
pub fn validate_profile(profile: &Profile) -> Result<(), ProfileError> {
    validate_profile_name(&profile.name)?;

    if !(MIN_VCPUS..=MAX_VCPUS).contains(&profile.vcpus) {
        return Err(ProfileError::InvalidValue {
            field: "vcpus",
            reason: format!(
                "must be in {MIN_VCPUS}..={MAX_VCPUS}, got {}",
                profile.vcpus
            ),
        });
    }

    if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&profile.memory_mib) {
        return Err(ProfileError::InvalidValue {
            field: "memory-mib",
            reason: format!(
                "must be in {MIN_MEMORY_MIB}..={MAX_MEMORY_MIB}, got {}",
                profile.memory_mib
            ),
        });
    }

    if profile.command.is_empty() || profile.command[0].is_empty() {
        return Err(ProfileError::InvalidValue {
            field: "command",
            reason: "command must not be empty".to_string(),
        });
    }

    if let Some(ref workdir) = profile.workdir {
        validate_normalized_abs_path(workdir, "workdir")?;
    }

    if let RootfsMode::Custom(ref rootfs) = profile.rootfs {
        validate_normalized_abs_path(rootfs, "rootfs")?;
    }

    if let Some(ref app_id) = profile.flatpak {
        validate_flatpak_app_id(app_id)?;
        if matches!(profile.rootfs, RootfsMode::Custom(_)) {
            return Err(ProfileError::InvalidValue {
                field: "flatpak",
                reason: "flatpak cannot be combined with a custom rootfs".to_string(),
            });
        }
    }

    if let Some(ref appimage) = profile.appimage {
        validate_normalized_abs_path(appimage, "appimage")?;
        if profile.flatpak.is_some() {
            return Err(ProfileError::InvalidValue {
                field: "appimage",
                reason: "appimage cannot be combined with flatpak".to_string(),
            });
        }
        if matches!(profile.rootfs, RootfsMode::Custom(_)) {
            return Err(ProfileError::InvalidValue {
                field: "appimage",
                reason: "appimage cannot be combined with a custom rootfs".to_string(),
            });
        }
    }

    if let Some(ref home) = profile.home {
        validate_normalized_abs_path(home, "home")?;
    }

    let mut seen_targets = BTreeSet::new();
    for mount in &profile.mounts {
        validate_guest_mount_target(&mount.guest)?;
        if !seen_targets.insert(mount.guest.clone()) {
            return Err(ProfileError::DuplicateMountTarget(mount.guest.clone()));
        }
    }

    for pattern in &profile.allow_hosts {
        validate_allow_host_pattern(pattern)?;
    }
    if profile.network == NetworkMode::Allowlist && profile.allow_hosts.is_empty() {
        return Err(ProfileError::InvalidValue {
            field: "allow-hosts",
            reason: "network \"allowlist\" requires at least one allow-hosts entry".into(),
        });
    }
    if profile.allow_lan && profile.network != NetworkMode::Internet {
        return Err(ProfileError::InvalidValue {
            field: "allow-lan",
            reason: "allow-lan requires network \"internet\"".to_string(),
        });
    }

    if profile.microphone && !profile.audio {
        return Err(ProfileError::InvalidValue {
            field: "microphone",
            reason: "microphone requires audio #true".to_string(),
        });
    }

    if profile.xwayland && !profile.wayland {
        return Err(ProfileError::InvalidValue {
            field: "xwayland",
            reason: "xwayland requires wayland to be enabled".to_string(),
        });
    }

    if profile.camera && !profile.wayland {
        return Err(ProfileError::InvalidValue {
            field: "camera",
            reason: "camera requires wayland to be enabled".to_string(),
        });
    }

    if profile.screen_cast && !profile.wayland {
        return Err(ProfileError::InvalidValue {
            field: "screen-cast",
            reason: "screen-cast requires wayland to be enabled".to_string(),
        });
    }

    Ok(())
}

/// Returns the default KDL profile path under `$XDG_CONFIG_HOME` or `$HOME/.config`.
pub fn default_profile_path(name: &str) -> Result<PathBuf, ProfileError> {
    validate_profile_name(name)?;
    let config_root = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => match std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            Some(home) => PathBuf::from(home).join(".config"),
            None => {
                return Err(ProfileError::InvalidValue {
                    field: "XDG_CONFIG_HOME",
                    reason: "neither XDG_CONFIG_HOME nor HOME is set".to_string(),
                });
            }
        },
    };
    Ok(config_root
        .join("microbox")
        .join("profiles")
        .join(format!("{name}.kdl")))
}

fn xdg_data_root() -> Result<PathBuf, ProfileError> {
    match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        Some(dir) => Ok(PathBuf::from(dir)),
        None => match std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            Some(home) => Ok(PathBuf::from(home).join(".local").join("share")),
            None => Err(ProfileError::InvalidValue {
                field: "XDG_DATA_HOME",
                reason: "neither XDG_DATA_HOME nor HOME is set".to_string(),
            }),
        },
    }
}

/// Returns the default persistent fake `$HOME` directory under `$XDG_DATA_HOME` or `$HOME/.local/share`.
pub fn default_home_dir(name: &str) -> Result<PathBuf, ProfileError> {
    validate_profile_name(name)?;
    Ok(xdg_data_root()?.join("microbox").join("homes").join(name))
}

/// Returns the default host-only profile state directory under `$XDG_DATA_HOME` or `$HOME/.local/share`.
pub fn default_state_dir(name: &str) -> Result<PathBuf, ProfileError> {
    validate_profile_name(name)?;
    Ok(xdg_data_root()?.join("microbox").join("state").join(name))
}

/// Returns the default runtime directory for Session VM sockets and locks.
pub fn default_runtime_dir(uid: u32) -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        Some(dir) => PathBuf::from(dir).join("microbox"),
        None => PathBuf::from(format!("/tmp/microbox-{uid}")),
    }
}

fn profile_runtime_file(
    runtime_dir: &Path,
    name: &str,
    extension: &str,
) -> Result<PathBuf, ProfileError> {
    validate_profile_name(name)?;
    Ok(runtime_dir.join(format!("{name}.{extension}")))
}

/// Returns the supervisor Unix control socket path `<runtime_dir>/<name>.sock`.
pub fn profile_socket_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "sock")
}

/// Returns the host-side vsock Unix listener path `<runtime_dir>/<name>.vsock`.
pub fn profile_vsock_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "vsock")
}

/// Returns the supervisor exclusive lock file path `<runtime_dir>/<name>.lock`.
pub fn profile_lock_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "lock")
}

/// Returns the VM console log file path `<runtime_dir>/<name>.log`.
pub fn profile_log_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "log")
}

/// Returns the `passt` Unix stream socket path `<runtime_dir>/<name>.passt`.
pub fn profile_passt_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "passt")
}

/// Returns the host-side allowlist proxy Unix socket path `<runtime_dir>/<name>.proxy`.
pub fn profile_proxy_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "proxy")
}

/// Returns the host-side Wayland security-context listener path `<runtime_dir>/<name>.wayland`.
pub fn profile_wayland_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "wayland")
}

/// Returns the host-side PulseAudio bridge Unix listener path `<runtime_dir>/<name>.audio`.
pub fn profile_audio_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "audio")
}

/// Returns the host-side desktop portal bridge Unix listener path `<runtime_dir>/<name>.portal`.
pub fn profile_portal_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "portal")
}

/// Returns the host-side zero-cache file-chooser grants directory `<runtime_dir>/<name>.grants`.
pub fn profile_grants_dir(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "grants")
}

/// Returns the host-side PipeWire cross-domain bridge Unix listener path `<runtime_dir>/<name>.pw.sock`.
pub fn profile_pw_path(runtime_dir: &Path, name: &str) -> Result<PathBuf, ProfileError> {
    profile_runtime_file(runtime_dir, name, "pw.sock")
}

#[cfg(feature = "kdl")]
mod kdl_parser {
    use super::*;
    use kdl::{KdlDocument, KdlEntry, KdlNode};

    fn ensure_no_children(node: &KdlNode, field: &'static str) -> Result<(), ProfileError> {
        if node.children().is_some() {
            return Err(ProfileError::InvalidValue {
                field,
                reason: "unexpected child block".to_string(),
            });
        }
        Ok(())
    }

    fn positional_entries<'a>(
        node: &'a KdlNode,
        field: &'static str,
    ) -> Result<Vec<&'a KdlEntry>, ProfileError> {
        let mut args = Vec::new();
        for entry in node.entries() {
            if let Some(prop) = entry.name() {
                return Err(ProfileError::InvalidValue {
                    field,
                    reason: format!("unexpected property `{}`", prop.value()),
                });
            }
            args.push(entry);
        }
        Ok(args)
    }

    fn single_string_arg<'a>(
        node: &'a KdlNode,
        field: &'static str,
    ) -> Result<&'a str, ProfileError> {
        ensure_no_children(node, field)?;
        let args = positional_entries(node, field)?;
        if args.len() != 1 {
            return Err(ProfileError::InvalidValue {
                field,
                reason: format!("expected 1 string argument, got {}", args.len()),
            });
        }
        args[0]
            .value()
            .as_string()
            .ok_or_else(|| ProfileError::InvalidValue {
                field,
                reason: "expected a string argument".to_string(),
            })
    }

    fn single_int_arg(node: &KdlNode, field: &'static str) -> Result<i128, ProfileError> {
        ensure_no_children(node, field)?;
        let args = positional_entries(node, field)?;
        if args.len() != 1 {
            return Err(ProfileError::InvalidValue {
                field,
                reason: format!("expected 1 integer argument, got {}", args.len()),
            });
        }
        args[0]
            .value()
            .as_integer()
            .ok_or_else(|| ProfileError::InvalidValue {
                field,
                reason: "expected an integer argument".to_string(),
            })
    }

    fn single_bool_arg(node: &KdlNode, field: &'static str) -> Result<bool, ProfileError> {
        ensure_no_children(node, field)?;
        let args = positional_entries(node, field)?;
        if args.len() != 1 {
            return Err(ProfileError::InvalidValue {
                field,
                reason: format!("expected 1 boolean argument, got {}", args.len()),
            });
        }
        args[0]
            .value()
            .as_bool()
            .ok_or_else(|| ProfileError::InvalidValue {
                field,
                reason: "expected a boolean argument".to_string(),
            })
    }

    fn parse_command_node(node: &KdlNode) -> Result<Vec<String>, ProfileError> {
        ensure_no_children(node, "command")?;
        let args = positional_entries(node, "command")?;
        if args.is_empty() {
            return Err(ProfileError::InvalidValue {
                field: "command",
                reason: "expected at least 1 string argument".to_string(),
            });
        }
        let mut cmd = Vec::with_capacity(args.len());
        for entry in args {
            let s = entry
                .value()
                .as_string()
                .ok_or_else(|| ProfileError::InvalidValue {
                    field: "command",
                    reason: "all command arguments must be strings".to_string(),
                })?;
            cmd.push(s.to_string());
        }
        if cmd[0].is_empty() {
            return Err(ProfileError::InvalidValue {
                field: "command",
                reason: "command executable must not be empty".to_string(),
            });
        }
        Ok(cmd)
    }

    fn parse_allow_hosts_node(
        node: &KdlNode,
        allow_hosts: &mut Vec<String>,
    ) -> Result<(), ProfileError> {
        ensure_no_children(node, "allow-hosts")?;
        let args = positional_entries(node, "allow-hosts")?;
        if args.is_empty() {
            return Err(ProfileError::InvalidValue {
                field: "allow-hosts",
                reason: "expected at least 1 host pattern argument".to_string(),
            });
        }
        for entry in args {
            let s = entry
                .value()
                .as_string()
                .ok_or_else(|| ProfileError::InvalidValue {
                    field: "allow-hosts",
                    reason: "all allow-hosts patterns must be strings".to_string(),
                })?;
            let normalized = s.to_ascii_lowercase();
            validate_allow_host_pattern(&normalized)?;
            allow_hosts.push(normalized);
        }
        Ok(())
    }

    fn parse_mount_node(node: &KdlNode) -> Result<MountSpec, ProfileError> {
        ensure_no_children(node, "mount")?;
        let mut positional = Vec::new();
        let mut access = MountAccess::Rw;

        for entry in node.entries() {
            match entry.name().map(|id| id.value()) {
                None => {
                    let s =
                        entry
                            .value()
                            .as_string()
                            .ok_or_else(|| ProfileError::InvalidValue {
                                field: "mount",
                                reason: "mount paths must be strings".to_string(),
                            })?;
                    positional.push(s);
                }
                Some("access") => {
                    let val =
                        entry
                            .value()
                            .as_string()
                            .ok_or_else(|| ProfileError::InvalidValue {
                                field: "mount",
                                reason: "mount `access` property must be a string".to_string(),
                            })?;
                    access = match val {
                        "ro" => MountAccess::Ro,
                        "rw" => MountAccess::Rw,
                        other => {
                            return Err(ProfileError::InvalidValue {
                                field: "mount",
                                reason: format!(
                                    "unknown mount access `{other}` (expected ro or rw)"
                                ),
                            });
                        }
                    };
                }
                Some(other) => {
                    return Err(ProfileError::InvalidValue {
                        field: "mount",
                        reason: format!("unexpected property `{other}`"),
                    });
                }
            }
        }

        if positional.len() != 2 {
            return Err(ProfileError::InvalidValue {
                field: "mount",
                reason: format!("expected 2 path arguments, got {}", positional.len()),
            });
        }
        if positional[0].is_empty() || positional[1].is_empty() {
            return Err(ProfileError::InvalidValue {
                field: "mount",
                reason: "host and guest paths must not be empty".to_string(),
            });
        }

        let guest = PathBuf::from(positional[1]);
        validate_guest_mount_target(&guest)?;

        Ok(MountSpec {
            host: PathBuf::from(positional[0]),
            guest,
            access,
        })
    }

    fn parse_env_node(
        node: &KdlNode,
        env: &mut BTreeMap<String, String>,
    ) -> Result<(), ProfileError> {
        if !node.entries().is_empty() {
            return Err(ProfileError::InvalidValue {
                field: "env",
                reason: "`env` directive takes a child block, not inline arguments".to_string(),
            });
        }
        let children = node.children().ok_or_else(|| ProfileError::InvalidValue {
            field: "env",
            reason: "`env` directive requires a child block `{ ... }`".to_string(),
        })?;
        for child in children.nodes() {
            let key = child.name().value();
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(ProfileError::InvalidValue {
                    field: "env",
                    reason: format!("invalid environment variable name `{key}`"),
                });
            }
            let val = single_string_arg(child, "env")?;
            env.insert(key.to_string(), val.to_string());
        }
        Ok(())
    }

    /// Parses a KDL v2 profile document into a `Profile` and explicit-field flags (allowing `command` to be omitted).
    pub fn parse_profile_kdl_with_explicit(
        name: &str,
        input: &str,
    ) -> Result<(Profile, ExplicitProfileFields), ProfileError> {
        validate_profile_name(name)?;
        let doc =
            KdlDocument::parse_v2(input).map_err(|e| ProfileError::KdlParse(e.to_string()))?;

        let mut profile = Profile::with_defaults(name);
        let mut desktop_enabled = false;
        let mut seen_singletons = BTreeSet::new();
        let mut seen_mount_targets = BTreeSet::new();

        for node in doc.nodes() {
            let directive = node.name().value();
            match directive {
                "command" | "workdir" | "vcpus" | "memory-mib" | "rootfs" | "flatpak"
                | "appimage" | "home" | "network" | "allow-lan" | "desktop" | "wayland" | "gpu"
                | "gpu-backend" | "clipboard" | "audio" | "microphone" | "open-uri"
                | "notifications" | "file-chooser" | "user-fonts" | "user-themes" | "xwayland"
                | "camera" | "screen-cast" => {
                    if !seen_singletons.insert(directive) {
                        return Err(ProfileError::DuplicateDirective(directive.to_string()));
                    }
                    match directive {
                        "command" => {
                            profile.command = parse_command_node(node)?;
                        }
                        "workdir" => {
                            let path = PathBuf::from(single_string_arg(node, "workdir")?);
                            validate_normalized_abs_path(&path, "workdir")?;
                            profile.workdir = Some(path);
                        }
                        "vcpus" => {
                            let raw = single_int_arg(node, "vcpus")?;
                            if !(i128::from(MIN_VCPUS)..=i128::from(MAX_VCPUS)).contains(&raw) {
                                return Err(ProfileError::InvalidValue {
                                    field: "vcpus",
                                    reason: format!(
                                        "must be in {MIN_VCPUS}..={MAX_VCPUS}, got {raw}"
                                    ),
                                });
                            }
                            profile.vcpus = raw as u8;
                        }
                        "memory-mib" => {
                            let raw = single_int_arg(node, "memory-mib")?;
                            if !(i128::from(MIN_MEMORY_MIB)..=i128::from(MAX_MEMORY_MIB))
                                .contains(&raw)
                            {
                                return Err(ProfileError::InvalidValue {
                                    field: "memory-mib",
                                    reason: format!(
                                        "must be in {MIN_MEMORY_MIB}..={MAX_MEMORY_MIB}, got {raw}"
                                    ),
                                });
                            }
                            profile.memory_mib = raw as u32;
                        }
                        "rootfs" => {
                            let val = single_string_arg(node, "rootfs")?;
                            if val == "host-filtered" {
                                profile.rootfs = RootfsMode::HostFiltered;
                            } else {
                                let path = PathBuf::from(val);
                                validate_normalized_abs_path(&path, "rootfs")?;
                                profile.rootfs = RootfsMode::Custom(path);
                            }
                        }
                        "flatpak" => {
                            let val = single_string_arg(node, "flatpak")?;
                            validate_flatpak_app_id(val)?;
                            profile.flatpak = Some(val.to_string());
                        }
                        "appimage" => {
                            let path = PathBuf::from(single_string_arg(node, "appimage")?);
                            validate_normalized_abs_path(&path, "appimage")?;
                            profile.appimage = Some(path);
                        }
                        "home" => {
                            let path = PathBuf::from(single_string_arg(node, "home")?);
                            validate_normalized_abs_path(&path, "home")?;
                            profile.home = Some(path);
                        }
                        "network" => {
                            let val = single_string_arg(node, "network")?;
                            profile.network = match val {
                                "none" => NetworkMode::None,
                                "internet" => NetworkMode::Internet,
                                "allowlist" => NetworkMode::Allowlist,
                                other => {
                                    return Err(ProfileError::InvalidValue {
                                        field: "network",
                                        reason: format!(
                                            "unknown network mode `{other}` (expected none, internet, or allowlist)"
                                        ),
                                    });
                                }
                            };
                        }
                        "allow-lan" => {
                            profile.allow_lan = single_bool_arg(node, "allow-lan")?;
                        }
                        "desktop" => {
                            desktop_enabled = single_bool_arg(node, "desktop")?;
                        }
                        "wayland" => {
                            profile.wayland = single_bool_arg(node, "wayland")?;
                        }
                        "gpu" => {
                            profile.gpu = single_bool_arg(node, "gpu")?;
                        }
                        "gpu-backend" => {
                            let val = single_string_arg(node, "gpu-backend")?;
                            profile.gpu_backend = match val {
                                "venus" => GpuBackend::Venus,
                                "drm" => GpuBackend::Drm,
                                other => {
                                    return Err(ProfileError::InvalidValue {
                                        field: "gpu-backend",
                                        reason: format!(
                                            "unknown gpu-backend `{other}` (expected venus or drm)"
                                        ),
                                    });
                                }
                            };
                        }
                        "clipboard" => {
                            let val = single_string_arg(node, "clipboard")?;
                            profile.clipboard = match val {
                                "focused-paste" => ClipboardPolicy::FocusedPaste,
                                "bidirectional" => ClipboardPolicy::Bidirectional,
                                "disabled" => ClipboardPolicy::Disabled,
                                other => {
                                    return Err(ProfileError::InvalidValue {
                                        field: "clipboard",
                                        reason: format!(
                                            "unknown clipboard policy `{other}` (expected focused-paste, bidirectional, or disabled)"
                                        ),
                                    });
                                }
                            };
                        }
                        "audio" => {
                            profile.audio = single_bool_arg(node, "audio")?;
                        }
                        "microphone" => {
                            profile.microphone = single_bool_arg(node, "microphone")?;
                        }
                        "open-uri" => {
                            profile.open_uri = single_bool_arg(node, "open-uri")?;
                        }
                        "notifications" => {
                            profile.notifications = single_bool_arg(node, "notifications")?;
                        }
                        "file-chooser" => {
                            profile.file_chooser = single_bool_arg(node, "file-chooser")?;
                        }
                        "user-fonts" => {
                            profile.user_fonts = single_bool_arg(node, "user-fonts")?;
                        }
                        "user-themes" => {
                            profile.user_themes = single_bool_arg(node, "user-themes")?;
                        }
                        "xwayland" => {
                            profile.xwayland = single_bool_arg(node, "xwayland")?;
                        }
                        "camera" => {
                            profile.camera = single_bool_arg(node, "camera")?;
                        }
                        "screen-cast" => {
                            profile.screen_cast = single_bool_arg(node, "screen-cast")?;
                        }
                        _ => unreachable!(),
                    }
                }
                "mount" => {
                    let mount = parse_mount_node(node)?;
                    if !seen_mount_targets.insert(mount.guest.clone()) {
                        return Err(ProfileError::DuplicateMountTarget(mount.guest));
                    }
                    profile.mounts.push(mount);
                }
                "env" => {
                    parse_env_node(node, &mut profile.env)?;
                }
                "allow-hosts" => {
                    parse_allow_hosts_node(node, &mut profile.allow_hosts)?;
                }
                other => {
                    return Err(ProfileError::UnknownDirective(other.to_string()));
                }
            }
        }

        if desktop_enabled {
            if !seen_singletons.contains("wayland") {
                profile.wayland = true;
            }
            if !seen_singletons.contains("gpu") {
                profile.gpu = true;
            }
            if !seen_singletons.contains("audio") {
                profile.audio = true;
            }
            if !seen_singletons.contains("open-uri") {
                profile.open_uri = true;
            }
            if !seen_singletons.contains("notifications") {
                profile.notifications = true;
            }
            if !seen_singletons.contains("file-chooser") {
                profile.file_chooser = true;
            }
            if !seen_singletons.contains("user-fonts") {
                profile.user_fonts = true;
            }
            if !seen_singletons.contains("user-themes") {
                profile.user_themes = true;
            }
            if !seen_singletons.contains("xwayland") && profile.wayland {
                profile.xwayland = true;
            }
            if !seen_singletons.contains("vcpus") {
                profile.vcpus = host_vcpus();
            }
            if !seen_singletons.contains("memory-mib") {
                profile.memory_mib = host_memory_mib();
            }
        }

        let explicit = ExplicitProfileFields {
            vcpus: seen_singletons.contains("vcpus"),
            memory_mib: seen_singletons.contains("memory-mib"),
            gpu_backend: seen_singletons.contains("gpu-backend"),
        };

        Ok((profile, explicit))
    }

    /// Parses a KDL v2 profile document into a `Profile` (allowing `command` to be omitted).
    pub fn parse_profile_kdl(name: &str, input: &str) -> Result<Profile, ProfileError> {
        parse_profile_kdl_with_explicit(name, input).map(|(profile, _)| profile)
    }
}

#[cfg(feature = "kdl")]
pub use kdl_parser::{parse_profile_kdl, parse_profile_kdl_with_explicit};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "kdl")]
    #[test]
    fn parse_full_profile_kdl_and_defaults() {
        let minimal = parse_profile_kdl("minimal", "").expect("empty profile parses with defaults");
        assert_eq!(minimal.name, "minimal");
        assert!(minimal.command.is_empty());
        assert_eq!(minimal.workdir, None);
        assert_eq!(minimal.vcpus, 2);
        assert_eq!(minimal.memory_mib, 2048);
        assert_eq!(minimal.rootfs, RootfsMode::HostFiltered);
        assert_eq!(minimal.flatpak, None);
        assert_eq!(minimal.appimage, None);
        assert_eq!(minimal.home, None);
        assert!(minimal.mounts.is_empty());
        assert!(minimal.env.is_empty());
        assert_eq!(minimal.network, NetworkMode::Internet);
        assert!(minimal.allow_hosts.is_empty());
        assert!(!minimal.allow_lan);
        assert!(!minimal.wayland);
        assert!(!minimal.gpu);
        assert_eq!(minimal.gpu_backend, GpuBackend::Venus);
        assert_eq!(minimal.clipboard, ClipboardPolicy::FocusedPaste);
        assert!(!minimal.audio);
        assert!(!minimal.microphone);
        assert!(!minimal.open_uri);
        assert!(!minimal.notifications);
        assert!(!minimal.file_chooser);
        assert!(!minimal.user_fonts);
        assert!(!minimal.user_themes);
        assert!(!minimal.xwayland);
        assert!(!minimal.camera);
        assert!(!minimal.screen_cast);

        let full_kdl = r#"
            command "/usr/bin/sh" "-c" "echo hi"
            workdir "/workspace"
            vcpus 4
            memory-mib 4096
            rootfs "/var/lib/microbox/alpine"
            home "/tmp/fake-home"
            network "allowlist"
            allow-hosts "api.anthropic.com" "*.github.com"
            wayland #true
            gpu #true
            gpu-backend "drm"
            clipboard "bidirectional"
            audio #true
            microphone #true
            open-uri #true
            notifications #true
            file-chooser #true
            user-fonts #true
            user-themes #true
            xwayland #true
            camera #true
            screen-cast #true
            mount "/host/src" "/workspace" access="rw"
            mount "/host/assets" "/home/sandbox/assets" access="ro"
            mount "/host/data" "/data"
            env {
                RUST_LOG "info"
                EDITOR "nvim"
            }
        "#;

        let full = parse_profile_kdl("dev-box", full_kdl).expect("full profile parses");
        assert_eq!(full.name, "dev-box");
        assert_eq!(full.command, vec!["/usr/bin/sh", "-c", "echo hi"]);
        assert_eq!(full.workdir, Some(PathBuf::from("/workspace")));
        assert_eq!(full.vcpus, 4);
        assert_eq!(full.memory_mib, 4096);
        assert_eq!(
            full.rootfs,
            RootfsMode::Custom(PathBuf::from("/var/lib/microbox/alpine"))
        );
        assert_eq!(full.home, Some(PathBuf::from("/tmp/fake-home")));
        assert_eq!(full.network, NetworkMode::Allowlist);
        assert_eq!(
            full.allow_hosts,
            vec!["api.anthropic.com".to_string(), "*.github.com".to_string()]
        );
        assert!(full.wayland);
        assert!(full.gpu);
        assert_eq!(full.gpu_backend, GpuBackend::Drm);
        assert_eq!(full.clipboard, ClipboardPolicy::Bidirectional);
        assert!(full.audio);
        assert!(full.microphone);
        assert!(full.open_uri);
        assert!(full.notifications);
        assert!(full.file_chooser);
        assert!(full.user_fonts);
        assert!(full.user_themes);
        assert!(full.xwayland);
        assert!(full.camera);
        assert!(full.screen_cast);
        assert_eq!(
            full.mounts,
            vec![
                MountSpec {
                    host: PathBuf::from("/host/src"),
                    guest: PathBuf::from("/workspace"),
                    access: MountAccess::Rw,
                },
                MountSpec {
                    host: PathBuf::from("/host/assets"),
                    guest: PathBuf::from("/home/sandbox/assets"),
                    access: MountAccess::Ro,
                },
                MountSpec {
                    host: PathBuf::from("/host/data"),
                    guest: PathBuf::from("/data"),
                    access: MountAccess::Rw,
                },
            ]
        );
        assert_eq!(full.env.get("RUST_LOG").map(String::as_str), Some("info"));
        assert_eq!(full.env.get("EDITOR").map(String::as_str), Some("nvim"));

        validate_profile(&full).expect("full profile is valid");
        assert!(matches!(
            validate_profile(&minimal),
            Err(ProfileError::InvalidValue {
                field: "command",
                ..
            })
        ));
    }

    #[cfg(feature = "kdl")]
    #[test]
    fn parse_profile_rejects_unknown_duplicate_and_invalid_bounds() {
        let unknown = parse_profile_kdl("p", r#"bogus "value""#);
        assert!(matches!(unknown, Err(ProfileError::UnknownDirective(ref d)) if d == "bogus"));

        for directive_doc in [
            "vcpus 2\nvcpus 4",
            "memory-mib 512\nmemory-mib 1024",
            "command \"/bin/sh\"\ncommand \"/bin/bash\"",
            "workdir \"/a\"\nworkdir \"/b\"",
            "rootfs \"host-filtered\"\nrootfs \"/tmp/r\"",
            "home \"/tmp/h1\"\nhome \"/tmp/h2\"",
            "network \"none\"\nnetwork \"internet\"",
            "allow-lan #true\nallow-lan #false",
            "wayland #true\nwayland #false",
            "gpu #true\ngpu #false",
            "gpu-backend \"venus\"\ngpu-backend \"drm\"",
            "clipboard \"focused-paste\"\nclipboard \"disabled\"",
            "audio #true\naudio #false",
            "microphone #true\nmicrophone #false",
            "open-uri #true\nopen-uri #false",
            "notifications #true\nnotifications #false",
            "file-chooser #true\nfile-chooser #false",
            "user-fonts #true\nuser-fonts #false",
            "user-themes #true\nuser-themes #false",
            "xwayland #true\nxwayland #false",
            "camera #true\ncamera #false",
            "screen-cast #true\nscreen-cast #false",
        ] {
            let err = parse_profile_kdl("p", directive_doc).unwrap_err();
            assert!(
                matches!(err, ProfileError::DuplicateDirective(_)),
                "expected DuplicateDirective for `{directive_doc}`, got {err:?}"
            );
        }

        for bad_bounds in [
            "vcpus 0",
            "vcpus 256",
            "memory-mib 127",
            "memory-mib 4294967296",
            "network \"bridged\"",
            "allow-lan \"true\"",
            "allow-lan 1",
            "allow-lan",
            "allow-lan #true #false",
            "allow-lan #true { child 1; }",
            "workdir \"relative/path\"",
            "workdir \"/workspace/../escape\"",
            "workdir \"/workspace/./sub\"",
            "wayland \"true\"",
            "wayland 1",
            "wayland",
            "wayland #true #false",
            "wayland #true { child 1; }",
            "gpu \"true\"",
            "gpu 1",
            "gpu",
            "gpu #true #false",
            "gpu #true { child 1; }",
            "gpu-backend \"vulkan\"",
            "gpu-backend 1",
            "gpu-backend #true",
            "gpu-backend",
            "gpu-backend \"venus\" \"drm\"",
            "gpu-backend \"drm\" { child 1; }",
            "clipboard \"always\"",
            "clipboard 1",
            "clipboard #true",
            "clipboard",
            "clipboard \"disabled\" \"bidirectional\"",
            "clipboard \"disabled\" { child 1; }",
            "audio \"true\"",
            "audio 1",
            "audio",
            "audio #true #false",
            "audio #true { child 1; }",
            "microphone \"true\"",
            "microphone",
            "open-uri \"true\"",
            "open-uri",
            "notifications \"true\"",
            "notifications",
            "file-chooser \"true\"",
            "file-chooser",
            "user-fonts \"true\"",
            "user-fonts",
            "user-themes \"true\"",
            "user-themes",
            "xwayland \"true\"",
            "xwayland",
            "camera \"true\"",
            "camera",
            "screen-cast \"true\"",
            "screen-cast",
        ] {
            let err = parse_profile_kdl("p", bad_bounds).unwrap_err();
            assert!(
                matches!(err, ProfileError::InvalidValue { .. }),
                "expected InvalidValue for `{bad_bounds}`, got {err:?}"
            );
        }

        let mut mic_no_audio = parse_profile_kdl(
            "mic-only",
            r#"
                command "/usr/bin/sh"
                microphone #true
            "#,
        )
        .expect("microphone without audio parses before validation");
        assert!(matches!(
            validate_profile(&mic_no_audio),
            Err(ProfileError::InvalidValue {
                field: "microphone",
                ..
            })
        ));
        mic_no_audio.audio = true;
        validate_profile(&mic_no_audio).expect("microphone with audio #true validates");

        let mut xwayland_no_wayland = parse_profile_kdl(
            "xwayland-only",
            r#"
                command "/usr/bin/sh"
                xwayland #true
            "#,
        )
        .expect("xwayland without wayland parses before validation");
        assert!(matches!(
            validate_profile(&xwayland_no_wayland),
            Err(ProfileError::InvalidValue {
                field: "xwayland",
                ..
            })
        ));
        xwayland_no_wayland.wayland = true;
        validate_profile(&xwayland_no_wayland).expect("xwayland with wayland #true validates");

        let mut camera_no_wayland = parse_profile_kdl(
            "camera-only",
            r#"
                command "/usr/bin/sh"
                camera #true
            "#,
        )
        .expect("camera without wayland parses before validation");
        assert!(matches!(
            validate_profile(&camera_no_wayland),
            Err(ProfileError::InvalidValue {
                field: "camera",
                ..
            })
        ));
        camera_no_wayland.wayland = true;
        validate_profile(&camera_no_wayland).expect("camera with wayland #true validates");

        let mut screen_cast_no_wayland = parse_profile_kdl(
            "screencast-only",
            r#"
                command "/usr/bin/sh"
                screen-cast #true
            "#,
        )
        .expect("screen-cast without wayland parses before validation");
        assert!(matches!(
            validate_profile(&screen_cast_no_wayland),
            Err(ProfileError::InvalidValue {
                field: "screen-cast",
                ..
            })
        ));
        screen_cast_no_wayland.wayland = true;
        validate_profile(&screen_cast_no_wayland)
            .expect("screen-cast with wayland #true validates");

        let bad_syntax = parse_profile_kdl("p", "vcpus \"not-an-int");
        assert!(matches!(bad_syntax, Err(ProfileError::KdlParse(_))));
    }

    #[test]
    fn parse_mount_arg_and_rejects_reserved_or_duplicate_targets() {
        let rel = parse_mount_arg("subdir:/workspace:ro").expect("relative host resolves");
        assert!(rel.host.is_absolute());
        assert!(rel.host.ends_with("subdir"));
        assert_eq!(rel.guest, PathBuf::from("/workspace"));
        assert_eq!(rel.access, MountAccess::Ro);

        let abs =
            parse_mount_arg("/tmp/proj:/home/sandbox/project").expect("subpath under home allowed");
        assert_eq!(abs.host, PathBuf::from("/tmp/proj"));
        assert_eq!(abs.guest, PathBuf::from("/home/sandbox/project"));
        assert_eq!(abs.access, MountAccess::Rw);

        for reserved in [
            "/",
            "/usr",
            "/usr/local/bin",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc",
            "/etc/ssl",
            "/proc",
            "/sys",
            "/dev",
            "/tmp",
            "/run",
            "/newroot",
            "/oldroot",
            "/home",
            "/home/sandbox",
        ] {
            let spec = format!("/tmp/host:{reserved}");
            let err = parse_mount_arg(&spec).unwrap_err();
            assert!(
                matches!(err, ProfileError::ReservedMountTarget(_)),
                "expected ReservedMountTarget for `{reserved}`, got {err:?}"
            );
        }

        assert!(matches!(
            parse_mount_arg("/tmp/host:/workspace/../etc"),
            Err(ProfileError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse_mount_arg("/tmp/host:/workspace/./sub"),
            Err(ProfileError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse_mount_arg("/tmp/host:relative"),
            Err(ProfileError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse_mount_arg("/tmp/host:/workspace:badmode"),
            Err(ProfileError::InvalidMount { .. })
        ));
        assert!(matches!(
            parse_mount_arg("onlyonepart"),
            Err(ProfileError::InvalidMount { .. })
        ));

        let mut dup_profile = Profile::with_defaults("dup");
        dup_profile.command = vec!["/usr/bin/id".to_string()];
        dup_profile.mounts = vec![
            parse_mount_arg("/tmp/a:/workspace").unwrap(),
            parse_mount_arg("/tmp/b:/workspace/").unwrap(),
        ];
        assert!(matches!(
            validate_profile(&dup_profile),
            Err(ProfileError::DuplicateMountTarget(_))
        ));

        let mut reserved_profile = Profile::with_defaults("res");
        reserved_profile.command = vec!["/usr/bin/id".to_string()];
        reserved_profile.mounts = vec![MountSpec {
            host: PathBuf::from("/tmp/a"),
            guest: PathBuf::from("/etc/passwd"),
            access: MountAccess::Ro,
        }];
        assert!(matches!(
            validate_profile(&reserved_profile),
            Err(ProfileError::ReservedMountTarget(_))
        ));

        assert!(validate_profile_name("../escape").is_err());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name(".").is_err());
        assert!(validate_profile_name("..").is_err());
        assert!(validate_profile_name("foo/bar").is_err());
        assert!(validate_profile_name(&"a".repeat(65)).is_err());
        assert!(validate_profile_name(&"a".repeat(64)).is_ok());
        assert!(validate_profile_name("valid_name-1.0").is_ok());

        assert!(default_profile_path("../escape").is_err());
        assert!(default_home_dir("../escape").is_err());
        assert!(default_state_dir("../escape").is_err());
        if std::env::var_os("XDG_CONFIG_HOME").is_some() || std::env::var_os("HOME").is_some() {
            let p = default_profile_path("dev").expect("default_profile_path");
            assert!(p.ends_with("microbox/profiles/dev.kdl"));
        }
        if std::env::var_os("XDG_DATA_HOME").is_some() || std::env::var_os("HOME").is_some() {
            let h = default_home_dir("dev").expect("default_home_dir");
            assert!(h.ends_with("microbox/homes/dev"));
            let s = default_state_dir("dev").expect("default_state_dir");
            assert!(s.ends_with("microbox/state/dev"));
        }
    }

    #[test]
    fn runtime_paths_validate_profile_name() {
        let runtime_dir = Path::new("/run/user/1000/microbox");
        assert_eq!(
            profile_socket_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.sock")
        );
        assert_eq!(
            profile_vsock_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.vsock")
        );
        assert_eq!(
            profile_lock_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.lock")
        );
        assert_eq!(
            profile_log_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.log")
        );
        assert_eq!(
            profile_passt_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.passt")
        );
        assert_eq!(
            profile_proxy_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.proxy")
        );
        assert_eq!(
            profile_wayland_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.wayland")
        );
        assert_eq!(
            profile_audio_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.audio")
        );
        assert_eq!(
            profile_portal_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.portal")
        );
        assert_eq!(
            profile_grants_dir(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.grants")
        );
        assert_eq!(
            profile_pw_path(runtime_dir, "dev-box").unwrap(),
            PathBuf::from("/run/user/1000/microbox/dev-box.pw.sock")
        );

        for invalid in ["", ".", "..", "../escape", "foo/bar"] {
            assert!(profile_socket_path(runtime_dir, invalid).is_err());
            assert!(profile_vsock_path(runtime_dir, invalid).is_err());
            assert!(profile_lock_path(runtime_dir, invalid).is_err());
            assert!(profile_log_path(runtime_dir, invalid).is_err());
            assert!(profile_passt_path(runtime_dir, invalid).is_err());
            assert!(profile_proxy_path(runtime_dir, invalid).is_err());
            assert!(profile_wayland_path(runtime_dir, invalid).is_err());
            assert!(profile_audio_path(runtime_dir, invalid).is_err());
            assert!(profile_portal_path(runtime_dir, invalid).is_err());
            assert!(profile_grants_dir(runtime_dir, invalid).is_err());
            assert!(profile_pw_path(runtime_dir, invalid).is_err());
        }

        let fallback = default_runtime_dir(1000);
        if std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|v| !v.is_empty()) {
            assert!(fallback.ends_with("microbox"));
        } else {
            assert_eq!(fallback, PathBuf::from("/tmp/microbox-1000"));
        }
    }

    #[cfg(feature = "kdl")]
    #[test]
    fn parse_allow_hosts_and_validate_allowlist_requires_entries() {
        let doc = r#"
            command "/usr/bin/sh"
            network "allowlist"
            allow-hosts "API.Anthropic.COM"
            allow-hosts "*.GitHub.com" "crates.io"
        "#;
        let profile = parse_profile_kdl("allow", doc).expect("repeatable allow-hosts parses");
        assert_eq!(
            profile.allow_hosts,
            vec![
                "api.anthropic.com".to_string(),
                "*.github.com".to_string(),
                "crates.io".to_string(),
            ]
        );
        validate_profile(&profile).expect("allowlist with entries is valid");

        for bad in [
            "*.", ".", "..", ".a.com", "a.com.", "a..b", "-foo", "foo-", "host:443", "", "*",
            "*.a..b", "a/b", "a b", "A.com",
        ] {
            let err = validate_allow_host_pattern(bad).unwrap_err();
            assert!(
                matches!(
                    err,
                    ProfileError::InvalidValue {
                        field: "allow-hosts",
                        ..
                    }
                ),
                "expected allow-hosts InvalidValue for `{bad}`, got {err:?}"
            );
        }

        for bad_kdl in [
            "allow-hosts",
            "allow-hosts 123",
            "allow-hosts \"*.\"",
            "allow-hosts \".a.com\"",
            "allow-hosts \"a.com.\"",
            "allow-hosts \"a..b\"",
            "allow-hosts \"-foo\"",
            "allow-hosts \"foo-\"",
            "allow-hosts \"host:443\"",
            "allow-hosts \"api.anthropic.com\" { child 1; }",
            "allow-hosts key=\"api.anthropic.com\"",
        ] {
            let err = parse_profile_kdl("p", bad_kdl).unwrap_err();
            assert!(
                matches!(
                    err,
                    ProfileError::InvalidValue {
                        field: "allow-hosts",
                        ..
                    }
                ),
                "expected allow-hosts InvalidValue for `{bad_kdl}`, got {err:?}"
            );
        }

        let mut empty_allowlist = Profile::with_defaults("empty-allow");
        empty_allowlist.command = vec!["/usr/bin/sh".to_string()];
        empty_allowlist.network = NetworkMode::Allowlist;
        assert!(matches!(
            validate_profile(&empty_allowlist),
            Err(ProfileError::InvalidValue {
                field: "allow-hosts",
                ..
            })
        ));

        let mut bad_pattern_profile = Profile::with_defaults("bad-pat");
        bad_pattern_profile.command = vec!["/usr/bin/sh".to_string()];
        bad_pattern_profile.allow_hosts = vec!["host:443".to_string()];
        assert!(matches!(
            validate_profile(&bad_pattern_profile),
            Err(ProfileError::InvalidValue {
                field: "allow-hosts",
                ..
            })
        ));
    }

    #[test]
    fn parse_meminfo_total_mib_parses_real_and_large_hosts() {
        let normal = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\n";
        assert_eq!(parse_meminfo_total_mib(normal), Some(16000));

        // 128 GiB = 134_217_728 KiB = 131_072 MiB (no 64 GiB cap).
        let large = "MemTotal:       134217728 kB\nMemAvailable:   120000000 kB\n";
        assert_eq!(parse_meminfo_total_mib(large), Some(131_072));

        // Below MIN_MEMORY_MIB clamps to 128.
        let tiny = "MemTotal:          65536 kB\n";
        assert_eq!(parse_meminfo_total_mib(tiny), Some(MIN_MEMORY_MIB));

        assert_eq!(parse_meminfo_total_mib("MemFree: 1024 kB\n"), None);
        assert_eq!(parse_meminfo_total_mib("MemTotal: not_a_number kB\n"), None);
    }

    #[cfg(feature = "kdl")]
    #[test]
    fn kdl_desktop_preset_enables_stack_and_respects_explicit_overrides() {
        let (desktop_only, explicit) = parse_profile_kdl_with_explicit("desk", "desktop #true\n")
            .expect("desktop preset parses");
        assert!(!explicit.vcpus);
        assert!(!explicit.memory_mib);
        assert!(desktop_only.wayland);
        assert!(desktop_only.gpu);
        assert!(desktop_only.audio);
        assert!(desktop_only.open_uri);
        assert!(desktop_only.notifications);
        assert!(desktop_only.file_chooser);
        assert!(desktop_only.user_fonts);
        assert!(desktop_only.user_themes);
        assert!(desktop_only.xwayland);
        assert!(!desktop_only.camera);
        assert!(!desktop_only.screen_cast);
        assert_eq!(desktop_only.vcpus, host_vcpus());
        assert_eq!(desktop_only.memory_mib, host_memory_mib());

        let (overridden, explicit_ov) = parse_profile_kdl_with_explicit(
            "desk-ov",
            r#"
                desktop #true
                vcpus 4
                memory-mib 131072
                audio #false
            "#,
        )
        .expect("desktop preset with overrides parses");
        assert!(explicit_ov.vcpus);
        assert!(explicit_ov.memory_mib);
        assert_eq!(overridden.vcpus, 4);
        assert_eq!(overridden.memory_mib, 131_072);
        assert!(!overridden.audio);
        assert!(overridden.wayland);
        assert!(overridden.gpu);
        assert!(overridden.open_uri);
        assert!(overridden.notifications);
        assert!(overridden.file_chooser);
        assert!(overridden.user_fonts);
        assert!(overridden.user_themes);
        assert!(overridden.xwayland);

        let xwayland_off = parse_profile_kdl(
            "desk-no-xwayland",
            r#"
                command "/usr/bin/sh"
                desktop #true
                xwayland #false
            "#,
        )
        .expect("desktop preset with xwayland #false parses");
        assert!(xwayland_off.wayland);
        assert!(!xwayland_off.xwayland);
        validate_profile(&xwayland_off).expect("desktop preset with xwayland #false validates");

        let no_wayland = parse_profile_kdl(
            "desk-no-wayland",
            r#"
                command "/usr/bin/sh"
                desktop #true
                wayland #false
            "#,
        )
        .expect("desktop preset with wayland #false parses");
        assert!(!no_wayland.wayland);
        assert!(!no_wayland.xwayland);
        validate_profile(&no_wayland).expect("desktop preset with wayland #false validates");

        let mut preset_profile = Profile::with_defaults("cli-desk");
        apply_desktop_preset(&mut preset_profile, false, false);
        assert!(preset_profile.wayland);
        assert!(preset_profile.xwayland);

        let dup = parse_profile_kdl("p", "desktop #true\ndesktop #false").unwrap_err();
        assert!(matches!(dup, ProfileError::DuplicateDirective(ref d) if d == "desktop"));

        for bad in ["desktop \"true\"", "desktop 1", "desktop", "desktop #true #false", "desktop #true { child 1; }"] {
            let err = parse_profile_kdl("p", bad).unwrap_err();
            assert!(
                matches!(err, ProfileError::InvalidValue { field: "desktop", .. }),
                "expected InvalidValue for `{bad}`, got {err:?}"
            );
        }
    }

    #[cfg(feature = "kdl")]
    #[test]
    fn kdl_flatpak_directive_and_validation() {
        let mut p = parse_profile_kdl(
            "spotify",
            r#"
                flatpak "com.spotify.Client"
                desktop #true
            "#,
        )
        .expect("flatpak KDL parses");
        assert_eq!(p.flatpak.as_deref(), Some("com.spotify.Client"));
        assert!(p.command.is_empty());

        p.command = vec!["spotify".to_string()];
        validate_profile(&p).expect("flatpak with HostFiltered validates");

        let dup = parse_profile_kdl(
            "dup",
            "flatpak \"com.spotify.Client\"\nflatpak \"org.gimp.GIMP\"",
        )
        .unwrap_err();
        assert!(matches!(dup, ProfileError::DuplicateDirective(ref d) if d == "flatpak"));

        let too_long = format!("com.{}", "a".repeat(252));
        assert_eq!(too_long.len(), 256);
        for bad_id in [
            "",
            "nodot",
            ".leading.dot",
            "trailing.dot.",
            "double..dot",
            "bad/slash",
            "bad space",
            "com.example.App$",
            &too_long,
        ] {
            assert!(
                matches!(
                    validate_flatpak_app_id(bad_id),
                    Err(ProfileError::InvalidValue {
                        field: "flatpak",
                        ..
                    })
                ),
                "expected InvalidValue for `{bad_id}`"
            );
            let kdl_err = parse_profile_kdl("bad", &format!("flatpak \"{bad_id}\"")).unwrap_err();
            assert!(matches!(
                kdl_err,
                ProfileError::InvalidValue {
                    field: "flatpak",
                    ..
                }
            ));
        }

        let mut custom_combo = Profile::with_defaults("combo");
        custom_combo.command = vec!["spotify".to_string()];
        custom_combo.flatpak = Some("com.spotify.Client".to_string());
        custom_combo.rootfs = RootfsMode::Custom(PathBuf::from("/var/lib/microbox/alpine"));
        let err = validate_profile(&custom_combo).unwrap_err();
        assert!(matches!(
            err,
            ProfileError::InvalidValue {
                field: "flatpak",
                ..
            }
        ));
    }

    #[cfg(feature = "kdl")]
    #[test]
    fn kdl_allow_lan_parses_and_requires_internet_network() {
        let p = parse_profile_kdl(
            "lan-box",
            r#"
                command "/usr/bin/sh"
                allow-lan #true
            "#,
        )
        .expect("allow-lan #true parses");
        assert!(p.allow_lan);
        validate_profile(&p).expect("allow-lan #true validates with default network internet");

        let p_off = parse_profile_kdl(
            "lan-off",
            r#"
                command "/usr/bin/sh"
                allow-lan #false
            "#,
        )
        .expect("allow-lan #false parses");
        assert!(!p_off.allow_lan);

        let mut none_lan = parse_profile_kdl(
            "none-lan",
            r#"
                command "/usr/bin/sh"
                network "none"
                allow-lan #true
            "#,
        )
        .expect("network none + allow-lan parses before validation");
        assert!(matches!(
            validate_profile(&none_lan),
            Err(ProfileError::InvalidValue {
                field: "allow-lan",
                ..
            })
        ));

        none_lan.network = NetworkMode::Allowlist;
        none_lan.allow_hosts = vec!["example.com".to_string()];
        assert!(matches!(
            validate_profile(&none_lan),
            Err(ProfileError::InvalidValue {
                field: "allow-lan",
                ..
            })
        ));
    }

    #[cfg(feature = "kdl")]
    #[test]
    fn kdl_appimage_directive_and_validation() {
        let mut p = parse_profile_kdl(
            "obsidian",
            r#"
                appimage "/opt/apps/Obsidian.AppImage"
                desktop #true
            "#,
        )
        .expect("appimage KDL parses");
        assert_eq!(
            p.appimage.as_deref(),
            Some(Path::new("/opt/apps/Obsidian.AppImage"))
        );
        assert!(p.command.is_empty());

        p.command = vec!["/opt/microbox-appimage/Obsidian.AppImage".to_string()];
        validate_profile(&p).expect("appimage with HostFiltered validates");

        let dup = parse_profile_kdl(
            "dup",
            "appimage \"/opt/apps/A.AppImage\"\nappimage \"/opt/apps/B.AppImage\"",
        )
        .unwrap_err();
        assert!(matches!(dup, ProfileError::DuplicateDirective(ref d) if d == "appimage"));

        for bad in [
            "appimage \"./Obsidian.AppImage\"",
            "appimage \"Obsidian.AppImage\"",
            "appimage \"/opt/apps/../Obsidian.AppImage\"",
            "appimage \"\"",
            "appimage 123",
            "appimage \"/opt/a.AppImage\" \"/opt/b.AppImage\"",
            "appimage \"/opt/a.AppImage\" { child 1; }",
        ] {
            let err = parse_profile_kdl("bad", bad).unwrap_err();
            assert!(
                matches!(
                    err,
                    ProfileError::InvalidValue {
                        field: "appimage",
                        ..
                    }
                ),
                "expected InvalidValue for `{bad}`, got {err:?}"
            );
        }

        let mut flatpak_combo = Profile::with_defaults("combo");
        flatpak_combo.command = vec!["/opt/microbox-appimage/Obsidian.AppImage".to_string()];
        flatpak_combo.appimage = Some(PathBuf::from("/opt/apps/Obsidian.AppImage"));
        flatpak_combo.flatpak = Some("md.obsidian.Obsidian".to_string());
        assert!(matches!(
            validate_profile(&flatpak_combo),
            Err(ProfileError::InvalidValue {
                field: "appimage",
                ..
            })
        ));

        let mut custom_combo = Profile::with_defaults("combo");
        custom_combo.command = vec!["/opt/microbox-appimage/Obsidian.AppImage".to_string()];
        custom_combo.appimage = Some(PathBuf::from("/opt/apps/Obsidian.AppImage"));
        custom_combo.rootfs = RootfsMode::Custom(PathBuf::from("/var/lib/microbox/alpine"));
        assert!(matches!(
            validate_profile(&custom_combo),
            Err(ProfileError::InvalidValue {
                field: "appimage",
                ..
            })
        ));
    }

    #[cfg(feature = "kdl")]
    #[test]
    fn kdl_explicit_gpu_backend_flag_tracks_presence() {
        let (_, omitted) =
            parse_profile_kdl_with_explicit("omitted", "gpu #true\n").expect("omitted parses");
        assert!(!omitted.gpu_backend);

        let (venus_prof, venus_exp) =
            parse_profile_kdl_with_explicit("venus", "gpu #true\ngpu-backend \"venus\"\n")
                .expect("explicit venus parses");
        assert!(venus_exp.gpu_backend);
        assert_eq!(venus_prof.gpu_backend, GpuBackend::Venus);

        let (drm_prof, drm_exp) =
            parse_profile_kdl_with_explicit("drm", "gpu #true\ngpu-backend \"drm\"\n")
                .expect("explicit drm parses");
        assert!(drm_exp.gpu_backend);
        assert_eq!(drm_prof.gpu_backend, GpuBackend::Drm);
    }
}
