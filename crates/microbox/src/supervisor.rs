use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use microbox_core::{
    FlatpakExtensionMount, GUEST_GRANTS_DIR, GUEST_HOST_USR_DIR, GUEST_NET_GATEWAY, GUEST_NET_IP,
    GUEST_NET_MASK, GUEST_PROXY_PORT, GUEST_SHIM_BIN_DIR, GUEST_USER_SHARE_DIR,
    GuestLaunchConfig, GuestMount, GuestNetworkConfig, MountAccess, NetworkMode, Profile,
    RootfsMode, SANDBOX_GID, SANDBOX_HOME, SANDBOX_UID, ThemeSnapshot, VSOCK_PROXY_PORT,
    VmmFsShare, VmmLaunchSpec, VmmNetConfig,
};

#[derive(Debug, thiserror::Error)]
pub enum SupervisorError {
    #[error("profile error: {0}")]
    Profile(#[from] microbox_core::ProfileError),
    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
    #[error("binary not found: {0}")]
    BinaryNotFound(String),
    #[error("invalid host path `{0}`: does not exist or is not a directory")]
    InvalidHostDir(PathBuf),
    #[error("no running session for profile `{0}`")]
    SessionNotRunning(String),
    #[error("session protocol error: {0}")]
    Protocol(String),
    #[error("timed out waiting for session `{0}` to start")]
    SessionStartupTimeout(String),
}

#[derive(Debug, Clone, Default)]
pub struct HostEtcPaths {
    pub pki_ca_trust: Option<PathBuf>,
    pub pki_tls_certs: Option<PathBuf>,
    pub ssl_certs: Option<PathBuf>,
    pub ca_certificates: Option<PathBuf>,
    pub fonts: Option<PathBuf>,
    pub ld_so_cache: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct HostUserSharePaths {
    pub fonts: Option<PathBuf>,
    pub themes: Option<PathBuf>,
    pub icons: Option<PathBuf>,
}

/// Probes optional host `$XDG_DATA_HOME` (or `$HOME/.local/share`) `{fonts,themes,icons}` directories.
pub fn probe_host_user_share() -> HostUserSharePaths {
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|home| home.join(".local").join("share"))
        });

    let Some(data_home) = data_home else {
        return HostUserSharePaths::default();
    };

    let dir_if_exists = |name: &str| {
        let path = data_home.join(name);
        path.is_dir().then_some(path)
    };

    HostUserSharePaths {
        fonts: dir_if_exists("fonts"),
        themes: dir_if_exists("themes"),
        icons: dir_if_exists("icons"),
    }
}

pub(crate) fn io_err(context: impl Into<String>, source: io::Error) -> SupervisorError {
    SupervisorError::Io {
        context: context.into(),
        source,
    }
}

fn require_host_dir(path: &Path) -> Result<(), SupervisorError> {
    if !path.is_dir() {
        return Err(SupervisorError::InvalidHostDir(path.to_path_buf()));
    }
    Ok(())
}

/// Probes host `/etc` paths needed for `HostFiltered` rootfs mode.
pub fn probe_host_etc() -> HostEtcPaths {
    let dir_if_exists = |p: &str| {
        let path = Path::new(p);
        path.is_dir().then(|| path.to_path_buf())
    };
    let file_if_exists = |p: &str| {
        let path = Path::new(p);
        path.is_file().then(|| path.to_path_buf())
    };

    HostEtcPaths {
        pki_ca_trust: dir_if_exists("/etc/pki/ca-trust"),
        pki_tls_certs: dir_if_exists("/etc/pki/tls/certs"),
        ssl_certs: dir_if_exists("/etc/ssl/certs"),
        ca_certificates: dir_if_exists("/etc/ca-certificates"),
        fonts: dir_if_exists("/etc/fonts"),
        ld_so_cache: file_if_exists("/etc/ld.so.cache"),
    }
}

/// Probes `/etc/localtime` on the host and normalizes it if it points into `usr/share/zoneinfo/`.
pub fn probe_host_timezone_link() -> Option<String> {
    let target = fs::read_link("/etc/localtime").ok()?;
    normalize_timezone_link(&target)
}

/// Normalizes a host `/etc/localtime` symlink target (e.g. `../usr/share/zoneinfo/Europe/Paris`)
/// into `/usr/share/zoneinfo/...`, returning `None` if it does not reference `usr/share/zoneinfo/`.
pub fn normalize_timezone_link(raw_target: &Path) -> Option<String> {
    let raw = raw_target.to_str()?;
    let marker = "usr/share/zoneinfo/";
    let idx = raw.find(marker)?;
    let tail = &raw[idx + marker.len()..];
    if tail.is_empty()
        || tail
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }
    Some(format!("/{marker}{tail}"))
}

fn is_valid_machine_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn derive_mac_from_machine_id(machine_id: &str) -> Result<[u8; 6], SupervisorError> {
    if !is_valid_machine_id(machine_id) {
        return Err(SupervisorError::Protocol(format!(
            "invalid machine_id `{machine_id}`: expected 32 lowercase hex chars"
        )));
    }
    let bytes = machine_id.as_bytes();
    let mut mac = [0u8; 6];
    for (idx, slot) in mac.iter_mut().enumerate() {
        let hex_pair = std::str::from_utf8(&bytes[idx * 2..idx * 2 + 2]).map_err(|_| {
            SupervisorError::Protocol("machine_id contains non-UTF-8 bytes".to_string())
        })?;
        *slot = u8::from_str_radix(hex_pair, 16).map_err(|_| {
            SupervisorError::Protocol(format!("invalid hex in machine_id `{machine_id}`"))
        })?;
    }
    // Locally administered unicast MAC: bit 1 (0x02) = 1, bit 0 (0x01) = 0.
    mac[0] = (mac[0] & 0xfe) | 0x02;
    Ok(mac)
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn remove_if_exists(path: &Path) -> Result<(), SupervisorError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(
            format!("remove stale file `{}`", path.display()),
            err,
        )),
    }
}

/// Ensures `state_dir` exists and returns its persistent 32-hex-char `machine-id`,
/// generating one from `/dev/urandom` and writing it atomically with mode `0o600` if absent or invalid.
pub fn ensure_machine_id(state_dir: &Path) -> Result<String, SupervisorError> {
    fs::create_dir_all(state_dir).map_err(|e| {
        io_err(
            format!("create state directory `{}`", state_dir.display()),
            e,
        )
    })?;

    let id_path = state_dir.join("machine-id");
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&id_path)
    {
        Ok(file) => {
            let meta = file
                .metadata()
                .map_err(|e| io_err(format!("stat machine-id `{}`", id_path.display()), e))?;
            if meta.file_type().is_file() {
                let mut contents = String::new();
                // Bound read to 64 bytes to prevent unbounded allocation on adversarial files.
                if file.take(64).read_to_string(&mut contents).is_ok() {
                    let trimmed = contents.trim();
                    if is_valid_machine_id(trimmed) {
                        return Ok(trimmed.to_string());
                    }
                }
            }
            remove_if_exists(&id_path)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            remove_if_exists(&id_path)?;
        }
        Err(err) => {
            return Err(io_err(
                format!("read machine-id `{}`", id_path.display()),
                err,
            ));
        }
    }

    let mut entropy = [0u8; 24];
    let mut urandom = File::open("/dev/urandom").map_err(|e| io_err("open /dev/urandom", e))?;
    urandom
        .read_exact(&mut entropy)
        .map_err(|e| io_err("read /dev/urandom", e))?;
    let machine_id = encode_lower_hex(&entropy[..16]);
    let tmp_suffix = encode_lower_hex(&entropy[16..]);

    let tmp_path = state_dir.join(format!(
        ".machine-id.tmp.{}.{}",
        std::process::id(),
        tmp_suffix
    ));
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| {
            io_err(
                format!("create temporary machine-id `{}`", tmp_path.display()),
                e,
            )
        })?;
    tmp_file
        .set_permissions(Permissions::from_mode(0o600))
        .map_err(|e| io_err("set permissions on temporary machine-id", e))?;
    tmp_file
        .write_all(format!("{machine_id}\n").as_bytes())
        .map_err(|e| io_err("write temporary machine-id", e))?;
    tmp_file
        .sync_all()
        .map_err(|e| io_err("sync temporary machine-id", e))?;
    drop(tmp_file);

    fs::rename(&tmp_path, &id_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        io_err(
            format!("rename `{}` to `{}`", tmp_path.display(), id_path.display()),
            e,
        )
    })?;

    Ok(machine_id)
}

/// Ensures `state_dir` exists (`0o700`) and returns the path to its persistent 32-byte
/// `secrets.key` (`0o600`), generating one from `/dev/urandom` if absent, invalid, or a symlink.
pub fn ensure_secrets_key(state_dir: &Path) -> Result<PathBuf, SupervisorError> {
    fs::create_dir_all(state_dir).map_err(|e| {
        io_err(
            format!("create state directory `{}`", state_dir.display()),
            e,
        )
    })?;
    fs::set_permissions(state_dir, Permissions::from_mode(0o700)).map_err(|e| {
        io_err(
            format!("set permissions on state directory `{}`", state_dir.display()),
            e,
        )
    })?;

    let key_path = state_dir.join("secrets.key");
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&key_path)
    {
        Ok(file) => {
            let meta = file
                .metadata()
                .map_err(|e| io_err(format!("stat secrets.key `{}`", key_path.display()), e))?;
            if meta.file_type().is_file() {
                let mut contents = Vec::new();
                // Bound read to 33 bytes to verify exact 32-byte length without unbounded reads.
                if file.take(33).read_to_end(&mut contents).is_ok() && contents.len() == 32 {
                    if meta.permissions().mode() & 0o777 != 0o600 {
                        fs::set_permissions(&key_path, Permissions::from_mode(0o600)).map_err(
                            |e| io_err(format!("chmod secrets.key `{}`", key_path.display()), e),
                        )?;
                    }
                    return Ok(key_path);
                }
            }
            remove_if_exists(&key_path)?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            remove_if_exists(&key_path)?;
        }
        Err(err) => {
            return Err(io_err(
                format!("read secrets.key `{}`", key_path.display()),
                err,
            ));
        }
    }

    let mut entropy = [0u8; 40];
    let mut urandom = File::open("/dev/urandom").map_err(|e| io_err("open /dev/urandom", e))?;
    urandom
        .read_exact(&mut entropy)
        .map_err(|e| io_err("read /dev/urandom", e))?;
    let key_bytes = &entropy[..32];
    let tmp_suffix = encode_lower_hex(&entropy[32..]);

    let tmp_path = state_dir.join(format!(
        ".secrets.key.tmp.{}.{}",
        std::process::id(),
        tmp_suffix
    ));
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| {
            io_err(
                format!("create temporary secrets.key `{}`", tmp_path.display()),
                e,
            )
        })?;
    tmp_file
        .set_permissions(Permissions::from_mode(0o600))
        .map_err(|e| io_err("set permissions on temporary secrets.key", e))?;
    tmp_file
        .write_all(key_bytes)
        .map_err(|e| io_err("write temporary secrets.key", e))?;
    tmp_file
        .sync_all()
        .map_err(|e| io_err("sync temporary secrets.key", e))?;
    drop(tmp_file);

    fs::rename(&tmp_path, &key_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        io_err(
            format!("rename `{}` to `{}`", tmp_path.display(), key_path.display()),
            e,
        )
    })?;

    Ok(key_path)
}

fn merge_colon_paths(prefixes: &[&str], existing: Option<&str>) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for &entry in prefixes {
        if !entry.is_empty() && !parts.contains(&entry) {
            parts.push(entry);
        }
    }
    if let Some(existing) = existing {
        for entry in existing.split(':') {
            if !entry.is_empty() && !parts.contains(&entry) {
                parts.push(entry);
            }
        }
    }
    parts.join(":")
}

fn build_flatpak_env(
    profile: &Profile,
    fp: &crate::flatpak::ResolvedFlatpak,
) -> BTreeMap<String, String> {
    let mut env = fp.env.clone();

    let mut path_prefixes: Vec<&str> = Vec::new();
    if profile.open_uri {
        path_prefixes.push(GUEST_SHIM_BIN_DIR);
    }
    path_prefixes.extend_from_slice(&["/app/bin", "/usr/bin", "/bin"]);
    env.insert(
        "PATH".to_string(),
        merge_colon_paths(&path_prefixes, fp.env.get("PATH").map(String::as_str)),
    );

    let mut ld_prefixes: Vec<&str> = vec!["/app/lib"];
    if fp.gl_default_files.is_some() {
        ld_prefixes.push("/usr/lib/x86_64-linux-gnu/GL/default/lib");
    }
    env.insert(
        "LD_LIBRARY_PATH".to_string(),
        merge_colon_paths(
            &ld_prefixes,
            fp.env.get("LD_LIBRARY_PATH").map(String::as_str),
        ),
    );

    let mut xdg_prefixes: Vec<&str> = Vec::new();
    if profile.user_themes || profile.user_fonts {
        xdg_prefixes.push(GUEST_USER_SHARE_DIR);
    }
    xdg_prefixes.extend_from_slice(&["/app/share", "/usr/share"]);
    env.insert(
        "XDG_DATA_DIRS".to_string(),
        merge_colon_paths(
            &xdg_prefixes,
            fp.env.get("XDG_DATA_DIRS").map(String::as_str),
        ),
    );

    for (key, val) in &profile.env {
        env.insert(key.clone(), val.clone());
    }
    env
}

/// Builds the complete [`VmmLaunchSpec`] for `microbox-vmm` from a validated [`Profile`].
#[allow(clippy::too_many_arguments)]
pub fn build_launch_spec(
    profile: &Profile,
    home_dir: &Path,
    machine_id: &str,
    init_path: PathBuf,
    host_timezone_link: Option<String>,
    host_etc: &HostEtcPaths,
    session_mode: bool,
    vsock_exec_socket: Option<PathBuf>,
    console_log_path: Option<PathBuf>,
    passt_socket: Option<PathBuf>,
    vsock_proxy_socket: Option<PathBuf>,
    wayland_socket: Option<PathBuf>,
    wl_proxy_binary_path: Option<PathBuf>,
    audio_socket: Option<PathBuf>,
    portal_socket: Option<PathBuf>,
    grants_dir: Option<PathBuf>,
    host_theme: Option<ThemeSnapshot>,
    portal_binary_path: Option<PathBuf>,
    xwm_binary_path: Option<PathBuf>,
    host_user_share: &HostUserSharePaths,
    flatpak: Option<&crate::flatpak::ResolvedFlatpak>,
    pw_socket: Option<PathBuf>,
    pw_proxy_binary_path: Option<PathBuf>,
) -> Result<VmmLaunchSpec, SupervisorError> {
    require_host_dir(home_dir)?;

    let mut fs_shares = Vec::new();
    let mut guest_mounts = Vec::new();
    let mut flatpak_extensions = Vec::new();
    let mut ld_so_cache_path = None;
    let mut timezone_link = None;

    match &profile.rootfs {
        RootfsMode::HostFiltered => {
            if let Some(fp) = flatpak {
                require_host_dir(&fp.runtime_files)?;
                require_host_dir(&fp.app_files)?;
                if let Some(ref gl) = fp.gl_default_files {
                    require_host_dir(gl)?;
                }

                fs_shares.push(VmmFsShare {
                    tag: "usr".to_string(),
                    host_path: fp.runtime_files.clone(),
                    read_only: true,
                    fixed_owner: Some((0, 0)),
                    zero_cache: false,
                });
                guest_mounts.push(GuestMount {
                    tag: "usr".to_string(),
                    target: PathBuf::from("/usr"),
                    read_only: true,
                    nosuid: true,
                });

                fs_shares.push(VmmFsShare {
                    tag: "flatpak_app".to_string(),
                    host_path: fp.app_files.clone(),
                    read_only: true,
                    fixed_owner: Some((0, 0)),
                    zero_cache: false,
                });
                guest_mounts.push(GuestMount {
                    tag: "flatpak_app".to_string(),
                    target: PathBuf::from("/app"),
                    read_only: true,
                    nosuid: true,
                });

                if let Some(ref gl) = fp.gl_default_files {
                    fs_shares.push(VmmFsShare {
                        tag: "flatpak_gl".to_string(),
                        host_path: gl.clone(),
                        read_only: true,
                        fixed_owner: Some((0, 0)),
                        zero_cache: false,
                    });
                    guest_mounts.push(GuestMount {
                        tag: "flatpak_gl".to_string(),
                        target: PathBuf::from("/usr/lib/x86_64-linux-gnu/GL/default"),
                        read_only: true,
                        nosuid: true,
                    });
                }

                for (idx, ext) in fp
                    .extensions
                    .iter()
                    .take(crate::flatpak::MAX_FLATPAK_EXTENSIONS)
                    .enumerate()
                {
                    require_host_dir(&ext.host_files)?;
                    let tag = format!("fp_ext_{idx}");
                    fs_shares.push(VmmFsShare {
                        tag: tag.clone(),
                        host_path: ext.host_files.clone(),
                        read_only: true,
                        fixed_owner: Some((0, 0)),
                        zero_cache: false,
                    });
                    flatpak_extensions.push(FlatpakExtensionMount {
                        tag,
                        guest_rel_dir: ext.guest_rel_dir.clone(),
                        mount_under_app: ext.mount_under_app,
                        is_gl_dir: ext.is_gl_dir,
                    });
                }

                let needs_host_daemons = profile.wayland
                    || profile.open_uri
                    || profile.notifications
                    || profile.file_chooser
                    || profile.xwayland;
                if needs_host_daemons {
                    let host_usr = PathBuf::from("/usr");
                    if host_usr.is_dir() {
                        fs_shares.push(VmmFsShare {
                            tag: "host_usr".to_string(),
                            host_path: host_usr,
                            read_only: true,
                            fixed_owner: Some((0, 0)),
                            zero_cache: false,
                        });
                        guest_mounts.push(GuestMount {
                            tag: "host_usr".to_string(),
                            target: PathBuf::from(GUEST_HOST_USR_DIR),
                            read_only: true,
                            nosuid: true,
                        });
                    }
                }

                timezone_link = host_timezone_link;
            } else {
                let usr_path = PathBuf::from("/usr");
                require_host_dir(&usr_path)?;
                fs_shares.push(VmmFsShare {
                    tag: "usr".to_string(),
                    host_path: usr_path.clone(),
                    read_only: true,
                    fixed_owner: Some((0, 0)),
                    zero_cache: false,
                });
                guest_mounts.push(GuestMount {
                    tag: "usr".to_string(),
                    target: usr_path,
                    read_only: true,
                    nosuid: true,
                });

                for (tag, host_opt, guest_target) in [
                    ("pki-ca-trust", &host_etc.pki_ca_trust, "/etc/pki/ca-trust"),
                    (
                        "pki-tls-certs",
                        &host_etc.pki_tls_certs,
                        "/etc/pki/tls/certs",
                    ),
                    ("etc-ssl-certs", &host_etc.ssl_certs, "/etc/ssl/certs"),
                    (
                        "etc-ca-certificates",
                        &host_etc.ca_certificates,
                        "/etc/ca-certificates",
                    ),
                    ("etc-fonts", &host_etc.fonts, "/etc/fonts"),
                ] {
                    if let Some(host_path) = host_opt {
                        fs_shares.push(VmmFsShare {
                            tag: tag.to_string(),
                            host_path: host_path.clone(),
                            read_only: true,
                            fixed_owner: Some((0, 0)),
                            zero_cache: false,
                        });
                        guest_mounts.push(GuestMount {
                            tag: tag.to_string(),
                            target: PathBuf::from(guest_target),
                            read_only: true,
                            nosuid: true,
                        });
                    }
                }

                ld_so_cache_path = host_etc.ld_so_cache.clone();
                timezone_link = host_timezone_link;
            }
        }
        RootfsMode::Custom(rootfs_path) => {
            if flatpak.is_some() {
                return Err(SupervisorError::Protocol(
                    "flatpak cannot be combined with a custom rootfs".to_string(),
                ));
            }
            require_host_dir(rootfs_path)?;
            // `rootfs` is mounted as `/newroot` directly by guest init, so it goes only in `fs_shares`.
            fs_shares.push(VmmFsShare {
                tag: "rootfs".to_string(),
                host_path: rootfs_path.clone(),
                read_only: false,
                fixed_owner: None,
                zero_cache: false,
            });
        }
    }

    fs_shares.push(VmmFsShare {
        tag: "home".to_string(),
        host_path: home_dir.to_path_buf(),
        read_only: false,
        fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
        zero_cache: false,
    });
    guest_mounts.push(GuestMount {
        tag: "home".to_string(),
        target: PathBuf::from(SANDBOX_HOME),
        read_only: false,
        nosuid: true,
    });

    let mut sorted_mounts: Vec<_> = profile.mounts.iter().collect();
    sorted_mounts.sort_by_key(|m| m.guest.components().count());

    for (idx, mount) in sorted_mounts.into_iter().enumerate() {
        require_host_dir(&mount.host)?;
        let tag = format!("mnt-{idx}");
        let read_only = mount.access == MountAccess::Ro;
        fs_shares.push(VmmFsShare {
            tag: tag.clone(),
            host_path: mount.host.clone(),
            read_only,
            fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
            zero_cache: false,
        });
        guest_mounts.push(GuestMount {
            tag,
            target: mount.guest.clone(),
            read_only,
            nosuid: true,
        });
    }

    for (enabled, path_opt, tag, subdir) in [
        (profile.user_fonts, &host_user_share.fonts, "user-fonts", "fonts"),
        (profile.user_themes, &host_user_share.themes, "user-themes", "themes"),
        (profile.user_themes, &host_user_share.icons, "user-icons", "icons"),
    ] {
        if enabled && let Some(host_path) = path_opt {
            fs_shares.push(VmmFsShare {
                tag: tag.to_string(),
                host_path: host_path.clone(),
                read_only: true,
                fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
                zero_cache: false,
            });
            guest_mounts.push(GuestMount {
                tag: tag.to_string(),
                target: PathBuf::from(GUEST_USER_SHARE_DIR).join(subdir),
                read_only: true,
                nosuid: true,
            });
        }
    }

    if profile.audio != audio_socket.is_some() {
        return Err(SupervisorError::Protocol(
            "audio_socket must be provided if and only if audio is enabled".to_string(),
        ));
    }
    let portal_enabled = profile.open_uri || profile.notifications || profile.file_chooser;
    let dbus_portal_enabled = profile.wayland || portal_enabled;
    if dbus_portal_enabled != portal_socket.is_some() {
        return Err(SupervisorError::Protocol(
            "portal_socket must be provided if and only if wayland or a portal bridge is enabled"
                .to_string(),
        ));
    }
    if dbus_portal_enabled != portal_binary_path.is_some() {
        return Err(SupervisorError::Protocol(
            "portal_binary_path must be provided if and only if wayland or a portal bridge is enabled"
                .to_string(),
        ));
    }
    if profile.xwayland != xwm_binary_path.is_some() {
        return Err(SupervisorError::Protocol(
            "xwm_binary_path must be provided if and only if xwayland is enabled".to_string(),
        ));
    }
    if (profile.camera || profile.screen_cast) != pw_socket.is_some() {
        return Err(SupervisorError::Protocol(
            "pw_socket must be provided if and only if camera or screen_cast is enabled"
                .to_string(),
        ));
    }
    if (profile.camera || profile.screen_cast) != pw_proxy_binary_path.is_some() {
        return Err(SupervisorError::Protocol(
            "pw_proxy_binary_path must be provided if and only if camera or screen_cast is enabled"
                .to_string(),
        ));
    }
    if profile.file_chooser != grants_dir.is_some() {
        return Err(SupervisorError::Protocol(
            "grants_dir must be provided if and only if file_chooser is enabled".to_string(),
        ));
    }
    if let Some(ref grants_path) = grants_dir
        && profile.file_chooser
    {
        fs_shares.push(VmmFsShare {
            tag: "grants".to_string(),
            host_path: grants_path.clone(),
            read_only: false,
            fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
            zero_cache: true,
        });
        guest_mounts.push(GuestMount {
            tag: "grants".to_string(),
            target: PathBuf::from(GUEST_GRANTS_DIR),
            read_only: false,
            nosuid: true,
        });
    }

    let (network, net, vsock_proxy_socket) = match profile.network {
        NetworkMode::None => (GuestNetworkConfig::None, None, None),
        NetworkMode::Internet => {
            let Some(passt_socket) = passt_socket else {
                return Err(SupervisorError::Protocol(
                    "passt_socket must be provided for network mode \"internet\"".to_string(),
                ));
            };
            let mac = derive_mac_from_machine_id(machine_id)?;
            (
                GuestNetworkConfig::StaticIpv4 {
                    ip: GUEST_NET_IP,
                    netmask: GUEST_NET_MASK,
                    gateway: GUEST_NET_GATEWAY,
                    dns: GUEST_NET_GATEWAY,
                },
                Some(VmmNetConfig {
                    passt_socket,
                    mac,
                    allow_lan: profile.allow_lan,
                }),
                None,
            )
        }
        NetworkMode::Allowlist => {
            let Some(proxy_socket) = vsock_proxy_socket else {
                return Err(SupervisorError::Protocol(
                    "vsock_proxy_socket must be provided for network mode \"allowlist\""
                        .to_string(),
                ));
            };
            (
                GuestNetworkConfig::AllowlistProxy {
                    listen_port: GUEST_PROXY_PORT,
                    vsock_port: VSOCK_PROXY_PORT,
                },
                None,
                Some(proxy_socket),
            )
        }
    };

    let (wayland_socket, wl_proxy_binary_path) = if profile.wayland {
        let Some(wayland_socket) = wayland_socket else {
            return Err(SupervisorError::Protocol(
                "wayland_socket must be provided when wayland is enabled".to_string(),
            ));
        };
        let Some(wl_proxy_binary_path) = wl_proxy_binary_path else {
            return Err(SupervisorError::Protocol(
                "wl_proxy_binary_path must be provided when wayland is enabled".to_string(),
            ));
        };
        (Some(wayland_socket), Some(wl_proxy_binary_path))
    } else {
        (None, None)
    };

    let guest_env = match flatpak {
        Some(fp) => build_flatpak_env(profile, fp),
        None => profile.env.clone(),
    };

    let guest_config = GuestLaunchConfig {
        rootfs_mode: profile.rootfs.clone(),
        hostname: profile.name.clone(),
        machine_id: machine_id.to_string(),
        command: profile.command.clone(),
        workdir: profile
            .workdir
            .clone()
            .unwrap_or_else(|| PathBuf::from(SANDBOX_HOME)),
        env: guest_env,
        uid: SANDBOX_UID,
        gid: SANDBOX_GID,
        mounts: guest_mounts,
        timezone_link,
        has_ld_so_cache: ld_so_cache_path.is_some(),
        session_mode,
        network,
        wayland: profile.wayland,
        gpu: profile.gpu,
        gpu_backend: profile.gpu_backend,
        clipboard: profile.clipboard,
        audio: profile.audio,
        open_uri: profile.open_uri,
        notifications: profile.notifications,
        file_chooser: profile.file_chooser,
        theme: if profile.wayland { host_theme } else { None },
        user_fonts: profile.user_fonts,
        user_themes: profile.user_themes,
        xwayland: profile.xwayland,
        camera: profile.camera,
        screen_cast: profile.screen_cast,
        host_lang: std::env::var("LANG").ok().filter(|v| !v.is_empty()),
        host_current_desktop: std::env::var("XDG_CURRENT_DESKTOP")
            .ok()
            .filter(|v| !v.is_empty()),
        flatpak_extensions,
        flatpak_app_id: flatpak.map(|fp| fp.app_id.clone()),
    };

    Ok(VmmLaunchSpec {
        vcpus: profile.vcpus,
        memory_mib: profile.memory_mib,
        init_binary_path: init_path,
        ld_so_cache_path,
        guest_config,
        fs_shares,
        vsock_exec_socket,
        console_log_path,
        net,
        vsock_proxy_socket,
        wayland_socket,
        wl_proxy_binary_path,
        gpu_drm: profile.gpu,
        gpu_backend: profile.gpu_backend,
        vsock_audio_socket: audio_socket,
        vsock_portal_socket: portal_socket,
        grants_dir,
        portal_binary_path,
        xwm_binary_path,
        pw_socket,
        pw_proxy_binary_path,
        secrets_key_path: None,
    })
}

pub(crate) fn create_spec_memfd(spec: &VmmLaunchSpec) -> Result<OwnedFd, SupervisorError> {
    let spec_bytes = serde_json::to_vec(spec).map_err(|e| {
        io_err(
            "serialize VmmLaunchSpec",
            io::Error::new(io::ErrorKind::InvalidData, e),
        )
    })?;

    // Inheritable across exec (no MFD_CLOEXEC) so `microbox-vmm --spec-fd <fd>` can read it.
    let raw_fd = unsafe { libc::memfd_create(c"microbox-spec".as_ptr(), 0) };
    if raw_fd < 0 {
        return Err(io_err("memfd_create", io::Error::last_os_error()));
    }

    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    file.write_all(&spec_bytes)
        .map_err(|e| io_err("write spec memfd", e))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| io_err("seek spec memfd", e))?;

    let fd_num = file.into_raw_fd();
    Ok(unsafe { OwnedFd::from_raw_fd(fd_num) })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use microbox_core::{ClipboardPolicy, GpuBackend, MountSpec, NetworkMode};

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicI32 = AtomicI32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "microbox-{prefix}-{}-{nanos}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn normalize_timezone_link_handles_relative_and_absolute_paths() {
        assert_eq!(
            normalize_timezone_link(Path::new("../usr/share/zoneinfo/Europe/Paris")),
            Some("/usr/share/zoneinfo/Europe/Paris".to_string())
        );
        assert_eq!(
            normalize_timezone_link(Path::new("../../usr/share/zoneinfo/America/New_York")),
            Some("/usr/share/zoneinfo/America/New_York".to_string())
        );
        assert_eq!(
            normalize_timezone_link(Path::new("/usr/share/zoneinfo/UTC")),
            Some("/usr/share/zoneinfo/UTC".to_string())
        );
        assert_eq!(
            normalize_timezone_link(Path::new("/etc/localtime.custom")),
            None
        );
        assert_eq!(
            normalize_timezone_link(Path::new("../usr/share/zoneinfo/")),
            None
        );
        assert_eq!(
            normalize_timezone_link(Path::new("../usr/share/zoneinfo/Europe/../UTC")),
            None
        );
    }

    #[test]
    fn ensure_machine_id_creates_persists_and_validates_32_hex() {
        let dir = TempDir::new("machine-id");
        let state = dir.path().join("state-profile");

        let first = ensure_machine_id(&state).expect("create machine-id");
        assert!(is_valid_machine_id(&first));

        let id_path = state.join("machine-id");
        let mode = fs::metadata(&id_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let second = ensure_machine_id(&state).expect("reload persisted machine-id");
        assert_eq!(second, first);

        // Corrupt the persisted file and confirm it gets regenerated with valid 32-hex.
        fs::write(&id_path, "INVALID_SHORT_ID\n").expect("overwrite corrupt id");
        let regenerated = ensure_machine_id(&state).expect("regenerate corrupt machine-id");
        assert!(is_valid_machine_id(&regenerated));
        assert_ne!(regenerated, "INVALID_SHORT_ID");
    }

    #[test]
    fn ensure_machine_id_does_not_follow_preplanted_symlink_and_replaces_it() {
        let dir = TempDir::new("machine-id-symlink");
        let state = dir.path().join("state-profile");
        fs::create_dir_all(&state).expect("create state dir");

        let target = dir.path().join("target-machine-id");
        let target_contents = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
        fs::write(&target, target_contents).expect("write dummy target");

        let id_path = state.join("machine-id");
        std::os::unix::fs::symlink(&target, &id_path).expect("plant symlink");

        let generated = ensure_machine_id(&state).expect("replace symlinked machine-id");
        assert!(is_valid_machine_id(&generated));
        assert_ne!(generated, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

        let meta = fs::symlink_metadata(&id_path).expect("symlink_metadata");
        assert!(
            meta.file_type().is_file(),
            "machine-id must be a regular file, not a symlink"
        );
        assert_eq!(
            fs::read_to_string(&target).expect("read target"),
            target_contents
        );
    }

    #[test]
    fn ensure_secrets_key_creates_0600_32_byte_key_and_replaces_symlink() {
        let dir = TempDir::new("secrets-key");
        let state = dir.path().join("state-profile");

        let first_path = ensure_secrets_key(&state).expect("create secrets.key");
        assert_eq!(first_path, state.join("secrets.key"));

        let dir_mode = fs::metadata(&state).expect("state metadata").permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        let key_mode = fs::metadata(&first_path).expect("key metadata").permissions().mode() & 0o777;
        assert_eq!(key_mode, 0o600);

        let first_bytes = fs::read(&first_path).expect("read secrets.key");
        assert_eq!(first_bytes.len(), 32);

        fs::set_permissions(&first_path, Permissions::from_mode(0o644)).expect("loosen mode");
        let second_path = ensure_secrets_key(&state).expect("reload persisted secrets.key");
        assert_eq!(second_path, first_path);
        assert_eq!(
            fs::metadata(&first_path).expect("key metadata").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read(&first_path).expect("re-read"), first_bytes);

        // Corrupt the persisted file length and confirm it gets regenerated.
        fs::write(&first_path, [0xaa; 16]).expect("overwrite short key");
        let regenerated_path = ensure_secrets_key(&state).expect("regenerate short secrets.key");
        assert_eq!(regenerated_path, first_path);
        let regenerated_bytes = fs::read(&first_path).expect("read regenerated");
        assert_eq!(regenerated_bytes.len(), 32);

        // Preplanted symlink must not be followed and must be replaced with a regular 0o600 file.
        fs::remove_file(&first_path).expect("remove key before symlink test");
        let target = dir.path().join("target-secrets-key");
        let target_contents = [0x55u8; 32];
        fs::write(&target, target_contents).expect("write dummy target");
        std::os::unix::fs::symlink(&target, &first_path).expect("plant symlink");

        let replaced_path = ensure_secrets_key(&state).expect("replace symlinked secrets.key");
        assert_eq!(replaced_path, first_path);
        let meta = fs::symlink_metadata(&first_path).expect("symlink_metadata");
        assert!(meta.file_type().is_file(), "secrets.key must be a regular file");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&first_path).expect("read replaced").len(), 32);
        assert_eq!(fs::read(&target).expect("read target"), target_contents);
    }

    #[test]
    fn build_launch_spec_host_filtered_enforces_ro_usr_and_no_private_tls() {
        let tmp = TempDir::new("host-filtered");
        let home = tmp.path().join("home");
        let parent_ws = tmp.path().join("ws");
        let nested_ws = tmp.path().join("ws-sub");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&parent_ws).unwrap();
        fs::create_dir_all(&nested_ws).unwrap();

        let mut env = BTreeMap::new();
        env.insert("RUST_LOG".to_string(), "info".to_string());

        let profile = Profile {
            name: "cli-box".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: Some(PathBuf::from("/workspace")),
            vcpus: 4,
            memory_mib: 4096,
            rootfs: RootfsMode::HostFiltered,
            flatpak: None,
            appimage: None,
            home: Some(home.clone()),
            mounts: vec![
                // Intentionally nested before parent to test sorting.
                MountSpec {
                    host: nested_ws.clone(),
                    guest: PathBuf::from("/workspace/sub/dir"),
                    access: MountAccess::Ro,
                },
                MountSpec {
                    host: parent_ws.clone(),
                    guest: PathBuf::from("/workspace"),
                    access: MountAccess::Rw,
                },
            ],
            env,
            network: NetworkMode::None,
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
        };

        let host_etc = HostEtcPaths {
            pki_ca_trust: Some(PathBuf::from("/etc/pki/ca-trust")),
            pki_tls_certs: Some(PathBuf::from("/etc/pki/tls/certs")),
            ssl_certs: Some(PathBuf::from("/etc/ssl/certs")),
            ca_certificates: Some(PathBuf::from("/etc/ca-certificates")),
            fonts: Some(PathBuf::from("/etc/fonts")),
            ld_so_cache: Some(PathBuf::from("/etc/ld.so.cache")),
        };

        let spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            Some("/usr/share/zoneinfo/Europe/Paris".to_string()),
            &host_etc,
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("build HostFiltered spec");

        assert_eq!(spec.vcpus, 4);
        assert_eq!(spec.memory_mib, 4096);
        assert_eq!(
            spec.ld_so_cache_path,
            Some(PathBuf::from("/etc/ld.so.cache"))
        );
        assert!(spec.guest_config.has_ld_so_cache);
        assert_eq!(
            spec.guest_config.timezone_link.as_deref(),
            Some("/usr/share/zoneinfo/Europe/Paris")
        );

        let usr_share = spec
            .fs_shares
            .iter()
            .find(|s| s.tag == "usr")
            .expect("usr share");
        assert!(usr_share.read_only);
        assert_eq!(usr_share.fixed_owner, Some((0, 0)));

        let usr_mount = spec
            .guest_config
            .mounts
            .iter()
            .find(|m| m.tag == "usr")
            .expect("usr guest mount");
        assert!(usr_mount.read_only);
        assert!(usr_mount.nosuid);
        assert_eq!(usr_mount.target, PathBuf::from("/usr"));

        // Verify TLS trust shares are RO and private TLS / host secrets are never shared.
        for (tag, target) in [
            ("pki-ca-trust", "/etc/pki/ca-trust"),
            ("pki-tls-certs", "/etc/pki/tls/certs"),
            ("etc-ssl-certs", "/etc/ssl/certs"),
            ("etc-ca-certificates", "/etc/ca-certificates"),
            ("etc-fonts", "/etc/fonts"),
        ] {
            let share = spec
                .fs_shares
                .iter()
                .find(|s| s.tag == tag)
                .unwrap_or_else(|| panic!("missing share {tag}"));
            assert!(share.read_only);
            assert_eq!(share.fixed_owner, Some((0, 0)));

            let mount = spec
                .guest_config
                .mounts
                .iter()
                .find(|m| m.tag == tag)
                .unwrap_or_else(|| panic!("missing guest mount {tag}"));
            assert!(mount.read_only);
            assert!(mount.nosuid);
            assert_eq!(mount.target, PathBuf::from(target));
        }
        assert!(
            !spec
                .fs_shares
                .iter()
                .any(|s| s.host_path.starts_with("/etc/pki/tls/private")
                    || s.host_path == Path::new("/etc/pki/tls")
                    || s.host_path == Path::new("/etc/shadow")
                    || s.host_path == Path::new("/etc/machine-id")
                    || s.host_path == Path::new("/var")
                    || s.host_path == Path::new("/run"))
        );

        let home_share = spec
            .fs_shares
            .iter()
            .find(|s| s.tag == "home")
            .expect("home share");
        assert!(!home_share.read_only);
        assert_eq!(home_share.fixed_owner, Some((SANDBOX_UID, SANDBOX_GID)));

        // Parent mount `/workspace` must precede nested `/workspace/sub/dir`.
        let user_mounts: Vec<_> = spec
            .guest_config
            .mounts
            .iter()
            .filter(|m| m.tag.starts_with("mnt-"))
            .collect();
        assert_eq!(user_mounts.len(), 2);
        assert_eq!(user_mounts[0].tag, "mnt-0");
        assert_eq!(user_mounts[0].target, PathBuf::from("/workspace"));
        assert!(!user_mounts[0].read_only);
        assert!(user_mounts[0].nosuid);
        assert_eq!(user_mounts[1].tag, "mnt-1");
        assert_eq!(user_mounts[1].target, PathBuf::from("/workspace/sub/dir"));
        assert!(user_mounts[1].read_only);
        assert!(user_mounts[1].nosuid);
    }

    #[test]
    fn build_launch_spec_custom_rootfs_omits_rootfs_from_guest_mounts() {
        let tmp = TempDir::new("custom-rootfs");
        let rootfs = tmp.path().join("alpine-rootfs");
        let home = tmp.path().join("home");
        fs::create_dir_all(&rootfs).unwrap();
        fs::create_dir_all(&home).unwrap();

        let profile = Profile {
            name: "alpine".to_string(),
            command: vec!["/bin/sh".to_string()],
            workdir: None,
            vcpus: 2,
            memory_mib: 1024,
            rootfs: RootfsMode::Custom(rootfs.clone()),
            flatpak: None,
            appimage: None,
            home: Some(home.clone()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            network: NetworkMode::None,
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
        };

        let host_etc = HostEtcPaths {
            pki_ca_trust: Some(PathBuf::from("/etc/pki/ca-trust")),
            pki_tls_certs: Some(PathBuf::from("/etc/pki/tls/certs")),
            ssl_certs: None,
            ca_certificates: None,
            fonts: Some(PathBuf::from("/etc/fonts")),
            ld_so_cache: Some(PathBuf::from("/etc/ld.so.cache")),
        };

        let spec = build_launch_spec(
            &profile,
            &home,
            "fedcba9876543210fedcba9876543210",
            PathBuf::from("/opt/microbox/microbox-init"),
            Some("/usr/share/zoneinfo/UTC".to_string()),
            &host_etc,
            true,
            Some(PathBuf::from("/run/user/1000/microbox/alpine.vsock")),
            Some(PathBuf::from("/run/user/1000/microbox/alpine.log")),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("build Custom rootfs spec");
        assert!(spec.guest_config.session_mode);
        assert_eq!(
            spec.vsock_exec_socket,
            Some(PathBuf::from("/run/user/1000/microbox/alpine.vsock"))
        );
        assert_eq!(
            spec.console_log_path,
            Some(PathBuf::from("/run/user/1000/microbox/alpine.log"))
        );

        let rootfs_share = spec
            .fs_shares
            .iter()
            .find(|s| s.tag == "rootfs")
            .expect("rootfs share in fs_shares");
        assert_eq!(rootfs_share.host_path, rootfs);
        assert!(!rootfs_share.read_only);
        assert_eq!(rootfs_share.fixed_owner, None);

        assert!(
            !spec.guest_config.mounts.iter().any(|m| m.tag == "rootfs"),
            "rootfs must NOT appear in guest_config.mounts"
        );
        assert!(
            !spec.guest_config.mounts.iter().any(|m| m.tag == "usr"),
            "HostFiltered shares must not appear in Custom mode"
        );
        assert_eq!(spec.ld_so_cache_path, None);
        assert!(!spec.guest_config.has_ld_so_cache);
        assert_eq!(spec.guest_config.flatpak_app_id, None);
        assert_eq!(spec.guest_config.workdir, PathBuf::from(SANDBOX_HOME));

        let home_mount = spec
            .guest_config
            .mounts
            .iter()
            .find(|m| m.tag == "home")
            .expect("home guest mount");
        assert_eq!(home_mount.target, PathBuf::from(SANDBOX_HOME));
        assert!(!home_mount.read_only);
        assert!(home_mount.nosuid);

        // Missing host mount dir returns InvalidHostDir.
        let mut missing_mount_profile = profile;
        missing_mount_profile.mounts.push(MountSpec {
            host: tmp.path().join("does-not-exist"),
            guest: PathBuf::from("/workspace"),
            access: MountAccess::Rw,
        });
        assert!(matches!(
            build_launch_spec(
                &missing_mount_profile,
                &home,
                "fedcba9876543210fedcba9876543210",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &host_etc,
                false,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::InvalidHostDir(_))
        ));
    }

    #[test]
    fn create_spec_memfd_writes_inheritable_json_spec_at_offset_zero() {
        let tmp = TempDir::new("spec-memfd");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let profile = Profile {
            name: "vmm-test".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: None,
            vcpus: 2,
            memory_mib: 512,
            rootfs: RootfsMode::HostFiltered,
            flatpak: None,
            appimage: None,
            home: Some(home.clone()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            network: NetworkMode::None,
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
        };
        let spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("vmm-test.vsock")),
            Some(tmp.path().join("vmm-test.log")),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .unwrap();

        let memfd = create_spec_memfd(&spec).expect("create spec memfd");
        let flags = unsafe { libc::fcntl(memfd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0, "fcntl F_GETFD failed");
        assert_eq!(
            flags & libc::FD_CLOEXEC,
            0,
            "spec memfd must be inheritable"
        );

        let file = File::from(memfd);
        let decoded: VmmLaunchSpec = serde_json::from_reader(file).expect("decode memfd spec");
        assert_eq!(decoded, spec);
    }

    #[test]
    fn derive_mac_and_network_modes_validate_inputs() {
        let mac = derive_mac_from_machine_id("0123456789abcdef0123456789abcdef")
            .expect("valid machine_id derives MAC");
        assert_eq!(mac, [0x02, 0x23, 0x45, 0x67, 0x89, 0xab]);
        assert_eq!(mac[0] & 0x03, 0x02);

        for bad in ["short", "0123456789abcdef0123456789abcdez", ""] {
            assert!(
                matches!(
                    derive_mac_from_machine_id(bad),
                    Err(SupervisorError::Protocol(_))
                ),
                "expected Protocol error for `{bad}`"
            );
        }

        let tmp = TempDir::new("net-modes");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let mut internet_profile = Profile::with_defaults("net-inet");
        internet_profile.command = vec!["/usr/bin/id".to_string()];
        internet_profile.network = NetworkMode::Internet;

        assert!(matches!(
            build_launch_spec(
                &internet_profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("a.vsock")),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        let inet_spec = build_launch_spec(
            &internet_profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("a.vsock")),
            None,
            Some(tmp.path().join("a.passt")),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("internet spec");
        assert_eq!(
            inet_spec.guest_config.network,
            GuestNetworkConfig::StaticIpv4 {
                ip: GUEST_NET_IP,
                netmask: GUEST_NET_MASK,
                gateway: GUEST_NET_GATEWAY,
                dns: GUEST_NET_GATEWAY,
            }
        );
        assert_eq!(
            inet_spec.net,
            Some(VmmNetConfig {
                passt_socket: tmp.path().join("a.passt"),
                mac: [0x02, 0x23, 0x45, 0x67, 0x89, 0xab],
                allow_lan: false,
            })
        );
        assert_eq!(inet_spec.vsock_proxy_socket, None);

        let mut allowlist_profile = Profile::with_defaults("net-allow");
        allowlist_profile.command = vec!["/usr/bin/id".to_string()];
        allowlist_profile.network = NetworkMode::Allowlist;
        allowlist_profile.allow_hosts = vec!["api.anthropic.com".to_string()];

        assert!(matches!(
            build_launch_spec(
                &allowlist_profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("b.vsock")),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        let allow_spec = build_launch_spec(
            &allowlist_profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("b.vsock")),
            None,
            None,
            Some(tmp.path().join("b.proxy")),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("allowlist spec");
        assert_eq!(
            allow_spec.guest_config.network,
            GuestNetworkConfig::AllowlistProxy {
                listen_port: GUEST_PROXY_PORT,
                vsock_port: VSOCK_PROXY_PORT,
            }
        );
        assert_eq!(allow_spec.net, None);
        assert_eq!(
            allow_spec.vsock_proxy_socket,
            Some(tmp.path().join("b.proxy"))
        );
    }

    #[test]
    fn build_launch_spec_validates_wayland_fields() {
        let tmp = TempDir::new("wayland-spec");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let mut profile = Profile::with_defaults("wl-box");
        profile.command = vec!["/usr/bin/weston-terminal".to_string()];
        profile.network = NetworkMode::None;
        profile.wayland = true;

        let wl_sock = tmp.path().join("wl-box.wayland");
        let wl_proxy = PathBuf::from("/usr/libexec/microbox-wl-proxy");
        let portal_sock = tmp.path().join("wl-box.portal");
        let portal_bin = PathBuf::from("/opt/microbox/microbox-portal");

        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("wl-box.vsock")),
                None,
                None,
                None,
                None,
                Some(wl_proxy.clone()),
                None,
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("wl-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                None,
                None,
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("wl-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                Some(wl_proxy.clone()),
                None,
                Some(portal_sock.clone()),
                None,
                None,
                None,
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("wl-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                Some(wl_proxy.clone()),
                None,
                None,
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        let xwm_bin = PathBuf::from("/opt/microbox/microbox-xwm");
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("wl-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                Some(wl_proxy.clone()),
                None,
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                Some(xwm_bin.clone()),
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        let enabled_spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("wl-box.vsock")),
            None,
            None,
            None,
            Some(wl_sock.clone()),
            Some(wl_proxy.clone()),
            None,
            Some(portal_sock.clone()),
            None,
            None,
            Some(portal_bin.clone()),
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("wayland enabled spec");
        assert!(enabled_spec.guest_config.wayland);
        assert_eq!(enabled_spec.wayland_socket, Some(wl_sock.clone()));
        assert_eq!(enabled_spec.wl_proxy_binary_path, Some(wl_proxy.clone()));
        assert_eq!(enabled_spec.vsock_portal_socket, Some(portal_sock.clone()));
        assert_eq!(enabled_spec.portal_binary_path, Some(portal_bin.clone()));
        assert_eq!(enabled_spec.xwm_binary_path, None);
        assert!(!enabled_spec.guest_config.gpu);
        assert!(!enabled_spec.gpu_drm);
        assert_eq!(enabled_spec.guest_config.gpu_backend, GpuBackend::Venus);
        assert_eq!(enabled_spec.gpu_backend, GpuBackend::Venus);
        assert_eq!(
            enabled_spec.guest_config.clipboard,
            ClipboardPolicy::FocusedPaste
        );

        profile.gpu = true;
        profile.clipboard = ClipboardPolicy::Bidirectional;
        profile.xwayland = true;
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("wl-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                Some(wl_proxy.clone()),
                None,
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));
        let gpu_wayland_spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("wl-box.vsock")),
            None,
            None,
            None,
            Some(wl_sock.clone()),
            Some(wl_proxy.clone()),
            None,
            Some(portal_sock),
            None,
            None,
            Some(portal_bin),
            Some(xwm_bin.clone()),
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("wayland+gpu enabled spec");
        assert!(gpu_wayland_spec.guest_config.wayland);
        assert!(gpu_wayland_spec.guest_config.xwayland);
        assert_eq!(gpu_wayland_spec.xwm_binary_path, Some(xwm_bin));
        assert!(gpu_wayland_spec.guest_config.gpu);
        assert!(gpu_wayland_spec.gpu_drm);
        assert_eq!(gpu_wayland_spec.guest_config.gpu_backend, GpuBackend::Venus);
        assert_eq!(gpu_wayland_spec.gpu_backend, GpuBackend::Venus);
        assert_eq!(
            gpu_wayland_spec.guest_config.clipboard,
            ClipboardPolicy::Bidirectional
        );

        profile.wayland = false;
        profile.xwayland = false;
        profile.gpu_backend = GpuBackend::Drm;
        profile.clipboard = ClipboardPolicy::Disabled;
        let disabled_spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("wl-box.vsock")),
            None,
            None,
            None,
            Some(wl_sock),
            Some(wl_proxy),
            None,
            None,
            None,
            None,
            None,
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("wayland disabled spec");
        assert!(!disabled_spec.guest_config.wayland);
        assert_eq!(disabled_spec.wayland_socket, None);
        assert_eq!(disabled_spec.wl_proxy_binary_path, None);
        assert_eq!(disabled_spec.portal_binary_path, None);
        assert!(disabled_spec.guest_config.gpu);
        assert!(disabled_spec.gpu_drm);
        assert_eq!(disabled_spec.guest_config.gpu_backend, GpuBackend::Drm);
        assert_eq!(disabled_spec.gpu_backend, GpuBackend::Drm);
        assert_eq!(
            disabled_spec.guest_config.clipboard,
            ClipboardPolicy::Disabled
        );
    }

    #[test]
    fn build_launch_spec_wires_desktop_bridges_and_zero_cache_grants() {
        let tmp = TempDir::new("desktop-bridges");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let audio_sock = tmp.path().join("desk.audio");
        let portal_sock = tmp.path().join("desk.portal");
        let portal_bin = PathBuf::from("/opt/microbox/microbox-portal");
        // Intentionally do NOT create `grants_dir` upfront: `build_launch_spec` must not require
        // it to exist on disk yet because `session_daemon` creates/cleans it under `flock`.
        let grants_dir = tmp.path().join("desk.grants");

        let mut profile = Profile::with_defaults("desk");
        profile.command = vec!["/usr/bin/true".to_string()];
        profile.network = NetworkMode::None;
        profile.audio = true;
        profile.microphone = true;
        profile.open_uri = true;
        profile.notifications = true;
        profile.file_chooser = true;

        // Symmetry failures when required paths are missing.
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("desk.vsock")),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(portal_sock.clone()),
                Some(grants_dir.clone()),
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("desk.vsock")),
                None,
                None,
                None,
                None,
                None,
                Some(audio_sock.clone()),
                None,
                Some(grants_dir.clone()),
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("desk.vsock")),
                None,
                None,
                None,
                None,
                None,
                Some(audio_sock.clone()),
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("desk.vsock")),
                None,
                None,
                None,
                None,
                None,
                Some(audio_sock.clone()),
                Some(portal_sock.clone()),
                Some(grants_dir.clone()),
                None,
                None,
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        // Symmetry failures when paths are supplied while features are disabled.
        let mut disabled_profile = Profile::with_defaults("desk-off");
        disabled_profile.network = NetworkMode::None;
        assert!(matches!(
            build_launch_spec(
                &disabled_profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("desk.vsock")),
                None,
                None,
                None,
                None,
                None,
                Some(audio_sock.clone()),
                None,
                None,
                None,
                None,
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));
        assert!(matches!(
            build_launch_spec(
                &disabled_profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("desk.vsock")),
                None,
                None,
                None,
                None,
                None,
                None,
                Some(portal_sock.clone()),
                None,
                None,
                None,
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));
        assert!(matches!(
            build_launch_spec(
                &disabled_profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("desk.vsock")),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(grants_dir.clone()),
                None,
                None,
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));
        assert!(matches!(
            build_launch_spec(
                &disabled_profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("desk.vsock")),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        let spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("desk.vsock")),
            None,
            None,
            None,
            None,
            None,
            Some(audio_sock.clone()),
            Some(portal_sock.clone()),
            Some(grants_dir.clone()),
            None,
            Some(portal_bin.clone()),
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("desktop bridges spec");

        assert!(!grants_dir.exists());
        assert!(spec.guest_config.audio);
        assert!(spec.guest_config.open_uri);
        assert!(spec.guest_config.notifications);
        assert!(spec.guest_config.file_chooser);
        assert_eq!(spec.vsock_audio_socket, Some(audio_sock));
        assert_eq!(spec.vsock_portal_socket, Some(portal_sock));
        assert_eq!(spec.grants_dir, Some(grants_dir.clone()));
        assert_eq!(spec.portal_binary_path, Some(portal_bin));

        let grants_share = spec
            .fs_shares
            .iter()
            .find(|s| s.tag == "grants")
            .expect("grants fs_share");
        assert_eq!(grants_share.host_path, grants_dir);
        assert!(!grants_share.read_only);
        assert_eq!(grants_share.fixed_owner, Some((SANDBOX_UID, SANDBOX_GID)));
        assert!(grants_share.zero_cache);

        let grants_mount = spec
            .guest_config
            .mounts
            .iter()
            .find(|m| m.tag == "grants")
            .expect("grants guest mount");
        assert_eq!(grants_mount.target, PathBuf::from(GUEST_GRANTS_DIR));
        assert!(!grants_mount.read_only);
        assert!(grants_mount.nosuid);
    }

    #[test]
    fn build_launch_spec_attaches_theme_only_when_wayland_enabled() {
        let tmp = TempDir::new("theme-spec");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let sample_theme = ThemeSnapshot {
            color_scheme: Some(1),
            accent_color_rgb: Some([1000, 2000, 3000]),
            contrast: Some(0),
            prefer_dark: true,
            gtk_theme: Some("Adwaita-dark".to_string()),
            icon_theme: Some("Papirus-Dark".to_string()),
            cursor_theme: Some("Adwaita".to_string()),
            cursor_size: Some(24),
            font_name: Some("Sans 11".to_string()),
        };

        let mut headless = Profile::with_defaults("headless-theme");
        headless.network = NetworkMode::None;
        headless.wayland = false;
        let headless_spec = build_launch_spec(
            &headless,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(sample_theme.clone()),
            None,
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("headless spec drops theme");
        assert_eq!(headless_spec.guest_config.theme, None);

        let mut wayland = Profile::with_defaults("wayland-theme");
        wayland.network = NetworkMode::None;
        wayland.wayland = true;
        let wayland_spec = build_launch_spec(
            &wayland,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("wl.vsock")),
            None,
            None,
            None,
            Some(tmp.path().join("wl.wayland")),
            Some(PathBuf::from("/usr/libexec/microbox-wl-proxy")),
            None,
            Some(tmp.path().join("wl.portal")),
            None,
            Some(sample_theme.clone()),
            Some(PathBuf::from("/opt/microbox/microbox-portal")),
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("wayland spec attaches theme");
        assert_eq!(wayland_spec.guest_config.theme, Some(sample_theme));
    }

    #[test]
    fn build_launch_spec_mounts_user_fonts_and_themes_read_only_under_run() {
        let tmp = TempDir::new("user-share");
        let home = tmp.path().join("home");
        let fonts_dir = tmp.path().join("share/fonts");
        let themes_dir = tmp.path().join("share/themes");
        let icons_dir = tmp.path().join("share/icons");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&fonts_dir).unwrap();
        fs::create_dir_all(&themes_dir).unwrap();
        fs::create_dir_all(&icons_dir).unwrap();

        let host_user_share = HostUserSharePaths {
            fonts: Some(fonts_dir.clone()),
            themes: Some(themes_dir.clone()),
            icons: Some(icons_dir.clone()),
        };

        let mut profile = Profile::with_defaults("user-share-on");
        profile.network = NetworkMode::None;
        profile.user_fonts = true;
        profile.user_themes = true;

        let spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &host_user_share,
            None,
            None,
            None,
        )
        .expect("user share enabled spec");

        assert!(spec.guest_config.user_fonts);
        assert!(spec.guest_config.user_themes);

        for (tag, expected_host, expected_target) in [
            ("user-fonts", &fonts_dir, "/run/microbox-user-share/fonts"),
            ("user-themes", &themes_dir, "/run/microbox-user-share/themes"),
            ("user-icons", &icons_dir, "/run/microbox-user-share/icons"),
        ] {
            let share = spec
                .fs_shares
                .iter()
                .find(|s| s.tag == tag)
                .unwrap_or_else(|| panic!("missing share {tag}"));
            assert_eq!(&share.host_path, expected_host);
            assert!(share.read_only);
            assert_eq!(share.fixed_owner, Some((SANDBOX_UID, SANDBOX_GID)));
            assert!(!share.zero_cache);

            let mount = spec
                .guest_config
                .mounts
                .iter()
                .find(|m| m.tag == tag)
                .unwrap_or_else(|| panic!("missing guest mount {tag}"));
            assert_eq!(mount.target, PathBuf::from(expected_target));
            assert!(mount.read_only);
            assert!(mount.nosuid);
        }

        // Disabled toggles omit user-share mounts even if directories exist.
        profile.user_fonts = false;
        profile.user_themes = false;
        let disabled_spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &host_user_share,
            None,
            None,
            None,
        )
        .expect("user share disabled spec");
        assert!(!disabled_spec.guest_config.user_fonts);
        assert!(!disabled_spec.guest_config.user_themes);
        assert!(
            !disabled_spec
                .fs_shares
                .iter()
                .any(|s| s.tag.starts_with("user-"))
        );
        assert!(
            !disabled_spec
                .guest_config
                .mounts
                .iter()
                .any(|m| m.tag.starts_with("user-"))
        );

        // Missing host directories are silently skipped even when enabled.
        profile.user_fonts = true;
        profile.user_themes = true;
        let missing_spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            false,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &HostUserSharePaths::default(),
            None,
            None,
            None,
        )
        .expect("missing host user share dirs skipped cleanly");
        assert!(
            !missing_spec
                .fs_shares
                .iter()
                .any(|s| s.tag.starts_with("user-"))
        );
    }

    #[test]
    fn build_launch_spec_wires_flatpak_shares_and_env() {
        let tmp = TempDir::new("flatpak-spec");
        let home = tmp.path().join("home");
        let app_files = tmp.path().join("app/files");
        let runtime_files = tmp.path().join("runtime/files");
        let gl_files = tmp.path().join("gl/files");
        let ffmpeg_files = tmp.path().join("ffmpeg/files");
        let gl32_files = tmp.path().join("gl32/files");
        let app_ext_files = tmp.path().join("app_ext/files");
        let gtk_theme_files = tmp.path().join("gtk_theme/files");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&app_files).unwrap();
        fs::create_dir_all(&runtime_files).unwrap();
        fs::create_dir_all(&gl_files).unwrap();
        fs::create_dir_all(&ffmpeg_files).unwrap();
        fs::create_dir_all(&gl32_files).unwrap();
        fs::create_dir_all(&app_ext_files).unwrap();
        fs::create_dir_all(&gtk_theme_files).unwrap();

        let mut fp_env = BTreeMap::new();
        fp_env.insert("APP_VAR".to_string(), "from_metadata".to_string());
        fp_env.insert("USER_OVERRIDDEN".to_string(), "from_metadata".to_string());
        fp_env.insert("PATH".to_string(), "/app/extra/bin:/usr/bin".to_string());
        fp_env.insert("LD_LIBRARY_PATH".to_string(), "/app/custom/lib".to_string());
        fp_env.insert("XDG_DATA_DIRS".to_string(), "/app/extra/share".to_string());

        let resolved = crate::flatpak::ResolvedFlatpak {
            app_id: "com.spotify.Client".to_string(),
            app_files: app_files.clone(),
            runtime_files: runtime_files.clone(),
            gl_default_files: Some(gl_files.clone()),
            extensions: vec![
                crate::flatpak::ResolvedFlatpakExtension {
                    host_files: ffmpeg_files.clone(),
                    guest_rel_dir: PathBuf::from("lib/x86_64-linux-gnu/ffmpeg"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
                crate::flatpak::ResolvedFlatpakExtension {
                    host_files: app_ext_files.clone(),
                    guest_rel_dir: PathBuf::from("utils/compat"),
                    mount_under_app: true,
                    is_gl_dir: false,
                },
                crate::flatpak::ResolvedFlatpakExtension {
                    host_files: gl32_files.clone(),
                    guest_rel_dir: PathBuf::from("lib/i386-linux-gnu/GL"),
                    mount_under_app: true,
                    is_gl_dir: true,
                },
                crate::flatpak::ResolvedFlatpakExtension {
                    host_files: gtk_theme_files.clone(),
                    guest_rel_dir: PathBuf::from("share/runtime/share/themes/Adwaita-dark"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
            ],
            command: "spotify".to_string(),
            env: fp_env,
        };

        let mut profile = Profile::with_defaults("spotify");
        profile.flatpak = Some("com.spotify.Client".to_string());
        profile.command = vec!["spotify".to_string()];
        profile.network = NetworkMode::None;
        profile.open_uri = true;
        profile.user_themes = true;
        profile
            .env
            .insert("USER_OVERRIDDEN".to_string(), "from_profile".to_string());

        let host_etc = HostEtcPaths {
            pki_ca_trust: Some(PathBuf::from("/etc/pki/ca-trust")),
            pki_tls_certs: Some(PathBuf::from("/etc/pki/tls/certs")),
            ssl_certs: Some(PathBuf::from("/etc/ssl/certs")),
            ca_certificates: Some(PathBuf::from("/etc/ca-certificates")),
            fonts: Some(PathBuf::from("/etc/fonts")),
            ld_so_cache: Some(PathBuf::from("/etc/ld.so.cache")),
        };

        let spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            Some("/usr/share/zoneinfo/UTC".to_string()),
            &host_etc,
            true,
            Some(tmp.path().join("spotify.vsock")),
            None,
            None,
            None,
            None,
            None,
            None,
            Some(tmp.path().join("spotify.portal")),
            None,
            None,
            Some(PathBuf::from("/opt/microbox/microbox-portal")),
            None,
            &HostUserSharePaths::default(),
            Some(&resolved),
            None,
            None,
        )
        .expect("flatpak spec builds");

        assert_eq!(spec.ld_so_cache_path, None);
        assert!(!spec.guest_config.has_ld_so_cache);
        assert_eq!(
            spec.guest_config.flatpak_app_id.as_deref(),
            Some("com.spotify.Client")
        );

        for omitted_tag in [
            "pki-ca-trust",
            "pki-tls-certs",
            "etc-ssl-certs",
            "etc-ca-certificates",
            "etc-fonts",
        ] {
            assert!(!spec.fs_shares.iter().any(|s| s.tag == omitted_tag));
            assert!(
                !spec
                    .guest_config
                    .mounts
                    .iter()
                    .any(|m| m.tag == omitted_tag)
            );
        }

        let usr_share = spec.fs_shares.iter().find(|s| s.tag == "usr").unwrap();
        assert_eq!(usr_share.host_path, runtime_files);
        assert!(usr_share.read_only);
        let usr_mount = spec
            .guest_config
            .mounts
            .iter()
            .find(|m| m.tag == "usr")
            .unwrap();
        assert_eq!(usr_mount.target, PathBuf::from("/usr"));
        assert!(usr_mount.read_only);
        assert!(usr_mount.nosuid);

        let app_share = spec
            .fs_shares
            .iter()
            .find(|s| s.tag == "flatpak_app")
            .unwrap();
        assert_eq!(app_share.host_path, app_files);
        assert!(app_share.read_only);
        let app_mount = spec
            .guest_config
            .mounts
            .iter()
            .find(|m| m.tag == "flatpak_app")
            .unwrap();
        assert_eq!(app_mount.target, PathBuf::from("/app"));
        assert!(app_mount.read_only);
        assert!(app_mount.nosuid);

        let gl_share = spec
            .fs_shares
            .iter()
            .find(|s| s.tag == "flatpak_gl")
            .unwrap();
        assert_eq!(gl_share.host_path, gl_files);
        assert!(gl_share.read_only);
        let gl_mount = spec
            .guest_config
            .mounts
            .iter()
            .find(|m| m.tag == "flatpak_gl")
            .unwrap();
        assert_eq!(
            gl_mount.target,
            PathBuf::from("/usr/lib/x86_64-linux-gnu/GL/default")
        );
        assert!(gl_mount.read_only);
        assert!(gl_mount.nosuid);

        let ext_share = spec
            .fs_shares
            .iter()
            .find(|s| s.tag == "fp_ext_0")
            .expect("fp_ext_0 share");
        assert_eq!(ext_share.host_path, ffmpeg_files);
        assert!(ext_share.read_only);
        assert_eq!(ext_share.fixed_owner, Some((0, 0)));
        assert!(!ext_share.zero_cache);
        assert_eq!(
            spec.guest_config.flatpak_extensions,
            vec![
                FlatpakExtensionMount {
                    tag: "fp_ext_0".to_string(),
                    guest_rel_dir: PathBuf::from("lib/x86_64-linux-gnu/ffmpeg"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
                FlatpakExtensionMount {
                    tag: "fp_ext_1".to_string(),
                    guest_rel_dir: PathBuf::from("utils/compat"),
                    mount_under_app: true,
                    is_gl_dir: false,
                },
                FlatpakExtensionMount {
                    tag: "fp_ext_2".to_string(),
                    guest_rel_dir: PathBuf::from("lib/i386-linux-gnu/GL"),
                    mount_under_app: true,
                    is_gl_dir: true,
                },
                FlatpakExtensionMount {
                    tag: "fp_ext_3".to_string(),
                    guest_rel_dir: PathBuf::from("share/runtime/share/themes/Adwaita-dark"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
            ]
        );

        let host_usr_share = spec
            .fs_shares
            .iter()
            .find(|s| s.tag == "host_usr")
            .expect("host_usr share when open_uri is enabled");
        assert_eq!(host_usr_share.host_path, PathBuf::from("/usr"));
        assert!(host_usr_share.read_only);
        assert_eq!(host_usr_share.fixed_owner, Some((0, 0)));
        assert!(!host_usr_share.zero_cache);
        let host_usr_mount = spec
            .guest_config
            .mounts
            .iter()
            .find(|m| m.tag == "host_usr")
            .expect("host_usr mount when open_uri is enabled");
        assert_eq!(host_usr_mount.target, PathBuf::from(GUEST_HOST_USR_DIR));
        assert!(host_usr_mount.read_only);
        assert!(host_usr_mount.nosuid);

        let env = &spec.guest_config.env;
        assert_eq!(env.get("APP_VAR").map(String::as_str), Some("from_metadata"));
        assert_eq!(
            env.get("USER_OVERRIDDEN").map(String::as_str),
            Some("from_profile")
        );
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/run/microbox-bin:/app/bin:/usr/bin:/bin:/app/extra/bin")
        );
        assert_eq!(
            env.get("LD_LIBRARY_PATH").map(String::as_str),
            Some("/app/lib:/usr/lib/x86_64-linux-gnu/GL/default/lib:/app/custom/lib")
        );
        assert_eq!(
            env.get("XDG_DATA_DIRS").map(String::as_str),
            Some("/run/microbox-user-share:/app/share:/usr/share:/app/extra/share")
        );

        let mut no_desktop_profile = profile.clone();
        no_desktop_profile.wayland = false;
        no_desktop_profile.open_uri = false;
        no_desktop_profile.notifications = false;
        no_desktop_profile.file_chooser = false;
        no_desktop_profile.xwayland = false;
        let no_desktop_spec = build_launch_spec(
            &no_desktop_profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            Some("/usr/share/zoneinfo/UTC".to_string()),
            &host_etc,
            true,
            Some(tmp.path().join("spotify.vsock")),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &HostUserSharePaths::default(),
            Some(&resolved),
            None,
            None,
        )
        .expect("flatpak spec without desktop flags builds");
        assert!(
            !no_desktop_spec
                .fs_shares
                .iter()
                .any(|s| s.tag == "host_usr")
        );
        assert!(
            !no_desktop_spec
                .guest_config
                .mounts
                .iter()
                .any(|m| m.tag == "host_usr")
        );
    }

    #[test]
    fn build_launch_spec_wires_pipewire_camera_and_screen_cast() {
        let tmp = TempDir::new("pw-spec");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let wl_sock = tmp.path().join("pw-box.wayland");
        let wl_proxy = PathBuf::from("/usr/libexec/microbox-wl-proxy");
        let portal_sock = tmp.path().join("pw-box.portal");
        let portal_bin = PathBuf::from("/opt/microbox/microbox-portal");
        let pw_sock = tmp.path().join("pw-box.pw.sock");
        let pw_proxy = PathBuf::from("/opt/microbox/microbox-pw-proxy");

        let mut profile = Profile::with_defaults("pw-box");
        profile.network = NetworkMode::None;
        profile.wayland = true;

        // Extra pw_socket when camera and screen_cast are both false fails.
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("pw-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                Some(wl_proxy.clone()),
                None,
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                Some(pw_sock.clone()),
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        // Extra pw_proxy_binary_path when camera and screen_cast are both false fails.
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("pw-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                Some(wl_proxy.clone()),
                None,
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                Some(pw_proxy.clone()),
            ),
            Err(SupervisorError::Protocol(_))
        ));

        // Missing pw_socket when camera or screen_cast is enabled fails.
        profile.camera = true;
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("pw-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                Some(wl_proxy.clone()),
                None,
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                None,
                Some(pw_proxy.clone()),
            ),
            Err(SupervisorError::Protocol(_))
        ));

        // Missing pw_proxy_binary_path when camera or screen_cast is enabled fails.
        assert!(matches!(
            build_launch_spec(
                &profile,
                &home,
                "0123456789abcdef0123456789abcdef",
                PathBuf::from("/opt/microbox/microbox-init"),
                None,
                &HostEtcPaths::default(),
                true,
                Some(tmp.path().join("pw-box.vsock")),
                None,
                None,
                None,
                Some(wl_sock.clone()),
                Some(wl_proxy.clone()),
                None,
                Some(portal_sock.clone()),
                None,
                None,
                Some(portal_bin.clone()),
                None,
                &HostUserSharePaths::default(),
                None,
                Some(pw_sock.clone()),
                None,
            ),
            Err(SupervisorError::Protocol(_))
        ));

        profile.screen_cast = true;
        let spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
            true,
            Some(tmp.path().join("pw-box.vsock")),
            None,
            None,
            None,
            Some(wl_sock),
            Some(wl_proxy),
            None,
            Some(portal_sock),
            None,
            None,
            Some(portal_bin),
            None,
            &HostUserSharePaths::default(),
            None,
            Some(pw_sock.clone()),
            Some(pw_proxy.clone()),
        )
        .expect("pipewire spec builds");
        assert!(spec.guest_config.camera);
        assert!(spec.guest_config.screen_cast);
        assert_eq!(spec.pw_socket, Some(pw_sock));
        assert_eq!(spec.pw_proxy_binary_path, Some(pw_proxy));
    }
}
