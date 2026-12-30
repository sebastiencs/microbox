use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};

use microbox_core::{
    GuestLaunchConfig, GuestMount, MountAccess, Profile, RootfsMode, SANDBOX_GID, SANDBOX_HOME,
    SANDBOX_UID, VmmFsShare, VmmLaunchSpec,
};

static CHILD_PID: AtomicI32 = AtomicI32::new(0);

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
}

#[derive(Debug, Clone, Default)]
pub struct HostEtcPaths {
    pub pki_ca_trust: Option<PathBuf>,
    pub pki_tls_certs: Option<PathBuf>,
    pub fonts: Option<PathBuf>,
    pub ld_so_cache: Option<PathBuf>,
}

fn io_err(context: impl Into<String>, source: io::Error) -> SupervisorError {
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
            format!("remove stale machine-id `{}`", path.display()),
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

/// Builds the complete [`VmmLaunchSpec`] for `microbox-vmm` from a validated [`Profile`].
pub fn build_launch_spec(
    profile: &Profile,
    home_dir: &Path,
    machine_id: &str,
    init_path: PathBuf,
    host_timezone_link: Option<String>,
    host_etc: &HostEtcPaths,
) -> Result<VmmLaunchSpec, SupervisorError> {
    require_host_dir(home_dir)?;

    let mut fs_shares = Vec::new();
    let mut guest_mounts = Vec::new();
    let mut ld_so_cache_path = None;
    let mut timezone_link = None;

    match &profile.rootfs {
        RootfsMode::HostFiltered => {
            let usr_path = PathBuf::from("/usr");
            require_host_dir(&usr_path)?;
            fs_shares.push(VmmFsShare {
                tag: "usr".to_string(),
                host_path: usr_path.clone(),
                read_only: true,
                fixed_owner: Some((0, 0)),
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
                ("etc-fonts", &host_etc.fonts, "/etc/fonts"),
            ] {
                if let Some(host_path) = host_opt {
                    fs_shares.push(VmmFsShare {
                        tag: tag.to_string(),
                        host_path: host_path.clone(),
                        read_only: true,
                        fixed_owner: Some((0, 0)),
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
        RootfsMode::Custom(rootfs_path) => {
            require_host_dir(rootfs_path)?;
            // `rootfs` is mounted as `/newroot` directly by guest init, so it goes only in `fs_shares`.
            fs_shares.push(VmmFsShare {
                tag: "rootfs".to_string(),
                host_path: rootfs_path.clone(),
                read_only: false,
                fixed_owner: None,
            });
        }
    }

    fs_shares.push(VmmFsShare {
        tag: "home".to_string(),
        host_path: home_dir.to_path_buf(),
        read_only: false,
        fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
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
        });
        guest_mounts.push(GuestMount {
            tag,
            target: mount.guest.clone(),
            read_only,
            nosuid: true,
        });
    }

    let guest_config = GuestLaunchConfig {
        rootfs_mode: profile.rootfs.clone(),
        hostname: profile.name.clone(),
        machine_id: machine_id.to_string(),
        command: profile.command.clone(),
        workdir: profile
            .workdir
            .clone()
            .unwrap_or_else(|| PathBuf::from(SANDBOX_HOME)),
        env: profile.env.clone(),
        uid: SANDBOX_UID,
        gid: SANDBOX_GID,
        mounts: guest_mounts,
        timezone_link,
        has_ld_so_cache: ld_so_cache_path.is_some(),
    };

    Ok(VmmLaunchSpec {
        vcpus: profile.vcpus,
        memory_mib: profile.memory_mib,
        init_binary_path: init_path,
        ld_so_cache_path,
        guest_config,
        fs_shares,
    })
}

extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = CHILD_PID.load(Ordering::Acquire);
    if pid > 0 {
        unsafe {
            libc::kill(pid, sig);
        }
    }
}

struct SignalForwardGuard {
    prev_sigint: Option<libc::sigaction>,
    prev_sigterm: Option<libc::sigaction>,
}

impl SignalForwardGuard {
    fn install() -> Result<Self, SupervisorError> {
        let mut new_action: libc::sigaction = unsafe { std::mem::zeroed() };
        new_action.sa_sigaction = forward_signal as *const () as libc::sighandler_t;
        new_action.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut new_action.sa_mask);
        }

        let mut prev_sigint: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(libc::SIGINT, &new_action, &mut prev_sigint) } < 0 {
            return Err(io_err("install SIGINT handler", io::Error::last_os_error()));
        }

        let mut prev_sigterm: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe { libc::sigaction(libc::SIGTERM, &new_action, &mut prev_sigterm) } < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::sigaction(libc::SIGINT, &prev_sigint, std::ptr::null_mut());
            }
            return Err(io_err("install SIGTERM handler", err));
        }

        Ok(Self {
            prev_sigint: Some(prev_sigint),
            prev_sigterm: Some(prev_sigterm),
        })
    }
}

impl Drop for SignalForwardGuard {
    fn drop(&mut self) {
        CHILD_PID.store(0, Ordering::Release);
        if let Some(prev) = self.prev_sigint.take() {
            unsafe {
                libc::sigaction(libc::SIGINT, &prev, std::ptr::null_mut());
            }
        }
        if let Some(prev) = self.prev_sigterm.take() {
            unsafe {
                libc::sigaction(libc::SIGTERM, &prev, std::ptr::null_mut());
            }
        }
    }
}

fn create_spec_memfd(spec: &VmmLaunchSpec) -> Result<OwnedFd, SupervisorError> {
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

/// Spawns `microbox-vmm --spec-fd <fd>` with an inheritable `memfd`, forwards `SIGINT`/`SIGTERM`,
/// reaps the child process, and returns its exit code (or `128 + signal`).
pub fn spawn_and_wait_vmm(vmm_bin: &Path, spec: &VmmLaunchSpec) -> Result<i32, SupervisorError> {
    let memfd = create_spec_memfd(spec)?;
    let sig_guard = SignalForwardGuard::install()?;

    let mut cmd = Command::new(vmm_bin);
    cmd.arg("--spec-fd")
        .arg(memfd.as_raw_fd().to_string())
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = cmd
        .spawn()
        .map_err(|e| io_err(format!("spawn `{}`", vmm_bin.display()), e))?;

    let child_pid = i32::try_from(child.id()).unwrap_or(0);
    CHILD_PID.store(child_pid, Ordering::Release);

    // Close the parent copy of the memfd now that the child inherited it.
    drop(memfd);

    let status = child
        .wait()
        .map_err(|e| io_err(format!("wait for `{}`", vmm_bin.display()), e))?;

    drop(sig_guard);

    if let Some(code) = status.code() {
        Ok(code)
    } else if let Some(sig) = status.signal() {
        Ok(128 + sig)
    } else {
        Ok(1)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    use microbox_core::{MountSpec, NetworkMode};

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
        };

        let host_etc = HostEtcPaths {
            pki_ca_trust: Some(PathBuf::from("/etc/pki/ca-trust")),
            pki_tls_certs: Some(PathBuf::from("/etc/pki/tls/certs")),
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
        for tag in ["pki-ca-trust", "pki-tls-certs", "etc-fonts"] {
            let share = spec
                .fs_shares
                .iter()
                .find(|s| s.tag == tag)
                .unwrap_or_else(|| panic!("missing share {tag}"));
            assert!(share.read_only);
            assert_eq!(share.fixed_owner, Some((0, 0)));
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
            home: Some(home.clone()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            network: NetworkMode::None,
        };

        let host_etc = HostEtcPaths {
            pki_ca_trust: Some(PathBuf::from("/etc/pki/ca-trust")),
            pki_tls_certs: Some(PathBuf::from("/etc/pki/tls/certs")),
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
        )
        .expect("build Custom rootfs spec");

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
            ),
            Err(SupervisorError::InvalidHostDir(_))
        ));
    }

    #[test]
    fn spawn_and_wait_vmm_passes_spec_over_memfd_and_returns_exit_code() {
        let tmp = TempDir::new("spawn-vmm");
        let home = tmp.path().join("home");
        fs::create_dir_all(&home).unwrap();

        let fake_vmm = tmp.path().join("fake-vmm.sh");
        fs::write(
            &fake_vmm,
            "#!/usr/bin/env bash\nset -euo pipefail\n[[ \"$1\" == \"--spec-fd\" ]]\nfd=\"$2\"\neval \"cat <&${fd}\" | grep -q '\"hostname\":\"vmm-test\"'\nexit 42\n",
        )
        .unwrap();
        fs::set_permissions(&fake_vmm, Permissions::from_mode(0o755)).unwrap();

        let profile = Profile {
            name: "vmm-test".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: None,
            vcpus: 2,
            memory_mib: 512,
            rootfs: RootfsMode::HostFiltered,
            home: Some(home.clone()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            network: NetworkMode::None,
        };
        let spec = build_launch_spec(
            &profile,
            &home,
            "0123456789abcdef0123456789abcdef",
            PathBuf::from("/opt/microbox/microbox-init"),
            None,
            &HostEtcPaths::default(),
        )
        .unwrap();

        let code = spawn_and_wait_vmm(&fake_vmm, &spec).expect("spawn fake vmm");
        assert_eq!(code, 42);
    }
}
