use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsFd, FromRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use krun::DeviceManager;
use microbox_core::{GuestNetworkConfig, VmmLaunchSpec};

#[derive(Debug, Parser)]
#[command(
    name = "microbox-vmm",
    about = "libkrun 2.0.0 VMM child process for microbox"
)]
struct Args {
    /// Inherited file descriptor containing JSON-serialized VmmLaunchSpec.
    #[arg(long)]
    spec_fd: RawFd,
}

#[derive(Debug, thiserror::Error)]
enum VmmError {
    #[error("invalid launch spec: {0}")]
    Validation(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("payload error: {0}")]
    Payload(#[from] krun::PayloadError),
    #[error("configuration error: {0}")]
    Config(#[from] krun::ConfigurationError),
    #[error("VM start error: {0}")]
    Start(#[from] krun::StartError),
}

/// Validates structural invariants on a [`VmmLaunchSpec`] before configuring libkrun.
fn validate_vmm_launch_spec(spec: &VmmLaunchSpec) -> Result<(), String> {
    if spec.vcpus < 1 {
        return Err("vcpus must be at least 1".to_string());
    }
    if spec.memory_mib < 128 {
        return Err("memory_mib must be at least 128".to_string());
    }
    if spec.fs_shares.is_empty() {
        return Err("fs_shares must not be empty".to_string());
    }

    let mut seen_tags = HashSet::with_capacity(spec.fs_shares.len());
    for share in &spec.fs_shares {
        if share.tag == "/dev/root" {
            return Err("fs_shares tag `/dev/root` is reserved".to_string());
        }
        if share.tag.is_empty() {
            return Err("fs_shares tag must not be empty".to_string());
        }
        if !seen_tags.insert(share.tag.as_str()) {
            return Err(format!("duplicate fs_shares tag `{}`", share.tag));
        }
    }

    if spec.guest_config.session_mode && spec.vsock_exec_socket.is_none() {
        return Err("vsock_exec_socket must be set in session mode".to_string());
    }

    match spec.guest_config.network {
        GuestNetworkConfig::None => {
            if spec.net.is_some() || spec.vsock_proxy_socket.is_some() {
                return Err(
                    "net and vsock_proxy_socket must be unset when guest network is none"
                        .to_string(),
                );
            }
        }
        GuestNetworkConfig::StaticIpv4 { .. } => {
            if spec.net.is_none() || spec.vsock_proxy_socket.is_some() {
                return Err(
                    "net must be set and vsock_proxy_socket must be unset for static-ipv4 network"
                        .to_string(),
                );
            }
        }
        GuestNetworkConfig::AllowlistProxy { .. } => {
            if spec.vsock_proxy_socket.is_none() || spec.net.is_some() {
                return Err(
                    "vsock_proxy_socket must be set and net must be unset for allowlist-proxy network"
                        .to_string(),
                );
            }
        }
    }

    if spec.guest_config.wayland {
        if spec.wayland_socket.is_none() || spec.wl_proxy_binary_path.is_none() {
            return Err(
                "wayland_socket and wl_proxy_binary_path must be set when wayland is enabled"
                    .to_string(),
            );
        }
    } else if spec.wayland_socket.is_some() || spec.wl_proxy_binary_path.is_some() {
        return Err(
            "wayland_socket and wl_proxy_binary_path must be unset when wayland is disabled"
                .to_string(),
        );
    }

    if spec.guest_config.xwayland && !spec.guest_config.wayland {
        return Err("guest_config.xwayland requires guest_config.wayland to be enabled".to_string());
    }

    if spec.guest_config.xwayland != spec.xwm_binary_path.is_some() {
        return Err(
            "xwm_binary_path must be set if and only if guest_config.xwayland is enabled"
                .to_string(),
        );
    }

    if (spec.guest_config.camera || spec.guest_config.screen_cast) && !spec.guest_config.wayland {
        return Err(
            "guest_config.camera and guest_config.screen_cast require guest_config.wayland to be enabled"
                .to_string(),
        );
    }

    if (spec.guest_config.camera || spec.guest_config.screen_cast) != spec.pw_socket.is_some() {
        return Err(
            "pw_socket must be set if and only if guest_config.camera or guest_config.screen_cast is enabled"
                .to_string(),
        );
    }

    if (spec.guest_config.camera || spec.guest_config.screen_cast)
        != spec.pw_proxy_binary_path.is_some()
    {
        return Err(
            "pw_proxy_binary_path must be set if and only if guest_config.camera or guest_config.screen_cast is enabled"
                .to_string(),
        );
    }

    if spec.gpu_drm != spec.guest_config.gpu {
        return Err(format!(
            "gpu_drm ({}) must match guest_config.gpu ({})",
            spec.gpu_drm, spec.guest_config.gpu
        ));
    }

    if spec.gpu_backend != spec.guest_config.gpu_backend {
        return Err(format!(
            "gpu_backend ({:?}) must match guest_config.gpu_backend ({:?})",
            spec.gpu_backend, spec.guest_config.gpu_backend
        ));
    }

    if spec.guest_config.audio != spec.vsock_audio_socket.is_some() {
        return Err(
            "vsock_audio_socket must be set if and only if guest_config.audio is enabled"
                .to_string(),
        );
    }

    let portal_enabled = spec.guest_config.open_uri
        || spec.guest_config.notifications
        || spec.guest_config.file_chooser;
    let dbus_portal_enabled = spec.guest_config.wayland || portal_enabled;
    if dbus_portal_enabled != spec.vsock_portal_socket.is_some() {
        return Err(
            "vsock_portal_socket must be set if and only if wayland or a portal bridge is enabled"
                .to_string(),
        );
    }

    if dbus_portal_enabled != spec.portal_binary_path.is_some() {
        return Err(
            "portal_binary_path must be set if and only if wayland or a portal bridge is enabled"
                .to_string(),
        );
    }

    if spec.guest_config.file_chooser != spec.grants_dir.is_some() {
        return Err(
            "grants_dir must be set if and only if guest_config.file_chooser is enabled"
                .to_string(),
        );
    }

    if spec.guest_config.file_chooser
        && !spec
            .fs_shares
            .iter()
            .any(|share| share.tag == "grants" && share.zero_cache)
    {
        return Err(
            "fs_shares must include a zero_cache \"grants\" share when file_chooser is enabled"
                .to_string(),
        );
    }

    if spec.secrets_key_path.is_some() && !dbus_portal_enabled {
        return Err(
            "secrets_key_path must be unset when wayland and portal bridges are disabled"
                .to_string(),
        );
    }

    Ok(())
}

fn read_launch_spec(fd: RawFd) -> Result<VmmLaunchSpec, VmmError> {
    if fd < 3 {
        return Err(VmmError::Validation(format!(
            "invalid --spec-fd `{fd}`: must be >= 3"
        )));
    }
    // SAFETY: `--spec-fd` is passed as an open inherited file descriptor from the supervisor.
    // Wrapping it in `File` transfers ownership so the descriptor is closed before VM boot.
    let file = unsafe { File::from_raw_fd(fd) };
    let spec: VmmLaunchSpec = serde_json::from_reader(file)?;
    Ok(spec)
}

fn open_console_log(path: Option<&Path>) -> std::io::Result<File> {
    if let Some(log_path) = path {
        if let Ok(file) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(log_path)
        {
            return Ok(file);
        }
    }
    OpenOptions::new().write(true).open("/dev/null")
}

fn raise_nofile_to_hard_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
            lim.rlim_cur = lim.rlim_max;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }
}

fn run(args: Args) -> Result<(), VmmError> {
    raise_nofile_to_hard_limit();

    let spec = read_launch_spec(args.spec_fd)?;
    validate_vmm_launch_spec(&spec).map_err(VmmError::Validation)?;

    let init_bytes = std::fs::read(&spec.init_binary_path)?;
    let ld_cache_bytes = spec
        .ld_so_cache_path
        .as_deref()
        .map(std::fs::read)
        .transpose()?;
    let wl_proxy_bytes = spec
        .wl_proxy_binary_path
        .as_deref()
        .map(std::fs::read)
        .transpose()?;
    let portal_bytes = spec
        .portal_binary_path
        .as_deref()
        .map(std::fs::read)
        .transpose()?;
    let xwm_bytes = spec
        .xwm_binary_path
        .as_deref()
        .map(std::fs::read)
        .transpose()?;
    let pw_proxy_bytes = spec
        .pw_proxy_binary_path
        .as_deref()
        .map(std::fs::read)
        .transpose()?;
    let secrets_key_bytes = spec
        .secrets_key_path
        .as_deref()
        .map(|p| {
            let bytes = std::fs::read(p)?;
            if bytes.len() != 32 {
                return Err(VmmError::Validation(format!(
                    "secrets_key_path `{}` must be exactly 32 bytes (got {})",
                    p.display(),
                    bytes.len()
                )));
            }
            Ok(bytes)
        })
        .transpose()?;
    let config_bytes = serde_json::to_vec(&spec.guest_config)?;

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let session_console_files = if spec.guest_config.session_mode {
        let null_in = File::open("/dev/null")?;
        let log_out = open_console_log(spec.console_log_path.as_deref())?;
        Some((null_in, log_out))
    } else {
        None
    };

    let mut payload = krun::Payload::load_krunfw()?;
    payload.append_cmdline("root=/dev/root init=/microbox-init quiet");

    let mut devices = krun::MmioDeviceManager::new();

    let mut overlay = krun::FsOverlay::new();
    overlay.add_dir(b"dev", 0o755)?;
    overlay.add_dir(b"newroot", 0o755)?;
    overlay.add_file(b"microbox-init", &init_bytes, 0o755, false)?;
    overlay.add_file(b"microbox-config.json", &config_bytes, 0o600, true)?;
    if let Some(ref cache_bytes) = ld_cache_bytes {
        overlay.add_file(b"microbox-ld.so.cache", cache_bytes, 0o644, true)?;
    }
    if let Some(ref proxy_bytes) = wl_proxy_bytes {
        overlay.add_file(b"microbox-wl-proxy", proxy_bytes, 0o755, true)?;
    }
    if let Some(ref bytes) = portal_bytes {
        overlay.add_file(b"microbox-portal", bytes, 0o755, true)?;
    }
    if let Some(ref bytes) = xwm_bytes {
        overlay.add_file(b"microbox-xwm", bytes, 0o755, true)?;
    }
    if let Some(ref bytes) = pw_proxy_bytes {
        overlay.add_file(b"microbox-pw-proxy", bytes, 0o755, true)?;
    }
    if let Some(ref bytes) = secrets_key_bytes {
        overlay.add_file(b"microbox-secrets.key", bytes, 0o600, true)?;
    }
    overlay.set_exit_code_ioctl(true);

    let mut root_fs = krun::FsDevice::new_null("/dev/root")?;
    root_fs.set_overlay(overlay);
    devices.add(root_fs);

    for share in &spec.fs_shares {
        let mut fs = if share.read_only {
            krun::FsDevice::new_read_only(&share.tag, &share.host_path)?
        } else {
            krun::FsDevice::new(&share.tag, &share.host_path)?
        };
        if let Some((uid, gid)) = share.fixed_owner {
            fs.set_permission_semantics(krun::PermissionSemantics::LinuxSimplifiedFixedOwner)?;
            fs.set_fixed_owner(uid, gid)?;
        }
        if share.zero_cache {
            fs.set_cache_policy(krun::CachePolicy::Never)?;
            fs.set_cache_timeouts(0, 0)?;
        }
        devices.add(fs);
    }

    let mut console_builder = krun::ConsoleDevice::builder();
    if let Some((ref null_in, ref log_out)) = session_console_files {
        console_builder.add_default_console(
            Some(null_in.as_fd()),
            Some(log_out.as_fd()),
            Some(log_out.as_fd()),
        )?;
    } else {
        console_builder.add_default_console(
            Some(stdin.as_fd()),
            Some(stdout.as_fd()),
            Some(stderr.as_fd()),
        )?;
    }
    devices.add(console_builder.build()?);
    devices.add(krun::RngDevice::new()?);

    if spec.vsock_exec_socket.is_some()
        || spec.vsock_proxy_socket.is_some()
        || spec.vsock_audio_socket.is_some()
        || spec.vsock_portal_socket.is_some()
    {
        let mut vsock =
            krun::VsockDevice::new(microbox_core::VSOCK_GUEST_CID, krun::TsiFlags::empty())?;
        vsock.set_proxy_limit(microbox_core::VSOCK_PROXY_LIMIT);
        vsock.set_send_queue_budget(microbox_core::VSOCK_SEND_QUEUE_BUDGET);
        if let Some(ref exec_sock) = spec.vsock_exec_socket {
            vsock.add_unix_port(microbox_core::VSOCK_EXEC_PORT, exec_sock, true);
        }
        if let Some(ref proxy_sock) = spec.vsock_proxy_socket {
            vsock.add_unix_port(microbox_core::VSOCK_PROXY_PORT, proxy_sock, false);
        }
        if let Some(ref audio_sock) = spec.vsock_audio_socket {
            vsock.add_unix_port(microbox_core::VSOCK_AUDIO_PORT, audio_sock, false);
        }
        if let Some(ref portal_sock) = spec.vsock_portal_socket {
            vsock.add_unix_port(microbox_core::VSOCK_PORTAL_PORT, portal_sock, false);
        }
        devices.add(vsock);
    }

    if let Some(ref net_cfg) = spec.net {
        let net_dev = krun::NetDevice::new_unixstream_path(
            "net0",
            &net_cfg.passt_socket,
            net_cfg.mac,
            0,
            krun::NetFlags::empty(),
        )?;
        devices.add(net_dev);
    }

    let mut capsets = krun::GpuCapset::empty();
    if spec.wayland_socket.is_some() {
        capsets |= krun::GpuCapset::CROSS_DOMAIN;
    }
    if spec.gpu_drm {
        #[cfg(feature = "gpu-drm")]
        {
            capsets |= match spec.gpu_backend {
                microbox_core::GpuBackend::Venus => krun::GpuCapset::VENUS,
                microbox_core::GpuBackend::Drm => krun::GpuCapset::DRM,
            };
        }
        #[cfg(not(feature = "gpu-drm"))]
        {
            return Err(VmmError::Validation(
                "GPU virglrenderer support requires building microbox-vmm with --features gpu-virgl (or --features gpu-drm) (install virglrenderer-devel first)".to_string(),
            ));
        }
    }
    if !capsets.is_empty() {
        let mut gpu = krun::GpuDevice::new(capsets)?;
        if let Some(ref wl_sock) = spec.wayland_socket {
            gpu.set_cross_domain_channel_path(krun::CrossDomainChannel::Wayland, Some(wl_sock))?;
        }
        if let Some(ref pw_sock) = spec.pw_socket {
            gpu.set_cross_domain_channel_path(krun::CrossDomainChannel::PipeWire, Some(pw_sock))?;
        }
        devices.add(gpu);
    }

    let mut builder = krun::VmmBuilder::new();
    builder
        .vcpus(spec.vcpus)?
        .ram_mib(spec.memory_mib)?
        .payload(payload)
        .devices(devices);

    let vmm = builder.build()?;
    match vmm.run_and_exit()? {}
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("microbox-vmm: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use microbox_core::{
        ClipboardPolicy, GUEST_NET_GATEWAY, GUEST_NET_IP, GUEST_NET_MASK, GUEST_PROXY_PORT,
        GpuBackend, GuestLaunchConfig, RootfsMode, SANDBOX_GID, SANDBOX_HOME, SANDBOX_UID,
        VSOCK_PROXY_PORT, VmmFsShare, VmmNetConfig,
    };

    use super::*;

    fn sample_spec() -> VmmLaunchSpec {
        VmmLaunchSpec {
            vcpus: 2,
            memory_mib: 2048,
            init_binary_path: PathBuf::from("/usr/libexec/microbox-init"),
            ld_so_cache_path: None,
            guest_config: GuestLaunchConfig {
                rootfs_mode: RootfsMode::HostFiltered,
                hostname: "test".to_string(),
                machine_id: "0123456789abcdef0123456789abcdef".to_string(),
                command: vec!["/usr/bin/id".to_string()],
                workdir: PathBuf::from(SANDBOX_HOME),
                env: BTreeMap::new(),
                uid: SANDBOX_UID,
                gid: SANDBOX_GID,
                mounts: vec![],
                timezone_link: None,
                has_ld_so_cache: false,
                session_mode: false,
                network: GuestNetworkConfig::None,
                wayland: false,
                gpu: false,
                gpu_backend: GpuBackend::Venus,
                clipboard: ClipboardPolicy::FocusedPaste,
                audio: false,
                open_uri: false,
                notifications: false,
                file_chooser: false,
                theme: None,
                user_fonts: false,
                user_themes: false,
                xwayland: false,
                camera: false,
                screen_cast: false,
                host_lang: None,
                host_current_desktop: None,
                flatpak_extensions: Vec::new(),
                flatpak_app_id: None,
            },
            fs_shares: vec![VmmFsShare {
                tag: "usr".to_string(),
                host_path: PathBuf::from("/usr"),
                read_only: true,
                fixed_owner: Some((0, 0)),
                zero_cache: false,
            }],
            vsock_exec_socket: None,
            console_log_path: None,
            net: None,
            vsock_proxy_socket: None,
            wayland_socket: None,
            wl_proxy_binary_path: None,
            gpu_drm: false,
            gpu_backend: GpuBackend::Venus,
            vsock_audio_socket: None,
            vsock_portal_socket: None,
            grants_dir: None,
            portal_binary_path: None,
            xwm_binary_path: None,
            pw_socket: None,
            pw_proxy_binary_path: None,
            secrets_key_path: None,
        }
    }

    #[test]
    fn validate_vmm_launch_spec_rejects_duplicate_or_root_tags() {
        let valid = sample_spec();
        assert!(validate_vmm_launch_spec(&valid).is_ok());

        let mut zero_vcpus = sample_spec();
        zero_vcpus.vcpus = 0;
        assert!(validate_vmm_launch_spec(&zero_vcpus).is_err());

        let mut low_mem = sample_spec();
        low_mem.memory_mib = 127;
        assert!(validate_vmm_launch_spec(&low_mem).is_err());

        let mut empty_shares = sample_spec();
        empty_shares.fs_shares.clear();
        assert!(validate_vmm_launch_spec(&empty_shares).is_err());

        let mut root_tag = sample_spec();
        root_tag.fs_shares.push(VmmFsShare {
            tag: "/dev/root".to_string(),
            host_path: PathBuf::from("/tmp"),
            read_only: true,
            fixed_owner: None,
            zero_cache: false,
        });
        assert!(validate_vmm_launch_spec(&root_tag).is_err());

        let mut empty_tag = sample_spec();
        empty_tag.fs_shares.push(VmmFsShare {
            tag: String::new(),
            host_path: PathBuf::from("/tmp"),
            read_only: true,
            fixed_owner: None,
            zero_cache: false,
        });
        assert!(validate_vmm_launch_spec(&empty_tag).is_err());

        let mut duplicate_tag = sample_spec();
        duplicate_tag.fs_shares.push(VmmFsShare {
            tag: "usr".to_string(),
            host_path: PathBuf::from("/tmp"),
            read_only: true,
            fixed_owner: None,
            zero_cache: false,
        });
        assert!(validate_vmm_launch_spec(&duplicate_tag).is_err());
    }

    #[test]
    fn validate_vmm_launch_spec_requires_vsock_socket_in_session_mode() {
        let mut session_no_vsock = sample_spec();
        session_no_vsock.guest_config.session_mode = true;
        assert!(validate_vmm_launch_spec(&session_no_vsock).is_err());

        let mut session_with_vsock = sample_spec();
        session_with_vsock.guest_config.session_mode = true;
        session_with_vsock.vsock_exec_socket = Some(PathBuf::from("/tmp/test.vsock"));
        assert!(validate_vmm_launch_spec(&session_with_vsock).is_ok());
    }

    #[test]
    fn validate_vmm_launch_spec_enforces_network_invariants() {
        let passt_cfg = VmmNetConfig {
            passt_socket: PathBuf::from("/tmp/test.passt"),
            mac: [0x02, 0x12, 0x34, 0x56, 0x78, 0x9a],
            allow_lan: false,
        };
        let proxy_sock = PathBuf::from("/tmp/test.proxy");
        let static_net = GuestNetworkConfig::StaticIpv4 {
            ip: GUEST_NET_IP,
            netmask: GUEST_NET_MASK,
            gateway: GUEST_NET_GATEWAY,
            dns: GUEST_NET_GATEWAY,
        };
        let allowlist_net = GuestNetworkConfig::AllowlistProxy {
            listen_port: GUEST_PROXY_PORT,
            vsock_port: VSOCK_PROXY_PORT,
        };

        // GuestNetworkConfig::None rejects net or vsock_proxy_socket.
        let mut none_with_net = sample_spec();
        none_with_net.net = Some(passt_cfg.clone());
        assert!(validate_vmm_launch_spec(&none_with_net).is_err());

        let mut none_with_proxy = sample_spec();
        none_with_proxy.vsock_proxy_socket = Some(proxy_sock.clone());
        assert!(validate_vmm_launch_spec(&none_with_proxy).is_err());

        // StaticIpv4 requires net and rejects vsock_proxy_socket.
        let mut static_missing_net = sample_spec();
        static_missing_net.guest_config.network = static_net.clone();
        assert!(validate_vmm_launch_spec(&static_missing_net).is_err());

        let mut static_with_proxy = sample_spec();
        static_with_proxy.guest_config.network = static_net.clone();
        static_with_proxy.net = Some(passt_cfg.clone());
        static_with_proxy.vsock_proxy_socket = Some(proxy_sock.clone());
        assert!(validate_vmm_launch_spec(&static_with_proxy).is_err());

        let mut static_valid = sample_spec();
        static_valid.guest_config.network = static_net;
        static_valid.net = Some(passt_cfg.clone());
        assert!(validate_vmm_launch_spec(&static_valid).is_ok());

        // AllowlistProxy requires vsock_proxy_socket and rejects net.
        let mut allowlist_missing_proxy = sample_spec();
        allowlist_missing_proxy.guest_config.network = allowlist_net.clone();
        assert!(validate_vmm_launch_spec(&allowlist_missing_proxy).is_err());

        let mut allowlist_with_net = sample_spec();
        allowlist_with_net.guest_config.network = allowlist_net.clone();
        allowlist_with_net.net = Some(passt_cfg);
        allowlist_with_net.vsock_proxy_socket = Some(proxy_sock.clone());
        assert!(validate_vmm_launch_spec(&allowlist_with_net).is_err());

        let mut allowlist_valid = sample_spec();
        allowlist_valid.guest_config.network = allowlist_net;
        allowlist_valid.vsock_proxy_socket = Some(proxy_sock);
        assert!(validate_vmm_launch_spec(&allowlist_valid).is_ok());
    }

    #[test]
    fn validate_vmm_launch_spec_enforces_wayland_invariants() {
        let wl_sock = PathBuf::from("/tmp/test.wayland");
        let wl_proxy = PathBuf::from("/usr/libexec/microbox-wl-proxy");

        let mut disabled_with_socket = sample_spec();
        disabled_with_socket.wayland_socket = Some(wl_sock.clone());
        assert!(validate_vmm_launch_spec(&disabled_with_socket).is_err());

        let mut disabled_with_proxy = sample_spec();
        disabled_with_proxy.wl_proxy_binary_path = Some(wl_proxy.clone());
        assert!(validate_vmm_launch_spec(&disabled_with_proxy).is_err());

        let mut enabled_missing_both = sample_spec();
        enabled_missing_both.guest_config.wayland = true;
        assert!(validate_vmm_launch_spec(&enabled_missing_both).is_err());

        let mut enabled_missing_proxy = sample_spec();
        enabled_missing_proxy.guest_config.wayland = true;
        enabled_missing_proxy.wayland_socket = Some(wl_sock.clone());
        assert!(validate_vmm_launch_spec(&enabled_missing_proxy).is_err());

        let mut enabled_missing_socket = sample_spec();
        enabled_missing_socket.guest_config.wayland = true;
        enabled_missing_socket.wl_proxy_binary_path = Some(wl_proxy.clone());
        assert!(validate_vmm_launch_spec(&enabled_missing_socket).is_err());

        let mut enabled_valid = sample_spec();
        enabled_valid.guest_config.wayland = true;
        enabled_valid.wayland_socket = Some(wl_sock);
        enabled_valid.wl_proxy_binary_path = Some(wl_proxy);
        enabled_valid.vsock_portal_socket = Some(PathBuf::from("/tmp/test.portal"));
        enabled_valid.portal_binary_path = Some(PathBuf::from("/usr/libexec/microbox-portal"));
        assert!(validate_vmm_launch_spec(&enabled_valid).is_ok());

        let mut enabled_missing_portal_sock = enabled_valid.clone();
        enabled_missing_portal_sock.vsock_portal_socket = None;
        assert!(validate_vmm_launch_spec(&enabled_missing_portal_sock).is_err());

        let mut xwayland_without_wayland = sample_spec();
        xwayland_without_wayland.guest_config.xwayland = true;
        xwayland_without_wayland.xwm_binary_path =
            Some(PathBuf::from("/usr/libexec/microbox-xwm"));
        assert!(validate_vmm_launch_spec(&xwayland_without_wayland).is_err());

        let mut xwayland_missing_xwm = enabled_valid.clone();
        xwayland_missing_xwm.guest_config.xwayland = true;
        assert!(validate_vmm_launch_spec(&xwayland_missing_xwm).is_err());

        let mut xwayland_extra_xwm = enabled_valid.clone();
        xwayland_extra_xwm.xwm_binary_path = Some(PathBuf::from("/usr/libexec/microbox-xwm"));
        assert!(validate_vmm_launch_spec(&xwayland_extra_xwm).is_err());

        let mut xwayland_with_wayland = enabled_valid;
        xwayland_with_wayland.guest_config.xwayland = true;
        xwayland_with_wayland.xwm_binary_path = Some(PathBuf::from("/usr/libexec/microbox-xwm"));
        assert!(validate_vmm_launch_spec(&xwayland_with_wayland).is_ok());
    }

    #[test]
    fn validate_vmm_launch_spec_enforces_pipewire_invariants() {
        let pw_sock = PathBuf::from("/tmp/test.pw.sock");
        let pw_proxy = PathBuf::from("/usr/libexec/microbox-pw-proxy");

        let mut camera_without_wayland = sample_spec();
        camera_without_wayland.guest_config.camera = true;
        camera_without_wayland.pw_socket = Some(pw_sock.clone());
        camera_without_wayland.pw_proxy_binary_path = Some(pw_proxy.clone());
        assert!(validate_vmm_launch_spec(&camera_without_wayland).is_err());

        let mut screen_cast_without_wayland = sample_spec();
        screen_cast_without_wayland.guest_config.screen_cast = true;
        screen_cast_without_wayland.pw_socket = Some(pw_sock.clone());
        screen_cast_without_wayland.pw_proxy_binary_path = Some(pw_proxy.clone());
        assert!(validate_vmm_launch_spec(&screen_cast_without_wayland).is_err());

        let mut wayland_valid = sample_spec();
        wayland_valid.guest_config.wayland = true;
        wayland_valid.wayland_socket = Some(PathBuf::from("/tmp/test.wayland"));
        wayland_valid.wl_proxy_binary_path = Some(PathBuf::from("/usr/libexec/microbox-wl-proxy"));
        wayland_valid.vsock_portal_socket = Some(PathBuf::from("/tmp/test.portal"));
        wayland_valid.portal_binary_path = Some(PathBuf::from("/usr/libexec/microbox-portal"));

        let mut extra_pw_sock = wayland_valid.clone();
        extra_pw_sock.pw_socket = Some(pw_sock.clone());
        assert!(validate_vmm_launch_spec(&extra_pw_sock).is_err());

        let mut extra_pw_proxy = wayland_valid.clone();
        extra_pw_proxy.pw_proxy_binary_path = Some(pw_proxy.clone());
        assert!(validate_vmm_launch_spec(&extra_pw_proxy).is_err());

        let mut camera_missing_sock = wayland_valid.clone();
        camera_missing_sock.guest_config.camera = true;
        camera_missing_sock.pw_proxy_binary_path = Some(pw_proxy.clone());
        assert!(validate_vmm_launch_spec(&camera_missing_sock).is_err());

        let mut camera_missing_proxy = wayland_valid.clone();
        camera_missing_proxy.guest_config.camera = true;
        camera_missing_proxy.pw_socket = Some(pw_sock.clone());
        assert!(validate_vmm_launch_spec(&camera_missing_proxy).is_err());

        let mut screen_cast_missing_sock = wayland_valid.clone();
        screen_cast_missing_sock.guest_config.screen_cast = true;
        screen_cast_missing_sock.pw_proxy_binary_path = Some(pw_proxy.clone());
        assert!(validate_vmm_launch_spec(&screen_cast_missing_sock).is_err());

        let mut screen_cast_missing_proxy = wayland_valid.clone();
        screen_cast_missing_proxy.guest_config.screen_cast = true;
        screen_cast_missing_proxy.pw_socket = Some(pw_sock.clone());
        assert!(validate_vmm_launch_spec(&screen_cast_missing_proxy).is_err());

        let mut camera_valid = wayland_valid.clone();
        camera_valid.guest_config.camera = true;
        camera_valid.pw_socket = Some(pw_sock.clone());
        camera_valid.pw_proxy_binary_path = Some(pw_proxy.clone());
        assert!(validate_vmm_launch_spec(&camera_valid).is_ok());

        let mut screen_cast_valid = wayland_valid.clone();
        screen_cast_valid.guest_config.screen_cast = true;
        screen_cast_valid.pw_socket = Some(pw_sock.clone());
        screen_cast_valid.pw_proxy_binary_path = Some(pw_proxy.clone());
        assert!(validate_vmm_launch_spec(&screen_cast_valid).is_ok());

        let mut both_valid = wayland_valid;
        both_valid.guest_config.camera = true;
        both_valid.guest_config.screen_cast = true;
        both_valid.pw_socket = Some(pw_sock);
        both_valid.pw_proxy_binary_path = Some(pw_proxy);
        assert!(validate_vmm_launch_spec(&both_valid).is_ok());
    }

    #[test]
    fn validate_vmm_launch_spec_enforces_gpu_drm_invariants() {
        let mut drm_without_guest_gpu = sample_spec();
        drm_without_guest_gpu.gpu_drm = true;
        assert!(validate_vmm_launch_spec(&drm_without_guest_gpu).is_err());

        let mut guest_gpu_without_drm = sample_spec();
        guest_gpu_without_drm.guest_config.gpu = true;
        assert!(validate_vmm_launch_spec(&guest_gpu_without_drm).is_err());

        let mut gpu_only = sample_spec();
        gpu_only.guest_config.gpu = true;
        gpu_only.gpu_drm = true;
        assert!(validate_vmm_launch_spec(&gpu_only).is_ok());

        let mut gpu_and_wayland = sample_spec();
        gpu_and_wayland.guest_config.wayland = true;
        gpu_and_wayland.wayland_socket = Some(PathBuf::from("/tmp/test.wayland"));
        gpu_and_wayland.wl_proxy_binary_path =
            Some(PathBuf::from("/usr/libexec/microbox-wl-proxy"));
        gpu_and_wayland.vsock_portal_socket = Some(PathBuf::from("/tmp/test.portal"));
        gpu_and_wayland.portal_binary_path = Some(PathBuf::from("/usr/libexec/microbox-portal"));
        gpu_and_wayland.guest_config.gpu = true;
        gpu_and_wayland.gpu_drm = true;
        assert!(validate_vmm_launch_spec(&gpu_and_wayland).is_ok());

        let mut backend_mismatch_drm_spec = sample_spec();
        backend_mismatch_drm_spec.guest_config.gpu = true;
        backend_mismatch_drm_spec.gpu_drm = true;
        backend_mismatch_drm_spec.gpu_backend = GpuBackend::Drm;
        assert!(validate_vmm_launch_spec(&backend_mismatch_drm_spec).is_err());

        let mut backend_mismatch_drm_guest = sample_spec();
        backend_mismatch_drm_guest.guest_config.gpu = true;
        backend_mismatch_drm_guest.gpu_drm = true;
        backend_mismatch_drm_guest.guest_config.gpu_backend = GpuBackend::Drm;
        assert!(validate_vmm_launch_spec(&backend_mismatch_drm_guest).is_err());

        let mut backend_drm_valid = sample_spec();
        backend_drm_valid.guest_config.gpu = true;
        backend_drm_valid.gpu_drm = true;
        backend_drm_valid.gpu_backend = GpuBackend::Drm;
        backend_drm_valid.guest_config.gpu_backend = GpuBackend::Drm;
        assert!(validate_vmm_launch_spec(&backend_drm_valid).is_ok());
    }

    #[test]
    fn validate_vmm_launch_spec_enforces_desktop_bridge_invariants() {
        let audio_sock = PathBuf::from("/tmp/test.audio");
        let portal_sock = PathBuf::from("/tmp/test.portal");
        let portal_bin = PathBuf::from("/usr/libexec/microbox-portal");
        let grants_dir = PathBuf::from("/tmp/test.grants");

        // Audio symmetry.
        let mut audio_missing_sock = sample_spec();
        audio_missing_sock.guest_config.audio = true;
        assert!(validate_vmm_launch_spec(&audio_missing_sock).is_err());

        let mut audio_extra_sock = sample_spec();
        audio_extra_sock.vsock_audio_socket = Some(audio_sock.clone());
        assert!(validate_vmm_launch_spec(&audio_extra_sock).is_err());

        let mut audio_valid = sample_spec();
        audio_valid.guest_config.audio = true;
        audio_valid.vsock_audio_socket = Some(audio_sock.clone());
        assert!(validate_vmm_launch_spec(&audio_valid).is_ok());

        // Portal symmetry.
        let mut portal_extra_sock = sample_spec();
        portal_extra_sock.vsock_portal_socket = Some(portal_sock.clone());
        assert!(validate_vmm_launch_spec(&portal_extra_sock).is_err());

        let mut portal_extra_bin = sample_spec();
        portal_extra_bin.portal_binary_path = Some(portal_bin.clone());
        assert!(validate_vmm_launch_spec(&portal_extra_bin).is_err());

        let mut open_uri_missing_sock = sample_spec();
        open_uri_missing_sock.guest_config.open_uri = true;
        open_uri_missing_sock.portal_binary_path = Some(portal_bin.clone());
        assert!(validate_vmm_launch_spec(&open_uri_missing_sock).is_err());

        let mut open_uri_missing_bin = sample_spec();
        open_uri_missing_bin.guest_config.open_uri = true;
        open_uri_missing_bin.vsock_portal_socket = Some(portal_sock.clone());
        assert!(validate_vmm_launch_spec(&open_uri_missing_bin).is_err());

        let mut notifications_missing_sock = sample_spec();
        notifications_missing_sock.guest_config.notifications = true;
        notifications_missing_sock.portal_binary_path = Some(portal_bin.clone());
        assert!(validate_vmm_launch_spec(&notifications_missing_sock).is_err());

        let mut notifications_valid = sample_spec();
        notifications_valid.guest_config.notifications = true;
        notifications_valid.vsock_portal_socket = Some(portal_sock.clone());
        notifications_valid.portal_binary_path = Some(portal_bin.clone());
        assert!(validate_vmm_launch_spec(&notifications_valid).is_ok());

        let mut wayland_missing_portal_bin = sample_spec();
        wayland_missing_portal_bin.guest_config.wayland = true;
        wayland_missing_portal_bin.wayland_socket = Some(PathBuf::from("/tmp/test.wayland"));
        wayland_missing_portal_bin.wl_proxy_binary_path =
            Some(PathBuf::from("/usr/libexec/microbox-wl-proxy"));
        wayland_missing_portal_bin.vsock_portal_socket = Some(portal_sock.clone());
        assert!(validate_vmm_launch_spec(&wayland_missing_portal_bin).is_err());

        let mut wayland_missing_portal_sock = sample_spec();
        wayland_missing_portal_sock.guest_config.wayland = true;
        wayland_missing_portal_sock.wayland_socket = Some(PathBuf::from("/tmp/test.wayland"));
        wayland_missing_portal_sock.wl_proxy_binary_path =
            Some(PathBuf::from("/usr/libexec/microbox-wl-proxy"));
        wayland_missing_portal_sock.portal_binary_path = Some(portal_bin.clone());
        assert!(validate_vmm_launch_spec(&wayland_missing_portal_sock).is_err());

        let mut open_uri_valid = sample_spec();
        open_uri_valid.guest_config.open_uri = true;
        open_uri_valid.vsock_portal_socket = Some(portal_sock.clone());
        open_uri_valid.portal_binary_path = Some(portal_bin.clone());
        assert!(validate_vmm_launch_spec(&open_uri_valid).is_ok());

        let mut secrets_key_without_portal = sample_spec();
        secrets_key_without_portal.secrets_key_path = Some(PathBuf::from("/tmp/secrets.key"));
        assert!(validate_vmm_launch_spec(&secrets_key_without_portal).is_err());

        let mut secrets_key_with_portal = open_uri_valid.clone();
        secrets_key_with_portal.secrets_key_path = Some(PathBuf::from("/tmp/secrets.key"));
        assert!(validate_vmm_launch_spec(&secrets_key_with_portal).is_ok());

        // File chooser + zero-cache grants symmetry.
        let mut fc_missing_all = sample_spec();
        fc_missing_all.guest_config.file_chooser = true;
        assert!(validate_vmm_launch_spec(&fc_missing_all).is_err());

        let mut grants_without_fc = sample_spec();
        grants_without_fc.grants_dir = Some(grants_dir.clone());
        assert!(validate_vmm_launch_spec(&grants_without_fc).is_err());

        let mut fc_missing_grants_dir = sample_spec();
        fc_missing_grants_dir.guest_config.file_chooser = true;
        fc_missing_grants_dir.vsock_portal_socket = Some(portal_sock.clone());
        fc_missing_grants_dir.portal_binary_path = Some(portal_bin.clone());
        assert!(validate_vmm_launch_spec(&fc_missing_grants_dir).is_err());

        let mut fc_missing_grants_share = sample_spec();
        fc_missing_grants_share.guest_config.file_chooser = true;
        fc_missing_grants_share.vsock_portal_socket = Some(portal_sock.clone());
        fc_missing_grants_share.portal_binary_path = Some(portal_bin);
        fc_missing_grants_share.grants_dir = Some(grants_dir.clone());
        assert!(validate_vmm_launch_spec(&fc_missing_grants_share).is_err());

        let mut fc_cached_grants_share = fc_missing_grants_share.clone();
        fc_cached_grants_share.fs_shares.push(VmmFsShare {
            tag: "grants".to_string(),
            host_path: grants_dir.clone(),
            read_only: false,
            fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
            zero_cache: false,
        });
        assert!(validate_vmm_launch_spec(&fc_cached_grants_share).is_err());

        let mut fc_valid = fc_missing_grants_share;
        fc_valid.fs_shares.push(VmmFsShare {
            tag: "grants".to_string(),
            host_path: grants_dir,
            read_only: false,
            fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
            zero_cache: true,
        });
        fc_valid.guest_config.audio = true;
        fc_valid.vsock_audio_socket = Some(audio_sock);
        assert!(validate_vmm_launch_spec(&fc_valid).is_ok());
    }

    #[test]
    fn read_launch_spec_rejects_negative_and_stdio_fds() {
        for fd in [-1, 0, 1, 2] {
            assert!(
                matches!(read_launch_spec(fd), Err(VmmError::Validation(_))),
                "expected Validation error for fd {fd}"
            );
        }
    }
}
