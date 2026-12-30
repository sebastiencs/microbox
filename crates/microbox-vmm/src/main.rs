use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::os::fd::{AsFd, FromRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use krun::DeviceManager;
use microbox_core::VmmLaunchSpec;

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

fn run(args: Args) -> Result<(), VmmError> {
    let spec = read_launch_spec(args.spec_fd)?;
    validate_vmm_launch_spec(&spec).map_err(VmmError::Validation)?;

    let init_bytes = std::fs::read(&spec.init_binary_path)?;
    let ld_cache_bytes = spec
        .ld_so_cache_path
        .as_deref()
        .map(std::fs::read)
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
    payload.append_cmdline("root=/dev/root init=/microbox-init");

    let mut devices = krun::MmioDeviceManager::new();

    let mut overlay = krun::FsOverlay::new();
    overlay.add_dir(b"dev", 0o755)?;
    overlay.add_dir(b"newroot", 0o755)?;
    overlay.add_file(b"microbox-init", &init_bytes, 0o755, false)?;
    overlay.add_file(b"microbox-config.json", &config_bytes, 0o600, true)?;
    if let Some(ref cache_bytes) = ld_cache_bytes {
        overlay.add_file(b"microbox-ld.so.cache", cache_bytes, 0o644, true)?;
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

    if let Some(ref vsock_path) = spec.vsock_exec_socket {
        let mut vsock =
            krun::VsockDevice::new(microbox_core::VSOCK_GUEST_CID, krun::TsiFlags::empty())?;
        vsock.set_proxy_limit(microbox_core::VSOCK_PROXY_LIMIT);
        vsock.set_send_queue_budget(microbox_core::VSOCK_SEND_QUEUE_BUDGET);
        vsock.add_unix_port(microbox_core::VSOCK_EXEC_PORT, vsock_path, true);
        devices.add(vsock);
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
        GuestLaunchConfig, RootfsMode, SANDBOX_GID, SANDBOX_HOME, SANDBOX_UID, VmmFsShare,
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
            },
            fs_shares: vec![VmmFsShare {
                tag: "usr".to_string(),
                host_path: PathBuf::from("/usr"),
                read_only: true,
                fixed_owner: Some((0, 0)),
            }],
            vsock_exec_socket: None,
            console_log_path: None,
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
        });
        assert!(validate_vmm_launch_spec(&root_tag).is_err());

        let mut empty_tag = sample_spec();
        empty_tag.fs_shares.push(VmmFsShare {
            tag: String::new(),
            host_path: PathBuf::from("/tmp"),
            read_only: true,
            fixed_owner: None,
        });
        assert!(validate_vmm_launch_spec(&empty_tag).is_err());

        let mut duplicate_tag = sample_spec();
        duplicate_tag.fs_shares.push(VmmFsShare {
            tag: "usr".to_string(),
            host_path: PathBuf::from("/tmp"),
            read_only: true,
            fixed_owner: None,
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
    fn read_launch_spec_rejects_negative_and_stdio_fds() {
        for fd in [-1, 0, 1, 2] {
            assert!(
                matches!(read_launch_spec(fd), Err(VmmError::Validation(_))),
                "expected Validation error for fd {fd}"
            );
        }
    }
}
