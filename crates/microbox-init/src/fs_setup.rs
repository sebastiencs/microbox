use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{self as unix_fs, PermissionsExt};
use std::path::Path;

use microbox_core::{
    GUEST_WAYLAND_DISPLAY, GUEST_XDG_RUNTIME_DIR, GuestLaunchConfig, GuestMount,
    GuestNetworkConfig, RootfsMode, SANDBOX_HOME, SANDBOX_USER,
};

use crate::net::render_resolv_conf_for_network;

pub const FEDORA_CA_BUNDLE: &str = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";

const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const DEFAULT_TERM: &str = "xterm-256color";

/// Renders a minimal `/etc/passwd` containing `root` and the sandbox user.
pub fn render_passwd(user: &str, uid: u32, gid: u32, home: &str) -> String {
    format!("root:x:0:0:root:/root:/bin/sh\n{user}:x:{uid}:{gid}:{user}:{home}:/bin/sh\n")
}

/// Renders a minimal `/etc/group` containing `root` and the sandbox group.
pub fn render_group(user: &str, gid: u32) -> String {
    format!("root:x:0:\n{user}:x:{gid}:\n")
}

/// Renders `/etc/hosts` mapping localhost to the guest hostname.
pub fn render_hosts(hostname: &str) -> String {
    format!("127.0.0.1 localhost {hostname}\n::1 localhost {hostname}\n")
}

/// Renders `/etc/nsswitch.conf` for local file passwd/group and hosts resolution.
pub fn render_nsswitch() -> &'static str {
    "passwd: files\ngroup: files\nhosts: files dns\n"
}

/// Builds the child process environment with sandbox defaults plus `cfg.env` overrides.
pub fn build_child_env(cfg: &GuestLaunchConfig) -> Vec<(String, String)> {
    let mut env = BTreeMap::new();
    env.insert("HOME".to_string(), SANDBOX_HOME.to_string());
    env.insert("USER".to_string(), SANDBOX_USER.to_string());
    env.insert("LOGNAME".to_string(), SANDBOX_USER.to_string());
    env.insert("PATH".to_string(), DEFAULT_PATH.to_string());
    env.insert("TERM".to_string(), DEFAULT_TERM.to_string());
    env.insert("SSL_CERT_FILE".to_string(), FEDORA_CA_BUNDLE.to_string());

    if let GuestNetworkConfig::AllowlistProxy { listen_port, .. } = cfg.network {
        let proxy_url = format!("http://127.0.0.1:{listen_port}");
        env.insert("HTTP_PROXY".to_string(), proxy_url.clone());
        env.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
        env.insert("http_proxy".to_string(), proxy_url.clone());
        env.insert("https_proxy".to_string(), proxy_url);
        env.insert("NO_PROXY".to_string(), "localhost,127.0.0.1".to_string());
        env.insert("no_proxy".to_string(), "localhost,127.0.0.1".to_string());
    }

    if cfg.wayland {
        env.insert(
            "XDG_RUNTIME_DIR".to_string(),
            GUEST_XDG_RUNTIME_DIR.to_string(),
        );
        env.insert(
            "WAYLAND_DISPLAY".to_string(),
            GUEST_WAYLAND_DISPLAY.to_string(),
        );
    }

    for (key, value) in &cfg.env {
        env.insert(key.clone(), value.clone());
    }

    env.into_iter().collect()
}

/// Converts a UTF-8 string into a `CString` for syscalls.
pub(crate) fn to_cstring(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Converts an OS `Path` into a `CString` for syscalls.
pub(crate) fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn mount_fs(
    source: &str,
    target: &Path,
    fstype: &str,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let src_c = to_cstring(source)?;
    let tgt_c = path_to_cstring(target)?;
    let fs_c = to_cstring(fstype)?;
    let data_c = data.map(to_cstring).transpose()?;
    let data_ptr = data_c
        .as_ref()
        .map_or(std::ptr::null(), |c| c.as_ptr().cast());

    let rc = unsafe {
        libc::mount(
            src_c.as_ptr(),
            tgt_c.as_ptr(),
            fs_c.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("mount {source} ({fstype}) at {}: {err}", target.display()),
        ));
    }
    Ok(())
}

fn mount_guest_shares(mounts: &[GuestMount]) -> io::Result<()> {
    let newroot = Path::new("/newroot");
    for m in mounts {
        let rel = m.target.strip_prefix("/").unwrap_or(&m.target);
        let target = newroot.join(rel);
        fs::create_dir_all(&target)?;
        let mut flags: libc::c_ulong = 0;
        if m.read_only {
            flags |= libc::MS_RDONLY;
        }
        if m.nosuid {
            flags |= libc::MS_NOSUID;
        }
        mount_fs(&m.tag, &target, "virtiofs", flags, None)?;
    }
    Ok(())
}

fn write_mode(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    fs::write(path, contents)?;
    fs::set_permissions(path, Permissions::from_mode(mode))
}

/// Stages the static `microbox-wl-proxy` binary into `/newroot/run/microbox-wl-proxy` (`0o755`).
pub fn stage_wl_proxy_binary(wl_proxy_bytes: &[u8]) -> io::Result<()> {
    write_mode(
        Path::new("/newroot/run/microbox-wl-proxy"),
        wl_proxy_bytes,
        0o755,
    )
}

fn create_char_node(path: &Path, major: u32, minor: u32, mode: libc::mode_t) -> io::Result<()> {
    let path_c = path_to_cstring(path)?;
    let dev = libc::makedev(major, minor);
    let rc = unsafe { libc::mknod(path_c.as_ptr(), libc::S_IFCHR | mode, dev) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    }
    Ok(())
}

/// Sets up `/newroot` according to `cfg.rootfs_mode`, mounts all configured `virtiofs` shares,
/// and populates synthetic `/etc` files in `HostFiltered` mode.
pub fn setup_newroot(cfg: &GuestLaunchConfig, ld_so_cache: Option<&[u8]>) -> io::Result<()> {
    let newroot = Path::new("/newroot");

    match &cfg.rootfs_mode {
        RootfsMode::HostFiltered => {
            mount_fs("tmpfs", newroot, "tmpfs", 0, Some("size=256M,mode=0755"))?;

            for dir in [
                "usr",
                "etc",
                "etc/pki",
                "etc/pki/ca-trust",
                "etc/pki/tls",
                "etc/pki/tls/certs",
                "etc/ssl",
                "etc/ssl/certs",
                "etc/fonts",
                "home",
                "home/sandbox",
                "proc",
                "sys",
                "dev",
                "tmp",
                "run",
                "var",
                "var/tmp",
                "oldroot",
            ] {
                fs::create_dir_all(newroot.join(dir))?;
            }
            fs::set_permissions(newroot.join("var/tmp"), Permissions::from_mode(0o1777))?;

            let home_c = path_to_cstring(&newroot.join("home/sandbox"))?;
            unsafe {
                let _ = libc::chown(
                    home_c.as_ptr(),
                    cfg.uid as libc::uid_t,
                    cfg.gid as libc::gid_t,
                );
            }

            for (link, target) in [
                ("bin", "usr/bin"),
                ("sbin", "usr/sbin"),
                ("lib", "usr/lib"),
                ("lib64", "usr/lib64"),
            ] {
                unix_fs::symlink(target, newroot.join(link))?;
            }

            mount_guest_shares(&cfg.mounts)?;

            let etc = newroot.join("etc");
            write_mode(
                &etc.join("passwd"),
                render_passwd(SANDBOX_USER, cfg.uid, cfg.gid, SANDBOX_HOME).as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("group"),
                render_group(SANDBOX_USER, cfg.gid).as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("hosts"),
                render_hosts(&cfg.hostname).as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("nsswitch.conf"),
                render_nsswitch().as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("resolv.conf"),
                render_resolv_conf_for_network(&cfg.network).as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("machine-id"),
                format!("{}\n", cfg.machine_id).as_bytes(),
                0o444,
            )?;
            if let Some(cache) = ld_so_cache {
                write_mode(&etc.join("ld.so.cache"), cache, 0o644)?;
            }

            for link_path in [
                "etc/ssl/cert.pem",
                "etc/pki/tls/cert.pem",
                "etc/ssl/certs/ca-bundle.crt",
                "etc/ssl/certs/ca-certificates.crt",
            ] {
                unix_fs::symlink(FEDORA_CA_BUNDLE, newroot.join(link_path))?;
            }

            if let Some(ref tz) = cfg.timezone_link {
                unix_fs::symlink(tz, etc.join("localtime"))?;
            }
        }
        RootfsMode::Custom(_) => {
            mount_fs("rootfs", newroot, "virtiofs", 0, None)?;
            for dir in ["oldroot", "proc", "sys", "dev", "tmp", "run"] {
                fs::create_dir_all(newroot.join(dir))?;
            }
            mount_guest_shares(&cfg.mounts)?;
            let machine_id_path = newroot.join("etc/machine-id");
            if newroot.join("etc").is_dir() {
                let _ = fs::write(machine_id_path, format!("{}\n", cfg.machine_id));
            }
            if matches!(cfg.network, GuestNetworkConfig::StaticIpv4 { .. }) {
                let etc = newroot.join("etc");
                fs::create_dir_all(&etc)?;
                let resolv_path = etc.join("resolv.conf");
                if let Ok(meta) = fs::symlink_metadata(&resolv_path)
                    && meta.file_type().is_symlink()
                {
                    fs::remove_file(&resolv_path)?;
                }
                write_mode(
                    &resolv_path,
                    render_resolv_conf_for_network(&cfg.network).as_bytes(),
                    0o644,
                )?;
            }
        }
    }

    Ok(())
}

/// Mounts `/proc`, `/sys`, `/dev` (with `tmpfs` fallback), `/dev/pts`, `/tmp`, and `/run` under `/newroot`.
pub fn mount_virtual_filesystems() -> io::Result<()> {
    mount_fs(
        "proc",
        Path::new("/newroot/proc"),
        "proc",
        libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
        None,
    )?;
    mount_fs(
        "sysfs",
        Path::new("/newroot/sys"),
        "sysfs",
        libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
        None,
    )?;

    if mount_fs("devtmpfs", Path::new("/newroot/dev"), "devtmpfs", 0, None).is_err() {
        mount_fs(
            "tmpfs",
            Path::new("/newroot/dev"),
            "tmpfs",
            libc::MS_NOSUID,
            Some("mode=0755"),
        )?;
        create_char_node(Path::new("/newroot/dev/null"), 1, 3, 0o666)?;
        create_char_node(Path::new("/newroot/dev/zero"), 1, 5, 0o666)?;
        create_char_node(Path::new("/newroot/dev/urandom"), 1, 9, 0o666)?;
        create_char_node(Path::new("/newroot/dev/tty"), 5, 0, 0o666)?;
        create_char_node(Path::new("/newroot/dev/console"), 5, 1, 0o600)?;
        create_char_node(Path::new("/newroot/dev/ptmx"), 5, 2, 0o666)?;
    }

    fs::create_dir_all("/newroot/dev/pts")?;
    mount_fs(
        "devpts",
        Path::new("/newroot/dev/pts"),
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        None,
    )?;

    mount_fs(
        "tmpfs",
        Path::new("/newroot/tmp"),
        "tmpfs",
        libc::MS_NODEV | libc::MS_NOSUID,
        Some("mode=1777"),
    )?;
    mount_fs(
        "tmpfs",
        Path::new("/newroot/run"),
        "tmpfs",
        libc::MS_NODEV | libc::MS_NOSUID,
        Some("mode=0755"),
    )?;

    Ok(())
}

/// Pivots the root filesystem to `/newroot` and detaches/removes `/oldroot`.
pub fn pivot_to_newroot() -> io::Result<()> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            c"/newroot".as_ptr(),
            c"/newroot/oldroot".as_ptr(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    std::env::set_current_dir("/")?;

    let umount_rc = unsafe { libc::umount2(c"/oldroot".as_ptr(), libc::MNT_DETACH) };
    if umount_rc < 0 {
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EEXIST)) {
            return Err(err);
        }
    }

    if let Err(err) = fs::remove_dir("/oldroot") {
        if err.kind() != io::ErrorKind::NotFound
            && !matches!(
                err.raw_os_error(),
                Some(libc::EEXIST | libc::ENOENT | libc::EBUSY)
            )
        {
            return Err(err);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use microbox_core::{ClipboardPolicy, SANDBOX_GID, SANDBOX_UID};

    use super::*;

    #[test]
    fn render_etc_files_and_child_env() {
        assert_eq!(
            render_passwd("sandbox", 1000, 1000, "/home/sandbox"),
            "root:x:0:0:root:/root:/bin/sh\nsandbox:x:1000:1000:sandbox:/home/sandbox:/bin/sh\n"
        );
        assert_eq!(
            render_group("sandbox", 1000),
            "root:x:0:\nsandbox:x:1000:\n"
        );
        assert_eq!(
            render_hosts("devbox"),
            "127.0.0.1 localhost devbox\n::1 localhost devbox\n"
        );
        assert_eq!(
            render_nsswitch(),
            "passwd: files\ngroup: files\nhosts: files dns\n"
        );

        let mut env = BTreeMap::new();
        env.insert("TERM".to_string(), "alacritty".to_string());
        env.insert("RUST_LOG".to_string(), "debug".to_string());

        let cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env,
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
            session_mode: false,
            network: GuestNetworkConfig::None,
            wayland: false,
            gpu: false,
            clipboard: ClipboardPolicy::FocusedPaste,
            audio: false,
            open_uri: false,
            notifications: false,
            file_chooser: false,
        };

        let built: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(built.get("HOME").map(String::as_str), Some(SANDBOX_HOME));
        assert_eq!(built.get("USER").map(String::as_str), Some(SANDBOX_USER));
        assert_eq!(built.get("LOGNAME").map(String::as_str), Some(SANDBOX_USER));
        assert_eq!(
            built.get("PATH").map(String::as_str),
            Some("/usr/local/bin:/usr/bin:/bin")
        );
        assert_eq!(built.get("TERM").map(String::as_str), Some("alacritty"));
        assert_eq!(
            built.get("SSL_CERT_FILE").map(String::as_str),
            Some(FEDORA_CA_BUNDLE)
        );
        assert_eq!(built.get("RUST_LOG").map(String::as_str), Some("debug"));

        let mut default_cfg = cfg;
        default_cfg.env.clear();
        let default_built: BTreeMap<String, String> =
            build_child_env(&default_cfg).into_iter().collect();
        assert_eq!(
            default_built.get("TERM").map(String::as_str),
            Some("xterm-256color")
        );
    }

    #[test]
    fn build_child_env_sets_proxy_vars_in_allowlist_mode() {
        let mut overrides = BTreeMap::new();
        overrides.insert("HTTP_PROXY".to_string(), "http://custom:8080".to_string());

        let cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: overrides,
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
            session_mode: true,
            network: GuestNetworkConfig::AllowlistProxy {
                listen_port: 3128,
                vsock_port: 5001,
            },
            wayland: false,
            gpu: false,
            clipboard: ClipboardPolicy::FocusedPaste,
            audio: false,
            open_uri: false,
            notifications: false,
            file_chooser: false,
        };

        let built: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            built.get("HTTP_PROXY").map(String::as_str),
            Some("http://custom:8080")
        );
        assert_eq!(
            built.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
        assert_eq!(
            built.get("http_proxy").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
        assert_eq!(
            built.get("https_proxy").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
        assert_eq!(
            built.get("NO_PROXY").map(String::as_str),
            Some("localhost,127.0.0.1")
        );
        assert_eq!(
            built.get("no_proxy").map(String::as_str),
            Some("localhost,127.0.0.1")
        );
    }

    #[test]
    fn build_child_env_sets_wayland_vars_when_enabled() {
        let mut overrides = BTreeMap::new();
        overrides.insert("WAYLAND_DISPLAY".to_string(), "wayland-custom".to_string());

        let mut cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
            session_mode: true,
            network: GuestNetworkConfig::None,
            wayland: false,
            gpu: false,
            clipboard: ClipboardPolicy::FocusedPaste,
            audio: false,
            open_uri: false,
            notifications: false,
            file_chooser: false,
        };

        let disabled: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert!(!disabled.contains_key("XDG_RUNTIME_DIR"));
        assert!(!disabled.contains_key("WAYLAND_DISPLAY"));

        cfg.wayland = true;
        let enabled: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            enabled.get("XDG_RUNTIME_DIR").map(String::as_str),
            Some(GUEST_XDG_RUNTIME_DIR)
        );
        assert_eq!(
            enabled.get("WAYLAND_DISPLAY").map(String::as_str),
            Some(GUEST_WAYLAND_DISPLAY)
        );

        cfg.env = overrides;
        let overridden: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            overridden.get("XDG_RUNTIME_DIR").map(String::as_str),
            Some(GUEST_XDG_RUNTIME_DIR)
        );
        assert_eq!(
            overridden.get("WAYLAND_DISPLAY").map(String::as_str),
            Some("wayland-custom")
        );
    }
}
