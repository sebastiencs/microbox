mod fs_setup;
mod net;
mod session;

use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::RawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use microbox_core::{
    ClipboardPolicy, GUEST_DBUS_SOCKET, GUEST_PORTAL_READY_PATH, GUEST_PORTAL_SOCKET,
    GUEST_PULSE_SOCKET, GUEST_THEME_JSON_PATH, GUEST_WAYLAND_DISPLAY, GUEST_XDG_RUNTIME_DIR,
    GpuBackend, GuestLaunchConfig, KRUN_EXIT_CODE_IOCTL, MAX_OAUTH_HTTP_BYTES, PortalRequest,
    PortalResponse, SANDBOX_HOME, VSOCK_AUDIO_PORT, VSOCK_PORTAL_PORT, read_json_frame,
    write_json_frame,
};

use crate::fs_setup::{
    DEFAULT_PATH, VENUS_VK_ICD, build_child_env, mount_virtual_filesystems, path_to_cstring,
    pivot_to_newroot, setup_newroot, to_cstring,
};

/// Ensures fds 0/1/2 are open before Rust's runtime runs `sanitize_standard_fds()`.
#[cfg(not(test))]
extern "C" fn ensure_stdio() {
    unsafe {
        if libc::getpid() != 1 {
            return;
        }
        if libc::fcntl(libc::STDIN_FILENO, libc::F_GETFD) >= 0 {
            return;
        }
        let _ = libc::mount(
            c"devtmpfs".as_ptr(),
            c"/dev".as_ptr(),
            c"devtmpfs".as_ptr(),
            0,
            std::ptr::null(),
        );
        let mut fd = libc::open(c"/dev/console".as_ptr(), libc::O_RDWR);
        if fd < 0 {
            fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        }
        if fd < 0 {
            return;
        }
        let _ = libc::dup2(fd, libc::STDIN_FILENO);
        let _ = libc::dup2(fd, libc::STDOUT_FILENO);
        let _ = libc::dup2(fd, libc::STDERR_FILENO);
        if fd > libc::STDERR_FILENO {
            let _ = libc::close(fd);
        }
    }
}

#[cfg(not(test))]
#[used]
#[unsafe(link_section = ".init_array")]
static ENSURE_STDIO_CTOR: extern "C" fn() = ensure_stdio;

fn open_exit_code_fd() -> io::Result<RawFd> {
    let raw_fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let relocated = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 3) };
    let err = io::Error::last_os_error();
    unsafe { libc::close(raw_fd) };
    if relocated < 0 {
        return Err(err);
    }
    Ok(relocated)
}

fn find_virtio_redirects() -> [Option<PathBuf>; 3] {
    let mut redirects: [Option<PathBuf>; 3] = [None, None, None];
    let Ok(entries) = fs::read_dir("/sys/class/virtio-ports") else {
        return redirects;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        if !file_name.to_string_lossy().starts_with("vport") {
            continue;
        }
        let Ok(port_name) = fs::read_to_string(entry.path().join("name")) else {
            continue;
        };
        let slot = match port_name.trim_end_matches(['\r', '\n']) {
            "krun-stdin" => 0,
            "krun-stdout" => 1,
            "krun-stderr" => 2,
            _ => continue,
        };
        redirects[slot] = Some(PathBuf::from("/dev").join(file_name));
    }
    redirects
}

fn open_raw_path(path: &Path, oflag: libc::c_int) -> io::Result<RawFd> {
    let c_path = path_to_cstring(path)?;
    let fd = unsafe { libc::open(c_path.as_ptr(), oflag) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn open_raw_ge_3(path: &Path, oflag: libc::c_int) -> io::Result<RawFd> {
    let fd = open_raw_path(path, oflag)?;
    if fd > libc::STDERR_FILENO {
        return Ok(fd);
    }
    let relocated = unsafe { libc::fcntl(fd, libc::F_DUPFD, 3) };
    let err = io::Error::last_os_error();
    unsafe { libc::close(fd) };
    if relocated < 0 {
        return Err(err);
    }
    Ok(relocated)
}

fn close_if_temp(fd: RawFd, exit_code_fd: RawFd) {
    if fd > libc::STDERR_FILENO && fd != exit_code_fd {
        unsafe {
            libc::close(fd);
        }
    }
}

fn wire_stdio(exit_code_fd: RawFd) -> io::Result<()> {
    let redirects = find_virtio_redirects();
    let mut hvc0_fd: Option<RawFd> = None;

    let mut result = Ok(());
    for (slot, redirect) in redirects.iter().enumerate() {
        let target_fd = slot as RawFd;
        let oflag = if slot == 0 {
            libc::O_RDONLY
        } else {
            libc::O_WRONLY
        };
        let opened_redirect = redirect
            .as_deref()
            .and_then(|path| open_raw_ge_3(path, oflag).ok());

        let src_fd = match opened_redirect {
            Some(fd) => fd,
            None => match hvc0_fd {
                Some(fd) => fd,
                None => match open_raw_ge_3(Path::new("/dev/hvc0"), libc::O_RDWR) {
                    Ok(fd) => {
                        hvc0_fd = Some(fd);
                        fd
                    }
                    Err(err) => {
                        result = Err(err);
                        break;
                    }
                },
            },
        };

        if src_fd != target_fd && unsafe { libc::dup2(src_fd, target_fd) } < 0 {
            result = Err(io::Error::last_os_error());
            if let Some(fd) = opened_redirect {
                close_if_temp(fd, exit_code_fd);
            }
            break;
        }
        if let Some(fd) = opened_redirect {
            close_if_temp(fd, exit_code_fd);
        }
    }

    if let Some(fd) = hvc0_fd {
        close_if_temp(fd, exit_code_fd);
    }

    result?;

    if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
        unsafe {
            let _ = libc::setsid();
            let _ = libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0 as libc::c_int);
        }
    }

    Ok(())
}

pub(crate) enum ResolvedExe {
    Path(CString),
    NotFound(i32),
}

pub(crate) fn resolve_executable(
    program: &str,
    env: &[(String, String)],
) -> io::Result<ResolvedExe> {
    if program.contains('/') {
        return Ok(ResolvedExe::Path(to_cstring(program)?));
    }

    let path_var = env
        .iter()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.as_str())
        .unwrap_or_default();

    let mut non_exec_candidate: Option<PathBuf> = None;
    for dir in path_var.split(':') {
        let dir = if dir.is_empty() { "." } else { dir };
        let candidate = Path::new(dir).join(program);
        let Ok(meta) = fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if (meta.permissions().mode() & 0o111) != 0 {
            return Ok(ResolvedExe::Path(path_to_cstring(&candidate)?));
        }
        if non_exec_candidate.is_none() {
            non_exec_candidate = Some(candidate);
        }
    }

    if let Some(candidate) = non_exec_candidate {
        return Ok(ResolvedExe::Path(path_to_cstring(&candidate)?));
    }

    Ok(ResolvedExe::NotFound(127))
}

fn format_wait_status(status: libc::c_int) -> String {
    if libc::WIFEXITED(status) {
        format!("exit code {}", libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        format!("signal {}", libc::WTERMSIG(status))
    } else {
        format!("raw status {status}")
    }
}

fn chmod_dri_devices() -> io::Result<()> {
    for dri_node in ["/dev/dri/renderD128", "/dev/dri/card0"] {
        match fs::set_permissions(dri_node, fs::Permissions::from_mode(0o666)) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn ensure_xdg_runtime_dir(uid: u32, gid: u32) -> io::Result<()> {
    let user_parent = Path::new("/run/user");
    fs::create_dir_all(user_parent)?;
    fs::set_permissions(user_parent, fs::Permissions::from_mode(0o755))?;

    let runtime_dir = Path::new(GUEST_XDG_RUNTIME_DIR);
    fs::create_dir_all(runtime_dir)?;
    fs::set_permissions(runtime_dir, fs::Permissions::from_mode(0o700))?;
    let runtime_dir_c = path_to_cstring(runtime_dir)?;
    if unsafe {
        libc::chown(
            runtime_dir_c.as_ptr(),
            uid as libc::uid_t,
            gid as libc::gid_t,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn spawn_guest_daemon_and_wait_socket(
    name: &str,
    exe: &Path,
    args: &[&str],
    env_vars: &[(&str, &str)],
    socket_path: &Path,
    uid: u32,
    gid: u32,
) -> io::Result<()> {
    let exe_cstr = path_to_cstring(exe)?;
    let mut arg_cstrs = Vec::with_capacity(args.len() + 1);
    arg_cstrs.push(exe_cstr.clone());
    for arg in args {
        arg_cstrs.push(to_cstring(arg)?);
    }
    let argv_ptrs: Vec<*const libc::c_char> = arg_cstrs
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let mut env_cstrs = Vec::with_capacity(env_vars.len());
    for (k, v) in env_vars {
        env_cstrs.push(to_cstring(&format!("{k}={v}"))?);
    }
    let envp_ptrs: Vec<*const libc::c_char> = env_cstrs
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        return Err(io::Error::last_os_error());
    }

    if child_pid == 0 {
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let dev_null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if dev_null < 0 {
                libc::_exit(126);
            }
            if libc::dup2(dev_null, libc::STDIN_FILENO) < 0
                || libc::dup2(dev_null, libc::STDOUT_FILENO) < 0
                || libc::dup2(dev_null, libc::STDERR_FILENO) < 0
            {
                libc::_exit(126);
            }
            if dev_null > libc::STDERR_FILENO {
                libc::close(dev_null);
            }
            let gid = gid as libc::gid_t;
            let uid = uid as libc::uid_t;
            if libc::setgroups(1, &gid) != 0 {
                libc::_exit(126);
            }
            if libc::setgid(gid) != 0 {
                libc::_exit(126);
            }
            if libc::setuid(uid) != 0 {
                libc::_exit(126);
            }
            libc::execve(exe_cstr.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            libc::_exit(127);
        }
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if socket_path.exists() {
            return Ok(());
        }
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
        if waited == child_pid {
            return Err(io::Error::other(format!(
                "{name} exited early ({})",
                format_wait_status(status)
            )));
        }
        if waited < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
        if std::time::Instant::now() >= deadline {
            unsafe {
                let _ = libc::kill(child_pid, libc::SIGKILL);
                loop {
                    let mut kill_status: libc::c_int = 0;
                    let rc = libc::waitpid(child_pid, &mut kill_status, 0);
                    if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "timed out waiting for {name} socket {}",
                    socket_path.display()
                ),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn start_guest_wayland_proxy(uid: u32, gid: u32, clipboard: ClipboardPolicy) -> io::Result<()> {
    const WL_PROXY_BIN: &str = "/run/microbox-wl-proxy";

    let clipboard_arg = match clipboard {
        ClipboardPolicy::FocusedPaste => "focused-paste",
        ClipboardPolicy::Bidirectional => "bidirectional",
        ClipboardPolicy::Disabled => "disabled",
    };

    let socket_path = Path::new(GUEST_XDG_RUNTIME_DIR).join(GUEST_WAYLAND_DISPLAY);
    let socket_str = socket_path.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "invalid wayland socket path")
    })?;
    spawn_guest_daemon_and_wait_socket(
        "microbox-wl-proxy",
        Path::new(WL_PROXY_BIN),
        &["--socket", socket_str, "--clipboard", clipboard_arg],
        &[],
        &socket_path,
        uid,
        gid,
    )
}

fn start_guest_xwayland(cfg: &GuestLaunchConfig) -> io::Result<()> {
    const XWAYLAND_BIN: &str = "/usr/bin/Xwayland";
    const X11_UNIX_DIR: &str = "/tmp/.X11-unix";
    const X11_SOCKET_PATH: &str = "/tmp/.X11-unix/X0";

    let bin = Path::new(XWAYLAND_BIN);
    if !bin.is_file() {
        eprintln!("microbox-init: warning: {XWAYLAND_BIN} not found; skipping rootless Xwayland");
        return Ok(());
    }

    let x11_dir = Path::new(X11_UNIX_DIR);
    fs::create_dir_all(x11_dir)?;
    fs::set_permissions(x11_dir, fs::Permissions::from_mode(0o1777))?;

    let mut env_vars = vec![
        ("HOME", SANDBOX_HOME),
        ("PATH", DEFAULT_PATH),
        ("XDG_RUNTIME_DIR", GUEST_XDG_RUNTIME_DIR),
        ("WAYLAND_DISPLAY", GUEST_WAYLAND_DISPLAY),
    ];
    if cfg.gpu && cfg.gpu_backend == GpuBackend::Venus {
        env_vars.push(("MESA_LOADER_DRIVER_OVERRIDE", "zink"));
        if Path::new(VENUS_VK_ICD).is_file() {
            env_vars.push(("VK_DRIVER_FILES", VENUS_VK_ICD));
        }
    }

    spawn_guest_daemon_and_wait_socket(
        "Xwayland",
        bin,
        &[":0", "-rootless", "-noreset", "-nolisten", "tcp"],
        &env_vars,
        Path::new(X11_SOCKET_PATH),
        cfg.uid,
        cfg.gid,
    )
}

fn start_guest_dbus_daemon(uid: u32, gid: u32) -> io::Result<bool> {
    const DBUS_DAEMON_BIN: &str = "/usr/bin/dbus-daemon";
    const DBUS_CONF_PATH: &str = "/run/microbox-dbus-session.conf";

    let bin = Path::new(DBUS_DAEMON_BIN);
    if !bin.is_file() {
        eprintln!(
            "microbox-init: warning: {DBUS_DAEMON_BIN} not found; skipping session D-Bus daemon"
        );
        return Ok(false);
    }

    let conf_body = fs_setup::render_dbus_session_conf(GUEST_DBUS_SOCKET);
    fs_setup::write_mode(Path::new(DBUS_CONF_PATH), conf_body.as_bytes(), 0o644)?;

    let config_flag = format!("--config-file={DBUS_CONF_PATH}");
    spawn_guest_daemon_and_wait_socket(
        "dbus-daemon",
        bin,
        &[&config_flag, "--nofork"],
        &[],
        Path::new(GUEST_DBUS_SOCKET),
        uid,
        gid,
    )?;
    Ok(true)
}

fn start_guest_portal_daemon(cfg: &GuestLaunchConfig) -> io::Result<()> {
    const PORTAL_BIN: &str = "/run/microbox-portal";

    let mut args = vec![
        "--bus",
        GUEST_DBUS_SOCKET,
        "--portal-sock",
        GUEST_PORTAL_SOCKET,
        "--ready-file",
        GUEST_PORTAL_READY_PATH,
    ];
    if cfg.theme.is_some() {
        args.push("--theme-json");
        args.push(GUEST_THEME_JSON_PATH);
    }
    if cfg.open_uri {
        args.push("--open-uri");
    }
    if cfg.notifications {
        args.push("--notifications");
    }
    if cfg.file_chooser {
        args.push("--file-chooser");
    }

    spawn_guest_daemon_and_wait_socket(
        "microbox-portal",
        Path::new(PORTAL_BIN),
        &args,
        &[],
        Path::new(GUEST_PORTAL_READY_PATH),
        cfg.uid,
        cfg.gid,
    )
}

fn raise_nofile_limit() {
    let limit = libc::rlimit {
        rlim_cur: 65_536,
        rlim_max: 524_288,
    };
    unsafe {
        let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
    }
}

fn run_init(exit_code_fd: RawFd, stdio_wired: &mut bool) -> Result<i32, String> {
    raise_nofile_limit();

    let config_bytes = fs::read("/microbox-config.json")
        .map_err(|e| format!("read /microbox-config.json: {e}"))?;
    let cfg: GuestLaunchConfig = serde_json::from_slice(&config_bytes)
        .map_err(|e| format!("parse /microbox-config.json: {e}"))?;

    if !cfg.session_mode && (cfg.command.is_empty() || cfg.command[0].is_empty()) {
        return Err("guest command is empty".to_string());
    }

    let ld_so_cache = if cfg.has_ld_so_cache {
        Some(
            fs::read("/microbox-ld.so.cache")
                .map_err(|e| format!("read /microbox-ld.so.cache: {e}"))?,
        )
    } else {
        None
    };

    let portal_enabled = cfg.open_uri || cfg.notifications || cfg.file_chooser;
    let dbus_portal_enabled = cfg.wayland || portal_enabled;

    let wl_proxy_bytes = if cfg.wayland {
        Some(fs::read("/microbox-wl-proxy").map_err(|e| format!("read /microbox-wl-proxy: {e}"))?)
    } else {
        None
    };

    let portal_bytes = if dbus_portal_enabled {
        Some(fs::read("/microbox-portal").map_err(|e| format!("read /microbox-portal: {e}"))?)
    } else {
        None
    };

    let init_bytes = if cfg.open_uri {
        Some(fs::read("/microbox-init").map_err(|e| format!("read /microbox-init: {e}"))?)
    } else {
        None
    };

    let host_bytes = cfg.hostname.as_bytes();
    if unsafe { libc::sethostname(host_bytes.as_ptr().cast(), host_bytes.len()) } < 0 {
        return Err(format!("sethostname: {}", io::Error::last_os_error()));
    }

    setup_newroot(&cfg, ld_so_cache.as_deref()).map_err(|e| format!("setup_newroot: {e}"))?;
    mount_virtual_filesystems().map_err(|e| format!("mount_virtual_filesystems: {e}"))?;
    fs_setup::mount_run_guest_shares(&cfg.mounts)
        .map_err(|e| format!("mount_run_guest_shares: {e}"))?;
    if let Some(ref proxy_bytes) = wl_proxy_bytes {
        fs_setup::stage_wl_proxy_binary(proxy_bytes)
            .map_err(|e| format!("stage_wl_proxy_binary: {e}"))?;
    }
    if let Some(ref bytes) = portal_bytes {
        fs_setup::stage_portal_binary(bytes).map_err(|e| format!("stage_portal_binary: {e}"))?;
    }
    if let Some(ref shim_bytes) = init_bytes {
        fs_setup::stage_xdg_open_shim(shim_bytes)
            .map_err(|e| format!("stage_xdg_open_shim: {e}"))?;
    }
    pivot_to_newroot().map_err(|e| format!("pivot_to_newroot: {e}"))?;
    net::configure_guest_network(&cfg.network)
        .map_err(|e| format!("configure_guest_network: {e}"))?;
    if cfg.wayland || cfg.gpu {
        chmod_dri_devices().map_err(|e| format!("chmod_dri_devices: {e}"))?;
    }
    if cfg.wayland || cfg.audio || dbus_portal_enabled {
        ensure_xdg_runtime_dir(cfg.uid, cfg.gid)
            .map_err(|e| format!("ensure_xdg_runtime_dir: {e}"))?;
    }
    if cfg.wayland {
        start_guest_wayland_proxy(cfg.uid, cfg.gid, cfg.clipboard)
            .map_err(|e| format!("start_guest_wayland_proxy: {e}"))?;
    }
    if cfg.user_fonts {
        fs_setup::write_user_fonts_conf()
            .map_err(|e| format!("write_user_fonts_conf: {e}"))?;
    }
    if cfg.xwayland {
        start_guest_xwayland(&cfg).map_err(|e| format!("start_guest_xwayland: {e}"))?;
    }
    if cfg.audio {
        fs_setup::write_pulse_client_conf().map_err(|e| format!("write_pulse_client_conf: {e}"))?;
        net::start_unix_to_vsock_relay(
            Path::new(GUEST_PULSE_SOCKET),
            cfg.uid,
            cfg.gid,
            VSOCK_AUDIO_PORT,
        )
        .map_err(|e| format!("start audio vsock relay: {e}"))?;
    }
    if portal_enabled {
        net::start_unix_to_vsock_relay(
            Path::new(GUEST_PORTAL_SOCKET),
            cfg.uid,
            cfg.gid,
            VSOCK_PORTAL_PORT,
        )
        .map_err(|e| format!("start portal vsock relay: {e}"))?;
    }
    if dbus_portal_enabled {
        if let Some(ref theme) = cfg.theme {
            fs_setup::write_theme_json(theme).map_err(|e| format!("write_theme_json: {e}"))?;
        }
        if start_guest_dbus_daemon(cfg.uid, cfg.gid)
            .map_err(|e| format!("start_guest_dbus_daemon: {e}"))?
        {
            start_guest_portal_daemon(&cfg)
                .map_err(|e| format!("start_guest_portal_daemon: {e}"))?;
        }
    }

    wire_stdio(exit_code_fd).map_err(|e| format!("wire_stdio: {e}"))?;
    *stdio_wired = true;

    if cfg.session_mode {
        session::run_session_server(&cfg, exit_code_fd);
    }

    let child_env = build_child_env(&cfg);
    let exe_cstr = match resolve_executable(&cfg.command[0], &child_env)
        .map_err(|e| format!("resolve executable: {e}"))?
    {
        ResolvedExe::Path(cstr) => cstr,
        ResolvedExe::NotFound(code) => {
            eprintln!("microbox-init: command not found: {}", cfg.command[0]);
            return Ok(code);
        }
    };

    let workdir_cstr =
        path_to_cstring(&cfg.workdir).map_err(|e| format!("workdir CString: {e}"))?;

    let argv_cstrs: Vec<CString> = cfg
        .command
        .iter()
        .map(|arg| to_cstring(arg))
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| format!("argv CString: {e}"))?;
    let argv_ptrs: Vec<*const libc::c_char> = argv_cstrs
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    let envp_cstrs: Vec<CString> = child_env
        .iter()
        .map(|(k, v)| to_cstring(&format!("{k}={v}")))
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| format!("envp CString: {e}"))?;
    let envp_ptrs: Vec<*const libc::c_char> = envp_cstrs
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        return Err(format!("fork: {}", io::Error::last_os_error()));
    }

    if child_pid == 0 {
        // Post-fork child: perform zero heap allocations and exit via libc::_exit on failure.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
        if unsafe { libc::chdir(workdir_cstr.as_ptr()) } != 0 {
            const MSG: &[u8] = b"microbox-init: chdir failed\n";
            unsafe {
                let _ = libc::write(libc::STDERR_FILENO, MSG.as_ptr().cast(), MSG.len());
                libc::_exit(125);
            }
        }
        let gid = cfg.gid as libc::gid_t;
        let uid = cfg.uid as libc::uid_t;
        if unsafe { libc::setgroups(1, &gid) } != 0 {
            unsafe { libc::_exit(126) };
        }
        if unsafe { libc::setgid(gid) } != 0 {
            unsafe { libc::_exit(126) };
        }
        if unsafe { libc::setuid(uid) } != 0 {
            unsafe { libc::_exit(126) };
        }
        unsafe {
            libc::execve(exe_cstr.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
        }
        let code = if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            127
        } else {
            126
        };
        unsafe { libc::_exit(code) };
    }

    let exit_code = loop {
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(-1, &mut status, 0) };
        if waited < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break 125;
        }
        if waited == child_pid {
            if libc::WIFEXITED(status) {
                break libc::WEXITSTATUS(status);
            }
            if libc::WIFSIGNALED(status) {
                break 128 + libc::WTERMSIG(status);
            }
        }
    };

    Ok(exit_code)
}

fn report_fatal_error(msg: &str, stdio_wired: bool) {
    let line = format!("microbox-init: {msg}\n");
    let _ = io::stderr().write_all(line.as_bytes());
    if !stdio_wired {
        if let Ok(fd) = open_raw_path(Path::new("/dev/hvc0"), libc::O_WRONLY | libc::O_CLOEXEC) {
            unsafe {
                libc::write(fd, line.as_ptr().cast(), line.len());
                libc::close(fd);
            }
        }
    }
}

pub(crate) fn shutdown(exit_code_fd: Option<RawFd>, code: i32) -> ! {
    if let Some(fd) = exit_code_fd {
        unsafe {
            libc::ioctl(fd, KRUN_EXIT_CODE_IOCTL as _, code as libc::c_int);
        }
    }
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_AUTOBOOT);
    }
    std::process::exit(code);
}

fn parse_xdg_open_uri<I, S>(args: I) -> Result<String, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut iter = args.into_iter().skip(1);
    let first = iter
        .next()
        .ok_or_else(|| "usage: xdg-open [--] <http(s)-uri>".to_string())?
        .into();
    let uri_os = if first == "--" {
        iter.next()
            .ok_or_else(|| "usage: xdg-open [--] <http(s)-uri>".to_string())?
            .into()
    } else {
        first
    };
    if iter.next().is_some() {
        return Err("usage: xdg-open [--] <http(s)-uri>".to_string());
    }

    let uri = uri_os
        .into_string()
        .map_err(|_| "URI must be valid UTF-8".to_string())?;
    if uri.len() > 4096 {
        return Err("URI exceeds maximum length of 4096 bytes".to_string());
    }
    if uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("URI must not contain whitespace or control characters".to_string());
    }
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .ok_or_else(|| "only http:// and https:// URIs are supported".to_string())?;
    let host_part = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host_part.is_empty() {
        return Err("URI must include a non-empty host".to_string());
    }

    Ok(uri)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((hi << 4) | lo) as u8);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extracts a loopback OAuth callback port (`>= 1024`) from a URL's `redirect_uri` query parameter.
pub(crate) fn extract_oauth_redirect_port(uri: &str) -> Option<u16> {
    let before_frag = uri.split('#').next()?;
    let (_, query) = before_frag.split_once('?')?;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key != "redirect_uri" {
            continue;
        }
        let decoded = percent_decode(value);
        let rest = decoded.strip_prefix("http://")?;
        let authority = rest.split(['/', '?', '#']).next()?;
        let (host, port_str) = authority.split_once(':')?;
        if host != "127.0.0.1" && !host.eq_ignore_ascii_case("localhost") {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        return (port >= 1024).then_some(port);
    }
    None
}

fn read_bounded_http_response(stream: &mut TcpStream, max_bytes: usize) -> Vec<u8> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut headers_parsed = false;
    let mut target_len: Option<usize> = None;

    while buf.len() < max_bytes {
        let remaining = max_bytes - buf.len();
        let to_read = remaining.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if !headers_parsed {
                    if let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        headers_parsed = true;
                        let header_end = idx + 4;
                        let headers_str = String::from_utf8_lossy(&buf[..idx]);
                        let content_len = headers_str
                            .split("\r\n")
                            .skip(1)
                            .find_map(|line| {
                                let (name, val) = line.split_once(':')?;
                                if name.trim().eq_ignore_ascii_case("content-length") {
                                    val.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            });
                        if let Some(len) = content_len {
                            target_len = Some(header_end.saturating_add(len).min(max_bytes));
                        } else {
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        }
                    }
                }
                if let Some(target) = target_len {
                    if buf.len() >= target {
                        break;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }

    buf
}

fn replay_oauth_callback_to_guest(stream: &mut UnixStream, port: u16) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(125)));
    let Ok(Some(PortalResponse::OAuthCallback { request })) =
        read_json_frame::<_, PortalResponse>(stream)
    else {
        return;
    };
    if request.is_empty() || request.len() > MAX_OAUTH_HTTP_BYTES {
        return;
    }

    let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port)) else {
        return;
    };
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
    if tcp.write_all(&request).is_err() || tcp.flush().is_err() {
        return;
    }

    let response = read_bounded_http_response(&mut tcp, MAX_OAUTH_HTTP_BYTES);
    let _ = tcp.shutdown(Shutdown::Both);

    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = write_json_frame(stream, &PortalRequest::OAuthResponse { response });
    let _ = stream.flush();
}

fn run_xdg_open_shim() -> i32 {
    let uri = match parse_xdg_open_uri(std::env::args_os()) {
        Ok(uri) => uri,
        Err(msg) => {
            eprintln!("xdg-open: {msg}");
            return 1;
        }
    };

    let mut stream = match UnixStream::connect(GUEST_PORTAL_SOCKET) {
        Ok(stream) => stream,
        Err(err) => {
            eprintln!("xdg-open: connect {GUEST_PORTAL_SOCKET}: {err}");
            return 1;
        }
    };

    let oauth_port = extract_oauth_redirect_port(&uri);
    let req = PortalRequest::OpenUri { uri, oauth_port };
    if let Err(err) = write_json_frame(&mut stream, &req) {
        eprintln!("xdg-open: send request: {err}");
        return 1;
    }

    match read_json_frame::<_, PortalResponse>(&mut stream) {
        Ok(Some(PortalResponse::Ok)) => {
            if let Some(port) = oauth_port {
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    unsafe {
                        let _ = libc::setsid();
                        let dev_null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
                        if dev_null >= 0 {
                            let _ = libc::dup2(dev_null, libc::STDIN_FILENO);
                            let _ = libc::dup2(dev_null, libc::STDOUT_FILENO);
                            let _ = libc::dup2(dev_null, libc::STDERR_FILENO);
                            if dev_null > libc::STDERR_FILENO {
                                let _ = libc::close(dev_null);
                            }
                        }
                    }
                    replay_oauth_callback_to_guest(&mut stream, port);
                    std::process::exit(0);
                }
            }
            0
        }
        Ok(Some(PortalResponse::Error { message })) => {
            eprintln!("xdg-open: {message}");
            1
        }
        Ok(Some(other)) => {
            eprintln!("xdg-open: unexpected portal response: {other:?}");
            1
        }
        Ok(None) => {
            eprintln!("xdg-open: portal closed connection without response");
            1
        }
        Err(err) => {
            eprintln!("xdg-open: read response: {err}");
            1
        }
    }
}

fn main() {
    if let Some(arg0) = std::env::args_os().next() {
        if Path::new(&arg0).file_name() == Some(OsStr::new("xdg-open")) {
            std::process::exit(run_xdg_open_shim());
        }
    }

    let mut stdio_wired = false;
    let exit_code_fd = match open_exit_code_fd() {
        Ok(fd) => Some(fd),
        Err(err) => {
            report_fatal_error(&format!("open /: {err}"), stdio_wired);
            shutdown(None, 125);
        }
    };

    match run_init(exit_code_fd.expect("exit_code_fd"), &mut stdio_wired) {
        Ok(code) => shutdown(exit_code_fd, code),
        Err(err) => {
            report_fatal_error(&err, stdio_wired);
            shutdown(exit_code_fd, 125);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_xdg_open_uri_handles_separator_and_validation() {
        assert_eq!(
            parse_xdg_open_uri(["xdg-open", "https://example.com/auth?a=1"]),
            Ok("https://example.com/auth?a=1".to_string())
        );
        assert_eq!(
            parse_xdg_open_uri(["/run/microbox-bin/xdg-open", "--", "http://localhost:8080"]),
            Ok("http://localhost:8080".to_string())
        );

        assert!(parse_xdg_open_uri(["xdg-open"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "--"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "https://a.com", "https://b.com"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "file:///etc/passwd"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "javascript:alert(1)"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "https://example.com/bad url"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "https://example.com/\n"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "https://"]).is_err());
    }

    #[test]
    fn extract_oauth_redirect_port_parses_encoded_and_rejects_invalid() {
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?client_id=abc&redirect_uri=http%3A%2F%2F127.0.0.1%3A8085%2Fcb&response_type=code"
            ),
            Some(8085)
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?foo&redirect_uri=http://localhost:9000/callback#frag"
            ),
            Some(9000)
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=http://LOCALHOST:1024/cb"
            ),
            Some(1024)
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=http://127.0.0.1:1023/cb"
            ),
            None
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=https://127.0.0.1:8085/cb"
            ),
            None
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=http://example.com:8085/cb"
            ),
            None
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?client_id=abc&response_type=code"
            ),
            None
        );
    }

    #[test]
    fn replay_oauth_callback_to_guest_roundtrips_http_over_loopback() {
        use std::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback listener");
        let port = listener.local_addr().expect("listener addr").port();

        let expected_req = b"GET /cb?code=xyz&state=123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let expected_resp =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nOK";

        let guest_handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept callback");
            let mut req_buf = vec![0u8; expected_req.len()];
            conn.read_exact(&mut req_buf).expect("read http request");
            assert_eq!(req_buf, expected_req);
            conn.write_all(expected_resp).expect("write http response");
            conn.flush().expect("flush http response");
        });

        let (mut host_peer, mut guest_peer) = UnixStream::pair().expect("unix stream pair");
        let relay_handle = std::thread::spawn(move || {
            replay_oauth_callback_to_guest(&mut guest_peer, port);
        });

        write_json_frame(
            &mut host_peer,
            &PortalResponse::OAuthCallback {
                request: expected_req.to_vec(),
            },
        )
        .expect("send OAuthCallback");

        let reply: Option<PortalRequest> =
            read_json_frame(&mut host_peer).expect("read OAuthResponse");
        assert_eq!(
            reply,
            Some(PortalRequest::OAuthResponse {
                response: expected_resp.to_vec(),
            })
        );

        guest_handle.join().expect("guest thread");
        relay_handle.join().expect("relay thread");
    }
}
