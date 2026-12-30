mod fs_setup;
mod net;
mod session;

use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use microbox_core::{
    ClipboardPolicy, GUEST_WAYLAND_DISPLAY, GUEST_XDG_RUNTIME_DIR, GuestLaunchConfig,
    KRUN_EXIT_CODE_IOCTL,
};

use crate::fs_setup::{
    build_child_env, mount_virtual_filesystems, path_to_cstring, pivot_to_newroot, setup_newroot,
    to_cstring,
};

/// Ensures fds 0/1/2 are open before Rust's runtime runs `sanitize_standard_fds()`.
#[cfg(not(test))]
extern "C" fn ensure_stdio() {
    unsafe {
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

fn start_guest_wayland_proxy(uid: u32, gid: u32, clipboard: ClipboardPolicy) -> io::Result<()> {
    const WL_PROXY_BIN: &str = "/run/microbox-wl-proxy";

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

    let clipboard_arg = match clipboard {
        ClipboardPolicy::FocusedPaste => "focused-paste",
        ClipboardPolicy::Bidirectional => "bidirectional",
        ClipboardPolicy::Disabled => "disabled",
    };

    let socket_path = runtime_dir.join(GUEST_WAYLAND_DISPLAY);
    let exe_cstr = to_cstring(WL_PROXY_BIN)?;
    let arg_flag_cstr = to_cstring("--socket")?;
    let arg_sock_cstr = path_to_cstring(&socket_path)?;
    let arg_clipboard_flag_cstr = to_cstring("--clipboard")?;
    let arg_clipboard_val_cstr = to_cstring(clipboard_arg)?;
    let argv_ptrs: [*const libc::c_char; 6] = [
        exe_cstr.as_ptr(),
        arg_flag_cstr.as_ptr(),
        arg_sock_cstr.as_ptr(),
        arg_clipboard_flag_cstr.as_ptr(),
        arg_clipboard_val_cstr.as_ptr(),
        std::ptr::null(),
    ];
    let envp_ptrs: [*const libc::c_char; 1] = [std::ptr::null()];

    let proxy_pid = unsafe { libc::fork() };
    if proxy_pid < 0 {
        return Err(io::Error::last_os_error());
    }

    if proxy_pid == 0 {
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
        let waited = unsafe { libc::waitpid(proxy_pid, &mut status, libc::WNOHANG) };
        if waited == proxy_pid {
            return Err(io::Error::other(format!(
                "microbox-wl-proxy exited early ({})",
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
                let _ = libc::kill(proxy_pid, libc::SIGKILL);
                loop {
                    let mut kill_status: libc::c_int = 0;
                    let rc = libc::waitpid(proxy_pid, &mut kill_status, 0);
                    if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "timed out waiting for Wayland proxy socket {}",
                    socket_path.display()
                ),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn run_init(exit_code_fd: RawFd, stdio_wired: &mut bool) -> Result<i32, String> {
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

    let wl_proxy_bytes = if cfg.wayland {
        Some(fs::read("/microbox-wl-proxy").map_err(|e| format!("read /microbox-wl-proxy: {e}"))?)
    } else {
        None
    };

    let host_bytes = cfg.hostname.as_bytes();
    if unsafe { libc::sethostname(host_bytes.as_ptr().cast(), host_bytes.len()) } < 0 {
        return Err(format!("sethostname: {}", io::Error::last_os_error()));
    }

    setup_newroot(&cfg, ld_so_cache.as_deref()).map_err(|e| format!("setup_newroot: {e}"))?;
    mount_virtual_filesystems().map_err(|e| format!("mount_virtual_filesystems: {e}"))?;
    if let Some(ref proxy_bytes) = wl_proxy_bytes {
        fs_setup::stage_wl_proxy_binary(proxy_bytes)
            .map_err(|e| format!("stage_wl_proxy_binary: {e}"))?;
    }
    pivot_to_newroot().map_err(|e| format!("pivot_to_newroot: {e}"))?;
    net::configure_guest_network(&cfg.network)
        .map_err(|e| format!("configure_guest_network: {e}"))?;
    if cfg.wayland || cfg.gpu {
        chmod_dri_devices().map_err(|e| format!("chmod_dri_devices: {e}"))?;
    }
    if cfg.wayland {
        start_guest_wayland_proxy(cfg.uid, cfg.gid, cfg.clipboard)
            .map_err(|e| format!("start_guest_wayland_proxy: {e}"))?;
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

fn main() {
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
