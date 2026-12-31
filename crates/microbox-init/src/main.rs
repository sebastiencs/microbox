mod fs_setup;
mod net;
mod session;

use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use microbox_core::{
    ClipboardPolicy, GUEST_DBUS_SOCKET, GUEST_HOST_USR_DIR, GUEST_PORTAL_SOCKET,
    GUEST_PULSE_SOCKET, GUEST_PW_CONTROL_SOCK, GUEST_THEME_JSON_PATH, GUEST_WAYLAND_DISPLAY,
    GUEST_XDG_RUNTIME_DIR, GpuBackend, GuestLaunchConfig, KRUN_EXIT_CODE_IOCTL,
    MAX_OAUTH_HTTP_BYTES, PortalRequest, PortalResponse, SANDBOX_HOME, VSOCK_AUDIO_PORT,
    VSOCK_PORTAL_PORT, read_json_frame, write_json_frame,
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

enum ReadyFdArg {
    Separate(&'static str),
    Equals(&'static str),
}

struct PendingDaemon {
    name: &'static str,
    pid: libc::pid_t,
    ready_read_fd: OwnedFd,
}

fn reap_pid(pid: libc::pid_t) -> libc::c_int {
    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
    status
}

fn kill_and_reap_remaining(daemons: Vec<PendingDaemon>) {
    for d in daemons {
        if d.pid > 0 {
            unsafe {
                let _ = libc::kill(d.pid, libc::SIGKILL);
            }
            let _ = reap_pid(d.pid);
        }
    }
}

fn relocate_fd_above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 3 {
        return Ok(fd);
    }
    let new_fd = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if new_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
}

fn bind_unix_listen_socket(path: &Path, owner: Option<(u32, u32)>) -> io::Result<OwnedFd> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let path_c = path_to_cstring(path)?;
    let path_bytes = path_c.as_bytes();

    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path_bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unix socket path exceeds sockaddr_un::sun_path",
        ));
    }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, &b) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
        *dst = b as libc::c_char;
    }

    let addrlen = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            addrlen,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    if let Some((uid, gid)) = owner {
        if unsafe { libc::chown(path_c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    if unsafe { libc::listen(fd.as_raw_fd(), 128) } < 0 {
        return Err(io::Error::last_os_error());
    }

    relocate_fd_above_stdio(fd)
}

fn bind_abstract_listen_socket(name: &[u8]) -> io::Result<OwnedFd> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if name.is_empty() || 1 + name.len() > addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "abstract socket name is empty or exceeds sockaddr_un::sun_path",
        ));
    }

    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    addr.sun_path[0] = 0;
    for (dst, &b) in addr.sun_path[1..1 + name.len()].iter_mut().zip(name.iter()) {
        *dst = b as libc::c_char;
    }

    let addrlen =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name.len()) as libc::socklen_t;
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            addrlen,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }

    if unsafe { libc::listen(fd.as_raw_fd(), 128) } < 0 {
        return Err(io::Error::last_os_error());
    }

    relocate_fd_above_stdio(fd)
}

fn wait_for_first_connection(fds: &[RawFd], timeout_ms: libc::c_int) -> io::Result<bool> {
    let mut pfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();

    loop {
        for pfd in &mut pfds {
            pfd.revents = 0;
        }
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if rc > 0 {
            if pfds
                .iter()
                .any(|pfd| (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0)
            {
                return Err(io::Error::other("xwayland listen socket error"));
            }
            if pfds.iter().any(|pfd| (pfd.revents & libc::POLLIN) != 0) {
                return Ok(true);
            }
            continue;
        }
        if rc == 0 {
            return Ok(false);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn spawn_guest_daemon_with_listen_fds(
    exe: &Path,
    args: &[&str],
    env_vars: &[(&str, &str)],
    listen_fds: &[RawFd],
    uid: u32,
    gid: u32,
) -> io::Result<libc::pid_t> {
    let exe_cstr = path_to_cstring(exe)?;
    let mut arg_cstrs = Vec::with_capacity(1 + args.len() + listen_fds.len() * 2);
    arg_cstrs.push(exe_cstr.clone());
    for arg in args {
        arg_cstrs.push(to_cstring(arg)?);
    }
    for fd in listen_fds {
        arg_cstrs.push(to_cstring("-listenfd")?);
        arg_cstrs.push(to_cstring(&fd.to_string())?);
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
        session::unblock_sigchld();
        unsafe {
            for &fd in listen_fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                    libc::_exit(126);
                }
            }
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
            let gid_t = gid as libc::gid_t;
            if libc::setgroups(1, &gid_t) != 0 {
                libc::_exit(126);
            }
            if libc::setgid(gid_t) != 0 {
                libc::_exit(126);
            }
            if libc::setuid(uid as libc::uid_t) != 0 {
                libc::_exit(126);
            }
            libc::execve(exe_cstr.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            libc::_exit(127);
        }
    }

    Ok(child_pid)
}

#[allow(clippy::too_many_arguments)]
fn spawn_guest_daemon_with_ready_pipe(
    name: &'static str,
    exe: &Path,
    args: &[&str],
    env_vars: &[(&str, &str)],
    ready_arg: ReadyFdArg,
    extra_inherit_fd: Option<(&str, RawFd)>,
    uid: u32,
    gid: u32,
) -> io::Result<PendingDaemon> {
    let mut fds = [0 as RawFd; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = relocate_fd_above_stdio(unsafe { OwnedFd::from_raw_fd(fds[1]) })?;
    let write_raw = write_fd.as_raw_fd();

    let exe_cstr = path_to_cstring(exe)?;
    let fd_str = write_raw.to_string();
    let extra_capacity = match ready_arg {
        ReadyFdArg::Separate(_) => 2,
        ReadyFdArg::Equals(_) => 1,
    } + if extra_inherit_fd.is_some() { 2 } else { 0 };
    let mut arg_cstrs = Vec::with_capacity(args.len() + 1 + extra_capacity);
    arg_cstrs.push(exe_cstr.clone());
    for arg in args {
        arg_cstrs.push(to_cstring(arg)?);
    }
    match ready_arg {
        ReadyFdArg::Separate(flag) => {
            arg_cstrs.push(to_cstring(flag)?);
            arg_cstrs.push(to_cstring(&fd_str)?);
        }
        ReadyFdArg::Equals(prefix) => {
            arg_cstrs.push(to_cstring(&format!("{prefix}{fd_str}"))?);
        }
    }
    if let Some((flag, fd)) = extra_inherit_fd {
        arg_cstrs.push(to_cstring(flag)?);
        arg_cstrs.push(to_cstring(&fd.to_string())?);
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
        session::unblock_sigchld();
        unsafe {
            if libc::fcntl(write_raw, libc::F_SETFD, 0) < 0 {
                libc::_exit(126);
            }
            if let Some((_, fd)) = extra_inherit_fd
                && libc::fcntl(fd, libc::F_SETFD, 0) < 0
            {
                libc::_exit(126);
            }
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

    drop(write_fd);
    Ok(PendingDaemon {
        name,
        pid: child_pid,
        ready_read_fd: read_fd,
    })
}

fn timed_out_error(daemons: Vec<PendingDaemon>) -> io::Error {
    let names: Vec<&str> = daemons.iter().map(|d| d.name).collect();
    kill_and_reap_remaining(daemons);
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("timed out waiting for guest daemons: {}", names.join(", ")),
    )
}

fn wait_for_pending_daemons(mut daemons: Vec<PendingDaemon>, timeout: Duration) -> io::Result<()> {
    if daemons.is_empty() {
        return Ok(());
    }

    let deadline = Instant::now() + timeout;
    while !daemons.is_empty() {
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(timed_out_error(daemons));
        };

        let remaining_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let mut pfds: Vec<libc::pollfd> = daemons
            .iter()
            .map(|d| libc::pollfd {
                fd: d.ready_read_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();

        let rc =
            unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, remaining_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            kill_and_reap_remaining(daemons);
            return Err(err);
        }
        if rc == 0 {
            return Err(timed_out_error(daemons));
        }

        for i in (0..daemons.len()).rev() {
            if pfds[i].revents == 0 {
                continue;
            }
            let fd = daemons[i].ready_read_fd.as_raw_fd();
            let mut buf = [0u8; 64];
            let n = loop {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break n;
            };
            if n > 0 {
                daemons.swap_remove(i);
            } else if n == 0 {
                let daemon = daemons.swap_remove(i);
                let msg = if daemon.pid > 0 {
                    let status = reap_pid(daemon.pid);
                    format!(
                        "{} exited early ({})",
                        daemon.name,
                        format_wait_status(status)
                    )
                } else {
                    format!("{} exited early", daemon.name)
                };
                kill_and_reap_remaining(daemons);
                return Err(io::Error::other(msg));
            } else {
                let err = io::Error::last_os_error();
                kill_and_reap_remaining(daemons);
                return Err(err);
            }
        }
    }

    Ok(())
}

fn spawn_guest_wayland_proxy(
    uid: u32,
    gid: u32,
    clipboard: ClipboardPolicy,
) -> io::Result<Option<PendingDaemon>> {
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
    spawn_guest_daemon_with_ready_pipe(
        "microbox-wl-proxy",
        Path::new(WL_PROXY_BIN),
        &["--socket", socket_str, "--clipboard", clipboard_arg],
        &[],
        ReadyFdArg::Separate("--ready-fd"),
        None,
        uid,
        gid,
    )
    .map(Some)
}

#[cfg(target_arch = "aarch64")]
const HOST_USR_LIB_DIRS: &[&str] = &["lib/aarch64-linux-gnu", "lib64", "lib"];
#[cfg(not(target_arch = "aarch64"))]
const HOST_USR_LIB_DIRS: &[&str] = &["lib/x86_64-linux-gnu", "lib64", "lib"];

#[cfg(target_arch = "aarch64")]
const HOST_LD_SO: &str = "ld-linux-aarch64.so.1";
#[cfg(not(target_arch = "aarch64"))]
const HOST_LD_SO: &str = "ld-linux-x86-64.so.2";

fn resolve_host_usr_daemon_cmd(
    native_bin: &Path,
    host_usr: &Path,
    rel_bin: &str,
) -> Option<(PathBuf, Vec<String>)> {
    if native_bin.is_file() {
        return Some((native_bin.to_path_buf(), Vec::new()));
    }
    let host_bin = host_usr.join(rel_bin);
    if !host_bin.is_file() {
        return None;
    }
    let ld_so = HOST_USR_LIB_DIRS
        .iter()
        .map(|dir| host_usr.join(dir).join(HOST_LD_SO))
        .find(|p| p.is_file())?;
    let lib_path = HOST_USR_LIB_DIRS
        .iter()
        .map(|dir| host_usr.join(dir))
        .filter(|p| p.is_dir())
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(":");
    if lib_path.is_empty() {
        return None;
    }
    Some((
        ld_so,
        vec![
            "--library-path".into(),
            lib_path,
            host_bin.to_string_lossy().into_owned(),
        ],
    ))
}

fn start_lazy_xwayland_activator(cfg: &GuestLaunchConfig) -> io::Result<()> {
    const XWAYLAND_BIN: &str = "/usr/bin/Xwayland";
    const XWM_BIN: &str = "/run/microbox-xwm";
    const X11_UNIX_DIR: &str = "/tmp/.X11-unix";
    const X11_UNIX_SOCKET: &str = "/tmp/.X11-unix/X0";

    if resolve_host_usr_daemon_cmd(
        Path::new(XWAYLAND_BIN),
        Path::new(GUEST_HOST_USR_DIR),
        "bin/Xwayland",
    )
    .is_none()
    {
        eprintln!("microbox-init: warning: {XWAYLAND_BIN} not found; skipping rootless Xwayland");
        return Ok(());
    }

    let x11_dir = Path::new(X11_UNIX_DIR);
    fs::create_dir_all(x11_dir)?;
    fs::set_permissions(x11_dir, fs::Permissions::from_mode(0o1777))?;

    let unix_fd = bind_unix_listen_socket(Path::new(X11_UNIX_SOCKET), Some((cfg.uid, cfg.gid)))?;
    let abstract_fd = bind_abstract_listen_socket(X11_UNIX_SOCKET.as_bytes())?;

    let mut env_vars: Vec<(&'static str, &'static str)> = vec![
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

    let upstream_socket = format!("{GUEST_XDG_RUNTIME_DIR}/{GUEST_WAYLAND_DISPLAY}");
    let uid = cfg.uid;
    let gid = cfg.gid;
    std::thread::Builder::new()
        .name("xwayland-activator".to_string())
        .spawn(move || {
            let poll_res =
                wait_for_first_connection(&[unix_fd.as_raw_fd(), abstract_fd.as_raw_fd()], -1);
            match poll_res {
                Ok(true) => {
                    let spawn_res = spawn_guest_daemon_with_listen_fds(
                        Path::new(XWM_BIN),
                        &["--upstream", &upstream_socket, "--display", "0"],
                        &env_vars,
                        &[unix_fd.as_raw_fd(), abstract_fd.as_raw_fd()],
                        uid,
                        gid,
                    );
                    drop(unix_fd);
                    drop(abstract_fd);
                    match spawn_res {
                        Ok(pid) => {
                            let _ = reap_pid(pid);
                        }
                        Err(err) => {
                            eprintln!("microbox-init: failed to spawn microbox-xwm: {err}");
                        }
                    }
                }
                Ok(false) => {}
                Err(err) => {
                    eprintln!("microbox-init: xwayland-activator poll error: {err}");
                }
            }
        })?;

    Ok(())
}

fn spawn_guest_pw_proxy(uid: u32, gid: u32) -> io::Result<Option<PendingDaemon>> {
    const PW_PROXY_BIN: &str = "/run/microbox-pw-proxy";

    spawn_guest_daemon_with_ready_pipe(
        "microbox-pw-proxy",
        Path::new(PW_PROXY_BIN),
        &["--control-sock", GUEST_PW_CONTROL_SOCK],
        &[],
        ReadyFdArg::Separate("--ready-fd"),
        None,
        uid,
        gid,
    )
    .map(Some)
}

fn spawn_guest_dbus_daemon(uid: u32, gid: u32) -> io::Result<Option<PendingDaemon>> {
    const DBUS_DAEMON_BIN: &str = "/usr/bin/dbus-daemon";
    const DBUS_CONF_PATH: &str = "/run/microbox-dbus-session.conf";

    let Some((bin, mut prefix_args)) = resolve_host_usr_daemon_cmd(
        Path::new(DBUS_DAEMON_BIN),
        Path::new(GUEST_HOST_USR_DIR),
        "bin/dbus-daemon",
    ) else {
        eprintln!(
            "microbox-init: warning: {DBUS_DAEMON_BIN} not found; skipping session D-Bus daemon"
        );
        return Ok(None);
    };

    let conf_body = fs_setup::render_dbus_session_conf(GUEST_DBUS_SOCKET);
    fs_setup::write_mode(Path::new(DBUS_CONF_PATH), conf_body.as_bytes(), 0o644)?;

    let config_flag = format!("--config-file={DBUS_CONF_PATH}");
    prefix_args.push(config_flag);
    prefix_args.push("--nofork".to_string());
    let arg_refs: Vec<&str> = prefix_args.iter().map(String::as_str).collect();
    spawn_guest_daemon_with_ready_pipe(
        "dbus-daemon",
        &bin,
        &arg_refs,
        &[],
        ReadyFdArg::Equals("--print-address="),
        None,
        uid,
        gid,
    )
    .map(Some)
}

fn spawn_guest_portal_daemon(
    cfg: &GuestLaunchConfig,
    secrets_key: Option<[u8; 32]>,
) -> io::Result<Option<PendingDaemon>> {
    const PORTAL_BIN: &str = "/run/microbox-portal";

    let mut args = vec![
        "--bus",
        GUEST_DBUS_SOCKET,
        "--portal-sock",
        GUEST_PORTAL_SOCKET,
        "--secrets-dir",
        "/home/sandbox/.local/share/microbox-secrets",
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
    if cfg.camera {
        args.push("--camera");
    }
    if cfg.screen_cast {
        args.push("--screen-cast");
    }
    if cfg.camera || cfg.screen_cast {
        args.push("--pw-control-sock");
        args.push(GUEST_PW_CONTROL_SOCK);
    }

    let key_r = if let Some(key) = secrets_key {
        let mut fds = [0 as RawFd; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let key_r = relocate_fd_above_stdio(unsafe { OwnedFd::from_raw_fd(fds[0]) })?;
        let mut key_w = unsafe { fs::File::from_raw_fd(fds[1]) };
        key_w.write_all(&key)?;
        drop(key_w);
        Some(key_r)
    } else {
        None
    };

    let extra_inherit = key_r.as_ref().map(|fd| ("--secrets-key-fd", fd.as_raw_fd()));
    let res = spawn_guest_daemon_with_ready_pipe(
        "microbox-portal",
        Path::new(PORTAL_BIN),
        &args,
        &[],
        ReadyFdArg::Separate("--ready-fd"),
        extra_inherit,
        cfg.uid,
        cfg.gid,
    )
    .map(Some);
    drop(key_r);
    res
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

    let secrets_key = if dbus_portal_enabled {
        match fs::read("/microbox-secrets.key") {
            Ok(bytes) => {
                let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
                    format!("/microbox-secrets.key must be 32 bytes, got {}", v.len())
                })?;
                Some(arr)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("read /microbox-secrets.key: {e}")),
        }
    } else {
        None
    };

    let xwm_bytes = if cfg.xwayland {
        Some(fs::read("/microbox-xwm").map_err(|e| format!("read /microbox-xwm: {e}"))?)
    } else {
        None
    };

    let pw_proxy_bytes = if cfg.camera || cfg.screen_cast {
        Some(
            fs::read("/microbox-pw-proxy")
                .map_err(|e| format!("read /microbox-pw-proxy: {e}"))?,
        )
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
    if let Some(ref bytes) = xwm_bytes {
        fs_setup::stage_xwm_binary(bytes).map_err(|e| format!("stage_xwm_binary: {e}"))?;
    }
    if let Some(ref bytes) = pw_proxy_bytes {
        fs_setup::stage_pw_proxy_binary(bytes)
            .map_err(|e| format!("stage microbox-pw-proxy: {e}"))?;
    }
    if let Some(ref shim_bytes) = init_bytes {
        fs_setup::stage_xdg_open_shim(shim_bytes)
            .map_err(|e| format!("stage_xdg_open_shim: {e}"))?;
    }
    pivot_to_newroot().map_err(|e| format!("pivot_to_newroot: {e}"))?;
    if cfg.session_mode {
        let _ = session::block_sigchld();
    }
    net::configure_guest_network(&cfg.network)
        .map_err(|e| format!("configure_guest_network: {e}"))?;
    if cfg.wayland || cfg.gpu {
        chmod_dri_devices().map_err(|e| format!("chmod_dri_devices: {e}"))?;
    }
    if cfg.wayland || cfg.audio || dbus_portal_enabled {
        ensure_xdg_runtime_dir(cfg.uid, cfg.gid)
            .map_err(|e| format!("ensure_xdg_runtime_dir: {e}"))?;
    }
    if cfg.user_fonts {
        fs_setup::write_user_fonts_conf()
            .map_err(|e| format!("write_user_fonts_conf: {e}"))?;
    }
    if cfg.flatpak_app_id.is_some() {
        fs_setup::write_flatpak_font_dirs_stub()
            .map_err(|e| format!("write_flatpak_font_dirs_stub: {e}"))?;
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
    if dbus_portal_enabled {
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
    }

    let mut wave1 = Vec::new();
    if cfg.wayland {
        if let Some(daemon) = spawn_guest_wayland_proxy(cfg.uid, cfg.gid, cfg.clipboard)
            .map_err(|e| format!("spawn_guest_wayland_proxy: {e}"))?
        {
            wave1.push(daemon);
        }
    }
    if (cfg.camera || cfg.screen_cast)
        && let Some(daemon) = spawn_guest_pw_proxy(cfg.uid, cfg.gid)
            .map_err(|e| format!("spawn_guest_pw_proxy: {e}"))?
    {
        wave1.push(daemon);
    }
    let mut dbus_started = false;
    if dbus_portal_enabled {
        if let Some(daemon) = spawn_guest_dbus_daemon(cfg.uid, cfg.gid)
            .map_err(|e| format!("spawn_guest_dbus_daemon: {e}"))?
        {
            dbus_started = true;
            wave1.push(daemon);
        }
    }
    wait_for_pending_daemons(wave1, Duration::from_secs(2))
        .map_err(|e| format!("wait for guest wave 1 daemons: {e}"))?;

    if cfg.xwayland {
        start_lazy_xwayland_activator(&cfg)
            .map_err(|e| format!("start_lazy_xwayland_activator: {e}"))?;
    }

    let mut wave2 = Vec::new();
    if dbus_started
        && let Some(daemon) = spawn_guest_portal_daemon(&cfg, secrets_key)
            .map_err(|e| format!("spawn_guest_portal_daemon: {e}"))?
    {
        wave2.push(daemon);
    }
    wait_for_pending_daemons(wave2, Duration::from_secs(2))
        .map_err(|e| format!("wait for guest wave 2 daemons: {e}"))?;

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
        .ok_or_else(|| "usage: xdg-open [--] <http(s)|mailto-uri>".to_string())?
        .into();
    let uri_os = if first == "--" {
        iter.next()
            .ok_or_else(|| "usage: xdg-open [--] <http(s)|mailto-uri>".to_string())?
            .into()
    } else {
        first
    };
    if iter.next().is_some() {
        return Err("usage: xdg-open [--] <http(s)|mailto-uri>".to_string());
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
    if let Some(mailto_rest) = uri.strip_prefix("mailto:") {
        let (addr_part, _query) = mailto_rest.split_once('?').unwrap_or((mailto_rest, ""));
        if addr_part.is_empty() || addr_part.contains(['/', '\\']) {
            return Err("mailto: URI must include a valid recipient address".to_string());
        }
        let mut count = 0usize;
        for recipient in addr_part.split(',') {
            count += 1;
            let Some((local, domain)) = recipient.split_once('@') else {
                return Err("mailto: recipient must be in local@domain form".to_string());
            };
            if local.is_empty() || domain.is_empty() || domain.contains('@') {
                return Err("mailto: recipient must be in local@domain form".to_string());
            }
        }
        if count == 0 {
            return Err("mailto: URI must include a recipient address".to_string());
        }
        return Ok(uri);
    }
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .ok_or_else(|| "only http://, https://, and mailto: URIs are supported".to_string())?;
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

    let oauth_port = if uri.starts_with("mailto:") {
        None
    } else {
        extract_oauth_redirect_port(&uri)
    };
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
        assert_eq!(
            parse_xdg_open_uri(["xdg-open", "mailto:alice@example.com"]),
            Ok("mailto:alice@example.com".to_string())
        );
        assert_eq!(
            parse_xdg_open_uri([
                "/run/microbox-bin/xdg-open",
                "--",
                "mailto:alice@example.com?subject=Hello%20World"
            ]),
            Ok("mailto:alice@example.com?subject=Hello%20World".to_string())
        );

        assert!(parse_xdg_open_uri(["xdg-open"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "--"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "https://a.com", "https://b.com"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "file:///etc/passwd"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "javascript:alert(1)"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "https://example.com/bad url"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "https://example.com/\n"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "https://"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "mailto:"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "mailto:notanemail"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "mailto:@example.com"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "mailto:alice@"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "mailto:alice@example.com/bad"]).is_err());
        assert!(parse_xdg_open_uri(["xdg-open", "mailto:alice@example.com\n"]).is_err());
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

    #[test]
    fn wait_for_pending_daemons_succeeds_in_parallel_and_detects_early_exit() {
        fn make_pipe() -> (OwnedFd, OwnedFd) {
            let mut fds = [0 as RawFd; 2];
            assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
        }

        // (a) Two pipes written from background threads complete in parallel.
        let (r1, w1) = make_pipe();
        let (r2, w2) = make_pipe();
        let t1 = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            let mut f = fs::File::from(w1);
            f.write_all(b"1\n").expect("write ready 1");
        });
        let t2 = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            let mut f = fs::File::from(w2);
            f.write_all(b"0\n").expect("write ready 2");
        });

        wait_for_pending_daemons(
            vec![
                PendingDaemon {
                    name: "daemon-1",
                    pid: 0,
                    ready_read_fd: r1,
                },
                PendingDaemon {
                    name: "daemon-2",
                    pid: 0,
                    ready_read_fd: r2,
                },
            ],
            Duration::from_secs(2),
        )
        .expect("parallel daemons should become ready");
        t1.join().expect("join t1");
        t2.join().expect("join t2");

        // (b) Early child exit closes write end and surfaces exit status.
        let (r_early, w_early) = make_pipe();
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .spawn()
            .expect("spawn sh exit 7");
        drop(w_early);

        let err = wait_for_pending_daemons(
            vec![PendingDaemon {
                name: "sh-early",
                pid: child.id() as libc::pid_t,
                ready_read_fd: r_early,
            }],
            Duration::from_secs(2),
        )
        .expect_err("early exit should return error");
        assert!(
            err.to_string().contains("exit code 7"),
            "unexpected error: {err}"
        );

        // (c) Silent writer times out cleanly without signaling non-positive test PIDs.
        let (r_timeout, _w_timeout) = make_pipe();
        let timeout_err = wait_for_pending_daemons(
            vec![PendingDaemon {
                name: "silent-daemon",
                pid: 0,
                ready_read_fd: r_timeout,
            }],
            Duration::from_millis(20),
        )
        .expect_err("silent daemon should time out");
        assert_eq!(timeout_err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn lazy_xwayland_sockets_wake_on_filesystem_and_abstract_connect() {
        let dir = std::env::temp_dir().join(format!("microbox-x11-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let sock_path = dir.join("X0");
        let abstract_name = format!("/tmp/.microbox-test-x11-{}", std::process::id());

        let unix_fd = bind_unix_listen_socket(&sock_path, None).expect("bind unix socket");
        let abstract_fd =
            bind_abstract_listen_socket(abstract_name.as_bytes()).expect("bind abstract socket");

        for raw in [unix_fd.as_raw_fd(), abstract_fd.as_raw_fd()] {
            assert!(raw >= 3, "expected fd >= 3, got {raw}");
            let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
            assert!(flags >= 0, "fcntl F_GETFD failed");
            assert_ne!(flags & libc::FD_CLOEXEC, 0, "FD_CLOEXEC must be set");
        }

        let listen_fds = [unix_fd.as_raw_fd(), abstract_fd.as_raw_fd()];
        assert!(
            !wait_for_first_connection(&listen_fds, 10).expect("idle poll"),
            "idle sockets should time out"
        );

        let fs_client = UnixStream::connect(&sock_path).expect("connect filesystem socket");
        assert!(
            wait_for_first_connection(&listen_fds, 1000).expect("poll filesystem connect"),
            "filesystem connect should wake poll"
        );

        let accepted = unsafe {
            libc::accept(
                unix_fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert!(accepted >= 0, "accept filesystem client");
        drop(unsafe { OwnedFd::from_raw_fd(accepted) });
        drop(fs_client);

        assert!(
            !wait_for_first_connection(&listen_fds, 10).expect("idle poll after accept"),
            "sockets should be idle again after accept"
        );

        let raw_client =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(raw_client >= 0, "create abstract client socket");
        let abs_client = unsafe { OwnedFd::from_raw_fd(raw_client) };

        let name_bytes = abstract_name.as_bytes();
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        addr.sun_path[0] = 0;
        for (dst, &b) in addr.sun_path[1..1 + name_bytes.len()]
            .iter_mut()
            .zip(name_bytes.iter())
        {
            *dst = b as libc::c_char;
        }
        let addrlen = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + name_bytes.len())
            as libc::socklen_t;
        let conn_rc = unsafe {
            libc::connect(
                abs_client.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                addrlen,
            )
        };
        assert_eq!(conn_rc, 0, "connect abstract socket");

        assert!(
            wait_for_first_connection(&listen_fds, 1000).expect("poll abstract connect"),
            "abstract connect should wake poll"
        );

        drop(abs_client);
        drop(unix_fd);
        drop(abstract_fd);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_host_usr_daemon_cmd_prefers_native_and_falls_back_to_host_usr() {
        let dir = std::env::temp_dir().join(format!(
            "microbox-host-usr-daemon-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let native_bin = dir.join("native/usr/bin/dbus-daemon");
        let host_usr = dir.join("host-usr");
        let host_bin = host_usr.join("bin/dbus-daemon");
        let host_ld = host_usr.join("lib64").join(HOST_LD_SO);

        // Neither native nor host_usr exists -> None.
        assert_eq!(
            resolve_host_usr_daemon_cmd(&native_bin, &host_usr, "bin/dbus-daemon"),
            None
        );

        // Only host_bin exists without ld-linux -> None.
        fs::create_dir_all(host_bin.parent().unwrap()).expect("create host bin dir");
        fs::write(&host_bin, b"").expect("write host bin");
        assert_eq!(
            resolve_host_usr_daemon_cmd(&native_bin, &host_usr, "bin/dbus-daemon"),
            None
        );

        // Only ld-linux exists without host_bin -> None.
        fs::remove_file(&host_bin).expect("remove host bin");
        fs::create_dir_all(host_ld.parent().unwrap()).expect("create host lib64 dir");
        fs::write(&host_ld, b"").expect("write host ld");
        assert_eq!(
            resolve_host_usr_daemon_cmd(&native_bin, &host_usr, "bin/dbus-daemon"),
            None
        );

        // Both host_bin and ld-linux exist, native absent -> falls back to host_usr linker.
        fs::write(&host_bin, b"").expect("write host bin");
        let expected_lib64 = host_usr.join("lib64").to_string_lossy().into_owned();
        let expected_host_bin = host_bin.to_string_lossy().into_owned();
        assert_eq!(
            resolve_host_usr_daemon_cmd(&native_bin, &host_usr, "bin/dbus-daemon"),
            Some((
                host_ld.clone(),
                vec![
                    "--library-path".to_string(),
                    expected_lib64,
                    expected_host_bin,
                ],
            ))
        );

        // Native exists too -> prefers native directly with no prefix args.
        fs::create_dir_all(native_bin.parent().unwrap()).expect("create native bin dir");
        fs::write(&native_bin, b"").expect("write native bin");
        assert_eq!(
            resolve_host_usr_daemon_cmd(&native_bin, &host_usr, "bin/dbus-daemon"),
            Some((native_bin.clone(), Vec::new()))
        );

        let _ = fs::remove_dir_all(&dir);

        // Debian multiarch layout (`lib/<arch>-linux-gnu/<HOST_LD_SO>`).
        let deb_dir = std::env::temp_dir().join(format!(
            "microbox-host-usr-daemon-deb-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&deb_dir);
        let deb_native = deb_dir.join("native/usr/bin/dbus-daemon");
        let deb_host_usr = deb_dir.join("host-usr");
        let deb_host_bin = deb_host_usr.join("bin/dbus-daemon");
        let deb_host_ld = deb_host_usr.join(HOST_USR_LIB_DIRS[0]).join(HOST_LD_SO);
        fs::create_dir_all(deb_host_bin.parent().unwrap()).expect("create deb host bin dir");
        fs::create_dir_all(deb_host_ld.parent().unwrap()).expect("create deb host lib dir");
        fs::write(&deb_host_bin, b"").expect("write deb host bin");
        fs::write(&deb_host_ld, b"").expect("write deb host ld");
        assert_eq!(
            resolve_host_usr_daemon_cmd(&deb_native, &deb_host_usr, "bin/dbus-daemon"),
            Some((
                deb_host_ld,
                vec![
                    "--library-path".to_string(),
                    format!(
                        "{}:{}",
                        deb_host_usr.join(HOST_USR_LIB_DIRS[0]).display(),
                        deb_host_usr.join("lib").display(),
                    ),
                    deb_host_bin.to_string_lossy().into_owned(),
                ],
            ))
        );
        let _ = fs::remove_dir_all(&deb_dir);

        // Arch layout (`lib/<HOST_LD_SO>`).
        let arch_dir = std::env::temp_dir().join(format!(
            "microbox-host-usr-daemon-arch-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&arch_dir);
        let arch_native = arch_dir.join("native/usr/bin/dbus-daemon");
        let arch_host_usr = arch_dir.join("host-usr");
        let arch_host_bin = arch_host_usr.join("bin/dbus-daemon");
        let arch_host_ld = arch_host_usr.join("lib").join(HOST_LD_SO);
        fs::create_dir_all(arch_host_bin.parent().unwrap()).expect("create arch host bin dir");
        fs::create_dir_all(arch_host_ld.parent().unwrap()).expect("create arch host lib dir");
        fs::write(&arch_host_bin, b"").expect("write arch host bin");
        fs::write(&arch_host_ld, b"").expect("write arch host ld");
        assert_eq!(
            resolve_host_usr_daemon_cmd(&arch_native, &arch_host_usr, "bin/dbus-daemon"),
            Some((
                arch_host_ld,
                vec![
                    "--library-path".to_string(),
                    arch_host_usr.join("lib").to_string_lossy().into_owned(),
                    arch_host_bin.to_string_lossy().into_owned(),
                ],
            ))
        );
        let _ = fs::remove_dir_all(&arch_dir);
    }
}
