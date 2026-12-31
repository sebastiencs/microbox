use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use microbox_core::{
    ExecParams, FrameKind, GuestControl, GuestLaunchConfig, GuestProcInfo, VSOCK_EXEC_PORT,
    read_frame, read_json_frame, write_frame, write_json_frame,
};

use crate::fs_setup::{build_child_env, path_to_cstring, to_cstring};
use crate::{ResolvedExe, resolve_executable, shutdown};

const OUTPUT_CHUNK_SIZE: usize = 32 * 1024;
const SHUTDOWN_GRACE_TIMEOUT: Duration = Duration::from_secs(3);
const VSOCK_DRAIN_TIMEOUT: Duration = Duration::from_millis(300);

const USER_CGROUP_DIR: &str = "/sys/fs/cgroup/user";
const USER_CGROUP_PROCS: &str = "/sys/fs/cgroup/user/cgroup.procs";
const USER_CGROUP_PROCS_CSTR: &CStr = c"/sys/fs/cgroup/user/cgroup.procs";
const USER_CGROUP_EVENTS_CSTR: &CStr = c"/sys/fs/cgroup/user/cgroup.events";

struct SessionRegistry {
    next_id: u64,
    ever_handled_exec: bool,
    shutdown_requested: bool,
    procs: BTreeMap<u64, GuestProcInfo>,
    wake_efd: Option<OwnedFd>,
}

impl SessionRegistry {
    fn new() -> Self {
        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        let wake_efd = if raw_efd >= 0 {
            Some(unsafe { OwnedFd::from_raw_fd(raw_efd) })
        } else {
            None
        };
        Self {
            next_id: 1,
            ever_handled_exec: false,
            shutdown_requested: false,
            procs: BTreeMap::new(),
            wake_efd,
        }
    }

    fn notify_wake(&self) {
        if let Some(ref fd) = self.wake_efd {
            signal_eventfd(fd.as_raw_fd());
        }
    }
}

fn setup_user_cgroup() -> Option<OwnedFd> {
    fs::create_dir_all(USER_CGROUP_DIR).ok()?;
    let raw_fd = unsafe {
        libc::open(
            USER_CGROUP_EVENTS_CSTR.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if raw_fd >= 0 {
        Some(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    } else {
        None
    }
}

fn parse_cgroup_populated(contents: &str) -> bool {
    contents.lines().any(|line| {
        line.strip_prefix("populated ")
            .is_some_and(|val| val.trim() == "1")
    })
}

fn is_cgroup_populated(events_fd: RawFd) -> io::Result<bool> {
    let mut buf = [0u8; 256];
    loop {
        let n = unsafe { libc::pread(events_fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(parse_cgroup_populated(&String::from_utf8_lossy(
            &buf[..n as usize],
        )));
    }
}

fn signal_eventfd(fd: RawFd) {
    let val = 1u64.to_ne_bytes();
    loop {
        let n = unsafe { libc::write(fd, val.as_ptr().cast(), val.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                break;
            }
        }
        break;
    }
}

fn drain_eventfd(fd: RawFd) {
    let mut buf = [0u8; 8];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                break;
            }
        }
        break;
    }
}

fn signal_user_cgroup_sigterm() {
    let Ok(contents) = fs::read_to_string(USER_CGROUP_PROCS) else {
        return;
    };
    for line in contents.lines() {
        if let Ok(pid) = line.trim().parse::<libc::pid_t>()
            && pid > 1
        {
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
        }
    }
}

type SharedRegistry = Arc<(Mutex<SessionRegistry>, Condvar)>;

/// Blocks `SIGCHLD` on the calling thread so `signalfd` receives all child exit notifications.
pub fn block_sigchld() -> io::Result<()> {
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        if libc::sigemptyset(&mut mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::sigaddset(&mut mask, libc::SIGCHLD) != 0 {
            return Err(io::Error::last_os_error());
        }
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
    }
    Ok(())
}

/// Unblocks `SIGCHLD` using only async-signal-safe functions (safe after `fork()`).
pub fn unblock_sigchld() {
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGCHLD);
        let _ = libc::sigprocmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut());
    }
}

fn create_sigchld_signalfd() -> io::Result<OwnedFd> {
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        if libc::sigemptyset(&mut mask) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::sigaddset(&mut mask, libc::SIGCHLD) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn decode_wait_status(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        125
    }
}

struct ChildReaper {
    waiters: Mutex<HashMap<libc::pid_t, mpsc::Sender<i32>>>,
}

impl ChildReaper {
    fn new() -> Self {
        Self {
            waiters: Mutex::new(HashMap::new()),
        }
    }
}

fn drain_exited_children(reaper: &ChildReaper, registry: &SharedRegistry) {
    loop {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        if pid <= 0 {
            break;
        }
        let code = decode_wait_status(status);
        let waiter = {
            let mut waiters = reaper.waiters.lock().expect("reaper lock poisoned");
            waiters.remove(&pid)
        };
        if let Some(tx) = waiter {
            let _ = tx.send(code);
        } else {
            let (lock, cvar) = &**registry;
            let reg = lock.lock().expect("session registry lock poisoned");
            reg.notify_wake();
            drop(reg);
            cvar.notify_all();
        }
    }
}

struct VsockConn {
    fd: OwnedFd,
    write_lock: Mutex<()>,
}

impl VsockConn {
    fn new(fd: OwnedFd) -> Self {
        Self {
            fd,
            write_lock: Mutex::new(()),
        }
    }

    fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    fn write_frame(&self, kind: FrameKind, payload: &[u8]) -> io::Result<()> {
        let _guard = self.write_lock.lock().expect("vsock write lock poisoned");
        let mut writer = FdWriter(self.fd.as_raw_fd());
        write_frame(&mut writer, kind, payload)
    }

    fn write_json(&self, msg: &GuestControl) -> io::Result<()> {
        let _guard = self.write_lock.lock().expect("vsock write lock poisoned");
        let mut writer = FdWriter(self.fd.as_raw_fd());
        write_json_frame(&mut writer, msg)
    }
}

struct FdReader(RawFd);

impl Read for FdReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { libc::read(self.0, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }
}

struct FdWriter(RawFd);

impl Write for FdWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let n = unsafe { libc::write(self.0, buf.as_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Returns `true` when the session VM should power off.
pub fn should_auto_shutdown(
    ever_handled_exec: bool,
    active_count: usize,
    shutdown_requested: bool,
) -> bool {
    shutdown_requested || (ever_handled_exec && active_count == 0)
}

fn bind_vsock_listener() -> io::Result<OwnedFd> {
    let raw_fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as _;
    addr.svm_port = VSOCK_EXEC_PORT;
    addr.svm_cid = libc::VMADDR_CID_ANY;

    let bind_rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        return Err(io::Error::last_os_error());
    }

    if unsafe { libc::listen(fd.as_raw_fd(), 32) } < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(fd)
}

fn merge_child_env(
    cfg: &GuestLaunchConfig,
    param_env: &BTreeMap<String, String>,
) -> Vec<(String, String)> {
    let mut env: BTreeMap<String, String> = build_child_env(cfg).into_iter().collect();
    for (k, v) in param_env {
        env.insert(k.clone(), v.clone());
    }
    env.into_iter().collect()
}

fn mark_exec_handled(registry: &SharedRegistry) {
    let (lock, cvar) = &**registry;
    let mut reg = lock.lock().expect("session registry lock poisoned");
    reg.ever_handled_exec = true;
    cvar.notify_all();
}

fn drain_vsock_peer_before_shutdown(fd: RawFd) {
    unsafe {
        let _ = libc::shutdown(fd, libc::SHUT_WR);
    }

    let deadline = Instant::now() + VSOCK_DRAIN_TIMEOUT;
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let timeout_ms = remaining.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }

    unsafe {
        let _ = libc::shutdown(fd, libc::SHUT_RDWR);
    }
}

struct PtyPair {
    master: OwnedFd,
    slave: OwnedFd,
}

fn open_pty(uid: u32, gid: u32, cols: u16, rows: u16) -> io::Result<PtyPair> {
    let master_raw = unsafe {
        libc::open(
            c"/dev/ptmx".as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if master_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    let unlock: libc::c_int = 0;
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK as _, &unlock) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut pty_num: libc::c_uint = 0;
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN as _, &mut pty_num) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let slave_path = format!("/dev/pts/{pty_num}");
    let slave_cstr = to_cstring(&slave_path)?;
    let slave_raw = unsafe {
        libc::open(
            slave_cstr.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    if unsafe { libc::fchown(slave.as_raw_fd(), uid as libc::uid_t, gid as libc::gid_t) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fchmod(slave.as_raw_fd(), 0o600) } < 0 {
        return Err(io::Error::last_os_error());
    }

    set_winsize(master.as_raw_fd(), cols, rows);

    Ok(PtyPair { master, slave })
}

fn set_winsize(fd: RawFd, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws);
    }
}

fn create_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_fd, write_fd))
}

enum ChildIo {
    Tty(PtyPair),
    Pipes {
        stdin_r: OwnedFd,
        stdin_w: OwnedFd,
        stdout_r: OwnedFd,
        stdout_w: OwnedFd,
        stderr_r: OwnedFd,
        stderr_w: OwnedFd,
    },
    Detached,
}

fn spawn_output_reader(
    fd: Arc<OwnedFd>,
    conn: Arc<VsockConn>,
    kind: FrameKind,
    treat_eio_as_eof: bool,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = vec![0u8; OUTPUT_CHUNK_SIZE];
        loop {
            let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if treat_eio_as_eof && err.raw_os_error() == Some(libc::EIO) {
                    break;
                }
                break;
            }
            if n == 0 {
                break;
            }
            if conn.write_frame(kind, &buf[..n as usize]).is_err() {
                break;
            }
        }
    })
}

fn write_all_fd(fd: RawFd, data: &[u8]) -> io::Result<()> {
    FdWriter(fd).write_all(data)
}

fn handle_exec(
    cfg: &GuestLaunchConfig,
    registry: &SharedRegistry,
    reaper: &Arc<ChildReaper>,
    conn: Arc<VsockConn>,
    params: ExecParams,
) {
    if params.command.is_empty() || params.command[0].is_empty() {
        let _ = conn.write_json(&GuestControl::Error {
            message: "exec command is empty".to_string(),
        });
        drain_vsock_peer_before_shutdown(conn.raw_fd());
        drop(conn);
        mark_exec_handled(registry);
        return;
    }

    let child_env = merge_child_env(cfg, &params.env);
    let exe_cstr = match resolve_executable(&params.command[0], &child_env) {
        Ok(ResolvedExe::Path(cstr)) => cstr,
        Ok(ResolvedExe::NotFound(code)) => {
            let msg = format!("microbox-init: command not found: {}\n", params.command[0]);
            let stream_kind = if params.tty && !params.detach {
                FrameKind::StdoutData
            } else {
                FrameKind::StderrData
            };
            let _ = conn.write_frame(stream_kind, msg.as_bytes());
            let _ = conn.write_json(&GuestControl::Exited { code });
            drain_vsock_peer_before_shutdown(conn.raw_fd());
            drop(conn);
            mark_exec_handled(registry);
            return;
        }
        Err(err) => {
            let _ = conn.write_json(&GuestControl::Error {
                message: format!("resolve executable: {err}"),
            });
            drain_vsock_peer_before_shutdown(conn.raw_fd());
            drop(conn);
            mark_exec_handled(registry);
            return;
        }
    };

    let workdir_cstr = match path_to_cstring(&params.workdir) {
        Ok(cstr) => cstr,
        Err(err) => {
            let _ = conn.write_json(&GuestControl::Error {
                message: format!("invalid workdir: {err}"),
            });
            drain_vsock_peer_before_shutdown(conn.raw_fd());
            drop(conn);
            mark_exec_handled(registry);
            return;
        }
    };

    let argv_cstrs: Vec<CString> = match params
        .command
        .iter()
        .map(|arg| to_cstring(arg))
        .collect::<io::Result<Vec<_>>>()
    {
        Ok(v) => v,
        Err(err) => {
            let _ = conn.write_json(&GuestControl::Error {
                message: format!("invalid argv: {err}"),
            });
            drain_vsock_peer_before_shutdown(conn.raw_fd());
            drop(conn);
            mark_exec_handled(registry);
            return;
        }
    };
    let argv_ptrs: Vec<*const libc::c_char> = argv_cstrs
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    let envp_cstrs: Vec<CString> = match child_env
        .iter()
        .map(|(k, v)| to_cstring(&format!("{k}={v}")))
        .collect::<io::Result<Vec<_>>>()
    {
        Ok(v) => v,
        Err(err) => {
            let _ = conn.write_json(&GuestControl::Error {
                message: format!("invalid env: {err}"),
            });
            drain_vsock_peer_before_shutdown(conn.raw_fd());
            drop(conn);
            mark_exec_handled(registry);
            return;
        }
    };
    let envp_ptrs: Vec<*const libc::c_char> = envp_cstrs
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    let child_io = if params.detach {
        ChildIo::Detached
    } else if params.tty {
        match open_pty(cfg.uid, cfg.gid, params.cols, params.rows) {
            Ok(pair) => ChildIo::Tty(pair),
            Err(err) => {
                let _ = conn.write_json(&GuestControl::Error {
                    message: format!("open pty: {err}"),
                });
                drain_vsock_peer_before_shutdown(conn.raw_fd());
                drop(conn);
                mark_exec_handled(registry);
                return;
            }
        }
    } else {
        match (create_pipe(), create_pipe(), create_pipe()) {
            (Ok((stdin_r, stdin_w)), Ok((stdout_r, stdout_w)), Ok((stderr_r, stderr_w))) => {
                ChildIo::Pipes {
                    stdin_r,
                    stdin_w,
                    stdout_r,
                    stdout_w,
                    stderr_r,
                    stderr_w,
                }
            }
            (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => {
                let _ = conn.write_json(&GuestControl::Error {
                    message: format!("create pipes: {err}"),
                });
                drain_vsock_peer_before_shutdown(conn.raw_fd());
                drop(conn);
                mark_exec_handled(registry);
                return;
            }
        }
    };

    let (exit_tx, exit_rx) = mpsc::channel();
    let mut waiters = reaper.waiters.lock().expect("reaper lock poisoned");
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        drop(waiters);
        let err = io::Error::last_os_error();
        let _ = conn.write_json(&GuestControl::Error {
            message: format!("fork: {err}"),
        });
        drop(child_io);
        drain_vsock_peer_before_shutdown(conn.raw_fd());
        drop(conn);
        mark_exec_handled(registry);
        return;
    }

    if child_pid == 0 {
        // Post-fork child: perform zero heap allocations and exit via libc::_exit on failure.
        unblock_sigchld();
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }

        match &child_io {
            ChildIo::Tty(pair) => {
                let master_raw = pair.master.as_raw_fd();
                let slave_raw = pair.slave.as_raw_fd();
                unsafe {
                    if master_raw > libc::STDERR_FILENO {
                        let _ = libc::close(master_raw);
                    }
                    if libc::setsid() < 0 {
                        libc::_exit(125);
                    }
                    if libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0 as libc::c_int) < 0 {
                        libc::_exit(125);
                    }
                    if libc::dup2(slave_raw, libc::STDIN_FILENO) < 0
                        || libc::dup2(slave_raw, libc::STDOUT_FILENO) < 0
                        || libc::dup2(slave_raw, libc::STDERR_FILENO) < 0
                    {
                        libc::_exit(125);
                    }
                    if slave_raw > libc::STDERR_FILENO {
                        let _ = libc::close(slave_raw);
                    }
                }
            }
            ChildIo::Pipes {
                stdin_r,
                stdin_w,
                stdout_r,
                stdout_w,
                stderr_r,
                stderr_w,
            } => unsafe {
                let _ = libc::setpgid(0, 0);
                if libc::dup2(stdin_r.as_raw_fd(), libc::STDIN_FILENO) < 0
                    || libc::dup2(stdout_w.as_raw_fd(), libc::STDOUT_FILENO) < 0
                    || libc::dup2(stderr_w.as_raw_fd(), libc::STDERR_FILENO) < 0
                {
                    libc::_exit(125);
                }
                for fd in [
                    stdin_r.as_raw_fd(),
                    stdin_w.as_raw_fd(),
                    stdout_r.as_raw_fd(),
                    stdout_w.as_raw_fd(),
                    stderr_r.as_raw_fd(),
                    stderr_w.as_raw_fd(),
                ] {
                    if fd > libc::STDERR_FILENO {
                        let _ = libc::close(fd);
                    }
                }
            },
            ChildIo::Detached => unsafe {
                let _ = libc::setpgid(0, 0);
                let devnull_fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
                if devnull_fd < 0
                    || libc::dup2(devnull_fd, libc::STDIN_FILENO) < 0
                    || libc::dup2(devnull_fd, libc::STDOUT_FILENO) < 0
                    || libc::dup2(devnull_fd, libc::STDERR_FILENO) < 0
                {
                    libc::_exit(125);
                }
                if devnull_fd > libc::STDERR_FILENO {
                    let _ = libc::close(devnull_fd);
                }
            },
        }

        if unsafe { libc::chdir(workdir_cstr.as_ptr()) } != 0 {
            const MSG: &[u8] = b"microbox-init: chdir failed\n";
            unsafe {
                let _ = libc::write(libc::STDERR_FILENO, MSG.as_ptr().cast(), MSG.len());
                libc::_exit(125);
            }
        }

        unsafe {
            let cg_fd = libc::open(
                USER_CGROUP_PROCS_CSTR.as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC,
            );
            if cg_fd >= 0 {
                let _ = libc::write(cg_fd, b"0\n".as_ptr().cast(), 2);
                let _ = libc::close(cg_fd);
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

    waiters.insert(child_pid, exit_tx);
    drop(waiters);

    // Parent: drop slave / child pipe ends immediately so EOF propagates on child exit.
    let (master_opt, mut stdin_w_opt, mut readers) = match child_io {
        ChildIo::Tty(pair) => {
            drop(pair.slave);
            let master = Arc::new(pair.master);
            let reader = spawn_output_reader(
                Arc::clone(&master),
                Arc::clone(&conn),
                FrameKind::StdoutData,
                true,
            );
            (Some(master), None, vec![reader])
        }
        ChildIo::Pipes {
            stdin_r,
            stdin_w,
            stdout_r,
            stdout_w,
            stderr_r,
            stderr_w,
        } => {
            drop(stdin_r);
            drop(stdout_w);
            drop(stderr_w);
            let stdout_reader = spawn_output_reader(
                Arc::new(stdout_r),
                Arc::clone(&conn),
                FrameKind::StdoutData,
                false,
            );
            let stderr_reader = spawn_output_reader(
                Arc::new(stderr_r),
                Arc::clone(&conn),
                FrameKind::StderrData,
                false,
            );
            (None, Some(stdin_w), vec![stdout_reader, stderr_reader])
        }
        ChildIo::Detached => (None, None, Vec::new()),
    };

    let proc_id = {
        let (lock, cvar) = &**registry;
        let mut reg = lock.lock().expect("session registry lock poisoned");
        let id = reg.next_id;
        reg.next_id += 1;
        reg.ever_handled_exec = true;
        reg.procs.insert(
            id,
            GuestProcInfo {
                id,
                pid: child_pid,
                command: params.command,
            },
        );
        reg.notify_wake();
        cvar.notify_all();
        id
    };

    let _ = conn.write_json(&GuestControl::Started {
        id: proc_id,
        pid: child_pid,
    });

    if params.detach {
        let wait_registry = Arc::clone(registry);
        thread::spawn(move || {
            let _ = exit_rx.recv();
            let (lock, cvar) = &*wait_registry;
            let mut reg = lock.lock().expect("session registry lock poisoned");
            reg.procs.remove(&proc_id);
            cvar.notify_all();
        });
        drain_vsock_peer_before_shutdown(conn.raw_fd());
        return;
    }

    let wait_conn = Arc::clone(&conn);
    let wait_registry = Arc::clone(registry);
    thread::spawn(move || {
        let exit_code = exit_rx.recv().unwrap_or(125);

        for handle in readers.drain(..) {
            let _ = handle.join();
        }

        let _ = wait_conn.write_json(&GuestControl::Exited { code: exit_code });
        drain_vsock_peer_before_shutdown(wait_conn.raw_fd());

        let (lock, cvar) = &*wait_registry;
        let mut reg = lock.lock().expect("session registry lock poisoned");
        reg.procs.remove(&proc_id);
        cvar.notify_all();
    });

    let mut reader = FdReader(conn.fd.as_raw_fd());
    loop {
        match read_frame(&mut reader) {
            Ok(None) | Err(_) => break,
            Ok(Some((FrameKind::StdinData, payload))) => {
                if let Some(ref master) = master_opt {
                    let _ = write_all_fd(master.as_raw_fd(), &payload);
                } else if let Some(ref stdin_w) = stdin_w_opt {
                    if write_all_fd(stdin_w.as_raw_fd(), &payload).is_err() {
                        stdin_w_opt = None;
                    }
                }
            }
            Ok(Some((FrameKind::ControlJson, payload))) => {
                let Ok(ctrl) = serde_json::from_slice::<GuestControl>(&payload) else {
                    continue;
                };
                match ctrl {
                    GuestControl::StdinEof => {
                        if !params.tty {
                            stdin_w_opt = None;
                        }
                    }
                    GuestControl::Resize { cols, rows } => {
                        if let Some(ref master) = master_opt {
                            set_winsize(master.as_raw_fd(), cols, rows);
                        }
                    }
                    GuestControl::Signal { sig } => {
                        if sig > 0 {
                            unsafe {
                                libc::kill(-child_pid, sig);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Some((FrameKind::StdoutData | FrameKind::StderrData, _))) => {}
        }
    }
}

fn handle_connection(
    cfg: &GuestLaunchConfig,
    registry: &SharedRegistry,
    reaper: &Arc<ChildReaper>,
    raw_fd: RawFd,
) {
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let conn = Arc::new(VsockConn::new(owned_fd));

    let initial = {
        let mut reader = FdReader(conn.fd.as_raw_fd());
        read_json_frame::<_, GuestControl>(&mut reader)
    };

    let msg = match initial {
        Ok(Some(msg)) => msg,
        Ok(None) => return,
        Err(err) => {
            let _ = conn.write_json(&GuestControl::Error {
                message: format!("invalid control frame: {err}"),
            });
            return;
        }
    };

    match msg {
        GuestControl::Status => {
            let active_procs: Vec<GuestProcInfo> = {
                let (lock, _) = &**registry;
                let reg = lock.lock().expect("session registry lock poisoned");
                reg.procs.values().cloned().collect()
            };
            let _ = conn.write_json(&GuestControl::StatusReply { active_procs });
        }
        GuestControl::Shutdown => {
            let (lock, cvar) = &**registry;
            let mut reg = lock.lock().expect("session registry lock poisoned");
            for proc in reg.procs.values() {
                if proc.pid > 0 {
                    unsafe {
                        libc::kill(-proc.pid, libc::SIGTERM);
                    }
                }
            }
            signal_user_cgroup_sigterm();
            reg.shutdown_requested = true;
            reg.notify_wake();
            cvar.notify_all();
        }
        GuestControl::Exec(params) => {
            handle_exec(cfg, registry, reaper, conn, params);
        }
        _ => {
            let _ = conn.write_json(&GuestControl::Error {
                message: "unexpected initial control message".to_string(),
            });
        }
    }
}

/// Runs the `AF_VSOCK` session server on `VSOCK_EXEC_PORT` until shutdown or auto-poweroff.
pub fn run_session_server(cfg: &GuestLaunchConfig, exit_code_fd: RawFd) -> ! {
    if let Err(err) = block_sigchld() {
        eprintln!("microbox-init: block SIGCHLD: {err}");
        shutdown(Some(exit_code_fd), 125);
    }
    let sigchld_fd = match create_sigchld_signalfd() {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!("microbox-init: create SIGCHLD signalfd: {err}");
            shutdown(Some(exit_code_fd), 125);
        }
    };

    let listen_fd = match bind_vsock_listener() {
        Ok(fd) => fd,
        Err(err) => {
            eprintln!("microbox-init: bind AF_VSOCK port {VSOCK_EXEC_PORT}: {err}");
            shutdown(Some(exit_code_fd), 125);
        }
    };

    let registry: SharedRegistry = Arc::new((Mutex::new(SessionRegistry::new()), Condvar::new()));
    let has_wake = registry
        .0
        .lock()
        .expect("session registry lock poisoned")
        .wake_efd
        .is_some();
    let cgroup_events_fd = if has_wake { setup_user_cgroup() } else { None };

    let reaper = Arc::new(ChildReaper::new());
    let reaper_for_thread = Arc::clone(&reaper);
    let reaper_registry = Arc::clone(&registry);
    if let Err(err) = thread::Builder::new()
        .name("microbox-reaper".to_string())
        .spawn(move || {
            drain_exited_children(&reaper_for_thread, &reaper_registry);
            let mut siginfo: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            let siginfo_size = std::mem::size_of::<libc::signalfd_siginfo>();
            loop {
                let n = unsafe {
                    libc::read(
                        sigchld_fd.as_raw_fd(),
                        (&raw mut siginfo).cast(),
                        siginfo_size,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    eprintln!("microbox-init: read SIGCHLD signalfd: {err}");
                    break;
                }
                if n == 0 {
                    break;
                }
                drain_exited_children(&reaper_for_thread, &reaper_registry);
            }
        })
    {
        eprintln!("microbox-init: spawn microbox-reaper: {err}");
        shutdown(Some(exit_code_fd), 125);
    }

    let watcher_registry = Arc::clone(&registry);
    thread::spawn(move || {
        let (lock, cvar) = &*watcher_registry;
        let mut reg = lock.lock().expect("session registry lock poisoned");
        loop {
            while !should_auto_shutdown(
                reg.ever_handled_exec,
                reg.procs.len(),
                reg.shutdown_requested,
            ) {
                reg = cvar.wait(reg).expect("session registry lock poisoned");
            }

            if reg.shutdown_requested {
                let deadline = Instant::now() + SHUTDOWN_GRACE_TIMEOUT;
                while !reg.procs.is_empty() {
                    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    if remaining.is_zero() {
                        break;
                    }
                    let (next_reg, timeout_res) = cvar
                        .wait_timeout(reg, remaining)
                        .expect("session registry lock poisoned");
                    reg = next_reg;
                    if timeout_res.timed_out() {
                        break;
                    }
                }
                drop(reg);

                if let Some(ref events_fd) = cgroup_events_fd {
                    let events_raw = events_fd.as_raw_fd();
                    loop {
                        match is_cgroup_populated(events_raw) {
                            Ok(true) => {}
                            Ok(false) | Err(_) => break,
                        }
                        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                            break;
                        };
                        if remaining.is_zero() {
                            break;
                        }
                        let timeout_ms =
                            remaining.as_millis().clamp(1, libc::c_int::MAX as u128) as libc::c_int;
                        let mut pfd = libc::pollfd {
                            fd: events_raw,
                            events: libc::POLLPRI | libc::POLLERR,
                            revents: 0,
                        };
                        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        if rc <= 0 {
                            break;
                        }
                    }
                }
                break;
            }

            if let (Some(events_fd), Some(wake_fd)) =
                (cgroup_events_fd.as_ref(), reg.wake_efd.as_ref())
            {
                let events_raw = events_fd.as_raw_fd();
                let wake_raw = wake_fd.as_raw_fd();
                drain_eventfd(wake_raw);

                match is_cgroup_populated(events_raw) {
                    Ok(true) => {
                        drop(reg);
                        let mut pfds = [
                            libc::pollfd {
                                fd: events_raw,
                                events: libc::POLLPRI | libc::POLLERR,
                                revents: 0,
                            },
                            libc::pollfd {
                                fd: wake_raw,
                                events: libc::POLLIN,
                                revents: 0,
                            },
                        ];
                        let poll_ok = loop {
                            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, -1) };
                            if rc < 0 {
                                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                                    continue;
                                }
                                break false;
                            }
                            break true;
                        };
                        if !poll_ok {
                            break;
                        }
                        reg = lock.lock().expect("session registry lock poisoned");
                    }
                    Ok(false) | Err(_) => {
                        drop(reg);
                        break;
                    }
                }
            } else {
                drop(reg);
                break;
            }
        }

        shutdown(Some(exit_code_fd), 0);
    });

    let cfg = Arc::new(cfg.clone());
    loop {
        let conn_fd = unsafe {
            libc::accept4(
                listen_fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if conn_fd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("microbox-init: accept4 vsock: {err}");
            if matches!(
                err.raw_os_error(),
                Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK | libc::EOPNOTSUPP)
            ) {
                shutdown(Some(exit_code_fd), 125);
            }
            thread::sleep(Duration::from_millis(50));
            continue;
        }

        let conn_cfg = Arc::clone(&cfg);
        let conn_registry = Arc::clone(&registry);
        let conn_reaper = Arc::clone(&reaper);
        thread::spawn(move || {
            handle_connection(&conn_cfg, &conn_registry, &conn_reaper, conn_fd);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use microbox_core::{
        ClipboardPolicy, GpuBackend, GuestNetworkConfig, RootfsMode, SANDBOX_GID, SANDBOX_HOME,
        SANDBOX_UID,
    };
    use std::path::PathBuf;

    #[test]
    fn should_auto_shutdown_requires_at_least_one_exec_or_explicit_shutdown() {
        assert!(!should_auto_shutdown(false, 0, false));
        assert!(!should_auto_shutdown(false, 1, false));
        assert!(!should_auto_shutdown(true, 1, false));
        assert!(!should_auto_shutdown(true, 3, false));

        assert!(should_auto_shutdown(true, 0, false));
        assert!(should_auto_shutdown(false, 0, true));
        assert!(should_auto_shutdown(false, 2, true));
        assert!(should_auto_shutdown(true, 1, true));
    }

    #[test]
    fn merge_child_env_overrides_cfg_env_with_exec_params() {
        let mut cfg_env = BTreeMap::new();
        cfg_env.insert("FOO".to_string(), "from-cfg".to_string());
        cfg_env.insert("BAR".to_string(), "only-cfg".to_string());

        let cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: Vec::new(),
            workdir: PathBuf::from(SANDBOX_HOME),
            env: cfg_env,
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
            session_mode: true,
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
        };

        let mut param_env = BTreeMap::new();
        param_env.insert("FOO".to_string(), "from-exec".to_string());
        param_env.insert("TERM".to_string(), "screen-256color".to_string());

        let merged: BTreeMap<String, String> =
            merge_child_env(&cfg, &param_env).into_iter().collect();
        assert_eq!(merged.get("FOO").map(String::as_str), Some("from-exec"));
        assert_eq!(merged.get("BAR").map(String::as_str), Some("only-cfg"));
        assert_eq!(
            merged.get("TERM").map(String::as_str),
            Some("screen-256color")
        );
    }

    #[test]
    fn drain_vsock_peer_before_shutdown_waits_for_peer_close() {
        let mut fds = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    fds.as_mut_ptr(),
                )
            },
            0
        );
        let server_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let peer_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let conn = VsockConn::new(server_fd);
        conn.write_json(&GuestControl::Exited { code: 42 }).unwrap();

        let peer = thread::spawn(move || {
            let mut reader = FdReader(peer_fd.as_raw_fd());
            let msg: Option<GuestControl> = read_json_frame(&mut reader).unwrap();
            assert_eq!(msg, Some(GuestControl::Exited { code: 42 }));
            // Reading again observes EOF from SHUT_WR before peer closes.
            assert_eq!(
                read_json_frame::<_, GuestControl>(&mut reader).unwrap(),
                None
            );
            drop(peer_fd);
        });

        drain_vsock_peer_before_shutdown(conn.raw_fd());
        peer.join().unwrap();
    }

    #[test]
    fn parse_cgroup_populated_handles_populated_and_empty() {
        assert!(parse_cgroup_populated("populated 1\nfrozen 0\n"));
        assert!(!parse_cgroup_populated("populated 0\nfrozen 0\n"));
        assert!(!parse_cgroup_populated(""));
        assert!(!parse_cgroup_populated("frozen 1\n"));
        assert!(!parse_cgroup_populated("populated 10\n"));
        assert!(!parse_cgroup_populated("unpopulated 1\n"));
    }

    #[test]
    fn is_cgroup_populated_reads_from_offset_zero_repeatedly() {
        struct TempFile(PathBuf);
        impl Drop for TempFile {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }

        let path = std::env::temp_dir().join(format!(
            "microbox-init-cgroup-events-test-{}.txt",
            std::process::id()
        ));
        let guard = TempFile(path.clone());
        fs::write(&guard.0, b"populated 1\nfrozen 0\n").unwrap();

        let file = fs::File::open(&guard.0).unwrap();
        assert!(is_cgroup_populated(file.as_raw_fd()).unwrap());
        assert!(is_cgroup_populated(file.as_raw_fd()).unwrap());

        fs::write(&guard.0, b"populated 0\nfrozen 0\n").unwrap();
        assert!(!is_cgroup_populated(file.as_raw_fd()).unwrap());
    }

    #[test]
    fn decode_wait_status_handles_exit_and_signal() {
        let exit_pid = unsafe { libc::fork() };
        assert!(exit_pid >= 0);
        if exit_pid == 0 {
            unsafe { libc::_exit(42) };
        }
        let mut exit_status: libc::c_int = 0;
        assert_eq!(
            unsafe { libc::waitpid(exit_pid, &mut exit_status, 0) },
            exit_pid
        );
        assert_eq!(decode_wait_status(exit_status), 42);

        let sig_pid = unsafe { libc::fork() };
        assert!(sig_pid >= 0);
        if sig_pid == 0 {
            unsafe {
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                libc::raise(libc::SIGTERM);
                libc::_exit(0);
            }
        }
        let mut sig_status: libc::c_int = 0;
        assert_eq!(
            unsafe { libc::waitpid(sig_pid, &mut sig_status, 0) },
            sig_pid
        );
        assert_eq!(decode_wait_status(sig_status), 128 + libc::SIGTERM);

        // Stopped status (not exited, not signaled) falls back to 125.
        let stopped_status: libc::c_int = 0x7f | (libc::SIGSTOP << 8);
        assert_eq!(decode_wait_status(stopped_status), 125);
    }

    #[test]
    fn child_reaper_delivers_direct_exit_code_and_reaps_orphan() {
        // Run inside an isolated child subreaper process so multi-threaded `cargo test`
        // sibling threads never race on SIGCHLD or `waitpid(-1, WNOHANG)`.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = (|| -> i32 {
                if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
                    return 10;
                }
                if block_sigchld().is_err() {
                    return 11;
                }
                let Ok(sfd) = create_sigchld_signalfd() else {
                    return 12;
                };

                let registry: SharedRegistry =
                    Arc::new((Mutex::new(SessionRegistry::new()), Condvar::new()));
                let reaper = Arc::new(ChildReaper::new());

                let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let stop_thread = Arc::clone(&stop);
                let reaper_thread = Arc::clone(&reaper);
                let registry_thread = Arc::clone(&registry);
                let wake_fd = registry
                    .0
                    .lock()
                    .expect("registry lock")
                    .wake_efd
                    .as_ref()
                    .expect("wake_efd")
                    .as_raw_fd();
                let handle = thread::spawn(move || {
                    drain_exited_children(&reaper_thread, &registry_thread);
                    let mut siginfo: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
                    let siginfo_size = std::mem::size_of::<libc::signalfd_siginfo>();
                    while !stop_thread.load(std::sync::atomic::Ordering::Acquire) {
                        let mut pfd = libc::pollfd {
                            fd: sfd.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let rc = unsafe { libc::poll(&mut pfd, 1, 20) };
                        if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                            let n = unsafe {
                                libc::read(
                                    sfd.as_raw_fd(),
                                    (&raw mut siginfo).cast(),
                                    siginfo_size,
                                )
                            };
                            if n > 0 {
                                drain_exited_children(&reaper_thread, &registry_thread);
                            }
                        }
                    }
                });

                // 1. Direct child registered in ChildReaper receives its exact exit code.
                let (exit_tx, exit_rx) = mpsc::channel();
                let mut waiters = reaper.waiters.lock().expect("reaper lock");
                let direct_pid = unsafe { libc::fork() };
                if direct_pid < 0 {
                    drop(waiters);
                    return 13;
                }
                if direct_pid == 0 {
                    unblock_sigchld();
                    unsafe { libc::_exit(37) };
                }
                waiters.insert(direct_pid, exit_tx);
                drop(waiters);

                match exit_rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(37) => {}
                    _ => return 14,
                }

                // 2. Orphaned grandchild (intermediate parent exits immediately) is reparented
                // to this subreaper, reaped by drain_exited_children, and wakes wake_efd.
                drain_eventfd(wake_fd);
                let (pipe_r, pipe_w) = match create_pipe() {
                    Ok(p) => p,
                    Err(_) => return 15,
                };
                let mid_pid = unsafe { libc::fork() };
                if mid_pid < 0 {
                    return 16;
                }
                if mid_pid == 0 {
                    unblock_sigchld();
                    drop(pipe_w);
                    let grand_pid = unsafe { libc::fork() };
                    if grand_pid == 0 {
                        // Wait until parent drops pipe_w (grandchild is now reparented) or exit.
                        let mut b = [0u8; 1];
                        unsafe {
                            libc::read(pipe_r.as_raw_fd(), b.as_mut_ptr().cast(), 1);
                            libc::_exit(0);
                        }
                    }
                    unsafe { libc::_exit(0) };
                }
                drop(pipe_r);

                // Reap intermediate parent notification via wake_efd, then let grandchild exit.
                thread::sleep(Duration::from_millis(50));
                drain_eventfd(wake_fd);
                drop(pipe_w);

                let deadline = Instant::now() + Duration::from_secs(2);
                let mut grandchild_reaped = false;
                while Instant::now() < deadline {
                    let mut st: libc::c_int = 0;
                    let mut pfd = libc::pollfd {
                        fd: wake_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&mut pfd, 1, 20) };
                    if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                        // Confirm no unreaped child remains (ECHILD).
                        let check = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
                        if check < 0
                            && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD)
                        {
                            grandchild_reaped = true;
                            break;
                        }
                    }
                }
                if !grandchild_reaped {
                    return 17;
                }

                stop.store(true, std::sync::atomic::Ordering::Release);
                let _ = handle.join();
                0
            })();
            unsafe { libc::_exit(code) };
        }

        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status), "subreaper did not exit cleanly");
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }
}
