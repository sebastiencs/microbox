use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread;
use std::time::Duration;

use microbox_core::{
    ExecParams, FrameKind, HostControl, SessionInfo, read_frame, read_json_frame, write_frame,
    write_json_frame,
};

use crate::supervisor::{SupervisorError, io_err};

const STDIN_CHUNK_SIZE: usize = 32 * 1024;
const STATUS_IO_TIMEOUT: Duration = Duration::from_secs(2);
const STOP_IO_TIMEOUT: Duration = Duration::from_secs(7);

static SIG_PIPE_WRITER_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_client_signal(sig: libc::c_int) {
    let fd = SIG_PIPE_WRITER_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = sig as u8;
        unsafe {
            let saved = *libc::__errno_location();
            let _ = libc::write(fd, (&raw const byte).cast(), 1);
            *libc::__errno_location() = saved;
        }
    }
}

fn query_terminal_size() -> (u16, u16) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut ws) } == 0
            && ws.ws_col > 0
            && ws.ws_row > 0
        {
            return (ws.ws_col, ws.ws_row);
        }
    }
    (80, 24)
}

/// Builds [`ExecParams`] by detecting whether host stdin/stdout are a TTY and reading terminal dimensions.
pub fn build_exec_params_with_options(
    command: Vec<String>,
    workdir: PathBuf,
    mut env: BTreeMap<String, String>,
    force_no_tty: bool,
    detach: bool,
) -> ExecParams {
    let tty = !force_no_tty
        && !detach
        && unsafe { libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1 };
    let (cols, rows) = if tty { query_terminal_size() } else { (80, 24) };
    if tty
        && !env.contains_key("TERM")
        && let Ok(term) = std::env::var("TERM")
        && !term.is_empty()
    {
        env.insert("TERM".to_string(), term);
    }

    ExecParams {
        command,
        workdir,
        env,
        tty,
        cols,
        rows,
        detach,
    }
}

/// Builds [`ExecParams`] by detecting whether host stdin/stdout are a TTY and reading terminal dimensions.
pub fn build_exec_params(
    command: Vec<String>,
    workdir: PathBuf,
    env: BTreeMap<String, String>,
) -> ExecParams {
    build_exec_params_with_options(command, workdir, env, false, false)
}

fn create_nonblocking_pipe() -> Result<(OwnedFd, OwnedFd), SupervisorError> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
        return Err(io_err("create self-pipe", io::Error::last_os_error()));
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_fd, write_fd))
}

struct RawTermiosGuard {
    fd: RawFd,
    orig: libc::termios,
}

impl RawTermiosGuard {
    fn enter(fd: RawFd) -> Result<Self, SupervisorError> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } < 0 {
            return Err(io_err("tcgetattr", io::Error::last_os_error()));
        }
        let mut raw = orig;
        unsafe {
            libc::cfmakeraw(&mut raw);
        }
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } < 0 {
            return Err(io_err("tcsetattr raw", io::Error::last_os_error()));
        }
        Ok(Self { fd, orig })
    }
}

impl Drop for RawTermiosGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

struct ClientSignalGuard {
    prev_handlers: Vec<(libc::c_int, libc::sigaction)>,
}

impl ClientSignalGuard {
    fn install(tty: bool, pipe_write_fd: RawFd) -> Result<Self, SupervisorError> {
        SIG_PIPE_WRITER_FD.store(pipe_write_fd, Ordering::SeqCst);

        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handle_client_signal as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
        }

        let signals: &[libc::c_int] = if tty {
            &[libc::SIGWINCH, libc::SIGTERM]
        } else {
            &[libc::SIGINT, libc::SIGTERM]
        };

        let mut guard = Self {
            prev_handlers: Vec::with_capacity(signals.len()),
        };
        for &sig in signals {
            let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(sig, &action, &mut prev) } < 0 {
                return Err(io_err(
                    format!("install signal handler {sig}"),
                    io::Error::last_os_error(),
                ));
            }
            guard.prev_handlers.push((sig, prev));
        }

        Ok(guard)
    }
}

impl Drop for ClientSignalGuard {
    fn drop(&mut self) {
        for (sig, prev) in self.prev_handlers.drain(..) {
            unsafe {
                libc::sigaction(sig, &prev, std::ptr::null_mut());
            }
        }
        SIG_PIPE_WRITER_FD.store(-1, Ordering::SeqCst);
    }
}

fn run_input_loop(
    stdin_fd: RawFd,
    tty: bool,
    sig_pipe_r: OwnedFd,
    stop_pipe_r: OwnedFd,
    mut stream_writer: UnixStream,
    detached_by_sigint: Arc<AtomicBool>,
) {
    let mut pfds = [
        libc::pollfd {
            fd: stdin_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: sig_pipe_r.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: stop_pipe_r.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let mut buf = vec![0u8; STDIN_CHUNK_SIZE];
    let mut sigint_count: u32 = 0;

    loop {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        pfds[2].revents = 0;

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if (pfds[2].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
        {
            break;
        }

        if (pfds[1].revents & libc::POLLIN) != 0 {
            let mut sig_buf = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        sig_pipe_r.as_raw_fd(),
                        sig_buf.as_mut_ptr().cast(),
                        sig_buf.len(),
                    )
                };
                if n <= 0 {
                    break;
                }
                for &sig_byte in &sig_buf[..n as usize] {
                    if !tty && sig_byte == libc::SIGINT as u8 {
                        sigint_count = sigint_count.saturating_add(1);
                        if sigint_count == 1 {
                            let msg = HostControl::Signal { sig: libc::SIGINT };
                            if write_json_frame(&mut stream_writer, &msg).is_err() {
                                return;
                            }
                            eprintln!("\nmicrobox: sent SIGINT (press Ctrl-C again to detach)");
                            continue;
                        }
                        detached_by_sigint.store(true, Ordering::Release);
                        let _ = stream_writer.shutdown(Shutdown::Both);
                        return;
                    }
                    let msg = if sig_byte == libc::SIGWINCH as u8 {
                        let (cols, rows) = query_terminal_size();
                        HostControl::Resize { cols, rows }
                    } else {
                        HostControl::Signal {
                            sig: i32::from(sig_byte),
                        }
                    };
                    if write_json_frame(&mut stream_writer, &msg).is_err() {
                        return;
                    }
                }
            }
        }

        if pfds[0].fd >= 0 {
            if (pfds[0].revents & libc::POLLIN) != 0 {
                let n = unsafe { libc::read(stdin_fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    if write_frame(&mut stream_writer, FrameKind::StdinData, &buf[..n as usize])
                        .is_err()
                    {
                        break;
                    }
                } else if n == 0 {
                    if !tty && write_json_frame(&mut stream_writer, &HostControl::StdinEof).is_err()
                    {
                        break;
                    }
                    pfds[0].fd = -1;
                } else {
                    let err = io::Error::last_os_error();
                    if !matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) {
                        if !tty {
                            let _ = write_json_frame(&mut stream_writer, &HostControl::StdinEof);
                        }
                        pfds[0].fd = -1;
                    }
                }
            } else if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                if !tty && write_json_frame(&mut stream_writer, &HostControl::StdinEof).is_err() {
                    break;
                }
                pfds[0].fd = -1;
            }
        }
    }
}

fn read_exec_frames(
    stream_reader: &mut UnixStream,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    detach: bool,
) -> Result<i32, SupervisorError> {
    loop {
        match read_frame(stream_reader) {
            Ok(Some((FrameKind::StdoutData, payload))) => {
                if let Err(err) = stdout.write_all(&payload).and_then(|()| stdout.flush()) {
                    return Err(io_err("write stdout", err));
                }
            }
            Ok(Some((FrameKind::StderrData, payload))) => {
                if let Err(err) = stderr.write_all(&payload).and_then(|()| stderr.flush()) {
                    return Err(io_err("write stderr", err));
                }
            }
            Ok(Some((FrameKind::ControlJson, payload))) => {
                let msg: HostControl = match serde_json::from_slice(&payload) {
                    Ok(m) => m,
                    Err(err) => {
                        return Err(SupervisorError::Protocol(format!(
                            "decode host control frame: {err}"
                        )));
                    }
                };
                match msg {
                    HostControl::Started { .. } => {
                        if detach {
                            return Ok(0);
                        }
                    }
                    HostControl::Exited { code } => return Ok(code),
                    HostControl::Error { message } => {
                        return Err(SupervisorError::Protocol(message));
                    }
                    other => {
                        return Err(SupervisorError::Protocol(format!(
                            "unexpected control frame from supervisor: {other:?}"
                        )));
                    }
                }
            }
            Ok(Some((FrameKind::StdinData, _))) => {}
            Ok(None) => {
                return Err(SupervisorError::Protocol(
                    "session socket closed before exit status".to_string(),
                ));
            }
            Err(err) => {
                return Err(io_err("read session frame", err));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_exec_with_io(
    sock_path: &Path,
    params: ExecParams,
    stdin_fd: RawFd,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    install_signals: bool,
    send_stdin: bool,
    injected_sig_pipe_r: Option<OwnedFd>,
) -> Result<i32, SupervisorError> {
    let stream = UnixStream::connect(sock_path)
        .map_err(|e| io_err(format!("connect `{}`", sock_path.display()), e))?;
    let mut stream_reader = stream
        .try_clone()
        .map_err(|e| io_err("clone session socket", e))?;
    let mut stream_writer = stream;

    let detach = params.detach;
    let tty = params.tty;
    write_json_frame(&mut stream_writer, &HostControl::Exec(params))
        .map_err(|e| io_err("send exec request", e))?;

    if detach {
        return read_exec_frames(&mut stream_reader, stdout, stderr, true);
    }

    let (sig_pipe_r, _sig_pipe_w) = match injected_sig_pipe_r {
        Some(r) => (r, None),
        None => {
            let (r, w) = create_nonblocking_pipe()?;
            (r, Some(w))
        }
    };
    let (stop_pipe_r, stop_pipe_w) = create_nonblocking_pipe()?;

    let _raw_guard = if tty {
        Some(RawTermiosGuard::enter(stdin_fd)?)
    } else {
        None
    };
    let _sig_guard = if install_signals {
        let sig_w_fd = _sig_pipe_w.as_ref().ok_or_else(|| {
            SupervisorError::Protocol(
                "install_signals requires an owned signal pipe write end".to_string(),
            )
        })?;
        Some(ClientSignalGuard::install(tty, sig_w_fd.as_raw_fd())?)
    } else {
        None
    };

    let input_stdin_fd = if !send_stdin && !tty {
        write_json_frame(&mut stream_writer, &HostControl::StdinEof)
            .map_err(|e| io_err("send stdin eof", e))?;
        -1
    } else {
        stdin_fd
    };

    let detached_by_sigint = Arc::new(AtomicBool::new(false));
    let input_detached = Arc::clone(&detached_by_sigint);
    let input_handle = thread::spawn(move || {
        run_input_loop(
            input_stdin_fd,
            tty,
            sig_pipe_r,
            stop_pipe_r,
            stream_writer,
            input_detached,
        );
    });

    let result = read_exec_frames(&mut stream_reader, stdout, stderr, false);

    let wake: u8 = 1;
    unsafe {
        let _ = libc::write(stop_pipe_w.as_raw_fd(), (&raw const wake).cast(), 1);
    }
    drop(stop_pipe_w);
    let _ = input_handle.join();

    if result.is_err() && detached_by_sigint.load(Ordering::Acquire) {
        return Ok(130);
    }

    result
}

/// Attaches to an active Session VM supervisor socket, executes `params`, and sends stdin only when `send_stdin` is true.
pub fn run_exec_over_socket_with_options(
    sock_path: &Path,
    params: ExecParams,
    send_stdin: bool,
) -> Result<i32, SupervisorError> {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_exec_with_io(
        sock_path,
        params,
        libc::STDIN_FILENO,
        &mut stdout,
        &mut stderr,
        true,
        send_stdin,
        None,
    )
}

/// Attaches to an active Session VM supervisor socket, executes `params`, and returns the guest exit code.
pub fn run_exec_over_socket(sock_path: &Path, params: ExecParams) -> Result<i32, SupervisorError> {
    let send_stdin = !params.detach;
    run_exec_over_socket_with_options(sock_path, params, send_stdin)
}

/// Queries active session information from a running supervisor socket.
pub fn query_session_status(sock_path: &Path) -> Result<SessionInfo, SupervisorError> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| io_err(format!("connect `{}`", sock_path.display()), e))?;
    stream
        .set_read_timeout(Some(STATUS_IO_TIMEOUT))
        .map_err(|e| io_err("set status read timeout", e))?;
    stream
        .set_write_timeout(Some(STATUS_IO_TIMEOUT))
        .map_err(|e| io_err("set status write timeout", e))?;

    write_json_frame(&mut stream, &HostControl::Status)
        .map_err(|e| io_err("send status request", e))?;

    match read_json_frame::<_, HostControl>(&mut stream)
        .map_err(|e| io_err("read status reply", e))?
    {
        Some(HostControl::StatusReply(info)) => Ok(info),
        Some(HostControl::Error { message }) => Err(SupervisorError::Protocol(message)),
        Some(other) => Err(SupervisorError::Protocol(format!(
            "unexpected status reply: {other:?}"
        ))),
        None => Err(SupervisorError::Protocol(
            "session closed before status reply".to_string(),
        )),
    }
}

/// Requests shutdown of a running Session VM over its supervisor socket.
pub fn stop_session(sock_path: &Path, force: bool) -> Result<(), SupervisorError> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| io_err(format!("connect `{}`", sock_path.display()), e))?;
    stream
        .set_read_timeout(Some(STOP_IO_TIMEOUT))
        .map_err(|e| io_err("set stop read timeout", e))?;
    stream
        .set_write_timeout(Some(STOP_IO_TIMEOUT))
        .map_err(|e| io_err("set stop write timeout", e))?;

    write_json_frame(&mut stream, &HostControl::Stop { force })
        .map_err(|e| io_err("send stop request", e))?;

    match read_json_frame::<_, HostControl>(&mut stream)
        .map_err(|e| io_err("read stop reply", e))?
    {
        Some(HostControl::Stopped) => Ok(()),
        Some(HostControl::Error { message }) => Err(SupervisorError::Protocol(message)),
        Some(other) => Err(SupervisorError::Protocol(format!(
            "unexpected stop reply: {other:?}"
        ))),
        None => Err(SupervisorError::Protocol(
            "session closed before stop reply".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicU64;
    use std::time::{SystemTime, UNIX_EPOCH};

    use microbox_core::{GuestProcInfo, SANDBOX_HOME};

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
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
    fn exec_roundtrip_over_mock_unix_socket_streams_stdout_stderr_and_exit_code() {
        let dir = TempDir::new("mock-exec");
        let sock_path = dir.path().join("test.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let req = read_json_frame::<_, HostControl>(&mut stream)
                .expect("read initial frame")
                .expect("expected HostControl::Exec");
            match req {
                HostControl::Exec(params) => {
                    assert_eq!(params.command, vec!["/bin/cat"]);
                    assert_eq!(params.workdir, PathBuf::from(SANDBOX_HOME));
                    assert!(!params.tty);
                }
                other => panic!("expected HostControl::Exec, got {other:?}"),
            }

            write_json_frame(&mut stream, &HostControl::Started { id: 1, pid: 42 })
                .expect("send Started");

            let mut received_stdin = Vec::new();
            loop {
                match read_frame(&mut stream).expect("read stdin/eof frame") {
                    Some((FrameKind::StdinData, data)) => received_stdin.extend_from_slice(&data),
                    Some((FrameKind::ControlJson, payload)) => {
                        let ctrl: HostControl =
                            serde_json::from_slice(&payload).expect("decode control frame");
                        if matches!(ctrl, HostControl::StdinEof) {
                            break;
                        }
                    }
                    other => panic!("unexpected frame from client: {other:?}"),
                }
            }
            assert_eq!(received_stdin, b"ping-from-stdin");

            write_frame(&mut stream, FrameKind::StdoutData, b"hello-stdout\n")
                .expect("send stdout");
            write_frame(&mut stream, FrameKind::StderrData, b"warn-stderr\n").expect("send stderr");
            write_json_frame(&mut stream, &HostControl::Exited { code: 7 }).expect("send Exited");
        });

        let (stdin_r, stdin_w) = create_nonblocking_pipe().expect("create stdin pipe");
        let input_bytes = b"ping-from-stdin";
        let written = unsafe {
            libc::write(
                stdin_w.as_raw_fd(),
                input_bytes.as_ptr().cast(),
                input_bytes.len(),
            )
        };
        assert_eq!(written as usize, input_bytes.len());
        drop(stdin_w);

        let params = ExecParams {
            command: vec!["/bin/cat".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            tty: false,
            cols: 80,
            rows: 24,
            detach: false,
        };

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let code = run_exec_with_io(
            &sock_path,
            params,
            stdin_r.as_raw_fd(),
            &mut stdout_buf,
            &mut stderr_buf,
            false,
            true,
            None,
        )
        .expect("run exec over mock socket");

        server.join().expect("server thread panicked");
        assert_eq!(code, 7);
        assert_eq!(stdout_buf, b"hello-stdout\n");
        assert_eq!(stderr_buf, b"warn-stderr\n");
    }

    #[test]
    fn detach_exec_returns_zero_on_started_and_handles_early_exit() {
        let dir = TempDir::new("mock-detach");
        let sock_path = dir.path().join("test.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");

        let (hold_tx, hold_rx) = std::sync::mpsc::channel::<()>();

        let server = thread::spawn(move || {
            // 1. Detached launch returns Ok(0) immediately on Started without waiting for Exited.
            let (mut s1, _) = listener.accept().expect("accept detach client");
            let req1 = read_json_frame::<_, HostControl>(&mut s1)
                .expect("read detach exec")
                .expect("expected HostControl::Exec");
            match req1 {
                HostControl::Exec(params) => assert!(params.detach),
                other => panic!("expected HostControl::Exec, got {other:?}"),
            }
            write_json_frame(&mut s1, &HostControl::Started { id: 1, pid: 101 })
                .expect("send Started");
            // Keep socket open until client returns Ok(0).
            let _ = hold_rx.recv();

            // 2. Early exit before Started (e.g. command not found) forwards stderr and returns code.
            let (mut s2, _) = listener.accept().expect("accept early-exit client");
            let req2 = read_json_frame::<_, HostControl>(&mut s2)
                .expect("read early-exit exec")
                .expect("expected HostControl::Exec");
            match req2 {
                HostControl::Exec(params) => assert!(params.detach),
                other => panic!("expected HostControl::Exec, got {other:?}"),
            }
            write_frame(
                &mut s2,
                FrameKind::StderrData,
                b"microbox-init: command not found: missing\n",
            )
            .expect("send stderr");
            write_json_frame(&mut s2, &HostControl::Exited { code: 127 }).expect("send Exited");
        });

        let params = ExecParams {
            command: vec!["/usr/bin/app".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            tty: false,
            cols: 80,
            rows: 24,
            detach: true,
        };

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let code1 = run_exec_with_io(
            &sock_path,
            params.clone(),
            -1,
            &mut stdout_buf,
            &mut stderr_buf,
            false,
            false,
            None,
        )
        .expect("detach run on Started");
        assert_eq!(code1, 0);
        assert!(stdout_buf.is_empty());
        assert!(stderr_buf.is_empty());
        let _ = hold_tx.send(());

        let code2 = run_exec_with_io(
            &sock_path,
            params,
            -1,
            &mut stdout_buf,
            &mut stderr_buf,
            false,
            false,
            None,
        )
        .expect("detach run on early exit");
        server.join().expect("server thread panicked");
        assert_eq!(code2, 127);
        assert_eq!(
            stderr_buf,
            b"microbox-init: command not found: missing\n"
        );
    }

    #[test]
    fn non_tty_no_stdin_sends_stdin_eof_immediately() {
        let dir = TempDir::new("mock-no-stdin");
        let sock_path = dir.path().join("test.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let req = read_json_frame::<_, HostControl>(&mut stream)
                .expect("read initial frame")
                .expect("expected HostControl::Exec");
            match req {
                HostControl::Exec(params) => {
                    assert!(!params.tty);
                    assert!(!params.detach);
                }
                other => panic!("expected HostControl::Exec, got {other:?}"),
            }

            let next = read_json_frame::<_, HostControl>(&mut stream)
                .expect("read frame after Exec")
                .expect("expected HostControl::StdinEof");
            assert_eq!(next, HostControl::StdinEof);

            write_json_frame(&mut stream, &HostControl::Started { id: 1, pid: 77 })
                .expect("send Started");
            write_json_frame(&mut stream, &HostControl::Exited { code: 0 }).expect("send Exited");
        });

        // Keep the write end of stdin open so the test verifies host stdin is not waited on.
        let (stdin_r, _stdin_w) = create_nonblocking_pipe().expect("create stdin pipe");
        let params = ExecParams {
            command: vec!["/usr/bin/app".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            tty: false,
            cols: 80,
            rows: 24,
            detach: false,
        };

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let code = run_exec_with_io(
            &sock_path,
            params,
            stdin_r.as_raw_fd(),
            &mut stdout_buf,
            &mut stderr_buf,
            false,
            false,
            None,
        )
        .expect("run exec with send_stdin = false");

        server.join().expect("server thread panicked");
        assert_eq!(code, 0);
    }

    #[test]
    fn status_and_stop_roundtrip_over_mock_unix_socket() {
        let dir = TempDir::new("mock-status-stop");
        let sock_path = dir.path().join("test.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");

        let expected_info = SessionInfo {
            profile: "devbox".to_string(),
            supervisor_pid: 1234,
            vmm_pid: 5678,
            active_procs: vec![GuestProcInfo {
                id: 1,
                pid: 99,
                command: vec!["/bin/sh".to_string()],
            }],
        };
        let server_info = expected_info.clone();

        let server = thread::spawn(move || {
            // 1. Handle Status
            let (mut s1, _) = listener.accept().expect("accept status client");
            let req1 = read_json_frame::<_, HostControl>(&mut s1)
                .expect("read status")
                .expect("status frame");
            assert_eq!(req1, HostControl::Status);
            write_json_frame(&mut s1, &HostControl::StatusReply(server_info))
                .expect("write StatusReply");

            // 2. Handle Stop { force: true }
            let (mut s2, _) = listener.accept().expect("accept stop client");
            let req2 = read_json_frame::<_, HostControl>(&mut s2)
                .expect("read stop")
                .expect("stop frame");
            assert_eq!(req2, HostControl::Stop { force: true });
            write_json_frame(&mut s2, &HostControl::Stopped).expect("write Stopped");
        });

        let info = query_session_status(&sock_path).expect("query status");
        assert_eq!(info, expected_info);

        stop_session(&sock_path, true).expect("stop session");
        server.join().expect("server thread panicked");
    }

    #[test]
    fn double_sigint_in_non_tty_mode_detaches_cleanly_with_130() {
        let dir = TempDir::new("mock-double-sigint");
        let sock_path = dir.path().join("test.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");

        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (first_sig_tx, first_sig_rx) = std::sync::mpsc::channel::<()>();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let req = read_json_frame::<_, HostControl>(&mut stream)
                .expect("read initial frame")
                .expect("expected HostControl::Exec");
            match req {
                HostControl::Exec(params) => {
                    assert!(!params.tty);
                    assert!(!params.detach);
                }
                other => panic!("expected HostControl::Exec, got {other:?}"),
            }
            let eof = read_json_frame::<_, HostControl>(&mut stream)
                .expect("read stdin eof")
                .expect("expected StdinEof");
            assert_eq!(eof, HostControl::StdinEof);

            write_json_frame(&mut stream, &HostControl::Started { id: 1, pid: 55 })
                .expect("send Started");
            started_tx.send(()).expect("notify started");

            let sig1 = read_json_frame::<_, HostControl>(&mut stream)
                .expect("read first signal")
                .expect("expected HostControl::Signal");
            assert_eq!(sig1, HostControl::Signal { sig: libc::SIGINT });
            first_sig_tx.send(()).expect("notify first signal");

            // Never send Exited; wait until the client shuts down the socket on the 2nd SIGINT.
            while let Ok(Some(_)) = read_frame(&mut stream) {}
        });

        let (sig_r, sig_w) = create_nonblocking_pipe().expect("create signal pipe");
        let signal_sender = thread::spawn(move || {
            started_rx.recv().expect("wait for Started");
            let byte = libc::SIGINT as u8;
            let n1 = unsafe { libc::write(sig_w.as_raw_fd(), (&raw const byte).cast(), 1) };
            assert_eq!(n1, 1);

            first_sig_rx.recv().expect("wait for first SIGINT");
            let n2 = unsafe { libc::write(sig_w.as_raw_fd(), (&raw const byte).cast(), 1) };
            assert_eq!(n2, 1);
        });

        let params = ExecParams {
            command: vec!["/usr/bin/gui-app".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            tty: false,
            cols: 80,
            rows: 24,
            detach: false,
        };

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let code = run_exec_with_io(
            &sock_path,
            params,
            -1,
            &mut stdout_buf,
            &mut stderr_buf,
            false,
            false,
            Some(sig_r),
        )
        .expect("double SIGINT detaches cleanly");

        signal_sender.join().expect("signal sender panicked");
        server.join().expect("server thread panicked");
        assert_eq!(code, 130);
    }
}
