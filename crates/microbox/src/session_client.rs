use std::collections::BTreeMap;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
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
pub fn build_exec_params(
    command: Vec<String>,
    workdir: PathBuf,
    mut env: BTreeMap<String, String>,
) -> ExecParams {
    let tty =
        unsafe { libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1 };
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
    }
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

fn run_exec_with_io(
    sock_path: &Path,
    params: ExecParams,
    stdin_fd: RawFd,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    install_signals: bool,
) -> Result<i32, SupervisorError> {
    let stream = UnixStream::connect(sock_path)
        .map_err(|e| io_err(format!("connect `{}`", sock_path.display()), e))?;
    let mut stream_reader = stream
        .try_clone()
        .map_err(|e| io_err("clone session socket", e))?;
    let mut stream_writer = stream;

    write_json_frame(&mut stream_writer, &HostControl::Exec(params.clone()))
        .map_err(|e| io_err("send exec request", e))?;

    let (sig_pipe_r, sig_pipe_w) = create_nonblocking_pipe()?;
    let (stop_pipe_r, stop_pipe_w) = create_nonblocking_pipe()?;

    let _raw_guard = if params.tty {
        Some(RawTermiosGuard::enter(stdin_fd)?)
    } else {
        None
    };
    let _sig_guard = if install_signals {
        Some(ClientSignalGuard::install(
            params.tty,
            sig_pipe_w.as_raw_fd(),
        )?)
    } else {
        None
    };

    let tty = params.tty;
    let input_handle = thread::spawn(move || {
        run_input_loop(stdin_fd, tty, sig_pipe_r, stop_pipe_r, stream_writer);
    });

    let result = loop {
        match read_frame(&mut stream_reader) {
            Ok(Some((FrameKind::StdoutData, payload))) => {
                if let Err(err) = stdout.write_all(&payload).and_then(|()| stdout.flush()) {
                    break Err(io_err("write stdout", err));
                }
            }
            Ok(Some((FrameKind::StderrData, payload))) => {
                if let Err(err) = stderr.write_all(&payload).and_then(|()| stderr.flush()) {
                    break Err(io_err("write stderr", err));
                }
            }
            Ok(Some((FrameKind::ControlJson, payload))) => {
                let msg: HostControl = match serde_json::from_slice(&payload) {
                    Ok(m) => m,
                    Err(err) => {
                        break Err(SupervisorError::Protocol(format!(
                            "decode host control frame: {err}"
                        )));
                    }
                };
                match msg {
                    HostControl::Started { .. } => {}
                    HostControl::Exited { code } => break Ok(code),
                    HostControl::Error { message } => {
                        break Err(SupervisorError::Protocol(message));
                    }
                    other => {
                        break Err(SupervisorError::Protocol(format!(
                            "unexpected control frame from supervisor: {other:?}"
                        )));
                    }
                }
            }
            Ok(Some((FrameKind::StdinData, _))) => {}
            Ok(None) => {
                break Err(SupervisorError::Protocol(
                    "session socket closed before exit status".to_string(),
                ));
            }
            Err(err) => {
                break Err(io_err("read session frame", err));
            }
        }
    };

    let wake: u8 = 1;
    unsafe {
        let _ = libc::write(stop_pipe_w.as_raw_fd(), (&raw const wake).cast(), 1);
    }
    drop(stop_pipe_w);
    let _ = input_handle.join();

    result
}

/// Attaches to an active Session VM supervisor socket, executes `params`, and returns the guest exit code.
pub fn run_exec_over_socket(sock_path: &Path, params: ExecParams) -> Result<i32, SupervisorError> {
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut stdout_lock = stdout.lock();
    let mut stderr_lock = stderr.lock();
    run_exec_with_io(
        sock_path,
        params,
        libc::STDIN_FILENO,
        &mut stdout_lock,
        &mut stderr_lock,
        true,
    )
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
        )
        .expect("run exec over mock socket");

        server.join().expect("server thread panicked");
        assert_eq!(code, 7);
        assert_eq!(stdout_buf, b"hello-stdout\n");
        assert_eq!(stderr_buf, b"warn-stderr\n");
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
}
