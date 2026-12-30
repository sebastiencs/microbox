mod virtgpu;
mod wire;

use std::collections::VecDeque;
use std::env;
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use virtgpu::{CrossDomainContext, CrossDomainEvent, HostBlob};
use wire::{ClipboardPolicy, ProxyState, recv_unix_with_fds, send_all_unix_with_fds};

const DEFAULT_SOCKET_PATH: &str = "/run/user/1000/wayland-0";
const MAX_CONCURRENT_CLIENTS: usize = 128;

struct ClientGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_client(active: &Arc<AtomicUsize>) -> Option<ClientGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_CLIENTS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(ClientGuard {
                    active: Arc::clone(active),
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

fn parse_clipboard_policy(val: &str) -> Result<ClipboardPolicy, String> {
    match val {
        "focused-paste" => Ok(ClipboardPolicy::FocusedPaste),
        "bidirectional" => Ok(ClipboardPolicy::Bidirectional),
        "disabled" => Ok(ClipboardPolicy::Disabled),
        _ => Err(format!(
            "invalid --clipboard policy '{val}': expected focused-paste, bidirectional, or disabled"
        )),
    }
}

fn parse_ready_fd(val: &str) -> Result<RawFd, String> {
    let fd: RawFd = val
        .parse()
        .map_err(|_| format!("invalid --ready-fd '{val}': expected integer >= 3"))?;
    if fd < 3 {
        return Err(format!("invalid --ready-fd '{fd}': must be >= 3"));
    }
    Ok(fd)
}

fn parse_args() -> Result<(PathBuf, ClipboardPolicy, Option<RawFd>), String> {
    parse_args_from(env::args_os())
}

fn parse_args_from<I, S>(args: I) -> Result<(PathBuf, ClipboardPolicy, Option<RawFd>), String>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    let mut args = args.into_iter().map(Into::into);
    let _program = args.next();
    let mut socket_path = None;
    let mut clipboard_policy = ClipboardPolicy::FocusedPaste;
    let mut ready_fd = None;

    while let Some(arg) = args.next() {
        let s = arg.to_string_lossy();
        if s == "--socket" {
            let val = args
                .next()
                .ok_or_else(|| "--socket requires a path argument".to_string())?;
            socket_path = Some(PathBuf::from(val));
        } else if let Some(rest) = s.strip_prefix("--socket=") {
            if rest.is_empty() {
                return Err("--socket= requires a non-empty path".to_string());
            }
            socket_path = Some(PathBuf::from(rest));
        } else if s == "--clipboard" {
            let val = args
                .next()
                .ok_or_else(|| "--clipboard requires a policy argument".to_string())?;
            clipboard_policy = parse_clipboard_policy(&val.to_string_lossy())?;
        } else if let Some(rest) = s.strip_prefix("--clipboard=") {
            if rest.is_empty() {
                return Err("--clipboard= requires a non-empty policy".to_string());
            }
            clipboard_policy = parse_clipboard_policy(rest)?;
        } else if s == "--ready-fd" {
            let val = args
                .next()
                .ok_or_else(|| "--ready-fd requires a file descriptor argument".to_string())?;
            ready_fd = Some(parse_ready_fd(&val.to_string_lossy())?);
        } else if let Some(rest) = s.strip_prefix("--ready-fd=") {
            if rest.is_empty() {
                return Err("--ready-fd= requires a non-empty file descriptor".to_string());
            }
            ready_fd = Some(parse_ready_fd(rest)?);
        } else {
            return Err(format!("unexpected argument: {s}"));
        }
    }

    Ok((
        socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)),
        clipboard_policy,
        ready_fd,
    ))
}

fn signal_ready_fd(fd: RawFd) {
    let mut file = unsafe { File::from_raw_fd(fd) };
    let _ = file.write_all(b"1\n");
    let _ = file.flush();
}

fn handle_client(
    stream: UnixStream,
    clipboard_policy: ClipboardPolicy,
    _guard: ClientGuard,
) -> io::Result<()> {
    let mut ctx = CrossDomainContext::open_wayland()?;
    let mut state: ProxyState<HostBlob> = ProxyState::new(clipboard_policy);
    let res = run_client_loop(&stream, &mut ctx, &mut state);
    state.close_all_write_pipes(&ctx);
    res
}

fn run_client_loop(
    stream: &UnixStream,
    ctx: &mut CrossDomainContext,
    state: &mut ProxyState<HostBlob>,
) -> io::Result<()> {
    let client_fd = stream.as_raw_fd();
    let drm_fd = ctx.drm_raw_fd();

    let mut client_buf = Vec::with_capacity(4096);
    let mut client_fds: VecDeque<OwnedFd> = VecDeque::new();
    let mut recv_buf = [0u8; 4096];

    loop {
        let write_pipe_fds = state.write_pipe_raw_fds();
        let read_pipe_fds = state.writable_read_pipe_raw_fds();

        let mut pfds = Vec::with_capacity(2 + write_pipe_fds.len() + read_pipe_fds.len());
        pfds.push(libc::pollfd {
            fd: client_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        pfds.push(libc::pollfd {
            fd: drm_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        for &fd in &write_pipe_fds {
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        for &(_, fd) in &read_pipe_fds {
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            });
        }

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }

        let client_revents = pfds[0].revents;
        if (client_revents & libc::POLLIN) != 0 {
            let n = recv_unix_with_fds(client_fd, &mut recv_buf, &mut client_fds)?;
            if n == 0 {
                break;
            }
            client_buf.extend_from_slice(&recv_buf[..n]);
            state.handle_client_data(ctx, &mut client_buf, &mut client_fds)?;
        } else if (client_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }

        let drm_revents = pfds[1].revents;
        if (drm_revents & libc::POLLIN) != 0 {
            match ctx.receive_event()? {
                None => break,
                Some(CrossDomainEvent::Receive(recv)) => {
                    let chunks = state.handle_host_event(ctx, recv)?;
                    for chunk in chunks {
                        let fds: [RawFd; 1];
                        let fd_slice: &[RawFd] = match chunk.fd {
                            Some(ref fd) => {
                                fds = [fd.as_raw_fd()];
                                &fds
                            }
                            None => &[],
                        };
                        send_all_unix_with_fds(client_fd, &chunk.bytes, fd_slice)?;
                    }
                }
                Some(CrossDomainEvent::ReadPipe {
                    identifier,
                    hang_up,
                    data,
                }) => {
                    state.handle_read_pipe_event(identifier, &data, hang_up);
                }
            }
        } else if (drm_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }

        let wp_offset = 2;
        for (i, &fd) in write_pipe_fds.iter().enumerate() {
            let revents = pfds[wp_offset + i].revents;
            if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                state.handle_write_pipe_ready(ctx, fd);
            }
        }

        let rp_offset = wp_offset + write_pipe_fds.len();
        for (i, &(identifier, _)) in read_pipe_fds.iter().enumerate() {
            let revents = pfds[rp_offset + i].revents;
            if (revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                state.handle_read_pipe_writable(identifier);
            }
        }
    }

    Ok(())
}

fn run() -> io::Result<()> {
    let (socket_path, clipboard_policy, ready_fd) = match parse_args() {
        Ok(parsed) => parsed,
        Err(msg) => {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
        }
    };

    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    match fs::remove_file(&socket_path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, Permissions::from_mode(0o600))?;

    if let Some(fd) = ready_fd {
        signal_ready_fd(fd);
    }

    let active_clients = Arc::new(AtomicUsize::new(0));
    let mut client_seq = 0u64;

    loop {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let Some(guard) = try_acquire_client(&active_clients) else {
                    eprintln!(
                        "microbox-wl-proxy: max concurrent clients ({MAX_CONCURRENT_CLIENTS}) reached; dropping connection"
                    );
                    drop(stream);
                    continue;
                };
                client_seq = client_seq.wrapping_add(1);
                let builder = thread::Builder::new().name(format!("wl-client-{client_seq}"));
                if let Err(err) = builder.spawn(move || {
                    if let Err(client_err) = handle_client(stream, clipboard_policy, guard)
                        && client_err.kind() != io::ErrorKind::BrokenPipe
                        && client_err.kind() != io::ErrorKind::ConnectionReset
                    {
                        eprintln!("microbox-wl-proxy: client {client_seq} error: {client_err}");
                    }
                }) {
                    eprintln!("microbox-wl-proxy: failed to spawn client thread: {err}");
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("microbox-wl-proxy: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::fd::IntoRawFd;

    #[test]
    fn parse_args_parses_and_validates_ready_fd() {
        let (_, _, fd) = parse_args_from(["microbox-wl-proxy"]).expect("default args");
        assert_eq!(fd, None);

        let (_, _, fd) =
            parse_args_from(["microbox-wl-proxy", "--ready-fd", "3"]).expect("--ready-fd 3");
        assert_eq!(fd, Some(3));

        let (_, _, fd) =
            parse_args_from(["microbox-wl-proxy", "--ready-fd=7"]).expect("--ready-fd=7");
        assert_eq!(fd, Some(7));

        for bad in ["0", "1", "2", "-1", "abc", ""] {
            assert!(parse_args_from(["microbox-wl-proxy", "--ready-fd", bad]).is_err());
        }
        assert!(parse_args_from(["microbox-wl-proxy", "--ready-fd"]).is_err());
        assert!(parse_args_from(["microbox-wl-proxy", "--ready-fd="]).is_err());
        assert!(parse_args_from(["microbox-wl-proxy", "--ready-fd=2"]).is_err());
    }

    #[test]
    fn signal_ready_fd_writes_and_closes() {
        let (mut reader, writer) = std::io::pipe().expect("create pipe");
        let write_fd = writer.into_raw_fd();
        signal_ready_fd(write_fd);

        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).expect("read until EOF");
        assert_eq!(buf, b"1\n");
    }
}
