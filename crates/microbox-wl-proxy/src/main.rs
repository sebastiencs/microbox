mod virtgpu;
mod wire;

use std::collections::VecDeque;
use std::env;
use std::fs::{self, Permissions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use virtgpu::{CrossDomainContext, HostBlob};
use wire::{ProxyState, recv_unix_with_fds, send_all_unix_with_fds};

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

fn parse_socket_arg() -> Result<PathBuf, String> {
    let mut args = env::args_os();
    let _program = args.next();
    let mut socket_path = None;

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
        } else {
            return Err(format!("unexpected argument: {s}"));
        }
    }

    Ok(socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH)))
}

fn handle_client(stream: UnixStream, _guard: ClientGuard) -> io::Result<()> {
    let mut ctx = CrossDomainContext::open_wayland()?;
    let client_fd = stream.as_raw_fd();
    let drm_fd = ctx.drm_raw_fd();

    let mut state: ProxyState<HostBlob> = ProxyState::new();
    let mut client_buf = Vec::with_capacity(4096);
    let mut client_fds: VecDeque<OwnedFd> = VecDeque::new();
    let mut recv_buf = [0u8; 4096];

    let mut poll_fds = [
        libc::pollfd {
            fd: client_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: drm_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        poll_fds[0].revents = 0;
        poll_fds[1].revents = 0;

        let rc = unsafe { libc::poll(poll_fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }

        let client_revents = poll_fds[0].revents;
        if (client_revents & libc::POLLIN) != 0 {
            let n = recv_unix_with_fds(client_fd, &mut recv_buf, &mut client_fds)?;
            if n == 0 {
                break;
            }
            client_buf.extend_from_slice(&recv_buf[..n]);
            state.handle_client_data(&ctx, &mut client_buf, &mut client_fds)?;
        } else if (client_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }

        let drm_revents = poll_fds[1].revents;
        if (drm_revents & libc::POLLIN) != 0 {
            match ctx.receive_event()? {
                None => break,
                Some(ev) => {
                    let chunks = state.handle_host_event(&ctx, ev)?;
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
            }
        } else if (drm_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
    }

    Ok(())
}

fn run() -> io::Result<()> {
    let socket_path = match parse_socket_arg() {
        Ok(path) => path,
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
                    if let Err(client_err) = handle_client(stream, guard)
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
