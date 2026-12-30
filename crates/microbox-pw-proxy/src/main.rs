mod pw_wire;
mod virtgpu;

use std::collections::HashMap;
use std::env;
use std::fs::{self, File, Permissions};
use std::io::{self, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use pw_wire::{EventDir, PwWireTracker};
use virtgpu::{
    CROSS_DOMAIN_ID_TYPE_EVENT, CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB,
    CROSS_DOMAIN_MAX_SEND_RECV_SIZE, CrossDomainEvent, PwVirtgpuChannel,
};

const DEFAULT_CONTROL_SOCK: &str = "/run/user/1000/microbox-pw-control.sock";
const DEFAULT_DRI_PATH: &str = "/dev/dri/renderD128";
const MAX_PW_SESSIONS: usize = 8;
const PW_HANDSHAKE_MAGIC: &[u8; 4] = b"MBPW";
const PW_TOKEN_LEN: usize = 16;
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(2);

struct SessionSlotGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for SessionSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_session(active: &Arc<AtomicUsize>) -> Option<SessionSlotGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= MAX_PW_SESSIONS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(SessionSlotGuard {
                    active: Arc::clone(active),
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

struct BoHandleGuard<'a> {
    channel: &'a PwVirtgpuChannel,
    handles: Vec<u32>,
}

impl<'a> BoHandleGuard<'a> {
    fn new(channel: &'a PwVirtgpuChannel) -> Self {
        Self {
            channel,
            handles: Vec::new(),
        }
    }

    fn push(&mut self, bo_handle: u32) {
        self.handles.push(bo_handle);
    }
}

impl Drop for BoHandleGuard<'_> {
    fn drop(&mut self) {
        for &bo_handle in &self.handles {
            self.channel.close_gem_handle(bo_handle);
        }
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

fn parse_args() -> Result<(PathBuf, PathBuf, Option<RawFd>), String> {
    parse_args_from(env::args_os())
}

fn parse_args_from<I, S>(args: I) -> Result<(PathBuf, PathBuf, Option<RawFd>), String>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString>,
{
    let mut args = args.into_iter().map(Into::into);
    let _program = args.next();
    let mut control_sock = None;
    let mut dri_path = None;
    let mut ready_fd = None;

    while let Some(arg) = args.next() {
        let s = arg.to_string_lossy();
        if s == "--control-sock" {
            let val = args
                .next()
                .ok_or_else(|| "--control-sock requires a path argument".to_string())?;
            control_sock = Some(PathBuf::from(val));
        } else if let Some(rest) = s.strip_prefix("--control-sock=") {
            if rest.is_empty() {
                return Err("--control-sock= requires a non-empty path".to_string());
            }
            control_sock = Some(PathBuf::from(rest));
        } else if s == "--dri" {
            let val = args
                .next()
                .ok_or_else(|| "--dri requires a path argument".to_string())?;
            dri_path = Some(PathBuf::from(val));
        } else if let Some(rest) = s.strip_prefix("--dri=") {
            if rest.is_empty() {
                return Err("--dri= requires a non-empty path".to_string());
            }
            dri_path = Some(PathBuf::from(rest));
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
        control_sock.unwrap_or_else(|| PathBuf::from(DEFAULT_CONTROL_SOCK)),
        dri_path.unwrap_or_else(|| PathBuf::from(DEFAULT_DRI_PATH)),
        ready_fd,
    ))
}

fn signal_ready_fd(fd: RawFd) {
    let mut file = unsafe { File::from_raw_fd(fd) };
    let _ = file.write_all(b"1\n");
    let _ = file.flush();
}

fn recv_unix_with_fds(fd: RawFd, buf: &mut [u8], flags: libc::c_int) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u64; 64];

    loop {
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = size_of::<[u64; 64]>() as _;

        let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC | flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }

        let mut received_fds = Vec::new();
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            let hdr = unsafe { ptr::read_unaligned(cmsg) };
            if hdr.cmsg_level == libc::SOL_SOCKET && hdr.cmsg_type == libc::SCM_RIGHTS {
                let cmsg_hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
                let data_len = (hdr.cmsg_len as usize).saturating_sub(cmsg_hdr_len);
                let count = data_len / size_of::<RawFd>();
                let data_ptr = unsafe { libc::CMSG_DATA(cmsg) };
                for i in 0..count {
                    let raw = unsafe {
                        ptr::read_unaligned(data_ptr.add(i * size_of::<RawFd>()).cast::<RawFd>())
                    };
                    if raw >= 0 {
                        received_fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
                    }
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        }

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            drop(received_fds);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control message truncated (MSG_CTRUNC)",
            ));
        }

        return Ok((rc as usize, received_fds));
    }
}

fn send_unix_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    if data.is_empty() && fds.is_empty() {
        return Ok(0);
    }

    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: data.len(),
    };
    let mut cmsg_buf = [0u64; 64];

    let fd_bytes = fds
        .len()
        .checked_mul(size_of::<RawFd>())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "too many FDs"))?;
    let cmsg_space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
    if !fds.is_empty() && cmsg_space > size_of::<[u64; 64]>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS payload exceeds control buffer",
        ));
    }

    loop {
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;

        if !fds.is_empty() {
            cmsg_buf.fill(0);
            msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
            msg.msg_controllen = cmsg_space as _;
            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            if cmsg.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing cmsg header",
                ));
            }
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as _;
                let data_ptr = libc::CMSG_DATA(cmsg);
                for (i, &raw_fd) in fds.iter().enumerate() {
                    ptr::write_unaligned(
                        data_ptr.add(i * size_of::<RawFd>()).cast::<RawFd>(),
                        raw_fd,
                    );
                }
            }
        }

        let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

fn send_all_unix_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
    if data.is_empty() {
        if !fds.is_empty() {
            send_unix_with_fds(fd, &[], fds)?;
        }
        return Ok(());
    }

    let mut offset = 0usize;
    let mut pending_fds = fds;
    while offset < data.len() {
        let written = send_unix_with_fds(fd, &data[offset..], pending_fds)?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "sendmsg wrote 0 bytes to unix socket",
            ));
        }
        offset += written;
        pending_fds = &[];
    }
    Ok(())
}

fn create_eventfd_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let proxy_fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let dup_raw = unsafe { libc::fcntl(proxy_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let guest_fd = unsafe { OwnedFd::from_raw_fd(dup_raw) };
    Ok((proxy_fd, guest_fd))
}

fn write_eventfd_bytes(fd: RawFd, data: &[u8]) {
    let mut off = 0usize;
    while off < data.len() {
        let rc = unsafe {
            libc::write(
                fd,
                data[off..].as_ptr().cast::<libc::c_void>(),
                data.len() - off,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => return,
                _ => return,
            }
        }
        if rc == 0 {
            return;
        }
        off += rc as usize;
    }
}

fn read_eventfd_u64(fd: RawFd) -> io::Result<Option<u64>> {
    let mut buf = [0u8; 8];
    loop {
        let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => return Ok(None),
                _ => return Err(err),
            }
        }
        if rc as usize != buf.len() {
            return Ok(None);
        }
        return Ok(Some(u64::from_ne_bytes(buf)));
    }
}

fn recv_control_request(stream: &UnixStream) -> io::Result<([u8; PW_TOKEN_LEN], OwnedFd)> {
    stream.set_read_timeout(Some(CONTROL_READ_TIMEOUT))?;
    let mut token = [0u8; PW_TOKEN_LEN];
    let mut off = 0usize;
    let mut collected_fds: Vec<OwnedFd> = Vec::new();
    let mut tmp = [0u8; 32];

    while off < PW_TOKEN_LEN {
        let (n, fds) = recv_unix_with_fds(stream.as_raw_fd(), &mut tmp, 0)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "control socket closed before receiving 16-byte token",
            ));
        }
        if off + n > PW_TOKEN_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control request exceeded 16-byte token",
            ));
        }
        token[off..off + n].copy_from_slice(&tmp[..n]);
        off += n;
        collected_fds.extend(fds);
    }

    if collected_fds.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "expected exactly 1 SCM_RIGHTS fd on control socket, got {}",
                collected_fds.len()
            ),
        ));
    }
    let guest_sock_fd = collected_fds.pop().unwrap();
    Ok((token, guest_sock_fd))
}

fn handle_session(
    control_stream: UnixStream,
    dri_path: &Path,
    _guard: SessionSlotGuard,
) -> io::Result<()> {
    let (token, guest_sock_fd) = recv_control_request(&control_stream)?;
    drop(control_stream);

    let mut channel = PwVirtgpuChannel::open(dri_path)?;
    let mut handshake = [0u8; PW_HANDSHAKE_MAGIC.len() + PW_TOKEN_LEN];
    handshake[..PW_HANDSHAKE_MAGIC.len()].copy_from_slice(PW_HANDSHAKE_MAGIC);
    handshake[PW_HANDSHAKE_MAGIC.len()..].copy_from_slice(&token);
    channel.send(&handshake, &[], &[])?;

    let mut g2h_events: HashMap<u32, OwnedFd> = HashMap::new();
    let res = run_session_loop(&guest_sock_fd, &mut channel, &mut g2h_events);
    for &id in g2h_events.keys() {
        let _ = channel.write_event(id, 0, true);
    }
    res
}

fn run_session_loop(
    guest_sock_fd: &OwnedFd,
    channel: &mut PwVirtgpuChannel,
    g2h_events: &mut HashMap<u32, OwnedFd>,
) -> io::Result<()> {
    let guest_fd = guest_sock_fd.as_raw_fd();
    let drm_fd = channel.drm_raw_fd();

    let mut h2g_events: HashMap<u32, OwnedFd> = HashMap::new();
    let mut tracker = PwWireTracker::new();
    let mut recv_buf = [0u8; 16384];

    loop {
        let g2h_list: Vec<(u32, RawFd)> = g2h_events
            .iter()
            .map(|(&id, fd)| (id, fd.as_raw_fd()))
            .collect();

        let mut pfds = Vec::with_capacity(2 + g2h_list.len());
        pfds.push(libc::pollfd {
            fd: drm_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        pfds.push(libc::pollfd {
            fd: guest_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        for &(_, fd) in &g2h_list {
            pfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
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

        let drm_revents = pfds[0].revents;
        if (drm_revents & libc::POLLIN) != 0 {
            match channel.poll_channel_event()? {
                None => break,
                Some(CrossDomainEvent::Receive { data, identifiers }) => {
                    let dirs = tracker.classify_s2c_events(&data, identifiers.len());
                    let mut out_fds: Vec<OwnedFd> = Vec::with_capacity(identifiers.len());

                    for (idx, &(id, id_type, size)) in identifiers.iter().enumerate() {
                        match id_type {
                            CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB => {
                                let prime_fd =
                                    channel.import_host_blob_to_prime_fd(id as u64, size as u64)?;
                                out_fds.push(prime_fd);
                            }
                            CROSS_DOMAIN_ID_TYPE_EVENT => {
                                let (proxy_ev, guest_ev) = create_eventfd_pair()?;
                                out_fds.push(guest_ev);
                                match dirs[idx] {
                                    EventDir::HostToGuest => {
                                        channel.read_create_event(id)?;
                                        h2g_events.insert(id, proxy_ev);
                                    }
                                    EventDir::GuestToHost => {
                                        g2h_events.insert(id, proxy_ev);
                                    }
                                }
                            }
                            other => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("unsupported cross-domain identifier type: {other}"),
                                ));
                            }
                        }
                    }

                    let raw_out_fds: Vec<RawFd> = out_fds.iter().map(|fd| fd.as_raw_fd()).collect();
                    send_all_unix_with_fds(guest_fd, &data, &raw_out_fds)?;
                    drop(out_fds);
                }
                Some(CrossDomainEvent::Read { id, data, hang_up }) => {
                    if let Some(ev_fd) = h2g_events.get(&id)
                        && data.len() == 8
                    {
                        write_eventfd_bytes(ev_fd.as_raw_fd(), &data);
                    }
                    if hang_up {
                        h2g_events.remove(&id);
                    }
                }
            }
        } else if (drm_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }

        let guest_revents = pfds[1].revents;
        if (guest_revents & libc::POLLIN) != 0 {
            match recv_unix_with_fds(guest_fd, &mut recv_buf, libc::MSG_DONTWAIT) {
                Ok((0, _)) => break,
                Ok((n, fds)) => {
                    let data = &recv_buf[..n];
                    tracker.observe_c2s(data);

                    let mut identifiers = Vec::new();
                    let mut bo_guard = BoHandleGuard::new(channel);
                    for fd in fds {
                        if let Some((res_handle, bo_handle)) =
                            channel.try_import_guest_dmabuf(fd.as_raw_fd())
                        {
                            identifiers.push((res_handle, CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB, 0));
                            bo_guard.push(bo_handle);
                        } else {
                            eprintln!(
                                "microbox-pw-proxy: dropping unsupported guest-to-host fd {}",
                                fd.as_raw_fd()
                            );
                        }
                        drop(fd);
                    }

                    let mut chunks = data.chunks(CROSS_DOMAIN_MAX_SEND_RECV_SIZE);
                    if let Some(first) = chunks.next() {
                        channel.send(first, &identifiers, &bo_guard.handles)?;
                        for rest in chunks {
                            channel.send(rest, &[], &[])?;
                        }
                    }
                }
                Err(err)
                    if err.raw_os_error() == Some(libc::EAGAIN)
                        || err.raw_os_error() == Some(libc::EWOULDBLOCK) => {}
                Err(err) => return Err(err),
            }
        } else if (guest_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }

        for (i, &(id, fd)) in g2h_list.iter().enumerate() {
            let revents = pfds[2 + i].revents;
            if (revents & libc::POLLIN) != 0 {
                if let Some(val) = read_eventfd_u64(fd)? {
                    channel.write_event(id, val, false)?;
                }
            } else if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                g2h_events.remove(&id);
                let _ = channel.write_event(id, 0, true);
            }
        }
    }

    Ok(())
}

fn run() -> io::Result<()> {
    let (control_sock, dri_path, ready_fd) = match parse_args() {
        Ok(parsed) => parsed,
        Err(msg) => {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, msg));
        }
    };

    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    match fs::remove_file(&control_sock) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(&control_sock)?;
    fs::set_permissions(&control_sock, Permissions::from_mode(0o600))?;

    if let Some(fd) = ready_fd {
        signal_ready_fd(fd);
    }

    let active_sessions = Arc::new(AtomicUsize::new(0));
    let mut session_seq = 0u64;

    loop {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let Some(guard) = try_acquire_session(&active_sessions) else {
                    eprintln!(
                        "microbox-pw-proxy: max concurrent sessions ({MAX_PW_SESSIONS}) reached; dropping connection"
                    );
                    drop(stream);
                    continue;
                };
                session_seq = session_seq.wrapping_add(1);
                let dri = dri_path.clone();
                let builder = thread::Builder::new().name(format!("pw-session-{session_seq}"));
                if let Err(err) = builder.spawn(move || {
                    if let Err(session_err) = handle_session(stream, &dri, guard)
                        && session_err.kind() != io::ErrorKind::BrokenPipe
                        && session_err.kind() != io::ErrorKind::ConnectionReset
                    {
                        eprintln!(
                            "microbox-pw-proxy: session {session_seq} error: {session_err}"
                        );
                    }
                }) {
                    eprintln!("microbox-pw-proxy: failed to spawn session thread: {err}");
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("microbox-pw-proxy: {err}");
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
    fn parse_args_parses_defaults_and_flags() {
        let (sock, dri, fd) = parse_args_from(["microbox-pw-proxy"]).expect("default args");
        assert_eq!(sock, PathBuf::from(DEFAULT_CONTROL_SOCK));
        assert_eq!(dri, PathBuf::from(DEFAULT_DRI_PATH));
        assert_eq!(fd, None);

        let (sock, dri, fd) = parse_args_from([
            "microbox-pw-proxy",
            "--control-sock",
            "/tmp/pw.sock",
            "--dri=/dev/dri/card0",
            "--ready-fd",
            "5",
        ])
        .expect("custom args");
        assert_eq!(sock, PathBuf::from("/tmp/pw.sock"));
        assert_eq!(dri, PathBuf::from("/dev/dri/card0"));
        assert_eq!(fd, Some(5));

        for bad in ["0", "1", "2", "-1", "abc", ""] {
            assert!(parse_args_from(["microbox-pw-proxy", "--ready-fd", bad]).is_err());
        }
        assert!(parse_args_from(["microbox-pw-proxy", "--control-sock="]).is_err());
        assert!(parse_args_from(["microbox-pw-proxy", "--dri="]).is_err());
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

    #[test]
    fn recv_control_request_reads_token_and_fd() {
        let (tx, rx) = UnixStream::pair().expect("unix pair");
        let (guest_end, _peer_end) = UnixStream::pair().expect("guest socketpair");
        let token = [0x5au8; PW_TOKEN_LEN];
        let fds = [guest_end.as_raw_fd()];
        send_all_unix_with_fds(tx.as_raw_fd(), &token, &fds).expect("send control request");

        let (got_token, got_fd) = recv_control_request(&rx).expect("recv control request");
        assert_eq!(got_token, token);
        assert!(got_fd.as_raw_fd() >= 0);
    }
}
