use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::ring_accept::bind_unix_listener_0600;
use crate::supervisor::{SupervisorError, io_err};

pub const PW_HANDSHAKE_MAGIC: &[u8; 4] = b"MBPW";
pub const PW_TOKEN_LEN: usize = 16;
pub const PW_HANDSHAKE_LEN: usize = 20;
pub const MAX_PENDING_PW_TOKENS: usize = 16;
pub const MAX_PENDING_PW_CONNS: usize = 16;
pub const MAX_ACTIVE_PW_SPLICES: usize = 8;
pub const PW_TOKEN_TTL: Duration = Duration::from_secs(30);
pub const PW_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

const MAX_CMSG_FDS: usize = 64;
const PW_POLL_TIMEOUT_MS: libc::c_int = 100;
const PW_REAP_INTERVAL: Duration = Duration::from_secs(5);
const PW_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const PW_SPLICE_BUF_LEN: usize = 65536;

struct PendingToken {
    fd: OwnedFd,
    expires_at: Instant,
}

struct TokenStore {
    tokens: HashMap<[u8; PW_TOKEN_LEN], PendingToken>,
}

impl TokenStore {
    fn new() -> Self {
        Self {
            tokens: HashMap::new(),
        }
    }

    fn reap_expired(&mut self, now: Instant) {
        self.tokens.retain(|_, entry| entry.expires_at > now);
    }

    fn insert(
        &mut self,
        fd: OwnedFd,
        ttl: Duration,
    ) -> Result<[u8; PW_TOKEN_LEN], SupervisorError> {
        let now = Instant::now();
        self.reap_expired(now);
        if self.tokens.len() >= MAX_PENDING_PW_TOKENS {
            return Err(SupervisorError::Protocol(
                "too many pending PipeWire tokens".to_string(),
            ));
        }

        let mut urandom =
            File::open("/dev/urandom").map_err(|e| io_err("open /dev/urandom", e))?;
        let mut token = [0u8; PW_TOKEN_LEN];
        loop {
            urandom
                .read_exact(&mut token)
                .map_err(|e| io_err("read /dev/urandom", e))?;
            if !self.tokens.contains_key(&token) {
                break;
            }
        }

        self.tokens.insert(
            token,
            PendingToken {
                fd,
                expires_at: now + ttl,
            },
        );
        Ok(token)
    }

    fn take(&mut self, token: &[u8; PW_TOKEN_LEN]) -> Option<OwnedFd> {
        self.reap_expired(Instant::now());
        self.tokens.remove(token).map(|entry| entry.fd)
    }

    fn clear(&mut self) {
        self.tokens.clear();
    }
}

#[derive(Clone)]
pub struct PwBridgeHandle {
    store: Arc<Mutex<TokenStore>>,
}

impl std::fmt::Debug for PwBridgeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PwBridgeHandle").finish_non_exhaustive()
    }
}

impl PwBridgeHandle {
    fn issue_token_inner(
        &self,
        remote_fd: OwnedFd,
        ttl: Duration,
    ) -> Result<[u8; PW_TOKEN_LEN], SupervisorError> {
        let mut store = self
            .store
            .lock()
            .expect("pw_bridge token store lock poisoned");
        store.insert(remote_fd, ttl)
    }

    /// Registers a host-portal-scoped PipeWire remote FD under a fresh one-time 16-byte token.
    /// Actively reaps expired tokens first; returns Err if MAX_PENDING_PW_TOKENS is reached.
    pub fn issue_token(&self, remote_fd: OwnedFd) -> Result<[u8; PW_TOKEN_LEN], SupervisorError> {
        self.issue_token_inner(remote_fd, PW_TOKEN_TTL)
    }

    #[cfg(test)]
    pub fn issue_token_with_ttl(
        &self,
        remote_fd: OwnedFd,
        ttl: Duration,
    ) -> Result<[u8; PW_TOKEN_LEN], SupervisorError> {
        self.issue_token_inner(remote_fd, ttl)
    }
}

struct SocketPathGuard(Option<PathBuf>);

impl SocketPathGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for SocketPathGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

struct SlotGuard(Arc<AtomicUsize>);

impl SlotGuard {
    fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(Arc::clone(counter))),
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

type PendingConnGuard = SlotGuard;
type SpliceSlotGuard = SlotGuard;

pub struct PwBridgeGuard {
    pw_sock: PathBuf,
    stop: Arc<AtomicBool>,
    store: Arc<Mutex<TokenStore>>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl PwBridgeGuard {
    /// Binds `pw_sock` (mode 0o600), spawns the accept/reaper loop, and returns `(guard, handle)`.
    pub fn start(pw_sock: &Path) -> Result<(Self, PwBridgeHandle), SupervisorError> {
        let listener = bind_unix_listener_0600(pw_sock)?;
        let mut sock_guard = SocketPathGuard::new(pw_sock.to_path_buf());
        listener
            .set_nonblocking(true)
            .map_err(|e| io_err("set PipeWire bridge listener nonblocking", e))?;

        let stop = Arc::new(AtomicBool::new(false));
        let store = Arc::new(Mutex::new(TokenStore::new()));
        let pending_conns = Arc::new(AtomicUsize::new(0));
        let active_splices = Arc::new(AtomicUsize::new(0));

        let accept_stop = Arc::clone(&stop);
        let accept_store = Arc::clone(&store);
        let accept_pending = Arc::clone(&pending_conns);
        let accept_splices = Arc::clone(&active_splices);

        let accept_thread = thread::Builder::new()
            .name("microbox-pw-accept".to_string())
            .spawn(move || {
                let listener_fd = listener.as_raw_fd();
                let mut last_reap = Instant::now();

                while !accept_stop.load(Ordering::Acquire) {
                    if last_reap.elapsed() >= PW_REAP_INTERVAL {
                        if let Ok(mut guard) = accept_store.lock() {
                            guard.reap_expired(Instant::now());
                        }
                        last_reap = Instant::now();
                    }

                    let mut pfd = libc::pollfd {
                        fd: listener_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&mut pfd, 1, PW_POLL_TIMEOUT_MS) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                    if rc == 0 {
                        continue;
                    }
                    if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                        && (pfd.revents & libc::POLLIN) == 0
                    {
                        break;
                    }

                    loop {
                        if accept_stop.load(Ordering::Acquire) {
                            break;
                        }
                        match listener.accept() {
                            Ok((client_stream, _)) => {
                                let Some(pending_guard) = PendingConnGuard::try_acquire(
                                    &accept_pending,
                                    MAX_PENDING_PW_CONNS,
                                ) else {
                                    drop(client_stream);
                                    continue;
                                };
                                let conn_store = Arc::clone(&accept_store);
                                let conn_stop = Arc::clone(&accept_stop);
                                let conn_splices = Arc::clone(&accept_splices);
                                let _ = thread::Builder::new()
                                    .name("microbox-pw-conn".to_string())
                                    .spawn(move || {
                                        handle_incoming_pw_conn(
                                            client_stream,
                                            conn_store,
                                            conn_stop,
                                            pending_guard,
                                            conn_splices,
                                        );
                                    });
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => return,
                        }
                    }
                }
            })
            .map_err(|e| io_err("spawn PipeWire bridge accept thread", e))?;

        sock_guard.disarm();
        let handle = PwBridgeHandle {
            store: Arc::clone(&store),
        };
        let guard = Self {
            pw_sock: pw_sock.to_path_buf(),
            stop,
            store,
            accept_thread: Some(accept_thread),
        };
        Ok((guard, handle))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn socket_path(&self) -> &Path {
        &self.pw_sock
    }
}

impl Drop for PwBridgeGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        if let Ok(mut store) = self.store.lock() {
            store.clear();
        }
        let _ = fs::remove_file(&self.pw_sock);
    }
}

fn recv_with_fds(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut cmsg_buf = [0u64; 64];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let n = loop {
        cmsg_buf.fill(0);
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;

        let rc =
            unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        // Wrap all received SCM_RIGHTS FDs into OwnedFd BEFORE checking MSG_CTRUNC so
        // dropping `fds` on error closes every installed FD with zero leak.
        let mut fds = Vec::new();
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            unsafe {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let cmsg_len = (*cmsg).cmsg_len as usize;
                    if cmsg_len >= hdr_len {
                        let data_len = cmsg_len - hdr_len;
                        let num_fds = data_len / std::mem::size_of::<RawFd>();
                        let data_ptr = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                        for i in 0..num_fds {
                            let raw_fd = std::ptr::read_unaligned(data_ptr.add(i));
                            fds.push(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }

        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            drop(fds);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ancillary control data truncated",
            ));
        }

        break (rc as usize, fds);
    };
    Ok(n)
}

fn send_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    if fds.len() > MAX_CMSG_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many ancillary FDs",
        ));
    }

    let mut cmsg_buf = [0u64; 64];
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;

    if !fds.is_empty() {
        let fd_bytes = std::mem::size_of_val(fds);
        let cmsg_space = unsafe { libc::CMSG_SPACE(fd_bytes as _) } as usize;
        if cmsg_space > std::mem::size_of_val(&cmsg_buf) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ancillary control buffer too small",
            ));
        }
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cmsg_space as _;
        let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        if cmsg.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
        }
        unsafe {
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as _) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fd_bytes,
            );
        }
    }

    loop {
        let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(rc as usize);
    }
}

fn send_all_with_fds(
    fd: RawFd,
    data: &[u8],
    fds: &[RawFd],
    stop: &Arc<AtomicBool>,
) -> io::Result<()> {
    if fds.len() > MAX_CMSG_FDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many ancillary FDs",
        ));
    }

    let mut sent = 0usize;
    let mut stall_deadline = Instant::now() + PW_SEND_TIMEOUT;

    while sent < data.len() {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "PipeWire bridge stopped during send",
            ));
        }

        // Attach SCM_RIGHTS FDs only when `sent == 0` so partial writes never duplicate FDs.
        let attached = if sent == 0 { fds } else { &[] };
        match send_with_fds(fd, &data[sent..], attached) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sendmsg wrote 0 bytes",
                ));
            }
            Ok(n) => {
                sent += n;
                stall_deadline = Instant::now() + PW_SEND_TIMEOUT;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let remaining = stall_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "PipeWire socket send stalled",
                    ));
                }
                let wait_ms = (remaining.as_millis().min(PW_POLL_TIMEOUT_MS as u128) as libc::c_int)
                    .clamp(1, PW_POLL_TIMEOUT_MS);
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                if rc < 0 {
                    let poll_err = io::Error::last_os_error();
                    if poll_err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(poll_err);
                }
                if rc > 0 && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "PipeWire socket closed during send",
                    ));
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn read_handshake_exact(
    fd: RawFd,
    stop: &Arc<AtomicBool>,
    timeout: Duration,
) -> io::Result<[u8; PW_HANDSHAKE_LEN]> {
    let mut buf = [0u8; PW_HANDSHAKE_LEN];
    let mut read_len = 0usize;
    let deadline = Instant::now() + timeout;

    while read_len < PW_HANDSHAKE_LEN {
        if stop.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "PipeWire bridge stopped during handshake",
            ));
        }

        let rc = unsafe {
            libc::recv(
                fd,
                buf[read_len..].as_mut_ptr().cast::<libc::c_void>(),
                PW_HANDSHAKE_LEN - read_len,
                libc::MSG_DONTWAIT,
            )
        };
        if rc > 0 {
            read_len += rc as usize;
            continue;
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "PipeWire client closed connection during handshake",
            ));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err);
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "PipeWire handshake timed out",
            ));
        }
        let wait_ms = (remaining.as_millis().min(PW_POLL_TIMEOUT_MS as u128) as libc::c_int)
            .clamp(1, PW_POLL_TIMEOUT_MS);
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if poll_rc < 0 {
            let poll_err = io::Error::last_os_error();
            if poll_err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(poll_err);
        }
        if poll_rc > 0
            && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            && (pfd.revents & libc::POLLIN) == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "PipeWire client hung up during handshake",
            ));
        }
    }

    Ok(buf)
}

fn splice_unix_sockets(a: OwnedFd, b: OwnedFd, stop: Arc<AtomicBool>) {
    let mut buf = vec![0u8; PW_SPLICE_BUF_LEN];
    let a_fd = a.as_raw_fd();
    let b_fd = b.as_raw_fd();

    while !stop.load(Ordering::Acquire) {
        let mut pfds = [
            libc::pollfd {
                fd: a_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: b_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, PW_POLL_TIMEOUT_MS) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }

        let mut should_break = false;
        for &(src_fd, dst_fd, revents) in &[
            (a_fd, b_fd, pfds[0].revents),
            (b_fd, a_fd, pfds[1].revents),
        ] {
            if (revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (revents & libc::POLLIN) == 0
            {
                should_break = true;
                break;
            }
            if (revents & libc::POLLIN) != 0 {
                match recv_with_fds(src_fd, &mut buf) {
                    Ok((0, _)) => {
                        should_break = true;
                        break;
                    }
                    Ok((n, fds)) => {
                        let raw_fds: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
                        if send_all_with_fds(dst_fd, &buf[..n], &raw_fds, &stop).is_err() {
                            should_break = true;
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        should_break = true;
                        break;
                    }
                }
            }
        }
        if should_break {
            break;
        }
    }
}

fn handle_incoming_pw_conn(
    client: UnixStream,
    store: Arc<Mutex<TokenStore>>,
    stop: Arc<AtomicBool>,
    pending_guard: PendingConnGuard,
    active_splices: Arc<AtomicUsize>,
) {
    let Ok(hdr) = read_handshake_exact(client.as_raw_fd(), &stop, PW_HANDSHAKE_TIMEOUT) else {
        return;
    };
    if &hdr[..4] != PW_HANDSHAKE_MAGIC {
        return;
    }

    let token: [u8; PW_TOKEN_LEN] = hdr[4..PW_HANDSHAKE_LEN]
        .try_into()
        .expect("PW_HANDSHAKE_LEN - 4 == PW_TOKEN_LEN");
    let remote_fd = {
        let Ok(mut guard) = store.lock() else {
            return;
        };
        guard.take(&token)
    };
    let Some(remote_fd) = remote_fd else {
        return;
    };

    let Some(_splice_guard) = SpliceSlotGuard::try_acquire(&active_splices, MAX_ACTIVE_PW_SPLICES)
    else {
        return;
    };
    drop(pending_guard);
    splice_unix_sockets(OwnedFd::from(client), remote_fd, stop);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicU64;
    use std::time::{SystemTime, UNIX_EPOCH};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "microbox-pw-bridge-{prefix}-{}-{nanos}-{n}",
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

    fn create_cloexec_pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "pipe2 failed"
        );
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    fn recv_with_fds_wait(
        fd: RawFd,
        buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, Vec<OwnedFd>)> {
        let deadline = Instant::now() + timeout;
        loop {
            match recv_with_fds(fd, buf) {
                Ok(res) => return Ok(res),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for recv_with_fds",
                        ));
                    }
                    let wait_ms = (remaining.as_millis().min(100) as libc::c_int).clamp(1, 100);
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                    if rc < 0 {
                        let poll_err = io::Error::last_os_error();
                        if poll_err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(poll_err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn expect_eof(stream: &mut UnixStream, timeout: Duration) {
        stream
            .set_read_timeout(Some(timeout))
            .expect("set read timeout");
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                ) => {}
            other => panic!("expected EOF/reset, got {other:?}"),
        }
    }

    fn make_handshake(magic: &[u8; 4], token: &[u8; PW_TOKEN_LEN]) -> [u8; PW_HANDSHAKE_LEN] {
        let mut hdr = [0u8; PW_HANDSHAKE_LEN];
        hdr[..4].copy_from_slice(magic);
        hdr[4..].copy_from_slice(token);
        hdr
    }

    #[test]
    fn pw_bridge_redeems_token_and_splices_bytes_and_fds_bidirectionally() {
        let tmp = TempDir::new("splice");
        let pw_sock = tmp.path().join("test.pw.sock");
        let (guard, handle) = PwBridgeGuard::start(&pw_sock).expect("start pw_bridge");
        assert_eq!(guard.socket_path(), pw_sock.as_path());
        let mode = fs::metadata(&pw_sock)
            .expect("stat pw_sock")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let (remote_bridge_end, remote_host_end) = UnixStream::pair().expect("pair");
        let token = handle
            .issue_token(OwnedFd::from(remote_bridge_end))
            .expect("issue token");

        let mut client = UnixStream::connect(&pw_sock).expect("connect client");
        client
            .write_all(&make_handshake(PW_HANDSHAKE_MAGIC, &token))
            .expect("write handshake");

        let stop = Arc::new(AtomicBool::new(false));

        // Client -> remote: bytes + SCM_RIGHTS pipe FD.
        let (pipe_r1, pipe_w1) = create_cloexec_pipe();
        let mut pipe_w1_file = File::from(pipe_w1);
        pipe_w1_file
            .write_all(b"pipe-payload-c2r")
            .expect("write pipe1");
        drop(pipe_w1_file);

        send_all_with_fds(
            client.as_raw_fd(),
            b"hello-from-guest",
            &[pipe_r1.as_raw_fd()],
            &stop,
        )
        .expect("send c2r");
        drop(pipe_r1);

        let mut buf = [0u8; 256];
        let (n, fds) =
            recv_with_fds_wait(remote_host_end.as_raw_fd(), &mut buf, Duration::from_secs(2))
                .expect("recv c2r");
        assert_eq!(&buf[..n], b"hello-from-guest");
        assert_eq!(fds.len(), 1);
        let mut recv_pipe1 = File::from(fds.into_iter().next().unwrap());
        let mut pipe1_data = String::new();
        recv_pipe1
            .read_to_string(&mut pipe1_data)
            .expect("read pipe1");
        assert_eq!(pipe1_data, "pipe-payload-c2r");

        // Remote -> client: bytes + SCM_RIGHTS pipe FD.
        let (pipe_r2, pipe_w2) = create_cloexec_pipe();
        let mut pipe_w2_file = File::from(pipe_w2);
        pipe_w2_file
            .write_all(b"pipe-payload-r2c")
            .expect("write pipe2");
        drop(pipe_w2_file);

        send_all_with_fds(
            remote_host_end.as_raw_fd(),
            b"reply-from-pw-daemon",
            &[pipe_r2.as_raw_fd()],
            &stop,
        )
        .expect("send r2c");
        drop(pipe_r2);

        let (n2, fds2) = recv_with_fds_wait(client.as_raw_fd(), &mut buf, Duration::from_secs(2))
            .expect("recv r2c");
        assert_eq!(&buf[..n2], b"reply-from-pw-daemon");
        assert_eq!(fds2.len(), 1);
        let mut recv_pipe2 = File::from(fds2.into_iter().next().unwrap());
        let mut pipe2_data = String::new();
        recv_pipe2
            .read_to_string(&mut pipe2_data)
            .expect("read pipe2");
        assert_eq!(pipe2_data, "pipe-payload-r2c");

        // Replay of the same one-time token must be rejected.
        let mut replay_client = UnixStream::connect(&pw_sock).expect("connect replay");
        replay_client
            .write_all(&make_handshake(PW_HANDSHAKE_MAGIC, &token))
            .expect("write replay handshake");
        expect_eof(&mut replay_client, Duration::from_secs(2));

        drop(client);
        drop(remote_host_end);
        drop(guard);
        assert!(!pw_sock.exists(), "pw_sock should be unlinked on drop");
    }

    #[test]
    fn pw_bridge_rejects_bad_magic_unknown_expired_and_stalled_handshake() {
        let tmp = TempDir::new("reject");
        let pw_sock = tmp.path().join("reject.pw.sock");
        let (guard, handle) = PwBridgeGuard::start(&pw_sock).expect("start pw_bridge");

        // 1. Bad magic.
        let mut bad_magic = UnixStream::connect(&pw_sock).expect("connect bad magic");
        bad_magic
            .write_all(&make_handshake(b"NOPE", &[0x11; PW_TOKEN_LEN]))
            .expect("write bad magic");
        expect_eof(&mut bad_magic, Duration::from_secs(2));

        // 2. Unknown token.
        let mut unknown = UnixStream::connect(&pw_sock).expect("connect unknown");
        unknown
            .write_all(&make_handshake(PW_HANDSHAKE_MAGIC, &[0x22; PW_TOKEN_LEN]))
            .expect("write unknown");
        expect_eof(&mut unknown, Duration::from_secs(2));

        // 3. Expired TTL token.
        let (exp_bridge_end, mut exp_host_end) = UnixStream::pair().expect("pair expired");
        let exp_token = handle
            .issue_token_with_ttl(OwnedFd::from(exp_bridge_end), Duration::from_millis(20))
            .expect("issue expired token");
        thread::sleep(Duration::from_millis(40));

        let mut expired_client = UnixStream::connect(&pw_sock).expect("connect expired");
        expired_client
            .write_all(&make_handshake(PW_HANDSHAKE_MAGIC, &exp_token))
            .expect("write expired");
        expect_eof(&mut expired_client, Duration::from_secs(2));
        expect_eof(&mut exp_host_end, Duration::from_secs(2));

        // 4. Stalled client (sends 4 bytes then hangs) must be closed after PW_HANDSHAKE_TIMEOUT.
        let mut stalled = UnixStream::connect(&pw_sock).expect("connect stalled");
        stalled.write_all(PW_HANDSHAKE_MAGIC).expect("write partial");
        expect_eof(&mut stalled, PW_HANDSHAKE_TIMEOUT + Duration::from_secs(2));

        // Verify bridge still serves a valid token afterwards with no leaked slots.
        let (valid_bridge_end, mut valid_host_end) = UnixStream::pair().expect("pair valid");
        let valid_token = handle
            .issue_token(OwnedFd::from(valid_bridge_end))
            .expect("issue valid token");
        let mut valid_client = UnixStream::connect(&pw_sock).expect("connect valid");
        valid_client
            .write_all(&make_handshake(PW_HANDSHAKE_MAGIC, &valid_token))
            .expect("write valid handshake");
        valid_client.write_all(b"ok").expect("write ok");
        let mut ok_buf = [0u8; 2];
        valid_host_end
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set read timeout");
        valid_host_end
            .read_exact(&mut ok_buf)
            .expect("read ok from valid splice");
        assert_eq!(&ok_buf, b"ok");

        drop(valid_client);
        drop(valid_host_end);
        drop(guard);
    }
}
