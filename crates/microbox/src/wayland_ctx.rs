use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::supervisor::{SupervisorError, io_err};

const WL_DISPLAY_ID: u32 = 1;
const WL_DISPLAY_OP_SYNC: u16 = 0;
const WL_DISPLAY_OP_GET_REGISTRY: u16 = 1;
const WL_DISPLAY_EVENT_ERROR: u16 = 0;

const WL_REGISTRY_ID: u32 = 2;
const WL_REGISTRY_OP_BIND: u16 = 0;
const WL_REGISTRY_EVENT_GLOBAL: u16 = 0;

const WL_CALLBACK_SYNC_1_ID: u32 = 3;
const WL_CALLBACK_EVENT_DONE: u16 = 0;

const WP_SECURITY_CTX_MGR_ID: u32 = 4;
const WP_SECURITY_CTX_MGR_OP_DESTROY: u16 = 0;
const WP_SECURITY_CTX_MGR_OP_CREATE_LISTENER: u16 = 1;

const WP_SECURITY_CTX_ID: u32 = 5;
const WP_SECURITY_CTX_OP_DESTROY: u16 = 0;
const WP_SECURITY_CTX_OP_SET_SANDBOX_ENGINE: u16 = 1;
const WP_SECURITY_CTX_OP_SET_APP_ID: u16 = 2;
const WP_SECURITY_CTX_OP_SET_INSTANCE_ID: u16 = 3;
const WP_SECURITY_CTX_OP_COMMIT: u16 = 4;

const WL_CALLBACK_SYNC_2_ID: u32 = 6;

const SECURITY_CONTEXT_MANAGER_INTERFACE: &str = "wp_security_context_manager_v1";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_WL_MESSAGE_SIZE: usize = 64 * 1024;

#[repr(align(16))]
struct AlignedCmsgBuf([u8; 64]);

struct ListenerPathGuard(Option<PathBuf>);

impl ListenerPathGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) -> PathBuf {
        self.0.take().expect("listener path guard already disarmed")
    }
}

impl Drop for ListenerPathGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

/// Keeps a host `wp_security_context_v1` `close_fd` pipe open for the VM lifetime
/// and unlinks the owned security listener socket on drop.
pub struct WaylandContextGuard {
    socket_path: PathBuf,
    close_write_fd: Option<OwnedFd>,
    owned_socket: bool,
    #[cfg_attr(not(test), allow(dead_code))]
    security_context_active: bool,
}

impl WaylandContextGuard {
    /// Returns the host Wayland socket path to pass to `microbox-vmm`.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    #[cfg(test)]
    pub fn is_security_context_active(&self) -> bool {
        self.security_context_active
    }
}

impl Drop for WaylandContextGuard {
    fn drop(&mut self) {
        // Close the write end first so the compositor sees POLLHUP on `close_fd`
        // and immediately tears down the security-context listener.
        self.close_write_fd.take();
        if self.owned_socket {
            let _ = fs::remove_file(&self.socket_path);
        }
    }
}

fn resolve_host_wayland_socket_from(
    wayland_display: Option<&OsStr>,
    xdg_runtime_dir: Option<&OsStr>,
) -> Result<PathBuf, SupervisorError> {
    let display = wayland_display.filter(|v| !v.is_empty()).ok_or_else(|| {
        SupervisorError::Protocol("WAYLAND_DISPLAY is unset or empty".to_string())
    })?;
    let display_path = Path::new(display);
    if display_path.is_absolute() {
        return Ok(display_path.to_path_buf());
    }
    let runtime_dir = xdg_runtime_dir.filter(|v| !v.is_empty()).ok_or_else(|| {
        SupervisorError::Protocol("XDG_RUNTIME_DIR is unset or empty".to_string())
    })?;
    Ok(PathBuf::from(runtime_dir).join(display_path))
}

/// Resolves the host compositor Wayland Unix socket path from `$WAYLAND_DISPLAY` and `$XDG_RUNTIME_DIR`.
pub fn resolve_host_wayland_socket() -> Result<PathBuf, SupervisorError> {
    let wayland_display = std::env::var_os("WAYLAND_DISPLAY");
    let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
    resolve_host_wayland_socket_from(wayland_display.as_deref(), xdg_runtime_dir.as_deref())
}

fn push_wl_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_ne_bytes());
}

fn push_wl_string(buf: &mut Vec<u8>, s: &str) -> Result<(), SupervisorError> {
    let bytes = s.as_bytes();
    if bytes.contains(&0) {
        return Err(SupervisorError::Protocol(
            "Wayland string contains interior NUL byte".to_string(),
        ));
    }
    let len_with_nul = u32::try_from(bytes.len() + 1)
        .map_err(|_| SupervisorError::Protocol("Wayland string exceeds u32 length".to_string()))?;
    push_wl_u32(buf, len_with_nul);
    buf.extend_from_slice(bytes);
    buf.push(0);
    let pad = (4 - ((bytes.len() + 1) % 4)) % 4;
    buf.extend(std::iter::repeat_n(0u8, pad));
    Ok(())
}

fn encode_wl_message(
    out: &mut Vec<u8>,
    obj_id: u32,
    opcode: u16,
    payload: &[u8],
) -> Result<(), SupervisorError> {
    let size = 8usize
        .checked_add(payload.len())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| SupervisorError::Protocol("Wayland message exceeds u16 size".to_string()))?;
    push_wl_u32(out, obj_id);
    push_wl_u32(out, (u32::from(size) << 16) | u32::from(opcode));
    out.extend_from_slice(payload);
    Ok(())
}

fn read_wl_u32(payload: &[u8], pos: &mut usize) -> Result<u32, SupervisorError> {
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= payload.len())
        .ok_or_else(|| SupervisorError::Protocol("truncated Wayland u32 field".to_string()))?;
    let val = u32::from_ne_bytes(payload[*pos..end].try_into().unwrap());
    *pos = end;
    Ok(val)
}

fn read_wl_string(payload: &[u8], pos: &mut usize) -> Result<String, SupervisorError> {
    let len = read_wl_u32(payload, pos)? as usize;
    if len == 0 {
        return Ok(String::new());
    }
    let padded = len
        .checked_add(3)
        .map(|n| n & !3)
        .ok_or_else(|| SupervisorError::Protocol("Wayland string length overflow".to_string()))?;
    let end = pos
        .checked_add(padded)
        .filter(|&e| e <= payload.len())
        .ok_or_else(|| SupervisorError::Protocol("truncated Wayland string field".to_string()))?;
    let raw = &payload[*pos..*pos + len];
    let str_bytes = raw.strip_suffix(&[0]).unwrap_or(raw);
    let parsed = String::from_utf8_lossy(str_bytes).into_owned();
    *pos = end;
    Ok(parsed)
}

fn read_next_event(
    stream: &mut UnixStream,
    read_buf: &mut Vec<u8>,
) -> Result<(u32, u16, Vec<u8>), SupervisorError> {
    loop {
        if read_buf.len() >= 8 {
            let obj_id = u32::from_ne_bytes(read_buf[0..4].try_into().unwrap());
            let word1 = u32::from_ne_bytes(read_buf[4..8].try_into().unwrap());
            let size = (word1 >> 16) as usize;
            let opcode = (word1 & 0xffff) as u16;
            if size < 8 || size % 4 != 0 || size > MAX_WL_MESSAGE_SIZE {
                return Err(SupervisorError::Protocol(format!(
                    "invalid Wayland event header size {size} for object {obj_id} opcode {opcode}"
                )));
            }
            if read_buf.len() >= size {
                let payload = read_buf[8..size].to_vec();
                read_buf.drain(..size);
                return Ok((obj_id, opcode, payload));
            }
        }

        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(SupervisorError::Protocol(
                    "host Wayland compositor closed connection during handshake".to_string(),
                ));
            }
            Ok(n) => read_buf.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(io_err("read Wayland event", err)),
        }
    }
}

fn decode_display_error(payload: &[u8]) -> SupervisorError {
    let mut pos = 0;
    let Ok(target_id) = read_wl_u32(payload, &mut pos) else {
        return SupervisorError::Protocol("Wayland display error (malformed payload)".to_string());
    };
    let Ok(code) = read_wl_u32(payload, &mut pos) else {
        return SupervisorError::Protocol("Wayland display error (malformed payload)".to_string());
    };
    let message = read_wl_string(payload, &mut pos).unwrap_or_else(|_| "<invalid>".to_string());
    SupervisorError::Protocol(format!(
        "Wayland display error on object {target_id} (code {code}): {message}"
    ))
}

fn send_unix_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> Result<(), SupervisorError> {
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    let fd_bytes = std::mem::size_of_val(fds);
    let cmsg_space = if fds.is_empty() {
        0usize
    } else {
        let space = unsafe { libc::CMSG_SPACE(fd_bytes as _) } as usize;
        if space > cmsg_buf.0.len() {
            return Err(SupervisorError::Protocol(
                "SCM_RIGHTS control buffer too small".to_string(),
            ));
        }
        space
    };

    let mut sent = 0usize;
    while sent < data.len() {
        let remaining = &data[sent..];
        let mut iov = libc::iovec {
            iov_base: remaining.as_ptr() as *mut libc::c_void,
            iov_len: remaining.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;

        // Attach FDs only on the first sendmsg call so partial writes never duplicate FDs.
        if sent == 0 && !fds.is_empty() {
            cmsg_buf.0.fill(0);
            msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space as _;
            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            if cmsg.is_null() {
                return Err(SupervisorError::Protocol(
                    "CMSG_FIRSTHDR returned null".to_string(),
                ));
            }
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes as _) as _;
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr() as *const u8,
                    libc::CMSG_DATA(cmsg),
                    fd_bytes,
                );
            }
        }

        let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(io_err("sendmsg on host Wayland socket", err));
        }
        let n = rc as usize;
        if n == 0 {
            return Err(io_err(
                "sendmsg on host Wayland socket",
                io::Error::new(io::ErrorKind::WriteZero, "sendmsg wrote 0 bytes"),
            ));
        }
        sent += n;
    }

    Ok(())
}

fn create_close_pipe() -> Result<(OwnedFd, OwnedFd), SupervisorError> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io_err("create close_fd pipe2", io::Error::last_os_error()));
    }
    // SAFETY: `pipe2` succeeded and returned two valid distinct file descriptors.
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_fd, write_fd))
}

/// Connects to `host_wayland_sock`, registers a `wp_security_context_v1` listener at
/// `listener_sock` if advertised by the compositor (or falls back to `host_wayland_sock`),
/// and returns a [`WaylandContextGuard`] that keeps `close_fd` open until VM teardown.
pub fn create_wayland_context(
    host_wayland_sock: &Path,
    listener_sock: &Path,
    profile: &str,
    instance_id: &str,
) -> Result<WaylandContextGuard, SupervisorError> {
    let mut stream = UnixStream::connect(host_wayland_sock).map_err(|e| {
        io_err(
            format!(
                "connect host Wayland socket `{}`",
                host_wayland_sock.display()
            ),
            e,
        )
    })?;
    stream
        .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| io_err("set Wayland read timeout", e))?;
    stream
        .set_write_timeout(Some(HANDSHAKE_TIMEOUT))
        .map_err(|e| io_err("set Wayland write timeout", e))?;

    let mut read_buf = Vec::new();

    let mut init_msgs = Vec::new();
    let mut payload = Vec::with_capacity(4);
    push_wl_u32(&mut payload, WL_REGISTRY_ID);
    encode_wl_message(
        &mut init_msgs,
        WL_DISPLAY_ID,
        WL_DISPLAY_OP_GET_REGISTRY,
        &payload,
    )?;

    payload.clear();
    push_wl_u32(&mut payload, WL_CALLBACK_SYNC_1_ID);
    encode_wl_message(&mut init_msgs, WL_DISPLAY_ID, WL_DISPLAY_OP_SYNC, &payload)?;

    stream
        .write_all(&init_msgs)
        .map_err(|e| io_err("send Wayland registry/sync request", e))?;

    let mut security_manager: Option<(u32, u32)> = None;
    loop {
        let (obj_id, opcode, ev_payload) = read_next_event(&mut stream, &mut read_buf)?;
        match (obj_id, opcode) {
            (WL_DISPLAY_ID, WL_DISPLAY_EVENT_ERROR) => {
                return Err(decode_display_error(&ev_payload));
            }
            (WL_REGISTRY_ID, WL_REGISTRY_EVENT_GLOBAL) => {
                let mut pos = 0;
                let name = read_wl_u32(&ev_payload, &mut pos)?;
                let interface = read_wl_string(&ev_payload, &mut pos)?;
                let version = read_wl_u32(&ev_payload, &mut pos)?;
                if interface == SECURITY_CONTEXT_MANAGER_INTERFACE {
                    security_manager = Some((name, version));
                }
            }
            (WL_CALLBACK_SYNC_1_ID, WL_CALLBACK_EVENT_DONE) => break,
            _ => {}
        }
    }

    let Some((global_name, _version)) = security_manager else {
        eprintln!(
            "warning: host Wayland compositor does not advertise wp_security_context_manager_v1; falling back to host WAYLAND_DISPLAY"
        );
        return Ok(WaylandContextGuard {
            socket_path: host_wayland_sock.to_path_buf(),
            close_write_fd: None,
            owned_socket: false,
            security_context_active: false,
        });
    };

    match fs::remove_file(listener_sock) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(io_err(
                format!(
                    "remove stale Wayland security socket `{}`",
                    listener_sock.display()
                ),
                err,
            ));
        }
    }

    let listener = UnixListener::bind(listener_sock).map_err(|e| {
        io_err(
            format!("bind Wayland security socket `{}`", listener_sock.display()),
            e,
        )
    })?;
    let mut path_guard = ListenerPathGuard::new(listener_sock.to_path_buf());

    fs::set_permissions(listener_sock, Permissions::from_mode(0o600)).map_err(|e| {
        io_err(
            format!(
                "chmod Wayland security socket `{}`",
                listener_sock.display()
            ),
            e,
        )
    })?;

    let (close_read_fd, close_write_fd) = create_close_pipe()?;

    let mut bind_msg = Vec::new();
    payload.clear();
    push_wl_u32(&mut payload, global_name);
    push_wl_string(&mut payload, SECURITY_CONTEXT_MANAGER_INTERFACE)?;
    push_wl_u32(&mut payload, 1);
    push_wl_u32(&mut payload, WP_SECURITY_CTX_MGR_ID);
    encode_wl_message(&mut bind_msg, WL_REGISTRY_ID, WL_REGISTRY_OP_BIND, &payload)?;
    stream
        .write_all(&bind_msg)
        .map_err(|e| io_err("send wl_registry::bind for security context manager", e))?;

    let mut create_listener_msg = Vec::new();
    payload.clear();
    push_wl_u32(&mut payload, WP_SECURITY_CTX_ID);
    encode_wl_message(
        &mut create_listener_msg,
        WP_SECURITY_CTX_MGR_ID,
        WP_SECURITY_CTX_MGR_OP_CREATE_LISTENER,
        &payload,
    )?;
    // SCM_RIGHTS FD order MUST be [listen_fd, close_fd].
    send_unix_with_fds(
        stream.as_raw_fd(),
        &create_listener_msg,
        &[listener.as_raw_fd(), close_read_fd.as_raw_fd()],
    )?;

    // Only the compositor holds `listener` and `close_read_fd` now; we retain `close_write_fd`.
    drop(listener);
    drop(close_read_fd);

    let mut commit_msgs = Vec::new();

    payload.clear();
    push_wl_string(&mut payload, "microbox")?;
    encode_wl_message(
        &mut commit_msgs,
        WP_SECURITY_CTX_ID,
        WP_SECURITY_CTX_OP_SET_SANDBOX_ENGINE,
        &payload,
    )?;

    payload.clear();
    push_wl_string(&mut payload, profile)?;
    encode_wl_message(
        &mut commit_msgs,
        WP_SECURITY_CTX_ID,
        WP_SECURITY_CTX_OP_SET_APP_ID,
        &payload,
    )?;

    payload.clear();
    push_wl_string(&mut payload, instance_id)?;
    encode_wl_message(
        &mut commit_msgs,
        WP_SECURITY_CTX_ID,
        WP_SECURITY_CTX_OP_SET_INSTANCE_ID,
        &payload,
    )?;

    encode_wl_message(
        &mut commit_msgs,
        WP_SECURITY_CTX_ID,
        WP_SECURITY_CTX_OP_COMMIT,
        &[],
    )?;
    encode_wl_message(
        &mut commit_msgs,
        WP_SECURITY_CTX_ID,
        WP_SECURITY_CTX_OP_DESTROY,
        &[],
    )?;
    encode_wl_message(
        &mut commit_msgs,
        WP_SECURITY_CTX_MGR_ID,
        WP_SECURITY_CTX_MGR_OP_DESTROY,
        &[],
    )?;

    payload.clear();
    push_wl_u32(&mut payload, WL_CALLBACK_SYNC_2_ID);
    encode_wl_message(
        &mut commit_msgs,
        WL_DISPLAY_ID,
        WL_DISPLAY_OP_SYNC,
        &payload,
    )?;

    stream
        .write_all(&commit_msgs)
        .map_err(|e| io_err("send wp_security_context_v1 metadata and commit", e))?;

    loop {
        let (obj_id, opcode, ev_payload) = read_next_event(&mut stream, &mut read_buf)?;
        match (obj_id, opcode) {
            (WL_DISPLAY_ID, WL_DISPLAY_EVENT_ERROR) => {
                return Err(decode_display_error(&ev_payload));
            }
            (WL_CALLBACK_SYNC_2_ID, WL_CALLBACK_EVENT_DONE) => break,
            _ => {}
        }
    }

    let socket_path = path_guard.disarm();
    drop(stream);

    Ok(WaylandContextGuard {
        socket_path,
        close_write_fd: Some(close_write_fd),
        owned_socket: true,
        security_context_active: true,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicI32 = AtomicI32::new(0);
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

    fn recv_msg_with_fds(
        stream: &UnixStream,
        read_buf: &mut Vec<u8>,
        fds_out: &mut Vec<OwnedFd>,
    ) -> (u32, u16, Vec<u8>) {
        loop {
            if read_buf.len() >= 8 {
                let obj_id = u32::from_ne_bytes(read_buf[0..4].try_into().unwrap());
                let word1 = u32::from_ne_bytes(read_buf[4..8].try_into().unwrap());
                let size = (word1 >> 16) as usize;
                let opcode = (word1 & 0xffff) as u16;
                if read_buf.len() >= size {
                    let payload = read_buf[8..size].to_vec();
                    read_buf.drain(..size);
                    return (obj_id, opcode, payload);
                }
            }

            let mut data_buf = [0u8; 4096];
            let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
            let mut iov = libc::iovec {
                iov_base: data_buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: data_buf.len(),
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1 as _;
            msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_buf.0.len() as _;

            let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
            assert!(n > 0, "recvmsg failed or unexpected EOF: {n}");
            assert_eq!(
                msg.msg_flags & libc::MSG_CTRUNC,
                0,
                "control message truncated"
            );
            read_buf.extend_from_slice(&data_buf[..n as usize]);

            let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
            while !cmsg.is_null() {
                unsafe {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET
                        && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    {
                        let hdr_len = libc::CMSG_LEN(0) as usize;
                        let data_len = (*cmsg).cmsg_len as usize - hdr_len;
                        let num_fds = data_len / std::mem::size_of::<RawFd>();
                        let data_ptr = libc::CMSG_DATA(cmsg) as *const RawFd;
                        for i in 0..num_fds {
                            let raw_fd = std::ptr::read_unaligned(data_ptr.add(i));
                            fds_out.push(OwnedFd::from_raw_fd(raw_fd));
                        }
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
        }
    }

    fn is_listening_unix_socket(fd: RawFd) -> bool {
        let mut domain: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_DOMAIN,
                (&mut domain as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc != 0 || domain != libc::AF_UNIX {
            return false;
        }
        let mut acceptconn: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ACCEPTCONN,
                (&mut acceptconn as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        rc == 0 && acceptconn != 0
    }

    fn poll_hup(fd: RawFd, timeout_ms: i32) -> bool {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        rc == 1 && (pfd.revents & libc::POLLHUP) != 0
    }

    #[test]
    fn resolve_host_wayland_socket_validates_env_and_paths() {
        assert!(matches!(
            resolve_host_wayland_socket_from(None, Some(OsStr::new("/run/user/1000"))),
            Err(SupervisorError::Protocol(_))
        ));
        assert!(matches!(
            resolve_host_wayland_socket_from(
                Some(OsStr::new("")),
                Some(OsStr::new("/run/user/1000"))
            ),
            Err(SupervisorError::Protocol(_))
        ));
        assert!(matches!(
            resolve_host_wayland_socket_from(Some(OsStr::new("wayland-0")), None),
            Err(SupervisorError::Protocol(_))
        ));
        assert_eq!(
            resolve_host_wayland_socket_from(
                Some(OsStr::new("wayland-1")),
                Some(OsStr::new("/run/user/1000"))
            )
            .unwrap(),
            PathBuf::from("/run/user/1000/wayland-1")
        );
        assert_eq!(
            resolve_host_wayland_socket_from(Some(OsStr::new("/tmp/custom-wl.sock")), None)
                .unwrap(),
            PathBuf::from("/tmp/custom-wl.sock")
        );
    }

    #[test]
    fn create_wayland_context_registers_security_context_and_closes_close_fd_on_drop() {
        let tmp = TempDir::new("wl-ctx-ok");
        let host_sock = tmp.path().join("host-wayland-0");
        let listener_sock = tmp.path().join("devbox.wayland");
        let server_listener = UnixListener::bind(&host_sock).expect("bind mock compositor");

        let server_thread = thread::spawn(move || {
            let (mut conn, _) = server_listener.accept().expect("accept client");
            let mut buf = Vec::new();
            let mut fds = Vec::new();

            // 1. wl_display::get_registry(2) + wl_display::sync(3)
            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (1, 1));
            assert_eq!(u32::from_ne_bytes(p[0..4].try_into().unwrap()), 2);

            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (1, 0));
            assert_eq!(u32::from_ne_bytes(p[0..4].try_into().unwrap()), 3);

            // Send globals + callback::done(3) + extra delete_id(3) in one chunk
            // to verify persistent read_buf handling across both sync waits.
            let mut reply = Vec::new();
            let mut p = Vec::new();
            push_wl_u32(&mut p, 7);
            push_wl_string(&mut p, "wl_compositor").unwrap();
            push_wl_u32(&mut p, 4);
            encode_wl_message(&mut reply, 2, 0, &p).unwrap();

            p.clear();
            push_wl_u32(&mut p, 11);
            push_wl_string(&mut p, "wp_security_context_manager_v1").unwrap();
            push_wl_u32(&mut p, 1);
            encode_wl_message(&mut reply, 2, 0, &p).unwrap();

            p.clear();
            push_wl_u32(&mut p, 0);
            encode_wl_message(&mut reply, 3, 0, &p).unwrap();

            p.clear();
            push_wl_u32(&mut p, 3);
            encode_wl_message(&mut reply, 1, 1, &p).unwrap();

            conn.write_all(&reply).unwrap();

            // 2. wl_registry::bind(11, "wp_security_context_manager_v1", 1, 4)
            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (2, 0));
            let mut pos = 0;
            assert_eq!(read_wl_u32(&p, &mut pos).unwrap(), 11);
            assert_eq!(
                read_wl_string(&p, &mut pos).unwrap(),
                "wp_security_context_manager_v1"
            );
            assert_eq!(read_wl_u32(&p, &mut pos).unwrap(), 1);
            assert_eq!(read_wl_u32(&p, &mut pos).unwrap(), 4);

            // 3. wp_security_context_manager_v1::create_listener(5) with [listen_fd, close_fd]
            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (4, 1));
            assert_eq!(u32::from_ne_bytes(p[0..4].try_into().unwrap()), 5);
            assert_eq!(
                fds.len(),
                2,
                "expected listen_fd and close_fd in SCM_RIGHTS"
            );
            let listen_fd = fds.remove(0);
            let close_fd = fds.remove(0);
            assert!(
                is_listening_unix_socket(listen_fd.as_raw_fd()),
                "first FD must be listening AF_UNIX socket"
            );
            assert!(
                !is_listening_unix_socket(close_fd.as_raw_fd()),
                "second FD must be pipe close_fd, not socket"
            );
            assert!(!poll_hup(close_fd.as_raw_fd(), 0));

            // 4. Metadata + commit + destroys + sync(6)
            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (5, 1));
            let mut pos = 0;
            assert_eq!(read_wl_string(&p, &mut pos).unwrap(), "microbox");

            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (5, 2));
            let mut pos = 0;
            assert_eq!(read_wl_string(&p, &mut pos).unwrap(), "devbox");

            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (5, 3));
            let mut pos = 0;
            assert_eq!(read_wl_string(&p, &mut pos).unwrap(), "4242");

            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (5, 4));
            assert!(p.is_empty());

            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (5, 0));
            assert!(p.is_empty());

            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (4, 0));
            assert!(p.is_empty());

            let (obj, op, p) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (1, 0));
            assert_eq!(u32::from_ne_bytes(p[0..4].try_into().unwrap()), 6);

            let mut done = Vec::new();
            let mut p = Vec::new();
            push_wl_u32(&mut p, 0);
            encode_wl_message(&mut done, 6, 0, &p).unwrap();
            conn.write_all(&done).unwrap();

            (listen_fd, close_fd)
        });

        let guard = create_wayland_context(&host_sock, &listener_sock, "devbox", "4242")
            .expect("create_wayland_context");
        let (_listen_fd, close_fd) = server_thread.join().expect("server thread");

        assert!(guard.is_security_context_active());
        assert_eq!(guard.socket_path(), listener_sock);
        assert!(listener_sock.exists());
        assert!(
            !poll_hup(close_fd.as_raw_fd(), 0),
            "close_fd must stay open while guard is alive"
        );

        drop(guard);
        assert!(
            poll_hup(close_fd.as_raw_fd(), 100),
            "dropping WaylandContextGuard must close close_fd write end"
        );
        assert!(
            !listener_sock.exists(),
            "dropping WaylandContextGuard must unlink owned listener socket"
        );
    }

    #[test]
    fn create_wayland_context_falls_back_when_manager_absent() {
        let tmp = TempDir::new("wl-ctx-fallback");
        let host_sock = tmp.path().join("host-wayland-0");
        let listener_sock = tmp.path().join("devbox.wayland");
        let server_listener = UnixListener::bind(&host_sock).expect("bind mock compositor");

        let server_thread = thread::spawn(move || {
            let (mut conn, _) = server_listener.accept().expect("accept client");
            let mut buf = Vec::new();
            let mut fds = Vec::new();

            let (obj, op, _) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (1, 1));
            let (obj, op, _) = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            assert_eq!((obj, op), (1, 0));

            let mut reply = Vec::new();
            let mut p = Vec::new();
            push_wl_u32(&mut p, 1);
            push_wl_string(&mut p, "wl_compositor").unwrap();
            push_wl_u32(&mut p, 4);
            encode_wl_message(&mut reply, 2, 0, &p).unwrap();

            p.clear();
            push_wl_u32(&mut p, 0);
            encode_wl_message(&mut reply, 3, 0, &p).unwrap();
            conn.write_all(&reply).unwrap();
        });

        let guard = create_wayland_context(&host_sock, &listener_sock, "devbox", "99")
            .expect("fallback create_wayland_context");
        server_thread.join().expect("server thread");

        assert!(!guard.is_security_context_active());
        assert_eq!(guard.socket_path(), host_sock);
        assert!(!listener_sock.exists());

        drop(guard);
        assert!(
            host_sock.exists(),
            "fallback Drop must NOT unlink host Wayland socket"
        );
    }

    #[test]
    fn create_wayland_context_unlinks_listener_on_mid_handshake_error() {
        let tmp = TempDir::new("wl-ctx-err");
        let host_sock = tmp.path().join("host-wayland-0");
        let listener_sock = tmp.path().join("devbox.wayland");
        let server_listener = UnixListener::bind(&host_sock).expect("bind mock compositor");

        let server_thread = thread::spawn(move || {
            let (mut conn, _) = server_listener.accept().expect("accept client");
            let mut buf = Vec::new();
            let mut fds = Vec::new();

            let _ = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            let _ = recv_msg_with_fds(&conn, &mut buf, &mut fds);

            let mut reply = Vec::new();
            let mut p = Vec::new();
            push_wl_u32(&mut p, 11);
            push_wl_string(&mut p, "wp_security_context_manager_v1").unwrap();
            push_wl_u32(&mut p, 1);
            encode_wl_message(&mut reply, 2, 0, &p).unwrap();

            p.clear();
            push_wl_u32(&mut p, 0);
            encode_wl_message(&mut reply, 3, 0, &p).unwrap();
            conn.write_all(&reply).unwrap();

            // Receive bind, create_listener, metadata, commit, destroys, sync(6)
            for _ in 0..9 {
                let _ = recv_msg_with_fds(&conn, &mut buf, &mut fds);
            }

            let mut err_reply = Vec::new();
            let mut p = Vec::new();
            push_wl_u32(&mut p, 5);
            push_wl_u32(&mut p, 0);
            push_wl_string(&mut p, "simulated security context failure").unwrap();
            encode_wl_message(&mut err_reply, 1, 0, &p).unwrap();
            conn.write_all(&err_reply).unwrap();
        });

        let res = create_wayland_context(&host_sock, &listener_sock, "devbox", "77");
        server_thread.join().expect("server thread");

        assert!(matches!(res, Err(SupervisorError::Protocol(_))));
        assert!(
            !listener_sock.exists(),
            "mid-handshake error must unlink listener_sock"
        );
    }
}
