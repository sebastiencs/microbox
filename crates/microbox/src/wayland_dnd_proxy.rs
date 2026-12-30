use std::collections::HashSet;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use microbox_core::GUEST_GRANTS_DIR;

use crate::portal_bridge::decode_file_uri;
use crate::supervisor::{SupervisorError, io_err};

pub const MAX_DND_URI_LIST_BYTES: usize = 64 * 1024;
pub const MAX_DND_FILES: usize = 100;
pub const MAX_DND_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

const MAX_CMSG_FDS: usize = 64;
const MAX_CONCURRENT_DND_TRANSFERS: usize = 8;
const MAX_CONCURRENT_WL_CONNS: usize = 64;
const DND_READ_TIMEOUT: Duration = Duration::from_secs(10);
const DND_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const PROXY_POLL_TIMEOUT_MS: i32 = 100;
const MAX_PARSE_BUF_BYTES: usize = 256 * 1024;
const MAX_DROP_DRAIN_WAIT: Duration = Duration::from_millis(500);

const WL_DISPLAY_ID: u32 = 1;
const WL_DISPLAY_OP_GET_REGISTRY: u16 = 1;
const WL_DISPLAY_EVENT_DELETE_ID: u16 = 1;

const WL_REGISTRY_OP_BIND: u16 = 0;
const WL_REGISTRY_EVENT_GLOBAL: u16 = 0;

const WL_DATA_DEVICE_MANAGER_INTERFACE: &str = "wl_data_device_manager";
const WL_DATA_DEVICE_MANAGER_OP_GET_DATA_DEVICE: u16 = 1;

const WL_DATA_DEVICE_EVENT_ENTER: u16 = 1;

const WL_DATA_OFFER_OP_RECEIVE: u16 = 1;
const WL_DATA_OFFER_OP_DESTROY: u16 = 2;
const WL_DATA_OFFER_OP_FINISH: u16 = 3;

const DND_MIME_TYPE_URI_LIST: &str = "text/uri-list";

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn random_16_hex() -> Result<String, SupervisorError> {
    let mut entropy = [0u8; 8];
    let mut urandom = File::open("/dev/urandom").map_err(|e| io_err("open /dev/urandom", e))?;
    urandom
        .read_exact(&mut entropy)
        .map_err(|e| io_err("read /dev/urandom", e))?;
    Ok(encode_lower_hex(&entropy))
}

fn sanitize_basename(raw: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.starts_with(['.', '-']) {
        cleaned.remove(0);
    }
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    if cleaned.len() > 128 {
        cleaned.truncate(128);
    }
    if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned
    }
}

/// Encodes a local path as an RFC 8089 `file://` URI using uppercase percent-encoding.
pub fn encode_file_uri(path: &Path) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = path.as_os_str().as_bytes();
    let mut out = String::with_capacity(7 + bytes.len());
    out.push_str("file://");
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Stages a single host regular file read-only (`0o400`, `O_NOFOLLOW | create_new`) into
/// `grants_dir` and returns `(guest_path, copied_bytes)` under `/run/microbox-grants`.
pub fn stage_granted_dnd_file(
    grants_dir: &Path,
    host_file: &Path,
    max_bytes: u64,
) -> Result<(PathBuf, u64), SupervisorError> {
    let lmeta = fs::symlink_metadata(host_file)
        .map_err(|e| io_err(format!("lstat DnD file `{}`", host_file.display()), e))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(SupervisorError::Protocol(format!(
            "DnD path `{}` is not a regular non-symlink file",
            host_file.display()
        )));
    }

    let src = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(host_file)
        .map_err(|e| io_err(format!("open DnD file `{}`", host_file.display()), e))?;
    let meta = src
        .metadata()
        .map_err(|e| io_err(format!("stat DnD file `{}`", host_file.display()), e))?;
    if !meta.file_type().is_file() {
        return Err(SupervisorError::Protocol(format!(
            "DnD path `{}` is not a regular file",
            host_file.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(SupervisorError::Protocol(format!(
            "DnD file `{}` ({} bytes) exceeds remaining byte limit ({max_bytes} bytes)",
            host_file.display(),
            meta.len()
        )));
    }

    let raw_base = host_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let sanitized_base = sanitize_basename(raw_base);
    let prefix = random_16_hex()?;
    let staged_name = format!("{prefix}-{sanitized_base}");
    let dest_path = grants_dir.join(&staged_name);

    let mut dest_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&dest_path)
        .map_err(|e| io_err(format!("create staged DnD grant `{}`", dest_path.display()), e))?;

    let mut limited = src.take(max_bytes.saturating_add(1));
    let copy_res = io::copy(&mut limited, &mut dest_file).and_then(|n| {
        dest_file.flush()?;
        Ok(n)
    });
    let copied_bytes = match copy_res {
        Ok(n) if n <= max_bytes => n,
        Ok(_) => {
            let _ = fs::remove_file(&dest_path);
            return Err(SupervisorError::Protocol(format!(
                "DnD file `{}` exceeds remaining byte limit ({max_bytes} bytes)",
                host_file.display()
            )));
        }
        Err(err) => {
            let _ = fs::remove_file(&dest_path);
            return Err(io_err(
                format!("copy DnD file to `{}`", dest_path.display()),
                err,
            ));
        }
    };

    Ok((
        PathBuf::from(GUEST_GRANTS_DIR).join(&staged_name),
        copied_bytes,
    ))
}

/// Rewrites a host `text/uri-list` payload by staging regular `file://` targets read-only into
/// `grants_dir`, preserving `#` comments and non-`file://` URIs, and enforcing file/byte caps.
pub fn rewrite_dnd_uri_list(
    raw_uri_list: &[u8],
    grants_dir: &Path,
    max_files: usize,
    max_total_bytes: u64,
) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(raw_uri_list) else {
        return Vec::new();
    };

    let mut staged_files = 0usize;
    let mut total_bytes = 0u64;
    let mut out = String::new();

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            out.push_str(line);
            out.push_str("\r\n");
            continue;
        }
        if line.starts_with("file://") {
            let Some(host_path) = decode_file_uri(line) else {
                continue;
            };
            if staged_files >= max_files {
                continue;
            }
            let remaining = max_total_bytes.saturating_sub(total_bytes);
            if let Ok((guest_path, n)) = stage_granted_dnd_file(grants_dir, &host_path, remaining) {
                staged_files += 1;
                total_bytes = total_bytes.saturating_add(n);
                out.push_str(&encode_file_uri(&guest_path));
                out.push_str("\r\n");
            }
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }

    out.into_bytes()
}

fn parse_wl_header(msg_bytes: &[u8]) -> Option<(u32, u16, &[u8])> {
    if msg_bytes.len() < 8 {
        return None;
    }
    let obj_id = u32::from_ne_bytes(msg_bytes[0..4].try_into().ok()?);
    let word1 = u32::from_ne_bytes(msg_bytes[4..8].try_into().ok()?);
    let size = (word1 >> 16) as usize;
    let opcode = (word1 & 0xffff) as u16;
    if size < 8 || size % 4 != 0 || msg_bytes.len() != size {
        return None;
    }
    Some((obj_id, opcode, &msg_bytes[8..size]))
}

fn read_wl_u32(payload: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4).filter(|&e| e <= payload.len())?;
    let val = u32::from_ne_bytes(payload[*pos..end].try_into().ok()?);
    *pos = end;
    Some(val)
}

fn read_wl_string(payload: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_wl_u32(payload, pos)? as usize;
    if len == 0 {
        return Some(String::new());
    }
    let padded = len.checked_add(3).map(|n| n & !3)?;
    let end = pos.checked_add(padded).filter(|&e| e <= payload.len())?;
    let raw = &payload[*pos..*pos + len];
    let str_bytes = raw.strip_suffix(&[0]).unwrap_or(raw);
    let parsed = std::str::from_utf8(str_bytes).ok()?.to_owned();
    *pos = end;
    Some(parsed)
}

/// Tracks Wayland wire object IDs to identify active drag-and-drop `wl_data_offer::receive`
/// calls for `text/uri-list`.
#[derive(Debug, Default)]
pub struct DndWireTracker {
    registries: HashSet<u32>,
    ddm_global_name: Option<u32>,
    ddm_ids: HashSet<u32>,
    data_device_ids: HashSet<u32>,
    dnd_offers: HashSet<u32>,
}

impl DndWireTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe_c2s_message(&mut self, msg_bytes: &[u8]) {
        let Some((obj_id, op, payload)) = parse_wl_header(msg_bytes) else {
            return;
        };

        if obj_id == WL_DISPLAY_ID && op == WL_DISPLAY_OP_GET_REGISTRY {
            let mut pos = 0;
            if let Some(new_id) = read_wl_u32(payload, &mut pos)
                && new_id != 0
            {
                self.registries.insert(new_id);
            }
            return;
        }

        if self.registries.contains(&obj_id) && op == WL_REGISTRY_OP_BIND {
            let mut pos = 0;
            let Some(name) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            let Some(interface) = read_wl_string(payload, &mut pos) else {
                return;
            };
            let Some(_version) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            let Some(new_id) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            if interface == WL_DATA_DEVICE_MANAGER_INTERFACE
                && self.ddm_global_name.is_none_or(|g| g == name)
                && new_id != 0
            {
                self.ddm_ids.insert(new_id);
            }
            return;
        }

        if self.ddm_ids.contains(&obj_id) && op == WL_DATA_DEVICE_MANAGER_OP_GET_DATA_DEVICE {
            let mut pos = 0;
            let Some(new_id) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            let Some(_seat) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            if new_id != 0 {
                self.data_device_ids.insert(new_id);
            }
            return;
        }

        if self.dnd_offers.contains(&obj_id)
            && (op == WL_DATA_OFFER_OP_DESTROY || op == WL_DATA_OFFER_OP_FINISH)
        {
            self.dnd_offers.remove(&obj_id);
        }
    }

    pub fn observe_s2c_message(&mut self, msg_bytes: &[u8]) {
        let Some((obj_id, op, payload)) = parse_wl_header(msg_bytes) else {
            return;
        };

        if obj_id == WL_DISPLAY_ID && op == WL_DISPLAY_EVENT_DELETE_ID {
            let mut pos = 0;
            if let Some(deleted_id) = read_wl_u32(payload, &mut pos) {
                self.registries.remove(&deleted_id);
                self.ddm_ids.remove(&deleted_id);
                self.data_device_ids.remove(&deleted_id);
                self.dnd_offers.remove(&deleted_id);
            }
            return;
        }

        if self.registries.contains(&obj_id) && op == WL_REGISTRY_EVENT_GLOBAL {
            let mut pos = 0;
            let Some(name) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            let Some(interface) = read_wl_string(payload, &mut pos) else {
                return;
            };
            let Some(_version) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            if interface == WL_DATA_DEVICE_MANAGER_INTERFACE {
                self.ddm_global_name = Some(name);
            }
            return;
        }

        if self.data_device_ids.contains(&obj_id) && op == WL_DATA_DEVICE_EVENT_ENTER {
            let mut pos = 0;
            let Some(_serial) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            let Some(_surface) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            let Some(_x) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            let Some(_y) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            let Some(offer_id) = read_wl_u32(payload, &mut pos) else {
                return;
            };
            if offer_id != 0 {
                self.dnd_offers.insert(offer_id);
            }
        }
    }

    pub fn is_dnd_uri_list_receive(&self, msg_bytes: &[u8]) -> bool {
        let Some((obj_id, op, payload)) = parse_wl_header(msg_bytes) else {
            return false;
        };
        if op != WL_DATA_OFFER_OP_RECEIVE || !self.dnd_offers.contains(&obj_id) {
            return false;
        }
        let mut pos = 0;
        let Some(mime_type) = read_wl_string(payload, &mut pos) else {
            return false;
        };
        pos == payload.len() && mime_type == DND_MIME_TYPE_URI_LIST
    }
}

struct ActiveSlotGuard(Arc<AtomicUsize>);

impl ActiveSlotGuard {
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

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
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

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` succeeded and produced two distinct open file descriptors.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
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

        let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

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
        let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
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

fn send_all_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
    let mut sent = 0usize;
    let mut fds_sent = fds.is_empty();
    while sent < data.len() {
        let attached = if !fds_sent { fds } else { &[] };
        match send_with_fds(fd, &data[sent..], attached) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sendmsg wrote 0 bytes",
                ));
            }
            Ok(n) => {
                fds_sent = true;
                sent += n;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, PROXY_POLL_TIMEOUT_MS) };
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
    Ok(())
}

fn read_host_dnd_pipe(
    host_read_fd: RawFd,
    stop: &AtomicBool,
) -> Option<Vec<u8>> {
    let mut raw_uri_list = Vec::new();
    let deadline = Instant::now() + DND_READ_TIMEOUT;
    let mut chunk = [0u8; 4096];

    loop {
        if stop.load(Ordering::Acquire) {
            return None;
        }
        if raw_uri_list.len() >= MAX_DND_URI_LIST_BYTES {
            break;
        }
        let remaining = deadline.checked_duration_since(Instant::now())?;
        if remaining.is_zero() {
            return None;
        }

        let timeout_ms = remaining
            .min(Duration::from_millis(PROXY_POLL_TIMEOUT_MS as u64))
            .as_millis()
            .max(1) as i32;
        let mut pfd = libc::pollfd {
            fd: host_read_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if rc == 0 {
            continue;
        }

        if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0
            && (pfd.revents & libc::POLLIN) == 0
        {
            return None;
        }

        if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            loop {
                let cap_left = MAX_DND_URI_LIST_BYTES.saturating_sub(raw_uri_list.len());
                if cap_left == 0 {
                    return Some(raw_uri_list);
                }
                let to_read = cap_left.min(chunk.len());
                let n = unsafe {
                    libc::read(
                        host_read_fd,
                        chunk.as_mut_ptr().cast::<libc::c_void>(),
                        to_read,
                    )
                };
                if n > 0 {
                    raw_uri_list.extend_from_slice(&chunk[..n as usize]);
                } else if n == 0 {
                    return Some(raw_uri_list);
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        if (pfd.revents & libc::POLLHUP) != 0 {
                            return Some(raw_uri_list);
                        }
                        break;
                    }
                    return None;
                }
            }
        }
    }

    Some(raw_uri_list)
}

fn write_client_dnd_pipe(client_write_fd: RawFd, data: &[u8], stop: &AtomicBool) {
    let deadline = Instant::now() + DND_WRITE_TIMEOUT;
    let mut written = 0usize;

    while written < data.len() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }

        let timeout_ms = remaining
            .min(Duration::from_millis(PROXY_POLL_TIMEOUT_MS as u64))
            .as_millis()
            .max(1) as i32;
        let mut pfd = libc::pollfd {
            fd: client_write_fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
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
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            break;
        }
        if (pfd.revents & libc::POLLOUT) != 0 {
            loop {
                let slice = &data[written..];
                let n = unsafe {
                    libc::write(
                        client_write_fd,
                        slice.as_ptr().cast::<libc::c_void>(),
                        slice.len(),
                    )
                };
                if n > 0 {
                    written += n as usize;
                    if written >= data.len() {
                        break;
                    }
                } else if n == 0 {
                    return;
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    return;
                }
            }
        }
    }
}

fn spawn_dnd_rewrite_worker(
    host_read_fd: OwnedFd,
    client_write_fd: OwnedFd,
    grants_dir: PathBuf,
    active_transfers: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    let Some(transfer_guard) =
        ActiveSlotGuard::try_acquire(&active_transfers, MAX_CONCURRENT_DND_TRANSFERS)
    else {
        return;
    };

    let _ = thread::Builder::new()
        .name("microbox-wl-dnd-xfer".to_string())
        .spawn(move || {
            let _guard = transfer_guard;
            if set_nonblocking(host_read_fd.as_raw_fd()).is_err()
                || set_nonblocking(client_write_fd.as_raw_fd()).is_err()
            {
                return;
            }
            let Some(raw_uri_list) = read_host_dnd_pipe(host_read_fd.as_raw_fd(), &stop) else {
                return;
            };
            drop(host_read_fd);
            if stop.load(Ordering::Acquire) {
                return;
            }
            let rewritten = rewrite_dnd_uri_list(
                &raw_uri_list,
                &grants_dir,
                MAX_DND_FILES,
                MAX_DND_TOTAL_BYTES,
            );
            write_client_dnd_pipe(client_write_fd.as_raw_fd(), &rewritten, &stop);
            drop(client_write_fd);
        });
}

fn drain_wl_messages(parse_buf: &mut Vec<u8>, new_bytes: &[u8], mut on_msg: impl FnMut(&[u8])) {
    if parse_buf.len().saturating_add(new_bytes.len()) > MAX_PARSE_BUF_BYTES {
        parse_buf.clear();
        if new_bytes.len() > MAX_PARSE_BUF_BYTES {
            return;
        }
    }
    parse_buf.extend_from_slice(new_bytes);

    while parse_buf.len() >= 8 {
        let word1 = u32::from_ne_bytes(parse_buf[4..8].try_into().unwrap());
        let msg_len = (word1 >> 16) as usize;
        if msg_len < 8 || msg_len % 4 != 0 {
            parse_buf.clear();
            break;
        }
        if parse_buf.len() < msg_len {
            break;
        }
        on_msg(&parse_buf[..msg_len]);
        parse_buf.drain(..msg_len);
    }
}

fn run_client_proxy(
    client: UnixStream,
    upstream: UnixStream,
    grants_dir: PathBuf,
    stop: Arc<AtomicBool>,
    active_transfers: Arc<AtomicUsize>,
) {
    let client_fd = client.as_raw_fd();
    let upstream_fd = upstream.as_raw_fd();
    let mut tracker = DndWireTracker::new();
    let mut c2s_parse_buf = Vec::new();
    let mut s2c_parse_buf = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];

    while !stop.load(Ordering::Acquire) {
        let mut pfds = [
            libc::pollfd {
                fd: client_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: upstream_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, PROXY_POLL_TIMEOUT_MS) };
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

        let client_revents = pfds[0].revents;
        let upstream_revents = pfds[1].revents;
        if ((client_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
            && (client_revents & libc::POLLIN) == 0)
            || ((upstream_revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (upstream_revents & libc::POLLIN) == 0)
        {
            break;
        }

        if (client_revents & libc::POLLIN) != 0 {
            let Ok((n, fds)) = recv_with_fds(client_fd, &mut buf) else {
                break;
            };
            if n == 0 {
                break;
            }

            let mut matched_dnd_uri_receive = false;
            drain_wl_messages(&mut c2s_parse_buf, &buf[..n], |msg| {
                if tracker.is_dnd_uri_list_receive(msg) {
                    matched_dnd_uri_receive = true;
                }
                tracker.observe_c2s_message(msg);
            });

            if matched_dnd_uri_receive && fds.len() == 1 {
                let client_write_fd = fds.into_iter().next().unwrap();
                let Ok((host_read_fd, host_write_fd)) = create_cloexec_pipe() else {
                    break;
                };
                let send_res =
                    send_all_with_fds(upstream_fd, &buf[..n], &[host_write_fd.as_raw_fd()]);
                drop(host_write_fd);
                if send_res.is_err() {
                    break;
                }
                spawn_dnd_rewrite_worker(
                    host_read_fd,
                    client_write_fd,
                    grants_dir.clone(),
                    Arc::clone(&active_transfers),
                    Arc::clone(&stop),
                );
            } else {
                let raw_fds: Vec<RawFd> = fds.iter().map(|f| f.as_raw_fd()).collect();
                if send_all_with_fds(upstream_fd, &buf[..n], &raw_fds).is_err() {
                    break;
                }
            }
        }

        if (upstream_revents & libc::POLLIN) != 0 {
            let Ok((n, fds)) = recv_with_fds(upstream_fd, &mut buf) else {
                break;
            };
            if n == 0 {
                break;
            }

            drain_wl_messages(&mut s2c_parse_buf, &buf[..n], |msg| {
                tracker.observe_s2c_message(msg);
            });

            let raw_fds: Vec<RawFd> = fds.iter().map(|f| f.as_raw_fd()).collect();
            if send_all_with_fds(client_fd, &buf[..n], &raw_fds).is_err() {
                break;
            }
        }
    }
}

/// Host-side Wayland socket proxy that intercepts drag-and-drop `text/uri-list` transfers and
/// stages host `file://` targets read-only into `grants_dir`.
pub struct WaylandDndProxyGuard {
    proxy_sock: PathBuf,
    stop: Arc<AtomicBool>,
    active_transfers: Arc<AtomicUsize>,
    accept_thread: Option<JoinHandle<()>>,
}

impl WaylandDndProxyGuard {
    /// Binds `proxy_sock` (mode 0o600), spawns the host DnD proxy accept loop forwarding to
    /// `upstream_wl_sock`, and stages host `file://` DnD URIs read-only into `grants_dir`.
    pub fn start(
        upstream_wl_sock: &Path,
        proxy_sock: &Path,
        grants_dir: PathBuf,
    ) -> Result<Self, SupervisorError> {
        match fs::remove_file(proxy_sock) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(io_err(
                    format!(
                        "remove stale Wayland DnD proxy socket `{}`",
                        proxy_sock.display()
                    ),
                    err,
                ));
            }
        }

        let listener = UnixListener::bind(proxy_sock).map_err(|e| {
            io_err(
                format!("bind Wayland DnD proxy socket `{}`", proxy_sock.display()),
                e,
            )
        })?;
        let mut sock_guard = SocketPathGuard::new(proxy_sock.to_path_buf());

        fs::set_permissions(proxy_sock, Permissions::from_mode(0o600)).map_err(|e| {
            io_err(
                format!(
                    "set permissions on Wayland DnD proxy socket `{}`",
                    proxy_sock.display()
                ),
                e,
            )
        })?;
        listener
            .set_nonblocking(true)
            .map_err(|e| io_err("set Wayland DnD proxy listener nonblocking", e))?;

        let stop = Arc::new(AtomicBool::new(false));
        let active_transfers = Arc::new(AtomicUsize::new(0));
        let active_conns = Arc::new(AtomicUsize::new(0));

        let accept_stop = Arc::clone(&stop);
        let accept_transfers = Arc::clone(&active_transfers);
        let upstream_path = upstream_wl_sock.to_path_buf();

        let accept_thread = thread::Builder::new()
            .name("microbox-wl-dnd-accept".to_string())
            .spawn(move || {
                let listener_fd = listener.as_raw_fd();
                while !accept_stop.load(Ordering::Acquire) {
                    let mut pfd = libc::pollfd {
                        fd: listener_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&mut pfd, 1, PROXY_POLL_TIMEOUT_MS) };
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
                                let Some(conn_guard) = ActiveSlotGuard::try_acquire(
                                    &active_conns,
                                    MAX_CONCURRENT_WL_CONNS,
                                ) else {
                                    continue;
                                };
                                let Ok(upstream_stream) = UnixStream::connect(&upstream_path) else {
                                    continue;
                                };
                                let conn_grants = grants_dir.clone();
                                let conn_stop = Arc::clone(&accept_stop);
                                let conn_transfers = Arc::clone(&accept_transfers);
                                let _ = thread::Builder::new()
                                    .name("microbox-wl-dnd-conn".to_string())
                                    .spawn(move || {
                                        let _conn_guard = conn_guard;
                                        run_client_proxy(
                                            client_stream,
                                            upstream_stream,
                                            conn_grants,
                                            conn_stop,
                                            conn_transfers,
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
            .map_err(|e| io_err("spawn Wayland DnD proxy accept thread", e))?;

        sock_guard.disarm();
        Ok(Self {
            proxy_sock: proxy_sock.to_path_buf(),
            stop,
            active_transfers,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.proxy_sock
    }
}

impl Drop for WaylandDndProxyGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let deadline = Instant::now() + MAX_DROP_DRAIN_WAIT;
        while self.active_transfers.load(Ordering::Acquire) > 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            thread::sleep(remaining.min(Duration::from_millis(5)));
        }
        let _ = fs::remove_file(&self.proxy_sock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "microbox-dnd-test-{prefix}-{}-{seq}",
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

    fn push_wl_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_ne_bytes());
    }

    fn push_wl_string(buf: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        let len_with_nul = (bytes.len() + 1) as u32;
        push_wl_u32(buf, len_with_nul);
        buf.extend_from_slice(bytes);
        buf.push(0);
        let pad = (4 - ((bytes.len() + 1) % 4)) % 4;
        buf.extend(std::iter::repeat_n(0u8, pad));
    }

    fn encode_wl_msg(obj_id: u32, opcode: u16, payload: &[u8]) -> Vec<u8> {
        let size = (8 + payload.len()) as u16;
        let mut out = Vec::with_capacity(8 + payload.len());
        push_wl_u32(&mut out, obj_id);
        push_wl_u32(&mut out, (u32::from(size) << 16) | u32::from(opcode));
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn stage_dnd_uri_list_stages_regular_files_read_only_and_skips_dirs_symlinks_and_caps() {
        assert_eq!(
            encode_file_uri(Path::new("/tmp/my file.txt")),
            "file:///tmp/my%20file.txt"
        );

        let tmp = TempDir::new("stage-uri-list");
        let host_dir = tmp.path().join("host");
        let sub_dir = host_dir.join("subdir");
        let grants_dir = tmp.path().join("grants");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&grants_dir).unwrap();

        let file_one = host_dir.join("my file.txt");
        let file_two = host_dir.join("second.bin");
        let file_three = host_dir.join("over_count.txt");
        let file_too_big = host_dir.join("too_big.bin");
        fs::write(&file_one, b"hello dnd").unwrap();
        fs::write(&file_two, b"1234567890").unwrap();
        fs::write(&file_three, b"x").unwrap();
        fs::write(&file_too_big, vec![b'a'; 100]).unwrap();

        let symlink_path = host_dir.join("link.txt");
        symlink(&file_one, &symlink_path).unwrap();

        let raw = format!(
            "# drag comment\r\n\
             {}\r\n\
             {}\r\n\
             {}\r\n\
             {}\r\n\
             https://example.com/item?a=1\r\n\
             {}\r\n\
             {}\r\n",
            encode_file_uri(&file_one),
            encode_file_uri(&sub_dir),
            encode_file_uri(&symlink_path),
            encode_file_uri(&file_too_big),
            encode_file_uri(&file_two),
            encode_file_uri(&file_three),
        );
        assert!(raw.contains("my%20file.txt"));

        // max_files = 2, max_total_bytes = 25:
        // - file_one (9 bytes) -> staged (total 9)
        // - sub_dir -> skipped
        // - symlink_path -> skipped
        // - file_too_big (100 bytes > remaining 16) -> skipped
        // - https://example.com/item?a=1 -> preserved
        // - file_two (10 bytes <= remaining 16) -> staged (total 19)
        // - file_three -> skipped because staged_files == max_files (2)
        let rewritten = rewrite_dnd_uri_list(raw.as_bytes(), &grants_dir, 2, 25);
        let rewritten_str = std::str::from_utf8(&rewritten).expect("valid utf-8");
        let lines: Vec<&str> = rewritten_str.split("\r\n").filter(|l| !l.is_empty()).collect();

        assert_eq!(lines.len(), 4, "unexpected lines: {lines:?}");
        assert_eq!(lines[0], "# drag comment");
        assert!(lines[1].starts_with("file:///run/microbox-grants/"));
        assert!(lines[1].ends_with("-my_file.txt"));
        assert_eq!(lines[2], "https://example.com/item?a=1");
        assert!(lines[3].starts_with("file:///run/microbox-grants/"));
        assert!(lines[3].ends_with("-second.bin"));

        let staged_one_name = lines[1].rsplit('/').next().unwrap();
        assert_eq!(staged_one_name.split('-').next().unwrap().len(), 16);
        let staged_one_host = grants_dir.join(staged_one_name);
        assert_eq!(fs::read(&staged_one_host).unwrap(), b"hello dnd");
        let mode_one = fs::metadata(&staged_one_host).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_one, 0o400);

        let staged_two_name = lines[3].rsplit('/').next().unwrap();
        assert_eq!(staged_two_name.split('-').next().unwrap().len(), 16);
        let staged_two_host = grants_dir.join(staged_two_name);
        assert_eq!(fs::read(&staged_two_host).unwrap(), b"1234567890");
        let mode_two = fs::metadata(&staged_two_host).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_two, 0o400);

        // Exactly two staged files in grants_dir (no leftover partial files).
        assert_eq!(fs::read_dir(&grants_dir).unwrap().count(), 2);
    }

    #[test]
    fn dnd_wire_tracker_identifies_active_dnd_uri_list_receive_only() {
        let mut tracker = DndWireTracker::new();

        // 1. C->S wl_display::get_registry(new_id=2)
        let mut p = Vec::new();
        push_wl_u32(&mut p, 2);
        tracker.observe_c2s_message(&encode_wl_msg(1, 1, &p));

        // 2. S->C wl_registry::global(name=7, "wl_data_device_manager", version=3)
        p.clear();
        push_wl_u32(&mut p, 7);
        push_wl_string(&mut p, "wl_data_device_manager");
        push_wl_u32(&mut p, 3);
        tracker.observe_s2c_message(&encode_wl_msg(2, 0, &p));

        // 3. C->S wl_registry::bind(name=7, "wl_data_device_manager", version=3, new_id=3)
        p.clear();
        push_wl_u32(&mut p, 7);
        push_wl_string(&mut p, "wl_data_device_manager");
        push_wl_u32(&mut p, 3);
        push_wl_u32(&mut p, 3);
        tracker.observe_c2s_message(&encode_wl_msg(2, 0, &p));

        // 4. C->S wl_data_device_manager::get_data_device(new_id=4, seat=10)
        p.clear();
        push_wl_u32(&mut p, 4);
        push_wl_u32(&mut p, 10);
        tracker.observe_c2s_message(&encode_wl_msg(3, 1, &p));

        // 5. S->C wl_data_device::enter(serial=1, surface=20, x=0, y=0, offer_id=0xff000001)
        let dnd_offer_id = 0xff00_0001;
        p.clear();
        push_wl_u32(&mut p, 1);
        push_wl_u32(&mut p, 20);
        push_wl_u32(&mut p, 0);
        push_wl_u32(&mut p, 0);
        push_wl_u32(&mut p, dnd_offer_id);
        tracker.observe_s2c_message(&encode_wl_msg(4, 1, &p));

        // Clipboard offer (via selection op 5, not enter op 1) must not be tracked.
        let clip_offer_id = 0xff00_0002;
        p.clear();
        push_wl_u32(&mut p, clip_offer_id);
        tracker.observe_s2c_message(&encode_wl_msg(4, 5, &p));

        // 6. C->S wl_data_offer::set_actions (op 4) must NOT remove dnd_offer_id.
        p.clear();
        push_wl_u32(&mut p, 1);
        push_wl_u32(&mut p, 1);
        tracker.observe_c2s_message(&encode_wl_msg(dnd_offer_id, 4, &p));

        let mut recv_uri = Vec::new();
        push_wl_string(&mut recv_uri, "text/uri-list");
        let recv_uri_msg = encode_wl_msg(dnd_offer_id, 1, &recv_uri);
        assert!(tracker.is_dnd_uri_list_receive(&recv_uri_msg));

        let mut recv_plain = Vec::new();
        push_wl_string(&mut recv_plain, "text/plain");
        assert!(!tracker.is_dnd_uri_list_receive(&encode_wl_msg(dnd_offer_id, 1, &recv_plain)));

        // Non-DnD clipboard offer must return false even for text/uri-list.
        assert!(!tracker.is_dnd_uri_list_receive(&encode_wl_msg(clip_offer_id, 1, &recv_uri)));

        // 7. C->S wl_data_offer::finish (op 3) removes the offer.
        tracker.observe_c2s_message(&encode_wl_msg(dnd_offer_id, 3, &[]));
        assert!(!tracker.is_dnd_uri_list_receive(&recv_uri_msg));

        // Re-enter with a second offer and verify destroy (op 2) also removes it.
        let dnd_offer_2 = 0xff00_0003;
        p.clear();
        push_wl_u32(&mut p, 2);
        push_wl_u32(&mut p, 20);
        push_wl_u32(&mut p, 0);
        push_wl_u32(&mut p, 0);
        push_wl_u32(&mut p, dnd_offer_2);
        tracker.observe_s2c_message(&encode_wl_msg(4, 1, &p));

        let recv_uri_msg_2 = encode_wl_msg(dnd_offer_2, 1, &recv_uri);
        assert!(tracker.is_dnd_uri_list_receive(&recv_uri_msg_2));

        tracker.observe_c2s_message(&encode_wl_msg(dnd_offer_2, 2, &[]));
        assert!(!tracker.is_dnd_uri_list_receive(&recv_uri_msg_2));
    }

    fn recv_next_wl_msg(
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
                assert!(size >= 8 && size % 4 == 0, "invalid msg size {size}");
                if read_buf.len() >= size {
                    let payload = read_buf[8..size].to_vec();
                    read_buf.drain(..size);
                    return (obj_id, opcode, payload);
                }
            }

            let mut chunk = [0u8; 4096];
            let (n, fds) = recv_with_fds(stream.as_raw_fd(), &mut chunk).expect("recv_with_fds");
            assert!(n > 0, "unexpected EOF on Wayland test socket");
            read_buf.extend_from_slice(&chunk[..n]);
            fds_out.extend(fds);
        }
    }

    #[test]
    fn wayland_dnd_proxy_intercepts_and_rewrites_dnd_file_uri_end_to_end() {
        let tmp = TempDir::new("e2e");
        let host_sock = tmp.path().join("host-wl.sock");
        let proxy_sock = tmp.path().join("proxy-wl.sock");
        let grants_dir = tmp.path().join("grants");
        fs::create_dir_all(&grants_dir).unwrap();

        let host_file = tmp.path().join("secret doc.txt");
        fs::write(&host_file, b"top-secret-dnd-payload").unwrap();

        let server_listener = UnixListener::bind(&host_sock).expect("bind mock host socket");
        let guard = WaylandDndProxyGuard::start(&host_sock, &proxy_sock, grants_dir.clone())
            .expect("start WaylandDndProxyGuard");
        assert_eq!(
            fs::metadata(guard.socket_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let expected_host_uri_list = format!("{}\r\nhttps://example.com\r\n", encode_file_uri(&host_file));
        let server_handle = thread::spawn(move || {
            let (server_stream, _) = server_listener.accept().expect("accept upstream");
            let mut s_buf = Vec::new();
            let mut s_fds = Vec::new();

            // 1. wl_display::get_registry(new_id=2)
            let (obj, op, p) = recv_next_wl_msg(&server_stream, &mut s_buf, &mut s_fds);
            assert_eq!((obj, op), (1, 1));
            assert_eq!(u32::from_ne_bytes(p[0..4].try_into().unwrap()), 2);

            // 2. S->C wl_registry::global(name=7, "wl_data_device_manager", version=3)
            let mut p = Vec::new();
            push_wl_u32(&mut p, 7);
            push_wl_string(&mut p, "wl_data_device_manager");
            push_wl_u32(&mut p, 3);
            send_all_with_fds(server_stream.as_raw_fd(), &encode_wl_msg(2, 0, &p), &[]).unwrap();

            // 3. C->S wl_registry::bind(name=7, "wl_data_device_manager", version=3, new_id=3)
            let (obj, op, _) = recv_next_wl_msg(&server_stream, &mut s_buf, &mut s_fds);
            assert_eq!((obj, op), (2, 0));

            // 4. C->S wl_data_device_manager::get_data_device(new_id=4, seat=10)
            let (obj, op, _) = recv_next_wl_msg(&server_stream, &mut s_buf, &mut s_fds);
            assert_eq!((obj, op), (3, 1));

            // 5. S->C wl_data_device::enter(serial=1, surface=20, x=0, y=0, offer_id=0xff000001)
            let dnd_offer_id = 0xff00_0001u32;
            let mut p = Vec::new();
            push_wl_u32(&mut p, 1);
            push_wl_u32(&mut p, 20);
            push_wl_u32(&mut p, 0);
            push_wl_u32(&mut p, 0);
            push_wl_u32(&mut p, dnd_offer_id);
            send_all_with_fds(server_stream.as_raw_fd(), &encode_wl_msg(4, 1, &p), &[]).unwrap();

            // 6. Coalesced set_actions (op 4) + receive("text/uri-list", fd) + wl_display::sync
            let (obj, op, _) = recv_next_wl_msg(&server_stream, &mut s_buf, &mut s_fds);
            assert_eq!((obj, op), (dnd_offer_id, 4));
            let (obj, op, p) = recv_next_wl_msg(&server_stream, &mut s_buf, &mut s_fds);
            assert_eq!((obj, op), (dnd_offer_id, 1));
            let mut pos = 0;
            assert_eq!(read_wl_string(&p, &mut pos).as_deref(), Some("text/uri-list"));
            let (obj, op, p) = recv_next_wl_msg(&server_stream, &mut s_buf, &mut s_fds);
            assert_eq!((obj, op), (1, 0));
            assert_eq!(u32::from_ne_bytes(p[0..4].try_into().unwrap()), 5);

            assert_eq!(s_fds.len(), 1);
            let mut host_pipe = File::from(s_fds.remove(0));
            host_pipe
                .write_all(expected_host_uri_list.as_bytes())
                .expect("write host uri list to pipe");
            drop(host_pipe);

            // 7. Non-DnD offer receive("text/plain", fd) passes through untouched.
            let (obj, op, p) = recv_next_wl_msg(&server_stream, &mut s_buf, &mut s_fds);
            assert_eq!((obj, op), (0xff00_0002, 1));
            let mut pos = 0;
            assert_eq!(read_wl_string(&p, &mut pos).as_deref(), Some("text/plain"));
            assert_eq!(s_fds.len(), 1);
            let mut plain_pipe = File::from(s_fds.remove(0));
            plain_pipe
                .write_all(b"raw-plain-text-unchanged")
                .expect("write plain text to pipe");
            drop(plain_pipe);
        });

        let client = UnixStream::connect(guard.socket_path()).expect("connect proxy socket");
        let mut c_buf = Vec::new();
        let mut c_fds = Vec::new();

        // 1. get_registry(new_id=2)
        let mut p = Vec::new();
        push_wl_u32(&mut p, 2);
        send_all_with_fds(client.as_raw_fd(), &encode_wl_msg(1, 1, &p), &[]).unwrap();

        // 2. Receive wl_registry::global
        let (obj, op, _) = recv_next_wl_msg(&client, &mut c_buf, &mut c_fds);
        assert_eq!((obj, op), (2, 0));

        // 3. bind(name=7, "wl_data_device_manager", version=3, new_id=3)
        p.clear();
        push_wl_u32(&mut p, 7);
        push_wl_string(&mut p, "wl_data_device_manager");
        push_wl_u32(&mut p, 3);
        push_wl_u32(&mut p, 3);
        send_all_with_fds(client.as_raw_fd(), &encode_wl_msg(2, 0, &p), &[]).unwrap();

        // 4. get_data_device(new_id=4, seat=10)
        p.clear();
        push_wl_u32(&mut p, 4);
        push_wl_u32(&mut p, 10);
        send_all_with_fds(client.as_raw_fd(), &encode_wl_msg(3, 1, &p), &[]).unwrap();

        // 5. Wait for wl_data_device::enter(offer_id=0xff000001)
        let (obj, op, _) = recv_next_wl_msg(&client, &mut c_buf, &mut c_fds);
        assert_eq!((obj, op), (4, 1));

        // 6. Send coalesced set_actions + receive("text/uri-list", fd) + wl_display::sync
        let dnd_offer_id = 0xff00_0001u32;
        let (client_read_fd, client_write_fd) = create_cloexec_pipe().expect("pipe2");
        let mut coalesced = Vec::new();
        p.clear();
        push_wl_u32(&mut p, 1);
        push_wl_u32(&mut p, 1);
        coalesced.extend_from_slice(&encode_wl_msg(dnd_offer_id, 4, &p));

        p.clear();
        push_wl_string(&mut p, "text/uri-list");
        coalesced.extend_from_slice(&encode_wl_msg(dnd_offer_id, 1, &p));

        p.clear();
        push_wl_u32(&mut p, 5);
        coalesced.extend_from_slice(&encode_wl_msg(1, 0, &p));

        send_all_with_fds(
            client.as_raw_fd(),
            &coalesced,
            &[client_write_fd.as_raw_fd()],
        )
        .unwrap();
        drop(client_write_fd);

        let mut rewritten = Vec::new();
        File::from(client_read_fd)
            .read_to_end(&mut rewritten)
            .expect("read rewritten uri list");
        let rewritten_str = std::str::from_utf8(&rewritten).expect("valid utf-8");
        let lines: Vec<&str> = rewritten_str.split("\r\n").collect();
        assert_eq!(lines.len(), 3, "unexpected rewritten output: {rewritten_str:?}");
        assert!(lines[0].starts_with("file:///run/microbox-grants/"));
        assert!(lines[0].ends_with("-secret_doc.txt"));
        assert_eq!(lines[1], "https://example.com");
        assert_eq!(lines[2], "");

        let staged_name = lines[0].rsplit('/').next().unwrap();
        assert_eq!(staged_name.split('-').next().unwrap().len(), 16);
        let staged_host_path = grants_dir.join(staged_name);
        assert_eq!(
            fs::read(&staged_host_path).unwrap(),
            b"top-secret-dnd-payload"
        );
        assert_eq!(
            fs::metadata(&staged_host_path).unwrap().permissions().mode() & 0o777,
            0o400
        );

        // 7. Non-DnD offer receive("text/plain", fd)
        let (plain_read_fd, plain_write_fd) = create_cloexec_pipe().expect("pipe2");
        p.clear();
        push_wl_string(&mut p, "text/plain");
        send_all_with_fds(
            client.as_raw_fd(),
            &encode_wl_msg(0xff00_0002, 1, &p),
            &[plain_write_fd.as_raw_fd()],
        )
        .unwrap();
        drop(plain_write_fd);

        let mut plain_out = Vec::new();
        File::from(plain_read_fd)
            .read_to_end(&mut plain_out)
            .expect("read plain payload");
        assert_eq!(plain_out, b"raw-plain-text-unchanged");

        drop(client);
        server_handle.join().expect("server thread join");
        drop(guard);
        assert!(!proxy_sock.exists(), "proxy socket should be unlinked on Drop");
    }
}
