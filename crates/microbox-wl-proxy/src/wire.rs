use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::{Arc, Mutex};

use crate::virtgpu::{
    CROSS_DOMAIN_ID_TYPE_READ_PIPE, CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB,
    CROSS_DOMAIN_ID_TYPE_WRITE_PIPE, CROSS_DOMAIN_MAX_IDENTIFIERS,
    CROSS_DOMAIN_MAX_READ_WRITE_SIZE, CROSS_DOMAIN_MAX_SEND_RECV_SIZE,
    CROSS_DOMAIN_PIPE_READ_START, CrossDomainContext, CrossDomainReceive, HostBlob, ImportedDmabuf,
};

pub const ALLOWED_GLOBALS: &[&str] = &[
    "wl_compositor",
    "wl_subcompositor",
    "wl_shm",
    "xdg_wm_base",
    "zxdg_decoration_manager_v1",
    "wl_seat",
    "wl_output",
    "wl_fixes",
    "zwp_linux_dmabuf_v1",
    "wp_viewporter",
    "wp_fractional_scale_manager_v1",
    "wp_cursor_shape_manager_v1",
    "zwp_text_input_manager_v3",
    "xdg_activation_v1",
    "zwp_idle_inhibit_manager_v1",
    "zwp_pointer_gestures_v1",
    "wp_single_pixel_buffer_manager_v1",
    "xdg_wm_dialog_v1",
    "wp_presentation",
    "zwp_pointer_constraints_v1",
    "zwp_relative_pointer_manager_v1",
];

const PROXY_ID_START: u32 = 0xfe00_0000;
const PROXY_ID_MAX: u32 = 0xfeff_ffff;
const MAX_READ_PIPE_BUFFER: usize = 16 * 1024 * 1024;
const DRM_FORMAT_MOD_LINEAR: u64 = 0;
const DRM_FORMAT_MOD_INVALID: u64 = 0x00ff_ffff_ffff_ffff;

fn is_allowed_dmabuf_modifier(modifier: u64) -> bool {
    modifier == DRM_FORMAT_MOD_LINEAR || modifier == DRM_FORMAT_MOD_INVALID
}

fn allowed_dmabuf_format_table_indices(table_bytes: &[u8]) -> HashSet<u16> {
    let mut allowed = HashSet::new();
    for (idx, entry) in table_bytes.chunks_exact(16).enumerate() {
        let Ok(idx_u16) = u16::try_from(idx) else {
            break;
        };
        let modifier = u64::from_ne_bytes(entry[8..16].try_into().unwrap());
        if is_allowed_dmabuf_modifier(modifier) {
            allowed.insert(idx_u16);
        }
    }
    allowed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardPolicy {
    FocusedPaste,
    Bidirectional,
    Disabled,
}

pub fn is_allowed_global(interface: &str, policy: ClipboardPolicy) -> bool {
    ALLOWED_GLOBALS.contains(&interface)
        || (policy != ClipboardPolicy::Disabled
            && matches!(
                interface,
                "wl_data_device_manager" | "zwp_primary_selection_device_manager_v1"
            ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WlMsg {
    pub obj_id: u32,
    pub opcode: u16,
    pub payload: Vec<u8>,
}

pub fn parse_wl_messages(buf: &mut Vec<u8>) -> io::Result<Vec<WlMsg>> {
    let mut msgs = Vec::new();
    let mut offset = 0usize;
    while buf.len() - offset >= 8 {
        let obj_id = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap());
        let size_op = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().unwrap());
        let opcode = (size_op & 0xffff) as u16;
        let size = (size_op >> 16) as usize;
        if size < 8 || size % 4 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid wayland message size {size}"),
            ));
        }
        if buf.len() - offset < size {
            break;
        }
        let payload = buf[offset + 8..offset + size].to_vec();
        msgs.push(WlMsg {
            obj_id,
            opcode,
            payload,
        });
        offset += size;
    }
    if offset > 0 {
        buf.drain(..offset);
    }
    Ok(msgs)
}

pub fn encode_wl_message(msg: &WlMsg, out: &mut Vec<u8>) {
    let size = 8 + msg.payload.len();
    let size_op = ((size as u32) << 16) | (msg.opcode as u32);
    out.extend_from_slice(&msg.obj_id.to_ne_bytes());
    out.extend_from_slice(&size_op.to_ne_bytes());
    out.extend_from_slice(&msg.payload);
}

pub fn recv_unix_with_fds(
    fd: RawFd,
    buf: &mut [u8],
    fds_out: &mut VecDeque<OwnedFd>,
) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = [0u64; 64];

    let n = loop {
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = size_of::<[u64; 64]>() as _;

        let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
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

        fds_out.extend(received_fds);
        break rc as usize;
    };

    Ok(n)
}

pub fn send_unix_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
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

pub fn send_all_unix_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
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

pub trait ShmBlob: 'static {
    fn res_handle(&self) -> u32;
    fn bo_handle(&self) -> u32;
    fn logical_size(&self) -> usize;
    fn write_bytes(&self, offset: usize, src: &[u8]) -> io::Result<()>;
    fn read_bytes(&self) -> &[u8];
}

impl ShmBlob for HostBlob {
    fn res_handle(&self) -> u32 {
        self.res_handle
    }

    fn bo_handle(&self) -> u32 {
        self.bo_handle
    }

    fn logical_size(&self) -> usize {
        self.logical_size
    }

    fn write_bytes(&self, offset: usize, src: &[u8]) -> io::Result<()> {
        HostBlob::write_bytes(self, offset, src)
    }

    fn read_bytes(&self) -> &[u8] {
        HostBlob::as_slice(self)
    }
}

pub trait CrossDomainTransport {
    type Blob: ShmBlob;
    fn create_shm_blob(&self, size: usize) -> io::Result<Self::Blob>;
    fn import_blob(&self, item_id: u32, size: usize) -> io::Result<Self::Blob>;
    fn import_dmabuf_fd(&self, dmabuf_fd: RawFd) -> io::Result<ImportedDmabuf>;
    fn close_gem_handle(&self, bo_handle: u32);
    fn send_wl(
        &self,
        data: &[u8],
        identifiers: &[(u32, u32, u32)],
        bo_handles: &[u32],
    ) -> io::Result<()>;
    fn write_pipe(&self, identifier: u32, data: &[u8], hang_up: bool) -> io::Result<()>;
}

impl CrossDomainTransport for CrossDomainContext {
    type Blob = HostBlob;

    fn create_shm_blob(&self, size: usize) -> io::Result<HostBlob> {
        self.create_host_shm_blob(size)
    }

    fn import_blob(&self, item_id: u32, size: usize) -> io::Result<HostBlob> {
        self.import_host_blob(item_id, size)
    }

    fn import_dmabuf_fd(&self, dmabuf_fd: RawFd) -> io::Result<ImportedDmabuf> {
        CrossDomainContext::import_dmabuf_fd(self, dmabuf_fd)
    }

    fn close_gem_handle(&self, bo_handle: u32) {
        CrossDomainContext::close_gem_handle(self, bo_handle);
    }

    fn send_wl(
        &self,
        data: &[u8],
        identifiers: &[(u32, u32, u32)],
        bo_handles: &[u32],
    ) -> io::Result<()> {
        self.send_wayland(data, identifiers, bo_handles)
    }

    fn write_pipe(&self, identifier: u32, data: &[u8], hang_up: bool) -> io::Result<()> {
        CrossDomainContext::write_pipe(self, identifier, data, hang_up)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjectKind {
    Display,
    Registry,
    Compositor,
    Surface,
    Shm,
    ShmPool,
    Buffer,
    Seat,
    Keyboard,
    LinuxDmabuf,
    LinuxBufferParams,
    LinuxDmabufFeedback,
    DataDeviceManager,
    DataDevice,
    DataOffer,
    DataSource,
    PrimarySelectionManager,
    PrimarySelectionDevice,
    PrimarySelectionOffer,
    PrimarySelectionSource,
    Other,
}

struct GuestMap {
    ptr: *mut u8,
    len: usize,
}

impl GuestMap {
    fn new(fd: RawFd, len: usize) -> io::Result<Self> {
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "guest shm mapping length must be non-zero",
            ));
        }
        let mut st: libc::stat = unsafe { zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if st.st_size < 0 || (st.st_size as u64) < (len as u64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "guest shm backing fd is smaller than requested mapping length",
            ));
        }
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ptr: ptr.cast::<u8>(),
            len,
        })
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl Drop for GuestMap {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.len);
            }
        }
    }
}

struct ShmPoolState<B: ShmBlob> {
    shm_id: u32,
    host_pool_id: u32,
    guest_fd: OwnedFd,
    guest_map: GuestMap,
    host_blob: Arc<B>,
    size: usize,
}

struct BufferState<B: ShmBlob> {
    pool: Arc<Mutex<ShmPoolState<B>>>,
    host_blob: Arc<B>,
    offset: usize,
    byte_len: usize,
}

#[derive(Default)]
struct SurfaceState {
    attached_buffer: Option<u32>,
}

struct TransientBoGuard<'a, T: CrossDomainTransport> {
    transport: &'a T,
    handles: Vec<u32>,
}

impl<'a, T: CrossDomainTransport> TransientBoGuard<'a, T> {
    fn new(transport: &'a T) -> Self {
        Self {
            transport,
            handles: Vec::new(),
        }
    }

    fn push(&mut self, bo_handle: u32) {
        self.handles.push(bo_handle);
    }
}

impl<T: CrossDomainTransport> Drop for TransientBoGuard<'_, T> {
    fn drop(&mut self) {
        self.handles.sort_unstable();
        self.handles.dedup();
        for &h in &self.handles {
            self.transport.close_gem_handle(h);
        }
    }
}

struct OutgoingMsg<B: ShmBlob> {
    bytes: Vec<u8>,
    identifier: Option<(u32, u32, u32)>,
    bo_handle: Option<u32>,
    _keepalive: Option<Arc<B>>,
}

pub struct HostOutChunk {
    pub bytes: Vec<u8>,
    pub fd: Option<OwnedFd>,
}

struct PendingReadPipe {
    fd: OwnedFd,
    pending: VecDeque<u8>,
    hang_up: bool,
}

pub struct ProxyState<B: ShmBlob = HostBlob> {
    clipboard_policy: ClipboardPolicy,
    objects: HashMap<u32, ObjectKind>,
    pools: HashMap<u32, Arc<Mutex<ShmPoolState<B>>>>,
    buffers: HashMap<u32, BufferState<B>>,
    surfaces: HashMap<u32, SurfaceState>,
    focused_keyboards: HashSet<u32>,
    dnd_offers: HashMap<u32, u32>,
    next_proxy_id: u32,
    next_read_pipe_id: u32,
    read_pipes: HashMap<u32, PendingReadPipe>,
    write_pipes: HashMap<RawFd, (u32, OwnedFd)>,
    suppressed_delete_ids: HashSet<u32>,
    proxy_pool_to_client_id: HashMap<u32, u32>,
    dmabuf_feedback_allowed_indices: HashMap<u32, HashSet<u16>>,
    host_buf: Vec<u8>,
    host_ids: VecDeque<(u32, u32, u32)>,
}

impl<B: ShmBlob> Default for ProxyState<B> {
    fn default() -> Self {
        Self::new(ClipboardPolicy::FocusedPaste)
    }
}

impl<B: ShmBlob> ProxyState<B> {
    pub fn new(clipboard_policy: ClipboardPolicy) -> Self {
        let mut objects = HashMap::new();
        objects.insert(1, ObjectKind::Display);
        Self {
            clipboard_policy,
            objects,
            pools: HashMap::new(),
            buffers: HashMap::new(),
            surfaces: HashMap::new(),
            focused_keyboards: HashSet::new(),
            dnd_offers: HashMap::new(),
            next_proxy_id: PROXY_ID_START,
            next_read_pipe_id: CROSS_DOMAIN_PIPE_READ_START,
            read_pipes: HashMap::new(),
            write_pipes: HashMap::new(),
            suppressed_delete_ids: HashSet::new(),
            proxy_pool_to_client_id: HashMap::new(),
            dmabuf_feedback_allowed_indices: HashMap::new(),
            host_buf: Vec::new(),
            host_ids: VecDeque::new(),
        }
    }

    fn alloc_read_pipe_id(&mut self) -> u32 {
        self.next_read_pipe_id = if self.next_read_pipe_id == u32::MAX {
            CROSS_DOMAIN_PIPE_READ_START + 1
        } else {
            self.next_read_pipe_id + 1
        };
        self.next_read_pipe_id
    }

    fn alloc_proxy_id(&mut self) -> io::Result<u32> {
        let id = self.next_proxy_id;
        if id > PROXY_ID_MAX {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "proxy object ID space exhausted",
            ));
        }
        self.next_proxy_id = id + 1;
        Ok(id)
    }

    pub fn handle_client_data<T: CrossDomainTransport<Blob = B>>(
        &mut self,
        transport: &T,
        buf: &mut Vec<u8>,
        client_fds: &mut VecDeque<OwnedFd>,
    ) -> io::Result<()> {
        let msgs = parse_wl_messages(buf)?;
        if msgs.is_empty() {
            return Ok(());
        }

        let mut transient_bos = TransientBoGuard::new(transport);
        let mut outgoing: Vec<OutgoingMsg<B>> = Vec::with_capacity(msgs.len());
        for mut msg in msgs {
            let kind = self.objects.get(&msg.obj_id).copied();
            match (kind, msg.opcode) {
                (Some(ObjectKind::Display), 0) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::Other);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Display), 1) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::Registry);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Registry), 0) => {
                    let (_name, next) = (read_u32(&msg.payload, 0)?, 4usize);
                    let (interface, next) = read_wl_string(&msg.payload, next)?;
                    let (_version, next) = (read_u32(&msg.payload, next)?, next + 4);
                    let new_id = read_u32(&msg.payload, next)?;
                    if !is_allowed_global(interface, self.clipboard_policy) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("disallowed Wayland global bind: {interface}"),
                        ));
                    }
                    let obj_kind = match interface {
                        "wl_compositor" => ObjectKind::Compositor,
                        "wl_shm" => ObjectKind::Shm,
                        "wl_seat" => ObjectKind::Seat,
                        "zwp_linux_dmabuf_v1" => ObjectKind::LinuxDmabuf,
                        "wl_data_device_manager" => ObjectKind::DataDeviceManager,
                        "zwp_primary_selection_device_manager_v1" => {
                            ObjectKind::PrimarySelectionManager
                        }
                        _ => ObjectKind::Other,
                    };
                    self.objects.insert(new_id, obj_kind);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Compositor), 0) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::Surface);
                    self.surfaces.insert(new_id, SurfaceState::default());
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Compositor), 1) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::Other);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Seat), 0) | (Some(ObjectKind::Seat), 2) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::Other);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Seat), 1) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::Keyboard);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Keyboard), 0) => {
                    self.focused_keyboards.remove(&msg.obj_id);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::DataDeviceManager), 0) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::DataSource);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::DataDeviceManager), 1) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::DataDevice);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::DataDevice), 2) => {
                    self.dnd_offers.remove(&msg.obj_id);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::PrimarySelectionManager), 0) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects
                        .insert(new_id, ObjectKind::PrimarySelectionSource);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::PrimarySelectionManager), 1) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects
                        .insert(new_id, ObjectKind::PrimarySelectionDevice);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::DataOffer), 1) => {
                    let allowed = self.is_data_offer_receive_allowed(msg.obj_id);
                    self.handle_offer_receive(&msg, client_fds, allowed, &mut outgoing)?;
                }
                (Some(ObjectKind::DataOffer), 2) => {
                    self.objects.remove(&msg.obj_id);
                    self.dnd_offers.retain(|_, &mut id| id != msg.obj_id);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::DataOffer), 3) => {
                    self.dnd_offers.retain(|_, &mut id| id != msg.obj_id);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::PrimarySelectionOffer), 0) => {
                    let allowed = self.is_primary_offer_receive_allowed();
                    self.handle_offer_receive(&msg, client_fds, allowed, &mut outgoing)?;
                }
                (Some(ObjectKind::PrimarySelectionOffer), 1) => {
                    self.objects.remove(&msg.obj_id);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Shm), 0) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    let size_i32 = read_i32(&msg.payload, 4)?;
                    let size = parse_positive_usize(size_i32, "wl_shm::create_pool size")?;
                    let size_u32 = u32::try_from(size).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "pool size exceeds u32")
                    })?;
                    let guest_fd = client_fds.pop_front().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing FD for wl_shm::create_pool",
                        )
                    })?;
                    let guest_map = GuestMap::new(guest_fd.as_raw_fd(), size)?;
                    let host_blob = Arc::new(transport.create_shm_blob(size)?);
                    host_blob.write_bytes(0, guest_map.as_slice())?;

                    let pool_state = Arc::new(Mutex::new(ShmPoolState {
                        shm_id: msg.obj_id,
                        host_pool_id: new_id,
                        guest_fd,
                        guest_map,
                        host_blob: Arc::clone(&host_blob),
                        size,
                    }));
                    self.pools.insert(new_id, pool_state);
                    self.objects.insert(new_id, ObjectKind::ShmPool);

                    let mut bytes = Vec::with_capacity(8 + msg.payload.len());
                    encode_wl_message(&msg, &mut bytes);
                    outgoing.push(OutgoingMsg {
                        bytes,
                        identifier: Some((
                            host_blob.res_handle(),
                            CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB,
                            size_u32,
                        )),
                        bo_handle: Some(host_blob.bo_handle()),
                        _keepalive: Some(host_blob),
                    });
                }
                (Some(ObjectKind::ShmPool), 0) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    let offset_i32 = read_i32(&msg.payload, 4)?;
                    let width_i32 = read_i32(&msg.payload, 8)?;
                    let height_i32 = read_i32(&msg.payload, 12)?;
                    let stride_i32 = read_i32(&msg.payload, 16)?;
                    let _format = read_u32(&msg.payload, 20)?;

                    let offset = usize::try_from(offset_i32).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "negative buffer offset")
                    })?;
                    let _width = parse_positive_usize(width_i32, "buffer width")?;
                    let height = parse_positive_usize(height_i32, "buffer height")?;
                    let stride = parse_positive_usize(stride_i32, "buffer stride")?;
                    let byte_len = height.checked_mul(stride).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "buffer byte_len overflow")
                    })?;
                    let end = offset.checked_add(byte_len).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "buffer end overflow")
                    })?;

                    let pool = self.pools.get(&msg.obj_id).cloned().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "unknown wl_shm_pool")
                    })?;
                    let (host_pool_id, host_blob) = {
                        let guard = pool.lock().unwrap();
                        if end > guard.size {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "wl_shm_pool::create_buffer exceeds pool size",
                            ));
                        }
                        (guard.host_pool_id, Arc::clone(&guard.host_blob))
                    };

                    self.buffers.insert(
                        new_id,
                        BufferState {
                            pool,
                            host_blob,
                            offset,
                            byte_len,
                        },
                    );
                    self.objects.insert(new_id, ObjectKind::Buffer);
                    msg.obj_id = host_pool_id;
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::ShmPool), 1) => {
                    let pool = self.pools.remove(&msg.obj_id).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "unknown wl_shm_pool")
                    })?;
                    let host_pool_id = pool.lock().unwrap().host_pool_id;
                    if host_pool_id != msg.obj_id {
                        self.proxy_pool_to_client_id
                            .insert(host_pool_id, msg.obj_id);
                    }
                    msg.obj_id = host_pool_id;
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::ShmPool), 2) => {
                    let new_size_i32 = read_i32(&msg.payload, 0)?;
                    let new_size = parse_positive_usize(new_size_i32, "wl_shm_pool::resize")?;
                    let new_size_u32 = u32::try_from(new_size).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "pool size exceeds u32")
                    })?;
                    let pool = self.pools.get(&msg.obj_id).cloned().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "unknown wl_shm_pool")
                    })?;

                    let old_size = pool.lock().unwrap().size;
                    if new_size < old_size {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "wl_shm_pool cannot shrink",
                        ));
                    }
                    if new_size == old_size {
                        continue;
                    }

                    let new_host_pool_id = self.alloc_proxy_id()?;
                    let mut guard = pool.lock().unwrap();
                    let new_guest_map = GuestMap::new(guard.guest_fd.as_raw_fd(), new_size)?;
                    let new_blob = Arc::new(transport.create_shm_blob(new_size)?);
                    new_blob.write_bytes(0, new_guest_map.as_slice())?;

                    let old_host_pool_id = guard.host_pool_id;
                    let shm_id = guard.shm_id;

                    let mut create_payload = Vec::with_capacity(8);
                    create_payload.extend_from_slice(&new_host_pool_id.to_ne_bytes());
                    create_payload.extend_from_slice(&new_size_i32.to_ne_bytes());
                    let create_msg = WlMsg {
                        obj_id: shm_id,
                        opcode: 0,
                        payload: create_payload,
                    };
                    let mut create_bytes = Vec::with_capacity(16);
                    encode_wl_message(&create_msg, &mut create_bytes);
                    outgoing.push(OutgoingMsg {
                        bytes: create_bytes,
                        identifier: Some((
                            new_blob.res_handle(),
                            CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB,
                            new_size_u32,
                        )),
                        bo_handle: Some(new_blob.bo_handle()),
                        _keepalive: Some(Arc::clone(&new_blob)),
                    });

                    self.suppressed_delete_ids.insert(old_host_pool_id);
                    let destroy_msg = WlMsg {
                        obj_id: old_host_pool_id,
                        opcode: 1,
                        payload: Vec::new(),
                    };
                    push_plain(&destroy_msg, &mut outgoing);

                    guard.guest_map = new_guest_map;
                    guard.host_blob = new_blob;
                    guard.host_pool_id = new_host_pool_id;
                    guard.size = new_size;
                }
                (Some(ObjectKind::Buffer), 0) => {
                    self.buffers.remove(&msg.obj_id);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Surface), 1) => {
                    let buffer_id = read_u32(&msg.payload, 0)?;
                    let _x = read_i32(&msg.payload, 4)?;
                    let _y = read_i32(&msg.payload, 8)?;
                    if let Some(surface) = self.surfaces.get_mut(&msg.obj_id) {
                        surface.attached_buffer = (buffer_id != 0).then_some(buffer_id);
                    }
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Surface), 3) | (Some(ObjectKind::Surface), 11) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::Other);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Surface), 6) => {
                    if let Some(surface) = self.surfaces.get(&msg.obj_id)
                        && let Some(buffer_id) = surface.attached_buffer
                        && let Some(buf) = self.buffers.get(&buffer_id)
                    {
                        let guard = buf.pool.lock().unwrap();
                        let max_avail = guard.size.min(buf.host_blob.logical_size());
                        if buf.offset < max_avail {
                            let copy_len = buf.byte_len.min(max_avail - buf.offset);
                            if copy_len > 0 {
                                buf.host_blob.write_bytes(
                                    buf.offset,
                                    &guard.guest_map.as_slice()[buf.offset..buf.offset + copy_len],
                                )?;
                            }
                        }
                    }
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::Surface), 0) => {
                    self.surfaces.remove(&msg.obj_id);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::LinuxDmabuf), 1) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::LinuxBufferParams);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::LinuxDmabuf), 2) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(new_id, ObjectKind::LinuxDmabufFeedback);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::LinuxDmabuf), 3) => {
                    let new_id = read_u32(&msg.payload, 0)?;
                    let _surface = read_u32(&msg.payload, 4)?;
                    self.objects.insert(new_id, ObjectKind::LinuxDmabufFeedback);
                    push_plain(&msg, &mut outgoing);
                }
                (Some(ObjectKind::LinuxBufferParams), 1) => {
                    let dmabuf_fd = client_fds.pop_front().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing FD for zwp_linux_buffer_params_v1::add",
                        )
                    })?;
                    let imported = transport.import_dmabuf_fd(dmabuf_fd.as_raw_fd())?;
                    transient_bos.push(imported.bo_handle);
                    let mut bytes = Vec::with_capacity(8 + msg.payload.len());
                    encode_wl_message(&msg, &mut bytes);
                    outgoing.push(OutgoingMsg {
                        bytes,
                        identifier: Some((
                            imported.res_handle,
                            CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB,
                            0,
                        )),
                        bo_handle: Some(imported.bo_handle),
                        _keepalive: None,
                    });
                }
                _ => {
                    push_plain(&msg, &mut outgoing);
                }
            }
        }

        send_outgoing_batches(transport, &outgoing)
    }

    fn is_data_offer_receive_allowed(&self, offer_id: u32) -> bool {
        match self.clipboard_policy {
            ClipboardPolicy::Bidirectional => true,
            ClipboardPolicy::Disabled => false,
            ClipboardPolicy::FocusedPaste => {
                !self.focused_keyboards.is_empty()
                    || self.dnd_offers.values().any(|&id| id == offer_id)
            }
        }
    }

    fn is_primary_offer_receive_allowed(&self) -> bool {
        match self.clipboard_policy {
            ClipboardPolicy::Bidirectional => true,
            ClipboardPolicy::Disabled => false,
            ClipboardPolicy::FocusedPaste => !self.focused_keyboards.is_empty(),
        }
    }

    fn handle_offer_receive(
        &mut self,
        msg: &WlMsg,
        client_fds: &mut VecDeque<OwnedFd>,
        allowed: bool,
        outgoing: &mut Vec<OutgoingMsg<B>>,
    ) -> io::Result<()> {
        let guest_fd = client_fds.pop_front().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "missing FD for clipboard offer receive",
            )
        })?;
        if !allowed {
            drop(guest_fd);
            return Ok(());
        }

        set_nonblocking(guest_fd.as_raw_fd())?;
        let pipe_id = self.alloc_read_pipe_id();
        self.read_pipes.insert(
            pipe_id,
            PendingReadPipe {
                fd: guest_fd,
                pending: VecDeque::new(),
                hang_up: false,
            },
        );
        let mut bytes = Vec::with_capacity(8 + msg.payload.len());
        encode_wl_message(msg, &mut bytes);
        outgoing.push(OutgoingMsg {
            bytes,
            identifier: Some((pipe_id, CROSS_DOMAIN_ID_TYPE_READ_PIPE, 0)),
            bo_handle: None,
            _keepalive: None,
        });
        Ok(())
    }

    pub fn handle_read_pipe_event(&mut self, identifier: u32, data: &[u8], hang_up: bool) {
        let Some(pipe) = self.read_pipes.get_mut(&identifier) else {
            return;
        };
        if pipe.pending.len().saturating_add(data.len()) > MAX_READ_PIPE_BUFFER {
            self.read_pipes.remove(&identifier);
            return;
        }
        pipe.pending.extend(data);
        pipe.hang_up |= hang_up;
        self.drain_read_pipe(identifier);
    }

    pub fn writable_read_pipe_raw_fds(&self) -> Vec<(u32, RawFd)> {
        self.read_pipes
            .iter()
            .filter(|(_, pipe)| !pipe.pending.is_empty())
            .map(|(&id, pipe)| (id, pipe.fd.as_raw_fd()))
            .collect()
    }

    pub fn handle_read_pipe_writable(&mut self, identifier: u32) {
        self.drain_read_pipe(identifier);
    }

    fn drain_read_pipe(&mut self, identifier: u32) {
        let remove = {
            let Some(pipe) = self.read_pipes.get_mut(&identifier) else {
                return;
            };
            let mut should_remove = false;
            while !pipe.pending.is_empty() {
                let (s1, s2) = pipe.pending.as_slices();
                let chunk = if !s1.is_empty() { s1 } else { s2 };
                let rc = unsafe {
                    libc::write(
                        pipe.fd.as_raw_fd(),
                        chunk.as_ptr().cast::<libc::c_void>(),
                        chunk.len(),
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if err.kind() != io::ErrorKind::WouldBlock {
                        should_remove = true;
                    }
                    break;
                }
                if rc == 0 {
                    should_remove = true;
                    break;
                }
                pipe.pending.drain(..rc as usize);
            }
            should_remove || (pipe.pending.is_empty() && pipe.hang_up)
        };
        if remove {
            self.read_pipes.remove(&identifier);
        }
    }

    pub fn write_pipe_raw_fds(&self) -> Vec<RawFd> {
        self.write_pipes.keys().copied().collect()
    }

    pub fn handle_write_pipe_ready<T: CrossDomainTransport<Blob = B>>(
        &mut self,
        transport: &T,
        fd: RawFd,
    ) {
        let Some(&(item_id, _)) = self.write_pipes.get(&fd) else {
            return;
        };
        let mut buf = [0u8; CROSS_DOMAIN_MAX_READ_WRITE_SIZE];
        loop {
            let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return;
                }
                self.write_pipes.remove(&fd);
                let _ = transport.write_pipe(item_id, &[], true);
                return;
            }
            let n = rc as usize;
            if n == 0 {
                self.write_pipes.remove(&fd);
                let _ = transport.write_pipe(item_id, &[], true);
                return;
            }
            if transport.write_pipe(item_id, &buf[..n], false).is_err() {
                self.write_pipes.remove(&fd);
            }
            return;
        }
    }

    pub fn close_all_write_pipes<T: CrossDomainTransport<Blob = B>>(&mut self, transport: &T) {
        for (_, (item_id, _fd)) in self.write_pipes.drain() {
            let _ = transport.write_pipe(item_id, &[], true);
        }
    }

    pub fn handle_host_event<T: CrossDomainTransport<Blob = B>>(
        &mut self,
        transport: &T,
        ev: CrossDomainReceive,
    ) -> io::Result<Vec<HostOutChunk>> {
        self.host_buf.extend_from_slice(&ev.data);
        self.host_ids.extend(ev.identifiers);

        let msgs = parse_wl_messages(&mut self.host_buf)?;
        let mut chunks: Vec<HostOutChunk> = Vec::new();
        let mut plain_buf = Vec::new();

        for mut msg in msgs {
            let kind = self.objects.get(&msg.obj_id).copied();
            match (kind, msg.opcode) {
                (Some(ObjectKind::Registry), 0) => {
                    let (_name, next) = (read_u32(&msg.payload, 0)?, 4usize);
                    let (interface, next) = read_wl_string(&msg.payload, next)?;
                    let _version = read_u32(&msg.payload, next)?;
                    if !is_allowed_global(interface, self.clipboard_policy) {
                        continue;
                    }
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::Keyboard), 0) => {
                    let _format = read_u32(&msg.payload, 0)?;
                    let size = read_u32(&msg.payload, 4)?;
                    let (item_id, blob_size) =
                        pop_host_blob_id(&mut self.host_ids, "wl_keyboard::keymap")?;
                    let memfd = import_host_blob_to_memfd(
                        transport,
                        c"wl-keymap",
                        size,
                        item_id,
                        blob_size,
                    )?;
                    push_host_fd_chunk(&mut plain_buf, &mut chunks, &msg, memfd);
                }
                (Some(ObjectKind::Keyboard), 1) => {
                    self.focused_keyboards.insert(msg.obj_id);
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::Keyboard), 2) => {
                    self.focused_keyboards.remove(&msg.obj_id);
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::DataDevice), 0) => {
                    let offer_id = read_u32(&msg.payload, 0)?;
                    self.objects.insert(offer_id, ObjectKind::DataOffer);
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::DataDevice), 1) => {
                    let offer_id = read_u32(&msg.payload, 16)?;
                    if offer_id != 0 {
                        self.dnd_offers.insert(msg.obj_id, offer_id);
                    } else {
                        self.dnd_offers.remove(&msg.obj_id);
                    }
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::DataDevice), 2) => {
                    self.dnd_offers.remove(&msg.obj_id);
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::PrimarySelectionDevice), 0) => {
                    let offer_id = read_u32(&msg.payload, 0)?;
                    self.objects
                        .insert(offer_id, ObjectKind::PrimarySelectionOffer);
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::DataSource), 1)
                | (Some(ObjectKind::PrimarySelectionSource), 0) => {
                    let (item_id, id_type, _) = self.host_ids.pop_front().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing cross-domain identifier for source::send",
                        )
                    })?;
                    if id_type != CROSS_DOMAIN_ID_TYPE_WRITE_PIPE {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected source::send identifier type: {id_type}"),
                        ));
                    }
                    let (read_fd, write_fd) = create_pipe_cloexec_nonblock_read()?;
                    self.write_pipes
                        .insert(read_fd.as_raw_fd(), (item_id, read_fd));
                    push_host_fd_chunk(&mut plain_buf, &mut chunks, &msg, write_fd);
                }
                (Some(ObjectKind::LinuxDmabuf), 1) => {
                    let modifier_hi = read_u32(&msg.payload, 4)?;
                    let modifier_lo = read_u32(&msg.payload, 8)?;
                    let modifier = ((modifier_hi as u64) << 32) | (modifier_lo as u64);
                    if !is_allowed_dmabuf_modifier(modifier) {
                        continue;
                    }
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::LinuxDmabufFeedback), 1) => {
                    let size = read_u32(&msg.payload, 0)?;
                    let (item_id, blob_size) = pop_host_blob_id(
                        &mut self.host_ids,
                        "zwp_linux_dmabuf_feedback_v1::format_table",
                    )?;
                    let (memfd, allowed) = import_host_blob_to_memfd_with(
                        transport,
                        c"wl-dmabuf-fmt",
                        size,
                        item_id,
                        blob_size,
                        allowed_dmabuf_format_table_indices,
                    )?;
                    self.dmabuf_feedback_allowed_indices
                        .insert(msg.obj_id, allowed);
                    push_host_fd_chunk(&mut plain_buf, &mut chunks, &msg, memfd);
                }
                (Some(ObjectKind::LinuxDmabufFeedback), 5) => {
                    if let Some(allowed) = self.dmabuf_feedback_allowed_indices.get(&msg.obj_id) {
                        let byte_len = read_u32(&msg.payload, 0)? as usize;
                        if !byte_len
                            .checked_add(4)
                            .is_some_and(|end| end <= msg.payload.len())
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "truncated tranche_formats array",
                            ));
                        }
                        let mut filtered_bytes = Vec::with_capacity(byte_len);
                        for chunk in msg.payload[4..4 + byte_len].chunks_exact(2) {
                            let idx = u16::from_ne_bytes(chunk.try_into().unwrap());
                            if allowed.contains(&idx) {
                                filtered_bytes.extend_from_slice(chunk);
                            }
                        }
                        let filtered_len = u32::try_from(filtered_bytes.len()).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "tranche_formats overflow")
                        })?;
                        let pad = (4 - (filtered_bytes.len() % 4)) % 4;
                        let mut new_payload = Vec::with_capacity(4 + filtered_bytes.len() + pad);
                        new_payload.extend_from_slice(&filtered_len.to_ne_bytes());
                        new_payload.extend_from_slice(&filtered_bytes);
                        new_payload.resize(new_payload.len() + pad, 0);
                        msg.payload = new_payload;
                    }
                    encode_wl_message(&msg, &mut plain_buf);
                }
                (Some(ObjectKind::Display), 1) => {
                    let id = read_u32(&msg.payload, 0)?;
                    if self.suppressed_delete_ids.remove(&id) {
                        continue;
                    }
                    if let Some(client_id) = self.proxy_pool_to_client_id.remove(&id) {
                        self.objects.remove(&client_id);
                        msg.payload[..4].copy_from_slice(&client_id.to_ne_bytes());
                    } else {
                        self.objects.remove(&id);
                        self.focused_keyboards.remove(&id);
                        self.dnd_offers.remove(&id);
                        self.dmabuf_feedback_allowed_indices.remove(&id);
                    }
                    encode_wl_message(&msg, &mut plain_buf);
                }
                _ => {
                    encode_wl_message(&msg, &mut plain_buf);
                }
            }
        }

        if !plain_buf.is_empty() {
            chunks.push(HostOutChunk {
                bytes: plain_buf,
                fd: None,
            });
        }

        Ok(chunks)
    }
}

fn pop_host_blob_id(
    host_ids: &mut VecDeque<(u32, u32, u32)>,
    context: &str,
) -> io::Result<(u32, u32)> {
    let (item_id, id_type, blob_size) = host_ids.pop_front().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing cross-domain identifier for {context}"),
        )
    })?;
    if id_type != CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected {context} identifier type: {id_type}"),
        ));
    }
    Ok((item_id, blob_size))
}

fn import_host_blob_to_memfd<T: CrossDomainTransport>(
    transport: &T,
    name: &CStr,
    size: u32,
    item_id: u32,
    blob_size: u32,
) -> io::Result<OwnedFd> {
    let (memfd, ()) =
        import_host_blob_to_memfd_with(transport, name, size, item_id, blob_size, |_| ())?;
    Ok(memfd)
}

fn import_host_blob_to_memfd_with<T: CrossDomainTransport, R>(
    transport: &T,
    name: &CStr,
    size: u32,
    item_id: u32,
    blob_size: u32,
    inspect: impl FnOnce(&[u8]) -> R,
) -> io::Result<(OwnedFd, R)> {
    let memfd = create_memfd(name)?;
    let inspected = if size > 0 && blob_size > 0 {
        let blob = transport.import_blob(item_id, blob_size as usize)?;
        let copy_len = (size as usize)
            .min(blob_size as usize)
            .min(blob.logical_size());
        let bytes = &blob.read_bytes()[..copy_len];
        write_all_fd(memfd.as_raw_fd(), bytes)?;
        lseek_start(memfd.as_raw_fd())?;
        inspect(bytes)
    } else {
        inspect(&[])
    };
    Ok((memfd, inspected))
}

fn push_host_fd_chunk(
    plain_buf: &mut Vec<u8>,
    chunks: &mut Vec<HostOutChunk>,
    msg: &WlMsg,
    fd: OwnedFd,
) {
    if !plain_buf.is_empty() {
        chunks.push(HostOutChunk {
            bytes: std::mem::take(plain_buf),
            fd: None,
        });
    }
    let mut msg_bytes = Vec::with_capacity(8 + msg.payload.len());
    encode_wl_message(msg, &mut msg_bytes);
    chunks.push(HostOutChunk {
        bytes: msg_bytes,
        fd: Some(fd),
    });
}

fn push_plain<B: ShmBlob>(msg: &WlMsg, outgoing: &mut Vec<OutgoingMsg<B>>) {
    let mut bytes = Vec::with_capacity(8 + msg.payload.len());
    encode_wl_message(msg, &mut bytes);
    outgoing.push(OutgoingMsg {
        bytes,
        identifier: None,
        bo_handle: None,
        _keepalive: None,
    });
}

fn send_outgoing_batches<T: CrossDomainTransport>(
    transport: &T,
    outgoing: &[OutgoingMsg<T::Blob>],
) -> io::Result<()> {
    let mut batch_bytes = Vec::new();
    let mut batch_ids = Vec::new();
    let mut batch_bos = Vec::new();
    let mut batch_has_read_pipe = false;

    for msg in outgoing {
        let msg_is_read_pipe = msg
            .identifier
            .is_some_and(|(_, id_type, _)| id_type == CROSS_DOMAIN_ID_TYPE_READ_PIPE);

        if msg.bytes.len() > CROSS_DOMAIN_MAX_SEND_RECV_SIZE {
            if !batch_bytes.is_empty() {
                transport.send_wl(&batch_bytes, &batch_ids, &batch_bos)?;
                batch_bytes.clear();
                batch_ids.clear();
                batch_bos.clear();
                batch_has_read_pipe = false;
            }

            let mut first = true;
            for chunk in msg.bytes.chunks(CROSS_DOMAIN_MAX_SEND_RECV_SIZE) {
                if first {
                    first = false;
                    let ids: &[(u32, u32, u32)] = match msg.identifier {
                        Some(ref id) => std::slice::from_ref(id),
                        None => &[],
                    };
                    let bos: &[u32] = match msg.bo_handle {
                        Some(ref bo) => std::slice::from_ref(bo),
                        None => &[],
                    };
                    transport.send_wl(chunk, ids, bos)?;
                } else {
                    transport.send_wl(chunk, &[], &[])?;
                }
            }
            continue;
        }

        let need_id = usize::from(msg.identifier.is_some());
        if batch_bytes.len() + msg.bytes.len() > CROSS_DOMAIN_MAX_SEND_RECV_SIZE
            || batch_ids.len() + need_id > CROSS_DOMAIN_MAX_IDENTIFIERS
            || batch_has_read_pipe
            || (msg_is_read_pipe && !batch_bytes.is_empty())
        {
            transport.send_wl(&batch_bytes, &batch_ids, &batch_bos)?;
            batch_bytes.clear();
            batch_ids.clear();
            batch_bos.clear();
            batch_has_read_pipe = false;
        }

        batch_bytes.extend_from_slice(&msg.bytes);
        if let Some(id) = msg.identifier {
            batch_ids.push(id);
        }
        if let Some(bo) = msg.bo_handle
            && !batch_bos.contains(&bo)
        {
            batch_bos.push(bo);
        }
        if msg_is_read_pipe {
            batch_has_read_pipe = true;
        }
    }

    if !batch_bytes.is_empty() {
        transport.send_wl(&batch_bytes, &batch_ids, &batch_bos)?;
    }
    Ok(())
}

fn read_u32(payload: &[u8], offset: usize) -> io::Result<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland u32 overflow"))?;
    let slice = payload
        .get(offset..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated wayland u32"))?;
    Ok(u32::from_ne_bytes(slice.try_into().unwrap()))
}

fn read_i32(payload: &[u8], offset: usize) -> io::Result<i32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland i32 overflow"))?;
    let slice = payload
        .get(offset..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated wayland i32"))?;
    Ok(i32::from_ne_bytes(slice.try_into().unwrap()))
}

fn read_wl_string(payload: &[u8], offset: usize) -> io::Result<(&str, usize)> {
    let len = read_u32(payload, offset)? as usize;
    let str_start = offset + 4;
    if len == 0 {
        return Ok(("", str_start));
    }
    let padded = len
        .checked_add(3)
        .map(|n| n & !3)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland string overflow"))?;
    let next = str_start
        .checked_add(padded)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland string overflow"))?;
    if next > payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated wayland string",
        ));
    }
    let raw = &payload[str_start..str_start + len];
    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
    let s = std::str::from_utf8(trimmed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 string"))?;
    Ok((s, next))
}

fn parse_positive_usize(val: i32, field: &str) -> io::Result<usize> {
    if val <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{field} must be positive (got {val})"),
        ));
    }
    Ok(val as usize)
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

fn create_pipe_cloexec_nonblock_read() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    set_nonblocking(read_fd.as_raw_fd())?;
    Ok((read_fd, write_fd))
}

fn create_memfd(name: &CStr) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn write_all_fd(fd: RawFd, data: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        let rc = unsafe {
            libc::write(
                fd,
                data.as_ptr().add(off).cast::<libc::c_void>(),
                data.len() - off,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "memfd write returned 0",
            ));
        }
        off += rc as usize;
    }
    Ok(())
}

fn lseek_start(fd: RawFd) -> io::Result<()> {
    let rc = unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn encode_wl_string(s: &str, out: &mut Vec<u8>) {
        let len = (s.len() + 1) as u32;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(s.as_bytes());
        out.push(0);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }

    struct MockBlob {
        res_handle: u32,
        bo_handle: u32,
        data: Mutex<Vec<u8>>,
        read_buf: Vec<u8>,
        logical_size: usize,
        alive_count: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for MockBlob {
        fn drop(&mut self) {
            self.alive_count
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl ShmBlob for MockBlob {
        fn res_handle(&self) -> u32 {
            self.res_handle
        }
        fn bo_handle(&self) -> u32 {
            self.bo_handle
        }
        fn logical_size(&self) -> usize {
            self.logical_size
        }
        fn write_bytes(&self, offset: usize, src: &[u8]) -> io::Result<()> {
            let mut guard = self.data.lock().unwrap();
            guard[offset..offset + src.len()].copy_from_slice(src);
            Ok(())
        }
        fn read_bytes(&self) -> &[u8] {
            &self.read_buf
        }
    }

    #[derive(Default)]
    struct MockTransport {
        next_res: Mutex<u32>,
        sent: RefCell<Vec<(Vec<u8>, Vec<(u32, u32, u32)>, Vec<u32>)>>,
        import_payloads: RefCell<HashMap<u32, Vec<u8>>>,
        import_calls: std::sync::atomic::AtomicUsize,
        alive_blobs: Arc<std::sync::atomic::AtomicUsize>,
        dmabuf_results: RefCell<VecDeque<io::Result<ImportedDmabuf>>>,
        closed_gem_handles: RefCell<Vec<u32>>,
        write_pipes: RefCell<Vec<(u32, Vec<u8>, bool)>>,
        fail_write_pipe: std::sync::atomic::AtomicBool,
    }

    impl CrossDomainTransport for MockTransport {
        type Blob = MockBlob;

        fn create_shm_blob(&self, size: usize) -> io::Result<MockBlob> {
            let mut next = self.next_res.lock().unwrap();
            *next += 1;
            let id = *next;
            self.alive_blobs
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(MockBlob {
                res_handle: 100 + id,
                bo_handle: id,
                data: Mutex::new(vec![0u8; size]),
                read_buf: Vec::new(),
                logical_size: size,
                alive_count: Arc::clone(&self.alive_blobs),
            })
        }

        fn import_blob(&self, item_id: u32, size: usize) -> io::Result<MockBlob> {
            self.import_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut next = self.next_res.lock().unwrap();
            *next += 1;
            let id = *next;
            self.alive_blobs
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let read_buf = self
                .import_payloads
                .borrow()
                .get(&item_id)
                .cloned()
                .unwrap_or_else(|| vec![0u8; size]);
            Ok(MockBlob {
                res_handle: item_id,
                bo_handle: id,
                data: Mutex::new(Vec::new()),
                read_buf,
                logical_size: size,
                alive_count: Arc::clone(&self.alive_blobs),
            })
        }

        fn import_dmabuf_fd(&self, _dmabuf_fd: RawFd) -> io::Result<ImportedDmabuf> {
            if let Some(res) = self.dmabuf_results.borrow_mut().pop_front() {
                return res;
            }
            let mut next = self.next_res.lock().unwrap();
            *next += 1;
            let id = *next;
            Ok(ImportedDmabuf {
                bo_handle: id,
                res_handle: 200 + id,
            })
        }

        fn close_gem_handle(&self, bo_handle: u32) {
            self.closed_gem_handles.borrow_mut().push(bo_handle);
        }

        fn send_wl(
            &self,
            data: &[u8],
            identifiers: &[(u32, u32, u32)],
            bo_handles: &[u32],
        ) -> io::Result<()> {
            self.sent
                .borrow_mut()
                .push((data.to_vec(), identifiers.to_vec(), bo_handles.to_vec()));
            Ok(())
        }

        fn write_pipe(&self, identifier: u32, data: &[u8], hang_up: bool) -> io::Result<()> {
            if self
                .fail_write_pipe
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mock write_pipe failure",
                ));
            }
            self.write_pipes
                .borrow_mut()
                .push((identifier, data.to_vec(), hang_up));
            Ok(())
        }
    }

    #[test]
    fn parse_and_encode_wl_messages_handles_fragmentation() {
        let m1 = WlMsg {
            obj_id: 1,
            opcode: 1,
            payload: vec![2, 0, 0, 0],
        };
        let m2 = WlMsg {
            obj_id: 42,
            opcode: 6,
            payload: vec![1, 2, 3, 4, 5, 6, 7, 8],
        };

        let mut wire = Vec::new();
        encode_wl_message(&m1, &mut wire);
        encode_wl_message(&m2, &mut wire);

        let split = wire.len() - 5;
        let mut buf = wire[..split].to_vec();
        let first = parse_wl_messages(&mut buf).unwrap();
        assert_eq!(first, vec![m1]);
        assert_eq!(buf.len(), wire.len() - 12 - 5);

        buf.extend_from_slice(&wire[split..]);
        let second = parse_wl_messages(&mut buf).unwrap();
        assert_eq!(second, vec![m2]);
        assert!(buf.is_empty());
    }

    #[test]
    fn registry_global_filter_allows_m3b_modern_globals_and_hides_syncobj_and_clipboard() {
        for allowed in [
            "wl_compositor",
            "wl_subcompositor",
            "wl_shm",
            "xdg_wm_base",
            "zxdg_decoration_manager_v1",
            "wl_seat",
            "wl_output",
            "wl_fixes",
            "zwp_linux_dmabuf_v1",
            "wp_viewporter",
            "wp_fractional_scale_manager_v1",
            "wp_cursor_shape_manager_v1",
            "zwp_text_input_manager_v3",
            "xdg_activation_v1",
            "zwp_idle_inhibit_manager_v1",
            "zwp_pointer_gestures_v1",
            "wp_single_pixel_buffer_manager_v1",
            "xdg_wm_dialog_v1",
            "wp_presentation",
            "zwp_pointer_constraints_v1",
            "zwp_relative_pointer_manager_v1",
        ] {
            assert!(
                is_allowed_global(allowed, ClipboardPolicy::Disabled),
                "expected {allowed} allowed"
            );
        }
        assert!(!is_allowed_global(
            "wp_linux_drm_syncobj_manager_v1",
            ClipboardPolicy::Disabled
        ));
        assert!(!is_allowed_global(
            "wl_data_device_manager",
            ClipboardPolicy::Disabled
        ));
        assert!(!is_allowed_global(
            "zwp_primary_selection_device_manager_v1",
            ClipboardPolicy::Disabled
        ));

        let transport = MockTransport::default();
        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::Disabled);
        let mut fds = VecDeque::new();

        let mut client_bytes = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut client_bytes,
        );
        state
            .handle_client_data(&transport, &mut client_bytes, &mut fds)
            .unwrap();

        let mut host_bytes = Vec::new();
        for (name, iface) in [
            (1u32, "wl_compositor"),
            (2, "wp_linux_drm_syncobj_manager_v1"),
            (3, "zwp_linux_dmabuf_v1"),
            (4, "wl_data_device_manager"),
            (5, "wl_shm"),
            (6, "wl_subcompositor"),
            (7, "zxdg_decoration_manager_v1"),
            (8, "wp_viewporter"),
            (9, "wp_fractional_scale_manager_v1"),
            (10, "wp_cursor_shape_manager_v1"),
        ] {
            let mut p = Vec::new();
            p.extend_from_slice(&name.to_ne_bytes());
            encode_wl_string(iface, &mut p);
            p.extend_from_slice(&1u32.to_ne_bytes());
            encode_wl_message(
                &WlMsg {
                    obj_id: 2,
                    opcode: 0,
                    payload: p,
                },
                &mut host_bytes,
            );
        }

        let chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: host_bytes,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(chunks.len(), 1);
        let mut out_buf = chunks[0].bytes.clone();
        let out_msgs = parse_wl_messages(&mut out_buf).unwrap();
        let got_ifaces: Vec<String> = out_msgs
            .iter()
            .map(|m| read_wl_string(&m.payload, 4).unwrap().0.to_string())
            .collect();
        assert_eq!(
            got_ifaces,
            vec![
                "wl_compositor",
                "zwp_linux_dmabuf_v1",
                "wl_shm",
                "wl_subcompositor",
                "zxdg_decoration_manager_v1",
                "wp_viewporter",
                "wp_fractional_scale_manager_v1",
                "wp_cursor_shape_manager_v1",
            ]
        );

        // Client trying to bind disallowed globals directly must be rejected.
        for (name, iface, new_id) in [
            (2u32, "wp_linux_drm_syncobj_manager_v1", 98u32),
            (4u32, "wl_data_device_manager", 99u32),
        ] {
            let mut bad_bind = Vec::new();
            let mut p = Vec::new();
            p.extend_from_slice(&name.to_ne_bytes());
            encode_wl_string(iface, &mut p);
            p.extend_from_slice(&4u32.to_ne_bytes());
            p.extend_from_slice(&new_id.to_ne_bytes());
            encode_wl_message(
                &WlMsg {
                    obj_id: 2,
                    opcode: 0,
                    payload: p,
                },
                &mut bad_bind,
            );
            let err = state
                .handle_client_data(&transport, &mut bad_bind, &mut fds)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn shm_pool_survives_pool_destroy_while_buffer_is_live() {
        let transport = MockTransport::default();
        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::FocusedPaste);
        let mut fds = VecDeque::new();

        // Setup registry (2), wl_compositor (3), wl_shm (4), wl_surface (5).
        let mut setup = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        for (name, iface, id) in [(1u32, "wl_compositor", 3u32), (2u32, "wl_shm", 4u32)] {
            let mut p = Vec::new();
            p.extend_from_slice(&name.to_ne_bytes());
            encode_wl_string(iface, &mut p);
            p.extend_from_slice(&1u32.to_ne_bytes());
            p.extend_from_slice(&id.to_ne_bytes());
            encode_wl_message(
                &WlMsg {
                    obj_id: 2,
                    opcode: 0,
                    payload: p,
                },
                &mut setup,
            );
        }
        encode_wl_message(
            &WlMsg {
                obj_id: 3,
                opcode: 0,
                payload: 5u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        state
            .handle_client_data(&transport, &mut setup, &mut fds)
            .unwrap();

        // Create guest memfd (initially 16 bytes, later resized to 32 bytes).
        let memfd = create_memfd(c"test-shm").unwrap();
        assert_eq!(unsafe { libc::ftruncate(memfd.as_raw_fd(), 32) }, 0);
        write_all_fd(memfd.as_raw_fd(), &[0xAAu8; 16]).unwrap();
        lseek_start(memfd.as_raw_fd()).unwrap();
        fds.push_back(memfd);

        // wl_shm::create_pool(id=6, size=16)
        let mut p = Vec::new();
        p.extend_from_slice(&6u32.to_ne_bytes());
        p.extend_from_slice(&16i32.to_ne_bytes());
        let mut buf = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 4,
                opcode: 0,
                payload: p,
            },
            &mut buf,
        );
        state
            .handle_client_data(&transport, &mut buf, &mut fds)
            .unwrap();
        assert_eq!(
            transport
                .alive_blobs
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        // wl_shm_pool::create_buffer(id=7, offset=0, width=2, height=2, stride=8, format=0)
        let mut p = Vec::new();
        p.extend_from_slice(&7u32.to_ne_bytes());
        p.extend_from_slice(&0i32.to_ne_bytes());
        p.extend_from_slice(&2i32.to_ne_bytes());
        p.extend_from_slice(&2i32.to_ne_bytes());
        p.extend_from_slice(&8i32.to_ne_bytes());
        p.extend_from_slice(&0u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 0,
                payload: p,
            },
            &mut buf,
        );
        state
            .handle_client_data(&transport, &mut buf, &mut fds)
            .unwrap();

        // Snapshot reference to the original HostBlob before resize + pool destroy.
        let snapshotted_blob = Arc::clone(&state.buffers.get(&7).unwrap().host_blob);
        assert_eq!(snapshotted_blob.logical_size(), 16);

        // wl_shm_pool::resize(new_size=32) -> creates proxy pool 0xfe00_0000 and destroys old pool 6.
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 2,
                payload: 32i32.to_ne_bytes().to_vec(),
            },
            &mut buf,
        );
        state
            .handle_client_data(&transport, &mut buf, &mut fds)
            .unwrap();
        assert_eq!(
            transport
                .alive_blobs
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );

        // wl_shm_pool::destroy on client pool 6 -> destroys proxy pool 0xfe00_0000 while buffer 7 stays live!
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 1,
                payload: Vec::new(),
            },
            &mut buf,
        );
        state
            .handle_client_data(&transport, &mut buf, &mut fds)
            .unwrap();

        // Verify host delete_id(6) is suppressed and delete_id(0xfe00_0000) translates to delete_id(6).
        let mut del_bytes = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 6u32.to_ne_bytes().to_vec(),
            },
            &mut del_bytes,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: PROXY_ID_START.to_ne_bytes().to_vec(),
            },
            &mut del_bytes,
        );
        let del_chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: del_bytes,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(del_chunks.len(), 1);
        let mut del_out = del_chunks[0].bytes.clone();
        let del_msgs = parse_wl_messages(&mut del_out).unwrap();
        assert_eq!(del_msgs.len(), 1);
        assert_eq!(read_u32(&del_msgs[0].payload, 0).unwrap(), 6);

        // Update guest memfd bytes in [0..16], attach buffer 7, and commit surface 5.
        {
            let pool = state.buffers.get(&7).unwrap().pool.lock().unwrap();
            lseek_start(pool.guest_fd.as_raw_fd()).unwrap();
            write_all_fd(pool.guest_fd.as_raw_fd(), &[0x55u8; 16]).unwrap();
        }
        let mut attach_payload = Vec::new();
        attach_payload.extend_from_slice(&7u32.to_ne_bytes());
        attach_payload.extend_from_slice(&0i32.to_ne_bytes());
        attach_payload.extend_from_slice(&0i32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 5,
                opcode: 1,
                payload: attach_payload,
            },
            &mut buf,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 5,
                opcode: 6,
                payload: Vec::new(),
            },
            &mut buf,
        );
        state
            .handle_client_data(&transport, &mut buf, &mut fds)
            .unwrap();
        assert_eq!(
            snapshotted_blob.data.lock().unwrap().as_slice(),
            &[0x55u8; 16]
        );

        // Destroying buffer 7 releases the snapshotted blob and pool.
        encode_wl_message(
            &WlMsg {
                obj_id: 7,
                opcode: 0,
                payload: Vec::new(),
            },
            &mut buf,
        );
        state
            .handle_client_data(&transport, &mut buf, &mut fds)
            .unwrap();
        drop(snapshotted_blob);
        assert_eq!(
            transport
                .alive_blobs
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    #[test]
    fn keymap_imports_blob_and_handles_zero_size_without_import() {
        use std::io::Read;

        let transport = MockTransport::default();
        let keymap_data = b"xkb_keymap { test }\0".to_vec();
        transport
            .import_payloads
            .borrow_mut()
            .insert(77, keymap_data.clone());

        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::FocusedPaste);
        let mut fds = VecDeque::new();

        // Setup registry (2), wl_seat (3), wl_keyboard (4).
        let mut setup = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        let mut bind = Vec::new();
        bind.extend_from_slice(&1u32.to_ne_bytes());
        encode_wl_string("wl_seat", &mut bind);
        bind.extend_from_slice(&1u32.to_ne_bytes());
        bind.extend_from_slice(&3u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 2,
                opcode: 0,
                payload: bind,
            },
            &mut setup,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 3,
                opcode: 1,
                payload: 4u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        state
            .handle_client_data(&transport, &mut setup, &mut fds)
            .unwrap();

        // Non-zero keymap imports blob 77 into memfd.
        let mut ev_bytes = Vec::new();
        let mut p = Vec::new();
        p.extend_from_slice(&1u32.to_ne_bytes());
        p.extend_from_slice(&(keymap_data.len() as u32).to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 4,
                opcode: 0,
                payload: p,
            },
            &mut ev_bytes,
        );
        let chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: ev_bytes,
                    identifiers: vec![(
                        77,
                        CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB,
                        keymap_data.len() as u32,
                    )],
                },
            )
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            transport
                .import_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let mut file = std::fs::File::from(chunks.into_iter().next().unwrap().fd.unwrap());
        let mut got = Vec::new();
        file.read_to_end(&mut got).unwrap();
        assert_eq!(got, keymap_data);

        // Zero-size keymap does NOT call import_blob.
        let mut zero_bytes = Vec::new();
        let mut zp = Vec::new();
        zp.extend_from_slice(&0u32.to_ne_bytes());
        zp.extend_from_slice(&0u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 4,
                opcode: 0,
                payload: zp,
            },
            &mut zero_bytes,
        );
        let zero_chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: zero_bytes,
                    identifiers: vec![(88, CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB, 0)],
                },
            )
            .unwrap();
        assert_eq!(zero_chunks.len(), 1);
        assert_eq!(
            transport
                .import_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let mut zfile = std::fs::File::from(zero_chunks.into_iter().next().unwrap().fd.unwrap());
        let mut zgot = Vec::new();
        zfile.read_to_end(&mut zgot).unwrap();
        assert!(zgot.is_empty());
    }

    #[test]
    fn unix_socket_fd_roundtrip_and_large_outgoing_chunking() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;

        let (tx, rx) = UnixStream::pair().unwrap();
        let memfd = create_memfd(c"fd-test").unwrap();
        write_all_fd(memfd.as_raw_fd(), b"hello-fd").unwrap();
        lseek_start(memfd.as_raw_fd()).unwrap();

        let payload = b"01234567";
        send_all_unix_with_fds(tx.as_raw_fd(), payload, &[memfd.as_raw_fd()]).unwrap();
        drop(memfd);

        let mut recv_buf = [0u8; 32];
        let mut recv_fds = VecDeque::new();
        let n = recv_unix_with_fds(rx.as_raw_fd(), &mut recv_buf, &mut recv_fds).unwrap();
        assert_eq!(&recv_buf[..n], payload);
        assert_eq!(recv_fds.len(), 1);
        let mut f = std::fs::File::from(recv_fds.pop_front().unwrap());
        let mut contents = String::new();
        f.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "hello-fd");

        // Large outgoing message > CROSS_DOMAIN_MAX_SEND_RECV_SIZE splits cleanly.
        let transport = MockTransport::default();
        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::FocusedPaste);
        let mut fds = VecDeque::new();
        let big_payload = vec![0x42u8; CROSS_DOMAIN_MAX_SEND_RECV_SIZE + 128];
        let mut wire = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 999,
                opcode: 0,
                payload: big_payload,
            },
            &mut wire,
        );
        state
            .handle_client_data(&transport, &mut wire, &mut fds)
            .unwrap();
        let sent = transport.sent.borrow();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].0.len(), CROSS_DOMAIN_MAX_SEND_RECV_SIZE);
        assert_eq!(sent[1].0.len(), 8 + 128);
    }

    #[test]
    fn dmabuf_params_add_translates_fd_and_deduplicates_gem_close() {
        let transport = MockTransport::default();
        transport.dmabuf_results.borrow_mut().extend([
            Ok(ImportedDmabuf {
                bo_handle: 42,
                res_handle: 700,
            }),
            Ok(ImportedDmabuf {
                bo_handle: 42,
                res_handle: 700,
            }),
        ]);

        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::FocusedPaste);
        let mut fds = VecDeque::new();

        // Setup registry (2), bind zwp_linux_dmabuf_v1 (3), create_params (4).
        let mut setup = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        let mut bind = Vec::new();
        bind.extend_from_slice(&3u32.to_ne_bytes());
        encode_wl_string("zwp_linux_dmabuf_v1", &mut bind);
        bind.extend_from_slice(&4u32.to_ne_bytes());
        bind.extend_from_slice(&3u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 2,
                opcode: 0,
                payload: bind,
            },
            &mut setup,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 3,
                opcode: 1,
                payload: 4u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        state
            .handle_client_data(&transport, &mut setup, &mut fds)
            .unwrap();
        transport.sent.borrow_mut().clear();

        // Multi-plane zwp_linux_buffer_params_v1::add (2 planes sharing the same bo_handle 42).
        fds.push_back(create_memfd(c"dmabuf-p0").unwrap());
        fds.push_back(create_memfd(c"dmabuf-p1").unwrap());
        let mut add_buf = Vec::new();
        for plane_idx in 0u32..2 {
            let mut p = Vec::new();
            p.extend_from_slice(&plane_idx.to_ne_bytes());
            p.extend_from_slice(&(plane_idx * 4096).to_ne_bytes());
            p.extend_from_slice(&2560u32.to_ne_bytes());
            p.extend_from_slice(&0u32.to_ne_bytes());
            p.extend_from_slice(&0u32.to_ne_bytes());
            encode_wl_message(
                &WlMsg {
                    obj_id: 4,
                    opcode: 1,
                    payload: p,
                },
                &mut add_buf,
            );
        }
        state
            .handle_client_data(&transport, &mut add_buf, &mut fds)
            .unwrap();

        let sent = transport.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].1,
            vec![
                (700, CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB, 0),
                (700, CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB, 0),
            ]
        );
        // EXECBUFFER must receive deduplicated bo_handles.
        assert_eq!(sent[0].2, vec![42]);
        assert_eq!(*transport.closed_gem_handles.borrow(), vec![42]);
        assert!(fds.is_empty());

        // Early ? error after one successful add must still close the imported bo_handle via RAII Drop.
        transport.closed_gem_handles.borrow_mut().clear();
        transport
            .dmabuf_results
            .borrow_mut()
            .push_back(Ok(ImportedDmabuf {
                bo_handle: 99,
                res_handle: 701,
            }));
        fds.push_back(create_memfd(c"dmabuf-ok").unwrap());
        // Second add has no FD in `fds` -> returns Err(InvalidData).
        let mut err_buf = Vec::new();
        for plane_idx in 0u32..2 {
            let mut p = Vec::new();
            p.extend_from_slice(&plane_idx.to_ne_bytes());
            p.extend_from_slice(&0u32.to_ne_bytes());
            p.extend_from_slice(&2560u32.to_ne_bytes());
            p.extend_from_slice(&0u32.to_ne_bytes());
            p.extend_from_slice(&0u32.to_ne_bytes());
            encode_wl_message(
                &WlMsg {
                    obj_id: 4,
                    opcode: 1,
                    payload: p,
                },
                &mut err_buf,
            );
        }
        let err = state
            .handle_client_data(&transport, &mut err_buf, &mut fds)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(*transport.closed_gem_handles.borrow(), vec![99]);
    }

    #[test]
    fn dmabuf_feedback_format_table_imports_blob_into_guest_memfd() {
        use std::io::Read;

        let transport = MockTransport::default();
        let table_data = vec![0x34, 0x32, 0x52, 0x41, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        transport
            .import_payloads
            .borrow_mut()
            .insert(55, table_data.clone());

        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::FocusedPaste);
        let mut fds = VecDeque::new();

        // Setup registry (2), wl_compositor (3), wl_surface (4), zwp_linux_dmabuf_v1 (5),
        // get_default_feedback (6), and get_surface_feedback (7).
        let mut setup = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        for (name, iface, id) in [
            (1u32, "wl_compositor", 3u32),
            (3u32, "zwp_linux_dmabuf_v1", 5u32),
        ] {
            let mut bind = Vec::new();
            bind.extend_from_slice(&name.to_ne_bytes());
            encode_wl_string(iface, &mut bind);
            bind.extend_from_slice(&4u32.to_ne_bytes());
            bind.extend_from_slice(&id.to_ne_bytes());
            encode_wl_message(
                &WlMsg {
                    obj_id: 2,
                    opcode: 0,
                    payload: bind,
                },
                &mut setup,
            );
        }
        encode_wl_message(
            &WlMsg {
                obj_id: 3,
                opcode: 0,
                payload: 4u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 5,
                opcode: 2,
                payload: 6u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        let mut sf_payload = Vec::new();
        sf_payload.extend_from_slice(&7u32.to_ne_bytes());
        sf_payload.extend_from_slice(&4u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 5,
                opcode: 3,
                payload: sf_payload,
            },
            &mut setup,
        );
        state
            .handle_client_data(&transport, &mut setup, &mut fds)
            .unwrap();

        // Host sends zwp_linux_dmabuf_feedback_v1::format_table(size) on default feedback (6).
        let mut ev_bytes = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 1,
                payload: (table_data.len() as u32).to_ne_bytes().to_vec(),
            },
            &mut ev_bytes,
        );
        let chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: ev_bytes,
                    identifiers: vec![(
                        55,
                        CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB,
                        table_data.len() as u32,
                    )],
                },
            )
            .unwrap();
        assert_eq!(chunks.len(), 1);
        assert_eq!(
            transport
                .import_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let mut file = std::fs::File::from(chunks.into_iter().next().unwrap().fd.unwrap());
        let mut got = Vec::new();
        file.read_to_end(&mut got).unwrap();
        assert_eq!(got, table_data);

        // Zero-size format_table on surface feedback (7) yields empty memfd without import_blob.
        let mut zero_bytes = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 7,
                opcode: 1,
                payload: 0u32.to_ne_bytes().to_vec(),
            },
            &mut zero_bytes,
        );
        let zero_chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: zero_bytes,
                    identifiers: vec![(56, CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB, 0)],
                },
            )
            .unwrap();
        assert_eq!(zero_chunks.len(), 1);
        assert_eq!(
            transport
                .import_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        let mut zfile = std::fs::File::from(zero_chunks.into_iter().next().unwrap().fd.unwrap());
        let mut zgot = Vec::new();
        zfile.read_to_end(&mut zgot).unwrap();
        assert!(zgot.is_empty());
    }

    #[test]
    fn dmabuf_modifier_and_tranche_formats_filter_keeps_linear_and_invalid_only() {
        use std::io::Read;

        const AMD_DCC_MOD: u64 = 0x0200_0000_28a6_b004;
        const AR24_FORMAT: u32 = 0x3432_5241;

        fn encode_tranche_formats(obj_id: u32, indices: &[u16]) -> WlMsg {
            let byte_len = (indices.len() * 2) as u32;
            let pad = (4 - ((indices.len() * 2) % 4)) % 4;
            let mut payload = Vec::with_capacity(4 + byte_len as usize + pad);
            payload.extend_from_slice(&byte_len.to_ne_bytes());
            for &idx in indices {
                payload.extend_from_slice(&idx.to_ne_bytes());
            }
            payload.resize(payload.len() + pad, 0);
            WlMsg {
                obj_id,
                opcode: 5,
                payload,
            }
        }

        fn decode_tranche_formats(payload: &[u8]) -> Vec<u16> {
            assert!(payload.len() >= 4 && payload.len() % 4 == 0);
            let byte_len = read_u32(payload, 0).unwrap() as usize;
            let expected_pad = (4 - (byte_len % 4)) % 4;
            assert_eq!(payload.len(), 4 + byte_len + expected_pad);
            assert!(payload[4 + byte_len..].iter().all(|&b| b == 0));
            payload[4..4 + byte_len]
                .chunks_exact(2)
                .map(|c| u16::from_ne_bytes(c.try_into().unwrap()))
                .collect()
        }

        let transport = MockTransport::default();
        let mut table_data = Vec::with_capacity(48);
        for modifier in [DRM_FORMAT_MOD_LINEAR, AMD_DCC_MOD, DRM_FORMAT_MOD_INVALID] {
            table_data.extend_from_slice(&AR24_FORMAT.to_ne_bytes());
            table_data.extend_from_slice(&0u32.to_ne_bytes());
            table_data.extend_from_slice(&modifier.to_ne_bytes());
        }
        transport
            .import_payloads
            .borrow_mut()
            .insert(77, table_data.clone());

        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::FocusedPaste);
        let mut fds = VecDeque::new();

        // Setup registry (2), zwp_linux_dmabuf_v1 (5), and get_default_feedback (6).
        let mut setup = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        encode_wl_message(
            &bind_global_msg(2, 3, "zwp_linux_dmabuf_v1", 4, 5),
            &mut setup,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 5,
                opcode: 2,
                payload: 6u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        state
            .handle_client_data(&transport, &mut setup, &mut fds)
            .unwrap();

        // 1. zwp_linux_dmabuf_v1::modifier drops AMD DCC and keeps LINEAR and INVALID.
        let mut mod_ev = Vec::new();
        for modifier in [AMD_DCC_MOD, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_MOD_INVALID] {
            let mut payload = Vec::with_capacity(12);
            payload.extend_from_slice(&AR24_FORMAT.to_ne_bytes());
            payload.extend_from_slice(&((modifier >> 32) as u32).to_ne_bytes());
            payload.extend_from_slice(&(modifier as u32).to_ne_bytes());
            encode_wl_message(
                &WlMsg {
                    obj_id: 5,
                    opcode: 1,
                    payload,
                },
                &mut mod_ev,
            );
        }
        let mod_chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: mod_ev,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(mod_chunks.len(), 1);
        let mut mod_bytes = mod_chunks.into_iter().next().unwrap().bytes;
        let mod_msgs = parse_wl_messages(&mut mod_bytes).unwrap();
        assert!(mod_bytes.is_empty());
        let kept_mods: Vec<u64> = mod_msgs
            .iter()
            .map(|m| {
                assert_eq!(m.obj_id, 5);
                assert_eq!(m.opcode, 1);
                let hi = read_u32(&m.payload, 4).unwrap();
                let lo = read_u32(&m.payload, 8).unwrap();
                ((hi as u64) << 32) | (lo as u64)
            })
            .collect();
        assert_eq!(kept_mods, vec![DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_MOD_INVALID]);

        // 2. format_table records allowed indices {0, 2} while preserving memfd bytes;
        //    subsequent tranche_formats filter out index 1 (AMD DCC) with proper 4-byte padding.
        let mut fb_ev = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 1,
                payload: (table_data.len() as u32).to_ne_bytes().to_vec(),
            },
            &mut fb_ev,
        );
        encode_wl_message(&encode_tranche_formats(6, &[0, 1, 2]), &mut fb_ev);
        encode_wl_message(&encode_tranche_formats(6, &[0, 1]), &mut fb_ev);
        encode_wl_message(&encode_tranche_formats(6, &[1]), &mut fb_ev);

        let fb_chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: fb_ev,
                    identifiers: vec![(
                        77,
                        CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB,
                        table_data.len() as u32,
                    )],
                },
            )
            .unwrap();
        assert_eq!(fb_chunks.len(), 2);
        let mut chunks_iter = fb_chunks.into_iter();
        let fmt_chunk = chunks_iter.next().unwrap();
        let mut fmt_file = std::fs::File::from(fmt_chunk.fd.unwrap());
        let mut got_table = Vec::new();
        fmt_file.read_to_end(&mut got_table).unwrap();
        assert_eq!(got_table, table_data);

        let mut tranche_bytes = chunks_iter.next().unwrap().bytes;
        let tranche_msgs = parse_wl_messages(&mut tranche_bytes).unwrap();
        assert!(tranche_bytes.is_empty());
        assert_eq!(tranche_msgs.len(), 3);
        assert_eq!(decode_tranche_formats(&tranche_msgs[0].payload), vec![0, 2]);
        assert_eq!(decode_tranche_formats(&tranche_msgs[1].payload), vec![0]);
        assert_eq!(
            decode_tranche_formats(&tranche_msgs[2].payload),
            Vec::<u16>::new()
        );
        assert_eq!(
            state.dmabuf_feedback_allowed_indices.get(&6),
            Some(&HashSet::from([0u16, 2u16]))
        );

        // 3. Truncated tranche_formats array returns InvalidData.
        let mut bad_ev = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 5,
                payload: 8u32.to_ne_bytes().to_vec(),
            },
            &mut bad_ev,
        );
        let err = match state.handle_host_event(
            &transport,
            CrossDomainReceive {
                data: bad_ev,
                identifiers: Vec::new(),
            },
        ) {
            Ok(_) => panic!("expected truncated tranche_formats to fail"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 4. wl_display::delete_id cleans up dmabuf_feedback_allowed_indices.
        let mut del_ev = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 6u32.to_ne_bytes().to_vec(),
            },
            &mut del_ev,
        );
        state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: del_ev,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();
        assert!(!state.dmabuf_feedback_allowed_indices.contains_key(&6));
        assert!(!state.objects.contains_key(&6));
    }

    #[test]
    fn guest_map_rejects_too_short_memfd_and_alloc_proxy_id_enforces_ceiling() {
        let short_fd = create_memfd(c"short-shm").unwrap();
        assert_eq!(unsafe { libc::ftruncate(short_fd.as_raw_fd(), 16) }, 0);
        let err = match GuestMap::new(short_fd.as_raw_fd(), 32) {
            Ok(_) => panic!("expected GuestMap::new to reject too-short memfd"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::FocusedPaste);
        state.next_proxy_id = PROXY_ID_MAX;
        assert_eq!(state.alloc_proxy_id().unwrap(), PROXY_ID_MAX);
        let exhaust_err = state.alloc_proxy_id().unwrap_err();
        assert_eq!(exhaust_err.kind(), io::ErrorKind::Other);
    }

    fn bind_global_msg(
        registry_id: u32,
        name: u32,
        iface: &str,
        version: u32,
        new_id: u32,
    ) -> WlMsg {
        let mut p = Vec::new();
        p.extend_from_slice(&name.to_ne_bytes());
        encode_wl_string(iface, &mut p);
        p.extend_from_slice(&version.to_ne_bytes());
        p.extend_from_slice(&new_id.to_ne_bytes());
        WlMsg {
            obj_id: registry_id,
            opcode: 0,
            payload: p,
        }
    }

    fn make_receive_msg(offer_id: u32, opcode: u16, mime: &str) -> WlMsg {
        let mut p = Vec::new();
        encode_wl_string(mime, &mut p);
        WlMsg {
            obj_id: offer_id,
            opcode,
            payload: p,
        }
    }

    fn make_pipe() -> (OwnedFd, OwnedFd) {
        let mut fds = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[test]
    fn clipboard_disabled_hides_and_rejects_data_device_and_primary_selection() {
        for policy in [
            ClipboardPolicy::FocusedPaste,
            ClipboardPolicy::Bidirectional,
        ] {
            assert!(is_allowed_global("wl_data_device_manager", policy));
            assert!(is_allowed_global(
                "zwp_primary_selection_device_manager_v1",
                policy
            ));
        }
        assert!(!is_allowed_global(
            "wl_data_device_manager",
            ClipboardPolicy::Disabled
        ));
        assert!(!is_allowed_global(
            "zwp_primary_selection_device_manager_v1",
            ClipboardPolicy::Disabled
        ));

        let transport = MockTransport::default();
        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::Disabled);
        let mut fds = VecDeque::new();

        let mut get_reg = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut get_reg,
        );
        state
            .handle_client_data(&transport, &mut get_reg, &mut fds)
            .unwrap();

        let mut host_bytes = Vec::new();
        for (name, iface) in [
            (1u32, "wl_seat"),
            (2, "wl_data_device_manager"),
            (3, "zwp_primary_selection_device_manager_v1"),
        ] {
            let mut p = Vec::new();
            p.extend_from_slice(&name.to_ne_bytes());
            encode_wl_string(iface, &mut p);
            p.extend_from_slice(&1u32.to_ne_bytes());
            encode_wl_message(
                &WlMsg {
                    obj_id: 2,
                    opcode: 0,
                    payload: p,
                },
                &mut host_bytes,
            );
        }
        let chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: host_bytes,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();
        assert_eq!(chunks.len(), 1);
        let mut out_buf = chunks[0].bytes.clone();
        let out_msgs = parse_wl_messages(&mut out_buf).unwrap();
        let got_ifaces: Vec<String> = out_msgs
            .iter()
            .map(|m| read_wl_string(&m.payload, 4).unwrap().0.to_string())
            .collect();
        assert_eq!(got_ifaces, vec!["wl_seat"]);

        for (name, iface, new_id) in [
            (2u32, "wl_data_device_manager", 50u32),
            (3u32, "zwp_primary_selection_device_manager_v1", 51u32),
        ] {
            let mut bad_bind = Vec::new();
            encode_wl_message(&bind_global_msg(2, name, iface, 1, new_id), &mut bad_bind);
            let err = state
                .handle_client_data(&transport, &mut bad_bind, &mut fds)
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn focused_paste_blocks_unfocused_receive_and_allows_focused_or_dnd_offer() {
        use std::io::Read;

        let transport = MockTransport::default();
        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::FocusedPaste);
        let mut fds = VecDeque::new();

        // Registry(2), Seat(3), Keyboard(4), DataDeviceManager(5), DataDevice(6),
        // PrimarySelectionManager(7), PrimarySelectionDevice(8).
        let mut setup = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        encode_wl_message(&bind_global_msg(2, 1, "wl_seat", 1, 3), &mut setup);
        encode_wl_message(
            &WlMsg {
                obj_id: 3,
                opcode: 1,
                payload: 4u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        encode_wl_message(
            &bind_global_msg(2, 2, "wl_data_device_manager", 3, 5),
            &mut setup,
        );
        let mut get_dd = Vec::new();
        get_dd.extend_from_slice(&6u32.to_ne_bytes());
        get_dd.extend_from_slice(&3u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 5,
                opcode: 1,
                payload: get_dd,
            },
            &mut setup,
        );
        encode_wl_message(
            &bind_global_msg(2, 3, "zwp_primary_selection_device_manager_v1", 1, 7),
            &mut setup,
        );
        let mut get_psd = Vec::new();
        get_psd.extend_from_slice(&8u32.to_ne_bytes());
        get_psd.extend_from_slice(&3u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 7,
                opcode: 1,
                payload: get_psd,
            },
            &mut setup,
        );
        state
            .handle_client_data(&transport, &mut setup, &mut fds)
            .unwrap();
        transport.sent.borrow_mut().clear();

        // Host announces DataOffer (0xff00_0001), another DataOffer (0xff00_0002),
        // and PrimarySelectionOffer (0xff00_0003).
        let mut offers = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 0,
                payload: 0xff00_0001u32.to_ne_bytes().to_vec(),
            },
            &mut offers,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 0,
                payload: 0xff00_0002u32.to_ne_bytes().to_vec(),
            },
            &mut offers,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 8,
                opcode: 0,
                payload: 0xff00_0003u32.to_ne_bytes().to_vec(),
            },
            &mut offers,
        );
        state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: offers,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();

        // 1. Unfocused receive on DataOffer and PrimarySelectionOffer: denied, closes guest FD, no send_wl.
        let (r1, w1) = make_pipe();
        fds.push_back(w1);
        let mut recv_denied = Vec::new();
        encode_wl_message(
            &make_receive_msg(0xff00_0001, 1, "text/plain"),
            &mut recv_denied,
        );
        state
            .handle_client_data(&transport, &mut recv_denied, &mut fds)
            .unwrap();
        assert!(transport.sent.borrow().is_empty());
        let mut eof_buf = Vec::new();
        assert_eq!(
            std::fs::File::from(r1).read_to_end(&mut eof_buf).unwrap(),
            0
        );

        let (r2, w2) = make_pipe();
        fds.push_back(w2);
        let mut primary_denied = Vec::new();
        encode_wl_message(
            &make_receive_msg(0xff00_0003, 0, "text/plain"),
            &mut primary_denied,
        );
        state
            .handle_client_data(&transport, &mut primary_denied, &mut fds)
            .unwrap();
        assert!(transport.sent.borrow().is_empty());
        let mut eof_buf2 = Vec::new();
        assert_eq!(
            std::fs::File::from(r2).read_to_end(&mut eof_buf2).unwrap(),
            0
        );

        // 2. wl_keyboard::enter allows receive with read_pipe_id == 0x8000_0001.
        let mut kb_enter = Vec::new();
        let mut kb_enter_payload = Vec::new();
        kb_enter_payload.extend_from_slice(&1u32.to_ne_bytes()); // serial
        kb_enter_payload.extend_from_slice(&10u32.to_ne_bytes()); // surface
        kb_enter_payload.extend_from_slice(&0u32.to_ne_bytes()); // keys array
        encode_wl_message(
            &WlMsg {
                obj_id: 4,
                opcode: 1,
                payload: kb_enter_payload,
            },
            &mut kb_enter,
        );
        state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: kb_enter,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();

        let (_r3, w3) = make_pipe();
        fds.push_back(w3);
        let mut recv_ok = Vec::new();
        encode_wl_message(
            &make_receive_msg(0xff00_0001, 1, "text/plain"),
            &mut recv_ok,
        );
        state
            .handle_client_data(&transport, &mut recv_ok, &mut fds)
            .unwrap();
        {
            let sent = transport.sent.borrow();
            assert_eq!(sent.len(), 1);
            assert_eq!(
                sent[0].1,
                vec![(0x8000_0001, CROSS_DOMAIN_ID_TYPE_READ_PIPE, 0)]
            );
        }
        transport.sent.borrow_mut().clear();

        // wl_keyboard::leave drops keyboard focus.
        let mut kb_leave = Vec::new();
        let mut kb_leave_payload = Vec::new();
        kb_leave_payload.extend_from_slice(&2u32.to_ne_bytes());
        kb_leave_payload.extend_from_slice(&10u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 4,
                opcode: 2,
                payload: kb_leave_payload,
            },
            &mut kb_leave,
        );
        state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: kb_leave,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();

        // 3. wl_data_device::enter allows ONLY the entered DnD offer_id (0xff00_0002),
        //    and still blocks non-DnD DataOffer (0xff00_0001) and PrimarySelectionOffer (0xff00_0003).
        let mut dnd_enter = Vec::new();
        let mut dnd_payload = Vec::new();
        dnd_payload.extend_from_slice(&3u32.to_ne_bytes()); // serial
        dnd_payload.extend_from_slice(&10u32.to_ne_bytes()); // surface
        dnd_payload.extend_from_slice(&0i32.to_ne_bytes()); // x
        dnd_payload.extend_from_slice(&0i32.to_ne_bytes()); // y
        dnd_payload.extend_from_slice(&0xff00_0002u32.to_ne_bytes()); // offer_id at offset 16
        encode_wl_message(
            &WlMsg {
                obj_id: 6,
                opcode: 1,
                payload: dnd_payload,
            },
            &mut dnd_enter,
        );
        state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: dnd_enter,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();

        // Non-DnD DataOffer blocked while unfocused.
        let (r4, w4) = make_pipe();
        fds.push_back(w4);
        let mut non_dnd = Vec::new();
        encode_wl_message(
            &make_receive_msg(0xff00_0001, 1, "text/plain"),
            &mut non_dnd,
        );
        state
            .handle_client_data(&transport, &mut non_dnd, &mut fds)
            .unwrap();
        assert!(transport.sent.borrow().is_empty());
        let mut eof4 = Vec::new();
        assert_eq!(std::fs::File::from(r4).read_to_end(&mut eof4).unwrap(), 0);

        // PrimarySelectionOffer blocked while unfocused even during DnD.
        let (r5, w5) = make_pipe();
        fds.push_back(w5);
        let mut prim_during_dnd = Vec::new();
        encode_wl_message(
            &make_receive_msg(0xff00_0003, 0, "text/plain"),
            &mut prim_during_dnd,
        );
        state
            .handle_client_data(&transport, &mut prim_during_dnd, &mut fds)
            .unwrap();
        assert!(transport.sent.borrow().is_empty());
        let mut eof5 = Vec::new();
        assert_eq!(std::fs::File::from(r5).read_to_end(&mut eof5).unwrap(), 0);

        // Entered DnD offer (0xff00_0002) succeeds.
        let (_r6, w6) = make_pipe();
        fds.push_back(w6);
        let mut dnd_ok = Vec::new();
        encode_wl_message(
            &make_receive_msg(0xff00_0002, 1, "text/uri-list"),
            &mut dnd_ok,
        );
        state
            .handle_client_data(&transport, &mut dnd_ok, &mut fds)
            .unwrap();
        assert_eq!(transport.sent.borrow().len(), 1);
        assert_eq!(
            transport.sent.borrow()[0].1,
            vec![(0x8000_0002, CROSS_DOMAIN_ID_TYPE_READ_PIPE, 0)]
        );
        transport.sent.borrow_mut().clear();

        // 4. wl_data_offer::finish clears DnD offer so post-drop snooping is blocked;
        //    re-entering then calling wl_data_offer::destroy also clears it & removes object.
        let mut finish_msg = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 0xff00_0002,
                opcode: 3,
                payload: Vec::new(),
            },
            &mut finish_msg,
        );
        state
            .handle_client_data(&transport, &mut finish_msg, &mut fds)
            .unwrap();
        transport.sent.borrow_mut().clear();

        let (r7, w7) = make_pipe();
        fds.push_back(w7);
        let mut post_finish = Vec::new();
        encode_wl_message(
            &make_receive_msg(0xff00_0002, 1, "text/plain"),
            &mut post_finish,
        );
        state
            .handle_client_data(&transport, &mut post_finish, &mut fds)
            .unwrap();
        assert!(transport.sent.borrow().is_empty());
        let mut eof7 = Vec::new();
        assert_eq!(std::fs::File::from(r7).read_to_end(&mut eof7).unwrap(), 0);

        // Destroy removes server-allocated offer from state.objects as well.
        let mut destroy_msg = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 0xff00_0002,
                opcode: 2,
                payload: Vec::new(),
            },
            &mut destroy_msg,
        );
        state
            .handle_client_data(&transport, &mut destroy_msg, &mut fds)
            .unwrap();
        assert!(!state.objects.contains_key(&0xff00_0002));
    }

    #[test]
    fn read_pipe_batches_are_isolated_one_per_send_and_write_pipe_streams_to_host() {
        use std::io::{Read, Write};

        let transport = MockTransport::default();
        let mut state = ProxyState::<MockBlob>::new(ClipboardPolicy::Bidirectional);
        let mut fds = VecDeque::new();

        // Setup registry(2), DataDeviceManager(3), DataDevice(4), DataSource(5),
        // and host-created DataOffer(0xff00_0001).
        let mut setup = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 1,
                opcode: 1,
                payload: 2u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        encode_wl_message(
            &bind_global_msg(2, 1, "wl_data_device_manager", 3, 3),
            &mut setup,
        );
        encode_wl_message(
            &WlMsg {
                obj_id: 3,
                opcode: 0,
                payload: 5u32.to_ne_bytes().to_vec(),
            },
            &mut setup,
        );
        let mut get_dd = Vec::new();
        get_dd.extend_from_slice(&4u32.to_ne_bytes());
        get_dd.extend_from_slice(&99u32.to_ne_bytes());
        encode_wl_message(
            &WlMsg {
                obj_id: 3,
                opcode: 1,
                payload: get_dd,
            },
            &mut setup,
        );
        state
            .handle_client_data(&transport, &mut setup, &mut fds)
            .unwrap();
        transport.sent.borrow_mut().clear();

        let mut offer_ev = Vec::new();
        encode_wl_message(
            &WlMsg {
                obj_id: 4,
                opcode: 0,
                payload: 0xff00_0001u32.to_ne_bytes().to_vec(),
            },
            &mut offer_ev,
        );
        state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: offer_ev,
                    identifiers: Vec::new(),
                },
            )
            .unwrap();

        // Two back-to-back receive requests must produce two separate send_wl calls.
        let (r1, w1) = make_pipe();
        let (r2, w2) = make_pipe();
        fds.push_back(w1);
        fds.push_back(w2);
        let mut two_recvs = Vec::new();
        encode_wl_message(
            &make_receive_msg(0xff00_0001, 1, "text/plain"),
            &mut two_recvs,
        );
        encode_wl_message(
            &make_receive_msg(0xff00_0001, 1, "text/html"),
            &mut two_recvs,
        );
        state
            .handle_client_data(&transport, &mut two_recvs, &mut fds)
            .unwrap();
        {
            let sent = transport.sent.borrow();
            assert_eq!(sent.len(), 2);
            assert_eq!(
                sent[0].1,
                vec![(0x8000_0001, CROSS_DOMAIN_ID_TYPE_READ_PIPE, 0)]
            );
            assert_eq!(
                sent[1].1,
                vec![(0x8000_0002, CROSS_DOMAIN_ID_TYPE_READ_PIPE, 0)]
            );
        }

        // Non-blocking read_pipe drain + hang_up closes the pipe cleanly.
        state.handle_read_pipe_event(0x8000_0001, b"hello ", false);
        assert!(state.read_pipes.contains_key(&0x8000_0001));
        state.handle_read_pipe_event(0x8000_0001, b"clipboard", true);
        assert!(!state.read_pipes.contains_key(&0x8000_0001));
        let mut got1 = String::new();
        std::fs::File::from(r1).read_to_string(&mut got1).unwrap();
        assert_eq!(got1, "hello clipboard");

        // Second pipe: test handle_read_pipe_writable path + clean EOF.
        state.handle_read_pipe_event(0x8000_0002, b"part1", false);
        state.handle_read_pipe_writable(0x8000_0002);
        state.handle_read_pipe_event(0x8000_0002, b"", true);
        assert!(!state.read_pipes.contains_key(&0x8000_0002));
        let mut got2 = String::new();
        std::fs::File::from(r2).read_to_string(&mut got2).unwrap();
        assert_eq!(got2, "part1");

        // wl_data_source::send creates a local pipe whose writes flow to transport.write_pipe.
        let mut send_ev = Vec::new();
        let mut send_payload = Vec::new();
        encode_wl_string("text/plain", &mut send_payload);
        encode_wl_message(
            &WlMsg {
                obj_id: 5,
                opcode: 1,
                payload: send_payload,
            },
            &mut send_ev,
        );
        let chunks = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: send_ev,
                    identifiers: vec![(700, CROSS_DOMAIN_ID_TYPE_WRITE_PIPE, 0)],
                },
            )
            .unwrap();
        assert_eq!(chunks.len(), 1);
        let mut guest_write_end =
            std::fs::File::from(chunks.into_iter().next().unwrap().fd.unwrap());
        let raw_fds = state.write_pipe_raw_fds();
        assert_eq!(raw_fds.len(), 1);
        let wp_fd = raw_fds[0];

        guest_write_end.write_all(b"copied-bytes").unwrap();
        state.handle_write_pipe_ready(&transport, wp_fd);
        drop(guest_write_end);
        state.handle_write_pipe_ready(&transport, wp_fd);
        assert!(state.write_pipe_raw_fds().is_empty());
        assert_eq!(
            *transport.write_pipes.borrow(),
            vec![
                (700, b"copied-bytes".to_vec(), false),
                (700, Vec::new(), true),
            ]
        );

        // If transport.write_pipe fails, handle_write_pipe_ready removes the fd so poll() won't spin.
        let mut send_ev2 = Vec::new();
        let mut send_payload2 = Vec::new();
        encode_wl_string("text/plain", &mut send_payload2);
        encode_wl_message(
            &WlMsg {
                obj_id: 5,
                opcode: 1,
                payload: send_payload2,
            },
            &mut send_ev2,
        );
        let chunks2 = state
            .handle_host_event(
                &transport,
                CrossDomainReceive {
                    data: send_ev2,
                    identifiers: vec![(701, CROSS_DOMAIN_ID_TYPE_WRITE_PIPE, 0)],
                },
            )
            .unwrap();
        let mut guest_write_end2 =
            std::fs::File::from(chunks2.into_iter().next().unwrap().fd.unwrap());
        let wp_fd2 = state.write_pipe_raw_fds()[0];
        guest_write_end2.write_all(b"fail-me").unwrap();
        transport
            .fail_write_pipe
            .store(true, std::sync::atomic::Ordering::SeqCst);
        state.handle_write_pipe_ready(&transport, wp_fd2);
        assert!(state.write_pipe_raw_fds().is_empty());
    }
}
