use std::fs::OpenOptions;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::Arc;

pub const VIRTGPU_EXECBUF_RING_IDX: u32 = 0x04;
pub const VIRTGPU_BLOB_MEM_GUEST: u32 = 0x0001;
pub const VIRTGPU_BLOB_MEM_HOST3D: u32 = 0x0002;
pub const VIRTGPU_BLOB_FLAG_USE_MAPPABLE: u32 = 0x0001;
pub const VIRTGPU_BLOB_FLAG_USE_SHAREABLE: u32 = 0x0002;
pub const VIRTGPU_DRM_CAPSET_CROSS_DOMAIN: u64 = 5;
pub const VIRTGPU_CONTEXT_PARAM_CAPSET_ID: u64 = 0x0001;
pub const VIRTGPU_CONTEXT_PARAM_NUM_RINGS: u64 = 0x0002;
pub const VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK: u64 = 0x0003;
pub const VIRTGPU_EVENT_FENCE_SIGNALED: u32 = 0x9000_0000;

pub const CROSS_DOMAIN_QUERY_RING: u32 = 0;
pub const CROSS_DOMAIN_CHANNEL_RING: u32 = 1;
pub const CROSS_DOMAIN_CMD_INIT: u8 = 1;
pub const CROSS_DOMAIN_CMD_POLL: u8 = 3;
pub const CROSS_DOMAIN_CMD_SEND: u8 = 4;
pub const CROSS_DOMAIN_CMD_RECEIVE: u8 = 5;
pub const CROSS_DOMAIN_CMD_READ: u8 = 6;
pub const CROSS_DOMAIN_CMD_WRITE: u8 = 7;
pub const CROSS_DOMAIN_CHANNEL_TYPE_WAYLAND: u32 = 1;
pub const CROSS_DOMAIN_ID_TYPE_VIRTGPU_BLOB: u32 = 1;
pub const CROSS_DOMAIN_ID_TYPE_READ_PIPE: u32 = 3;
pub const CROSS_DOMAIN_ID_TYPE_WRITE_PIPE: u32 = 4;
pub const CROSS_DOMAIN_PIPE_READ_START: u32 = 0x8000_0000;
pub const CROSS_DOMAIN_MAX_IDENTIFIERS: usize = 28;
pub const VIRTGPU_PARAM_BLOB_ALIGNMENT: u64 = 9;
pub const CROSS_DOMAIN_DEFAULT_BUFFER_SIZE: usize = 4096;
pub const CROSS_DOMAIN_MAX_SEND_RECV_SIZE: usize =
    CROSS_DOMAIN_DEFAULT_BUFFER_SIZE - size_of::<CrossDomainSendReceive>();
pub const CROSS_DOMAIN_MAX_READ_WRITE_SIZE: usize =
    CROSS_DOMAIN_DEFAULT_BUFFER_SIZE - size_of::<CrossDomainReadWrite>();

const DRM_IOCTL_BASE: u8 = b'd';
const DRM_COMMAND_BASE: u8 = 0x40;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((ty as u32) << 8) | (nr as u32)
}

const fn iow<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_WRITE, ty, nr, size_of::<T>())
}

const fn iowr<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, size_of::<T>())
}

const DRM_IOCTL_GEM_CLOSE: u32 = iow::<DrmGemClose>(DRM_IOCTL_BASE, 0x09);
const DRM_IOCTL_PRIME_FD_TO_HANDLE: u32 = iowr::<DrmPrimeHandle>(DRM_IOCTL_BASE, 0x2e);
const DRM_IOCTL_VIRTGPU_MAP: u32 = iowr::<DrmVirtgpuMap>(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x01);
const DRM_IOCTL_VIRTGPU_EXECBUFFER: u32 =
    iowr::<DrmVirtgpuExecbuffer>(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x02);
const DRM_IOCTL_VIRTGPU_GETPARAM: u32 =
    iowr::<DrmVirtgpuGetParam>(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x03);
const DRM_IOCTL_VIRTGPU_RESOURCE_INFO: u32 =
    iowr::<DrmVirtgpuResourceInfo>(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x05);
const DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB: u32 =
    iowr::<DrmVirtgpuResourceCreateBlob>(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x0a);
const DRM_IOCTL_VIRTGPU_CONTEXT_INIT: u32 =
    iowr::<DrmVirtgpuContextInit>(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x0b);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmVirtgpuMap {
    pub offset: u64,
    pub handle: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmVirtgpuExecbuffer {
    pub flags: u32,
    pub size: u32,
    pub command: u64,
    pub bo_handles: u64,
    pub num_bo_handles: u32,
    pub fence_fd: i32,
    pub ring_idx: u32,
    pub syncobj_stride: u32,
    pub num_in_syncobjs: u32,
    pub num_out_syncobjs: u32,
    pub in_syncobjs: u64,
    pub out_syncobjs: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmVirtgpuGetParam {
    pub param: u64,
    pub value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmVirtgpuResourceCreateBlob {
    pub blob_mem: u32,
    pub blob_flags: u32,
    pub bo_handle: u32,
    pub res_handle: u32,
    pub size: u64,
    pub pad: u32,
    pub cmd_size: u32,
    pub cmd: u64,
    pub blob_id: u64,
    pub blob_hints: u32,
    pub pad2: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmVirtgpuContextSetParam {
    pub param: u64,
    pub value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmVirtgpuContextInit {
    pub num_params: u32,
    pub pad: u32,
    pub ctx_set_params: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmGemClose {
    pub handle: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmPrimeHandle {
    pub handle: u32,
    pub flags: u32,
    pub fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmVirtgpuResourceInfo {
    pub bo_handle: u32,
    pub res_handle: u32,
    pub size: u32,
    pub blob_mem: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportedDmabuf {
    pub bo_handle: u32,
    pub res_handle: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DrmEvent {
    pub event_type: u32,
    pub length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CrossDomainHeader {
    pub cmd: u8,
    pub fence_ctx_idx: u8,
    pub cmd_size: u16,
    pub pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CrossDomainInitV1 {
    pub hdr: CrossDomainHeader,
    pub query_ring_id: u32,
    pub channel_ring_id: u32,
    pub channel_type: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CrossDomainSendReceive {
    pub hdr: CrossDomainHeader,
    pub num_identifiers: u32,
    pub opaque_data_size: u32,
    pub identifiers: [u32; CROSS_DOMAIN_MAX_IDENTIFIERS],
    pub identifier_types: [u32; CROSS_DOMAIN_MAX_IDENTIFIERS],
    pub identifier_sizes: [u32; CROSS_DOMAIN_MAX_IDENTIFIERS],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CrossDomainReadWrite {
    pub hdr: CrossDomainHeader,
    pub identifier: u32,
    pub hang_up: u32,
    pub opaque_data_size: u32,
    pub pad: u32,
}

fn guest_page_size() -> usize {
    let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(raw)
        .ok()
        .filter(|&ps| ps.is_power_of_two() && ps >= 4096)
        .unwrap_or(4096)
}

fn align_to(size: usize, alignment: usize) -> io::Result<usize> {
    if size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "blob size must be non-zero",
        ));
    }
    let align = if alignment.is_power_of_two() && alignment >= 4096 {
        alignment
    } else {
        4096
    };
    let mask = align - 1;
    size.checked_add(mask)
        .map(|n| n & !mask)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "blob size overflow"))
}

fn query_blob_alignment(raw_fd: RawFd) -> usize {
    let page_size = guest_page_size();
    let mut value: u64 = 0;
    let mut req = DrmVirtgpuGetParam {
        param: VIRTGPU_PARAM_BLOB_ALIGNMENT,
        value: (&mut value as *mut u64) as u64,
    };
    if unsafe { drm_ioctl(raw_fd, DRM_IOCTL_VIRTGPU_GETPARAM, &mut req) }.is_ok()
        && let Ok(align) = usize::try_from(value)
        && align.is_power_of_two()
        && align >= 4096
    {
        return align.max(page_size);
    }
    page_size
}

unsafe fn drm_ioctl<T>(fd: RawFd, req: u32, arg: &mut T) -> io::Result<()> {
    loop {
        let rc = unsafe { libc::ioctl(fd, req as _, arg as *mut T) };
        if rc == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(err);
    }
}

fn gem_close(fd: RawFd, bo_handle: u32) {
    if bo_handle == 0 {
        return;
    }
    let mut close = DrmGemClose {
        handle: bo_handle,
        pad: 0,
    };
    let _ = unsafe { drm_ioctl(fd, DRM_IOCTL_GEM_CLOSE, &mut close) };
}

fn drm_map_and_mmap(
    fd: RawFd,
    bo_handle: u32,
    len: usize,
    prot: libc::c_int,
) -> io::Result<*mut u8> {
    let mut map = DrmVirtgpuMap {
        offset: 0,
        handle: bo_handle,
        pad: 0,
    };
    unsafe { drm_ioctl(fd, DRM_IOCTL_VIRTGPU_MAP, &mut map)? };
    let off = libc::off_t::try_from(map.offset)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "mmap offset overflow"))?;
    let ptr = unsafe { libc::mmap(ptr::null_mut(), len, prot, libc::MAP_SHARED, fd, off) };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    Ok(ptr.cast::<u8>())
}

pub struct HostBlob {
    pub bo_handle: u32,
    pub res_handle: u32,
    pub logical_size: usize,
    mapped_len: usize,
    ptr: *mut u8,
    writable: bool,
    drm_fd: Arc<OwnedFd>,
}

impl HostBlob {
    pub fn as_slice(&self) -> &[u8] {
        assert!(!self.writable, "HostBlob::as_slice called on writable blob");
        unsafe { std::slice::from_raw_parts(self.ptr, self.logical_size) }
    }

    pub fn write_bytes(&self, offset: usize, src: &[u8]) -> io::Result<()> {
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot write to read-only imported host blob",
            ));
        }
        let end = offset
            .checked_add(src.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "blob write overflow"))?;
        if end > self.logical_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "blob write out of bounds",
            ));
        }
        if !src.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), self.ptr.add(offset), src.len());
            }
        }
        Ok(())
    }
}

impl Drop for HostBlob {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.mapped_len > 0 {
            unsafe {
                libc::munmap(self.ptr.cast::<libc::c_void>(), self.mapped_len);
            }
        }
        gem_close(self.drm_fd.as_raw_fd(), self.bo_handle);
    }
}

#[derive(Debug)]
pub struct CrossDomainReceive {
    pub data: Vec<u8>,
    pub identifiers: Vec<(u32, u32, u32)>,
}

#[derive(Debug)]
pub enum CrossDomainEvent {
    Receive(CrossDomainReceive),
    ReadPipe {
        identifier: u32,
        hang_up: bool,
        data: Vec<u8>,
    },
}

pub struct CrossDomainContext {
    drm_fd: Arc<OwnedFd>,
    blob_alignment: usize,
    query_ring_bo: u32,
    channel_ring_bo: u32,
    channel_ring_ptr: *mut u8,
    channel_ring_len: usize,
}

impl CrossDomainContext {
    pub fn open_wayland() -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/dri/renderD128")
            .or_else(|_| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/dri/card0")
            })?;
        let drm_fd = Arc::new(OwnedFd::from(file));
        let raw_fd = drm_fd.as_raw_fd();

        let params = [
            DrmVirtgpuContextSetParam {
                param: VIRTGPU_CONTEXT_PARAM_CAPSET_ID,
                value: VIRTGPU_DRM_CAPSET_CROSS_DOMAIN,
            },
            DrmVirtgpuContextSetParam {
                param: VIRTGPU_CONTEXT_PARAM_NUM_RINGS,
                value: 2,
            },
            DrmVirtgpuContextSetParam {
                param: VIRTGPU_CONTEXT_PARAM_POLL_RINGS_MASK,
                value: 1 << CROSS_DOMAIN_CHANNEL_RING,
            },
        ];
        let mut ctx_init = DrmVirtgpuContextInit {
            num_params: params.len() as u32,
            pad: 0,
            ctx_set_params: params.as_ptr() as u64,
        };
        unsafe { drm_ioctl(raw_fd, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &mut ctx_init)? };

        let blob_alignment = query_blob_alignment(raw_fd);
        let ring_size = align_to(CROSS_DOMAIN_DEFAULT_BUFFER_SIZE, blob_alignment)?;

        let mut ctx = Self {
            drm_fd,
            blob_alignment,
            query_ring_bo: 0,
            channel_ring_bo: 0,
            channel_ring_ptr: ptr::null_mut(),
            channel_ring_len: ring_size,
        };

        let mut query_blob = DrmVirtgpuResourceCreateBlob {
            blob_mem: VIRTGPU_BLOB_MEM_GUEST,
            blob_flags: VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
            size: ring_size as u64,
            ..Default::default()
        };
        unsafe {
            drm_ioctl(
                raw_fd,
                DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
                &mut query_blob,
            )?;
        }
        ctx.query_ring_bo = query_blob.bo_handle;

        let mut channel_blob = DrmVirtgpuResourceCreateBlob {
            blob_mem: VIRTGPU_BLOB_MEM_GUEST,
            blob_flags: VIRTGPU_BLOB_FLAG_USE_MAPPABLE,
            size: ring_size as u64,
            ..Default::default()
        };
        unsafe {
            drm_ioctl(
                raw_fd,
                DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB,
                &mut channel_blob,
            )?;
        }
        ctx.channel_ring_bo = channel_blob.bo_handle;

        ctx.channel_ring_ptr = drm_map_and_mmap(
            raw_fd,
            ctx.channel_ring_bo,
            ring_size,
            libc::PROT_READ | libc::PROT_WRITE,
        )?;

        let init_cmd = CrossDomainInitV1 {
            hdr: CrossDomainHeader {
                cmd: CROSS_DOMAIN_CMD_INIT,
                fence_ctx_idx: CROSS_DOMAIN_QUERY_RING as u8,
                cmd_size: size_of::<CrossDomainInitV1>() as u16,
                pad: 0,
            },
            query_ring_id: query_blob.res_handle,
            channel_ring_id: channel_blob.res_handle,
            channel_type: CROSS_DOMAIN_CHANNEL_TYPE_WAYLAND,
        };
        let bo_handles = [query_blob.bo_handle, channel_blob.bo_handle];
        let mut exec = DrmVirtgpuExecbuffer {
            flags: 0,
            size: size_of::<CrossDomainInitV1>() as u32,
            command: (&init_cmd as *const CrossDomainInitV1) as u64,
            bo_handles: bo_handles.as_ptr() as u64,
            num_bo_handles: bo_handles.len() as u32,
            ..Default::default()
        };
        unsafe { drm_ioctl(raw_fd, DRM_IOCTL_VIRTGPU_EXECBUFFER, &mut exec)? };

        ctx.arm_poll()?;
        Ok(ctx)
    }

    pub fn drm_raw_fd(&self) -> RawFd {
        self.drm_fd.as_raw_fd()
    }

    pub fn import_dmabuf_fd(&self, dmabuf_fd: RawFd) -> io::Result<ImportedDmabuf> {
        let raw_fd = self.drm_fd.as_raw_fd();
        let mut prime = DrmPrimeHandle {
            handle: 0,
            flags: 0,
            fd: dmabuf_fd,
        };
        unsafe { drm_ioctl(raw_fd, DRM_IOCTL_PRIME_FD_TO_HANDLE, &mut prime)? };

        let mut info = DrmVirtgpuResourceInfo {
            bo_handle: prime.handle,
            ..Default::default()
        };
        if let Err(err) = unsafe { drm_ioctl(raw_fd, DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &mut info) } {
            gem_close(raw_fd, prime.handle);
            return Err(err);
        }
        if info.res_handle == 0 {
            gem_close(raw_fd, prime.handle);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "virtgpu resource info returned zero res_handle",
            ));
        }

        Ok(ImportedDmabuf {
            bo_handle: prime.handle,
            res_handle: info.res_handle,
        })
    }

    pub fn close_gem_handle(&self, bo_handle: u32) {
        gem_close(self.drm_fd.as_raw_fd(), bo_handle);
    }

    pub fn create_host_shm_blob(&self, size: usize) -> io::Result<HostBlob> {
        let mapped_len = align_to(size, self.blob_alignment)?;
        let raw_fd = self.drm_fd.as_raw_fd();
        let mut req = DrmVirtgpuResourceCreateBlob {
            blob_mem: VIRTGPU_BLOB_MEM_HOST3D,
            blob_flags: VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
            size: mapped_len as u64,
            blob_id: 0,
            ..Default::default()
        };
        unsafe { drm_ioctl(raw_fd, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut req)? };
        let ptr = match drm_map_and_mmap(
            raw_fd,
            req.bo_handle,
            mapped_len,
            libc::PROT_READ | libc::PROT_WRITE,
        ) {
            Ok(ptr) => ptr,
            Err(err) => {
                gem_close(raw_fd, req.bo_handle);
                return Err(err);
            }
        };
        Ok(HostBlob {
            bo_handle: req.bo_handle,
            res_handle: req.res_handle,
            logical_size: size,
            mapped_len,
            ptr,
            writable: true,
            drm_fd: Arc::clone(&self.drm_fd),
        })
    }

    pub fn import_host_blob(&self, item_id: u32, size: usize) -> io::Result<HostBlob> {
        let mapped_len = align_to(size, self.blob_alignment)?;
        let raw_fd = self.drm_fd.as_raw_fd();
        let mut req = DrmVirtgpuResourceCreateBlob {
            blob_mem: VIRTGPU_BLOB_MEM_HOST3D,
            blob_flags: VIRTGPU_BLOB_FLAG_USE_MAPPABLE | VIRTGPU_BLOB_FLAG_USE_SHAREABLE,
            size: mapped_len as u64,
            blob_id: item_id as u64,
            ..Default::default()
        };
        unsafe { drm_ioctl(raw_fd, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE_BLOB, &mut req)? };
        let ptr = match drm_map_and_mmap(raw_fd, req.bo_handle, mapped_len, libc::PROT_READ) {
            Ok(ptr) => ptr,
            Err(err) => {
                gem_close(raw_fd, req.bo_handle);
                return Err(err);
            }
        };
        Ok(HostBlob {
            bo_handle: req.bo_handle,
            res_handle: req.res_handle,
            logical_size: size,
            mapped_len,
            ptr,
            writable: false,
            drm_fd: Arc::clone(&self.drm_fd),
        })
    }

    pub fn send_wayland(
        &self,
        data: &[u8],
        identifiers: &[(u32, u32, u32)],
        bo_handles: &[u32],
    ) -> io::Result<()> {
        if data.len() > CROSS_DOMAIN_MAX_SEND_RECV_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cross-domain send payload exceeds buffer capacity",
            ));
        }
        if identifiers.len() > CROSS_DOMAIN_MAX_IDENTIFIERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cross-domain send identifiers exceed max count",
            ));
        }

        let hdr_size = size_of::<CrossDomainSendReceive>();
        let cmd_size = hdr_size + data.len();
        let mut sr = CrossDomainSendReceive {
            hdr: CrossDomainHeader {
                cmd: CROSS_DOMAIN_CMD_SEND,
                fence_ctx_idx: CROSS_DOMAIN_QUERY_RING as u8,
                cmd_size: cmd_size as u16,
                pad: 0,
            },
            num_identifiers: identifiers.len() as u32,
            opaque_data_size: data.len() as u32,
            identifiers: [0; CROSS_DOMAIN_MAX_IDENTIFIERS],
            identifier_types: [0; CROSS_DOMAIN_MAX_IDENTIFIERS],
            identifier_sizes: [0; CROSS_DOMAIN_MAX_IDENTIFIERS],
        };
        for (idx, &(id, id_type, id_size)) in identifiers.iter().enumerate() {
            sr.identifiers[idx] = id;
            sr.identifier_types[idx] = id_type;
            sr.identifier_sizes[idx] = id_size;
        }

        #[repr(C, align(8))]
        struct AlignedSendBuf([u8; CROSS_DOMAIN_DEFAULT_BUFFER_SIZE]);
        let mut buf = AlignedSendBuf([0u8; CROSS_DOMAIN_DEFAULT_BUFFER_SIZE]);
        unsafe {
            ptr::copy_nonoverlapping(
                (&sr as *const CrossDomainSendReceive).cast::<u8>(),
                buf.0.as_mut_ptr(),
                hdr_size,
            );
            if !data.is_empty() {
                ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    buf.0.as_mut_ptr().add(hdr_size),
                    data.len(),
                );
            }
        }

        let mut exec = DrmVirtgpuExecbuffer {
            flags: 0,
            size: cmd_size as u32,
            command: buf.0.as_ptr() as u64,
            bo_handles: if bo_handles.is_empty() {
                0
            } else {
                bo_handles.as_ptr() as u64
            },
            num_bo_handles: bo_handles.len() as u32,
            ..Default::default()
        };
        unsafe {
            drm_ioctl(
                self.drm_fd.as_raw_fd(),
                DRM_IOCTL_VIRTGPU_EXECBUFFER,
                &mut exec,
            )
        }
    }

    pub fn write_pipe(&self, identifier: u32, data: &[u8], hang_up: bool) -> io::Result<()> {
        if data.is_empty() {
            if !hang_up {
                return Ok(());
            }
            return self.send_write_pipe_chunk(identifier, &[], true);
        }

        let mut chunks = data.chunks(CROSS_DOMAIN_MAX_READ_WRITE_SIZE).peekable();
        while let Some(chunk) = chunks.next() {
            let is_last = chunks.peek().is_none();
            self.send_write_pipe_chunk(identifier, chunk, hang_up && is_last)?;
        }
        Ok(())
    }

    fn send_write_pipe_chunk(
        &self,
        identifier: u32,
        chunk: &[u8],
        hang_up: bool,
    ) -> io::Result<()> {
        let hdr_size = size_of::<CrossDomainReadWrite>();
        let cmd_size = hdr_size + chunk.len();
        let rw = CrossDomainReadWrite {
            hdr: CrossDomainHeader {
                cmd: CROSS_DOMAIN_CMD_WRITE,
                fence_ctx_idx: CROSS_DOMAIN_QUERY_RING as u8,
                cmd_size: cmd_size as u16,
                pad: 0,
            },
            identifier,
            hang_up: u32::from(hang_up),
            opaque_data_size: chunk.len() as u32,
            pad: 0,
        };

        #[repr(C, align(8))]
        struct AlignedWriteBuf([u8; CROSS_DOMAIN_DEFAULT_BUFFER_SIZE]);
        let mut buf = AlignedWriteBuf([0u8; CROSS_DOMAIN_DEFAULT_BUFFER_SIZE]);
        unsafe {
            ptr::copy_nonoverlapping(
                (&rw as *const CrossDomainReadWrite).cast::<u8>(),
                buf.0.as_mut_ptr(),
                hdr_size,
            );
            if !chunk.is_empty() {
                ptr::copy_nonoverlapping(
                    chunk.as_ptr(),
                    buf.0.as_mut_ptr().add(hdr_size),
                    chunk.len(),
                );
            }
        }

        let mut exec = DrmVirtgpuExecbuffer {
            flags: 0,
            size: cmd_size as u32,
            command: buf.0.as_ptr() as u64,
            bo_handles: 0,
            num_bo_handles: 0,
            ..Default::default()
        };
        unsafe {
            drm_ioctl(
                self.drm_fd.as_raw_fd(),
                DRM_IOCTL_VIRTGPU_EXECBUFFER,
                &mut exec,
            )
        }
    }

    pub fn receive_event(&mut self) -> io::Result<Option<CrossDomainEvent>> {
        let mut ev_bytes = [0u8; size_of::<DrmEvent>()];
        let mut read_off = 0usize;
        while read_off < ev_bytes.len() {
            let n = unsafe {
                libc::read(
                    self.drm_fd.as_raw_fd(),
                    ev_bytes.as_mut_ptr().add(read_off).cast::<libc::c_void>(),
                    ev_bytes.len() - read_off,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Ok(None);
            }
            read_off += n as usize;
        }

        let ev = unsafe { ptr::read_unaligned(ev_bytes.as_ptr().cast::<DrmEvent>()) };
        if ev.length as usize > size_of::<DrmEvent>() {
            let extra = ev.length as usize - size_of::<DrmEvent>();
            let mut discard = vec![0u8; extra];
            let mut off = 0usize;
            while off < extra {
                let n = unsafe {
                    libc::read(
                        self.drm_fd.as_raw_fd(),
                        discard.as_mut_ptr().add(off).cast::<libc::c_void>(),
                        extra - off,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(err);
                }
                if n == 0 {
                    return Ok(None);
                }
                off += n as usize;
            }
        }
        if ev.event_type != VIRTGPU_EVENT_FENCE_SIGNALED {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected DRM event type: {:#x}", ev.event_type),
            ));
        }

        let hdr = unsafe { ptr::read_unaligned(self.channel_ring_ptr.cast::<CrossDomainHeader>()) };
        match hdr.cmd {
            CROSS_DOMAIN_CMD_RECEIVE => {
                let sr = unsafe {
                    ptr::read_unaligned(self.channel_ring_ptr.cast::<CrossDomainSendReceive>())
                };
                let data_len = sr.opaque_data_size as usize;
                let num_ids = sr.num_identifiers as usize;
                if data_len > CROSS_DOMAIN_MAX_SEND_RECV_SIZE
                    || num_ids > CROSS_DOMAIN_MAX_IDENTIFIERS
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "cross-domain receive exceeds buffer bounds",
                    ));
                }

                if data_len == 0 && num_ids == 0 {
                    return Ok(None);
                }

                let data = unsafe {
                    std::slice::from_raw_parts(
                        self.channel_ring_ptr
                            .add(size_of::<CrossDomainSendReceive>()),
                        data_len,
                    )
                    .to_vec()
                };
                let mut identifiers = Vec::with_capacity(num_ids);
                for i in 0..num_ids {
                    identifiers.push((
                        sr.identifiers[i],
                        sr.identifier_types[i],
                        sr.identifier_sizes[i],
                    ));
                }

                self.arm_poll()?;
                Ok(Some(CrossDomainEvent::Receive(CrossDomainReceive {
                    data,
                    identifiers,
                })))
            }
            CROSS_DOMAIN_CMD_READ => {
                let rw = unsafe {
                    ptr::read_unaligned(self.channel_ring_ptr.cast::<CrossDomainReadWrite>())
                };
                let data_len = rw.opaque_data_size as usize;
                if data_len > CROSS_DOMAIN_MAX_READ_WRITE_SIZE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "cross-domain read exceeds buffer bounds",
                    ));
                }
                let data = unsafe {
                    std::slice::from_raw_parts(
                        self.channel_ring_ptr.add(size_of::<CrossDomainReadWrite>()),
                        data_len,
                    )
                    .to_vec()
                };

                self.arm_poll()?;
                Ok(Some(CrossDomainEvent::ReadPipe {
                    identifier: rw.identifier,
                    hang_up: rw.hang_up != 0,
                    data,
                }))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected cross-domain cmd: {other}"),
            )),
        }
    }

    fn arm_poll(&self) -> io::Result<()> {
        let mut hdr = CrossDomainHeader {
            cmd: CROSS_DOMAIN_CMD_POLL,
            fence_ctx_idx: CROSS_DOMAIN_CHANNEL_RING as u8,
            cmd_size: size_of::<CrossDomainHeader>() as u16,
            pad: 0,
        };
        let mut exec: DrmVirtgpuExecbuffer = unsafe { zeroed() };
        exec.flags = VIRTGPU_EXECBUF_RING_IDX;
        exec.size = size_of::<CrossDomainHeader>() as u32;
        exec.command = (&mut hdr as *mut CrossDomainHeader) as u64;
        exec.ring_idx = CROSS_DOMAIN_CHANNEL_RING;
        unsafe {
            drm_ioctl(
                self.drm_fd.as_raw_fd(),
                DRM_IOCTL_VIRTGPU_EXECBUFFER,
                &mut exec,
            )
        }
    }
}

impl Drop for CrossDomainContext {
    fn drop(&mut self) {
        if !self.channel_ring_ptr.is_null() {
            unsafe {
                libc::munmap(
                    self.channel_ring_ptr.cast::<libc::c_void>(),
                    self.channel_ring_len,
                );
            }
        }
        gem_close(self.drm_fd.as_raw_fd(), self.channel_ring_bo);
        gem_close(self.drm_fd.as_raw_fd(), self.query_ring_bo);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_to_handles_4k_and_16k_blob_alignments() {
        assert_eq!(align_to(1, 4096).unwrap(), 4096);
        assert_eq!(align_to(4096, 4096).unwrap(), 4096);
        assert_eq!(align_to(4096, 16384).unwrap(), 16384);
        assert_eq!(align_to(16385, 16384).unwrap(), 32768);
        assert_eq!(align_to(1, 65536).unwrap(), 65536);
        assert_eq!(align_to(1, 0).unwrap(), 4096);
        assert_eq!(align_to(1, 12288).unwrap(), 4096);
        assert!(align_to(0, 16384).is_err());
        assert!(align_to(usize::MAX, 16384).is_err());
        assert_eq!(size_of::<DrmVirtgpuGetParam>(), 16);
        assert_eq!(
            DRM_IOCTL_VIRTGPU_GETPARAM,
            ioc(IOC_READ | IOC_WRITE, b'd', 0x43, 16)
        );
    }

    #[test]
    fn cross_domain_struct_sizes_match_rutabaga_abi() {
        assert_eq!(size_of::<CrossDomainHeader>(), 8);
        assert_eq!(size_of::<CrossDomainInitV1>(), 20);
        assert_eq!(size_of::<CrossDomainSendReceive>(), 352);
        assert_eq!(size_of::<DrmVirtgpuResourceCreateBlob>(), 56);
        assert_eq!(CROSS_DOMAIN_MAX_SEND_RECV_SIZE, 3744);
        assert_eq!(size_of::<DrmGemClose>(), 8);
        assert_eq!(DRM_IOCTL_GEM_CLOSE, ioc(IOC_WRITE, b'd', 0x09, 8));
    }

    #[test]
    fn dmabuf_ioctl_struct_sizes_match_drm_abi() {
        assert_eq!(size_of::<DrmPrimeHandle>(), 12);
        assert_eq!(size_of::<DrmVirtgpuResourceInfo>(), 16);
        assert_eq!(
            DRM_IOCTL_PRIME_FD_TO_HANDLE,
            ioc(IOC_READ | IOC_WRITE, b'd', 0x2e, 12)
        );
        assert_eq!(
            DRM_IOCTL_VIRTGPU_RESOURCE_INFO,
            ioc(IOC_READ | IOC_WRITE, b'd', 0x45, 16)
        );
    }

    #[test]
    fn cross_domain_read_write_struct_size_matches_rutabaga_abi() {
        assert_eq!(size_of::<CrossDomainReadWrite>(), 24);
        assert_eq!(CROSS_DOMAIN_MAX_READ_WRITE_SIZE, 4072);
    }
}
