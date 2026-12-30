use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use microbox_core::GUEST_GRANTS_DIR;

use crate::portal_bridge::decode_file_uri;
use crate::supervisor::{SupervisorError, io_err};

#[allow(dead_code)]
pub const MAX_DND_URI_LIST_BYTES: usize = 64 * 1024;
#[allow(dead_code)]
pub const MAX_DND_FILES: usize = 100;
#[allow(dead_code)]
pub const MAX_DND_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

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
#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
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
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Default)]
pub struct DndWireTracker {
    registries: HashSet<u32>,
    ddm_global_name: Option<u32>,
    ddm_ids: HashSet<u32>,
    data_device_ids: HashSet<u32>,
    dnd_offers: HashSet<u32>,
}

impl DndWireTracker {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(not(test), allow(dead_code))]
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

    #[cfg_attr(not(test), allow(dead_code))]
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

    #[cfg_attr(not(test), allow(dead_code))]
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
}
