use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const MAX_FRAME_LEN: usize = 1024 * 1024; // 1 MiB
pub const MAX_OAUTH_HTTP_BYTES: usize = 65_536;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    ControlJson = 1,
    StdinData = 2,
    StdoutData = 3,
    StderrData = 4,
}

impl TryFrom<u8> for FrameKind {
    type Error = io::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::ControlJson),
            2 => Ok(Self::StdinData),
            3 => Ok(Self::StdoutData),
            4 => Ok(Self::StderrData),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown frame kind: {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecParams {
    pub command: Vec<String>,
    pub workdir: PathBuf,
    pub env: BTreeMap<String, String>,
    pub tty: bool,
    pub cols: u16,
    pub rows: u16,
    #[serde(default)]
    pub detach: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestProcInfo {
    pub id: u64,
    pub pid: i32,
    pub command: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum GuestControl {
    // Host -> Guest
    Exec(ExecParams),
    StdinEof,
    Resize { cols: u16, rows: u16 },
    Signal { sig: i32 },
    Status,
    Shutdown,
    // Guest -> Host
    Started { id: u64, pid: i32 },
    Exited { code: i32 },
    StatusReply { active_procs: Vec<GuestProcInfo> },
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub profile: String,
    pub supervisor_pid: u32,
    pub vmm_pid: u32,
    pub active_procs: Vec<GuestProcInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum HostControl {
    // CLI -> Supervisor
    Exec(ExecParams),
    StdinEof,
    Resize { cols: u16, rows: u16 },
    Signal { sig: i32 },
    Status,
    Stop { force: bool },
    // Supervisor -> CLI
    Started { id: u64, pid: i32 },
    Exited { code: i32 },
    StatusReply(SessionInfo),
    Stopped,
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
pub enum SettingValue {
    Uint32(u32),
    Int32(i32),
    String(String),
    AccentColorRgb([u16; 3]),
}

pub const MAX_FILE_FILTERS: usize = 64;
pub const MAX_PATTERNS_PER_FILTER: usize = 64;
pub const MAX_FILTER_STR_LEN: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFilterPattern {
    /// 0 = glob pattern (e.g. "*.png"), 1 = MIME type (e.g. "image/png").
    pub kind: u32,
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFilter {
    pub name: String,
    pub patterns: Vec<FileFilterPattern>,
}

pub fn sanitize_filter_str(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .take(MAX_FILTER_STR_LEN)
        .collect()
}

pub fn sanitize_file_filter(filter: &FileFilter) -> Option<FileFilter> {
    let patterns: Vec<FileFilterPattern> = filter
        .patterns
        .iter()
        .take(MAX_PATTERNS_PER_FILTER)
        .filter(|p| p.kind == 0 || p.kind == 1)
        .filter_map(|p| {
            let pattern = sanitize_filter_str(&p.pattern);
            if pattern.is_empty() {
                None
            } else {
                Some(FileFilterPattern {
                    kind: p.kind,
                    pattern,
                })
            }
        })
        .collect();
    if patterns.is_empty() {
        return None;
    }
    Some(FileFilter {
        name: sanitize_filter_str(&filter.name),
        patterns,
    })
}

pub fn sanitize_file_filters(filters: &[FileFilter]) -> Vec<FileFilter> {
    filters
        .iter()
        .take(MAX_FILE_FILTERS)
        .filter_map(sanitize_file_filter)
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenCastStream {
    pub node_id: u32,
    #[serde(default)]
    pub source_type: Option<u32>,
    #[serde(default)]
    pub width: Option<i32>,
    #[serde(default)]
    pub height: Option<i32>,
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum PortalRequest {
    OpenUri {
        uri: String,
        #[serde(default)]
        oauth_port: Option<u16>,
    },
    OpenDirectory {
        guest_path: String,
    },
    OpenUriFile {
        guest_path: String,
    },
    Notify {
        app_name: String,
        summary: String,
        body: String,
        #[serde(default)]
        replaces_id: u32,
        #[serde(default)]
        expire_timeout_ms: i32,
    },
    CloseNotification {
        id: u32,
    },
    OpenFile {
        title: String,
        #[serde(default)]
        multiple: bool,
        #[serde(default)]
        directory: bool,
        #[serde(default)]
        filters: Vec<FileFilter>,
        #[serde(default)]
        current_filter: Option<FileFilter>,
    },
    SaveFile {
        title: String,
        suggested_name: String,
        staged_file: String,
    },
    PrepareSaveFile {
        title: String,
        suggested_name: String,
        #[serde(default)]
        filters: Vec<FileFilter>,
        #[serde(default)]
        current_filter: Option<FileFilter>,
    },
    SubscribeSettings,
    TraySubscribe,
    OAuthResponse {
        response: Vec<u8>,
    },
    CameraIsPresent,
    CameraAccess,
    CameraOpenPipeWireRemote,
    ScreenCastCapabilities,
    ScreenCastCreateSession,
    ScreenCastSelectSources {
        session_id: u64,
        #[serde(default)]
        types: u32,
        #[serde(default)]
        multiple: bool,
        #[serde(default)]
        cursor_mode: u32,
    },
    ScreenCastStart {
        session_id: u64,
    },
    ScreenCastOpenPipeWireRemote {
        session_id: u64,
    },
    ScreenCastCloseSession {
        session_id: u64,
    },
}

pub const MAX_TRAY_ITEMS: usize = 32;
pub const MAX_TRAY_PIXMAPS_PER_ITEM: usize = 2;
pub const MAX_TRAY_PIXMAP_DIM: i32 = 128;
pub const MAX_TRAY_PIXMAP_BYTES: usize = 64 * 1024;
pub const MAX_TRAY_MENU_DEPTH: usize = 8;
pub const MAX_TRAY_MENU_NODES: usize = 256;
pub const MAX_TRAY_ICON_DATA_BYTES: usize = 32 * 1024;
pub const MAX_TRAY_MENU_TOTAL_ICON_BYTES: usize = 256 * 1024;
pub const MAX_TRAY_STR_LEN: usize = 512;

fn default_true() -> bool {
    true
}

fn default_neg_one() -> i32 {
    -1
}

mod serde_base64 {
    use serde::{Deserialize, Deserializer, Serializer};

    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    pub(super) fn encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
            let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
            let triple = (b0 << 16) | (b1 << 8) | b2;

            out.push(TABLE[(triple >> 18) & 0x3f] as char);
            out.push(TABLE[(triple >> 12) & 0x3f] as char);
            out.push(if chunk.len() > 1 {
                TABLE[(triple >> 6) & 0x3f] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[triple & 0x3f] as char
            } else {
                '='
            });
        }
        out
    }

    fn decode_char(b: u8) -> Result<u8, &'static str> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character"),
        }
    }

    pub(super) fn decode(s: &str) -> Result<Vec<u8>, &'static str> {
        let raw = s.as_bytes();
        if raw.len() % 4 != 0 {
            return Err("invalid base64 length");
        }
        if raw.is_empty() {
            return Ok(Vec::new());
        }

        let pad = if raw[raw.len() - 1] == b'=' {
            if raw[raw.len() - 2] == b'=' {
                2
            } else {
                1
            }
        } else {
            0
        };

        let mut out = Vec::with_capacity((raw.len() / 4) * 3 - pad);
        let (chunks, _) = raw.as_chunks::<4>();
        let last_idx = chunks.len() - 1;
        for (idx, chunk) in chunks.iter().enumerate() {
            let v0 = decode_char(chunk[0])?;
            let v1 = decode_char(chunk[1])?;
            let is_last = idx == last_idx;

            let v2 = if is_last && pad == 2 {
                if chunk[2] != b'=' {
                    return Err("invalid base64 padding");
                }
                0
            } else {
                decode_char(chunk[2])?
            };

            let v3 = if is_last && pad >= 1 {
                if chunk[3] != b'=' {
                    return Err("invalid base64 padding");
                }
                0
            } else {
                decode_char(chunk[3])?
            };

            let triple =
                ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
            out.push(((triple >> 16) & 0xff) as u8);
            if !(is_last && pad == 2) {
                out.push(((triple >> 8) & 0xff) as u8);
            }
            if !(is_last && pad >= 1) {
                out.push((triple & 0xff) as u8);
            }
        }
        Ok(out)
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        decode(&s).map_err(serde::de::Error::custom)
    }
}

mod serde_opt_base64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => serializer.serialize_some(&super::serde_base64::encode(b)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(s) => super::serde_base64::decode(&s)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayPixmap {
    pub width: i32,
    pub height: i32,
    #[serde(with = "serde_base64")]
    pub argb32: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayItemSnapshot {
    pub item_id: u64,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub icon_name: String,
    #[serde(default)]
    pub icon_pixmap: Vec<TrayPixmap>,
    #[serde(default)]
    pub attention_icon_name: String,
    #[serde(default)]
    pub attention_icon_pixmap: Vec<TrayPixmap>,
    #[serde(default)]
    pub tooltip_title: String,
    #[serde(default)]
    pub tooltip_body: String,
    #[serde(default)]
    pub has_menu: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrayMenuNode {
    pub id: i32,
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub visible: bool,
    #[serde(default)]
    pub is_separator: bool,
    #[serde(default)]
    pub toggle_type: Option<String>,
    #[serde(default = "default_neg_one")]
    pub toggle_state: i32,
    #[serde(default)]
    pub icon_name: Option<String>,
    #[serde(default, with = "serde_opt_base64")]
    pub icon_data: Option<Vec<u8>>,
    #[serde(default)]
    pub shortcut: Option<Vec<Vec<String>>>,
    #[serde(default)]
    pub children_display: Option<String>,
    #[serde(default)]
    pub children: Vec<TrayMenuNode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TrayGuestMsg {
    UpsertItem(TrayItemSnapshot),
    RemoveItem { item_id: u64 },
    MenuLayoutUpdated { item_id: u64, revision: u32 },
    MenuLayoutReply { req_id: u64, revision: u32, root: Option<TrayMenuNode> },
    MenuAboutToShowReply { req_id: u64, need_update: bool },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TrayHostMsg {
    Activate { item_id: u64, x: i32, y: i32 },
    SecondaryActivate { item_id: u64, x: i32, y: i32 },
    Scroll { item_id: u64, delta: i32, orientation: String },
    MenuAboutToShow { req_id: u64, item_id: u64, menu_item_id: i32 },
    MenuGetLayout { req_id: u64, item_id: u64, parent_id: i32, recursion_depth: i32 },
    MenuEvent { item_id: u64, menu_item_id: i32, event_id: String, timestamp: u32 },
}

pub fn sanitize_tray_str(raw: &str) -> String {
    raw.chars()
        .filter_map(|c| match c {
            '\n' | '\t' => Some(' '),
            c if c == '\0' || c.is_control() => None,
            c => Some(c),
        })
        .take(MAX_TRAY_STR_LEN)
        .collect()
}

pub fn sanitize_tray_pixmap(pm: &TrayPixmap) -> Option<TrayPixmap> {
    if pm.width < 1
        || pm.width > MAX_TRAY_PIXMAP_DIM
        || pm.height < 1
        || pm.height > MAX_TRAY_PIXMAP_DIM
    {
        return None;
    }
    let expected = (pm.width as usize)
        .checked_mul(pm.height as usize)?
        .checked_mul(4)?;
    if expected > MAX_TRAY_PIXMAP_BYTES || pm.argb32.len() != expected {
        return None;
    }
    Some(TrayPixmap {
        width: pm.width,
        height: pm.height,
        argb32: pm.argb32.clone(),
    })
}

pub fn sanitize_tray_item_snapshot(snap: &TrayItemSnapshot) -> TrayItemSnapshot {
    let status = match snap.status.as_str() {
        "Active" | "Passive" | "NeedsAttention" => snap.status.clone(),
        _ => "Active".to_string(),
    };
    TrayItemSnapshot {
        item_id: snap.item_id,
        id: sanitize_tray_str(&snap.id),
        title: sanitize_tray_str(&snap.title),
        status,
        icon_name: sanitize_tray_str(&snap.icon_name),
        icon_pixmap: snap
            .icon_pixmap
            .iter()
            .filter_map(sanitize_tray_pixmap)
            .take(MAX_TRAY_PIXMAPS_PER_ITEM)
            .collect(),
        attention_icon_name: sanitize_tray_str(&snap.attention_icon_name),
        attention_icon_pixmap: snap
            .attention_icon_pixmap
            .iter()
            .filter_map(sanitize_tray_pixmap)
            .take(MAX_TRAY_PIXMAPS_PER_ITEM)
            .collect(),
        tooltip_title: sanitize_tray_str(&snap.tooltip_title),
        tooltip_body: sanitize_tray_str(&snap.tooltip_body),
        has_menu: snap.has_menu,
    }
}

fn sanitize_tray_menu_node_rec(
    node: &TrayMenuNode,
    depth: usize,
    remaining_nodes: &mut usize,
    remaining_icon_bytes: &mut usize,
) -> TrayMenuNode {
    let icon_data = node.icon_data.as_ref().and_then(|bytes| {
        if !bytes.is_empty()
            && bytes.len() <= MAX_TRAY_ICON_DATA_BYTES
            && bytes.len() <= *remaining_icon_bytes
        {
            *remaining_icon_bytes -= bytes.len();
            Some(bytes.clone())
        } else {
            None
        }
    });

    let shortcut = node.shortcut.as_ref().map(|chords| {
        chords
            .iter()
            .take(4)
            .map(|keys| keys.iter().take(8).map(|k| sanitize_tray_str(k)).collect())
            .collect()
    });

    let mut children = Vec::new();
    if depth < MAX_TRAY_MENU_DEPTH {
        for child in &node.children {
            if *remaining_nodes == 0 {
                break;
            }
            *remaining_nodes -= 1;
            children.push(sanitize_tray_menu_node_rec(
                child,
                depth + 1,
                remaining_nodes,
                remaining_icon_bytes,
            ));
        }
    }

    TrayMenuNode {
        id: node.id,
        label: sanitize_tray_str(&node.label),
        enabled: node.enabled,
        visible: node.visible,
        is_separator: node.is_separator,
        toggle_type: node.toggle_type.as_deref().map(sanitize_tray_str),
        toggle_state: node.toggle_state,
        icon_name: node.icon_name.as_deref().map(sanitize_tray_str),
        icon_data,
        shortcut,
        children_display: node.children_display.as_deref().map(sanitize_tray_str),
        children,
    }
}

pub fn sanitize_tray_menu_node(node: &TrayMenuNode) -> TrayMenuNode {
    let mut remaining_nodes = MAX_TRAY_MENU_NODES.saturating_sub(1);
    let mut remaining_icon_bytes = MAX_TRAY_MENU_TOTAL_ICON_BYTES;
    sanitize_tray_menu_node_rec(node, 0, &mut remaining_nodes, &mut remaining_icon_bytes)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum PortalResponse {
    Ok,
    NotificationId { id: u32 },
    GrantedFiles { guest_paths: Vec<PathBuf> },
    OAuthCallback {
        request: Vec<u8>,
    },
    SettingChanged {
        namespace: String,
        key: String,
        value: SettingValue,
    },
    CameraPresent { present: bool },
    PipeWireRemote { token_hex: String },
    ScreenCastCapabilitiesReply {
        available_source_types: u32,
        available_cursor_modes: u32,
    },
    ScreenCastSessionCreated { session_id: u64 },
    ScreenCastStarted { streams: Vec<ScreenCastStream> },
    Error { message: String },
}

/// Writes a binary-framed message (`[u8 kind][u32 be len][payload]`), rejecting payloads over `MAX_FRAME_LEN`.
pub fn write_frame<W: Write>(w: &mut W, kind: FrameKind, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "frame payload length {} exceeds maximum {MAX_FRAME_LEN}",
                payload.len()
            ),
        ));
    }

    let len_bytes = (payload.len() as u32).to_be_bytes();
    let header = [
        kind as u8,
        len_bytes[0],
        len_bytes[1],
        len_bytes[2],
        len_bytes[3],
    ];
    w.write_all(&header)?;
    w.write_all(payload)?;
    Ok(())
}

/// Reads a single binary-framed message, returning `Ok(None)` only on clean EOF at header byte 0.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<(FrameKind, Vec<u8>)>> {
    let mut kind_buf = [0u8; 1];
    loop {
        match r.read(&mut kind_buf) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;

    let kind = FrameKind::try_from(kind_buf[0])?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds maximum {MAX_FRAME_LEN}"),
        ));
    }

    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok(Some((kind, payload)))
}

/// Serializes `msg` as JSON and writes it in a `FrameKind::ControlJson` frame.
pub fn write_json_frame<W: Write, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let payload =
        serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    write_frame(w, FrameKind::ControlJson, &payload)
}

/// Reads a frame and deserializes it as JSON, rejecting non-`ControlJson` frames or invalid JSON.
pub fn read_json_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<Option<T>> {
    let Some((kind, payload)) = read_frame(r)? else {
        return Ok(None);
    };
    if kind != FrameKind::ControlJson {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected ControlJson frame, got {kind:?}"),
        ));
    }
    let msg = serde_json::from_slice(&payload)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip_eof_and_size_limit() {
        let mut buf = Vec::new();
        write_frame(&mut buf, FrameKind::StdinData, b"hello").expect("write stdin frame");
        write_frame(&mut buf, FrameKind::StdoutData, b"").expect("write empty stdout frame");
        write_frame(&mut buf, FrameKind::StderrData, b"err").expect("write stderr frame");

        let mut cursor = Cursor::new(&buf);
        assert_eq!(
            read_frame(&mut cursor).expect("read stdin"),
            Some((FrameKind::StdinData, b"hello".to_vec()))
        );
        assert_eq!(
            read_frame(&mut cursor).expect("read empty stdout"),
            Some((FrameKind::StdoutData, Vec::new()))
        );
        assert_eq!(
            read_frame(&mut cursor).expect("read stderr"),
            Some((FrameKind::StderrData, b"err".to_vec()))
        );
        assert_eq!(read_frame(&mut cursor).expect("clean EOF"), None);

        // Oversized write rejected with InvalidInput
        let oversized = vec![0u8; MAX_FRAME_LEN + 1];
        let err = write_frame(&mut Vec::new(), FrameKind::StdinData, &oversized).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Oversized read rejected with InvalidData
        let mut bad_len = vec![FrameKind::StdinData as u8];
        bad_len.extend_from_slice(&((MAX_FRAME_LEN as u32) + 1).to_be_bytes());
        let err = read_frame(&mut Cursor::new(&bad_len)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Unknown FrameKind rejected with InvalidData
        let mut bad_kind = vec![99u8];
        bad_kind.extend_from_slice(&0u32.to_be_bytes());
        let err = read_frame(&mut Cursor::new(&bad_kind)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Partial header rejected with UnexpectedEof
        let err = read_frame(&mut Cursor::new(&[FrameKind::StdinData as u8, 0, 0])).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Partial body rejected with UnexpectedEof
        let mut partial_body = vec![FrameKind::StdoutData as u8];
        partial_body.extend_from_slice(&5u32.to_be_bytes());
        partial_body.extend_from_slice(b"abc");
        let err = read_frame(&mut Cursor::new(&partial_body)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        // Non-ControlJson frame rejected by read_json_frame
        let mut data_frame = Vec::new();
        write_frame(&mut data_frame, FrameKind::StdoutData, b"{}").unwrap();
        let err = read_json_frame::<_, GuestControl>(&mut Cursor::new(&data_frame)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn guest_and_host_control_json_roundtrip() {
        let mut env = BTreeMap::new();
        env.insert("TERM".to_string(), "xterm-256color".to_string());
        let exec_params = ExecParams {
            command: vec!["/bin/sh".to_string(), "-i".to_string()],
            workdir: PathBuf::from("/workspace"),
            env,
            tty: true,
            cols: 120,
            rows: 40,
            detach: false,
        };

        let guest_msgs = vec![
            GuestControl::Exec(exec_params.clone()),
            GuestControl::StdinEof,
            GuestControl::Resize {
                cols: 100,
                rows: 30,
            },
            GuestControl::Signal { sig: 15 },
            GuestControl::Status,
            GuestControl::Shutdown,
            GuestControl::Started { id: 7, pid: 1234 },
            GuestControl::Exited { code: 42 },
            GuestControl::StatusReply {
                active_procs: vec![GuestProcInfo {
                    id: 7,
                    pid: 1234,
                    command: vec!["/bin/sh".to_string()],
                }],
            },
            GuestControl::Error {
                message: "boom".to_string(),
            },
        ];

        let mut buf = Vec::new();
        for msg in &guest_msgs {
            write_json_frame(&mut buf, msg).expect("write GuestControl");
        }
        let mut cursor = Cursor::new(&buf);
        for expected in &guest_msgs {
            let decoded: Option<GuestControl> =
                read_json_frame(&mut cursor).expect("read GuestControl");
            assert_eq!(decoded.as_ref(), Some(expected));
        }
        assert_eq!(
            read_json_frame::<_, GuestControl>(&mut cursor).expect("EOF"),
            None
        );

        let host_msgs = vec![
            HostControl::Exec(exec_params),
            HostControl::StdinEof,
            HostControl::Resize { cols: 80, rows: 24 },
            HostControl::Signal { sig: 2 },
            HostControl::Status,
            HostControl::Stop { force: true },
            HostControl::Started { id: 1, pid: 55 },
            HostControl::Exited { code: 0 },
            HostControl::StatusReply(SessionInfo {
                profile: "dev".to_string(),
                supervisor_pid: 100,
                vmm_pid: 101,
                active_procs: vec![GuestProcInfo {
                    id: 1,
                    pid: 55,
                    command: vec!["/bin/bash".to_string()],
                }],
            }),
            HostControl::Stopped,
            HostControl::Error {
                message: "failed".to_string(),
            },
        ];

        let mut buf = Vec::new();
        for msg in &host_msgs {
            write_json_frame(&mut buf, msg).expect("write HostControl");
        }
        let mut cursor = Cursor::new(&buf);
        for expected in &host_msgs {
            let decoded: Option<HostControl> =
                read_json_frame(&mut cursor).expect("read HostControl");
            assert_eq!(decoded.as_ref(), Some(expected));
        }
        assert_eq!(
            read_json_frame::<_, HostControl>(&mut cursor).expect("EOF"),
            None
        );
    }

    #[test]
    fn exec_params_detach_json_roundtrip_and_default() {
        let omitted_json = r#"{
            "command": ["/bin/echo", "hi"],
            "workdir": "/workspace",
            "env": {},
            "tty": false,
            "cols": 80,
            "rows": 24
        }"#;
        let decoded: ExecParams =
            serde_json::from_str(omitted_json).expect("decode ExecParams without detach");
        assert!(!decoded.detach);

        let detached = ExecParams {
            detach: true,
            ..decoded.clone()
        };
        let mut buf = Vec::new();
        write_json_frame(&mut buf, &GuestControl::Exec(detached.clone()))
            .expect("write detached GuestControl");
        let mut cursor = Cursor::new(&buf);
        let roundtrip = read_json_frame::<_, GuestControl>(&mut cursor)
            .expect("read detached GuestControl")
            .expect("expected Exec frame");
        assert_eq!(roundtrip, GuestControl::Exec(detached));
    }

    #[test]
    fn portal_request_and_response_json_roundtrip() {
        let requests = vec![
            PortalRequest::OpenUri {
                uri: "https://example.com/auth".to_string(),
                oauth_port: Some(8085),
            },
            PortalRequest::OpenUri {
                uri: "http://localhost:3000".to_string(),
                oauth_port: None,
            },
            PortalRequest::OpenDirectory {
                guest_path: "/home/sandbox/Downloads".to_string(),
            },
            PortalRequest::OpenUriFile {
                guest_path: "/home/sandbox/Downloads/file.pdf".to_string(),
            },
            PortalRequest::Notify {
                app_name: "Firefox".to_string(),
                summary: "Download complete".to_string(),
                body: "archive.tar.gz".to_string(),
                replaces_id: 42,
                expire_timeout_ms: -1,
            },
            PortalRequest::CloseNotification { id: 42 },
            PortalRequest::OpenFile {
                title: "Select file".to_string(),
                multiple: true,
                directory: true,
                filters: vec![
                    FileFilter {
                        name: "Images".to_string(),
                        patterns: vec![
                            FileFilterPattern {
                                kind: 0,
                                pattern: "*.png".to_string(),
                            },
                            FileFilterPattern {
                                kind: 1,
                                pattern: "image/jpeg".to_string(),
                            },
                        ],
                    },
                ],
                current_filter: Some(FileFilter {
                    name: "Images".to_string(),
                    patterns: vec![FileFilterPattern {
                        kind: 0,
                        pattern: "*.png".to_string(),
                    }],
                }),
            },
            PortalRequest::SaveFile {
                title: "Save output".to_string(),
                suggested_name: "report.pdf".to_string(),
                staged_file: "report.pdf".to_string(),
            },
            PortalRequest::PrepareSaveFile {
                title: "Save output".to_string(),
                suggested_name: "report.pdf".to_string(),
                filters: vec![FileFilter {
                    name: "PDF".to_string(),
                    patterns: vec![FileFilterPattern {
                        kind: 0,
                        pattern: "*.pdf".to_string(),
                    }],
                }],
                current_filter: None,
            },
            PortalRequest::SubscribeSettings,
            PortalRequest::TraySubscribe,
            PortalRequest::OAuthResponse {
                response: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_vec(),
            },
            PortalRequest::CameraIsPresent,
            PortalRequest::CameraAccess,
            PortalRequest::CameraOpenPipeWireRemote,
            PortalRequest::ScreenCastCapabilities,
            PortalRequest::ScreenCastCreateSession,
            PortalRequest::ScreenCastSelectSources {
                session_id: 1,
                types: 3,
                multiple: true,
                cursor_mode: 2,
            },
            PortalRequest::ScreenCastStart { session_id: 1 },
            PortalRequest::ScreenCastOpenPipeWireRemote { session_id: 1 },
            PortalRequest::ScreenCastCloseSession { session_id: 1 },
        ];

        let mut req_buf = Vec::new();
        for req in &requests {
            write_json_frame(&mut req_buf, req).expect("write PortalRequest");
        }
        let mut req_cursor = Cursor::new(&req_buf);
        for expected in &requests {
            let decoded: Option<PortalRequest> =
                read_json_frame(&mut req_cursor).expect("read PortalRequest");
            assert_eq!(decoded.as_ref(), Some(expected));
        }
        assert_eq!(
            read_json_frame::<_, PortalRequest>(&mut req_cursor).expect("EOF"),
            None
        );

        let open_uri_defaults: PortalRequest =
            serde_json::from_str(r#"{"type":"open-uri","uri":"https://example.com"}"#)
                .expect("deserialize OpenUri defaults");
        assert_eq!(
            open_uri_defaults,
            PortalRequest::OpenUri {
                uri: "https://example.com".to_string(),
                oauth_port: None,
            }
        );

        let open_file_defaults: PortalRequest =
            serde_json::from_str(r#"{"type":"open-file","title":"Open"}"#)
                .expect("deserialize OpenFile defaults");
        assert_eq!(
            open_file_defaults,
            PortalRequest::OpenFile {
                title: "Open".to_string(),
                multiple: false,
                directory: false,
                filters: Vec::new(),
                current_filter: None,
            }
        );

        let prepare_save_defaults: PortalRequest = serde_json::from_str(
            r#"{"type":"prepare-save-file","title":"Save","suggested_name":"a.txt"}"#,
        )
        .expect("deserialize PrepareSaveFile defaults");
        assert_eq!(
            prepare_save_defaults,
            PortalRequest::PrepareSaveFile {
                title: "Save".to_string(),
                suggested_name: "a.txt".to_string(),
                filters: Vec::new(),
                current_filter: None,
            }
        );

        let responses = vec![
            PortalResponse::Ok,
            PortalResponse::NotificationId { id: 7 },
            PortalResponse::GrantedFiles {
                guest_paths: vec![
                    PathBuf::from("/run/microbox-grants/abc-doc.pdf"),
                    PathBuf::from("/run/microbox-grants/def-img.png"),
                ],
            },
            PortalResponse::OAuthCallback {
                request: b"GET /cb?code=123 HTTP/1.1\r\nHost: 127.0.0.1:8085\r\n\r\n".to_vec(),
            },
            PortalResponse::SettingChanged {
                namespace: "org.freedesktop.appearance".to_string(),
                key: "color-scheme".to_string(),
                value: SettingValue::Uint32(1),
            },
            PortalResponse::SettingChanged {
                namespace: "org.gnome.desktop.interface".to_string(),
                key: "cursor-size".to_string(),
                value: SettingValue::Int32(24),
            },
            PortalResponse::SettingChanged {
                namespace: "org.gnome.desktop.interface".to_string(),
                key: "gtk-theme".to_string(),
                value: SettingValue::String("Adwaita-dark".to_string()),
            },
            PortalResponse::SettingChanged {
                namespace: "org.freedesktop.appearance".to_string(),
                key: "accent-color".to_string(),
                value: SettingValue::AccentColorRgb([13107, 26214, 65535]),
            },
            PortalResponse::CameraPresent { present: true },
            PortalResponse::PipeWireRemote {
                token_hex: "0123456789abcdef0123456789abcdef".to_string(),
            },
            PortalResponse::ScreenCastCapabilitiesReply {
                available_source_types: 3,
                available_cursor_modes: 7,
            },
            PortalResponse::ScreenCastSessionCreated { session_id: 9 },
            PortalResponse::ScreenCastStarted {
                streams: vec![
                    ScreenCastStream {
                        node_id: 42,
                        source_type: Some(1),
                        width: Some(1920),
                        height: Some(1080),
                        x: Some(0),
                        y: Some(0),
                        id: Some("stream-0".to_string()),
                    },
                    ScreenCastStream {
                        node_id: 43,
                        source_type: None,
                        width: None,
                        height: None,
                        x: None,
                        y: None,
                        id: None,
                    },
                ],
            },
            PortalResponse::Error {
                message: "permission denied".to_string(),
            },
        ];

        let mut resp_buf = Vec::new();
        for resp in &responses {
            write_json_frame(&mut resp_buf, resp).expect("write PortalResponse");
        }
        let mut resp_cursor = Cursor::new(&resp_buf);
        for expected in &responses {
            let decoded: Option<PortalResponse> =
                read_json_frame(&mut resp_cursor).expect("read PortalResponse");
            assert_eq!(decoded.as_ref(), Some(expected));
        }
        assert_eq!(
            read_json_frame::<_, PortalResponse>(&mut resp_cursor).expect("EOF"),
            None
        );
    }

    #[test]
    fn sanitize_file_filters_caps_and_strips_invalid() {
        let long_str = "a".repeat(MAX_FILTER_STR_LEN + 20);
        let mut many_patterns: Vec<FileFilterPattern> = (0..MAX_PATTERNS_PER_FILTER + 10)
            .map(|i| FileFilterPattern {
                kind: 0,
                pattern: format!("*.ext{i}"),
            })
            .collect();
        many_patterns[0] = FileFilterPattern {
            kind: 0,
            pattern: "*.png\0\n\x07".to_string(),
        };
        many_patterns[1] = FileFilterPattern {
            kind: 2,
            pattern: "*.ignored".to_string(),
        };
        many_patterns[2] = FileFilterPattern {
            kind: 1,
            pattern: "\0\x01".to_string(),
        };

        let mut filters = vec![
            FileFilter {
                name: format!("{long_str}\0\t"),
                patterns: many_patterns,
            },
            FileFilter {
                name: "OnlyInvalid".to_string(),
                patterns: vec![
                    FileFilterPattern {
                        kind: 2,
                        pattern: "*.foo".to_string(),
                    },
                    FileFilterPattern {
                        kind: 0,
                        pattern: String::new(),
                    },
                ],
            },
        ];
        for i in 0..MAX_FILE_FILTERS + 5 {
            filters.push(FileFilter {
                name: format!("Extra{i}"),
                patterns: vec![FileFilterPattern {
                    kind: 0,
                    pattern: format!("*.f{i}"),
                }],
            });
        }

        let sanitized = sanitize_file_filters(&filters);
        assert_eq!(sanitized.len(), MAX_FILE_FILTERS - 1);
        assert_eq!(sanitized[0].name.chars().count(), MAX_FILTER_STR_LEN);
        assert!(!sanitized[0].name.contains('\0'));
        // MAX_PATTERNS_PER_FILTER took indices 0..MAX_PATTERNS_PER_FILTER; indices 1 (kind=2) and 2 (empty after strip) were dropped.
        assert_eq!(sanitized[0].patterns.len(), MAX_PATTERNS_PER_FILTER - 2);
        assert_eq!(sanitized[0].patterns[0].pattern, "*.png");
        assert!(sanitized.iter().all(|f| f.name != "OnlyInvalid"));

        // Verify exact cap when all MAX_FILE_FILTERS + 5 are valid.
        let all_valid: Vec<FileFilter> = (0..MAX_FILE_FILTERS + 5)
            .map(|i| FileFilter {
                name: format!("Filter{i}"),
                patterns: vec![FileFilterPattern {
                    kind: 0,
                    pattern: "*.txt".to_string(),
                }],
            })
            .collect();
        assert_eq!(sanitize_file_filters(&all_valid).len(), MAX_FILE_FILTERS);
    }

    #[test]
    fn tray_messages_base64_json_roundtrip() {
        let req = PortalRequest::TraySubscribe;
        let mut req_buf = Vec::new();
        write_json_frame(&mut req_buf, &req).expect("write TraySubscribe");
        let decoded_req: Option<PortalRequest> =
            read_json_frame(&mut Cursor::new(&req_buf)).expect("read TraySubscribe");
        assert_eq!(decoded_req, Some(req));

        // Test base64 roundtrip across lengths 0, 1, 2, 3, 4, 16 via TrayPixmap and icon_data.
        for len in [0usize, 1, 2, 3, 4, 16] {
            let bytes: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let pm = TrayPixmap {
                width: 2,
                height: 2,
                argb32: bytes.clone(),
            };
            let json = serde_json::to_string(&pm).expect("serialize TrayPixmap");
            let back: TrayPixmap = serde_json::from_str(&json).expect("deserialize TrayPixmap");
            assert_eq!(back, pm);
        }

        // Reject invalid base64 length/characters.
        assert!(serde_json::from_str::<TrayPixmap>(
            r#"{"width":1,"height":1,"argb32":"abc"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<TrayPixmap>(
            r#"{"width":1,"height":1,"argb32":"ab*d"}"#
        )
        .is_err());

        let guest_msgs = vec![
            TrayGuestMsg::UpsertItem(TrayItemSnapshot {
                item_id: 1,
                id: "spotify".to_string(),
                title: "Spotify".to_string(),
                status: "Active".to_string(),
                icon_name: "spotify-client".to_string(),
                icon_pixmap: vec![TrayPixmap {
                    width: 2,
                    height: 2,
                    argb32: vec![0xff; 16],
                }],
                attention_icon_name: String::new(),
                attention_icon_pixmap: vec![TrayPixmap {
                    width: 1,
                    height: 1,
                    argb32: vec![1, 2, 3, 4],
                }],
                tooltip_title: "Spotify".to_string(),
                tooltip_body: "Playing".to_string(),
                has_menu: true,
            }),
            TrayGuestMsg::RemoveItem { item_id: 1 },
            TrayGuestMsg::MenuLayoutUpdated {
                item_id: 1,
                revision: 5,
            },
            TrayGuestMsg::MenuLayoutReply {
                req_id: 99,
                revision: 5,
                root: Some(TrayMenuNode {
                    id: 0,
                    label: String::new(),
                    enabled: true,
                    visible: true,
                    is_separator: false,
                    toggle_type: None,
                    toggle_state: -1,
                    icon_name: None,
                    icon_data: None,
                    shortcut: None,
                    children_display: Some("submenu".to_string()),
                    children: vec![TrayMenuNode {
                        id: 10,
                        label: "Quit".to_string(),
                        enabled: true,
                        visible: true,
                        is_separator: false,
                        toggle_type: Some("checkmark".to_string()),
                        toggle_state: 1,
                        icon_name: Some("application-exit".to_string()),
                        icon_data: Some(vec![0x89, 0x50, 0x4e, 0x47, 0x0d]),
                        shortcut: Some(vec![vec!["Control".to_string(), "q".to_string()]]),
                        children_display: None,
                        children: Vec::new(),
                    }],
                }),
            },
            TrayGuestMsg::MenuLayoutReply {
                req_id: 100,
                revision: 0,
                root: None,
            },
            TrayGuestMsg::MenuAboutToShowReply {
                req_id: 101,
                need_update: true,
            },
        ];

        let mut g_buf = Vec::new();
        for msg in &guest_msgs {
            write_json_frame(&mut g_buf, msg).expect("write TrayGuestMsg");
        }
        let mut g_cur = Cursor::new(&g_buf);
        for expected in &guest_msgs {
            let decoded: Option<TrayGuestMsg> =
                read_json_frame(&mut g_cur).expect("read TrayGuestMsg");
            assert_eq!(decoded.as_ref(), Some(expected));
        }
        assert_eq!(
            read_json_frame::<_, TrayGuestMsg>(&mut g_cur).expect("EOF"),
            None
        );

        let host_msgs = vec![
            TrayHostMsg::Activate {
                item_id: 1,
                x: 10,
                y: 20,
            },
            TrayHostMsg::SecondaryActivate {
                item_id: 1,
                x: 11,
                y: 22,
            },
            TrayHostMsg::Scroll {
                item_id: 1,
                delta: -120,
                orientation: "vertical".to_string(),
            },
            TrayHostMsg::MenuAboutToShow {
                req_id: 7,
                item_id: 1,
                menu_item_id: 0,
            },
            TrayHostMsg::MenuGetLayout {
                req_id: 8,
                item_id: 1,
                parent_id: 0,
                recursion_depth: -1,
            },
            TrayHostMsg::MenuEvent {
                item_id: 1,
                menu_item_id: 10,
                event_id: "clicked".to_string(),
                timestamp: 12345,
            },
        ];

        let mut h_buf = Vec::new();
        for msg in &host_msgs {
            write_json_frame(&mut h_buf, msg).expect("write TrayHostMsg");
        }
        let mut h_cur = Cursor::new(&h_buf);
        for expected in &host_msgs {
            let decoded: Option<TrayHostMsg> =
                read_json_frame(&mut h_cur).expect("read TrayHostMsg");
            assert_eq!(decoded.as_ref(), Some(expected));
        }
        assert_eq!(
            read_json_frame::<_, TrayHostMsg>(&mut h_cur).expect("EOF"),
            None
        );
    }

    #[test]
    fn sanitize_tray_enforces_bounds_and_invalid_pixmaps() {
        let long = "x".repeat(MAX_TRAY_STR_LEN + 50);
        let cleaned = sanitize_tray_str(&format!("a\0b\nc\td\x07{long}"));
        assert_eq!(cleaned.chars().count(), MAX_TRAY_STR_LEN);
        assert!(cleaned.starts_with("ab c d"));
        assert!(!cleaned.contains('\0'));
        assert!(!cleaned.contains('\x07'));

        let bad_dims = TrayPixmap {
            width: MAX_TRAY_PIXMAP_DIM + 1,
            height: 1,
            argb32: vec![0; (MAX_TRAY_PIXMAP_DIM as usize + 1) * 4],
        };
        let zero_dim = TrayPixmap {
            width: 0,
            height: 4,
            argb32: Vec::new(),
        };
        let mismatched = TrayPixmap {
            width: 2,
            height: 2,
            argb32: vec![0; 12],
        };
        let valid_1 = TrayPixmap {
            width: 1,
            height: 1,
            argb32: vec![1, 2, 3, 4],
        };
        let valid_2 = TrayPixmap {
            width: 2,
            height: 2,
            argb32: vec![5; 16],
        };
        let valid_3 = TrayPixmap {
            width: 4,
            height: 4,
            argb32: vec![9; 64],
        };

        let snap = TrayItemSnapshot {
            item_id: 42,
            id: "id\0\n".to_string(),
            title: "Title\t\x01".to_string(),
            status: "BogusStatus".to_string(),
            icon_name: "icon\x1b".to_string(),
            icon_pixmap: vec![
                bad_dims,
                zero_dim,
                mismatched,
                valid_1.clone(),
                valid_2.clone(),
                valid_3,
            ],
            attention_icon_name: "attn\0".to_string(),
            attention_icon_pixmap: vec![valid_1.clone(), valid_2.clone()],
            tooltip_title: "tip\n1".to_string(),
            tooltip_body: "body\t2".to_string(),
            has_menu: true,
        };
        let s_snap = sanitize_tray_item_snapshot(&snap);
        assert_eq!(s_snap.id, "id ");
        assert_eq!(s_snap.title, "Title ");
        assert_eq!(s_snap.status, "Active");
        assert_eq!(s_snap.icon_name, "icon");
        assert_eq!(s_snap.icon_pixmap, vec![valid_1, valid_2]);
        assert_eq!(s_snap.attention_icon_name, "attn");
        assert_eq!(s_snap.attention_icon_pixmap.len(), MAX_TRAY_PIXMAPS_PER_ITEM);
        assert_eq!(s_snap.tooltip_title, "tip 1");
        assert_eq!(s_snap.tooltip_body, "body 2");

        // Depth cap (MAX_TRAY_MENU_DEPTH = 8)
        let mut deep = TrayMenuNode {
            id: 12,
            label: "leaf".to_string(),
            enabled: true,
            visible: true,
            is_separator: false,
            toggle_type: None,
            toggle_state: -1,
            icon_name: None,
            icon_data: None,
            shortcut: None,
            children_display: None,
            children: Vec::new(),
        };
        for i in (0..12).rev() {
            deep = TrayMenuNode {
                id: i,
                label: format!("lvl{i}"),
                enabled: true,
                visible: true,
                is_separator: false,
                toggle_type: None,
                toggle_state: -1,
                icon_name: None,
                icon_data: None,
                shortcut: None,
                children_display: None,
                children: vec![deep],
            };
        }
        let s_deep = sanitize_tray_menu_node(&deep);
        let mut depth = 0usize;
        let mut cur = &s_deep;
        while let Some(child) = cur.children.first() {
            depth += 1;
            cur = child;
        }
        assert_eq!(depth, MAX_TRAY_MENU_DEPTH);

        // Node count cap (256) and tree-wide icon_data cap (256 KiB)
        let many_children: Vec<TrayMenuNode> = (1..=300)
            .map(|i| TrayMenuNode {
                id: i,
                label: format!("item-{i}\0"),
                enabled: true,
                visible: true,
                is_separator: false,
                toggle_type: None,
                toggle_state: -1,
                icon_name: None,
                icon_data: Some(vec![0xab; MAX_TRAY_ICON_DATA_BYTES]),
                shortcut: Some(vec![vec!["Ctrl\n".to_string(); 12]; 6]),
                children_display: None,
                children: Vec::new(),
            })
            .collect();
        let wide_root = TrayMenuNode {
            id: 0,
            label: "root".to_string(),
            enabled: true,
            visible: true,
            is_separator: false,
            toggle_type: None,
            toggle_state: -1,
            icon_name: None,
            icon_data: Some(vec![0xcd; MAX_TRAY_ICON_DATA_BYTES + 1]),
            shortcut: None,
            children_display: None,
            children: many_children,
        };
        let s_wide = sanitize_tray_menu_node(&wide_root);
        assert!(s_wide.icon_data.is_none()); // > MAX_TRAY_ICON_DATA_BYTES
        assert_eq!(1 + s_wide.children.len(), MAX_TRAY_MENU_NODES);
        let total_icon_bytes: usize = s_wide
            .children
            .iter()
            .filter_map(|c| c.icon_data.as_ref().map(Vec::len))
            .sum();
        assert_eq!(total_icon_bytes, MAX_TRAY_MENU_TOTAL_ICON_BYTES);
        let first_sc = s_wide.children[0].shortcut.as_ref().unwrap();
        assert_eq!(first_sc.len(), 4);
        assert_eq!(first_sc[0].len(), 8);
        assert_eq!(first_sc[0][0], "Ctrl ");

        let msg = TrayGuestMsg::MenuLayoutReply {
            req_id: 1,
            revision: 1,
            root: Some(s_wide),
        };
        let mut frame_buf = Vec::new();
        write_json_frame(&mut frame_buf, &msg).expect("write bounded menu reply");
        assert!(frame_buf.len() < MAX_FRAME_LEN);
    }
}
