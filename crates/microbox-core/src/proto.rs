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
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum PortalRequest {
    OpenUri {
        uri: String,
        #[serde(default)]
        oauth_port: Option<u16>,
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
    OAuthResponse {
        response: Vec<u8>,
    },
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
            PortalRequest::OAuthResponse {
                response: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_vec(),
            },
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
}
