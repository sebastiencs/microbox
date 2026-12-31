use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use microbox_core::{PortalResponse, ScreenCastStream};
use tema_dbus::blocking::{BlockingClient, ReceivedMessage};
use tema_dbus::wire::{Message, Value};

use crate::pw_bridge::{PW_TOKEN_LEN, PwBridgeHandle};

pub const MAX_SCREENCAST_SESSIONS: usize = 4;

const MAX_SCREENCAST_STREAMS: usize = 16;
const DBUS_CALL_TIMEOUT: Duration = Duration::from_secs(2);
const PORTAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const PORTAL_DIALOG_TIMEOUT: Duration = Duration::from_secs(120);
const RESPONSE_POLL_CHUNK: Duration = Duration::from_millis(250);
const SESSION_LOOP_POLL: Duration = Duration::from_millis(100);

const PORTAL_DEST: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const CAMERA_IFACE: &str = "org.freedesktop.portal.Camera";
const SCREENCAST_IFACE: &str = "org.freedesktop.portal.ScreenCast";
const REQUEST_IFACE: &str = "org.freedesktop.portal.Request";
const SESSION_IFACE: &str = "org.freedesktop.portal.Session";

fn err_resp(message: impl Into<String>) -> PortalResponse {
    PortalResponse::Error {
        message: message.into(),
    }
}

/// Encodes a 16-byte PipeWire bridge token as 32 lowercase hex characters.
pub fn encode_token_hex(token: &[u8; PW_TOKEN_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(PW_TOKEN_LEN * 2);
    for &b in token {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn unwrap_variant(mut val: &Value) -> &Value {
    while let Value::Variant(inner) = val {
        val = inner.as_ref();
    }
    val
}

fn find_dict_sv_value<'a>(entries: &'a [Value], target_key: &str) -> Option<&'a Value> {
    for item in entries {
        let Value::DictEntry(k, v) = item else {
            continue;
        };
        if matches!(k.as_ref(), Value::String(s) if s == target_key) {
            return Some(unwrap_variant(v.as_ref()));
        }
    }
    None
}

/// Decodes the `"streams"` `a(ua{sv})` entry from a host `ScreenCast.Start` response, ignoring
/// `restore_token` and capping at 16 streams.
pub fn parse_screencast_streams(results: &[Value]) -> Vec<ScreenCastStream> {
    let Some(Value::Array { items, .. }) = find_dict_sv_value(results, "streams") else {
        return Vec::new();
    };

    let mut streams = Vec::with_capacity(items.len().min(MAX_SCREENCAST_STREAMS));
    for item in items.iter().take(MAX_SCREENCAST_STREAMS) {
        let Value::Struct(fields) = unwrap_variant(item) else {
            continue;
        };
        let [Value::Uint32(node_id), Value::Array { items: props, .. }] = fields.as_slice() else {
            continue;
        };

        let mut source_type = None;
        let mut width = None;
        let mut height = None;
        let mut x = None;
        let mut y = None;
        let mut id = None;

        for prop in props {
            let Value::DictEntry(k, v) = prop else {
                continue;
            };
            let Value::String(key) = k.as_ref() else {
                continue;
            };
            let val = unwrap_variant(v.as_ref());
            match key.as_str() {
                "source_type" => {
                    if let Value::Uint32(st) = val {
                        source_type = Some(*st);
                    }
                }
                "size" => {
                    if let Value::Struct(dims) = val
                        && let [Value::Int32(w), Value::Int32(h)] = dims.as_slice()
                    {
                        width = Some(*w);
                        height = Some(*h);
                    }
                }
                "position" => {
                    if let Value::Struct(pos) = val
                        && let [Value::Int32(px), Value::Int32(py)] = pos.as_slice()
                    {
                        x = Some(*px);
                        y = Some(*py);
                    }
                }
                "id" => {
                    if let Value::String(stream_id) = val {
                        id = Some(stream_id.clone());
                    }
                }
                _ => {}
            }
        }

        streams.push(ScreenCastStream {
            node_id: *node_id,
            source_type,
            width,
            height,
            x,
            y,
            id,
        });
    }
    streams
}

fn wait_for_portal_response(
    client: &mut BlockingClient,
    handle_path: &str,
    timeout: Duration,
    stop: &AtomicBool,
) -> Result<(u32, Vec<Value>), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if stop.load(Ordering::Acquire) {
            return Err("VM stopping".to_string());
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err("portal request timed out".to_string());
        };
        if remaining.is_zero() {
            return Err("portal request timed out".to_string());
        }
        let chunk = remaining.min(RESPONSE_POLL_CHUNK);
        match client.wait_for_signal(
            |m| {
                m.msg.path.as_deref() == Some(handle_path)
                    && m.msg.interface.as_deref() == Some(REQUEST_IFACE)
                    && m.msg.member.as_deref() == Some("Response")
            },
            Some(chunk),
        ) {
            Ok(None) => continue,
            Ok(Some(sig)) => {
                let mut body = sig.msg.body.into_iter();
                return match (body.next(), body.next(), body.next()) {
                    (Some(Value::Uint32(code)), Some(Value::Array { items, .. }), None) => {
                        Ok((code, items))
                    }
                    other => Err(format!(
                        "unexpected portal Request.Response payload: {other:?}"
                    )),
                };
            }
            Err(err) => return Err(format!("wait for portal response: {err}")),
        }
    }
}

fn extract_reply_unix_fd(reply: ReceivedMessage) -> Result<OwnedFd, String> {
    let idx = match reply.msg.body.as_slice() {
        [Value::UnixFd(idx)] => *idx as usize,
        other => {
            return Err(format!(
                "unexpected OpenPipeWireRemote reply body: {other:?}"
            ));
        }
    };
    reply
        .fds
        .into_iter()
        .nth(idx)
        .ok_or_else(|| format!("OpenPipeWireRemote reply FD index {idx} out of bounds"))
}

enum SessionCmd {
    SelectSources {
        types: u32,
        multiple: bool,
        cursor_mode: u32,
        reply_tx: mpsc::SyncSender<PortalResponse>,
    },
    Start {
        reply_tx: mpsc::SyncSender<PortalResponse>,
    },
    OpenPipeWireRemote {
        reply_tx: mpsc::SyncSender<PortalResponse>,
    },
    Close {
        reply_tx: mpsc::SyncSender<()>,
    },
}

/// Manages host-side `org.freedesktop.portal.Camera` and `org.freedesktop.portal.ScreenCast`
/// forwarding, session workers, and one-time `pw_bridge` token issuance.
pub struct PwPortalManager {
    camera: bool,
    screen_cast: bool,
    pw_handle: Option<PwBridgeHandle>,
    stop: Arc<AtomicBool>,
    camera_access_granted: AtomicBool,
    next_session_id: AtomicU64,
    sessions: Arc<Mutex<HashMap<u64, mpsc::Sender<SessionCmd>>>>,
}

impl PwPortalManager {
    pub fn new(
        camera: bool,
        screen_cast: bool,
        pw_handle: Option<PwBridgeHandle>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        Self {
            camera,
            screen_cast,
            pw_handle,
            stop,
            camera_access_granted: AtomicBool::new(false),
            next_session_id: AtomicU64::new(1),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn camera_is_present(&self) -> PortalResponse {
        if !self.camera {
            return PortalResponse::CameraPresent { present: false };
        }
        let present = (|| -> Result<bool, String> {
            let mut client = BlockingClient::connect_session(DBUS_CALL_TIMEOUT)
                .map_err(|e| format!("connect session D-Bus: {e}"))?;
            let msg = Message::property_get(PORTAL_DEST, PORTAL_PATH, CAMERA_IFACE, "IsCameraPresent");
            let reply = client
                .call(msg, &[], DBUS_CALL_TIMEOUT)
                .map_err(|e| format!("query IsCameraPresent: {e}"))?;
            let Some(val) = reply.msg.body.first() else {
                return Ok(false);
            };
            Ok(matches!(unwrap_variant(val), Value::Boolean(true)))
        })()
        .unwrap_or(false);
        PortalResponse::CameraPresent { present }
    }

    pub fn camera_access(&self) -> PortalResponse {
        if !self.camera {
            return err_resp("camera bridge is disabled");
        }
        let mut client = match BlockingClient::connect_session(DBUS_CALL_TIMEOUT) {
            Ok(c) => c,
            Err(err) => return err_resp(format!("connect session D-Bus: {err}")),
        };
        if let Err(err) = client.add_match(
            "type='signal',interface='org.freedesktop.portal.Request',member='Response'",
            DBUS_CALL_TIMEOUT,
        ) {
            return err_resp(format!("subscribe portal Request.Response: {err}"));
        }

        let msg = Message::method_call(PORTAL_DEST, PORTAL_PATH, CAMERA_IFACE, "AccessCamera")
            .arg(Value::dict_sv(Vec::new()));
        let reply = match client.call(msg, &[], DBUS_CALL_TIMEOUT) {
            Ok(r) => r,
            Err(err) => return err_resp(format!("Camera.AccessCamera failed: {err}")),
        };
        let handle_path = match reply.msg.body.as_slice() {
            [Value::ObjectPath(path)] => path.clone(),
            other => {
                return err_resp(format!(
                    "unexpected Camera.AccessCamera reply body: {other:?}"
                ));
            }
        };

        match wait_for_portal_response(&mut client, &handle_path, PORTAL_DIALOG_TIMEOUT, &self.stop) {
            Ok((0, _)) => {
                self.camera_access_granted.store(true, Ordering::Release);
                PortalResponse::Ok
            }
            Ok((1, _)) => err_resp("camera access cancelled"),
            Ok((code, _)) => err_resp(format!("camera access failed with portal response code {code}")),
            Err(msg) => err_resp(msg),
        }
    }

    pub fn camera_open_pipewire_remote(&self) -> PortalResponse {
        if !self.camera {
            return err_resp("camera bridge is disabled");
        }
        if !self.camera_access_granted.load(Ordering::Acquire) {
            return err_resp("camera access has not been granted");
        }
        let Some(ref pw_handle) = self.pw_handle else {
            return err_resp("PipeWire bridge is not available");
        };

        let mut client = match BlockingClient::connect_session(DBUS_CALL_TIMEOUT) {
            Ok(c) => c,
            Err(err) => return err_resp(format!("connect session D-Bus: {err}")),
        };
        let msg = Message::method_call(
            PORTAL_DEST,
            PORTAL_PATH,
            CAMERA_IFACE,
            "OpenPipeWireRemote",
        )
        .arg(Value::dict_sv(Vec::new()));
        let reply = match client.call(msg, &[], DBUS_CALL_TIMEOUT) {
            Ok(r) => r,
            Err(err) => return err_resp(format!("Camera.OpenPipeWireRemote failed: {err}")),
        };
        let fd = match extract_reply_unix_fd(reply) {
            Ok(fd) => fd,
            Err(msg) => return err_resp(msg),
        };
        match pw_handle.issue_token(fd) {
            Ok(token) => PortalResponse::PipeWireRemote {
                token_hex: encode_token_hex(&token),
            },
            Err(err) => err_resp(format!("issue PipeWire token: {err}")),
        }
    }

    pub fn screen_cast_capabilities(&self) -> PortalResponse {
        if !self.screen_cast {
            return PortalResponse::ScreenCastCapabilitiesReply {
                available_source_types: 0,
                available_cursor_modes: 0,
            };
        }
        let (available_source_types, available_cursor_modes) = (|| -> Result<(u32, u32), String> {
            let mut client = BlockingClient::connect_session(DBUS_CALL_TIMEOUT)
                .map_err(|e| format!("connect session D-Bus: {e}"))?;
            let msg = Message::method_call(
                PORTAL_DEST,
                PORTAL_PATH,
                "org.freedesktop.DBus.Properties",
                "GetAll",
            )
            .arg(SCREENCAST_IFACE);
            let reply = client
                .call(msg, &[], DBUS_CALL_TIMEOUT)
                .map_err(|e| format!("query ScreenCast properties: {e}"))?;
            let Some(Value::Array { items, .. }) = reply.msg.body.first() else {
                return Ok((0, 0));
            };
            let source_types = match find_dict_sv_value(items, "AvailableSourceTypes") {
                Some(Value::Uint32(n)) => *n,
                _ => 0,
            };
            let cursor_modes = match find_dict_sv_value(items, "AvailableCursorModes") {
                Some(Value::Uint32(n)) => *n,
                _ => 0,
            };
            Ok((source_types, cursor_modes))
        })()
        .unwrap_or((0, 0));

        PortalResponse::ScreenCastCapabilitiesReply {
            available_source_types,
            available_cursor_modes,
        }
    }

    pub fn screen_cast_create_session(&self) -> PortalResponse {
        if !self.screen_cast {
            return err_resp("screen-cast bridge is disabled");
        }
        let Some(pw_handle) = self.pw_handle.clone() else {
            return err_resp("PipeWire bridge is not available");
        };

        let (session_id, cmd_rx) = {
            let mut sessions = self
                .sessions
                .lock()
                .expect("screencast sessions lock poisoned");
            if sessions.len() >= MAX_SCREENCAST_SESSIONS {
                return err_resp(format!(
                    "maximum concurrent screen-cast sessions ({MAX_SCREENCAST_SESSIONS}) reached"
                ));
            }
            let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            let (cmd_tx, cmd_rx) = mpsc::channel();
            sessions.insert(session_id, cmd_tx);
            (session_id, cmd_rx)
        };

        let (init_tx, init_rx) = mpsc::sync_channel(1);
        let worker_stop = Arc::clone(&self.stop);
        let worker_sessions = Arc::clone(&self.sessions);

        let spawn_res = thread::Builder::new()
            .name("microbox-screencast-session".to_string())
            .spawn(move || {
                run_screencast_session_worker(
                    session_id,
                    cmd_rx,
                    init_tx,
                    pw_handle,
                    worker_stop,
                    worker_sessions,
                );
            });

        if let Err(err) = spawn_res {
            if let Ok(mut sessions) = self.sessions.lock() {
                sessions.remove(&session_id);
            }
            return err_resp(format!("spawn screen-cast session worker: {err}"));
        }

        match init_rx.recv() {
            Ok(Ok(())) => PortalResponse::ScreenCastSessionCreated { session_id },
            Ok(Err(msg)) => {
                if let Ok(mut sessions) = self.sessions.lock() {
                    sessions.remove(&session_id);
                }
                err_resp(msg)
            }
            Err(_) => {
                if let Ok(mut sessions) = self.sessions.lock() {
                    sessions.remove(&session_id);
                }
                err_resp("screen-cast session worker terminated during initialization")
            }
        }
    }

    fn send_session_cmd<F>(&self, session_id: u64, make_cmd: F) -> PortalResponse
    where
        F: FnOnce(mpsc::SyncSender<PortalResponse>) -> SessionCmd,
    {
        if !self.screen_cast {
            return err_resp("screen-cast bridge is disabled");
        }
        let tx = {
            let sessions = self
                .sessions
                .lock()
                .expect("screencast sessions lock poisoned");
            sessions.get(&session_id).cloned()
        };
        let Some(tx) = tx else {
            return err_resp(format!("unknown or closed screen-cast session {session_id}"));
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if tx.send(make_cmd(reply_tx)).is_err() {
            if let Ok(mut sessions) = self.sessions.lock() {
                sessions.remove(&session_id);
            }
            return err_resp(format!("screen-cast session {session_id} closed"));
        }
        match reply_rx.recv() {
            Ok(resp) => resp,
            Err(_) => {
                if let Ok(mut sessions) = self.sessions.lock() {
                    sessions.remove(&session_id);
                }
                err_resp(format!("screen-cast session {session_id} closed"))
            }
        }
    }

    pub fn screen_cast_select_sources(
        &self,
        session_id: u64,
        types: u32,
        multiple: bool,
        cursor_mode: u32,
    ) -> PortalResponse {
        self.send_session_cmd(session_id, |reply_tx| SessionCmd::SelectSources {
            types,
            multiple,
            cursor_mode,
            reply_tx,
        })
    }

    pub fn screen_cast_start(&self, session_id: u64) -> PortalResponse {
        self.send_session_cmd(session_id, |reply_tx| SessionCmd::Start { reply_tx })
    }

    pub fn screen_cast_open_pipewire_remote(&self, session_id: u64) -> PortalResponse {
        self.send_session_cmd(session_id, |reply_tx| SessionCmd::OpenPipeWireRemote {
            reply_tx,
        })
    }

    pub fn screen_cast_close_session(&self, session_id: u64) -> PortalResponse {
        if !self.screen_cast {
            return err_resp("screen-cast bridge is disabled");
        }
        let tx = {
            let mut sessions = self
                .sessions
                .lock()
                .expect("screencast sessions lock poisoned");
            sessions.remove(&session_id)
        };
        let Some(tx) = tx else {
            return PortalResponse::Ok;
        };
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if tx.send(SessionCmd::Close { reply_tx }).is_ok() {
            let _ = reply_rx.recv_timeout(Duration::from_secs(3));
        }
        PortalResponse::Ok
    }
}

struct SessionCleanupGuard {
    session_id: u64,
    sessions: Arc<Mutex<HashMap<u64, mpsc::Sender<SessionCmd>>>>,
}

impl Drop for SessionCleanupGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.sessions.lock() {
            map.remove(&self.session_id);
        }
    }
}

fn send_host_session_close(client: &mut BlockingClient, host_session_handle: &str) {
    let msg = Message::method_call(PORTAL_DEST, host_session_handle, SESSION_IFACE, "Close");
    let _ = client.call(msg, &[], DBUS_CALL_TIMEOUT);
}

fn create_host_screencast_session(
    client: &mut BlockingClient,
    session_id: u64,
    stop: &AtomicBool,
) -> Result<String, String> {
    client
        .add_match(
            "type='signal',interface='org.freedesktop.portal.Request',member='Response'",
            DBUS_CALL_TIMEOUT,
        )
        .map_err(|e| format!("subscribe portal Request.Response: {e}"))?;
    client
        .add_match(
            "type='signal',interface='org.freedesktop.portal.Session',member='Closed'",
            DBUS_CALL_TIMEOUT,
        )
        .map_err(|e| format!("subscribe portal Session.Closed: {e}"))?;

    let options = vec![(
        "session_handle_token".to_string(),
        Value::String(format!("microbox_sc_{session_id}")),
    )];
    let msg = Message::method_call(PORTAL_DEST, PORTAL_PATH, SCREENCAST_IFACE, "CreateSession")
        .arg(Value::dict_sv(options));
    let reply = client
        .call(msg, &[], DBUS_CALL_TIMEOUT)
        .map_err(|e| format!("ScreenCast.CreateSession failed: {e}"))?;
    let handle_path = match reply.msg.body.as_slice() {
        [Value::ObjectPath(path)] => path.clone(),
        other => {
            return Err(format!(
                "unexpected ScreenCast.CreateSession reply body: {other:?}"
            ));
        }
    };

    let (code, results) =
        wait_for_portal_response(client, &handle_path, PORTAL_REQUEST_TIMEOUT, stop)?;
    if code == 1 {
        return Err("screen-cast session creation cancelled".to_string());
    }
    if code != 0 {
        return Err(format!(
            "screen-cast CreateSession failed with portal response code {code}"
        ));
    }

    let host_session_handle = match find_dict_sv_value(&results, "session_handle") {
        Some(Value::String(s)) | Some(Value::ObjectPath(s)) if s.starts_with('/') => s.clone(),
        other => {
            return Err(format!(
                "missing or invalid session_handle in ScreenCast.CreateSession response: {other:?}"
            ));
        }
    };

    Ok(host_session_handle)
}

fn handle_screencast_select_sources(
    client: &mut BlockingClient,
    host_session_handle: &str,
    types: u32,
    multiple: bool,
    cursor_mode: u32,
    stop: &AtomicBool,
) -> PortalResponse {
    // Strip restore_token and persist_mode: never forward persistent tokens across profiles.
    let mut options = Vec::new();
    if types != 0 {
        options.push(("types".to_string(), Value::Uint32(types)));
    }
    options.push(("multiple".to_string(), Value::Boolean(multiple)));
    if cursor_mode != 0 {
        options.push(("cursor_mode".to_string(), Value::Uint32(cursor_mode)));
    }

    let msg = Message::method_call(PORTAL_DEST, PORTAL_PATH, SCREENCAST_IFACE, "SelectSources")
        .arg(Value::ObjectPath(host_session_handle.to_string()))
        .arg(Value::dict_sv(options));
    let reply = match client.call(msg, &[], DBUS_CALL_TIMEOUT) {
        Ok(r) => r,
        Err(err) => return err_resp(format!("ScreenCast.SelectSources failed: {err}")),
    };
    let handle_path = match reply.msg.body.as_slice() {
        [Value::ObjectPath(path)] => path.clone(),
        other => {
            return err_resp(format!(
                "unexpected ScreenCast.SelectSources reply body: {other:?}"
            ));
        }
    };

    match wait_for_portal_response(client, &handle_path, PORTAL_REQUEST_TIMEOUT, stop) {
        Ok((0, _)) => PortalResponse::Ok,
        Ok((1, _)) => err_resp("screen-cast source selection cancelled"),
        Ok((code, _)) => err_resp(format!(
            "screen-cast SelectSources failed with portal response code {code}"
        )),
        Err(msg) => err_resp(msg),
    }
}

fn handle_screencast_start(
    client: &mut BlockingClient,
    host_session_handle: &str,
    stop: &AtomicBool,
) -> PortalResponse {
    let msg = Message::method_call(PORTAL_DEST, PORTAL_PATH, SCREENCAST_IFACE, "Start")
        .arg(Value::ObjectPath(host_session_handle.to_string()))
        .arg("")
        .arg(Value::dict_sv(Vec::new()));
    let reply = match client.call(msg, &[], DBUS_CALL_TIMEOUT) {
        Ok(r) => r,
        Err(err) => return err_resp(format!("ScreenCast.Start failed: {err}")),
    };
    let handle_path = match reply.msg.body.as_slice() {
        [Value::ObjectPath(path)] => path.clone(),
        other => {
            return err_resp(format!("unexpected ScreenCast.Start reply body: {other:?}"));
        }
    };

    match wait_for_portal_response(client, &handle_path, PORTAL_DIALOG_TIMEOUT, stop) {
        Ok((0, results)) => PortalResponse::ScreenCastStarted {
            streams: parse_screencast_streams(&results),
        },
        Ok((1, _)) => err_resp("screen-cast cancelled"),
        Ok((code, _)) => err_resp(format!(
            "screen-cast Start failed with portal response code {code}"
        )),
        Err(msg) => err_resp(msg),
    }
}

fn handle_screencast_open_remote(
    client: &mut BlockingClient,
    host_session_handle: &str,
    pw_handle: &PwBridgeHandle,
) -> PortalResponse {
    let msg = Message::method_call(
        PORTAL_DEST,
        PORTAL_PATH,
        SCREENCAST_IFACE,
        "OpenPipeWireRemote",
    )
    .arg(Value::ObjectPath(host_session_handle.to_string()))
    .arg(Value::dict_sv(Vec::new()));
    let reply = match client.call(msg, &[], DBUS_CALL_TIMEOUT) {
        Ok(r) => r,
        Err(err) => return err_resp(format!("ScreenCast.OpenPipeWireRemote failed: {err}")),
    };
    let fd = match extract_reply_unix_fd(reply) {
        Ok(fd) => fd,
        Err(msg) => return err_resp(msg),
    };
    match pw_handle.issue_token(fd) {
        Ok(token) => PortalResponse::PipeWireRemote {
            token_hex: encode_token_hex(&token),
        },
        Err(err) => err_resp(format!("issue PipeWire token: {err}")),
    }
}

fn run_screencast_session_worker(
    session_id: u64,
    cmd_rx: mpsc::Receiver<SessionCmd>,
    init_tx: mpsc::SyncSender<Result<(), String>>,
    pw_handle: PwBridgeHandle,
    stop: Arc<AtomicBool>,
    sessions: Arc<Mutex<HashMap<u64, mpsc::Sender<SessionCmd>>>>,
) {
    let _cleanup = SessionCleanupGuard {
        session_id,
        sessions,
    };

    let mut client = match BlockingClient::connect_session(DBUS_CALL_TIMEOUT) {
        Ok(c) => c,
        Err(err) => {
            let _ = init_tx.send(Err(format!("connect session D-Bus: {err}")));
            return;
        }
    };

    let host_session_handle = match create_host_screencast_session(&mut client, session_id, &stop) {
        Ok(handle) => handle,
        Err(msg) => {
            let _ = init_tx.send(Err(msg));
            return;
        }
    };

    if init_tx.send(Ok(())).is_err() {
        send_host_session_close(&mut client, &host_session_handle);
        return;
    }

    loop {
        if stop.load(Ordering::Acquire) {
            send_host_session_close(&mut client, &host_session_handle);
            break;
        }

        match cmd_rx.try_recv() {
            Ok(SessionCmd::SelectSources {
                types,
                multiple,
                cursor_mode,
                reply_tx,
            }) => {
                let resp = handle_screencast_select_sources(
                    &mut client,
                    &host_session_handle,
                    types,
                    multiple,
                    cursor_mode,
                    &stop,
                );
                let _ = reply_tx.send(resp);
                continue;
            }
            Ok(SessionCmd::Start { reply_tx }) => {
                let resp = handle_screencast_start(&mut client, &host_session_handle, &stop);
                let _ = reply_tx.send(resp);
                continue;
            }
            Ok(SessionCmd::OpenPipeWireRemote { reply_tx }) => {
                let resp =
                    handle_screencast_open_remote(&mut client, &host_session_handle, &pw_handle);
                let _ = reply_tx.send(resp);
                continue;
            }
            Ok(SessionCmd::Close { reply_tx }) => {
                send_host_session_close(&mut client, &host_session_handle);
                let _ = reply_tx.send(());
                break;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                send_host_session_close(&mut client, &host_session_handle);
                break;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }

        match client.wait_for_signal(
            |m| {
                m.msg.path.as_deref() == Some(host_session_handle.as_str())
                    && m.msg.interface.as_deref() == Some(SESSION_IFACE)
                    && m.msg.member.as_deref() == Some("Closed")
            },
            Some(SESSION_LOOP_POLL),
        ) {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pw_portal_gates_camera_open_without_access_and_disabled_flags() {
        let stop = Arc::new(AtomicBool::new(false));

        let disabled = PwPortalManager::new(false, false, None, Arc::clone(&stop));
        assert_eq!(
            disabled.camera_is_present(),
            PortalResponse::CameraPresent { present: false }
        );
        assert!(matches!(
            disabled.camera_access(),
            PortalResponse::Error { .. }
        ));
        assert!(matches!(
            disabled.camera_open_pipewire_remote(),
            PortalResponse::Error { .. }
        ));
        assert_eq!(
            disabled.screen_cast_capabilities(),
            PortalResponse::ScreenCastCapabilitiesReply {
                available_source_types: 0,
                available_cursor_modes: 0,
            }
        );
        assert!(matches!(
            disabled.screen_cast_create_session(),
            PortalResponse::Error { .. }
        ));

        let camera_without_access = PwPortalManager::new(true, false, None, stop);
        match camera_without_access.camera_open_pipewire_remote() {
            PortalResponse::Error { message } => {
                assert!(
                    message.contains("not been granted"),
                    "unexpected error message: {message}"
                );
            }
            other => panic!("expected Error when AccessCamera was not granted, got {other:?}"),
        }
    }

    #[test]
    fn parse_screencast_streams_decodes_streams_and_ignores_restore_token() {
        let stream_one = Value::Struct(vec![
            Value::Uint32(42),
            Value::dict_sv(vec![
                ("source_type".to_string(), Value::Uint32(1)),
                (
                    "size".to_string(),
                    Value::Struct(vec![Value::Int32(1920), Value::Int32(1080)]),
                ),
                (
                    "position".to_string(),
                    Value::Struct(vec![Value::Int32(100), Value::Int32(200)]),
                ),
                ("id".to_string(), Value::String("0".to_string())),
            ]),
        ]);
        let stream_two = Value::Struct(vec![
            Value::Uint32(99),
            Value::dict_sv(vec![("source_type".to_string(), Value::Uint32(2))]),
        ]);
        let results = vec![
            Value::DictEntry(
                Box::new(Value::String("restore_token".to_string())),
                Box::new(Value::Variant(Box::new(Value::String(
                    "secret-restore-token".to_string(),
                )))),
            ),
            Value::DictEntry(
                Box::new(Value::String("streams".to_string())),
                Box::new(Value::Variant(Box::new(Value::Array {
                    elem_sig: "(ua{sv})".to_string(),
                    items: vec![stream_one, stream_two],
                }))),
            ),
        ];

        let parsed = parse_screencast_streams(&results);
        assert_eq!(
            parsed,
            vec![
                ScreenCastStream {
                    node_id: 42,
                    source_type: Some(1),
                    width: Some(1920),
                    height: Some(1080),
                    x: Some(100),
                    y: Some(200),
                    id: Some("0".to_string()),
                },
                ScreenCastStream {
                    node_id: 99,
                    source_type: Some(2),
                    width: None,
                    height: None,
                    x: None,
                    y: None,
                    id: None,
                },
            ]
        );
    }
}
