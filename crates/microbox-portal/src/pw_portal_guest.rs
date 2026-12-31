use std::collections::BTreeMap;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Duration;

use microbox_core::proto::{PortalRequest, PortalResponse, ScreenCastStream};
use tema_dbus::bridge::CommandSender;
use tema_dbus::server::{
    CallContext, CallOutcome, ERR_FAILED, ERR_INVALID_ARGS, InterfaceHandler, ObjectServer,
    PropertyError, ReplyHandle,
};
use tema_dbus::wire::Value;

use crate::portal_io::portal_roundtrip;
use crate::{PortalCommand, PortalState, build_request_handle_path, find_option, sanitize_sender_for_path};

pub(crate) const IFACE_CAMERA: &str = "org.freedesktop.portal.Camera";
pub(crate) const IFACE_SCREEN_CAST: &str = "org.freedesktop.portal.ScreenCast";
pub(crate) const IFACE_SESSION: &str = "org.freedesktop.portal.Session";

const CAMERA_VERSION: u32 = 1;
const SCREEN_CAST_VERSION: u32 = 4;
const SESSION_VERSION: u32 = 1;

pub(crate) struct GuestScreenCastSession {
    pub(crate) session_id: u64,
    pub(crate) owner: String,
}

pub(crate) struct GuestPwPortalState {
    pub(crate) pw_control_sock: Option<PathBuf>,
    pub(crate) camera_present: bool,
    pub(crate) sc_source_types: u32,
    pub(crate) sc_cursor_modes: u32,
    pub(crate) sessions: BTreeMap<String, GuestScreenCastSession>,
    pub(crate) pending_fd_replies: BTreeMap<u64, ReplyHandle<PortalState>>,
}

impl GuestPwPortalState {
    pub(crate) fn new(pw_control_sock: Option<PathBuf>) -> Self {
        Self {
            pw_control_sock,
            camera_present: false,
            sc_source_types: 0,
            sc_cursor_modes: 0,
            sessions: BTreeMap::new(),
            pending_fd_replies: BTreeMap::new(),
        }
    }
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x} in token")),
    }
}

pub(crate) fn decode_token_hex(hex: &str) -> Result<[u8; 16], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != 32 {
        return Err(format!(
            "invalid PipeWire token hex length: expected 32, got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; 16];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (dst, pair) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

fn send_unix_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: data.len(),
    };
    let mut cmsg_buf = [0u64; 8];
    let fd_bytes = std::mem::size_of_val(fds);
    let cmsg_space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
    if !fds.is_empty() && cmsg_space > size_of::<[u64; 8]>() {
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

pub(crate) fn open_proxied_pipewire_fd(
    pw_control_sock: &Path,
    token_hex: &str,
) -> Result<OwnedFd, String> {
    let token = decode_token_hex(token_hex)?;

    let mut pair = [-1 as libc::c_int; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    };
    if rc < 0 {
        return Err(format!("socketpair: {}", io::Error::last_os_error()));
    }
    let client_fd = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let proxy_fd = unsafe { OwnedFd::from_raw_fd(pair[1]) };

    let control = UnixStream::connect(pw_control_sock)
        .map_err(|e| format!("connect {}: {e}", pw_control_sock.display()))?;
    let _ = control.set_write_timeout(Some(Duration::from_secs(2)));

    let proxy_raw = [proxy_fd.as_raw_fd()];
    let mut offset = 0usize;
    let mut pending_fds: &[RawFd] = &proxy_raw;
    while offset < token.len() {
        let written = send_unix_with_fds(control.as_raw_fd(), &token[offset..], pending_fds)
            .map_err(|e| format!("send PipeWire control token: {e}"))?;
        if written == 0 {
            return Err("send PipeWire control token: wrote 0 bytes".to_string());
        }
        offset += written;
        pending_fds = &[];
    }

    drop(proxy_fd);
    drop(control);
    Ok(client_fd)
}

pub(crate) fn spawn_pw_capability_prefetch(
    portal_sock: PathBuf,
    camera: bool,
    screen_cast: bool,
    cmd_tx: CommandSender<PortalCommand>,
) {
    if !camera && !screen_cast {
        return;
    }
    std::thread::spawn(move || {
        if camera
            && let Ok((PortalResponse::CameraPresent { present }, _)) =
                portal_roundtrip(&portal_sock, &PortalRequest::CameraIsPresent, Duration::from_secs(5))
        {
            let _ = cmd_tx.send(PortalCommand::PwCapabilitiesUpdated {
                camera_present: Some(present),
                sc_source_types: None,
                sc_cursor_modes: None,
            });
        }
        if screen_cast
            && let Ok((
                PortalResponse::ScreenCastCapabilitiesReply {
                    available_source_types,
                    available_cursor_modes,
                },
                _,
            )) = portal_roundtrip(
                &portal_sock,
                &PortalRequest::ScreenCastCapabilities,
                Duration::from_secs(5),
            )
        {
            let _ = cmd_tx.send(PortalCommand::PwCapabilitiesUpdated {
                camera_present: None,
                sc_source_types: Some(available_source_types),
                sc_cursor_modes: Some(available_cursor_modes),
            });
        }
    });
}

fn portal_error_response_code(message: &str) -> u32 {
    if message.to_ascii_lowercase().contains("cancelled") {
        1
    } else {
        2
    }
}

fn build_session_handle_path(sender: Option<&str>, options: &[Value], seq: u64) -> String {
    let sender_clean = sanitize_sender_for_path(sender);
    let token_clean: String = find_option(options, "session_handle_token")
        .and_then(|v| match v {
            Value::String(s) => Some(s.as_str()),
            _ => None,
        })
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(64)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("microbox_sc_{seq}"));

    format!("/org/freedesktop/portal/desktop/session/{sender_clean}/{token_clean}")
}

fn verify_session_owner(
    state: &PortalState,
    session_handle: &str,
    caller: Option<&str>,
) -> Result<u64, CallOutcome> {
    let Some(session) = state.pw_portal.sessions.get(session_handle) else {
        return Err(CallOutcome::Error {
            name: ERR_FAILED.to_string(),
            message: format!("unknown screen cast session {session_handle}"),
        });
    };
    if caller != Some(session.owner.as_str()) {
        return Err(CallOutcome::Error {
            name: ERR_FAILED.to_string(),
            message: "screen cast session belongs to another caller".to_string(),
        });
    }
    Ok(session.session_id)
}

fn defer_pipewire_remote_reply(
    state: &mut PortalState,
    ctx: &mut CallContext<'_, PortalState>,
    req: PortalRequest,
) -> CallOutcome {
    let Some(pw_control_sock) = state.pw_portal.pw_control_sock.clone() else {
        return CallOutcome::Error {
            name: ERR_FAILED.to_string(),
            message: "PipeWire control socket is not configured".to_string(),
        };
    };
    let Some(handle) = ctx.defer_reply() else {
        return CallOutcome::Error {
            name: ERR_FAILED.to_string(),
            message: "reply already deferred".to_string(),
        };
    };

    let reply_id = state.alloc_seq();
    state.pw_portal.pending_fd_replies.insert(reply_id, handle);

    let sock = state.portal_sock.clone();
    let cmd_tx = state.cmd_tx.clone();
    std::thread::spawn(move || {
        let result = match portal_roundtrip(&sock, &req, Duration::from_secs(10)) {
            Ok((PortalResponse::PipeWireRemote { token_hex }, _)) => {
                open_proxied_pipewire_fd(&pw_control_sock, &token_hex)
            }
            Ok((PortalResponse::Error { message }, _)) => Err(message),
            Ok((other, _)) => Err(format!("unexpected portal response: {other:?}")),
            Err(err) => Err(err),
        };
        let _ = cmd_tx.send(PortalCommand::CompleteFdReply { reply_id, result });
    });

    CallOutcome::Deferred
}

pub(crate) fn encode_screencast_streams(streams: &[ScreenCastStream]) -> Value {
    let items = streams
        .iter()
        .map(|stream| {
            let mut props = Vec::new();
            if let Some(source_type) = stream.source_type {
                props.push(("source_type".to_string(), Value::Uint32(source_type)));
            }
            if let (Some(width), Some(height)) = (stream.width, stream.height) {
                props.push((
                    "size".to_string(),
                    Value::Struct(vec![Value::Int32(width), Value::Int32(height)]),
                ));
            }
            if let (Some(x), Some(y)) = (stream.x, stream.y) {
                props.push((
                    "position".to_string(),
                    Value::Struct(vec![Value::Int32(x), Value::Int32(y)]),
                ));
            }
            if let Some(ref id) = stream.id {
                props.push(("id".to_string(), Value::String(id.clone())));
            }
            Value::Struct(vec![Value::Uint32(stream.node_id), Value::dict_sv(props)])
        })
        .collect();

    Value::Array {
        elem_sig: "(ua{sv})".to_string(),
        items,
    }
}

pub(crate) fn cleanup_owner_sessions(
    state: &mut PortalState,
    server: &mut ObjectServer<PortalState>,
    vanished_owner: &str,
) {
    if vanished_owner.is_empty() {
        return;
    }
    let mut removed = Vec::new();
    state.pw_portal.sessions.retain(|path, session| {
        if session.owner == vanished_owner {
            removed.push((path.clone(), session.session_id));
            false
        } else {
            true
        }
    });
    if removed.is_empty() {
        return;
    }
    for (session_path, _) in &removed {
        server.remove(session_path, IFACE_SESSION);
    }
    let sock = state.portal_sock.clone();
    std::thread::spawn(move || {
        for (_, session_id) in removed {
            let _ = portal_roundtrip(
                &sock,
                &PortalRequest::ScreenCastCloseSession { session_id },
                Duration::from_secs(5),
            );
        }
    });
}

pub(crate) struct CameraHandler;

impl InterfaceHandler<PortalState> for CameraHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "AccessCamera" => {
                let [Value::Array { elem_sig, items }] = args.as_slice() else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "AccessCamera expects (a{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "AccessCamera options must have signature a{sv}".to_string(),
                    };
                }

                let seq = state.alloc_seq();
                let handle_path = build_request_handle_path(ctx.sender(), items, seq);
                let dest = ctx.sender().map(str::to_owned);
                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let handle_clone = handle_path.clone();

                std::thread::spawn(move || {
                    let response_code = match portal_roundtrip(
                        &sock,
                        &PortalRequest::CameraAccess,
                        Duration::from_secs(120),
                    ) {
                        Ok((PortalResponse::Ok, _)) => 0,
                        Ok((PortalResponse::Error { message }, _)) => {
                            portal_error_response_code(&message)
                        }
                        Ok(_) | Err(_) => 2,
                    };
                    let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                        handle_path: handle_clone,
                        dest,
                        response_code,
                        results: Vec::new(),
                    });
                });

                CallOutcome::Reply(vec![Value::ObjectPath(handle_path)])
            }
            "OpenPipeWireRemote" => {
                let [Value::Array { elem_sig, .. }] = args.as_slice() else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "OpenPipeWireRemote expects (a{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "OpenPipeWireRemote options must have signature a{sv}".to_string(),
                    };
                }
                defer_pipewire_remote_reply(state, ctx, PortalRequest::CameraOpenPipeWireRemote)
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        match name {
            "IsCameraPresent" => Ok(Value::Boolean(state.pw_portal.camera_present)),
            "version" => Ok(Value::Uint32(CAMERA_VERSION)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, state: &PortalState) -> BTreeMap<String, Value> {
        BTreeMap::from([
            (
                "IsCameraPresent".to_string(),
                Value::Boolean(state.pw_portal.camera_present),
            ),
            ("version".to_string(), Value::Uint32(CAMERA_VERSION)),
        ])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"AccessCamera\">\n\
                  <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                  <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
                </method>\n\
                <method name=\"OpenPipeWireRemote\">\n\
                  <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                  <arg name=\"fd\" type=\"h\" direction=\"out\"/>\n\
                </method>\n\
                <property name=\"IsCameraPresent\" type=\"b\" access=\"read\"/>\n\
                <property name=\"version\" type=\"u\" access=\"read\"/>",
        )
    }
}

pub(crate) struct ScreenCastHandler;

impl InterfaceHandler<PortalState> for ScreenCastHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "CreateSession" => {
                let [Value::Array { elem_sig, items }] = args.as_slice() else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "CreateSession expects (a{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "CreateSession options must have signature a{sv}".to_string(),
                    };
                }

                let seq = state.alloc_seq();
                let handle_path = build_request_handle_path(ctx.sender(), items, seq);
                let session_path = build_session_handle_path(ctx.sender(), items, seq);
                let owner = ctx.sender().unwrap_or_default().to_string();
                let dest = ctx.sender().map(str::to_owned);
                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let handle_clone = handle_path.clone();

                std::thread::spawn(move || {
                    let result = match portal_roundtrip(
                        &sock,
                        &PortalRequest::ScreenCastCreateSession,
                        Duration::from_secs(10),
                    ) {
                        Ok((PortalResponse::ScreenCastSessionCreated { session_id }, _)) => {
                            Ok(session_id)
                        }
                        Ok((PortalResponse::Error { message }, _)) => Err(message),
                        Ok((other, _)) => Err(format!("unexpected portal response: {other:?}")),
                        Err(err) => Err(err),
                    };
                    let _ = cmd_tx.send(PortalCommand::RegisterScreenCastSession {
                        handle_path: handle_clone,
                        dest,
                        session_path,
                        owner,
                        result,
                    });
                });

                CallOutcome::Reply(vec![Value::ObjectPath(handle_path)])
            }
            "SelectSources" => {
                let [
                    Value::ObjectPath(session_handle),
                    Value::Array { elem_sig, items },
                ] = args.as_slice()
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "SelectSources expects (oa{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "SelectSources options must have signature a{sv}".to_string(),
                    };
                }

                let session_id = match verify_session_owner(state, session_handle, ctx.sender()) {
                    Ok(id) => id,
                    Err(outcome) => return outcome,
                };

                let types = match find_option(items, "types") {
                    Some(Value::Uint32(n)) => *n,
                    _ => 0,
                };
                let multiple = matches!(find_option(items, "multiple"), Some(Value::Boolean(true)));
                let cursor_mode = match find_option(items, "cursor_mode") {
                    Some(Value::Uint32(n)) => *n,
                    _ => 0,
                };

                let seq = state.alloc_seq();
                let handle_path = build_request_handle_path(ctx.sender(), items, seq);
                let dest = ctx.sender().map(str::to_owned);
                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let handle_clone = handle_path.clone();

                std::thread::spawn(move || {
                    let req = PortalRequest::ScreenCastSelectSources {
                        session_id,
                        types,
                        multiple,
                        cursor_mode,
                    };
                    let response_code =
                        match portal_roundtrip(&sock, &req, Duration::from_secs(10)) {
                            Ok((PortalResponse::Ok, _)) => 0,
                            Ok((PortalResponse::Error { message }, _)) => {
                                portal_error_response_code(&message)
                            }
                            Ok(_) | Err(_) => 2,
                        };
                    let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                        handle_path: handle_clone,
                        dest,
                        response_code,
                        results: Vec::new(),
                    });
                });

                CallOutcome::Reply(vec![Value::ObjectPath(handle_path)])
            }
            "Start" => {
                let [
                    Value::ObjectPath(session_handle),
                    Value::String(_parent_window),
                    Value::Array { elem_sig, items },
                ] = args.as_slice()
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "Start expects (osa{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "Start options must have signature a{sv}".to_string(),
                    };
                }

                let session_id = match verify_session_owner(state, session_handle, ctx.sender()) {
                    Ok(id) => id,
                    Err(outcome) => return outcome,
                };

                let seq = state.alloc_seq();
                let handle_path = build_request_handle_path(ctx.sender(), items, seq);
                let dest = ctx.sender().map(str::to_owned);
                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let handle_clone = handle_path.clone();

                std::thread::spawn(move || {
                    let req = PortalRequest::ScreenCastStart { session_id };
                    let (response_code, results) =
                        match portal_roundtrip(&sock, &req, Duration::from_secs(120)) {
                            Ok((PortalResponse::ScreenCastStarted { streams }, _)) => (
                                0,
                                vec![("streams".to_string(), encode_screencast_streams(&streams))],
                            ),
                            Ok((PortalResponse::Error { message }, _)) => {
                                (portal_error_response_code(&message), Vec::new())
                            }
                            Ok(_) | Err(_) => (2, Vec::new()),
                        };
                    let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                        handle_path: handle_clone,
                        dest,
                        response_code,
                        results,
                    });
                });

                CallOutcome::Reply(vec![Value::ObjectPath(handle_path)])
            }
            "OpenPipeWireRemote" => {
                let [
                    Value::ObjectPath(session_handle),
                    Value::Array { elem_sig, .. },
                ] = args.as_slice()
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "OpenPipeWireRemote expects (oa{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "OpenPipeWireRemote options must have signature a{sv}".to_string(),
                    };
                }

                let session_id = match verify_session_owner(state, session_handle, ctx.sender()) {
                    Ok(id) => id,
                    Err(outcome) => return outcome,
                };
                defer_pipewire_remote_reply(
                    state,
                    ctx,
                    PortalRequest::ScreenCastOpenPipeWireRemote { session_id },
                )
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        match name {
            "AvailableSourceTypes" => Ok(Value::Uint32(state.pw_portal.sc_source_types)),
            "AvailableCursorModes" => Ok(Value::Uint32(state.pw_portal.sc_cursor_modes)),
            "version" => Ok(Value::Uint32(SCREEN_CAST_VERSION)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, state: &PortalState) -> BTreeMap<String, Value> {
        BTreeMap::from([
            (
                "AvailableSourceTypes".to_string(),
                Value::Uint32(state.pw_portal.sc_source_types),
            ),
            (
                "AvailableCursorModes".to_string(),
                Value::Uint32(state.pw_portal.sc_cursor_modes),
            ),
            ("version".to_string(), Value::Uint32(SCREEN_CAST_VERSION)),
        ])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"CreateSession\">\n\
                  <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                  <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
                </method>\n\
                <method name=\"SelectSources\">\n\
                  <arg name=\"session_handle\" type=\"o\" direction=\"in\"/>\n\
                  <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                  <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
                </method>\n\
                <method name=\"Start\">\n\
                  <arg name=\"session_handle\" type=\"o\" direction=\"in\"/>\n\
                  <arg name=\"parent_window\" type=\"s\" direction=\"in\"/>\n\
                  <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                  <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
                </method>\n\
                <method name=\"OpenPipeWireRemote\">\n\
                  <arg name=\"session_handle\" type=\"o\" direction=\"in\"/>\n\
                  <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                  <arg name=\"fd\" type=\"h\" direction=\"out\"/>\n\
                </method>\n\
                <property name=\"AvailableSourceTypes\" type=\"u\" access=\"read\"/>\n\
                <property name=\"AvailableCursorModes\" type=\"u\" access=\"read\"/>\n\
                <property name=\"version\" type=\"u\" access=\"read\"/>",
        )
    }
}

pub(crate) struct ScreenCastSessionHandler {
    pub(crate) session_path: String,
}

impl InterfaceHandler<PortalState> for ScreenCastSessionHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "Close" => {
                if !args.is_empty() {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "Close expects no arguments".to_string(),
                    };
                }
                let Some(session) = state.pw_portal.sessions.get(&self.session_path) else {
                    ctx.unexport_self();
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: format!("unknown screen cast session {}", self.session_path),
                    };
                };
                if ctx.sender() != Some(session.owner.as_str()) {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "screen cast session belongs to another caller".to_string(),
                    };
                }
                let session = state
                    .pw_portal
                    .sessions
                    .remove(&self.session_path)
                    .expect("checked session presence");
                ctx.unexport_self();

                let sock = state.portal_sock.clone();
                std::thread::spawn(move || {
                    let _ = portal_roundtrip(
                        &sock,
                        &PortalRequest::ScreenCastCloseSession {
                            session_id: session.session_id,
                        },
                        Duration::from_secs(5),
                    );
                });

                CallOutcome::Reply(Vec::new())
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, _state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        match name {
            "version" => Ok(Value::Uint32(SESSION_VERSION)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, _state: &PortalState) -> BTreeMap<String, Value> {
        BTreeMap::from([("version".to_string(), Value::Uint32(SESSION_VERSION))])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"Close\"/>\n\
                <signal name=\"Closed\">\n\
                  <arg name=\"details\" type=\"a{sv}\"/>\n\
                </signal>\n\
                <property name=\"version\" type=\"u\" access=\"read\"/>",
        )
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tema_dbus::wire::Message;

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempSockGuard(PathBuf);

    impl TempSockGuard {
        fn new(name: &str) -> Self {
            let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "microbox_pw_portal_guest_test_{name}_{}_{seq}.sock",
                std::process::id()
            ));
            let _ = fs::remove_file(&path);
            Self(path)
        }
    }

    impl Drop for TempSockGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn recv_unix_with_fds(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u64; 8];
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1 as _;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = size_of::<[u64; 8]>() as _;

        let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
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

        Ok((rc as usize, received_fds))
    }

    #[test]
    fn decode_token_hex_and_open_proxied_pipewire_fd_over_mock_control_sock() {
        let token_hex = "00112233445566778899aabbccddeeff";
        let expected_bytes = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(decode_token_hex(token_hex), Ok(expected_bytes));
        assert_eq!(
            decode_token_hex("00112233445566778899AABBCCDDEEFF"),
            Ok(expected_bytes)
        );
        assert!(decode_token_hex("").is_err());
        assert!(decode_token_hex("00112233445566778899aabbccddeef").is_err());
        assert!(decode_token_hex("00112233445566778899aabbccddeeff00").is_err());
        assert!(decode_token_hex("00112233445566778899aabbccddeezz").is_err());

        let sock_guard = TempSockGuard::new("pw_ctrl");
        let listener = UnixListener::bind(&sock_guard.0).expect("bind mock control socket");

        let server = std::thread::spawn(move || {
            let (conn, _) = listener.accept().expect("accept control connection");
            let mut token = [0u8; 16];
            let mut off = 0usize;
            let mut fds = Vec::new();
            while off < 16 {
                let (n, got_fds) =
                    recv_unix_with_fds(conn.as_raw_fd(), &mut token[off..]).expect("recvmsg");
                assert!(n > 0, "unexpected EOF before full token");
                off += n;
                fds.extend(got_fds);
            }
            assert_eq!(token, expected_bytes);
            assert_eq!(fds.len(), 1);
            let proxy_fd = fds.pop().unwrap();
            let mut proxy_stream = UnixStream::from(proxy_fd);
            proxy_stream.write_all(b"ping").expect("write ping");
            let mut reply = [0u8; 4];
            proxy_stream.read_exact(&mut reply).expect("read pong");
            assert_eq!(&reply, b"pong");
        });

        let client_fd =
            open_proxied_pipewire_fd(&sock_guard.0, token_hex).expect("open_proxied_pipewire_fd");
        let mut client_stream = UnixStream::from(client_fd);
        let mut buf = [0u8; 4];
        client_stream.read_exact(&mut buf).expect("read ping");
        assert_eq!(&buf, b"ping");
        client_stream.write_all(b"pong").expect("write pong");

        server.join().expect("mock server thread panicked");
    }

    #[test]
    fn encode_screencast_streams_dbus_wire_roundtrip() {
        let streams = vec![
            ScreenCastStream {
                node_id: 42,
                source_type: Some(1),
                width: Some(1920),
                height: Some(1080),
                x: Some(0),
                y: Some(120),
                id: Some("0".to_string()),
            },
            ScreenCastStream {
                node_id: 77,
                source_type: None,
                width: None,
                height: None,
                x: None,
                y: None,
                id: None,
            },
        ];

        let encoded_streams = encode_screencast_streams(&streams);
        let mut msg = Message::signal(
            "/org/freedesktop/portal/desktop/request/1_42/tok",
            "org.freedesktop.portal.Request",
            "Response",
        );
        msg.body = vec![
            Value::Uint32(0),
            Value::dict_sv(vec![("streams".to_string(), encoded_streams.clone())]),
        ];

        let wire_bytes = msg.encode().expect("encode ScreenCast Response message");
        let (decoded, consumed) = Message::decode(&wire_bytes).expect("decode message");
        assert_eq!(consumed, wire_bytes.len());
        assert_eq!(decoded.body, msg.body);
    }
}
