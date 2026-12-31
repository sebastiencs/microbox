use std::collections::BTreeMap;
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use microbox_core::proto::{
    FileFilter, FileFilterPattern, MAX_FILE_FILTERS, MAX_PATTERNS_PER_FILTER, PortalRequest,
    PortalResponse, SettingValue, TrayHostMsg, read_json_frame, sanitize_file_filter,
    write_json_frame,
};
use microbox_core::spec::{GUEST_GRANTS_DIR, SANDBOX_HOME, ThemeSnapshot};
use microbox_portal::secrets_store::SecretStore;
use tema_dbus::address::BusAddress;
use tema_dbus::bridge::{command_bridge, CommandSender};
use tema_dbus::bus::{
    self, NAME_FLAG_DO_NOT_QUEUE, REQUEST_NAME_REPLY_ALREADY_OWNER,
    REQUEST_NAME_REPLY_PRIMARY_OWNER,
};
use tema_dbus::connection::{CallResult, DbusAction, DbusCallbacks, DbusConnection, DbusConnectionId};
use tema_dbus::server::{
    CallContext, CallOutcome, InterfaceHandler, ObjectServer, PropertyError, ReplyHandle,
    ERR_FAILED, ERR_INVALID_ARGS,
};
use tema_dbus::wire::{Message, Value};
use tema_dbus::{DbusError, ReceivedMessage};
use tema_runner::io_uring::model::IoUringState;
use tema_runner::{
    DefaultShutdown, Dispatcher, Model, ModelAction, ModelFailure, Redispatcher, Runner,
    RunnerState, ShutdownReason,
};

mod portal_io;
mod pw_portal_guest;
mod secrets_dbus;
mod tray_guest;

use crate::portal_io::{
    encode_file_uri, extract_oauth_redirect_port, load_theme_best_effort, parse_args,
    portal_roundtrip, read_secrets_key_fd, replay_oauth_callback_to_guest, signal_ready_fd,
    write_ready_file,
};

pub(crate) struct PortalState {
    pending_replies: BTreeMap<u64, ReplyHandle<PortalState>>,
    next_seq: u64,
    pub(crate) cmd_tx: CommandSender<PortalCommand>,
    pub(crate) portal_sock: PathBuf,
    pub settings: SettingsStore,
    portal_notifications: BTreeMap<String, u32>,
    pub(crate) secrets: Option<secrets_dbus::SecretsRuntime>,
    pub(crate) tray: tray_guest::GuestTrayState,
    pub(crate) pw_portal: pw_portal_guest::GuestPwPortalState,
}

impl RunnerState for PortalState {
    type Shutdown = DefaultShutdown;
}

impl PortalState {
    pub(crate) fn alloc_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }
}

pub(crate) enum PortalCommand {
    NotifyDone {
        req_id: u64,
        result: Result<u32, String>,
    },
    PortalNotifyDone {
        req_id: u64,
        notif_key: String,
        result: Result<u32, String>,
    },
    CloseNotificationDone {
        req_id: u64,
        result: Result<(), String>,
    },
    EmitPortalResponse {
        handle_path: String,
        dest: Option<String>,
        response_code: u32,
        results: Vec<(String, Value)>,
    },
    SettingChanged {
        namespace: String,
        key: String,
        value: SettingValue,
    },
    TrayHostMsg(TrayHostMsg),
    PwCapabilitiesUpdated {
        camera_present: Option<bool>,
        sc_source_types: Option<u32>,
        sc_cursor_modes: Option<u32>,
    },
    RegisterScreenCastSession {
        handle_path: String,
        dest: Option<String>,
        session_path: String,
        owner: String,
        result: Result<u64, String>,
    },
    CompleteFdReply {
        reply_id: u64,
        result: Result<OwnedFd, String>,
    },
}

pub(crate) enum PortalAppAction {
    MethodCall(ReceivedMessage),
    Signal(ReceivedMessage),
    NameAcquired(CallResult),
    TrayGetAllReply { item_id: u64, result: CallResult },
    TrayMenuLayoutReply { req_id: u64, result: CallResult },
    TrayMenuAboutToShowReply { req_id: u64, result: CallResult },
    TrayNoopReply(CallResult),
    Disconnected(DbusError),
    WorkerCommand(PortalCommand),
}

impl ModelAction for PortalAppAction {}

pub(crate) struct PortalAppModel {
    conn_id: DbusConnectionId<PortalState>,
    server: ObjectServer<PortalState>,
    pending_names: usize,
    ready_file: Option<PathBuf>,
    ready_fd: Option<RawFd>,
}

impl Model for PortalAppModel {
    type State = PortalState;
    type Action = PortalAppAction;

    fn process(
        &mut self,
        state: &mut PortalState,
        action: PortalAppAction,
        dispatcher: &mut Dispatcher<PortalState>,
    ) -> Result<(), ModelFailure> {
        match action {
            PortalAppAction::MethodCall(received) => {
                self.server.dispatch_method_call(state, received, dispatcher);
                secrets_dbus::flush_secret_ops(&mut self.server, state);
            }
            PortalAppAction::Signal(received) => {
                if let Some(noc) = bus::decode_name_owner_changed(&received.msg)
                    && noc.new_owner.is_empty()
                    && noc.name.starts_with(':')
                {
                    pw_portal_guest::cleanup_owner_sessions(state, &mut self.server, &noc.name);
                }
                tray_guest::handle_dbus_signal(
                    state,
                    self.conn_id,
                    dispatcher,
                    self.server.signal_emitter(),
                    received,
                );
            }
            PortalAppAction::TrayGetAllReply { item_id, result } => {
                tray_guest::handle_get_all_reply(state, item_id, result);
            }
            PortalAppAction::TrayMenuLayoutReply { req_id, result } => {
                tray_guest::handle_menu_layout_reply(state, req_id, result);
            }
            PortalAppAction::TrayMenuAboutToShowReply { req_id, result } => {
                tray_guest::handle_menu_about_to_show_reply(state, req_id, result);
            }
            PortalAppAction::TrayNoopReply(res) => {
                let _ = res;
            }
            PortalAppAction::NameAcquired(res) => {
                let msg = res.map_err(|err| {
                    ModelFailure::Shutdown(ShutdownReason::Fatal {
                        source: "dbus",
                        message: format!("RequestName failed: {err}"),
                    })
                })?;
                let code = bus::decode_u32_reply(&msg.msg).map_err(|err| {
                    ModelFailure::Shutdown(ShutdownReason::Fatal {
                        source: "dbus",
                        message: format!("invalid RequestName reply: {err}"),
                    })
                })?;
                if code != REQUEST_NAME_REPLY_PRIMARY_OWNER
                    && code != REQUEST_NAME_REPLY_ALREADY_OWNER
                {
                    return Err(ModelFailure::Shutdown(ShutdownReason::Fatal {
                        source: "dbus",
                        message: format!("RequestName returned unexpected code {code}"),
                    }));
                }

                self.pending_names = self.pending_names.saturating_sub(1);
                if self.pending_names == 0 {
                    if let Some(fd) = self.ready_fd.take()
                        && let Err(err) = signal_ready_fd(fd)
                    {
                        return Err(ModelFailure::Shutdown(ShutdownReason::Fatal {
                            source: "ready_fd",
                            message: format!("signal ready_fd {fd}: {err}"),
                        }));
                    }
                    if let Some(ref ready_path) = self.ready_file
                        && let Err(err) = write_ready_file(ready_path)
                    {
                        return Err(ModelFailure::Shutdown(ShutdownReason::Fatal {
                            source: "ready-file",
                            message: format!("write ready file {}: {err}", ready_path.display()),
                        }));
                    }
                }
            }
            PortalAppAction::Disconnected(err) => {
                return Err(ModelFailure::Shutdown(ShutdownReason::Fatal {
                    source: "dbus",
                    message: err.to_string(),
                }));
            }
            PortalAppAction::WorkerCommand(PortalCommand::NotifyDone { req_id, result }) => {
                if let Some(handle) = state.pending_replies.remove(&req_id) {
                    match result {
                        Ok(id) => handle.reply(dispatcher, vec![Value::Uint32(id)]),
                        Err(message) => handle.error(dispatcher, ERR_FAILED, message),
                    }
                }
            }
            PortalAppAction::WorkerCommand(PortalCommand::PortalNotifyDone {
                req_id,
                notif_key,
                result,
            }) => {
                let handle = state.pending_replies.remove(&req_id);
                match result {
                    Ok(host_id) => {
                        if state.portal_notifications.len() >= 256
                            && !state.portal_notifications.contains_key(&notif_key)
                        {
                            state.portal_notifications.clear();
                        }
                        state.portal_notifications.insert(notif_key, host_id);
                        if let Some(handle) = handle {
                            handle.reply(dispatcher, Vec::new());
                        }
                    }
                    Err(message) => {
                        if let Some(handle) = handle {
                            handle.error(dispatcher, ERR_FAILED, message);
                        }
                    }
                }
            }
            PortalAppAction::WorkerCommand(PortalCommand::CloseNotificationDone {
                req_id,
                result,
            }) => {
                if let Some(handle) = state.pending_replies.remove(&req_id) {
                    match result {
                        Ok(()) => handle.reply(dispatcher, Vec::new()),
                        Err(message) => handle.error(dispatcher, ERR_FAILED, message),
                    }
                }
            }
            PortalAppAction::WorkerCommand(PortalCommand::EmitPortalResponse {
                handle_path,
                dest,
                response_code,
                results,
            }) => {
                emit_portal_response(
                    self.conn_id,
                    dispatcher,
                    handle_path,
                    dest,
                    response_code,
                    results,
                );
            }
            PortalAppAction::WorkerCommand(PortalCommand::SettingChanged {
                namespace,
                key,
                value,
            }) => {
                let dbus_val = setting_value_to_dbus(&value);
                state
                    .settings
                    .set(namespace.clone(), key.clone(), dbus_val.clone());
                self.server.signal_emitter().emit(
                    dispatcher,
                    "/org/freedesktop/portal/desktop",
                    "org.freedesktop.portal.Settings",
                    "SettingChanged",
                    vec![
                        Value::String(namespace),
                        Value::String(key),
                        Value::Variant(Box::new(dbus_val)),
                    ],
                );
            }
            PortalAppAction::WorkerCommand(PortalCommand::TrayHostMsg(msg)) => {
                tray_guest::handle_tray_host_msg(state, self.conn_id, dispatcher, msg);
            }
            PortalAppAction::WorkerCommand(PortalCommand::PwCapabilitiesUpdated {
                camera_present,
                sc_source_types,
                sc_cursor_modes,
            }) => {
                if let Some(present) = camera_present {
                    state.pw_portal.camera_present = present;
                }
                if let Some(types) = sc_source_types {
                    state.pw_portal.sc_source_types = types;
                }
                if let Some(modes) = sc_cursor_modes {
                    state.pw_portal.sc_cursor_modes = modes;
                }
            }
            PortalAppAction::WorkerCommand(PortalCommand::RegisterScreenCastSession {
                handle_path,
                dest,
                session_path,
                owner,
                result,
            }) => {
                match result {
                    Ok(session_id) => {
                        if let Some(old) = state.pw_portal.sessions.insert(
                            session_path.clone(),
                            pw_portal_guest::GuestScreenCastSession { session_id, owner },
                        ) {
                            let sock = state.portal_sock.clone();
                            std::thread::spawn(move || {
                                let _ = portal_roundtrip(
                                    &sock,
                                    &PortalRequest::ScreenCastCloseSession {
                                        session_id: old.session_id,
                                    },
                                    Duration::from_secs(5),
                                );
                            });
                        }
                        self.server.at(
                            session_path.clone(),
                            pw_portal_guest::IFACE_SESSION,
                            pw_portal_guest::ScreenCastSessionHandler {
                                session_path: session_path.clone(),
                            },
                        );
                        emit_portal_response(
                            self.conn_id,
                            dispatcher,
                            handle_path,
                            dest,
                            0,
                            vec![("session_handle".to_string(), Value::String(session_path))],
                        );
                    }
                    Err(msg) => {
                        let code = if msg.to_ascii_lowercase().contains("cancelled") {
                            1
                        } else {
                            2
                        };
                        emit_portal_response(
                            self.conn_id,
                            dispatcher,
                            handle_path,
                            dest,
                            code,
                            Vec::new(),
                        );
                    }
                }
            }
            PortalAppAction::WorkerCommand(PortalCommand::CompleteFdReply { reply_id, result }) => {
                if let Some(handle) = state.pw_portal.pending_fd_replies.remove(&reply_id) {
                    match result {
                        Ok(fd) => {
                            handle.reply_with_fds(dispatcher, vec![Value::UnixFd(0)], vec![fd])
                        }
                        Err(message) => handle.error(dispatcher, ERR_FAILED, message),
                    }
                }
            }
        }
        Ok(())
    }
}

fn emit_portal_response(
    conn_id: DbusConnectionId<PortalState>,
    dispatcher: &mut Dispatcher<PortalState>,
    handle_path: String,
    dest: Option<String>,
    response_code: u32,
    results: Vec<(String, Value)>,
) {
    let mut msg = Message::signal(handle_path, "org.freedesktop.portal.Request", "Response");
    msg.destination = dest;
    msg.body = vec![Value::Uint32(response_code), Value::dict_sv(results)];
    dispatcher.dispatch_to(conn_id, DbusAction::Send { msg, fds: Vec::new() });
}

fn setting_value_to_dbus(sv: &SettingValue) -> Value {
    match sv {
        SettingValue::Uint32(n) => Value::Uint32(*n),
        SettingValue::Int32(n) => Value::Int32(*n),
        SettingValue::String(s) => Value::String(s.clone()),
        SettingValue::AccentColorRgb([r, g, b]) => Value::Struct(vec![
            Value::Double(*r as f64 / 65535.0),
            Value::Double(*g as f64 / 65535.0),
            Value::Double(*b as f64 / 65535.0),
        ]),
    }
}

#[derive(Clone)]
struct SettingsStore {
    namespaces: BTreeMap<String, BTreeMap<String, Value>>,
}

impl SettingsStore {
    fn from_theme(theme: Option<&ThemeSnapshot>) -> Self {
        let color_scheme: u32 = match theme {
            Some(t) => t
                .color_scheme
                .unwrap_or(if t.prefer_dark { 1 } else { 0 }),
            None => 0,
        };
        let contrast: u32 = theme.and_then(|t| t.contrast).unwrap_or(0);

        let mut appearance = BTreeMap::new();
        appearance.insert("color-scheme".to_string(), Value::Uint32(color_scheme));
        appearance.insert("contrast".to_string(), Value::Uint32(contrast));
        if let Some(rgb) = theme.and_then(|t| t.accent_color_rgb) {
            appearance.insert(
                "accent-color".to_string(),
                setting_value_to_dbus(&SettingValue::AccentColorRgb(rgb)),
            );
        }

        let mut gnome = BTreeMap::new();
        let gnome_color_scheme = match color_scheme {
            1 => "prefer-dark",
            2 => "prefer-light",
            _ => "default",
        };
        gnome.insert(
            "color-scheme".to_string(),
            Value::String(gnome_color_scheme.to_string()),
        );

        if let Some(t) = theme {
            if let Some(ref gtk_theme) = t.gtk_theme {
                gnome.insert("gtk-theme".to_string(), Value::String(gtk_theme.clone()));
            }
            if let Some(ref icon_theme) = t.icon_theme {
                gnome.insert("icon-theme".to_string(), Value::String(icon_theme.clone()));
            }
            if let Some(ref cursor_theme) = t.cursor_theme {
                gnome.insert(
                    "cursor-theme".to_string(),
                    Value::String(cursor_theme.clone()),
                );
            }
            if let Some(size) = t.cursor_size
                && (1..=256).contains(&size)
            {
                gnome.insert("cursor-size".to_string(), Value::Int32(size as i32));
            }
            if let Some(ref font_name) = t.font_name {
                gnome.insert("font-name".to_string(), Value::String(font_name.clone()));
            }
        }

        let mut namespaces = BTreeMap::new();
        namespaces.insert("org.freedesktop.appearance".to_string(), appearance);
        namespaces.insert("org.gnome.desktop.interface".to_string(), gnome);
        Self { namespaces }
    }

    fn read_all(&self, namespaces: &[String]) -> Value {
        let items = self
            .namespaces
            .iter()
            .filter(|(ns, _)| {
                namespaces.is_empty()
                    || namespaces.iter().any(|pattern| namespace_matches(pattern, ns))
            })
            .map(|(ns, kv)| {
                let pairs: Vec<(String, Value)> =
                    kv.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                Value::DictEntry(
                    Box::new(Value::String(ns.clone())),
                    Box::new(Value::dict_sv(pairs)),
                )
            })
            .collect();

        Value::Array {
            elem_sig: "{sa{sv}}".to_string(),
            items,
        }
    }

    fn get(&self, namespace: &str, key: &str) -> Result<&Value, String> {
        self.namespaces
            .get(namespace)
            .and_then(|entries| entries.get(key))
            .ok_or_else(|| format!("setting {namespace}.{key} not found"))
    }

    fn read(&self, namespace: &str, key: &str) -> Result<Value, String> {
        let inner = self.get(namespace, key)?;
        Ok(Value::Variant(Box::new(Value::Variant(Box::new(
            inner.clone(),
        )))))
    }

    fn set(&mut self, namespace: String, key: String, val: Value) {
        self.namespaces
            .entry(namespace)
            .or_default()
            .insert(key, val);
    }

    fn read_one(&self, namespace: &str, key: &str) -> Result<Value, String> {
        let inner = self.get(namespace, key)?;
        Ok(Value::Variant(Box::new(inner.clone())))
    }
}

fn namespace_matches(pattern: &str, namespace: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if let Some(prefix_without_dot) = pattern.strip_suffix(".*") {
        let prefix_with_dot = &pattern[..pattern.len() - 1];
        return namespace == prefix_without_dot || namespace.starts_with(prefix_with_dot);
    }
    pattern == namespace
}

struct SettingsHandler;

impl InterfaceHandler<PortalState> for SettingsHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        _ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "ReadAll" => {
                let [Value::Array { elem_sig, items }] = args.as_slice() else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "ReadAll expects (as namespaces)".to_string(),
                    };
                };
                if elem_sig != "s" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "ReadAll expects string array (as)".to_string(),
                    };
                }
                let mut namespaces = Vec::with_capacity(items.len());
                for item in items {
                    let Value::String(ns) = item else {
                        return CallOutcome::Error {
                            name: ERR_INVALID_ARGS.to_string(),
                            message: "ReadAll expects string elements".to_string(),
                        };
                    };
                    namespaces.push(ns.clone());
                }
                CallOutcome::Reply(vec![state.settings.read_all(&namespaces)])
            }
            "Read" => {
                let [Value::String(ns), Value::String(key)] = args.as_slice() else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "Read expects (string namespace, string key)".to_string(),
                    };
                };
                match state.settings.read(ns, key) {
                    Ok(val) => CallOutcome::Reply(vec![val]),
                    Err(message) => CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message,
                    },
                }
            }
            "ReadOne" => {
                let [Value::String(ns), Value::String(key)] = args.as_slice() else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "ReadOne expects (string namespace, string key)".to_string(),
                    };
                };
                match state.settings.read_one(ns, key) {
                    Ok(val) => CallOutcome::Reply(vec![val]),
                    Err(message) => CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message,
                    },
                }
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, _state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        match name {
            "version" => Ok(Value::Uint32(2)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, _state: &PortalState) -> BTreeMap<String, Value> {
        BTreeMap::from([("version".to_string(), Value::Uint32(2))])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"ReadAll\">\n\
                 <arg name=\"namespaces\" type=\"as\" direction=\"in\"/>\n\
                 <arg name=\"value\" type=\"a{sa{sv}}\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"Read\">\n\
                 <arg name=\"namespace\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"key\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"value\" type=\"v\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"ReadOne\">\n\
                 <arg name=\"namespace\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"key\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"value\" type=\"v\" direction=\"out\"/>\n\
               </method>\n\
               <signal name=\"SettingChanged\">\n\
                 <arg name=\"namespace\" type=\"s\"/>\n\
                 <arg name=\"key\" type=\"s\"/>\n\
                 <arg name=\"value\" type=\"v\"/>\n\
               </signal>\n\
               <property name=\"version\" type=\"u\" access=\"read\"/>",
        )
    }
}

pub(crate) fn find_option<'a>(options: &'a [Value], target_key: &str) -> Option<&'a Value> {
    options.iter().find_map(|item| {
        let Value::DictEntry(key, val) = item else {
            return None;
        };
        let Value::String(k) = key.as_ref() else {
            return None;
        };
        if k != target_key {
            return None;
        }
        let Value::Variant(inner) = val.as_ref() else {
            return None;
        };
        Some(inner.as_ref())
    })
}

pub(crate) fn sanitize_sender_for_path(sender: Option<&str>) -> String {
    let sender_raw = sender.unwrap_or("");
    let sender_raw = sender_raw.strip_prefix(':').unwrap_or(sender_raw);
    let sender_clean: String = sender_raw
        .chars()
        .map(|c| if c == '.' { '_' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if sender_clean.is_empty() {
        "unknown".to_string()
    } else {
        sender_clean
    }
}

pub(crate) fn build_request_handle_path(
    sender: Option<&str>,
    options: &[Value],
    seq: u64,
) -> String {
    let sender_clean = sanitize_sender_for_path(sender);

    let token_clean: String = find_option(options, "handle_token")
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
        .unwrap_or_else(|| format!("microbox_{seq}"));

    format!("/org/freedesktop/portal/desktop/request/{sender_clean}/{token_clean}")
}

fn spawn_close_notification(
    state: &mut PortalState,
    ctx: &mut CallContext<'_, PortalState>,
    id: u32,
) -> CallOutcome {
    let Some(handle) = ctx.defer_reply() else {
        return CallOutcome::Error {
            name: ERR_FAILED.to_string(),
            message: "reply already deferred".to_string(),
        };
    };

    let req_id = state.alloc_seq();
    state.pending_replies.insert(req_id, handle);

    let sock = state.portal_sock.clone();
    let cmd_tx = state.cmd_tx.clone();
    let req = PortalRequest::CloseNotification { id };

    std::thread::spawn(move || {
        let result = match portal_roundtrip(&sock, &req, Duration::from_secs(30)) {
            Ok((PortalResponse::Ok, _)) => Ok(()),
            Ok((PortalResponse::Error { message }, _)) => Err(message),
            Ok((other, _)) => Err(format!("unexpected portal response: {other:?}")),
            Err(err) => Err(err),
        };
        let _ = cmd_tx.send(PortalCommand::CloseNotificationDone { req_id, result });
    });

    CallOutcome::Deferred
}

fn extract_portal_notification_fields(items: &[Value]) -> (String, String) {
    let summary = match find_option(items, "title") {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    let body = match find_option(items, "body") {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    };
    (summary, body)
}

struct PortalNotificationHandler;

impl InterfaceHandler<PortalState> for PortalNotificationHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "AddNotification" => {
                let mut iter = args.into_iter();
                let (Some(Value::String(id)), Some(Value::Array { elem_sig, items }), None) =
                    (iter.next(), iter.next(), iter.next())
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "AddNotification expects (sa{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "AddNotification notification must have signature a{sv}"
                            .to_string(),
                    };
                }

                let (summary, body) = extract_portal_notification_fields(&items);
                let replaces_id = state.portal_notifications.get(&id).copied().unwrap_or(0);

                let Some(handle) = ctx.defer_reply() else {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "reply already deferred".to_string(),
                    };
                };

                let req_id = state.alloc_seq();
                state.pending_replies.insert(req_id, handle);

                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let req = PortalRequest::Notify {
                    app_name: "microbox".to_string(),
                    summary,
                    body,
                    replaces_id,
                    expire_timeout_ms: -1,
                };

                std::thread::spawn(move || {
                    let result = match portal_roundtrip(&sock, &req, Duration::from_secs(30)) {
                        Ok((PortalResponse::NotificationId { id }, _)) => Ok(id),
                        Ok((PortalResponse::Error { message }, _)) => Err(message),
                        Ok((other, _)) => Err(format!("unexpected portal response: {other:?}")),
                        Err(err) => Err(err),
                    };
                    let _ = cmd_tx.send(PortalCommand::PortalNotifyDone {
                        req_id,
                        notif_key: id,
                        result,
                    });
                });

                CallOutcome::Deferred
            }
            "RemoveNotification" => {
                let [Value::String(id)] = args.as_slice() else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "RemoveNotification expects (s id)".to_string(),
                    };
                };
                let Some(host_id) = state.portal_notifications.remove(id) else {
                    return CallOutcome::Reply(Vec::new());
                };
                spawn_close_notification(state, ctx, host_id)
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, _state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        if name == "version" {
            Ok(Value::Uint32(1))
        } else {
            Err(PropertyError::UnknownProperty)
        }
    }

    fn get_all_properties(&self, _state: &PortalState) -> BTreeMap<String, Value> {
        BTreeMap::from([("version".to_string(), Value::Uint32(1))])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"AddNotification\">\n\
                  <arg name=\"id\" type=\"s\" direction=\"in\"/>\n\
                  <arg name=\"notification\" type=\"a{sv}\" direction=\"in\"/>\n\
                </method>\n\
                <method name=\"RemoveNotification\">\n\
                  <arg name=\"id\" type=\"s\" direction=\"in\"/>\n\
                </method>\n\
                <property name=\"version\" type=\"u\" access=\"read\"/>",
        )
    }
}

struct NotificationsHandler;

impl InterfaceHandler<PortalState> for NotificationsHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "GetCapabilities" => {
                if !args.is_empty() {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "GetCapabilities expects no arguments".to_string(),
                    };
                }
                CallOutcome::Reply(vec![Value::string_array(vec!["body".to_string()])])
            }
            "GetServerInformation" => {
                if !args.is_empty() {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "GetServerInformation expects no arguments".to_string(),
                    };
                }
                CallOutcome::Reply(vec![
                    Value::String("microbox-portal".to_string()),
                    Value::String("microbox".to_string()),
                    Value::String("0.1.0".to_string()),
                    Value::String("1.2".to_string()),
                ])
            }
            "CloseNotification" => {
                let [Value::Uint32(id)] = args.as_slice() else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "CloseNotification expects (u id)".to_string(),
                    };
                };
                spawn_close_notification(state, ctx, *id)
            }
            "Notify" => {
                let mut iter = args.into_iter();
                let (
                    Some(Value::String(app_name)),
                    Some(Value::Uint32(replaces_id)),
                    Some(Value::String(_app_icon)),
                    Some(Value::String(summary)),
                    Some(Value::String(body)),
                    Some(Value::Array { .. }),
                    Some(Value::Array { .. }),
                    Some(Value::Int32(expire_timeout)),
                    None,
                ) = (
                    iter.next(),
                    iter.next(),
                    iter.next(),
                    iter.next(),
                    iter.next(),
                    iter.next(),
                    iter.next(),
                    iter.next(),
                    iter.next(),
                )
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "Notify expects (susssasa{sv}i)".to_string(),
                    };
                };

                let Some(handle) = ctx.defer_reply() else {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "reply already deferred".to_string(),
                    };
                };

                let req_id = state.alloc_seq();
                state.pending_replies.insert(req_id, handle);

                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let req = PortalRequest::Notify {
                    app_name,
                    summary,
                    body,
                    replaces_id,
                    expire_timeout_ms: expire_timeout,
                };

                std::thread::spawn(move || {
                    let result = match portal_roundtrip(&sock, &req, Duration::from_secs(30)) {
                        Ok((PortalResponse::NotificationId { id }, _)) => Ok(id),
                        Ok((PortalResponse::Error { message }, _)) => Err(message),
                        Ok((other, _)) => Err(format!("unexpected portal response: {other:?}")),
                        Err(err) => Err(err),
                    };
                    let _ = cmd_tx.send(PortalCommand::NotifyDone { req_id, result });
                });

                CallOutcome::Deferred
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"GetCapabilities\">\n\
                 <arg name=\"capabilities\" type=\"as\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"GetServerInformation\">\n\
                 <arg name=\"name\" type=\"s\" direction=\"out\"/>\n\
                 <arg name=\"vendor\" type=\"s\" direction=\"out\"/>\n\
                 <arg name=\"version\" type=\"s\" direction=\"out\"/>\n\
                 <arg name=\"spec_version\" type=\"s\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"Notify\">\n\
                 <arg name=\"app_name\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"replaces_id\" type=\"u\" direction=\"in\"/>\n\
                 <arg name=\"app_icon\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"summary\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"body\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"actions\" type=\"as\" direction=\"in\"/>\n\
                 <arg name=\"hints\" type=\"a{sv}\" direction=\"in\"/>\n\
                 <arg name=\"expire_timeout\" type=\"i\" direction=\"in\"/>\n\
                 <arg name=\"id\" type=\"u\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"CloseNotification\">\n\
                 <arg name=\"id\" type=\"u\" direction=\"in\"/>\n\
               </method>",
        )
    }
}

fn is_supported_open_uri_scheme(scheme: &str) -> bool {
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "mailto"
    )
}

fn validate_guest_fd_path(path: &str) -> Result<(), String> {
    if path.ends_with(" (deleted)") {
        return Err("fd refers to a deleted file".to_string());
    }
    let in_sandbox_home =
        path == SANDBOX_HOME || path.starts_with(&format!("{SANDBOX_HOME}/"));
    let in_grants_dir = path.starts_with(&format!("{GUEST_GRANTS_DIR}/"));
    if !in_sandbox_home && !in_grants_dir {
        return Err(format!(
            "path {path} is outside {SANDBOX_HOME} and {GUEST_GRANTS_DIR}"
        ));
    }
    Ok(())
}

fn resolve_guest_fd_path(fd: RawFd) -> Result<String, String> {
    let target = std::fs::read_link(format!("/proc/self/fd/{fd}"))
        .map_err(|e| format!("readlink /proc/self/fd/{fd}: {e}"))?;
    let path = target
        .into_os_string()
        .into_string()
        .map_err(|_| "fd path is not valid UTF-8".to_string())?;
    validate_guest_fd_path(&path)?;
    Ok(path)
}

struct OpenUriHandler;

impl InterfaceHandler<PortalState> for OpenUriHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "OpenURI" => {
                let mut iter = args.into_iter();
                let (
                    Some(Value::String(_parent_window)),
                    Some(Value::String(uri)),
                    Some(Value::Array { elem_sig, items }),
                    None,
                ) = (iter.next(), iter.next(), iter.next(), iter.next())
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "OpenURI expects (ssa{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "OpenURI options must have signature a{sv}".to_string(),
                    };
                }

                let seq = state.alloc_seq();
                let handle_path = build_request_handle_path(ctx.sender(), &items, seq);
                let dest = ctx.sender().map(str::to_owned);
                let oauth_port = if uri.starts_with("mailto:") {
                    None
                } else {
                    extract_oauth_redirect_port(&uri)
                };
                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let handle_clone = handle_path.clone();

                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(20));
                    let req = PortalRequest::OpenUri { uri, oauth_port };
                    match portal_roundtrip(&sock, &req, Duration::from_secs(30)) {
                        Ok((PortalResponse::Ok, mut stream)) => {
                            let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                                handle_path: handle_clone,
                                dest,
                                response_code: 0,
                                results: Vec::new(),
                            });
                            if let Some(port) = oauth_port {
                                replay_oauth_callback_to_guest(&mut stream, port);
                            }
                        }
                        Ok(_) | Err(_) => {
                            let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                                handle_path: handle_clone,
                                dest,
                                response_code: 2,
                                results: Vec::new(),
                            });
                        }
                    }
                });

                CallOutcome::Reply(vec![Value::ObjectPath(handle_path)])
            }
            "OpenDirectory" | "OpenFile" => {
                let is_directory = member == "OpenDirectory";
                let mut iter = args.into_iter();
                let (
                    Some(Value::String(_parent_window)),
                    Some(Value::UnixFd(fd_idx)),
                    Some(Value::Array { elem_sig, items }),
                    None,
                ) = (iter.next(), iter.next(), iter.next(), iter.next())
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: format!("{member} expects (sha{{sv}})"),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: format!("{member} options must have signature a{{sv}}"),
                    };
                }
                let Some(fd) = fds.get(fd_idx as usize) else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: format!("{member} fd index {fd_idx} out of bounds"),
                    };
                };

                let seq = state.alloc_seq();
                let handle_path = build_request_handle_path(ctx.sender(), &items, seq);
                let dest = ctx.sender().map(str::to_owned);
                let cmd_tx = state.cmd_tx.clone();
                let handle_clone = handle_path.clone();

                match resolve_guest_fd_path(fd.as_raw_fd()) {
                    Ok(guest_path) => {
                        let sock = state.portal_sock.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(20));
                            let req = if is_directory {
                                PortalRequest::OpenDirectory { guest_path }
                            } else {
                                PortalRequest::OpenUriFile { guest_path }
                            };
                            let response_code =
                                match portal_roundtrip(&sock, &req, Duration::from_secs(30)) {
                                    Ok((PortalResponse::Ok, _)) => 0,
                                    Ok(_) | Err(_) => 2,
                                };
                            let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                                handle_path: handle_clone,
                                dest,
                                response_code,
                                results: Vec::new(),
                            });
                        });
                    }
                    Err(_) => {
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(20));
                            let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                                handle_path: handle_clone,
                                dest,
                                response_code: 2,
                                results: Vec::new(),
                            });
                        });
                    }
                }

                CallOutcome::Reply(vec![Value::ObjectPath(handle_path)])
            }
            "SchemeSupported" => {
                let mut iter = args.into_iter();
                let (Some(Value::String(scheme)), Some(Value::Array { elem_sig, .. }), None) =
                    (iter.next(), iter.next(), iter.next())
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "SchemeSupported expects (sa{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "SchemeSupported options must have signature a{sv}".to_string(),
                    };
                }
                CallOutcome::Reply(vec![Value::Boolean(is_supported_open_uri_scheme(&scheme))])
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, _state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        match name {
            "version" => Ok(Value::Uint32(4)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, _state: &PortalState) -> BTreeMap<String, Value> {
        BTreeMap::from([("version".to_string(), Value::Uint32(4))])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"OpenURI\">\n\
                 <arg name=\"parent_window\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"uri\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                 <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"OpenFile\">\n\
                 <arg name=\"parent_window\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"fd\" type=\"h\" direction=\"in\"/>\n\
                 <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                 <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"OpenDirectory\">\n\
                 <arg name=\"parent_window\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"fd\" type=\"h\" direction=\"in\"/>\n\
                 <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                 <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"SchemeSupported\">\n\
                 <arg name=\"scheme\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                 <arg name=\"supported\" type=\"b\" direction=\"out\"/>\n\
               </method>\n\
               <property name=\"version\" type=\"u\" access=\"read\"/>",
        )
    }
}

fn file_chooser_response_from_portal(
    res: Result<(PortalResponse, UnixStream), String>,
) -> (u32, Vec<(String, Value)>) {
    match res {
        Ok((PortalResponse::GrantedFiles { guest_paths }, _)) => {
            let uris: Vec<String> = guest_paths.iter().map(|p| encode_file_uri(p)).collect();
            (0, vec![("uris".to_string(), Value::string_array(uris))])
        }
        Ok((PortalResponse::Error { message }, _))
            if message.to_ascii_lowercase().contains("cancelled") =>
        {
            (1, Vec::new())
        }
        Ok(_) | Err(_) => (2, Vec::new()),
    }
}

fn parse_file_filter(mut val: &Value) -> Option<FileFilter> {
    while let Value::Variant(inner) = val {
        val = inner.as_ref();
    }
    let Value::Struct(fields) = val else {
        return None;
    };
    let [Value::String(name), Value::Array { items, .. }] = fields.as_slice() else {
        return None;
    };
    let patterns = items
        .iter()
        .take(MAX_PATTERNS_PER_FILTER)
        .filter_map(|item| {
            let Value::Struct(pair) = item else {
                return None;
            };
            let [Value::Uint32(kind), Value::String(pat)] = pair.as_slice() else {
                return None;
            };
            Some(FileFilterPattern {
                kind: *kind,
                pattern: pat.clone(),
            })
        })
        .collect();
    sanitize_file_filter(&FileFilter {
        name: name.clone(),
        patterns,
    })
}

fn parse_file_filters(mut val: &Value) -> Vec<FileFilter> {
    while let Value::Variant(inner) = val {
        val = inner.as_ref();
    }
    let Value::Array { items, .. } = val else {
        return Vec::new();
    };
    items
        .iter()
        .take(MAX_FILE_FILTERS)
        .filter_map(parse_file_filter)
        .collect()
}

struct FileChooserHandler;

impl InterfaceHandler<PortalState> for FileChooserHandler {
    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "OpenFile" => {
                let mut iter = args.into_iter();
                let (
                    Some(Value::String(_parent_window)),
                    Some(Value::String(title)),
                    Some(Value::Array { elem_sig, items }),
                    None,
                ) = (iter.next(), iter.next(), iter.next(), iter.next())
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "OpenFile expects (ssa{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "OpenFile options must have signature a{sv}".to_string(),
                    };
                }

                let multiple = matches!(find_option(&items, "multiple"), Some(Value::Boolean(true)));
                let directory =
                    matches!(find_option(&items, "directory"), Some(Value::Boolean(true)));
                let filters = find_option(&items, "filters")
                    .map(parse_file_filters)
                    .unwrap_or_default();
                let current_filter = find_option(&items, "current_filter").and_then(parse_file_filter);
                let seq = state.alloc_seq();
                let handle_path = build_request_handle_path(ctx.sender(), &items, seq);
                let dest = ctx.sender().map(str::to_owned);
                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let handle_clone = handle_path.clone();

                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(20));
                    let req = PortalRequest::OpenFile {
                        title,
                        multiple,
                        directory,
                        filters,
                        current_filter,
                    };
                    let (response_code, results) = file_chooser_response_from_portal(
                        portal_roundtrip(&sock, &req, Duration::from_secs(300)),
                    );
                    let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                        handle_path: handle_clone,
                        dest,
                        response_code,
                        results,
                    });
                });

                CallOutcome::Reply(vec![Value::ObjectPath(handle_path)])
            }
            "SaveFile" => {
                let mut iter = args.into_iter();
                let (
                    Some(Value::String(_parent_window)),
                    Some(Value::String(title)),
                    Some(Value::Array { elem_sig, items }),
                    None,
                ) = (iter.next(), iter.next(), iter.next(), iter.next())
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "SaveFile expects (ssa{sv})".to_string(),
                    };
                };
                if elem_sig != "{sv}" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "SaveFile options must have signature a{sv}".to_string(),
                    };
                }

                let suggested_name = match find_option(&items, "current_name") {
                    Some(Value::String(s)) => s.clone(),
                    _ => "file".to_string(),
                };
                let filters = find_option(&items, "filters")
                    .map(parse_file_filters)
                    .unwrap_or_default();
                let current_filter = find_option(&items, "current_filter").and_then(parse_file_filter);
                let seq = state.alloc_seq();
                let handle_path = build_request_handle_path(ctx.sender(), &items, seq);
                let dest = ctx.sender().map(str::to_owned);
                let sock = state.portal_sock.clone();
                let cmd_tx = state.cmd_tx.clone();
                let handle_clone = handle_path.clone();

                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(20));
                    let req = PortalRequest::PrepareSaveFile {
                        title,
                        suggested_name,
                        filters,
                        current_filter,
                    };
                    let (response_code, results) = file_chooser_response_from_portal(
                        portal_roundtrip(&sock, &req, Duration::from_secs(300)),
                    );
                    let _ = cmd_tx.send(PortalCommand::EmitPortalResponse {
                        handle_path: handle_clone,
                        dest,
                        response_code,
                        results,
                    });
                });

                CallOutcome::Reply(vec![Value::ObjectPath(handle_path)])
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, _state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        match name {
            "version" => Ok(Value::Uint32(3)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, _state: &PortalState) -> BTreeMap<String, Value> {
        BTreeMap::from([("version".to_string(), Value::Uint32(3))])
    }

    fn introspection_xml(&self) -> Option<&str> {
        Some(
            "    <method name=\"OpenFile\">\n\
                 <arg name=\"parent_window\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"title\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                 <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
               </method>\n\
               <method name=\"SaveFile\">\n\
                 <arg name=\"parent_window\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"title\" type=\"s\" direction=\"in\"/>\n\
                 <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n\
                 <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n\
               </method>\n\
               <property name=\"version\" type=\"u\" access=\"read\"/>",
        )
    }
}

fn spawn_settings_subscriber(portal_sock: PathBuf, cmd_tx: CommandSender<PortalCommand>) {
    std::thread::spawn(move || {
        let Ok(mut stream) = UnixStream::connect(&portal_sock) else {
            return;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        if write_json_frame(&mut stream, &PortalRequest::SubscribeSettings).is_err()
            || stream.flush().is_err()
        {
            return;
        }
        loop {
            match read_json_frame::<_, PortalResponse>(&mut stream) {
                Ok(Some(PortalResponse::SettingChanged {
                    namespace,
                    key,
                    value,
                })) => {
                    if cmd_tx
                        .send(PortalCommand::SettingChanged {
                            namespace,
                            key,
                            value,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(Some(_)) => continue,
                Ok(None) | Err(_) => break,
            }
        }
    });
}

fn run() -> Result<(), String> {
    let args = parse_args(std::env::args_os())?;
    let secrets_key = args.secrets_key_fd.map(read_secrets_key_fd).transpose()?;
    let theme = load_theme_best_effort(args.theme_json.as_deref());
    let secrets = match args.secrets_dir {
        Some(ref dir) => {
            let store = SecretStore::load_or_init_with_key(dir, secrets_key)
                .map_err(|e| format!("init secret store {}: {e}", dir.display()))?;
            Some(secrets_dbus::SecretsRuntime::new(store))
        }
        None => None,
    };

    let conn_id = DbusConnectionId::new(1);
    let addr = BusAddress::UnixPath(args.bus.clone());
    let callbacks = DbusCallbacks {
        on_signal: Redispatcher::to::<PortalAppModel>(PortalAppAction::Signal),
        on_method_call: Redispatcher::to::<PortalAppModel>(PortalAppAction::MethodCall),
        on_disconnect: Redispatcher::to::<PortalAppModel>(PortalAppAction::Disconnected),
    };
    let dbus_conn = DbusConnection::connect_address(
        conn_id,
        &addr,
        Duration::from_secs(5),
        callbacks,
    )
    .map_err(|e| format!("connect D-Bus at {}: {e}", args.bus.display()))?;

    let ring = IoUringState::try_new().map_err(|e| format!("create io_uring: {e}"))?;
    let (cmd_tx, bridge) = command_bridge::<PortalState, PortalCommand>(Redispatcher::to::<
        PortalAppModel,
    >(
        PortalAppAction::WorkerCommand,
    ))
    .map_err(|e| format!("create command bridge: {e}"))?;

    let mut server = ObjectServer::new(conn_id);
    server.at(
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Settings",
        SettingsHandler,
    );
    if args.open_uri {
        server.at(
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.OpenURI",
            OpenUriHandler,
        );
    }
    if args.file_chooser {
        server.at(
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.FileChooser",
            FileChooserHandler,
        );
    }
    if args.camera {
        server.at(
            "/org/freedesktop/portal/desktop",
            pw_portal_guest::IFACE_CAMERA,
            pw_portal_guest::CameraHandler,
        );
    }
    if args.screen_cast {
        server.at(
            "/org/freedesktop/portal/desktop",
            pw_portal_guest::IFACE_SCREEN_CAST,
            pw_portal_guest::ScreenCastHandler,
        );
    }
    if args.notifications {
        server.at(
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            NotificationsHandler,
        );
        server.at(
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Notification",
            PortalNotificationHandler,
        );
    }

    let mut names = vec!["org.freedesktop.portal.Desktop"];
    if args.notifications {
        names.push("org.freedesktop.Notifications");
    }
    if let Some(ref rt) = secrets {
        secrets_dbus::export_initial_secret_objects(&mut server, rt);
        names.push(secrets_dbus::SECRETS_BUS_NAME);
    }
    server.at(
        tray_guest::SNW_PATH,
        tray_guest::SNW_BUS_NAME,
        tray_guest::StatusNotifierWatcherHandler,
    );
    names.push(tray_guest::SNW_BUS_NAME);

    let app_model = PortalAppModel {
        conn_id,
        server,
        pending_names: names.len(),
        ready_file: args.ready_file,
        ready_fd: args.ready_fd,
    };

    let tray_tx = tray_guest::spawn_tray_relay(args.portal_sock.clone(), cmd_tx.clone());
    let state = PortalState {
        pending_replies: BTreeMap::new(),
        next_seq: 1,
        cmd_tx: cmd_tx.clone(),
        portal_sock: args.portal_sock.clone(),
        settings: SettingsStore::from_theme(theme.as_ref()),
        portal_notifications: BTreeMap::new(),
        secrets,
        tray: tray_guest::GuestTrayState::new(tray_tx),
        pw_portal: pw_portal_guest::GuestPwPortalState::new(args.pw_control_sock.clone()),
    };

    let mut runner = Runner::with_state(state);
    runner.add_model(Box::new(ring));
    runner.add_model(Box::new(app_model));
    runner.add_instance(conn_id, dbus_conn);

    let mut dispatcher = Dispatcher::default();
    dispatcher.start_model2(bridge);
    spawn_settings_subscriber(args.portal_sock.clone(), cmd_tx.clone());
    if args.camera || args.screen_cast {
        pw_portal_guest::spawn_pw_capability_prefetch(
            args.portal_sock,
            args.camera,
            args.screen_cast,
            cmd_tx,
        );
    }
    dispatcher.dispatch_to(conn_id, DbusAction::Start);

    for rule in [
        "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged'",
        "type='signal',interface='org.kde.StatusNotifierItem'",
        "type='signal',interface='com.canonical.dbusmenu'",
    ] {
        dispatcher.dispatch_to(
            conn_id,
            DbusAction::Call {
                msg: bus::add_match(rule),
                fds: Vec::new(),
                timeout: Duration::from_secs(5),
                dispatch_to: Redispatcher::to::<PortalAppModel>(PortalAppAction::TrayNoopReply),
            },
        );
    }

    for name in names {
        dispatcher.dispatch_to(
            conn_id,
            DbusAction::Call {
                msg: bus::request_name(name, NAME_FLAG_DO_NOT_QUEUE),
                fds: Vec::new(),
                timeout: Duration::from_secs(5),
                dispatch_to: Redispatcher::to::<PortalAppModel>(PortalAppAction::NameAcquired),
            },
        );
    }

    let outcome = runner.run(dispatcher);
    if outcome.code != 0 {
        return Err(outcome.reason.to_string());
    }
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("microbox-portal: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_read_all(val: Value) -> BTreeMap<String, BTreeMap<String, Value>> {
        let Value::Array { elem_sig, items } = val else {
            panic!("expected Array for ReadAll, got {val:?}");
        };
        assert_eq!(elem_sig, "{sa{sv}}");

        let mut out = BTreeMap::new();
        for item in items {
            let Value::DictEntry(ns_key, props_val) = item else {
                panic!("expected DictEntry in a{{sa{{sv}}}}, got {item:?}");
            };
            let Value::String(ns) = *ns_key else {
                panic!("expected String namespace key, got {ns_key:?}");
            };
            let Value::Array {
                elem_sig: inner_sig,
                items: prop_items,
            } = *props_val
            else {
                panic!("expected Array a{{sv}}, got {props_val:?}");
            };
            assert_eq!(inner_sig, "{sv}");

            let mut props = BTreeMap::new();
            for prop_item in prop_items {
                let Value::DictEntry(pk, pv) = prop_item else {
                    panic!("expected DictEntry in a{{sv}}, got {prop_item:?}");
                };
                let Value::String(k) = *pk else {
                    panic!("expected String property key, got {pk:?}");
                };
                let Value::Variant(inner) = *pv else {
                    panic!("expected Variant property value, got {pv:?}");
                };
                props.insert(k, *inner);
            }
            out.insert(ns, props);
        }
        out
    }

    #[test]
    fn settings_glob_matching_and_read_vs_read_one_wrapping() {
        let theme = ThemeSnapshot {
            color_scheme: None,
            accent_color_rgb: Some([65535, 32768, 0]),
            contrast: Some(1),
            prefer_dark: true,
            gtk_theme: Some("Adwaita-dark".to_string()),
            icon_theme: Some("Adwaita".to_string()),
            cursor_theme: Some("Bibata".to_string()),
            cursor_size: Some(24),
            font_name: Some("Inter 11".to_string()),
        };
        let store = SettingsStore::from_theme(Some(&theme));

        // ReadAll with [] returns all namespaces
        let all = decode_read_all(store.read_all(&[]));
        assert_eq!(all.len(), 2);
        assert!(all.contains_key("org.freedesktop.appearance"));
        assert!(all.contains_key("org.gnome.desktop.interface"));

        // ReadAll with ["org.freedesktop.*"] matches only org.freedesktop.appearance
        let fd_only = decode_read_all(store.read_all(&["org.freedesktop.*".to_string()]));
        assert_eq!(fd_only.len(), 1);
        assert!(fd_only.contains_key("org.freedesktop.appearance"));
        assert!(!fd_only.contains_key("org.gnome.desktop.interface"));

        // Boundary check: "org.freedesktop.*" must not match "org.freedesktop2.foo"
        assert!(namespace_matches("org.freedesktop.*", "org.freedesktop"));
        assert!(namespace_matches(
            "org.freedesktop.*",
            "org.freedesktop.appearance"
        ));
        assert!(!namespace_matches(
            "org.freedesktop.*",
            "org.freedesktop2.appearance"
        ));

        // Exact namespace
        let gnome_only =
            decode_read_all(store.read_all(&["org.gnome.desktop.interface".to_string()]));
        assert_eq!(gnome_only.len(), 1);
        assert!(gnome_only.contains_key("org.gnome.desktop.interface"));

        // accent-color (f64, f64, f64) conversion
        let accent_one = store
            .read_one("org.freedesktop.appearance", "accent-color")
            .expect("accent-color exists");
        let Value::Variant(accent_inner) = accent_one else {
            panic!("expected Variant for ReadOne accent-color, got {accent_one:?}");
        };
        let Value::Struct(fields) = *accent_inner else {
            panic!("expected Struct for accent-color, got {accent_inner:?}");
        };
        assert_eq!(fields.len(), 3);
        let Value::Double(r) = fields[0] else {
            panic!("expected Double r, got {:?}", fields[0]);
        };
        let Value::Double(g) = fields[1] else {
            panic!("expected Double g, got {:?}", fields[1]);
        };
        let Value::Double(b) = fields[2] else {
            panic!("expected Double b, got {:?}", fields[2]);
        };
        assert!((r - 1.0).abs() < 1e-9);
        assert!((g - (32768.0 / 65535.0)).abs() < 1e-9);
        assert!((b - 0.0).abs() < 1e-9);

        // ReadOne returns single-wrapped Variant (u32), Read returns double-wrapped Variant(Variant(u32))
        let one = store
            .read_one("org.freedesktop.appearance", "color-scheme")
            .expect("read_one color-scheme");
        assert_eq!(one, Value::Variant(Box::new(Value::Uint32(1))));

        let wrapped = store
            .read("org.freedesktop.appearance", "color-scheme")
            .expect("read color-scheme");
        assert_eq!(
            wrapped,
            Value::Variant(Box::new(Value::Variant(Box::new(Value::Uint32(1)))))
        );

        // Unknown key returns error
        assert!(store.read_one("org.freedesktop.appearance", "missing").is_err());
        assert!(store.read("org.unknown.ns", "key").is_err());
    }

    #[test]
    fn build_request_handle_path_sanitizes_sender_and_token() {
        let opt = |k: &str, v: &str| {
            vec![Value::DictEntry(
                Box::new(Value::String(k.to_string())),
                Box::new(Value::Variant(Box::new(Value::String(v.to_string())))),
            )]
        };

        let opts = opt("handle_token", "tok!@#_123/abc");
        let p1 = build_request_handle_path(Some(":1.42"), &opts, 7);
        assert_eq!(
            p1,
            "/org/freedesktop/portal/desktop/request/1_42/tok_123abc"
        );

        let long_tok = "a".repeat(80);
        let long_opts = opt("handle_token", &long_tok);
        let p2 = build_request_handle_path(Some(":1.99"), &long_opts, 8);
        assert_eq!(
            p2,
            format!("/org/freedesktop/portal/desktop/request/1_99/{}", "a".repeat(64))
        );

        let p3 = build_request_handle_path(None, &[], 9);
        assert_eq!(
            p3,
            "/org/freedesktop/portal/desktop/request/unknown/microbox_9"
        );

        let bad_tok_opts = opt("handle_token", "!!!");
        let p4 = build_request_handle_path(Some(":..."), &bad_tok_opts, 10);
        assert_eq!(
            p4,
            "/org/freedesktop/portal/desktop/request/___/microbox_10"
        );
    }

    #[test]
    fn settings_store_updates_on_setting_changed_and_encodes_accent_color() {
        let mut store = SettingsStore::from_theme(None);
        assert_eq!(
            store
                .read_one("org.freedesktop.appearance", "color-scheme")
                .unwrap(),
            Value::Variant(Box::new(Value::Uint32(0)))
        );

        let scheme_val = setting_value_to_dbus(&SettingValue::Uint32(1));
        store.set(
            "org.freedesktop.appearance".to_string(),
            "color-scheme".to_string(),
            scheme_val,
        );
        assert_eq!(
            store
                .read_one("org.freedesktop.appearance", "color-scheme")
                .unwrap(),
            Value::Variant(Box::new(Value::Uint32(1)))
        );

        let size_val = setting_value_to_dbus(&SettingValue::Int32(32));
        store.set(
            "org.gnome.desktop.interface".to_string(),
            "cursor-size".to_string(),
            size_val,
        );
        assert_eq!(
            store
                .read_one("org.gnome.desktop.interface", "cursor-size")
                .unwrap(),
            Value::Variant(Box::new(Value::Int32(32)))
        );

        let theme_val = setting_value_to_dbus(&SettingValue::String("Adwaita-dark".to_string()));
        store.set(
            "org.gnome.desktop.interface".to_string(),
            "gtk-theme".to_string(),
            theme_val,
        );
        assert_eq!(
            store
                .read_one("org.gnome.desktop.interface", "gtk-theme")
                .unwrap(),
            Value::Variant(Box::new(Value::String("Adwaita-dark".to_string())))
        );

        let accent_val = setting_value_to_dbus(&SettingValue::AccentColorRgb([65535, 32768, 0]));
        store.set(
            "org.freedesktop.appearance".to_string(),
            "accent-color".to_string(),
            accent_val,
        );
        let accent_one = store
            .read_one("org.freedesktop.appearance", "accent-color")
            .unwrap();
        let Value::Variant(inner) = accent_one else {
            panic!("expected Variant, got {accent_one:?}");
        };
        let Value::Struct(fields) = *inner else {
            panic!("expected Struct, got {inner:?}");
        };
        assert_eq!(fields.len(), 3);
        let (Value::Double(r), Value::Double(g), Value::Double(b)) =
            (&fields[0], &fields[1], &fields[2])
        else {
            panic!("expected 3 Doubles, got {fields:?}");
        };
        assert!((*r - 1.0).abs() < 1e-9);
        assert!((*g - (32768.0 / 65535.0)).abs() < 1e-9);
        assert!((*b - 0.0).abs() < 1e-9);
    }

    #[test]
    fn portal_notification_handler_version_and_field_extraction() {
        let (cmd_tx, _bridge) = command_bridge::<PortalState, PortalCommand>(
            Redispatcher::to::<PortalAppModel>(PortalAppAction::WorkerCommand),
        )
        .expect("create command bridge");
        let state = PortalState {
            pending_replies: BTreeMap::new(),
            next_seq: 1,
            cmd_tx,
            portal_sock: PathBuf::from("/tmp/portal.sock"),
            settings: SettingsStore::from_theme(None),
            portal_notifications: BTreeMap::new(),
            secrets: None,
            tray: tray_guest::GuestTrayState::new_inert(),
            pw_portal: pw_portal_guest::GuestPwPortalState::new(None),
        };

        let handler = PortalNotificationHandler;
        assert_eq!(
            handler.get_property(&state, "version"),
            Ok(Value::Uint32(1))
        );
        assert_eq!(
            handler.get_property(&state, "unknown"),
            Err(PropertyError::UnknownProperty)
        );
        assert_eq!(
            handler.get_all_properties(&state),
            BTreeMap::from([("version".to_string(), Value::Uint32(1))])
        );

        let items = vec![
            Value::DictEntry(
                Box::new(Value::String("title".to_string())),
                Box::new(Value::Variant(Box::new(Value::String(
                    "Build finished".to_string(),
                )))),
            ),
            Value::DictEntry(
                Box::new(Value::String("body".to_string())),
                Box::new(Value::Variant(Box::new(Value::String(
                    "All tests passed".to_string(),
                )))),
            ),
        ];
        assert_eq!(
            extract_portal_notification_fields(&items),
            ("Build finished".to_string(), "All tests passed".to_string())
        );

        let missing_items = vec![Value::DictEntry(
            Box::new(Value::String("title".to_string())),
            Box::new(Value::Variant(Box::new(Value::Uint32(123)))),
        )];
        assert_eq!(
            extract_portal_notification_fields(&missing_items),
            (String::new(), String::new())
        );
    }

    #[test]
    fn parse_file_filter_valid_and_invalid() {
        let make_pattern = |kind: u32, pat: &str| {
            Value::Struct(vec![Value::Uint32(kind), Value::String(pat.to_string())])
        };
        let make_filter = |name: &str, patterns: Vec<Value>| {
            Value::Struct(vec![
                Value::String(name.to_string()),
                Value::Array {
                    elem_sig: "(us)".to_string(),
                    items: patterns,
                },
            ])
        };

        let valid = Value::Variant(Box::new(make_filter(
            "Images\0\n",
            vec![
                make_pattern(0, "*.png\x07"),
                make_pattern(1, "image/png"),
                make_pattern(2, "*.badkind"),
                make_pattern(0, "\0\n"),
            ],
        )));
        assert_eq!(
            parse_file_filter(&valid),
            Some(FileFilter {
                name: "Images".to_string(),
                patterns: vec![
                    FileFilterPattern {
                        kind: 0,
                        pattern: "*.png".to_string(),
                    },
                    FileFilterPattern {
                        kind: 1,
                        pattern: "image/png".to_string(),
                    },
                ],
            })
        );

        let empty_after_sanitize = make_filter("Empty", vec![make_pattern(2, "*.bad")]);
        assert_eq!(parse_file_filter(&empty_after_sanitize), None);

        let many_patterns: Vec<Value> = (0..MAX_PATTERNS_PER_FILTER + 10)
            .map(|i| make_pattern(0, &format!("*.p{i}")))
            .collect();
        let capped_patterns = parse_file_filter(&make_filter("Many", many_patterns)).unwrap();
        assert_eq!(capped_patterns.patterns.len(), MAX_PATTERNS_PER_FILTER);

        let many_filters: Vec<Value> = (0..MAX_FILE_FILTERS + 10)
            .map(|i| make_filter(&format!("F{i}"), vec![make_pattern(0, "*.txt")]))
            .collect();
        let parsed = parse_file_filters(&Value::Array {
            elem_sig: "(sa(us))".to_string(),
            items: many_filters,
        });
        assert_eq!(parsed.len(), MAX_FILE_FILTERS);
    }

    #[test]
    fn name_owner_changed_only_cleans_up_unique_bus_disconnects() {
        let (cmd_tx, _bridge) = command_bridge::<PortalState, PortalCommand>(
            Redispatcher::to::<PortalAppModel>(PortalAppAction::WorkerCommand),
        )
        .expect("create command bridge");
        let mut state = PortalState {
            pending_replies: BTreeMap::new(),
            next_seq: 1,
            cmd_tx,
            portal_sock: PathBuf::from("/tmp/microbox-nonexistent-portal.sock"),
            settings: SettingsStore::from_theme(None),
            portal_notifications: BTreeMap::new(),
            secrets: None,
            tray: tray_guest::GuestTrayState::new_inert(),
            pw_portal: pw_portal_guest::GuestPwPortalState::new(None),
        };
        let session_path = "/org/freedesktop/portal/desktop/session/1_42/sc1".to_string();
        state.pw_portal.sessions.insert(
            session_path.clone(),
            pw_portal_guest::GuestScreenCastSession {
                session_id: 42,
                owner: ":1.42".to_string(),
            },
        );

        let conn_id = DbusConnectionId::new(1);
        let mut model = PortalAppModel {
            conn_id,
            server: ObjectServer::new(conn_id),
            pending_names: 0,
            ready_file: None,
            ready_fd: None,
        };
        let mut dispatcher = Dispatcher::default();

        let noc_signal = |name: &str, old_owner: &str, new_owner: &str| {
            let mut msg = Message::signal(
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameOwnerChanged",
            );
            msg.body = vec![
                Value::String(name.to_string()),
                Value::String(old_owner.to_string()),
                Value::String(new_owner.to_string()),
            ];
            PortalAppAction::Signal(ReceivedMessage {
                msg,
                fds: Vec::new(),
            })
        };

        // Releasing a well-known name while still connected must not kill the session.
        model
            .process(
                &mut state,
                noc_signal("org.mpris.MediaPlayer2.player", ":1.42", ""),
                &mut dispatcher,
            )
            .expect("process well-known NameOwnerChanged");
        assert!(state.pw_portal.sessions.contains_key(&session_path));

        // Disconnecting the unique bus name cleans up the session.
        model
            .process(
                &mut state,
                noc_signal(":1.42", ":1.42", ""),
                &mut dispatcher,
            )
            .expect("process unique NameOwnerChanged");
        assert!(!state.pw_portal.sessions.contains_key(&session_path));
    }

    #[test]
    fn open_uri_handler_scheme_supported_and_introspection() {
        assert!(is_supported_open_uri_scheme("http"));
        assert!(is_supported_open_uri_scheme("HTTPS"));
        assert!(is_supported_open_uri_scheme("mailto"));
        assert!(!is_supported_open_uri_scheme("file"));
        assert!(!is_supported_open_uri_scheme("javascript"));
        assert!(!is_supported_open_uri_scheme(""));

        let xml = OpenUriHandler
            .introspection_xml()
            .expect("OpenUriHandler introspection XML");
        assert!(xml.contains("name=\"OpenURI\""));
        assert!(xml.contains("name=\"OpenDirectory\""));
        assert!(xml.contains("name=\"OpenFile\""));
        assert!(xml.contains("name=\"SchemeSupported\""));
    }

    #[test]
    fn resolve_guest_fd_path_rejects_outside_sandbox_home() {
        let tmp_path = std::path::PathBuf::from(format!(
            "/tmp/microbox-portal-test-outside-home-{}",
            std::process::id()
        ));
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .expect("open temp file under /tmp");

        let err = resolve_guest_fd_path(file.as_raw_fd())
            .expect_err("fd under /tmp should be rejected as outside /home/sandbox");
        assert!(err.contains(SANDBOX_HOME));

        drop(file);
        let _ = std::fs::remove_file(&tmp_path);

        assert!(validate_guest_fd_path("/home/sandbox/Downloads/a.pdf").is_ok());
        assert!(validate_guest_fd_path("/run/microbox-grants/abc-doc.pdf").is_ok());
        assert!(validate_guest_fd_path("/tmp/secret").is_err());
        assert!(validate_guest_fd_path("/home/sandbox/a (deleted)").is_err());
    }
}
