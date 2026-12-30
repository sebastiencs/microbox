use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use microbox_core::proto::{
    MAX_TRAY_ITEMS, MAX_TRAY_MENU_DEPTH, MAX_TRAY_MENU_NODES, MAX_TRAY_PIXMAPS_PER_ITEM,
    PortalRequest, TrayGuestMsg, TrayHostMsg, TrayItemSnapshot, TrayMenuNode, TrayPixmap,
    read_json_frame, sanitize_tray_item_snapshot, sanitize_tray_menu_node, sanitize_tray_pixmap,
    write_json_frame,
};
use tema_dbus::bridge::CommandSender;
use tema_dbus::bus;
use tema_dbus::connection::{CallResult, DbusAction, DbusConnectionId};
use tema_dbus::server::{
    CallContext, CallOutcome, ERR_INVALID_ARGS, InterfaceHandler, PropertyError, SignalEmitter,
};
use tema_dbus::wire::{Message, Value};
use tema_dbus::{ReceivedMessage, bus::NameOwnerChanged};
use tema_runner::{Dispatcher, Redispatcher};

use crate::{PortalAppAction, PortalAppModel, PortalCommand, PortalState};

pub const SNW_BUS_NAME: &str = "org.kde.StatusNotifierWatcher";
pub const SNW_PATH: &str = "/StatusNotifierWatcher";
pub const SNI_IFACE: &str = "org.kde.StatusNotifierItem";
pub const DBUSMENU_IFACE: &str = "com.canonical.dbusmenu";

const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";
const DBUS_CALL_TIMEOUT: Duration = Duration::from_secs(5);

const SNW_INTROSPECTION_XML: &str = "\
    <method name=\"RegisterStatusNotifierItem\">\n\
      <arg type=\"s\" name=\"service\" direction=\"in\"/>\n\
    </method>\n\
    <method name=\"RegisterStatusNotifierHost\">\n\
      <arg type=\"s\" name=\"service\" direction=\"in\"/>\n\
    </method>\n\
    <property name=\"RegisteredStatusNotifierItems\" type=\"as\" access=\"read\"/>\n\
    <property name=\"IsStatusNotifierHostRegistered\" type=\"b\" access=\"read\"/>\n\
    <property name=\"ProtocolVersion\" type=\"i\" access=\"read\"/>\n\
    <signal name=\"StatusNotifierItemRegistered\">\n\
      <arg type=\"s\" name=\"service\"/>\n\
    </signal>\n\
    <signal name=\"StatusNotifierItemUnregistered\">\n\
      <arg type=\"s\" name=\"service\"/>\n\
    </signal>\n\
    <signal name=\"StatusNotifierHostRegistered\"/>";

#[derive(Debug, Clone)]
pub(crate) struct GuestTrayEntry {
    pub(crate) item_id: u64,
    pub(crate) bus_name: String,
    pub(crate) sender: String,
    pub(crate) object_path: String,
    pub(crate) menu_path: Option<String>,
    pub(crate) service_key: String,
}

pub struct GuestTrayState {
    next_item_id: u64,
    pub(crate) items: BTreeMap<u64, GuestTrayEntry>,
    tx: mpsc::SyncSender<TrayGuestMsg>,
}

impl GuestTrayState {
    pub(crate) fn new(tx: mpsc::SyncSender<TrayGuestMsg>) -> Self {
        Self {
            next_item_id: 1,
            items: BTreeMap::new(),
            tx,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_inert() -> Self {
        let (tx, _rx) = mpsc::sync_channel(1);
        Self::new(tx)
    }

    fn upsert_entry(
        &mut self,
        bus_name: String,
        sender: String,
        object_path: String,
    ) -> Option<(u64, String)> {
        let service_key = format!("{bus_name}{object_path}");
        if let Some(existing) = self
            .items
            .values_mut()
            .find(|entry| entry.bus_name == bus_name && entry.object_path == object_path)
        {
            if !sender.is_empty() {
                existing.sender = sender;
            }
            existing.service_key = service_key.clone();
            return Some((existing.item_id, service_key));
        }

        if self.items.len() >= MAX_TRAY_ITEMS {
            return None;
        }

        let item_id = self.next_item_id;
        self.next_item_id = self.next_item_id.wrapping_add(1).max(1);
        self.items.insert(
            item_id,
            GuestTrayEntry {
                item_id,
                bus_name,
                sender,
                object_path,
                menu_path: None,
                service_key: service_key.clone(),
            },
        );
        Some((item_id, service_key))
    }

    fn registered_services(&self) -> Vec<String> {
        self.items
            .values()
            .map(|entry| entry.service_key.clone())
            .collect()
    }
}

pub struct StatusNotifierWatcherHandler;

impl InterfaceHandler<PortalState> for StatusNotifierWatcherHandler {
    fn introspection_xml(&self) -> Option<&str> {
        Some(SNW_INTROSPECTION_XML)
    }

    fn call(
        &mut self,
        state: &mut PortalState,
        ctx: &mut CallContext<'_, PortalState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "RegisterStatusNotifierItem" => {
                let Ok([Value::String(service)]) = <[Value; 1]>::try_from(args) else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "RegisterStatusNotifierItem expects (s)".to_string(),
                    };
                };
                let sender = ctx.sender().unwrap_or_default().to_string();
                let (bus_name, object_path) = parse_sni_service(&service, &sender);
                if bus_name.is_empty() {
                    return CallOutcome::Reply(Vec::new());
                }
                let Some((item_id, service_key)) =
                    state
                        .tray
                        .upsert_entry(bus_name.clone(), sender, object_path.clone())
                else {
                    return CallOutcome::Reply(Vec::new());
                };

                ctx.signal_emitter().emit(
                    ctx.dispatcher(),
                    SNW_PATH,
                    SNW_BUS_NAME,
                    "StatusNotifierItemRegistered",
                    vec![Value::String(service_key)],
                );

                let conn_id = ctx.conn_id();
                dispatch_sni_get_all(conn_id, ctx.dispatcher(), item_id, bus_name, object_path);
                CallOutcome::Reply(Vec::new())
            }
            "RegisterStatusNotifierHost" => {
                let Ok([Value::String(_)]) = <[Value; 1]>::try_from(args) else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "RegisterStatusNotifierHost expects (s)".to_string(),
                    };
                };
                ctx.signal_emitter().emit(
                    ctx.dispatcher(),
                    SNW_PATH,
                    SNW_BUS_NAME,
                    "StatusNotifierHostRegistered",
                    Vec::new(),
                );
                CallOutcome::Reply(Vec::new())
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, state: &PortalState, name: &str) -> Result<Value, PropertyError> {
        match name {
            "RegisteredStatusNotifierItems" => {
                Ok(Value::string_array(state.tray.registered_services()))
            }
            "IsStatusNotifierHostRegistered" => Ok(Value::Boolean(true)),
            "ProtocolVersion" => Ok(Value::Int32(0)),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, state: &PortalState) -> BTreeMap<String, Value> {
        BTreeMap::from([
            (
                "RegisteredStatusNotifierItems".to_string(),
                Value::string_array(state.tray.registered_services()),
            ),
            (
                "IsStatusNotifierHostRegistered".to_string(),
                Value::Boolean(true),
            ),
            ("ProtocolVersion".to_string(), Value::Int32(0)),
        ])
    }
}

pub fn parse_sni_service(service: &str, sender: &str) -> (String, String) {
    if service.starts_with('/') {
        return (sender.to_string(), service.to_string());
    }
    if let Some((bus, path)) = service.split_once('/') {
        return (bus.to_string(), format!("/{path}"));
    }
    let bus_name = if service.is_empty() { sender } else { service };
    (bus_name.to_string(), "/StatusNotifierItem".to_string())
}

fn unwrap_value(mut v: &Value) -> &Value {
    while let Value::Variant(inner) = v {
        v = inner.as_ref();
    }
    v
}

fn extract_str(v: &Value) -> Option<String> {
    match unwrap_value(v) {
        Value::String(s) | Value::ObjectPath(s) => Some(s.clone()),
        _ => None,
    }
}

fn value_as_str(v: &Value) -> Option<&str> {
    match unwrap_value(v) {
        Value::String(s) => Some(s.as_str()),
        _ => None,
    }
}

fn value_as_bool(v: &Value) -> Option<bool> {
    match unwrap_value(v) {
        Value::Boolean(b) => Some(*b),
        _ => None,
    }
}

fn value_as_i32(v: &Value) -> Option<i32> {
    match unwrap_value(v) {
        Value::Int32(n) => Some(*n),
        _ => None,
    }
}

fn decode_props_map(val: &Value) -> Option<BTreeMap<String, Value>> {
    let Value::Array { elem_sig, items } = unwrap_value(val) else {
        return None;
    };
    if elem_sig != "{sv}" {
        return None;
    }
    let mut out = BTreeMap::new();
    for item in items {
        let Value::DictEntry(key, val) = item else {
            return None;
        };
        let Value::String(k) = unwrap_value(key) else {
            return None;
        };
        out.insert(k.clone(), unwrap_value(val).clone());
    }
    Some(out)
}

fn select_best_pixmaps(props: &BTreeMap<String, Value>, key: &str) -> Vec<TrayPixmap> {
    let Some(val) = props.get(key) else {
        return Vec::new();
    };
    let Value::Array { items, .. } = unwrap_value(val) else {
        return Vec::new();
    };

    let mut valid: Vec<TrayPixmap> = items
        .iter()
        .filter_map(|entry| {
            let Value::Struct(fields) = unwrap_value(entry) else {
                return None;
            };
            let [w_val, h_val, bytes_val] = fields.as_slice() else {
                return None;
            };
            let (Value::Int32(width), Value::Int32(height), Value::Array { items: byte_items, .. }) =
                (unwrap_value(w_val), unwrap_value(h_val), unwrap_value(bytes_val))
            else {
                return None;
            };
            let argb32: Option<Vec<u8>> = byte_items
                .iter()
                .map(|b| match unwrap_value(b) {
                    Value::Byte(byte) => Some(*byte),
                    _ => None,
                })
                .collect();
            let pm = TrayPixmap {
                width: *width,
                height: *height,
                argb32: argb32?,
            };
            sanitize_tray_pixmap(&pm)
        })
        .collect();

    valid.sort_by(|a, b| {
        let a_max = a.width.max(a.height);
        let b_max = b.width.max(b.height);
        let a_area = (a.width as i64) * (a.height as i64);
        let b_area = (b.width as i64) * (b.height as i64);
        (b_max, b_area).cmp(&(a_max, a_area))
    });
    valid.truncate(MAX_TRAY_PIXMAPS_PER_ITEM);
    valid
}

fn extract_tooltip_fields(props: &BTreeMap<String, Value>) -> (String, String) {
    let Some(val) = props.get("ToolTip") else {
        return (String::new(), String::new());
    };
    let Value::Struct(fields) = unwrap_value(val) else {
        return (String::new(), String::new());
    };
    let title = fields.get(2).and_then(extract_str).unwrap_or_default();
    let body = fields.get(3).and_then(extract_str).unwrap_or_default();
    (title, body)
}

pub fn parse_sni_snapshot_from_props(
    item_id: u64,
    props: &BTreeMap<String, Value>,
) -> (TrayItemSnapshot, Option<String>) {
    let id = props.get("Id").and_then(extract_str).unwrap_or_default();
    let title = props.get("Title").and_then(extract_str).unwrap_or_default();
    let status = props
        .get("Status")
        .and_then(extract_str)
        .unwrap_or_else(|| "Active".to_string());
    let icon_name = props
        .get("IconName")
        .and_then(extract_str)
        .unwrap_or_default();
    let attention_icon_name = props
        .get("AttentionIconName")
        .and_then(extract_str)
        .unwrap_or_default();
    let icon_pixmap = select_best_pixmaps(props, "IconPixmap");
    let attention_icon_pixmap = select_best_pixmaps(props, "AttentionIconPixmap");
    let (tooltip_title, tooltip_body) = extract_tooltip_fields(props);
    let menu_path = props
        .get("Menu")
        .and_then(extract_str)
        .filter(|path| !path.is_empty() && path != "/" && path != "/NO_DBUSMENU");

    let raw = TrayItemSnapshot {
        item_id,
        id,
        title,
        status,
        icon_name,
        icon_pixmap,
        attention_icon_name,
        attention_icon_pixmap,
        tooltip_title,
        tooltip_body,
        has_menu: menu_path.is_some(),
    };
    (sanitize_tray_item_snapshot(&raw), menu_path)
}

fn parse_icon_data(v: &Value) -> Option<Vec<u8>> {
    let Value::Array { items, .. } = unwrap_value(v) else {
        return None;
    };
    let bytes: Option<Vec<u8>> = items
        .iter()
        .map(|item| match unwrap_value(item) {
            Value::Byte(b) => Some(*b),
            _ => None,
        })
        .collect();
    let bytes = bytes?;
    (!bytes.is_empty()).then_some(bytes)
}

fn parse_shortcut(v: &Value) -> Option<Vec<Vec<String>>> {
    let Value::Array { items: chords, .. } = unwrap_value(v) else {
        return None;
    };
    let parsed: Vec<Vec<String>> = chords
        .iter()
        .filter_map(|chord| {
            let Value::Array { items: keys, .. } = unwrap_value(chord) else {
                return None;
            };
            let parts: Vec<String> = keys
                .iter()
                .filter_map(value_as_str)
                .map(str::to_owned)
                .collect();
            (!parts.is_empty()).then_some(parts)
        })
        .collect();
    (!parsed.is_empty()).then_some(parsed)
}

fn parse_dbusmenu_node_rec(
    val: &Value,
    depth: usize,
    remaining_nodes: &mut usize,
) -> Option<TrayMenuNode> {
    if *remaining_nodes == 0 {
        return None;
    }
    let Value::Struct(fields) = unwrap_value(val) else {
        return None;
    };
    let [id_val, props_val, children_val] = fields.as_slice() else {
        return None;
    };
    let id = value_as_i32(id_val)?;
    let props = decode_props_map(props_val)?;
    let Value::Array {
        items: child_items, ..
    } = unwrap_value(children_val)
    else {
        return None;
    };

    *remaining_nodes -= 1;

    let label = props
        .get("label")
        .and_then(value_as_str)
        .unwrap_or_default()
        .to_string();
    let enabled = props.get("enabled").and_then(value_as_bool).unwrap_or(true);
    let visible = props.get("visible").and_then(value_as_bool).unwrap_or(true);
    let is_separator = props
        .get("type")
        .and_then(value_as_str)
        .is_some_and(|t| t == "separator");
    let toggle_type = props
        .get("toggle-type")
        .and_then(value_as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let toggle_state = props
        .get("toggle-state")
        .and_then(value_as_i32)
        .unwrap_or(-1);
    let icon_name = props
        .get("icon-name")
        .and_then(value_as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let icon_data = props.get("icon-data").and_then(parse_icon_data);
    let shortcut = props.get("shortcut").and_then(parse_shortcut);
    let children_display = props
        .get("children-display")
        .and_then(value_as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut children = Vec::new();
    if depth < MAX_TRAY_MENU_DEPTH {
        for child in child_items {
            if *remaining_nodes == 0 {
                break;
            }
            if let Some(parsed) = parse_dbusmenu_node_rec(child, depth + 1, remaining_nodes) {
                children.push(parsed);
            }
        }
    }

    Some(TrayMenuNode {
        id,
        label,
        enabled,
        visible,
        is_separator,
        toggle_type,
        toggle_state,
        icon_name,
        icon_data,
        shortcut,
        children_display,
        children,
    })
}

pub fn parse_dbusmenu_layout_reply(body: &[Value]) -> Option<(u32, TrayMenuNode)> {
    let [rev_val, layout_val] = body else {
        return None;
    };
    let Value::Uint32(revision) = *unwrap_value(rev_val) else {
        return None;
    };
    let mut remaining_nodes = MAX_TRAY_MENU_NODES;
    let root = parse_dbusmenu_node_rec(layout_val, 0, &mut remaining_nodes)?;
    Some((revision, sanitize_tray_menu_node(&root)))
}

fn dispatch_sni_get_all(
    conn_id: DbusConnectionId<PortalState>,
    dispatcher: &mut Dispatcher<PortalState>,
    item_id: u64,
    bus_name: String,
    object_path: String,
) {
    let msg = Message::method_call(bus_name, object_path, PROPERTIES_IFACE, "GetAll").arg(SNI_IFACE);
    dispatcher.dispatch_to(
        conn_id,
        DbusAction::Call {
            msg,
            fds: Vec::new(),
            timeout: DBUS_CALL_TIMEOUT,
            dispatch_to: Redispatcher::to::<PortalAppModel>(move |result| {
                PortalAppAction::TrayGetAllReply { item_id, result }
            }),
        },
    );
}

pub(crate) fn handle_get_all_reply(state: &mut PortalState, item_id: u64, result: CallResult) {
    let Ok(received) = result else {
        return;
    };
    if !state.tray.items.contains_key(&item_id) {
        return;
    }
    let Some(val) = received.msg.body.first() else {
        return;
    };
    let Some(props) = decode_props_map(val) else {
        return;
    };
    let (snap, menu_path) = parse_sni_snapshot_from_props(item_id, &props);
    if let Some(entry) = state.tray.items.get_mut(&item_id) {
        entry.menu_path = menu_path;
        let _ = state.tray.tx.try_send(TrayGuestMsg::UpsertItem(snap));
    }
}

pub(crate) fn handle_menu_layout_reply(state: &mut PortalState, req_id: u64, result: CallResult) {
    let msg = match result {
        Ok(received) => match parse_dbusmenu_layout_reply(&received.msg.body) {
            Some((revision, root)) => TrayGuestMsg::MenuLayoutReply {
                req_id,
                revision,
                root: Some(root),
            },
            None => TrayGuestMsg::MenuLayoutReply {
                req_id,
                revision: 0,
                root: None,
            },
        },
        Err(_) => TrayGuestMsg::MenuLayoutReply {
            req_id,
            revision: 0,
            root: None,
        },
    };
    let _ = state.tray.tx.try_send(msg);
}

pub(crate) fn handle_menu_about_to_show_reply(
    state: &mut PortalState,
    req_id: u64,
    result: CallResult,
) {
    let need_update = match result {
        Ok(received) => match received.msg.body.first().map(unwrap_value) {
            Some(Value::Boolean(b)) => *b,
            _ => false,
        },
        Err(_) => false,
    };
    let _ = state
        .tray
        .tx
        .try_send(TrayGuestMsg::MenuAboutToShowReply { req_id, need_update });
}

fn handle_name_owner_changed(
    state: &mut PortalState,
    dispatcher: &mut Dispatcher<PortalState>,
    emitter: SignalEmitter<PortalState>,
    noc: &NameOwnerChanged,
) {
    if !noc.new_owner.is_empty() {
        return;
    }

    let vanished = &noc.name;
    let old_owner = &noc.old_owner;
    let mut removed = Vec::new();
    state.tray.items.retain(|&item_id, entry| {
        let matches = entry.bus_name == *vanished
            || entry.sender == *vanished
            || (!old_owner.is_empty()
                && (entry.bus_name == *old_owner || entry.sender == *old_owner));
        if matches {
            removed.push((item_id, entry.service_key.clone()));
            false
        } else {
            true
        }
    });

    for (item_id, service_key) in removed {
        emitter.emit(
            dispatcher,
            SNW_PATH,
            SNW_BUS_NAME,
            "StatusNotifierItemUnregistered",
            vec![Value::String(service_key)],
        );
        let _ = state.tray.tx.try_send(TrayGuestMsg::RemoveItem { item_id });
    }
}

pub(crate) fn handle_dbus_signal(
    state: &mut PortalState,
    conn_id: DbusConnectionId<PortalState>,
    dispatcher: &mut Dispatcher<PortalState>,
    emitter: SignalEmitter<PortalState>,
    received: ReceivedMessage,
) {
    if let Some(noc) = bus::decode_name_owner_changed(&received.msg) {
        handle_name_owner_changed(state, dispatcher, emitter, &noc);
        return;
    }

    let (Some(iface), Some(member), Some(sender), Some(path)) = (
        received.msg.interface.as_deref(),
        received.msg.member.as_deref(),
        received.msg.sender.as_deref(),
        received.msg.path.as_deref(),
    ) else {
        return;
    };

    if iface == SNI_IFACE
        && matches!(
            member,
            "NewIcon" | "NewAttentionIcon" | "NewTitle" | "NewStatus" | "NewToolTip" | "NewMenu"
        )
    {
        let targets: Vec<(u64, String, String)> = state
            .tray
            .items
            .values()
            .filter(|entry| {
                entry.object_path == path && (entry.sender == sender || entry.bus_name == sender)
            })
            .map(|entry| {
                (
                    entry.item_id,
                    entry.bus_name.clone(),
                    entry.object_path.clone(),
                )
            })
            .collect();
        for (item_id, bus_name, object_path) in targets {
            dispatch_sni_get_all(conn_id, dispatcher, item_id, bus_name, object_path);
        }
        return;
    }

    if iface == DBUSMENU_IFACE && matches!(member, "LayoutUpdated" | "ItemsPropertiesUpdated") {
        let revision = if member == "LayoutUpdated" {
            match received.msg.body.first().map(unwrap_value) {
                Some(Value::Uint32(r)) => *r,
                _ => 0,
            }
        } else {
            0
        };
        for entry in state.tray.items.values() {
            if entry.menu_path.as_deref() == Some(path)
                && (entry.sender == sender || entry.bus_name == sender)
            {
                let _ = state.tray.tx.try_send(TrayGuestMsg::MenuLayoutUpdated {
                    item_id: entry.item_id,
                    revision,
                });
            }
        }
    }
}

pub(crate) fn handle_tray_host_msg(
    state: &mut PortalState,
    conn_id: DbusConnectionId<PortalState>,
    dispatcher: &mut Dispatcher<PortalState>,
    msg: TrayHostMsg,
) {
    match msg {
        TrayHostMsg::Activate { item_id, x, y } => {
            let Some(entry) = state.tray.items.get(&item_id) else {
                return;
            };
            let call = Message::method_call(
                entry.bus_name.clone(),
                entry.object_path.clone(),
                SNI_IFACE,
                "Activate",
            )
            .arg(x)
            .arg(y);
            dispatcher.dispatch_to(
                conn_id,
                DbusAction::Call {
                    msg: call,
                    fds: Vec::new(),
                    timeout: DBUS_CALL_TIMEOUT,
                    dispatch_to: Redispatcher::to::<PortalAppModel>(PortalAppAction::TrayNoopReply),
                },
            );
        }
        TrayHostMsg::SecondaryActivate { item_id, x, y } => {
            let Some(entry) = state.tray.items.get(&item_id) else {
                return;
            };
            let call = Message::method_call(
                entry.bus_name.clone(),
                entry.object_path.clone(),
                SNI_IFACE,
                "SecondaryActivate",
            )
            .arg(x)
            .arg(y);
            dispatcher.dispatch_to(
                conn_id,
                DbusAction::Call {
                    msg: call,
                    fds: Vec::new(),
                    timeout: DBUS_CALL_TIMEOUT,
                    dispatch_to: Redispatcher::to::<PortalAppModel>(PortalAppAction::TrayNoopReply),
                },
            );
        }
        TrayHostMsg::Scroll {
            item_id,
            delta,
            orientation,
        } => {
            let Some(entry) = state.tray.items.get(&item_id) else {
                return;
            };
            let call = Message::method_call(
                entry.bus_name.clone(),
                entry.object_path.clone(),
                SNI_IFACE,
                "Scroll",
            )
            .arg(delta)
            .arg(orientation);
            dispatcher.dispatch_to(
                conn_id,
                DbusAction::Call {
                    msg: call,
                    fds: Vec::new(),
                    timeout: DBUS_CALL_TIMEOUT,
                    dispatch_to: Redispatcher::to::<PortalAppModel>(PortalAppAction::TrayNoopReply),
                },
            );
        }
        TrayHostMsg::MenuAboutToShow {
            req_id,
            item_id,
            menu_item_id,
        } => {
            let Some((bus_name, menu_path)) = state.tray.items.get(&item_id).and_then(|entry| {
                entry
                    .menu_path
                    .as_ref()
                    .map(|mp| (entry.bus_name.clone(), mp.clone()))
            }) else {
                let _ = state.tray.tx.try_send(TrayGuestMsg::MenuAboutToShowReply {
                    req_id,
                    need_update: false,
                });
                return;
            };
            let call = Message::method_call(bus_name, menu_path, DBUSMENU_IFACE, "AboutToShow")
                .arg(menu_item_id);
            dispatcher.dispatch_to(
                conn_id,
                DbusAction::Call {
                    msg: call,
                    fds: Vec::new(),
                    timeout: DBUS_CALL_TIMEOUT,
                    dispatch_to: Redispatcher::to::<PortalAppModel>(move |result| {
                        PortalAppAction::TrayMenuAboutToShowReply { req_id, result }
                    }),
                },
            );
        }
        TrayHostMsg::MenuGetLayout {
            req_id,
            item_id,
            parent_id,
            recursion_depth,
        } => {
            let Some((bus_name, menu_path)) = state.tray.items.get(&item_id).and_then(|entry| {
                entry
                    .menu_path
                    .as_ref()
                    .map(|mp| (entry.bus_name.clone(), mp.clone()))
            }) else {
                let _ = state.tray.tx.try_send(TrayGuestMsg::MenuLayoutReply {
                    req_id,
                    revision: 0,
                    root: None,
                });
                return;
            };
            let call = Message::method_call(bus_name, menu_path, DBUSMENU_IFACE, "GetLayout")
                .arg(parent_id)
                .arg(recursion_depth)
                .arg(Value::string_array(Vec::new()));
            dispatcher.dispatch_to(
                conn_id,
                DbusAction::Call {
                    msg: call,
                    fds: Vec::new(),
                    timeout: DBUS_CALL_TIMEOUT,
                    dispatch_to: Redispatcher::to::<PortalAppModel>(move |result| {
                        PortalAppAction::TrayMenuLayoutReply { req_id, result }
                    }),
                },
            );
        }
        TrayHostMsg::MenuEvent {
            item_id,
            menu_item_id,
            event_id,
            timestamp,
        } => {
            let Some((bus_name, menu_path)) = state.tray.items.get(&item_id).and_then(|entry| {
                entry
                    .menu_path
                    .as_ref()
                    .map(|mp| (entry.bus_name.clone(), mp.clone()))
            }) else {
                return;
            };
            let call = Message::method_call(bus_name, menu_path, DBUSMENU_IFACE, "Event")
                .arg(menu_item_id)
                .arg(event_id)
                .arg(Value::Variant(Box::new(Value::String(String::new()))))
                .arg(timestamp);
            dispatcher.dispatch_to(
                conn_id,
                DbusAction::Call {
                    msg: call,
                    fds: Vec::new(),
                    timeout: DBUS_CALL_TIMEOUT,
                    dispatch_to: Redispatcher::to::<PortalAppModel>(PortalAppAction::TrayNoopReply),
                },
            );
        }
    }
}

pub(crate) fn spawn_tray_relay(
    portal_sock: PathBuf,
    cmd_tx: CommandSender<PortalCommand>,
) -> mpsc::SyncSender<TrayGuestMsg> {
    let (tx, rx) = mpsc::sync_channel(64);
    std::thread::spawn(move || {
        let Ok(mut stream) = UnixStream::connect(&portal_sock) else {
            return;
        };
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        if write_json_frame(&mut stream, &PortalRequest::TraySubscribe).is_err()
            || stream.flush().is_err()
        {
            return;
        }
        let Ok(mut read_stream) = stream.try_clone() else {
            return;
        };
        let reader = std::thread::spawn(move || {
            while let Ok(Some(msg)) = read_json_frame::<_, TrayHostMsg>(&mut read_stream) {
                if cmd_tx.send(PortalCommand::TrayHostMsg(msg)).is_err() {
                    break;
                }
            }
        });

        while let Ok(msg) = rx.recv() {
            match write_json_frame(&mut stream, &msg) {
                Ok(()) => {
                    if stream.flush().is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                    eprintln!("microbox-portal: dropping oversized tray message: {e}");
                    continue;
                }
                Err(_) => break,
            }
        }

        let _ = stream.shutdown(Shutdown::Both);
        let _ = reader.join();
    });
    tx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixmap_val(entries: Vec<(i32, i32, Vec<u8>)>) -> Value {
        Value::Array {
            elem_sig: "(iiay)".to_string(),
            items: entries
                .into_iter()
                .map(|(w, h, bytes)| {
                    Value::Struct(vec![
                        Value::Int32(w),
                        Value::Int32(h),
                        Value::Array {
                            elem_sig: "y".to_string(),
                            items: bytes.into_iter().map(Value::Byte).collect(),
                        },
                    ])
                })
                .collect(),
        }
    }

    fn menu_node_val(
        id: i32,
        props: Vec<(&str, Value)>,
        children: Vec<Value>,
    ) -> Value {
        Value::Struct(vec![
            Value::Int32(id),
            Value::dict_sv(
                props
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect(),
            ),
            Value::Array {
                elem_sig: "v".to_string(),
                items: children
                    .into_iter()
                    .map(|c| Value::Variant(Box::new(c)))
                    .collect(),
            },
        ])
    }

    #[test]
    fn parse_sni_service_variants() {
        assert_eq!(
            parse_sni_service("/StatusNotifierItem", ":1.42"),
            (":1.42".to_string(), "/StatusNotifierItem".to_string())
        );
        assert_eq!(
            parse_sni_service(":1.42/org/ayatana/NotificationItem/app", ":1.99"),
            (
                ":1.42".to_string(),
                "/org/ayatana/NotificationItem/app".to_string()
            )
        );
        assert_eq!(
            parse_sni_service("org.example.App", ":1.42"),
            (
                "org.example.App".to_string(),
                "/StatusNotifierItem".to_string()
            )
        );
        assert_eq!(
            parse_sni_service("", ":1.42"),
            (":1.42".to_string(), "/StatusNotifierItem".to_string())
        );
    }

    #[test]
    fn parse_sni_snapshot_and_dbusmenu_layout() {
        let small_pm = vec![0xffu8; 16 * 16 * 4];
        let med_pm = vec![0xaau8; 24 * 24 * 4];
        let huge_pm = vec![0x11u8; 256 * 256 * 4];
        let bad_len_pm = vec![0x22u8; 10];

        let mut props = BTreeMap::new();
        props.insert("Id".to_string(), Value::String("spotify\x00".to_string()));
        props.insert("Title".to_string(), Value::String("Spotify\nPlay".to_string()));
        props.insert("Status".to_string(), Value::String("NeedsAttention".to_string()));
        props.insert("IconName".to_string(), Value::String("spotify".to_string()));
        props.insert(
            "IconPixmap".to_string(),
            pixmap_val(vec![
                (16, 16, small_pm),
                (256, 256, huge_pm),
                (8, 8, bad_len_pm),
                (24, 24, med_pm.clone()),
            ]),
        );
        props.insert(
            "ToolTip".to_string(),
            Value::Struct(vec![
                Value::String(String::new()),
                pixmap_val(Vec::new()),
                Value::String("Tip Title".to_string()),
                Value::String("Tip Body\tLine2".to_string()),
            ]),
        );
        props.insert("Menu".to_string(), Value::ObjectPath("/MenuBar".to_string()));

        let (snap, menu_path) = parse_sni_snapshot_from_props(7, &props);
        assert_eq!(snap.item_id, 7);
        assert_eq!(snap.id, "spotify");
        assert_eq!(snap.title, "Spotify Play");
        assert_eq!(snap.status, "NeedsAttention");
        assert_eq!(snap.icon_name, "spotify");
        assert_eq!(snap.icon_pixmap.len(), 2);
        assert_eq!(snap.icon_pixmap[0].width, 24);
        assert_eq!(snap.icon_pixmap[0].argb32, med_pm);
        assert_eq!(snap.icon_pixmap[1].width, 16);
        assert_eq!(snap.tooltip_title, "Tip Title");
        assert_eq!(snap.tooltip_body, "Tip Body Line2");
        assert!(snap.has_menu);
        assert_eq!(menu_path.as_deref(), Some("/MenuBar"));

        props.insert("Menu".to_string(), Value::ObjectPath("/".to_string()));
        let (snap_slash, menu_slash) = parse_sni_snapshot_from_props(8, &props);
        assert!(!snap_slash.has_menu);
        assert_eq!(menu_slash, None);

        props.insert(
            "Menu".to_string(),
            Value::ObjectPath("/NO_DBUSMENU".to_string()),
        );
        let (snap_no_menu, menu_no_menu) = parse_sni_snapshot_from_props(9, &props);
        assert!(!snap_no_menu.has_menu);
        assert_eq!(menu_no_menu, None);

        let shortcut_val = Value::Array {
            elem_sig: "as".to_string(),
            items: vec![Value::string_array(vec![
                "Control".to_string(),
                "q".to_string(),
            ])],
        };
        let icon_bytes = vec![1u8, 2, 3, 4];
        let leaf = menu_node_val(
            12,
            vec![
                ("label", Value::String("_Quit\x00".to_string())),
                ("enabled", Value::Boolean(true)),
                ("visible", Value::Boolean(true)),
                ("toggle-type", Value::String("checkmark".to_string())),
                ("toggle-state", Value::Int32(1)),
                ("icon-name", Value::String("application-exit".to_string())),
                (
                    "icon-data",
                    Value::Array {
                        elem_sig: "y".to_string(),
                        items: icon_bytes.iter().copied().map(Value::Byte).collect(),
                    },
                ),
                ("shortcut", shortcut_val),
            ],
            Vec::new(),
        );
        let sep = menu_node_val(11, vec![("type", Value::String("separator".to_string()))], Vec::new());
        let sub = menu_node_val(
            10,
            vec![
                ("label", Value::String("File\n".to_string())),
                ("children-display", Value::String("submenu".to_string())),
            ],
            vec![sep, leaf],
        );
        let root = menu_node_val(0, Vec::new(), vec![sub]);

        let (rev, parsed_root) =
            parse_dbusmenu_layout_reply(&[Value::Uint32(42), root]).expect("parse layout");
        assert_eq!(rev, 42);
        assert_eq!(parsed_root.id, 0);
        assert_eq!(parsed_root.children.len(), 1);
        let parsed_sub = &parsed_root.children[0];
        assert_eq!(parsed_sub.id, 10);
        assert_eq!(parsed_sub.label, "File ");
        assert_eq!(parsed_sub.children_display.as_deref(), Some("submenu"));
        assert_eq!(parsed_sub.children.len(), 2);
        assert!(parsed_sub.children[0].is_separator);
        let parsed_leaf = &parsed_sub.children[1];
        assert_eq!(parsed_leaf.id, 12);
        assert_eq!(parsed_leaf.label, "_Quit");
        assert!(parsed_leaf.enabled);
        assert!(parsed_leaf.visible);
        assert_eq!(parsed_leaf.toggle_type.as_deref(), Some("checkmark"));
        assert_eq!(parsed_leaf.toggle_state, 1);
        assert_eq!(
            parsed_leaf.icon_name.as_deref(),
            Some("application-exit")
        );
        assert_eq!(parsed_leaf.icon_data.as_deref(), Some(icon_bytes.as_slice()));
        assert_eq!(
            parsed_leaf.shortcut,
            Some(vec![vec!["Control".to_string(), "q".to_string()]])
        );
    }
}
