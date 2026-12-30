use std::collections::BTreeMap;
use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use microbox_core::{
    MAX_TRAY_ITEMS, TrayGuestMsg, TrayHostMsg, TrayItemSnapshot, TrayMenuNode, TrayPixmap,
    read_json_frame, sanitize_tray_item_snapshot, sanitize_tray_menu_node, write_json_frame,
};
use tema_dbus::DbusError;
use tema_dbus::address::BusKind;
use tema_dbus::blocking::ReceivedMessage;
use tema_dbus::bridge::command_bridge;
use tema_dbus::bus::{
    self, NAME_FLAG_DO_NOT_QUEUE, REQUEST_NAME_REPLY_ALREADY_OWNER,
    REQUEST_NAME_REPLY_PRIMARY_OWNER,
};
use tema_dbus::connection::{
    CallResult, DbusAction, DbusCallbacks, DbusConnection, DbusConnectionId,
};
use tema_dbus::server::{
    CallContext, CallOutcome, ERR_FAILED, ERR_INVALID_ARGS, InterfaceHandler, ObjectServer,
    PropertyError, ReplyHandle,
};
use tema_dbus::wire::{Message, Value};
use tema_runner::io_uring::model::IoUringState;
use tema_runner::{
    DefaultShutdown, Dispatcher, Model, ModelAction, ModelFailure, Redispatcher, Runner,
    RunnerState, ShutdownReason,
};

pub const MAX_CONCURRENT_TRAY_BRIDGES: usize = 1;
const MAX_PENDING_MENU_REQS: usize = 32;
const DBUS_CALL_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_POLL_MS: libc::c_int = 100;

const SNW_BUS_NAME: &str = "org.kde.StatusNotifierWatcher";
const SNW_PATH: &str = "/StatusNotifierWatcher";
const SNI_IFACE: &str = "org.kde.StatusNotifierItem";
const DBUSMENU_IFACE: &str = "com.canonical.dbusmenu";

const SNI_INTROSPECTION_XML: &str = "\
    <method name=\"Activate\">\n\
      <arg name=\"x\" type=\"i\" direction=\"in\"/>\n\
      <arg name=\"y\" type=\"i\" direction=\"in\"/>\n\
    </method>\n\
    <method name=\"SecondaryActivate\">\n\
      <arg name=\"x\" type=\"i\" direction=\"in\"/>\n\
      <arg name=\"y\" type=\"i\" direction=\"in\"/>\n\
    </method>\n\
    <method name=\"Scroll\">\n\
      <arg name=\"delta\" type=\"i\" direction=\"in\"/>\n\
      <arg name=\"orientation\" type=\"s\" direction=\"in\"/>\n\
    </method>\n\
    <method name=\"ContextMenu\">\n\
      <arg name=\"x\" type=\"i\" direction=\"in\"/>\n\
      <arg name=\"y\" type=\"i\" direction=\"in\"/>\n\
    </method>\n\
    <signal name=\"NewTitle\"/>\n\
    <signal name=\"NewIcon\"/>\n\
    <signal name=\"NewAttentionIcon\"/>\n\
    <signal name=\"NewToolTip\"/>\n\
    <signal name=\"NewMenu\"/>\n\
    <signal name=\"NewStatus\">\n\
      <arg name=\"status\" type=\"s\"/>\n\
    </signal>\n\
    <property name=\"Category\" type=\"s\" access=\"read\"/>\n\
    <property name=\"Id\" type=\"s\" access=\"read\"/>\n\
    <property name=\"Title\" type=\"s\" access=\"read\"/>\n\
    <property name=\"Status\" type=\"s\" access=\"read\"/>\n\
    <property name=\"IconName\" type=\"s\" access=\"read\"/>\n\
    <property name=\"IconPixmap\" type=\"a(iiay)\" access=\"read\"/>\n\
    <property name=\"AttentionIconName\" type=\"s\" access=\"read\"/>\n\
    <property name=\"AttentionIconPixmap\" type=\"a(iiay)\" access=\"read\"/>\n\
    <property name=\"ToolTip\" type=\"(sa(iiay)ss)\" access=\"read\"/>\n\
    <property name=\"ItemIsMenu\" type=\"b\" access=\"read\"/>\n\
    <property name=\"Menu\" type=\"o\" access=\"read\"/>";

const DBUSMENU_INTROSPECTION_XML: &str = "\
    <method name=\"AboutToShow\">\n\
      <arg name=\"id\" type=\"i\" direction=\"in\"/>\n\
      <arg name=\"needUpdate\" type=\"b\" direction=\"out\"/>\n\
    </method>\n\
    <method name=\"GetLayout\">\n\
      <arg name=\"parentId\" type=\"i\" direction=\"in\"/>\n\
      <arg name=\"recursionDepth\" type=\"i\" direction=\"in\"/>\n\
      <arg name=\"propertyNames\" type=\"as\" direction=\"in\"/>\n\
      <arg name=\"revision\" type=\"u\" direction=\"out\"/>\n\
      <arg name=\"layout\" type=\"(ia{sv}av)\" direction=\"out\"/>\n\
    </method>\n\
    <method name=\"Event\">\n\
      <arg name=\"id\" type=\"i\" direction=\"in\"/>\n\
      <arg name=\"eventId\" type=\"s\" direction=\"in\"/>\n\
      <arg name=\"data\" type=\"v\" direction=\"in\"/>\n\
      <arg name=\"timestamp\" type=\"u\" direction=\"in\"/>\n\
    </method>\n\
    <signal name=\"LayoutUpdated\">\n\
      <arg name=\"revision\" type=\"u\"/>\n\
      <arg name=\"parent\" type=\"i\"/>\n\
    </signal>\n\
    <property name=\"Version\" type=\"u\" access=\"read\"/>\n\
    <property name=\"Status\" type=\"s\" access=\"read\"/>";

fn sanitize_dbus_segment(profile: &str) -> String {
    let mut out: String = profile
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, 'p');
    }
    out
}

pub fn tray_bus_name(profile: &str, pid: u32, item_id: u64) -> String {
    format!(
        "org.microbox.Tray.{}.p{pid}.i{item_id}",
        sanitize_dbus_segment(profile)
    )
}

pub fn tray_item_path(profile: &str, item_id: u64) -> String {
    format!(
        "/org/microbox/Tray/{}/{item_id}",
        sanitize_dbus_segment(profile)
    )
}

pub fn tray_menu_path(profile: &str, item_id: u64) -> String {
    format!("{}/Menu", tray_item_path(profile, item_id))
}

pub fn tray_pixmaps_to_dbus_value(pixmaps: &[TrayPixmap]) -> Value {
    let items = pixmaps
        .iter()
        .map(|pm| {
            Value::Struct(vec![
                Value::Int32(pm.width),
                Value::Int32(pm.height),
                Value::Array {
                    elem_sig: "y".to_string(),
                    items: pm.argb32.iter().copied().map(Value::Byte).collect(),
                },
            ])
        })
        .collect();
    Value::Array {
        elem_sig: "(iiay)".to_string(),
        items,
    }
}

pub fn tray_menu_node_to_dbus_value(node: &TrayMenuNode) -> Value {
    let mut props = vec![
        ("label".to_string(), Value::String(node.label.clone())),
        ("enabled".to_string(), Value::Boolean(node.enabled)),
        ("visible".to_string(), Value::Boolean(node.visible)),
    ];
    if node.is_separator {
        props.push(("type".to_string(), Value::String("separator".to_string())));
    }
    if let Some(ref toggle_type) = node.toggle_type {
        props.push((
            "toggle-type".to_string(),
            Value::String(toggle_type.clone()),
        ));
    }
    if node.toggle_type.is_some() || node.toggle_state != -1 {
        props.push((
            "toggle-state".to_string(),
            Value::Int32(node.toggle_state),
        ));
    }
    if let Some(ref icon_name) = node.icon_name {
        props.push(("icon-name".to_string(), Value::String(icon_name.clone())));
    }
    if let Some(ref icon_data) = node.icon_data {
        props.push((
            "icon-data".to_string(),
            Value::Array {
                elem_sig: "y".to_string(),
                items: icon_data.iter().copied().map(Value::Byte).collect(),
            },
        ));
    }
    if let Some(ref shortcut) = node.shortcut {
        let chords = shortcut
            .iter()
            .map(|keys| Value::string_array(keys.clone()))
            .collect();
        props.push((
            "shortcut".to_string(),
            Value::Array {
                elem_sig: "as".to_string(),
                items: chords,
            },
        ));
    }
    if let Some(ref children_display) = node.children_display {
        props.push((
            "children-display".to_string(),
            Value::String(children_display.clone()),
        ));
    }

    let children = node
        .children
        .iter()
        .map(|child| Value::Variant(Box::new(tray_menu_node_to_dbus_value(child))))
        .collect();

    Value::Struct(vec![
        Value::Int32(node.id),
        Value::dict_sv(props),
        Value::Array {
            elem_sig: "v".to_string(),
            items: children,
        },
    ])
}

fn empty_root_node() -> TrayMenuNode {
    TrayMenuNode {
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
        children_display: None,
        children: Vec::new(),
    }
}

struct TrayItemEntry {
    snap: TrayItemSnapshot,
    bus_name: String,
    item_path: String,
    menu_path: String,
    registered: bool,
}

struct TrayHostState {
    host_tx: mpsc::SyncSender<TrayHostMsg>,
    items: BTreeMap<u64, TrayItemEntry>,
    next_req_id: u64,
    pending_about_to_show: BTreeMap<u64, (u64, ReplyHandle<TrayHostState>)>,
    pending_layouts: BTreeMap<u64, (u64, ReplyHandle<TrayHostState>)>,
}

impl RunnerState for TrayHostState {
    type Shutdown = DefaultShutdown;
}

impl TrayHostState {
    fn alloc_req_id(&mut self) -> u64 {
        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1);
        req_id
    }
}

struct ProxySniHandler {
    item_id: u64,
}

impl ProxySniHandler {
    fn tooltip_value(snap: &TrayItemSnapshot) -> Value {
        Value::Struct(vec![
            Value::String(String::new()),
            tray_pixmaps_to_dbus_value(&[]),
            Value::String(snap.tooltip_title.clone()),
            Value::String(snap.tooltip_body.clone()),
        ])
    }

    fn title_value(snap: &TrayItemSnapshot) -> Value {
        let title = if snap.title.is_empty() {
            snap.id.clone()
        } else {
            snap.title.clone()
        };
        Value::String(title)
    }
}

impl InterfaceHandler<TrayHostState> for ProxySniHandler {
    fn introspection_xml(&self) -> Option<&str> {
        Some(SNI_INTROSPECTION_XML)
    }

    fn call(
        &mut self,
        state: &mut TrayHostState,
        _ctx: &mut CallContext<'_, TrayHostState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "Activate" => {
                let Ok([Value::Int32(x), Value::Int32(y)]) = <[Value; 2]>::try_from(args) else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "Activate expects (int32 x, int32 y)".to_string(),
                    };
                };
                let _ = state.host_tx.try_send(TrayHostMsg::Activate {
                    item_id: self.item_id,
                    x,
                    y,
                });
                CallOutcome::Reply(Vec::new())
            }
            "SecondaryActivate" => {
                let Ok([Value::Int32(x), Value::Int32(y)]) = <[Value; 2]>::try_from(args) else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "SecondaryActivate expects (int32 x, int32 y)".to_string(),
                    };
                };
                let _ = state.host_tx.try_send(TrayHostMsg::SecondaryActivate {
                    item_id: self.item_id,
                    x,
                    y,
                });
                CallOutcome::Reply(Vec::new())
            }
            "Scroll" => {
                let Ok([Value::Int32(delta), Value::String(orientation)]) =
                    <[Value; 2]>::try_from(args)
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "Scroll expects (int32 delta, string orientation)".to_string(),
                    };
                };
                let _ = state.host_tx.try_send(TrayHostMsg::Scroll {
                    item_id: self.item_id,
                    delta,
                    orientation,
                });
                CallOutcome::Reply(Vec::new())
            }
            "ContextMenu" => {
                let Ok([Value::Int32(_), Value::Int32(_)]) = <[Value; 2]>::try_from(args) else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "ContextMenu expects (int32 x, int32 y)".to_string(),
                    };
                };
                CallOutcome::Reply(Vec::new())
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, state: &TrayHostState, name: &str) -> Result<Value, PropertyError> {
        let Some(entry) = state.items.get(&self.item_id) else {
            return Err(PropertyError::UnknownProperty);
        };
        let snap = &entry.snap;
        match name {
            "Category" => Ok(Value::String("ApplicationStatus".to_string())),
            "Id" => Ok(Value::String(snap.id.clone())),
            "Title" => Ok(Self::title_value(snap)),
            "Status" => Ok(Value::String(snap.status.clone())),
            "IconName" => Ok(Value::String(snap.icon_name.clone())),
            "IconPixmap" => Ok(tray_pixmaps_to_dbus_value(&snap.icon_pixmap)),
            "AttentionIconName" => Ok(Value::String(snap.attention_icon_name.clone())),
            "AttentionIconPixmap" => Ok(tray_pixmaps_to_dbus_value(&snap.attention_icon_pixmap)),
            "ToolTip" => Ok(Self::tooltip_value(snap)),
            "ItemIsMenu" => Ok(Value::Boolean(false)),
            "Menu" if snap.has_menu => Ok(Value::ObjectPath(entry.menu_path.clone())),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, state: &TrayHostState) -> BTreeMap<String, Value> {
        let Some(entry) = state.items.get(&self.item_id) else {
            return BTreeMap::new();
        };
        let snap = &entry.snap;
        let mut props = BTreeMap::from([
            (
                "Category".to_string(),
                Value::String("ApplicationStatus".to_string()),
            ),
            ("Id".to_string(), Value::String(snap.id.clone())),
            ("Title".to_string(), Self::title_value(snap)),
            ("Status".to_string(), Value::String(snap.status.clone())),
            (
                "IconName".to_string(),
                Value::String(snap.icon_name.clone()),
            ),
            (
                "IconPixmap".to_string(),
                tray_pixmaps_to_dbus_value(&snap.icon_pixmap),
            ),
            (
                "AttentionIconName".to_string(),
                Value::String(snap.attention_icon_name.clone()),
            ),
            (
                "AttentionIconPixmap".to_string(),
                tray_pixmaps_to_dbus_value(&snap.attention_icon_pixmap),
            ),
            ("ToolTip".to_string(), Self::tooltip_value(snap)),
            ("ItemIsMenu".to_string(), Value::Boolean(false)),
        ]);
        if snap.has_menu {
            props.insert(
                "Menu".to_string(),
                Value::ObjectPath(entry.menu_path.clone()),
            );
        }
        props
    }
}

struct ProxyDbusMenuHandler {
    item_id: u64,
}

impl InterfaceHandler<TrayHostState> for ProxyDbusMenuHandler {
    fn introspection_xml(&self) -> Option<&str> {
        Some(DBUSMENU_INTROSPECTION_XML)
    }

    fn call(
        &mut self,
        state: &mut TrayHostState,
        ctx: &mut CallContext<'_, TrayHostState>,
        member: &str,
        args: Vec<Value>,
        _fds: Vec<OwnedFd>,
    ) -> CallOutcome {
        match member {
            "AboutToShow" => {
                let Ok([Value::Int32(id)]) = <[Value; 1]>::try_from(args) else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "AboutToShow expects (int32 id)".to_string(),
                    };
                };
                if state.pending_about_to_show.len() >= MAX_PENDING_MENU_REQS {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "too many pending AboutToShow requests".to_string(),
                    };
                }
                let req_id = state.alloc_req_id();
                if state
                    .host_tx
                    .try_send(TrayHostMsg::MenuAboutToShow {
                        req_id,
                        item_id: self.item_id,
                        menu_item_id: id,
                    })
                    .is_err()
                {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "tray guest channel unavailable".to_string(),
                    };
                }
                let Some(handle) = ctx.defer_reply() else {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "reply already taken".to_string(),
                    };
                };
                state
                    .pending_about_to_show
                    .insert(req_id, (self.item_id, handle));
                CallOutcome::Deferred
            }
            "GetLayout" => {
                let Ok([Value::Int32(parent_id), Value::Int32(recursion_depth), Value::Array { elem_sig, .. }]) =
                    <[Value; 3]>::try_from(args)
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message:
                            "GetLayout expects (int32 parentId, int32 recursionDepth, as propertyNames)"
                                .to_string(),
                    };
                };
                if elem_sig != "s" {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "GetLayout propertyNames must have signature as".to_string(),
                    };
                }
                if state.pending_layouts.len() >= MAX_PENDING_MENU_REQS {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "too many pending GetLayout requests".to_string(),
                    };
                }
                let req_id = state.alloc_req_id();
                if state
                    .host_tx
                    .try_send(TrayHostMsg::MenuGetLayout {
                        req_id,
                        item_id: self.item_id,
                        parent_id,
                        recursion_depth,
                    })
                    .is_err()
                {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "tray guest channel unavailable".to_string(),
                    };
                }
                let Some(handle) = ctx.defer_reply() else {
                    return CallOutcome::Error {
                        name: ERR_FAILED.to_string(),
                        message: "reply already taken".to_string(),
                    };
                };
                state.pending_layouts.insert(req_id, (self.item_id, handle));
                CallOutcome::Deferred
            }
            "Event" => {
                let Ok([Value::Int32(id), Value::String(event_id), Value::Variant(_), Value::Uint32(timestamp)]) =
                    <[Value; 4]>::try_from(args)
                else {
                    return CallOutcome::Error {
                        name: ERR_INVALID_ARGS.to_string(),
                        message: "Event expects (int32 id, string eventId, variant data, uint32 timestamp)".to_string(),
                    };
                };
                let _ = state.host_tx.try_send(TrayHostMsg::MenuEvent {
                    item_id: self.item_id,
                    menu_item_id: id,
                    event_id,
                    timestamp,
                });
                CallOutcome::Reply(Vec::new())
            }
            _ => CallOutcome::UnknownMethod,
        }
    }

    fn get_property(&self, _state: &TrayHostState, name: &str) -> Result<Value, PropertyError> {
        match name {
            "Version" => Ok(Value::Uint32(3)),
            "Status" => Ok(Value::String("normal".to_string())),
            _ => Err(PropertyError::UnknownProperty),
        }
    }

    fn get_all_properties(&self, _state: &TrayHostState) -> BTreeMap<String, Value> {
        BTreeMap::from([
            ("Version".to_string(), Value::Uint32(3)),
            ("Status".to_string(), Value::String("normal".to_string())),
        ])
    }
}

enum TrayBridgeCommand {
    GuestMsg(Box<TrayGuestMsg>),
    Shutdown,
}

enum TrayBridgeAction {
    MethodCall(ReceivedMessage),
    NameAcquired {
        item_id: u64,
        bus_name: String,
        result: CallResult,
    },
    Disconnected(DbusError),
    Command(TrayBridgeCommand),
}

impl ModelAction for TrayBridgeAction {}

struct TrayBridgeModel {
    conn_id: DbusConnectionId<TrayHostState>,
    server: ObjectServer<TrayHostState>,
    profile: String,
    pid: u32,
}

fn fail_pending_for_item(
    pending: &mut BTreeMap<u64, (u64, ReplyHandle<TrayHostState>)>,
    item_id: u64,
    dispatcher: &mut Dispatcher<TrayHostState>,
    reason: &str,
) {
    let matching_reqs: Vec<u64> = pending
        .iter()
        .filter_map(|(&req_id, (id, _))| (*id == item_id).then_some(req_id))
        .collect();
    for req_id in matching_reqs {
        if let Some((_, handle)) = pending.remove(&req_id) {
            handle.error(dispatcher, ERR_FAILED, reason);
        }
    }
}

impl TrayBridgeModel {
    fn handle_guest_msg(
        &mut self,
        state: &mut TrayHostState,
        msg: TrayGuestMsg,
        dispatcher: &mut Dispatcher<TrayHostState>,
    ) {
        match msg {
            TrayGuestMsg::UpsertItem(raw_snap) => {
                let snap = sanitize_tray_item_snapshot(&raw_snap);
                let item_id = snap.item_id;
                if let Some(entry) = state.items.get_mut(&item_id) {
                    let old_snap = std::mem::replace(&mut entry.snap, snap);
                    let new_snap = &entry.snap;
                    let item_path = entry.item_path.clone();
                    let menu_path = entry.menu_path.clone();
                    let registered = entry.registered;

                    if !old_snap.has_menu && new_snap.has_menu {
                        self.server
                            .at(&menu_path, DBUSMENU_IFACE, ProxyDbusMenuHandler { item_id });
                    } else if old_snap.has_menu && !new_snap.has_menu {
                        self.server.remove(&menu_path, DBUSMENU_IFACE);
                        fail_pending_for_item(
                            &mut state.pending_about_to_show,
                            item_id,
                            dispatcher,
                            "tray menu removed",
                        );
                        fail_pending_for_item(
                            &mut state.pending_layouts,
                            item_id,
                            dispatcher,
                            "tray menu removed",
                        );
                    }

                    if registered {
                        let emitter = self.server.signal_emitter();
                        if old_snap.icon_name != new_snap.icon_name
                            || old_snap.icon_pixmap != new_snap.icon_pixmap
                        {
                            emitter.emit(dispatcher, &item_path, SNI_IFACE, "NewIcon", Vec::new());
                        }
                        if old_snap.attention_icon_name != new_snap.attention_icon_name
                            || old_snap.attention_icon_pixmap != new_snap.attention_icon_pixmap
                        {
                            emitter.emit(
                                dispatcher,
                                &item_path,
                                SNI_IFACE,
                                "NewAttentionIcon",
                                Vec::new(),
                            );
                        }
                        if old_snap.title != new_snap.title {
                            emitter.emit(dispatcher, &item_path, SNI_IFACE, "NewTitle", Vec::new());
                        }
                        if old_snap.status != new_snap.status {
                            emitter.emit(
                                dispatcher,
                                &item_path,
                                SNI_IFACE,
                                "NewStatus",
                                vec![Value::String(new_snap.status.clone())],
                            );
                        }
                        if old_snap.tooltip_title != new_snap.tooltip_title
                            || old_snap.tooltip_body != new_snap.tooltip_body
                        {
                            emitter.emit(
                                dispatcher,
                                &item_path,
                                SNI_IFACE,
                                "NewToolTip",
                                Vec::new(),
                            );
                        }
                        if old_snap.has_menu != new_snap.has_menu {
                            emitter.emit(dispatcher, &item_path, SNI_IFACE, "NewMenu", Vec::new());
                        }
                    }
                    return;
                }

                if state.items.len() >= MAX_TRAY_ITEMS {
                    return;
                }

                let bus_name = tray_bus_name(&self.profile, self.pid, item_id);
                let item_path = tray_item_path(&self.profile, item_id);
                let menu_path = tray_menu_path(&self.profile, item_id);
                let has_menu = snap.has_menu;

                state.items.insert(
                    item_id,
                    TrayItemEntry {
                        snap,
                        bus_name: bus_name.clone(),
                        item_path: item_path.clone(),
                        menu_path: menu_path.clone(),
                        registered: false,
                    },
                );

                self.server
                    .at(item_path, SNI_IFACE, ProxySniHandler { item_id });
                if has_menu {
                    self.server
                        .at(menu_path, DBUSMENU_IFACE, ProxyDbusMenuHandler { item_id });
                }

                let req_bus_name = bus_name.clone();
                dispatcher.dispatch_to(
                    self.conn_id,
                    DbusAction::Call {
                        msg: bus::request_name(&bus_name, NAME_FLAG_DO_NOT_QUEUE),
                        fds: Vec::new(),
                        timeout: DBUS_CALL_TIMEOUT,
                        dispatch_to: Redispatcher::to::<TrayBridgeModel>(move |result| {
                            TrayBridgeAction::NameAcquired {
                                item_id,
                                bus_name: req_bus_name.clone(),
                                result,
                            }
                        }),
                    },
                );
            }
            TrayGuestMsg::RemoveItem { item_id } => {
                let Some(entry) = state.items.remove(&item_id) else {
                    return;
                };
                self.server.remove(&entry.item_path, SNI_IFACE);
                self.server.remove(&entry.menu_path, DBUSMENU_IFACE);
                fail_pending_for_item(
                    &mut state.pending_about_to_show,
                    item_id,
                    dispatcher,
                    "tray item removed",
                );
                fail_pending_for_item(
                    &mut state.pending_layouts,
                    item_id,
                    dispatcher,
                    "tray item removed",
                );
                if entry.registered {
                    dispatcher.dispatch_to(
                        self.conn_id,
                        DbusAction::Call {
                            msg: bus::release_name(&entry.bus_name),
                            fds: Vec::new(),
                            timeout: DBUS_CALL_TIMEOUT,
                            dispatch_to: Redispatcher::None,
                        },
                    );
                }
            }
            TrayGuestMsg::MenuLayoutUpdated { item_id, revision } => {
                if let Some(entry) = state.items.get(&item_id)
                    && entry.snap.has_menu
                {
                    self.server.signal_emitter().emit(
                        dispatcher,
                        entry.menu_path.clone(),
                        DBUSMENU_IFACE,
                        "LayoutUpdated",
                        vec![Value::Uint32(revision), Value::Int32(0)],
                    );
                }
            }
            TrayGuestMsg::MenuLayoutReply {
                req_id,
                revision,
                root,
            } => {
                if let Some((_, handle)) = state.pending_layouts.remove(&req_id) {
                    let node = root
                        .map(|n| sanitize_tray_menu_node(&n))
                        .unwrap_or_else(empty_root_node);
                    handle.reply(
                        dispatcher,
                        vec![Value::Uint32(revision), tray_menu_node_to_dbus_value(&node)],
                    );
                }
            }
            TrayGuestMsg::MenuAboutToShowReply {
                req_id,
                need_update,
            } => {
                if let Some((_, handle)) = state.pending_about_to_show.remove(&req_id) {
                    handle.reply(dispatcher, vec![Value::Boolean(need_update)]);
                }
            }
        }
    }

    fn handle_name_acquired(
        &mut self,
        state: &mut TrayHostState,
        item_id: u64,
        bus_name: String,
        result: CallResult,
        dispatcher: &mut Dispatcher<TrayHostState>,
    ) {
        let Ok(msg) = result else {
            return;
        };
        let Ok(code) = bus::decode_u32_reply(&msg.msg) else {
            return;
        };
        if code != REQUEST_NAME_REPLY_PRIMARY_OWNER && code != REQUEST_NAME_REPLY_ALREADY_OWNER {
            return;
        }

        let Some(entry) = state.items.get_mut(&item_id) else {
            dispatcher.dispatch_to(
                self.conn_id,
                DbusAction::Call {
                    msg: bus::release_name(&bus_name),
                    fds: Vec::new(),
                    timeout: DBUS_CALL_TIMEOUT,
                    dispatch_to: Redispatcher::None,
                },
            );
            return;
        };

        entry.registered = true;
        let service = format!("{bus_name}{}", entry.item_path);
        let reg_msg = Message::method_call(
            SNW_BUS_NAME,
            SNW_PATH,
            SNW_BUS_NAME,
            "RegisterStatusNotifierItem",
        )
        .arg(service);
        dispatcher.dispatch_to(
            self.conn_id,
            DbusAction::Call {
                msg: reg_msg,
                fds: Vec::new(),
                timeout: DBUS_CALL_TIMEOUT,
                dispatch_to: Redispatcher::None,
            },
        );
    }
}

impl Model for TrayBridgeModel {
    type State = TrayHostState;
    type Action = TrayBridgeAction;

    fn process(
        &mut self,
        state: &mut TrayHostState,
        action: TrayBridgeAction,
        dispatcher: &mut Dispatcher<TrayHostState>,
    ) -> Result<(), ModelFailure> {
        match action {
            TrayBridgeAction::MethodCall(received) => {
                self.server
                    .dispatch_method_call(state, received, dispatcher);
            }
            TrayBridgeAction::NameAcquired {
                item_id,
                bus_name,
                result,
            } => {
                self.handle_name_acquired(state, item_id, bus_name, result, dispatcher);
            }
            TrayBridgeAction::Disconnected(err) => {
                eprintln!("microbox: tray host D-Bus disconnected: {err}");
                dispatcher.request_shutdown(ShutdownReason::Quit);
            }
            TrayBridgeAction::Command(TrayBridgeCommand::GuestMsg(msg)) => {
                self.handle_guest_msg(state, *msg, dispatcher);
            }
            TrayBridgeAction::Command(TrayBridgeCommand::Shutdown) => {
                dispatcher.request_shutdown(ShutdownReason::Quit);
            }
        }
        Ok(())
    }
}

/// Runs the host-side SNI + DBusMenu proxy for a single `PortalRequest::TraySubscribe` connection
/// until the guest disconnects or `stop` is set.
pub fn handle_tray_subscribe(stream: UnixStream, profile: &str, stop: &Arc<AtomicBool>) {
    if stop.load(Ordering::Acquire) {
        return;
    }

    let conn_id = DbusConnectionId::new(1);
    let callbacks = DbusCallbacks {
        on_signal: Redispatcher::None,
        on_method_call: Redispatcher::to::<TrayBridgeModel>(TrayBridgeAction::MethodCall),
        on_disconnect: Redispatcher::to::<TrayBridgeModel>(TrayBridgeAction::Disconnected),
    };
    let Ok(dbus_conn) =
        DbusConnection::connect(conn_id, BusKind::Session, DBUS_CALL_TIMEOUT, callbacks)
    else {
        return;
    };

    let Ok(ring) = IoUringState::<TrayHostState>::try_new() else {
        return;
    };
    let Ok((cmd_tx, bridge)) = command_bridge::<TrayHostState, TrayBridgeCommand>(
        Redispatcher::to::<TrayBridgeModel>(TrayBridgeAction::Command),
    ) else {
        return;
    };

    let Ok(mut write_stream) = stream.try_clone() else {
        return;
    };
    let _ = write_stream.set_write_timeout(Some(STREAM_WRITE_TIMEOUT));

    let Ok(mut read_stream) = stream.try_clone() else {
        return;
    };
    let _ = read_stream.set_read_timeout(Some(STREAM_READ_TIMEOUT));

    let (host_tx, host_rx) = mpsc::sync_channel::<TrayHostMsg>(64);

    let writer_cmd_tx = cmd_tx.clone();
    let Ok(writer_handle) = thread::Builder::new()
        .name("microbox-tray-writer".to_string())
        .spawn(move || {
            while let Ok(msg) = host_rx.recv() {
                if write_json_frame(&mut write_stream, &msg).is_err() {
                    let _ = writer_cmd_tx.send(TrayBridgeCommand::Shutdown);
                    break;
                }
            }
        })
    else {
        return;
    };

    let reader_stop = Arc::clone(stop);
    let reader_cmd_tx = cmd_tx;
    let Ok(reader_handle) = thread::Builder::new()
        .name("microbox-tray-reader".to_string())
        .spawn(move || {
            loop {
                if reader_stop.load(Ordering::Acquire) {
                    let _ = reader_cmd_tx.send(TrayBridgeCommand::Shutdown);
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd: read_stream.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, STREAM_POLL_MS) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    let _ = reader_cmd_tx.send(TrayBridgeCommand::Shutdown);
                    break;
                }
                if rc == 0 {
                    continue;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                    let _ = reader_cmd_tx.send(TrayBridgeCommand::Shutdown);
                    break;
                }
                match read_json_frame::<_, TrayGuestMsg>(&mut read_stream) {
                    Ok(Some(msg)) => {
                        if reader_cmd_tx
                            .send(TrayBridgeCommand::GuestMsg(Box::new(msg)))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => {
                        let _ = reader_cmd_tx.send(TrayBridgeCommand::Shutdown);
                        break;
                    }
                }
            }
        })
    else {
        let _ = stream.shutdown(Shutdown::Both);
        drop(host_tx);
        let _ = writer_handle.join();
        return;
    };

    let state = TrayHostState {
        host_tx,
        items: BTreeMap::new(),
        next_req_id: 1,
        pending_about_to_show: BTreeMap::new(),
        pending_layouts: BTreeMap::new(),
    };

    let server = ObjectServer::new(conn_id);
    let model = TrayBridgeModel {
        conn_id,
        server,
        profile: profile.to_string(),
        pid: std::process::id(),
    };

    let mut runner = Runner::with_state(state);
    runner.add_model(Box::new(ring));
    runner.add_model(Box::new(model));
    runner.add_instance(conn_id, dbus_conn);

    let mut dispatcher = Dispatcher::default();
    dispatcher.start_model2(bridge);
    dispatcher.dispatch_to(conn_id, DbusAction::Start);

    let _ = runner.run(dispatcher);

    let _ = stream.shutdown(Shutdown::Both);
    drop(runner);
    let _ = reader_handle.join();
    let _ = writer_handle.join();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_valid_well_known_bus_name(name: &str) -> bool {
        if name.len() > 255 || !name.contains('.') || name.starts_with(':') {
            return false;
        }
        name.split('.').all(|seg| {
            !seg.is_empty()
                && !seg.as_bytes()[0].is_ascii_digit()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
    }

    #[test]
    fn tray_dbus_names_and_paths_are_valid() {
        for profile in [
            "default",
            "my-profile",
            "123-app",
            "with spaces and $ymbols",
            "",
            "---",
            "very-long-profile-name-that-exceeds-thirty-two-characters-easily",
        ] {
            let bus_name = tray_bus_name(profile, 4242, 7);
            let item_path = tray_item_path(profile, 7);
            let menu_path = tray_menu_path(profile, 7);

            assert!(
                is_valid_well_known_bus_name(&bus_name),
                "invalid bus name `{bus_name}` for profile `{profile}`"
            );
            assert!(
                menu_path.starts_with(&item_path),
                "menu path `{menu_path}` should be under `{item_path}`"
            );

            // Verify Message::encode validates the D-Bus object paths and header fields.
            let msg_item = Message::method_call(&bus_name, &item_path, SNI_IFACE, "Activate")
                .arg(10i32)
                .arg(20i32);
            let encoded_item = msg_item.encode().expect("encode item message");
            let (decoded_item, _) = Message::decode(&encoded_item).expect("decode item message");
            assert_eq!(decoded_item.destination.as_deref(), Some(bus_name.as_str()));
            assert_eq!(decoded_item.path.as_deref(), Some(item_path.as_str()));

            let msg_menu =
                Message::method_call(&bus_name, &menu_path, DBUSMENU_IFACE, "AboutToShow")
                    .arg(0i32);
            let encoded_menu = msg_menu.encode().expect("encode menu message");
            let (decoded_menu, _) = Message::decode(&encoded_menu).expect("decode menu message");
            assert_eq!(decoded_menu.path.as_deref(), Some(menu_path.as_str()));
        }
    }

    #[test]
    fn tray_dbus_values_encode_and_decode_wire_roundtrip() {
        let pixmaps = vec![TrayPixmap {
            width: 2,
            height: 2,
            argb32: vec![
                0xff, 0x11, 0x22, 0x33, //
                0xff, 0x44, 0x55, 0x66, //
                0xff, 0x77, 0x88, 0x99, //
                0xff, 0xaa, 0xbb, 0xcc,
            ],
        }];
        let pixmap_val = tray_pixmaps_to_dbus_value(&pixmaps);

        let root_node = TrayMenuNode {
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
            children: vec![
                TrayMenuNode {
                    id: 1,
                    label: "_Open".to_string(),
                    enabled: true,
                    visible: true,
                    is_separator: false,
                    toggle_type: Some("checkmark".to_string()),
                    toggle_state: 1,
                    icon_name: Some("document-open".to_string()),
                    icon_data: Some(vec![0x89, 0x50, 0x4e, 0x47]),
                    shortcut: Some(vec![vec!["Control".to_string(), "o".to_string()]]),
                    children_display: None,
                    children: Vec::new(),
                },
                TrayMenuNode {
                    id: 2,
                    label: String::new(),
                    enabled: true,
                    visible: true,
                    is_separator: true,
                    toggle_type: None,
                    toggle_state: -1,
                    icon_name: None,
                    icon_data: None,
                    shortcut: None,
                    children_display: None,
                    children: Vec::new(),
                },
                TrayMenuNode {
                    id: 3,
                    label: "More".to_string(),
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
                        id: 4,
                        label: "Sub-item".to_string(),
                        enabled: false,
                        visible: true,
                        is_separator: false,
                        toggle_type: None,
                        toggle_state: -1,
                        icon_name: None,
                        icon_data: None,
                        shortcut: None,
                        children_display: None,
                        children: Vec::new(),
                    }],
                },
            ],
        };
        let menu_val = tray_menu_node_to_dbus_value(&root_node);

        let mut msg = Message::method_return(42, Some(":1.99".to_string()));
        msg.body = vec![pixmap_val.clone(), Value::Uint32(7), menu_val.clone()];

        let encoded = msg.encode().expect("encode wire message");
        let (decoded, consumed) = Message::decode(&encoded).expect("decode wire message");
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded.body, vec![pixmap_val, Value::Uint32(7), menu_val]);

        // Also check empty pixmap array roundtrip.
        let empty_pixmaps = tray_pixmaps_to_dbus_value(&[]);
        let mut empty_msg = Message::method_return(43, Some(":1.99".to_string()));
        empty_msg.body = vec![empty_pixmaps.clone()];
        let empty_encoded = empty_msg.encode().expect("encode empty pixmaps");
        let (empty_decoded, _) = Message::decode(&empty_encoded).expect("decode empty pixmaps");
        assert_eq!(empty_decoded.body, vec![empty_pixmaps]);
    }
}
