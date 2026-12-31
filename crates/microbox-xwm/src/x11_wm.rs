use std::collections::{HashMap, VecDeque};
use std::os::fd::OwnedFd;

use x11rb::connection::Connection;
use x11rb::errors::ReplyError;
use x11rb::protocol::composite;
use x11rb::protocol::xfixes;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ChangeWindowAttributesAux, ClientMessageEvent, ConfigWindow,
    ConfigureWindowAux, ConnectionExt as _, CreateWindowAux, EventMask, GetGeometryReply,
    GetPropertyReply, InputFocus, PropMode, Property, SelectionNotifyEvent, StackMode, Window,
    WindowClass, SELECTION_NOTIFY_EVENT,
};
use x11rb::wrapper::ConnectionExt as _;

use crate::wl_proxy::{
    SelectionKind, ToplevelParams, WL_DATA_DEVICE_MANAGER_DND_ACTION_ASK,
    WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY, WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE, WlProxyState,
};

pub const MAX_CLIPBOARD_BYTES: usize = 8 * 1024 * 1024;

/// X11 atoms interned at startup by [`X11Wm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X11Atoms {
    pub wl_surface_serial: Atom,
    pub wl_surface_id: Atom,
    pub wm_protocols: Atom,
    pub wm_delete_window: Atom,
    pub wm_take_focus: Atom,
    pub net_wm_name: Atom,
    pub utf8_string: Atom,
    pub wm_name: Atom,
    pub wm_class: Atom,
    pub wm_transient_for: Atom,
    pub wm_state: Atom,
    pub wm_hints: Atom,
    pub wm_normal_hints: Atom,
    pub motif_wm_hints: Atom,
    pub net_wm_window_type: Atom,
    pub net_wm_window_type_menu: Atom,
    pub net_wm_window_type_popup_menu: Atom,
    pub net_wm_window_type_dropdown_menu: Atom,
    pub net_wm_window_type_tooltip: Atom,
    pub net_wm_window_type_combo: Atom,
    pub net_wm_window_type_dnd: Atom,
    pub net_wm_window_type_splash: Atom,
    pub net_supported: Atom,
    pub net_supporting_wm_check: Atom,
    pub net_active_window: Atom,
    pub net_wm_moveresize: Atom,
    pub net_wm_state: Atom,
    pub net_wm_state_fullscreen: Atom,
    pub clipboard: Atom,
    pub targets: Atom,
    pub string: Atom,
    pub text: Atom,
    pub microbox_clip_prop: Atom,
    pub primary: Atom,
    pub microbox_primary_prop: Atom,
    pub incr: Atom,
    pub multiple: Atom,
    pub save_targets: Atom,
    pub timestamp: Atom,
    pub xsettings_settings: Atom,
    pub resource_manager: Atom,
    pub manager: Atom,
    pub xdnd_aware: Atom,
    pub xdnd_enter: Atom,
    pub xdnd_position: Atom,
    pub xdnd_status: Atom,
    pub xdnd_leave: Atom,
    pub xdnd_drop: Atom,
    pub xdnd_finished: Atom,
    pub xdnd_selection: Atom,
    pub xdnd_type_list: Atom,
    pub xdnd_action_copy: Atom,
    pub xdnd_action_move: Atom,
    pub xdnd_action_ask: Atom,
    pub xdnd_action_private: Atom,
}

impl X11Atoms {
    fn intern<C: Connection>(conn: &C) -> Result<Self, String> {
        let map_send = |e| format!("X11 intern_atom send failed: {e}");
        let map_reply = |name: &str, e| format!("X11 intern_atom({name}) reply failed: {e}");

        let wl_surface_serial = conn.intern_atom(false, b"WL_SURFACE_SERIAL").map_err(map_send)?;
        let wl_surface_id = conn.intern_atom(false, b"WL_SURFACE_ID").map_err(map_send)?;
        let wm_protocols = conn.intern_atom(false, b"WM_PROTOCOLS").map_err(map_send)?;
        let wm_delete_window = conn.intern_atom(false, b"WM_DELETE_WINDOW").map_err(map_send)?;
        let wm_take_focus = conn.intern_atom(false, b"WM_TAKE_FOCUS").map_err(map_send)?;
        let net_wm_name = conn.intern_atom(false, b"_NET_WM_NAME").map_err(map_send)?;
        let utf8_string = conn.intern_atom(false, b"UTF8_STRING").map_err(map_send)?;
        let wm_name = conn.intern_atom(false, b"WM_NAME").map_err(map_send)?;
        let wm_class = conn.intern_atom(false, b"WM_CLASS").map_err(map_send)?;
        let wm_transient_for = conn.intern_atom(false, b"WM_TRANSIENT_FOR").map_err(map_send)?;
        let wm_state = conn.intern_atom(false, b"WM_STATE").map_err(map_send)?;
        let wm_hints = conn.intern_atom(false, b"WM_HINTS").map_err(map_send)?;
        let wm_normal_hints = conn.intern_atom(false, b"WM_NORMAL_HINTS").map_err(map_send)?;
        let motif_wm_hints = conn.intern_atom(false, b"_MOTIF_WM_HINTS").map_err(map_send)?;
        let net_wm_window_type = conn
            .intern_atom(false, b"_NET_WM_WINDOW_TYPE")
            .map_err(map_send)?;
        let net_wm_window_type_menu = conn
            .intern_atom(false, b"_NET_WM_WINDOW_TYPE_MENU")
            .map_err(map_send)?;
        let net_wm_window_type_popup_menu = conn
            .intern_atom(false, b"_NET_WM_WINDOW_TYPE_POPUP_MENU")
            .map_err(map_send)?;
        let net_wm_window_type_dropdown_menu = conn
            .intern_atom(false, b"_NET_WM_WINDOW_TYPE_DROPDOWN_MENU")
            .map_err(map_send)?;
        let net_wm_window_type_tooltip = conn
            .intern_atom(false, b"_NET_WM_WINDOW_TYPE_TOOLTIP")
            .map_err(map_send)?;
        let net_wm_window_type_combo = conn
            .intern_atom(false, b"_NET_WM_WINDOW_TYPE_COMBO")
            .map_err(map_send)?;
        let net_wm_window_type_dnd = conn
            .intern_atom(false, b"_NET_WM_WINDOW_TYPE_DND")
            .map_err(map_send)?;
        let net_wm_window_type_splash = conn
            .intern_atom(false, b"_NET_WM_WINDOW_TYPE_SPLASH")
            .map_err(map_send)?;
        let net_supported = conn.intern_atom(false, b"_NET_SUPPORTED").map_err(map_send)?;
        let net_supporting_wm_check = conn
            .intern_atom(false, b"_NET_SUPPORTING_WM_CHECK")
            .map_err(map_send)?;
        let net_active_window = conn.intern_atom(false, b"_NET_ACTIVE_WINDOW").map_err(map_send)?;
        let net_wm_moveresize = conn.intern_atom(false, b"_NET_WM_MOVERESIZE").map_err(map_send)?;
        let net_wm_state = conn.intern_atom(false, b"_NET_WM_STATE").map_err(map_send)?;
        let net_wm_state_fullscreen = conn
            .intern_atom(false, b"_NET_WM_STATE_FULLSCREEN")
            .map_err(map_send)?;
        let clipboard = conn.intern_atom(false, b"CLIPBOARD").map_err(map_send)?;
        let targets = conn.intern_atom(false, b"TARGETS").map_err(map_send)?;
        let string = conn.intern_atom(false, b"STRING").map_err(map_send)?;
        let text = conn.intern_atom(false, b"TEXT").map_err(map_send)?;
        let microbox_clip_prop = conn.intern_atom(false, b"_MICROBOX_CLIPBOARD").map_err(map_send)?;
        let primary = conn.intern_atom(false, b"PRIMARY").map_err(map_send)?;
        let microbox_primary_prop = conn.intern_atom(false, b"_MICROBOX_PRIMARY").map_err(map_send)?;
        let incr = conn.intern_atom(false, b"INCR").map_err(map_send)?;
        let multiple = conn.intern_atom(false, b"MULTIPLE").map_err(map_send)?;
        let save_targets = conn.intern_atom(false, b"SAVE_TARGETS").map_err(map_send)?;
        let timestamp = conn.intern_atom(false, b"TIMESTAMP").map_err(map_send)?;
        let xsettings_settings = conn
            .intern_atom(false, b"_XSETTINGS_SETTINGS")
            .map_err(map_send)?;
        let resource_manager = conn
            .intern_atom(false, b"RESOURCE_MANAGER")
            .map_err(map_send)?;
        let manager = conn.intern_atom(false, b"MANAGER").map_err(map_send)?;
        let xdnd_aware = conn.intern_atom(false, b"XdndAware").map_err(map_send)?;
        let xdnd_enter = conn.intern_atom(false, b"XdndEnter").map_err(map_send)?;
        let xdnd_position = conn.intern_atom(false, b"XdndPosition").map_err(map_send)?;
        let xdnd_status = conn.intern_atom(false, b"XdndStatus").map_err(map_send)?;
        let xdnd_leave = conn.intern_atom(false, b"XdndLeave").map_err(map_send)?;
        let xdnd_drop = conn.intern_atom(false, b"XdndDrop").map_err(map_send)?;
        let xdnd_finished = conn.intern_atom(false, b"XdndFinished").map_err(map_send)?;
        let xdnd_selection = conn.intern_atom(false, b"XdndSelection").map_err(map_send)?;
        let xdnd_type_list = conn.intern_atom(false, b"XdndTypeList").map_err(map_send)?;
        let xdnd_action_copy = conn.intern_atom(false, b"XdndActionCopy").map_err(map_send)?;
        let xdnd_action_move = conn.intern_atom(false, b"XdndActionMove").map_err(map_send)?;
        let xdnd_action_ask = conn.intern_atom(false, b"XdndActionAsk").map_err(map_send)?;
        let xdnd_action_private = conn
            .intern_atom(false, b"XdndActionPrivate")
            .map_err(map_send)?;

        Ok(Self {
            wl_surface_serial: wl_surface_serial
                .reply()
                .map_err(|e| map_reply("WL_SURFACE_SERIAL", e))?
                .atom,
            wl_surface_id: wl_surface_id
                .reply()
                .map_err(|e| map_reply("WL_SURFACE_ID", e))?
                .atom,
            wm_protocols: wm_protocols
                .reply()
                .map_err(|e| map_reply("WM_PROTOCOLS", e))?
                .atom,
            wm_delete_window: wm_delete_window
                .reply()
                .map_err(|e| map_reply("WM_DELETE_WINDOW", e))?
                .atom,
            wm_take_focus: wm_take_focus
                .reply()
                .map_err(|e| map_reply("WM_TAKE_FOCUS", e))?
                .atom,
            net_wm_name: net_wm_name
                .reply()
                .map_err(|e| map_reply("_NET_WM_NAME", e))?
                .atom,
            utf8_string: utf8_string
                .reply()
                .map_err(|e| map_reply("UTF8_STRING", e))?
                .atom,
            wm_name: wm_name.reply().map_err(|e| map_reply("WM_NAME", e))?.atom,
            wm_class: wm_class
                .reply()
                .map_err(|e| map_reply("WM_CLASS", e))?
                .atom,
            wm_transient_for: wm_transient_for
                .reply()
                .map_err(|e| map_reply("WM_TRANSIENT_FOR", e))?
                .atom,
            wm_state: wm_state
                .reply()
                .map_err(|e| map_reply("WM_STATE", e))?
                .atom,
            wm_hints: wm_hints
                .reply()
                .map_err(|e| map_reply("WM_HINTS", e))?
                .atom,
            wm_normal_hints: wm_normal_hints
                .reply()
                .map_err(|e| map_reply("WM_NORMAL_HINTS", e))?
                .atom,
            motif_wm_hints: motif_wm_hints
                .reply()
                .map_err(|e| map_reply("_MOTIF_WM_HINTS", e))?
                .atom,
            net_wm_window_type: net_wm_window_type
                .reply()
                .map_err(|e| map_reply("_NET_WM_WINDOW_TYPE", e))?
                .atom,
            net_wm_window_type_menu: net_wm_window_type_menu
                .reply()
                .map_err(|e| map_reply("_NET_WM_WINDOW_TYPE_MENU", e))?
                .atom,
            net_wm_window_type_popup_menu: net_wm_window_type_popup_menu
                .reply()
                .map_err(|e| map_reply("_NET_WM_WINDOW_TYPE_POPUP_MENU", e))?
                .atom,
            net_wm_window_type_dropdown_menu: net_wm_window_type_dropdown_menu
                .reply()
                .map_err(|e| map_reply("_NET_WM_WINDOW_TYPE_DROPDOWN_MENU", e))?
                .atom,
            net_wm_window_type_tooltip: net_wm_window_type_tooltip
                .reply()
                .map_err(|e| map_reply("_NET_WM_WINDOW_TYPE_TOOLTIP", e))?
                .atom,
            net_wm_window_type_combo: net_wm_window_type_combo
                .reply()
                .map_err(|e| map_reply("_NET_WM_WINDOW_TYPE_COMBO", e))?
                .atom,
            net_wm_window_type_dnd: net_wm_window_type_dnd
                .reply()
                .map_err(|e| map_reply("_NET_WM_WINDOW_TYPE_DND", e))?
                .atom,
            net_wm_window_type_splash: net_wm_window_type_splash
                .reply()
                .map_err(|e| map_reply("_NET_WM_WINDOW_TYPE_SPLASH", e))?
                .atom,
            net_supported: net_supported
                .reply()
                .map_err(|e| map_reply("_NET_SUPPORTED", e))?
                .atom,
            net_supporting_wm_check: net_supporting_wm_check
                .reply()
                .map_err(|e| map_reply("_NET_SUPPORTING_WM_CHECK", e))?
                .atom,
            net_active_window: net_active_window
                .reply()
                .map_err(|e| map_reply("_NET_ACTIVE_WINDOW", e))?
                .atom,
            net_wm_moveresize: net_wm_moveresize
                .reply()
                .map_err(|e| map_reply("_NET_WM_MOVERESIZE", e))?
                .atom,
            net_wm_state: net_wm_state
                .reply()
                .map_err(|e| map_reply("_NET_WM_STATE", e))?
                .atom,
            net_wm_state_fullscreen: net_wm_state_fullscreen
                .reply()
                .map_err(|e| map_reply("_NET_WM_STATE_FULLSCREEN", e))?
                .atom,
            clipboard: clipboard
                .reply()
                .map_err(|e| map_reply("CLIPBOARD", e))?
                .atom,
            targets: targets
                .reply()
                .map_err(|e| map_reply("TARGETS", e))?
                .atom,
            string: string
                .reply()
                .map_err(|e| map_reply("STRING", e))?
                .atom,
            text: text
                .reply()
                .map_err(|e| map_reply("TEXT", e))?
                .atom,
            microbox_clip_prop: microbox_clip_prop
                .reply()
                .map_err(|e| map_reply("_MICROBOX_CLIPBOARD", e))?
                .atom,
            primary: primary
                .reply()
                .map_err(|e| map_reply("PRIMARY", e))?
                .atom,
            microbox_primary_prop: microbox_primary_prop
                .reply()
                .map_err(|e| map_reply("_MICROBOX_PRIMARY", e))?
                .atom,
            incr: incr.reply().map_err(|e| map_reply("INCR", e))?.atom,
            multiple: multiple
                .reply()
                .map_err(|e| map_reply("MULTIPLE", e))?
                .atom,
            save_targets: save_targets
                .reply()
                .map_err(|e| map_reply("SAVE_TARGETS", e))?
                .atom,
            timestamp: timestamp
                .reply()
                .map_err(|e| map_reply("TIMESTAMP", e))?
                .atom,
            xsettings_settings: xsettings_settings
                .reply()
                .map_err(|e| map_reply("_XSETTINGS_SETTINGS", e))?
                .atom,
            resource_manager: resource_manager
                .reply()
                .map_err(|e| map_reply("RESOURCE_MANAGER", e))?
                .atom,
            manager: manager
                .reply()
                .map_err(|e| map_reply("MANAGER", e))?
                .atom,
            xdnd_aware: xdnd_aware
                .reply()
                .map_err(|e| map_reply("XdndAware", e))?
                .atom,
            xdnd_enter: xdnd_enter
                .reply()
                .map_err(|e| map_reply("XdndEnter", e))?
                .atom,
            xdnd_position: xdnd_position
                .reply()
                .map_err(|e| map_reply("XdndPosition", e))?
                .atom,
            xdnd_status: xdnd_status
                .reply()
                .map_err(|e| map_reply("XdndStatus", e))?
                .atom,
            xdnd_leave: xdnd_leave
                .reply()
                .map_err(|e| map_reply("XdndLeave", e))?
                .atom,
            xdnd_drop: xdnd_drop
                .reply()
                .map_err(|e| map_reply("XdndDrop", e))?
                .atom,
            xdnd_finished: xdnd_finished
                .reply()
                .map_err(|e| map_reply("XdndFinished", e))?
                .atom,
            xdnd_selection: xdnd_selection
                .reply()
                .map_err(|e| map_reply("XdndSelection", e))?
                .atom,
            xdnd_type_list: xdnd_type_list
                .reply()
                .map_err(|e| map_reply("XdndTypeList", e))?
                .atom,
            xdnd_action_copy: xdnd_action_copy
                .reply()
                .map_err(|e| map_reply("XdndActionCopy", e))?
                .atom,
            xdnd_action_move: xdnd_action_move
                .reply()
                .map_err(|e| map_reply("XdndActionMove", e))?
                .atom,
            xdnd_action_ask: xdnd_action_ask
                .reply()
                .map_err(|e| map_reply("XdndActionAsk", e))?
                .atom,
            xdnd_action_private: xdnd_action_private
                .reply()
                .map_err(|e| map_reply("XdndActionPrivate", e))?
                .atom,
        })
    }
}

#[derive(Debug, Default, Clone)]
struct X11WindowState {
    mapped: bool,
    override_redirect: bool,
    wl_surface_id: Option<u32>,
    pending_serial: Option<u64>,
    title: String,
    app_id: String,
    transient_for: Option<Window>,
    supports_delete_window: bool,
    supports_take_focus: bool,
    no_input: bool,
    window_group: Option<Window>,
    fullscreen: bool,
    window_type_is_popup: bool,
    is_splash: bool,
    client_side_decorations: bool,
    min_size: (i32, i32),
    max_size: (i32, i32),
    toplevel_created: bool,
    popup_created: bool,
    popup_parent: Option<Window>,
    last_configured_geom: Option<(i16, i16, u16, u16)>,
    x: i16,
    y: i16,
    width: u16,
    height: u16,
}

#[derive(Debug)]
pub struct PendingX11Paste {
    pub requestor: Window,
    pub selection: Atom,
    pub target: Atom,
    pub property: Atom,
    pub time: u32,
}

#[derive(Debug)]
pub enum ClipboardIoAction {
    /// Start a Wayland data/primary offer receive(mime_type, write_fd) and read into PendingX11Paste.
    ReceiveFromWayland {
        kind: SelectionKind,
        mime_type: String,
        paste: PendingX11Paste,
    },
    /// Start a Wayland DnD offer receive(mime_type, write_fd) and read into PendingX11Paste.
    ReceiveDndFromWayland {
        mime_type: String,
        paste: PendingX11Paste,
    },
    /// Write bytes read from X11 selection into the Wayland data/primary source send FD and close it.
    WriteToWayland {
        fd: OwnedFd,
        data: Vec<u8>,
    },
}

#[derive(Default)]
struct SelectionChannel {
    owns_x11: bool,
    wayland_offer_mimes: Vec<String>,
    x11_targets: Vec<Atom>,
    active_x11_send: Option<ActiveX11Send>,
    queued_x11_sends: VecDeque<(Atom, OwnedFd)>,
}

enum ActiveX11Send {
    WaitingNotify { target: Atom, fd: OwnedFd },
    ReadingIncr { fd: OwnedFd, buf: Vec<u8> },
}

struct OutgoingIncr {
    requestor: Window,
    property: Atom,
    target: Atom,
    data: Vec<u8>,
    offset: usize,
}

struct ActiveXdndState {
    target_window: Window,
    xdnd_version: u32,
    serial: u32,
    mime_types: Vec<String>,
    target_atoms: Vec<Atom>,
    source_actions: u32,
    last_accepted: bool,
    dropped: bool,
}

/// Rootless X11 window manager state machine bridging Xwayland windows to
/// [`WlProxyState`] `xdg_toplevel` surfaces.
pub struct X11Wm<C: Connection> {
    conn: C,
    root: Window,
    wm_check_window: Window,
    atoms: X11Atoms,
    windows: HashMap<Window, X11WindowState>,
    surface_to_window: HashMap<u32, Window>,
    pending_wayland_serials: HashMap<u64, u32>,
    pending_x11_serials: HashMap<u64, Window>,
    active_window: Option<Window>,
    hovered_window: Option<Window>,
    focus_history: Vec<Window>,
    clipboard_sel: SelectionChannel,
    primary_sel: SelectionChannel,
    outgoing_incrs: HashMap<(Window, Atom), OutgoingIncr>,
    clipboard_actions: Vec<ClipboardIoAction>,
    active_xdnd: Option<ActiveXdndState>,
    dpi_scale_120: u32,
    xsettings_serial: u32,
}

impl<C: Connection> X11Wm<C> {
    /// Interns required atoms, selects `SubstructureRedirect` on the root window,
    /// publishes EWMH `_NET_SUPPORTING_WM_CHECK` and `_NET_SUPPORTED`, claims
    /// `WM_S<screen>` selection ownership, and flushes.
    pub fn init(conn: C, screen_num: usize) -> Result<Self, String> {
        let root = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| format!("missing X11 screen {screen_num}"))?
            .root;

        let atoms = X11Atoms::intern(&conn)?;
        let wm_s_name = format!("WM_S{screen_num}");
        let wm_s_atom = conn
            .intern_atom(false, wm_s_name.as_bytes())
            .map_err(|e| format!("X11 intern_atom send failed: {e}"))?
            .reply()
            .map_err(|e| format!("X11 intern_atom({wm_s_name}) reply failed: {e}"))?
            .atom;
        let net_wm_cm_name = format!("_NET_WM_CM_S{screen_num}");
        let net_wm_cm_atom = conn
            .intern_atom(false, net_wm_cm_name.as_bytes())
            .map_err(|e| format!("X11 intern_atom send failed: {e}"))?
            .reply()
            .map_err(|e| format!("X11 intern_atom({net_wm_cm_name}) reply failed: {e}"))?
            .atom;
        let xsettings_sn_name = format!("_XSETTINGS_S{screen_num}");
        let xsettings_sn_atom = conn
            .intern_atom(false, xsettings_sn_name.as_bytes())
            .map_err(|e| format!("X11 intern_atom send failed: {e}"))?
            .reply()
            .map_err(|e| format!("X11 intern_atom({xsettings_sn_name}) reply failed: {e}"))?
            .atom;

        let root_mask = EventMask::SUBSTRUCTURE_REDIRECT
            | EventMask::SUBSTRUCTURE_NOTIFY
            | EventMask::PROPERTY_CHANGE;
        conn.change_window_attributes(
            root,
            &ChangeWindowAttributesAux::new().event_mask(root_mask),
        )
        .map_err(|e| format!("X11 root change_window_attributes failed: {e}"))?
        .check()
        .map_err(|e| format!("failed to acquire X11 root SubstructureRedirect: {e}"))?;

        if let (Ok(font_id), Ok(cursor_id)) = (conn.generate_id(), conn.generate_id()) {
            let _ = conn.open_font(font_id, b"cursor");
            let _ = conn.create_glyph_cursor(
                cursor_id,
                font_id,
                font_id,
                68,
                69,
                0,
                0,
                0,
                0xFFFF,
                0xFFFF,
                0xFFFF,
            );
            let _ =
                conn.change_window_attributes(root, &ChangeWindowAttributesAux::new().cursor(cursor_id));
            let _ = conn.close_font(font_id);
        }

        if let Ok(Some(_)) = conn.extension_information(composite::X11_EXTENSION_NAME) {
            composite::redirect_subwindows(&conn, root, composite::Redirect::MANUAL)
                .map_err(|e| format!("X11 composite::redirect_subwindows failed: {e}"))?;
        }

        if let Ok(Some(_)) = conn.extension_information(xfixes::X11_EXTENSION_NAME) {
            if let Ok(cookie) = xfixes::query_version(&conn, 5, 0) {
                let _ = cookie.reply();
            }
            let _ = xfixes::select_selection_input(
                &conn,
                root,
                atoms.clipboard,
                xfixes::SelectionEventMask::SET_SELECTION_OWNER
                    | xfixes::SelectionEventMask::SELECTION_WINDOW_DESTROY
                    | xfixes::SelectionEventMask::SELECTION_CLIENT_CLOSE,
            );
            let _ = xfixes::select_selection_input(
                &conn,
                root,
                atoms.primary,
                xfixes::SelectionEventMask::SET_SELECTION_OWNER
                    | xfixes::SelectionEventMask::SELECTION_WINDOW_DESTROY
                    | xfixes::SelectionEventMask::SELECTION_CLIENT_CLOSE,
            );
        }

        let wm_check_window = conn
            .generate_id()
            .map_err(|e| format!("X11 generate_id failed: {e}"))?;
        conn.create_window(
            0,
            wm_check_window,
            root,
            -1,
            -1,
            1,
            1,
            0,
            WindowClass::INPUT_ONLY,
            0,
            &CreateWindowAux::new()
                .override_redirect(1)
                .event_mask(EventMask::PROPERTY_CHANGE),
        )
        .map_err(|e| format!("X11 create_window for EWMH check failed: {e}"))?;

        conn.change_property32(
            PropMode::REPLACE,
            wm_check_window,
            atoms.net_supporting_wm_check,
            AtomEnum::WINDOW,
            &[wm_check_window],
        )
        .map_err(|e| format!("X11 set _NET_SUPPORTING_WM_CHECK on check window failed: {e}"))?;

        conn.change_property8(
            PropMode::REPLACE,
            wm_check_window,
            atoms.net_wm_name,
            atoms.utf8_string,
            b"microbox-xwm",
        )
        .map_err(|e| format!("X11 set _NET_WM_NAME on check window failed: {e}"))?;

        conn.change_property8(
            PropMode::REPLACE,
            wm_check_window,
            atoms.wm_name,
            AtomEnum::STRING,
            b"microbox-xwm",
        )
        .map_err(|e| format!("X11 set WM_NAME on check window failed: {e}"))?;

        conn.change_property32(
            PropMode::REPLACE,
            root,
            atoms.net_supporting_wm_check,
            AtomEnum::WINDOW,
            &[wm_check_window],
        )
        .map_err(|e| format!("X11 set _NET_SUPPORTING_WM_CHECK on root failed: {e}"))?;

        conn.change_property32(
            PropMode::REPLACE,
            root,
            atoms.net_supported,
            AtomEnum::ATOM,
            &[
                atoms.net_supported,
                atoms.net_supporting_wm_check,
                atoms.net_wm_name,
                atoms.net_active_window,
                atoms.net_wm_moveresize,
                atoms.net_wm_state,
                atoms.net_wm_state_fullscreen,
            ],
        )
        .map_err(|e| format!("X11 set _NET_SUPPORTED on root failed: {e}"))?;

        conn.set_selection_owner(wm_check_window, wm_s_atom, x11rb::CURRENT_TIME)
            .map_err(|e| format!("X11 set_selection_owner({wm_s_name}) failed: {e}"))?;

        conn.set_selection_owner(wm_check_window, net_wm_cm_atom, x11rb::CURRENT_TIME)
            .map_err(|e| format!("X11 set_selection_owner({net_wm_cm_name}) failed: {e}"))?;

        conn.set_selection_owner(wm_check_window, xsettings_sn_atom, x11rb::CURRENT_TIME)
            .map_err(|e| format!("X11 set_selection_owner({xsettings_sn_name}) failed: {e}"))?;

        let manager_event = ClientMessageEvent::new(
            32,
            root,
            atoms.manager,
            [
                x11rb::CURRENT_TIME,
                xsettings_sn_atom,
                wm_check_window,
                0,
                0,
            ],
        );
        let _ = conn.send_event(false, root, EventMask::STRUCTURE_NOTIFY, manager_event);

        let wm = Self {
            conn,
            root,
            wm_check_window,
            atoms,
            windows: HashMap::new(),
            surface_to_window: HashMap::new(),
            pending_wayland_serials: HashMap::new(),
            pending_x11_serials: HashMap::new(),
            active_window: None,
            hovered_window: None,
            focus_history: Vec::new(),
            clipboard_sel: SelectionChannel::default(),
            primary_sel: SelectionChannel::default(),
            outgoing_incrs: HashMap::new(),
            clipboard_actions: Vec::new(),
            active_xdnd: None,
            dpi_scale_120: 120,
            xsettings_serial: 0,
        };
        wm.publish_dpi();
        wm.conn
            .flush()
            .map_err(|e| format!("X11 flush failed during init: {e}"))?;

        Ok(wm)
    }

    fn publish_dpi(&self) {
        let blob = crate::xsettings::encode_xsettings(self.xsettings_serial, self.dpi_scale_120);
        let _ = self.conn.change_property8(
            PropMode::REPLACE,
            self.wm_check_window,
            self.atoms.xsettings_settings,
            self.atoms.xsettings_settings,
            &blob,
        );

        let existing = match self.get_property_best_effort(
            self.root,
            self.atoms.resource_manager,
            AtomEnum::STRING.into(),
            16384,
        ) {
            Ok(Some(reply)) => String::from_utf8_lossy(&reply.value).into_owned(),
            Ok(None) | Err(_) => String::new(),
        };
        let merged = crate::xsettings::format_xft_dpi_resource(&existing, self.dpi_scale_120);
        let _ = self.conn.change_property8(
            PropMode::REPLACE,
            self.root,
            self.atoms.resource_manager,
            AtomEnum::STRING,
            merged.as_bytes(),
        );
    }

    pub fn set_dpi_scale(&mut self, scale_120: u32) {
        let clamped = scale_120.max(60);
        if clamped == self.dpi_scale_120 {
            return;
        }
        self.dpi_scale_120 = clamped;
        self.xsettings_serial = self.xsettings_serial.wrapping_add(1);
        self.publish_dpi();
        let _ = self.conn.flush();
    }

    pub fn on_surface_scale_changed(
        &mut self,
        wl_surface_id: u32,
        wl_proxy: &mut WlProxyState,
    ) -> Vec<u8> {
        let Some(&win) = self.surface_to_window.get(&wl_surface_id) else {
            return Vec::new();
        };
        let Some(state) = self.windows.get(&win) else {
            return Vec::new();
        };
        wl_proxy.update_surface_viewport(
            wl_surface_id,
            i32::from(state.width),
            i32::from(state.height),
        )
    }

    pub fn atoms(&self) -> &X11Atoms {
        &self.atoms
    }

    pub fn conn(&self) -> &C {
        &self.conn
    }

    pub fn take_clipboard_actions(&mut self) -> Vec<ClipboardIoAction> {
        std::mem::take(&mut self.clipboard_actions)
    }

    fn selection_atoms(&self, kind: SelectionKind) -> (Atom, Atom) {
        match kind {
            SelectionKind::Clipboard => (self.atoms.clipboard, self.atoms.microbox_clip_prop),
            SelectionKind::Primary => (self.atoms.primary, self.atoms.microbox_primary_prop),
        }
    }

    fn selection_kind_for_atom(&self, selection: Atom) -> Option<SelectionKind> {
        if selection == self.atoms.clipboard {
            Some(SelectionKind::Clipboard)
        } else if selection == self.atoms.primary {
            Some(SelectionKind::Primary)
        } else {
            None
        }
    }

    fn selection_kind_for_prop(&self, prop: Atom) -> Option<SelectionKind> {
        if prop == self.atoms.microbox_clip_prop {
            Some(SelectionKind::Clipboard)
        } else if prop == self.atoms.microbox_primary_prop {
            Some(SelectionKind::Primary)
        } else {
            None
        }
    }

    fn selection_channel(&self, kind: SelectionKind) -> &SelectionChannel {
        match kind {
            SelectionKind::Clipboard => &self.clipboard_sel,
            SelectionKind::Primary => &self.primary_sel,
        }
    }

    fn selection_channel_mut(&mut self, kind: SelectionKind) -> &mut SelectionChannel {
        match kind {
            SelectionKind::Clipboard => &mut self.clipboard_sel,
            SelectionKind::Primary => &mut self.primary_sel,
        }
    }

    pub fn on_wayland_selection_offer(&mut self, kind: SelectionKind, mime_types: Vec<String>) {
        let (selection_atom, _) = self.selection_atoms(kind);
        let ch = self.selection_channel_mut(kind);
        ch.wayland_offer_mimes = mime_types;
        ch.owns_x11 = true;
        let _ =
            self.conn
                .set_selection_owner(self.wm_check_window, selection_atom, x11rb::CURRENT_TIME);
        let _ = self.conn.flush();
    }

    pub fn on_wayland_selection_cleared(&mut self, kind: SelectionKind) {
        let (selection_atom, _) = self.selection_atoms(kind);
        let ch = self.selection_channel_mut(kind);
        ch.wayland_offer_mimes.clear();
        if ch.owns_x11 {
            ch.owns_x11 = false;
            let _ =
                self.conn
                    .set_selection_owner(x11rb::NONE, selection_atom, x11rb::CURRENT_TIME);
            let _ = self.conn.flush();
        }
    }

    fn incr_chunk_size(&self) -> usize {
        (self.conn.maximum_request_bytes().saturating_sub(64)).clamp(4096, 262_144)
    }

    fn pump_x11_send_queue(&mut self, kind: SelectionKind) -> bool {
        let (selection_atom, prop_atom) = self.selection_atoms(kind);
        let ch = match kind {
            SelectionKind::Clipboard => &mut self.clipboard_sel,
            SelectionKind::Primary => &mut self.primary_sel,
        };
        if ch.active_x11_send.is_none()
            && let Some((target, fd)) = ch.queued_x11_sends.pop_front()
        {
            ch.active_x11_send = Some(ActiveX11Send::WaitingNotify { target, fd });
            let _ = self.conn.convert_selection(
                self.wm_check_window,
                selection_atom,
                target,
                prop_atom,
                x11rb::CURRENT_TIME,
            );
            true
        } else {
            false
        }
    }

    pub fn on_wayland_data_source_send(
        &mut self,
        kind: SelectionKind,
        mime_type: &str,
        fd: OwnedFd,
    ) {
        let target_atom = match mime_type {
            "text/plain;charset=utf-8" => self.atoms.utf8_string,
            "text/plain" => {
                let targets = &self.selection_channel(kind).x11_targets;
                if targets.contains(&self.atoms.utf8_string) {
                    self.atoms.utf8_string
                } else if targets.contains(&self.atoms.string) {
                    self.atoms.string
                } else {
                    self.atoms.utf8_string
                }
            }
            other => {
                let Ok(cookie) = self.conn.intern_atom(false, other.as_bytes()) else {
                    return;
                };
                let Ok(reply) = cookie.reply() else {
                    return;
                };
                if reply.atom == x11rb::NONE {
                    return;
                }
                reply.atom
            }
        };
        self.selection_channel_mut(kind)
            .queued_x11_sends
            .push_back((target_atom, fd));
        if self.pump_x11_send_queue(kind) {
            let _ = self.conn.flush();
        }
    }

    pub fn on_wayland_data_source_cancelled(&mut self, kind: SelectionKind) {
        let ch = self.selection_channel_mut(kind);
        ch.active_x11_send = None;
        ch.queued_x11_sends.clear();
    }

    fn pack_xdnd_root_xy(win_x: i16, win_y: i16, rel_x: i32, rel_y: i32) -> u32 {
        let rx = (i32::from(win_x) + rel_x).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
            as u16;
        let ry = (i32::from(win_y) + rel_y).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16
            as u16;
        (u32::from(rx) << 16) | u32::from(ry)
    }

    fn xdnd_action_atom_for_source_actions(&self, source_actions: u32) -> Atom {
        if (source_actions & WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY) != 0 {
            self.atoms.xdnd_action_copy
        } else if (source_actions & WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE) != 0 {
            self.atoms.xdnd_action_move
        } else if (source_actions & WL_DATA_DEVICE_MANAGER_DND_ACTION_ASK) != 0 {
            self.atoms.xdnd_action_ask
        } else {
            self.atoms.xdnd_action_copy
        }
    }

    fn send_xdnd_client_message(
        &self,
        target_window: Window,
        type_: Atom,
        data: [u32; 5],
    ) -> Result<(), String> {
        let msg = ClientMessageEvent::new(32, target_window, type_, data);
        self.conn
            .send_event(false, target_window, EventMask::NO_EVENT, msg)
            .map_err(|e| format!("X11 send_event(Xdnd) failed: {e}"))?;
        Ok(())
    }

    fn find_xdnd_aware_window(&self, wl_surface_id: u32) -> Option<(Window, u32)> {
        let &x11_win = self.surface_to_window.get(&wl_surface_id)?;
        let reply = self
            .get_property_best_effort(x11_win, self.atoms.xdnd_aware, AtomEnum::ANY.into(), 1)
            .ok()??;
        if reply.format != 32
            || (reply.type_ != Atom::from(AtomEnum::ATOM)
                && reply.type_ != Atom::from(AtomEnum::CARDINAL))
        {
            return None;
        }
        let version = reply.value32()?.next()?;
        if version >= 3 {
            Some((x11_win, version.min(5)))
        } else {
            None
        }
    }

    /// Handles a Wayland `wl_data_device.enter` DnD event for `wl_surface_id`,
    /// forwarding `XdndEnter` (+ `XdndTypeList` if >3 targets) and `XdndPosition`
    /// to the paired `XdndAware` X11 window.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_wayland_dnd_enter(
        &mut self,
        wl_proxy: &mut WlProxyState,
        wl_surface_id: u32,
        serial: u32,
        x: i32,
        y: i32,
        mime_types: Vec<String>,
        source_actions: u32,
    ) -> Result<Vec<u8>, String> {
        let mut sent_leave = false;
        if let Some(prev) = self.active_xdnd.take() {
            self.send_xdnd_client_message(
                prev.target_window,
                self.atoms.xdnd_leave,
                [self.wm_check_window, 0, 0, 0, 0],
            )?;
            sent_leave = true;
        }

        let Some((target_window, xdnd_version)) = self.find_xdnd_aware_window(wl_surface_id) else {
            if sent_leave {
                self.conn
                    .flush()
                    .map_err(|e| format!("X11 flush failed: {e}"))?;
            }
            return Ok(wl_proxy.accept_dnd_offer(serial, None));
        };

        let target_atoms = self.wayland_mimes_to_x11_targets_for(&mime_types, false);
        self.conn
            .set_selection_owner(
                self.wm_check_window,
                self.atoms.xdnd_selection,
                x11rb::CURRENT_TIME,
            )
            .map_err(|e| format!("X11 set_selection_owner(XdndSelection) failed: {e}"))?;

        if target_atoms.len() > 3 {
            self.conn
                .change_property32(
                    PropMode::REPLACE,
                    self.wm_check_window,
                    self.atoms.xdnd_type_list,
                    AtomEnum::ATOM,
                    &target_atoms,
                )
                .map_err(|e| format!("X11 change_property32(XdndTypeList) failed: {e}"))?;
        }

        let more_than_3_bit = u32::from(target_atoms.len() > 3);
        let atom0 = target_atoms.first().copied().unwrap_or(x11rb::NONE);
        let atom1 = target_atoms.get(1).copied().unwrap_or(x11rb::NONE);
        let atom2 = target_atoms.get(2).copied().unwrap_or(x11rb::NONE);
        self.send_xdnd_client_message(
            target_window,
            self.atoms.xdnd_enter,
            [
                self.wm_check_window,
                (xdnd_version << 24) | more_than_3_bit,
                atom0,
                atom1,
                atom2,
            ],
        )?;

        let (win_x, win_y) = self
            .windows
            .get(&target_window)
            .map_or((0, 0), |w| (w.x, w.y));
        let action_atom = self.xdnd_action_atom_for_source_actions(source_actions);
        self.send_xdnd_client_message(
            target_window,
            self.atoms.xdnd_position,
            [
                self.wm_check_window,
                0,
                Self::pack_xdnd_root_xy(win_x, win_y, x, y),
                x11rb::CURRENT_TIME,
                action_atom,
            ],
        )?;

        self.active_xdnd = Some(ActiveXdndState {
            target_window,
            xdnd_version,
            serial,
            mime_types,
            target_atoms,
            source_actions,
            last_accepted: false,
            dropped: false,
        });
        self.conn
            .flush()
            .map_err(|e| format!("X11 flush failed: {e}"))?;
        Ok(Vec::new())
    }

    /// Updates `source_actions` on the active Xdnd session when
    /// `wl_data_offer.source_actions` arrives after `wl_data_device.enter`.
    pub fn handle_wayland_dnd_source_actions(&mut self, source_actions: u32) {
        if let Some(ref mut active) = self.active_xdnd {
            active.source_actions = source_actions;
        }
    }

    /// Handles a Wayland `wl_data_device.motion` DnD event, sending `XdndPosition`.
    pub fn handle_wayland_dnd_motion(&mut self, time: u32, x: i32, y: i32) -> Result<(), String> {
        let Some(ref dnd) = self.active_xdnd else {
            return Ok(());
        };
        if dnd.dropped {
            return Ok(());
        }
        let (win_x, win_y) = self
            .windows
            .get(&dnd.target_window)
            .map_or((0, 0), |w| (w.x, w.y));
        let action_atom = self.xdnd_action_atom_for_source_actions(dnd.source_actions);
        self.send_xdnd_client_message(
            dnd.target_window,
            self.atoms.xdnd_position,
            [
                self.wm_check_window,
                0,
                Self::pack_xdnd_root_xy(win_x, win_y, x, y),
                time,
                action_atom,
            ],
        )?;
        self.conn
            .flush()
            .map_err(|e| format!("X11 flush failed: {e}"))?;
        Ok(())
    }

    /// Handles a Wayland `wl_data_device.leave` DnD event, sending `XdndLeave` if not yet dropped.
    pub fn handle_wayland_dnd_leave(&mut self) -> Result<(), String> {
        if self.active_xdnd.as_ref().is_some_and(|d| !d.dropped)
            && let Some(dnd) = self.active_xdnd.take()
        {
            self.send_xdnd_client_message(
                dnd.target_window,
                self.atoms.xdnd_leave,
                [self.wm_check_window, 0, 0, 0, 0],
            )?;
            self.conn
                .flush()
                .map_err(|e| format!("X11 flush failed: {e}"))?;
        }
        Ok(())
    }

    /// Handles a Wayland `wl_data_device.drop` DnD event, sending `XdndDrop` if accepted
    /// or `XdndLeave` + `finish_dnd_offer(false)` otherwise.
    pub fn handle_wayland_dnd_drop(&mut self, wl_proxy: &mut WlProxyState) -> Result<Vec<u8>, String> {
        let Some(ref mut dnd) = self.active_xdnd else {
            return Ok(wl_proxy.finish_dnd_offer(false));
        };
        if dnd.last_accepted {
            dnd.dropped = true;
            let target_window = dnd.target_window;
            self.send_xdnd_client_message(
                target_window,
                self.atoms.xdnd_drop,
                [self.wm_check_window, 0, x11rb::CURRENT_TIME, 0, 0],
            )?;
            self.conn
                .flush()
                .map_err(|e| format!("X11 flush failed: {e}"))?;
            Ok(Vec::new())
        } else {
            let dnd = self.active_xdnd.take().expect("active_xdnd is Some");
            self.send_xdnd_client_message(
                dnd.target_window,
                self.atoms.xdnd_leave,
                [self.wm_check_window, 0, 0, 0, 0],
            )?;
            self.conn
                .flush()
                .map_err(|e| format!("X11 flush failed: {e}"))?;
            Ok(wl_proxy.finish_dnd_offer(false))
        }
    }

    pub fn complete_x11_paste(&mut self, paste: PendingX11Paste, data: Option<&[u8]>) {
        let reply_prop = match data {
            Some(bytes) if bytes.len() > self.incr_chunk_size() => {
                if paste.requestor != self.root {
                    let _ = self.conn.change_window_attributes(
                        paste.requestor,
                        &ChangeWindowAttributesAux::new().event_mask(EventMask::PROPERTY_CHANGE),
                    );
                }
                if self
                    .conn
                    .change_property32(
                        PropMode::REPLACE,
                        paste.requestor,
                        paste.property,
                        self.atoms.incr,
                        &[bytes.len() as u32],
                    )
                    .is_ok()
                {
                    self.outgoing_incrs.insert(
                        (paste.requestor, paste.property),
                        OutgoingIncr {
                            requestor: paste.requestor,
                            property: paste.property,
                            target: paste.target,
                            data: bytes.to_vec(),
                            offset: 0,
                        },
                    );
                    paste.property
                } else {
                    x11rb::NONE
                }
            }
            Some(bytes)
                if self
                    .conn
                    .change_property8(
                        PropMode::REPLACE,
                        paste.requestor,
                        paste.property,
                        paste.target,
                        bytes,
                    )
                    .is_ok() =>
            {
                paste.property
            }
            _ => x11rb::NONE,
        };
        self.send_selection_notify(
            paste.time,
            paste.requestor,
            paste.selection,
            paste.target,
            reply_prop,
        );
        let _ = self.conn.flush();
    }

    /// Pairs a Wayland `xwayland_surface_v1.set_serial` with its X11 window if
    /// `WL_SURFACE_SERIAL` already arrived, or stores it until X11 `ClientMessage`
    /// arrives. Returns upstream Wayland bytes if a toplevel is created.
    pub fn on_wl_surface_serial(
        &mut self,
        wl_surface_id: u32,
        serial: u64,
        wl_proxy: &mut WlProxyState,
    ) -> Vec<u8> {
        if let Some(win) = self.pending_x11_serials.remove(&serial) {
            self.pair_window_surface(win, wl_surface_id, wl_proxy)
        } else {
            self.pending_wayland_serials.insert(serial, wl_surface_id);
            Vec::new()
        }
    }

    /// Forwards an upstream `xdg_toplevel.configure` size, fullscreen, and
    /// activation state to the paired X11 window.
    pub fn on_toplevel_configure(
        &mut self,
        wl_surface_id: u32,
        width: i32,
        height: i32,
        activated: bool,
        fullscreen: bool,
    ) {
        let Some(&win) = self.surface_to_window.get(&wl_surface_id) else {
            return;
        };
        let mut sent_x11_request = false;
        if width > 0 && height > 0 {
            let aux = ConfigureWindowAux::new()
                .width(width as u32)
                .height(height as u32);
            let _ = self.conn.configure_window(win, &aux);
            sent_x11_request = true;
        }

        if let Some(state) = self.windows.get_mut(&win)
            && state.fullscreen != fullscreen
        {
            state.fullscreen = fullscreen;
            self.write_net_wm_state(win, fullscreen);
            sent_x11_request = true;
        }

        if activated && self.active_window != Some(win) {
            self.focus_window(win);
            sent_x11_request = true;
        } else if !activated && self.active_window == Some(win) {
            self.active_window = None;
            let _ = self
                .conn
                .set_input_focus(InputFocus::NONE, x11rb::NONE, x11rb::CURRENT_TIME);
            let _ = self.conn.change_property32(
                PropMode::REPLACE,
                self.root,
                self.atoms.net_active_window,
                AtomEnum::WINDOW,
                &[x11rb::NONE],
            );
            sent_x11_request = true;
        }

        if sent_x11_request {
            let _ = self.conn.flush();
        }
    }

    /// Forwards an upstream `xdg_toplevel.close` to the paired X11 window via
    /// `WM_DELETE_WINDOW` if advertised in `WM_PROTOCOLS`, or `kill_client`.
    pub fn on_toplevel_close(&mut self, wl_surface_id: u32) {
        let Some(&win) = self.surface_to_window.get(&wl_surface_id) else {
            return;
        };
        let supports_delete = self
            .windows
            .get(&win)
            .is_some_and(|w| w.supports_delete_window);
        if supports_delete {
            let event = ClientMessageEvent::new(
                32,
                win,
                self.atoms.wm_protocols,
                [
                    self.atoms.wm_delete_window,
                    x11rb::CURRENT_TIME,
                    0,
                    0,
                    0,
                ],
            );
            let _ = self
                .conn
                .send_event(false, win, EventMask::NO_EVENT, event);
        } else {
            let _ = self.conn.kill_client(win);
        }
        let _ = self.conn.flush();
    }

    /// Forwards an upstream `xdg_popup.configure` parent-relative geometry back
    /// to the paired X11 popup window in root coordinates.
    pub fn on_popup_configure(
        &mut self,
        wl_surface_id: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) {
        let Some(&win) = self.surface_to_window.get(&wl_surface_id) else {
            return;
        };
        let Some((parent_x, parent_y, cur_x, cur_y, cur_w, cur_h)) = self
            .windows
            .get(&win)
            .and_then(|st| st.popup_parent.map(|pw| (pw, st)))
            .and_then(|(pw, st)| {
                self.windows
                    .get(&pw)
                    .map(|p| (p.x, p.y, st.x, st.y, st.width, st.height))
            })
        else {
            return;
        };

        let root_x = (i32::from(parent_x) + x).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let root_y = (i32::from(parent_y) + y).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let w = if width > 0 {
            width.min(u16::MAX as i32) as u16
        } else {
            cur_w
        };
        let h = if height > 0 {
            height.min(u16::MAX as i32) as u16
        } else {
            cur_h
        };

        if (root_x, root_y, w, h) == (cur_x, cur_y, cur_w, cur_h) {
            return;
        }

        if let Some(state) = self.windows.get_mut(&win) {
            state.last_configured_geom = Some((root_x, root_y, w, h));
            state.x = root_x;
            state.y = root_y;
            state.width = w;
            state.height = h;
        }

        let mut aux = ConfigureWindowAux::new()
            .x(i32::from(root_x))
            .y(i32::from(root_y));
        if w > 0 {
            aux = aux.width(u32::from(w));
        }
        if h > 0 {
            aux = aux.height(u32::from(h));
        }
        let _ = self.conn.configure_window(win, &aux);
        let _ = self.conn.flush();
    }

    /// Forwards an upstream `xdg_popup.popup_done` dismissal by unmapping the
    /// paired X11 override-redirect window.
    pub fn on_popup_done(&mut self, wl_surface_id: u32) {
        let Some(&win) = self.surface_to_window.get(&wl_surface_id) else {
            return;
        };
        let _ = self.conn.unmap_window(win);
        let _ = self.conn.flush();
    }

    /// Raises the X11 window paired with `wl_surface_id` to the top of the X11
    /// stacking order on pointer enter / touch down.
    pub fn on_surface_pointer_enter(&mut self, wl_surface_id: u32) {
        let Some(&win) = self.surface_to_window.get(&wl_surface_id) else {
            return;
        };
        self.hovered_window = Some(win);
        let _ = self
            .conn
            .configure_window(win, &ConfigureWindowAux::new().stack_mode(StackMode::ABOVE));
        let _ = self.conn.flush();
    }

    /// Drains all pending X11 events from the connection, updating window state
    /// and returning any resulting upstream Wayland requests.
    pub fn drain_events(&mut self, wl_proxy: &mut WlProxyState) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut sent_x11_request = false;

        while let Some(event) = self
            .conn
            .poll_for_event()
            .map_err(|e| format!("X11 poll_for_event failed: {e}"))?
        {
            match event {
                Event::CreateNotify(e) => {
                    if e.window == self.wm_check_window {
                        continue;
                    }
                    let state = self.windows.entry(e.window).or_default();
                    state.override_redirect = e.override_redirect;
                    state.x = e.x;
                    state.y = e.y;
                    state.width = e.width;
                    state.height = e.height;
                }
                Event::ConfigureNotify(e) => {
                    if e.window == self.wm_check_window {
                        continue;
                    }
                    let mut reposition_info = None;
                    let mut viewport_info = None;
                    {
                        let state = self.windows.entry(e.window).or_default();
                        let geom_changed = (e.x, e.y, e.width, e.height)
                            != (state.x, state.y, state.width, state.height);
                        state.override_redirect = e.override_redirect;
                        state.x = e.x;
                        state.y = e.y;
                        state.width = e.width;
                        state.height = e.height;
                        if (state.toplevel_created || state.popup_created)
                            && let Some(wl_surface_id) = state.wl_surface_id
                        {
                            viewport_info = Some((
                                wl_surface_id,
                                i32::from(state.width),
                                i32::from(state.height),
                            ));
                        }
                        if state.popup_created {
                            if state.last_configured_geom == Some((e.x, e.y, e.width, e.height)) {
                                state.last_configured_geom = None;
                            } else if geom_changed
                                && let (Some(wl_surface_id), Some(parent_win)) =
                                    (state.wl_surface_id, state.popup_parent)
                            {
                                reposition_info = Some((wl_surface_id, parent_win));
                            }
                        }
                    }
                    if let Some((wl_surface_id, parent_win)) = reposition_info
                        && let Some(parent) = self.windows.get(&parent_win)
                    {
                        let rel_x = i32::from(e.x) - i32::from(parent.x);
                        let rel_y = i32::from(e.y) - i32::from(parent.y);
                        out.extend_from_slice(&wl_proxy.reposition_popup(
                            wl_surface_id,
                            rel_x,
                            rel_y,
                            i32::from(e.width),
                            i32::from(e.height),
                        ));
                    }
                    if let Some((wl_surface_id, w, h)) = viewport_info {
                        out.extend_from_slice(&wl_proxy.update_surface_viewport(
                            wl_surface_id,
                            w,
                            h,
                        ));
                    }
                }
                Event::MapRequest(e) => {
                    if e.window == self.wm_check_window {
                        continue;
                    }
                    let title = self.read_title(e.window)?;
                    let app_id = self.read_wm_class(e.window)?;
                    let transient_for = self.read_transient_for(e.window)?;
                    let (supports_delete_window, supports_take_focus) =
                        self.read_wm_protocols(e.window)?;
                    let (no_input, window_group) = self.read_wm_hints(e.window)?;
                    let fullscreen = self.read_net_wm_state_fullscreen(e.window)?;
                    let client_side_decorations = self.read_motif_csd(e.window)?;
                    let (min_size, max_size) = self.read_normal_hints_min_max(e.window)?;
                    let (window_type_is_popup, is_splash) = self.read_window_type(e.window)?;

                    let state = self.windows.entry(e.window).or_default();
                    state.mapped = true;
                    state.override_redirect = false;
                    state.title = title;
                    state.app_id = app_id;
                    state.transient_for = transient_for;
                    state.supports_delete_window = supports_delete_window;
                    state.supports_take_focus = supports_take_focus;
                    state.no_input = no_input;
                    state.window_group = window_group;
                    state.fullscreen = fullscreen;
                    state.client_side_decorations = client_side_decorations;
                    state.min_size = min_size;
                    state.max_size = max_size;
                    state.window_type_is_popup = window_type_is_popup;
                    state.is_splash = is_splash;

                    self.conn
                        .change_window_attributes(
                            e.window,
                            &ChangeWindowAttributesAux::new()
                                .event_mask(EventMask::PROPERTY_CHANGE),
                        )
                        .map_err(|err| format!("X11 change_window_attributes failed: {err}"))?;
                    self.conn
                        .map_window(e.window)
                        .map_err(|err| format!("X11 map_window failed: {err}"))?;
                    self.set_wm_state(e.window, 1);
                    sent_x11_request = true;

                    out.extend_from_slice(&self.try_create_role(e.window, wl_proxy));
                }
                Event::MapNotify(e) => {
                    if e.window == self.wm_check_window {
                        continue;
                    }
                    if e.override_redirect {
                        let transient_for = self.read_transient_for(e.window)?;
                        let (window_type_is_popup, is_splash) = self.read_window_type(e.window)?;
                        let geom = self.get_geometry_best_effort(e.window)?;
                        let state = self.windows.entry(e.window).or_default();
                        state.override_redirect = true;
                        state.mapped = true;
                        state.transient_for = transient_for;
                        state.window_type_is_popup = window_type_is_popup;
                        state.is_splash = is_splash;
                        if let Some(geom) = geom {
                            state.x = geom.x;
                            state.y = geom.y;
                            state.width = geom.width;
                            state.height = geom.height;
                        }
                        self.set_wm_state(e.window, 1);
                        sent_x11_request = true;
                        out.extend_from_slice(&self.try_create_role(e.window, wl_proxy));
                    }
                }
                Event::ConfigureRequest(e) => {
                    if e.window == self.wm_check_window {
                        continue;
                    }
                    let mask = u16::from(e.value_mask);
                    let is_mapped_toplevel = self
                        .windows
                        .get(&e.window)
                        .is_some_and(|w| w.mapped && w.toplevel_created);
                    let state = self.windows.entry(e.window).or_default();
                    let mut aux = ConfigureWindowAux::new();
                    if !is_mapped_toplevel && mask & u16::from(ConfigWindow::X) != 0 {
                        state.x = e.x;
                        aux = aux.x(i32::from(e.x));
                    }
                    if !is_mapped_toplevel && mask & u16::from(ConfigWindow::Y) != 0 {
                        state.y = e.y;
                        aux = aux.y(i32::from(e.y));
                    }
                    if mask & u16::from(ConfigWindow::WIDTH) != 0 {
                        state.width = e.width;
                        aux = aux.width(u32::from(e.width));
                    }
                    if mask & u16::from(ConfigWindow::HEIGHT) != 0 {
                        state.height = e.height;
                        aux = aux.height(u32::from(e.height));
                    }
                    if mask & u16::from(ConfigWindow::BORDER_WIDTH) != 0 {
                        aux = aux.border_width(u32::from(e.border_width));
                    }
                    if mask & u16::from(ConfigWindow::SIBLING) != 0 {
                        aux = aux.sibling(e.sibling);
                    }
                    if mask & u16::from(ConfigWindow::STACK_MODE) != 0 {
                        aux = aux.stack_mode(e.stack_mode);
                    }
                    self.conn
                        .configure_window(e.window, &aux)
                        .map_err(|err| format!("X11 configure_window failed: {err}"))?;
                    sent_x11_request = true;
                }
                Event::ClientMessage(e) => {
                    let data32 = e.data.as_data32();
                    if e.window == self.wm_check_window {
                        if e.type_ == self.atoms.xdnd_status
                            && let Some(ref mut active) = self.active_xdnd
                            && data32[0] == active.target_window
                        {
                            if active.dropped {
                                continue;
                            }
                            let accepted = (data32[1] & 1) != 0 && !active.mime_types.is_empty();
                            let action_atom = data32[4];
                            active.last_accepted = accepted;
                            let (dnd_actions, preferred) = if !accepted {
                                (0, 0)
                            } else {
                                let mapped = if action_atom == self.atoms.xdnd_action_move {
                                    WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE
                                } else if action_atom == self.atoms.xdnd_action_ask {
                                    WL_DATA_DEVICE_MANAGER_DND_ACTION_ASK
                                } else {
                                    WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY
                                };
                                let all_actions = WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY
                                    | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE
                                    | WL_DATA_DEVICE_MANAGER_DND_ACTION_ASK;
                                let avail = active.source_actions & all_actions;
                                let dnd_actions = if avail == 0 { mapped } else { avail };
                                let preferred = if (dnd_actions & mapped) != 0 {
                                    mapped
                                } else {
                                    dnd_actions.isolate_lowest_one()
                                };
                                (dnd_actions, preferred)
                            };
                            let mime = if accepted {
                                active.mime_types.first().map(String::as_str)
                            } else {
                                None
                            };
                            out.extend_from_slice(&wl_proxy.accept_dnd_offer(active.serial, mime));
                            out.extend_from_slice(&wl_proxy.set_dnd_actions(dnd_actions, preferred));
                        } else if e.type_ == self.atoms.xdnd_finished
                            && self.active_xdnd.as_ref().is_some_and(|active| {
                                active.dropped && data32[0] == active.target_window
                            })
                        {
                            let active = self.active_xdnd.take().expect("active_xdnd is Some");
                            let accepted = active.xdnd_version < 5 || (data32[1] & 1) != 0;
                            out.extend_from_slice(&wl_proxy.finish_dnd_offer(accepted));
                        }
                        continue;
                    }
                    if e.type_ == self.atoms.wl_surface_serial {
                        let serial = u64::from(data32[0]) | (u64::from(data32[1]) << 32);
                        if let Some(wl_surface_id) = self.pending_wayland_serials.remove(&serial) {
                            out.extend_from_slice(&self.pair_window_surface(
                                e.window,
                                wl_surface_id,
                                wl_proxy,
                            ));
                        } else {
                            let state = self.windows.entry(e.window).or_default();
                            if let Some(prev) = state.pending_serial.replace(serial) {
                                self.pending_x11_serials.remove(&prev);
                            }
                            self.pending_x11_serials.insert(serial, e.window);
                        }
                    } else if e.type_ == self.atoms.wl_surface_id {
                        let wl_surface_id = data32[0];
                        if wl_surface_id != 0 {
                            out.extend_from_slice(&self.pair_window_surface(
                                e.window,
                                wl_surface_id,
                                wl_proxy,
                            ));
                        }
                    } else if e.type_ == self.atoms.net_wm_moveresize
                        && let Some(state) = self.windows.get(&e.window)
                        && state.toplevel_created
                        && let Some(wl_surface_id) = state.wl_surface_id
                    {
                        const RESIZE_EDGES: [u32; 8] = [5, 1, 9, 8, 10, 2, 6, 4];
                        match data32[2] {
                            8 => out.extend_from_slice(&wl_proxy.start_toplevel_move(wl_surface_id)),
                            dir @ 0..=7 => {
                                let edges = RESIZE_EDGES[dir as usize];
                                out.extend_from_slice(
                                    &wl_proxy.start_toplevel_resize(wl_surface_id, edges),
                                );
                            }
                            _ => {}
                        }
                    } else if e.type_ == self.atoms.net_wm_state
                        && (data32[1] == self.atoms.net_wm_state_fullscreen
                            || data32[2] == self.atoms.net_wm_state_fullscreen)
                        && let Some(state) = self.windows.get_mut(&e.window)
                    {
                        let cur = state.fullscreen;
                        let new_fs = match data32[0] {
                            0 => false,
                            1 => true,
                            2 => !cur,
                            _ => cur,
                        };
                        state.fullscreen = new_fs;
                        let toplevel_surface = if state.toplevel_created {
                            state.wl_surface_id
                        } else {
                            None
                        };
                        self.write_net_wm_state(e.window, new_fs);
                        sent_x11_request = true;
                        if let Some(wl_surface_id) = toplevel_surface {
                            out.extend_from_slice(
                                &wl_proxy.set_toplevel_fullscreen(wl_surface_id, new_fs),
                            );
                        }
                    } else if e.type_ == self.atoms.net_active_window
                        && let Some(state) = self.windows.get(&e.window)
                        && state.toplevel_created
                        && let Some(target_sid) = state.wl_surface_id
                    {
                        let requester_sid = self
                            .active_window
                            .and_then(|aw| self.windows.get(&aw))
                            .and_then(|w| w.wl_surface_id);
                        out.extend_from_slice(&wl_proxy.activate_surface(target_sid, requester_sid));
                    }
                }
                Event::PropertyNotify(e) => {
                    if e.window == self.wm_check_window
                        && e.state == Property::NEW_VALUE
                        && let Some(kind) = self.selection_kind_for_prop(e.atom)
                        && matches!(
                            self.selection_channel(kind).active_x11_send,
                            Some(ActiveX11Send::ReadingIncr { .. })
                        )
                    {
                        let reply = self.get_property_best_effort(
                            self.wm_check_window,
                            e.atom,
                            AtomEnum::ANY.into(),
                            (MAX_CLIPBOARD_BYTES / 4) as u32,
                        )?;
                        let _ = self.conn.delete_property(self.wm_check_window, e.atom);
                        sent_x11_request = true;
                        match reply {
                            Some(reply) if !reply.value.is_empty() => {
                                let exceeded = if let Some(ActiveX11Send::ReadingIncr {
                                    buf,
                                    ..
                                }) = self.selection_channel_mut(kind).active_x11_send.as_mut()
                                {
                                    buf.extend_from_slice(&reply.value);
                                    buf.len() > MAX_CLIPBOARD_BYTES
                                } else {
                                    false
                                };
                                if exceeded {
                                    self.selection_channel_mut(kind).active_x11_send = None;
                                    if self.pump_x11_send_queue(kind) {
                                        sent_x11_request = true;
                                    }
                                }
                            }
                            other => {
                                if let Some(ActiveX11Send::ReadingIncr { fd, buf }) =
                                    self.selection_channel_mut(kind).active_x11_send.take()
                                    && other.is_some()
                                {
                                    self.clipboard_actions
                                        .push(ClipboardIoAction::WriteToWayland { fd, data: buf });
                                }
                                if self.pump_x11_send_queue(kind) {
                                    sent_x11_request = true;
                                }
                            }
                        }
                        continue;
                    }
                    if e.state == Property::DELETE
                        && let Some(mut incr) = self.outgoing_incrs.remove(&(e.window, e.atom))
                    {
                        if incr.offset < incr.data.len() {
                            let end = (incr.offset + self.incr_chunk_size()).min(incr.data.len());
                            if self
                                .conn
                                .change_property8(
                                    PropMode::REPLACE,
                                    incr.requestor,
                                    incr.property,
                                    incr.target,
                                    &incr.data[incr.offset..end],
                                )
                                .is_ok()
                            {
                                incr.offset = end;
                                self.outgoing_incrs.insert((e.window, e.atom), incr);
                            }
                        } else {
                            let _ = self.conn.change_property8(
                                PropMode::REPLACE,
                                incr.requestor,
                                incr.property,
                                incr.target,
                                &[],
                            );
                        }
                        sent_x11_request = true;
                        continue;
                    }
                    if e.window == self.root
                        || e.window == self.wm_check_window
                        || !self.windows.contains_key(&e.window)
                    {
                        continue;
                    }
                    if e.atom == self.atoms.net_wm_name || e.atom == self.atoms.wm_name {
                        let title = self.read_title(e.window)?;
                        if let Some(state) = self.windows.get_mut(&e.window) {
                            state.title = title.clone();
                            if state.toplevel_created
                                && let Some(wl_surface_id) = state.wl_surface_id
                            {
                                out.extend_from_slice(
                                    &wl_proxy.update_toplevel_title(wl_surface_id, &title),
                                );
                            }
                        }
                    } else if e.atom == self.atoms.wm_class {
                        let app_id = self.read_wm_class(e.window)?;
                        if let Some(state) = self.windows.get_mut(&e.window) {
                            state.app_id = app_id.clone();
                            if state.toplevel_created
                                && let Some(wl_surface_id) = state.wl_surface_id
                            {
                                out.extend_from_slice(
                                    &wl_proxy.update_toplevel_app_id(wl_surface_id, &app_id),
                                );
                            }
                        }
                    } else if e.atom == self.atoms.wm_protocols {
                        let (supports_delete, supports_take_focus) =
                            self.read_wm_protocols(e.window)?;
                        if let Some(state) = self.windows.get_mut(&e.window) {
                            state.supports_delete_window = supports_delete;
                            state.supports_take_focus = supports_take_focus;
                        }
                    } else if e.atom == self.atoms.wm_transient_for {
                        let transient_for = self.read_transient_for(e.window)?;
                        if let Some(state) = self.windows.get_mut(&e.window) {
                            state.transient_for = transient_for;
                        }
                    } else if e.atom == self.atoms.wm_hints {
                        let (no_input, window_group) = self.read_wm_hints(e.window)?;
                        if let Some(state) = self.windows.get_mut(&e.window) {
                            state.no_input = no_input;
                            state.window_group = window_group;
                        }
                    } else if e.atom == self.atoms.motif_wm_hints {
                        let csd = self.read_motif_csd(e.window)?;
                        if let Some(state) = self.windows.get_mut(&e.window) {
                            state.client_side_decorations = csd;
                            if state.toplevel_created
                                && let Some(wl_surface_id) = state.wl_surface_id
                            {
                                out.extend_from_slice(
                                    &wl_proxy.update_toplevel_decoration_mode(wl_surface_id, csd),
                                );
                            }
                        }
                    } else if e.atom == self.atoms.wm_normal_hints {
                        let (min_size, max_size) = self.read_normal_hints_min_max(e.window)?;
                        if let Some(state) = self.windows.get_mut(&e.window) {
                            state.min_size = min_size;
                            state.max_size = max_size;
                            if state.toplevel_created
                                && let Some(wl_surface_id) = state.wl_surface_id
                            {
                                let (eff_min, eff_max) = Self::effective_size_hints(state);
                                out.extend_from_slice(&wl_proxy.update_toplevel_size_hints(
                                    wl_surface_id,
                                    eff_min,
                                    eff_max,
                                ));
                            }
                        }
                    } else if e.atom == self.atoms.net_wm_window_type {
                        let (is_popup, is_splash) = self.read_window_type(e.window)?;
                        if let Some(state) = self.windows.get_mut(&e.window) {
                            state.window_type_is_popup = is_popup;
                            let splash_changed = state.is_splash != is_splash;
                            state.is_splash = is_splash;
                            if splash_changed
                                && state.toplevel_created
                                && let Some(wl_surface_id) = state.wl_surface_id
                            {
                                let (eff_min, eff_max) = Self::effective_size_hints(state);
                                out.extend_from_slice(&wl_proxy.update_toplevel_size_hints(
                                    wl_surface_id,
                                    eff_min,
                                    eff_max,
                                ));
                            }
                        }
                    }
                }
                Event::ReparentNotify(e) => {
                    if e.window == self.wm_check_window {
                        continue;
                    }
                    if e.parent != self.root {
                        if self.unmap_window_state(e.window, wl_proxy, &mut out) {
                            sent_x11_request = true;
                        }
                    } else {
                        let state = self.windows.entry(e.window).or_default();
                        state.x = e.x;
                        state.y = e.y;
                    }
                }
                Event::UnmapNotify(e) => {
                    if e.window == self.wm_check_window {
                        continue;
                    }
                    if self.unmap_window_state(e.window, wl_proxy, &mut out) {
                        sent_x11_request = true;
                    }
                }
                Event::DestroyNotify(e) => {
                    if e.window == self.wm_check_window {
                        continue;
                    }
                    if self
                        .active_xdnd
                        .as_ref()
                        .is_some_and(|d| d.target_window == e.window)
                    {
                        self.active_xdnd = None;
                        out.extend_from_slice(&wl_proxy.finish_dnd_offer(false));
                    }
                    self.outgoing_incrs.retain(|&(w, _), _| w != e.window);
                    if self.withdraw_focus_and_hover(e.window) {
                        sent_x11_request = true;
                    }
                    if let Some(state) = self.windows.remove(&e.window) {
                        if let Some(serial) = state.pending_serial {
                            self.pending_x11_serials.remove(&serial);
                        }
                        if let Some(wl_surface_id) = state.wl_surface_id {
                            self.surface_to_window.remove(&wl_surface_id);
                            if state.popup_created {
                                out.extend_from_slice(&wl_proxy.destroy_popup(wl_surface_id));
                            } else {
                                out.extend_from_slice(&wl_proxy.destroy_toplevel(wl_surface_id));
                            }
                        }
                    }
                }
                Event::SelectionClear(e)
                    if self.selection_kind_for_atom(e.selection).is_some() =>
                {
                    if let Some(kind) = self.selection_kind_for_atom(e.selection) {
                        self.selection_channel_mut(kind).owns_x11 = false;
                    }
                }
                Event::XfixesSelectionNotify(e)
                    if self.selection_kind_for_atom(e.selection).is_some() =>
                {
                    let Some(kind) = self.selection_kind_for_atom(e.selection) else {
                        continue;
                    };
                    if e.owner == self.wm_check_window {
                        continue;
                    }
                    let (selection_atom, prop_atom) = self.selection_atoms(kind);
                    let ch = self.selection_channel_mut(kind);
                    ch.owns_x11 = false;
                    ch.active_x11_send = None;
                    ch.queued_x11_sends.clear();
                    if e.owner == x11rb::NONE {
                        ch.x11_targets.clear();
                        out.extend_from_slice(&wl_proxy.clear_selection(kind));
                    } else {
                        let _ = self.conn.convert_selection(
                            self.wm_check_window,
                            selection_atom,
                            self.atoms.targets,
                            prop_atom,
                            x11rb::CURRENT_TIME,
                        );
                        sent_x11_request = true;
                    }
                }
                Event::SelectionNotify(e)
                    if e.requestor == self.wm_check_window
                        && self.selection_kind_for_atom(e.selection).is_some() =>
                {
                    let Some(kind) = self.selection_kind_for_atom(e.selection) else {
                        continue;
                    };
                    if e.target == self.atoms.targets {
                        if e.property != x11rb::NONE {
                            let reply = self.get_property_best_effort(
                                self.wm_check_window,
                                e.property,
                                AtomEnum::ATOM.into(),
                                1024,
                            )?;
                            let _ = self.conn.delete_property(self.wm_check_window, e.property);
                            sent_x11_request = true;
                            if let Some(reply) = reply {
                                let targets: Vec<Atom> = reply
                                    .value32()
                                    .map(|it| it.collect())
                                    .unwrap_or_default();
                                self.selection_channel_mut(kind).x11_targets = targets.clone();
                                let mimes = self.x11_targets_to_mimes(&targets)?;
                                if !mimes.is_empty() {
                                    out.extend_from_slice(&wl_proxy.set_selection(kind, &mimes));
                                }
                            }
                        }
                    } else if matches!(
                        self.selection_channel(kind).active_x11_send,
                        Some(ActiveX11Send::WaitingNotify { target, .. }) if target == e.target
                    ) {
                        let Some(ActiveX11Send::WaitingNotify { fd, .. }) =
                            self.selection_channel_mut(kind).active_x11_send.take()
                        else {
                            unreachable!();
                        };
                        if e.property != x11rb::NONE {
                            let reply = self.get_property_best_effort(
                                self.wm_check_window,
                                e.property,
                                AtomEnum::ANY.into(),
                                (MAX_CLIPBOARD_BYTES / 4) as u32,
                            )?;
                            let _ = self.conn.delete_property(self.wm_check_window, e.property);
                            sent_x11_request = true;
                            if let Some(reply) = reply {
                                if reply.type_ == self.atoms.incr {
                                    self.selection_channel_mut(kind).active_x11_send =
                                        Some(ActiveX11Send::ReadingIncr {
                                            fd,
                                            buf: Vec::new(),
                                        });
                                } else {
                                    self.clipboard_actions
                                        .push(ClipboardIoAction::WriteToWayland {
                                            fd,
                                            data: reply.value,
                                        });
                                    if self.pump_x11_send_queue(kind) {
                                        sent_x11_request = true;
                                    }
                                }
                            } else if self.pump_x11_send_queue(kind) {
                                sent_x11_request = true;
                            }
                        } else if self.pump_x11_send_queue(kind) {
                            sent_x11_request = true;
                        }
                    }
                }
                Event::SelectionRequest(e) if e.selection == self.atoms.xdnd_selection => {
                    let prop = if e.property == x11rb::NONE {
                        e.target
                    } else {
                        e.property
                    };
                    let Some(ref active) = self.active_xdnd else {
                        self.send_selection_notify(
                            e.time,
                            e.requestor,
                            e.selection,
                            e.target,
                            x11rb::NONE,
                        );
                        sent_x11_request = true;
                        continue;
                    };
                    if e.target == self.atoms.targets {
                        let reply_prop = if self
                            .conn
                            .change_property32(
                                PropMode::REPLACE,
                                e.requestor,
                                prop,
                                AtomEnum::ATOM,
                                &active.target_atoms,
                            )
                            .is_ok()
                        {
                            prop
                        } else {
                            x11rb::NONE
                        };
                        self.send_selection_notify(
                            e.time,
                            e.requestor,
                            e.selection,
                            e.target,
                            reply_prop,
                        );
                        sent_x11_request = true;
                    } else if let Some(mime_type) =
                        self.resolve_wayland_mime_for_target_in(&active.mime_types, e.target)?
                    {
                        self.clipboard_actions
                            .push(ClipboardIoAction::ReceiveDndFromWayland {
                                mime_type,
                                paste: PendingX11Paste {
                                    requestor: e.requestor,
                                    selection: e.selection,
                                    target: e.target,
                                    property: prop,
                                    time: e.time,
                                },
                            });
                    } else {
                        self.send_selection_notify(
                            e.time,
                            e.requestor,
                            e.selection,
                            e.target,
                            x11rb::NONE,
                        );
                        sent_x11_request = true;
                    }
                }
                Event::SelectionRequest(e)
                    if self.selection_kind_for_atom(e.selection).is_some() =>
                {
                    let Some(kind) = self.selection_kind_for_atom(e.selection) else {
                        continue;
                    };
                    let prop = if e.property == x11rb::NONE {
                        e.target
                    } else {
                        e.property
                    };
                    if !self.selection_channel(kind).owns_x11 {
                        self.send_selection_notify(
                            e.time,
                            e.requestor,
                            e.selection,
                            e.target,
                            x11rb::NONE,
                        );
                        sent_x11_request = true;
                    } else if e.target == self.atoms.targets {
                        let target_atoms = self.wayland_mimes_to_x11_targets(kind);
                        let reply_prop = if self
                            .conn
                            .change_property32(
                                PropMode::REPLACE,
                                e.requestor,
                                prop,
                                AtomEnum::ATOM,
                                &target_atoms,
                            )
                            .is_ok()
                        {
                            prop
                        } else {
                            x11rb::NONE
                        };
                        self.send_selection_notify(
                            e.time,
                            e.requestor,
                            e.selection,
                            e.target,
                            reply_prop,
                        );
                        sent_x11_request = true;
                    } else if e.target == self.atoms.timestamp {
                        let reply_prop = if self
                            .conn
                            .change_property32(
                                PropMode::REPLACE,
                                e.requestor,
                                prop,
                                AtomEnum::INTEGER,
                                &[0],
                            )
                            .is_ok()
                        {
                            prop
                        } else {
                            x11rb::NONE
                        };
                        self.send_selection_notify(
                            e.time,
                            e.requestor,
                            e.selection,
                            e.target,
                            reply_prop,
                        );
                        sent_x11_request = true;
                    } else if let Some(mime_type) =
                        self.resolve_wayland_mime_for_target(kind, e.target)?
                    {
                        self.clipboard_actions
                            .push(ClipboardIoAction::ReceiveFromWayland {
                                kind,
                                mime_type,
                                paste: PendingX11Paste {
                                    requestor: e.requestor,
                                    selection: e.selection,
                                    target: e.target,
                                    property: prop,
                                    time: e.time,
                                },
                            });
                    } else {
                        self.send_selection_notify(
                            e.time,
                            e.requestor,
                            e.selection,
                            e.target,
                            x11rb::NONE,
                        );
                        sent_x11_request = true;
                    }
                }
                // Per-window async X11 errors (e.g., BadWindow for an already-closed window)
                // and unhandled X11 events are ignored so they never tear down the session.
                _ => {}
            }
        }

        if sent_x11_request {
            self.conn
                .flush()
                .map_err(|e| format!("X11 flush failed: {e}"))?;
        }

        Ok(out)
    }

    fn set_wm_state(&self, window: Window, state: u32) {
        let _ = self.conn.change_property32(
            PropMode::REPLACE,
            window,
            self.atoms.wm_state,
            self.atoms.wm_state,
            &[state, 0],
        );
    }

    fn focus_window(&mut self, win: Window) {
        self.active_window = Some(win);
        self.focus_history.retain(|&w| w != win);
        self.focus_history.push(win);
        let (no_input, supports_take_focus) = self
            .windows
            .get(&win)
            .map_or((false, false), |w| (w.no_input, w.supports_take_focus));
        if !no_input {
            let _ = self
                .conn
                .set_input_focus(InputFocus::POINTER_ROOT, win, x11rb::CURRENT_TIME);
        }
        let _ = self.conn.change_property32(
            PropMode::REPLACE,
            self.root,
            self.atoms.net_active_window,
            AtomEnum::WINDOW,
            &[win],
        );
        if supports_take_focus {
            let msg = ClientMessageEvent::new(
                32,
                win,
                self.atoms.wm_protocols,
                [
                    self.atoms.wm_take_focus,
                    x11rb::CURRENT_TIME,
                    0,
                    0,
                    0,
                ],
            );
            let _ = self.conn.send_event(false, win, EventMask::NO_EVENT, msg);
        }
    }

    fn withdraw_focus_and_hover(&mut self, win: Window) -> bool {
        if self.hovered_window == Some(win) {
            self.hovered_window = None;
        }
        self.focus_history.retain(|&w| w != win);
        if self.active_window != Some(win) {
            return false;
        }
        let fallback = self.focus_history.iter().rev().copied().find(|&w| {
            self.windows
                .get(&w)
                .is_some_and(|st| st.mapped && st.toplevel_created)
        });
        if let Some(fb) = fallback {
            self.focus_window(fb);
        } else {
            self.active_window = None;
            let _ = self.conn.change_property32(
                PropMode::REPLACE,
                self.root,
                self.atoms.net_active_window,
                AtomEnum::WINDOW,
                &[x11rb::NONE],
            );
        }
        true
    }

    fn unmap_window_state(
        &mut self,
        win: Window,
        wl_proxy: &mut WlProxyState,
        out: &mut Vec<u8>,
    ) -> bool {
        self.withdraw_focus_and_hover(win);
        self.set_wm_state(win, 0);
        if let Some(state) = self.windows.get_mut(&win) {
            state.mapped = false;
            state.toplevel_created = false;
            state.popup_parent = None;
            state.last_configured_geom = None;
            let was_popup = std::mem::take(&mut state.popup_created);
            if let Some(serial) = state.pending_serial.take() {
                self.pending_x11_serials.remove(&serial);
            }
            if let Some(wl_surface_id) = state.wl_surface_id.take() {
                self.surface_to_window.remove(&wl_surface_id);
                if was_popup {
                    out.extend_from_slice(&wl_proxy.destroy_popup(wl_surface_id));
                } else {
                    out.extend_from_slice(&wl_proxy.destroy_toplevel(wl_surface_id));
                }
            }
        }
        true
    }

    fn pair_window_surface(
        &mut self,
        win: Window,
        wl_surface_id: u32,
        wl_proxy: &mut WlProxyState,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(old_win) = self.surface_to_window.insert(wl_surface_id, win)
            && old_win != win
            && let Some(old_state) = self.windows.get_mut(&old_win)
            && old_state.wl_surface_id == Some(wl_surface_id)
        {
            old_state.wl_surface_id = None;
            old_state.toplevel_created = false;
            old_state.popup_created = false;
            old_state.popup_parent = None;
            old_state.last_configured_geom = None;
        }

        let state = self.windows.entry(win).or_default();
        if let Some(serial) = state.pending_serial.take() {
            self.pending_x11_serials.remove(&serial);
        }
        if let Some(prev_surface) = state.wl_surface_id.replace(wl_surface_id)
            && prev_surface != wl_surface_id
        {
            self.surface_to_window.remove(&prev_surface);
            if state.popup_created {
                out.extend_from_slice(&wl_proxy.destroy_popup(prev_surface));
                state.popup_created = false;
                state.popup_parent = None;
                state.last_configured_geom = None;
            } else if state.toplevel_created {
                out.extend_from_slice(&wl_proxy.destroy_toplevel(prev_surface));
                state.toplevel_created = false;
            }
        }

        out.extend_from_slice(&self.try_create_role(win, wl_proxy));
        out
    }

    fn try_create_role(&mut self, win: Window, wl_proxy: &mut WlProxyState) -> Vec<u8> {
        let Some(state) = self.windows.get(&win) else {
            return Vec::new();
        };
        if !state.mapped || state.toplevel_created || state.popup_created {
            return Vec::new();
        }
        let Some(wl_surface_id) = state.wl_surface_id else {
            return Vec::new();
        };

        let wants_popup = state.override_redirect || state.window_type_is_popup;
        if wants_popup {
            let resolve_any_parent = |pw: Window| -> Option<(Window, u32, i16, i16)> {
                if pw == win {
                    return None;
                }
                let p = self.windows.get(&pw)?;
                if p.toplevel_created || p.popup_created {
                    p.wl_surface_id.map(|sid| (pw, sid, p.x, p.y))
                } else {
                    None
                }
            };
            let resolve_toplevel_parent = |pw: Window| -> Option<(Window, u32, i16, i16)> {
                if pw == win {
                    return None;
                }
                let p = self.windows.get(&pw)?;
                if p.toplevel_created {
                    p.wl_surface_id.map(|sid| (pw, sid, p.x, p.y))
                } else {
                    None
                }
            };
            if let Some((parent_win, parent_surface_id, parent_x, parent_y)) = state
                .transient_for
                .and_then(resolve_any_parent)
                .or_else(|| self.hovered_window.and_then(resolve_any_parent))
                .or_else(|| self.active_window.and_then(resolve_toplevel_parent))
            {
                let rel_x = i32::from(state.x) - i32::from(parent_x);
                let rel_y = i32::from(state.y) - i32::from(parent_y);
                let width = i32::from(state.width);
                let height = i32::from(state.height);
                let mut bytes = wl_proxy.create_popup(
                    wl_surface_id,
                    parent_surface_id,
                    rel_x,
                    rel_y,
                    width,
                    height,
                );
                if !bytes.is_empty()
                    && let Some(state) = self.windows.get_mut(&win)
                {
                    state.popup_created = true;
                    state.popup_parent = Some(parent_win);
                    bytes.extend_from_slice(&wl_proxy.update_surface_viewport(
                        wl_surface_id,
                        i32::from(state.width),
                        i32::from(state.height),
                    ));
                }
                return bytes;
            }
        }

        let parent_surface_id = state
            .transient_for
            .and_then(|parent_win| self.windows.get(&parent_win).and_then(|p| p.wl_surface_id));
        let group_state = state.window_group.and_then(|gw| self.windows.get(&gw));
        let title = if state.title.is_empty() {
            group_state.map(|g| g.title.clone()).unwrap_or_default()
        } else {
            state.title.clone()
        };
        let app_id = if state.app_id.is_empty() {
            group_state.map(|g| g.app_id.clone()).unwrap_or_default()
        } else {
            state.app_id.clone()
        };
        let client_side_decorations = state.client_side_decorations;
        let fullscreen = state.fullscreen;
        let (min_size, max_size) = Self::effective_size_hints(state);

        let params = ToplevelParams {
            title: &title,
            app_id: &app_id,
            parent_surface_id,
            client_side_decorations,
            min_size,
            max_size,
        };
        let mut bytes = wl_proxy.create_toplevel(wl_surface_id, &params);
        if !bytes.is_empty()
            && let Some(state) = self.windows.get_mut(&win)
        {
            state.toplevel_created = true;
            if fullscreen {
                bytes.extend_from_slice(&wl_proxy.set_toplevel_fullscreen(wl_surface_id, true));
            }
            bytes.extend_from_slice(&wl_proxy.update_surface_viewport(
                wl_surface_id,
                i32::from(state.width),
                i32::from(state.height),
            ));
        }
        bytes
    }

    fn send_selection_notify(
        &self,
        time: u32,
        requestor: Window,
        selection: Atom,
        target: Atom,
        property: Atom,
    ) {
        let ev = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time,
            requestor,
            selection,
            target,
            property,
        };
        let _ = self
            .conn
            .send_event(false, requestor, EventMask::NO_EVENT, ev);
    }

    fn get_atom_name_best_effort(&self, atom: Atom) -> Result<Option<String>, String> {
        if atom == x11rb::NONE {
            return Ok(None);
        }
        let cookie = self
            .conn
            .get_atom_name(atom)
            .map_err(|e| format!("X11 get_atom_name send failed: {e}"))?;
        match cookie.reply() {
            Ok(reply) => Ok(Some(String::from_utf8_lossy(&reply.name).into_owned())),
            Err(ReplyError::X11Error(_)) => Ok(None),
            Err(ReplyError::ConnectionError(e)) => {
                Err(format!("X11 get_atom_name connection error: {e}"))
            }
        }
    }

    fn x11_targets_to_mimes(&self, targets: &[Atom]) -> Result<Vec<String>, String> {
        let mut mimes = Vec::new();
        let mut push_unique = |mime: String| {
            if !mimes.contains(&mime) {
                mimes.push(mime);
            }
        };
        for &atom in targets {
            if atom == self.atoms.targets
                || atom == self.atoms.multiple
                || atom == self.atoms.save_targets
                || atom == self.atoms.timestamp
                || atom == self.atoms.incr
            {
                continue;
            }
            if atom == self.atoms.utf8_string {
                push_unique("text/plain;charset=utf-8".to_string());
                push_unique("text/plain".to_string());
            } else if atom == self.atoms.string
                || atom == Atom::from(AtomEnum::STRING)
                || atom == self.atoms.text
            {
                push_unique("text/plain".to_string());
            } else if let Some(name) = self.get_atom_name_best_effort(atom)?
                && name.contains('/')
            {
                push_unique(name);
            }
        }
        Ok(mimes)
    }

    fn wayland_mimes_to_x11_targets(&self, kind: SelectionKind) -> Vec<Atom> {
        self.wayland_mimes_to_x11_targets_for(&self.selection_channel(kind).wayland_offer_mimes, true)
    }

    fn wayland_mimes_to_x11_targets_for(
        &self,
        offer_mimes: &[String],
        include_meta: bool,
    ) -> Vec<Atom> {
        let mut target_atoms = if include_meta {
            vec![self.atoms.targets, self.atoms.timestamp]
        } else {
            Vec::new()
        };
        let has_plain_text = offer_mimes
            .iter()
            .any(|m| m == "text/plain" || m == "text/plain;charset=utf-8");
        if has_plain_text {
            for atom in [self.atoms.utf8_string, self.atoms.string, self.atoms.text] {
                if !target_atoms.contains(&atom) {
                    target_atoms.push(atom);
                }
            }
        }
        for mime in offer_mimes {
            if mime == "text/plain" || mime == "text/plain;charset=utf-8" {
                continue;
            }
            if let Ok(cookie) = self.conn.intern_atom(false, mime.as_bytes())
                && let Ok(reply) = cookie.reply()
                && reply.atom != x11rb::NONE
                && !target_atoms.contains(&reply.atom)
            {
                target_atoms.push(reply.atom);
            }
        }
        target_atoms
    }

    fn resolve_wayland_mime_for_target(
        &self,
        kind: SelectionKind,
        target: Atom,
    ) -> Result<Option<String>, String> {
        self.resolve_wayland_mime_for_target_in(
            &self.selection_channel(kind).wayland_offer_mimes,
            target,
        )
    }

    fn resolve_wayland_mime_for_target_in(
        &self,
        offer_mimes: &[String],
        target: Atom,
    ) -> Result<Option<String>, String> {
        if target == self.atoms.utf8_string
            || target == self.atoms.string
            || target == Atom::from(AtomEnum::STRING)
            || target == self.atoms.text
        {
            if offer_mimes.iter().any(|m| m == "text/plain;charset=utf-8") {
                return Ok(Some("text/plain;charset=utf-8".to_string()));
            }
            if offer_mimes.iter().any(|m| m == "text/plain") {
                return Ok(Some("text/plain".to_string()));
            }
            return Ok(None);
        }
        let Some(name) = self.get_atom_name_best_effort(target)? else {
            return Ok(None);
        };
        Ok(offer_mimes.iter().find(|m| *m == &name).cloned())
    }

    fn get_geometry_best_effort(&self, window: Window) -> Result<Option<GetGeometryReply>, String> {
        let cookie = self
            .conn
            .get_geometry(window)
            .map_err(|e| format!("X11 get_geometry send failed: {e}"))?;
        match cookie.reply() {
            Ok(reply) => Ok(Some(reply)),
            Err(ReplyError::X11Error(_)) => Ok(None),
            Err(ReplyError::ConnectionError(e)) => {
                Err(format!("X11 get_geometry connection error: {e}"))
            }
        }
    }

    fn get_property_best_effort(
        &self,
        window: Window,
        property: Atom,
        type_: Atom,
        long_length: u32,
    ) -> Result<Option<GetPropertyReply>, String> {
        let cookie = self
            .conn
            .get_property(false, window, property, type_, 0, long_length)
            .map_err(|e| format!("X11 get_property send failed: {e}"))?;
        match cookie.reply() {
            Ok(reply) if reply.type_ == 0 => Ok(None),
            Ok(reply) => Ok(Some(reply)),
            Err(ReplyError::X11Error(_)) => Ok(None),
            Err(ReplyError::ConnectionError(e)) => {
                Err(format!("X11 get_property connection error: {e}"))
            }
        }
    }

    fn read_title(&self, window: Window) -> Result<String, String> {
        if let Some(reply) =
            self.get_property_best_effort(window, self.atoms.net_wm_name, AtomEnum::ANY.into(), 1024)?
            && !reply.value.is_empty()
        {
            return Ok(decode_text_property(&reply.value));
        }
        if let Some(reply) =
            self.get_property_best_effort(window, self.atoms.wm_name, AtomEnum::ANY.into(), 1024)?
            && !reply.value.is_empty()
        {
            return Ok(decode_text_property(&reply.value));
        }
        Ok(String::new())
    }

    fn read_wm_class(&self, window: Window) -> Result<String, String> {
        if let Some(reply) =
            self.get_property_best_effort(window, self.atoms.wm_class, AtomEnum::ANY.into(), 256)?
        {
            return Ok(decode_wm_class(&reply.value));
        }
        Ok(String::new())
    }

    fn read_transient_for(&self, window: Window) -> Result<Option<Window>, String> {
        let Some(reply) = self.get_property_best_effort(
            window,
            self.atoms.wm_transient_for,
            AtomEnum::WINDOW.into(),
            1,
        )?
        else {
            return Ok(None);
        };
        Ok(reply
            .value32()
            .and_then(|mut it| it.next())
            .filter(|&w| w != 0))
    }

    fn read_wm_protocols(&self, window: Window) -> Result<(bool, bool), String> {
        let Some(reply) = self.get_property_best_effort(
            window,
            self.atoms.wm_protocols,
            AtomEnum::ATOM.into(),
            64,
        )?
        else {
            return Ok((false, false));
        };
        let mut supports_delete = false;
        let mut supports_take_focus = false;
        if let Some(iter) = reply.value32() {
            for atom in iter {
                if atom == self.atoms.wm_delete_window {
                    supports_delete = true;
                } else if atom == self.atoms.wm_take_focus {
                    supports_take_focus = true;
                }
            }
        }
        Ok((supports_delete, supports_take_focus))
    }

    fn read_wm_hints(&self, window: Window) -> Result<(bool, Option<Window>), String> {
        let Some(reply) = self.get_property_best_effort(
            window,
            self.atoms.wm_hints,
            AtomEnum::ANY.into(),
            9,
        )?
        else {
            return Ok((false, None));
        };
        if reply.format != 32 || reply.value.len() < 8 {
            return Ok((false, None));
        }
        let Some(iter) = reply.value32() else {
            return Ok((false, None));
        };
        let vals: Vec<u32> = iter.take(9).collect();
        if vals.len() < 2 {
            return Ok((false, None));
        }
        let flags = vals[0];
        let no_input = (flags & 1 != 0) && vals[1] == 0;
        let window_group =
            if reply.value.len() >= 36 && vals.len() >= 9 && (flags & (1 << 6) != 0) && vals[8] != 0
            {
                Some(vals[8])
            } else {
                None
            };
        Ok((no_input, window_group))
    }

    fn read_net_wm_state_fullscreen(&self, window: Window) -> Result<bool, String> {
        let Some(reply) = self.get_property_best_effort(
            window,
            self.atoms.net_wm_state,
            AtomEnum::ATOM.into(),
            64,
        )?
        else {
            return Ok(false);
        };
        let Some(mut iter) = reply.value32() else {
            return Ok(false);
        };
        Ok(iter.any(|atom| atom == self.atoms.net_wm_state_fullscreen))
    }

    fn write_net_wm_state(&self, window: Window, fullscreen: bool) {
        let atoms: &[Atom] = if fullscreen {
            std::slice::from_ref(&self.atoms.net_wm_state_fullscreen)
        } else {
            &[]
        };
        let _ = self.conn.change_property32(
            PropMode::REPLACE,
            window,
            self.atoms.net_wm_state,
            AtomEnum::ATOM,
            atoms,
        );
    }

    fn read_motif_csd(&self, window: Window) -> Result<bool, String> {
        let Some(reply) = self.get_property_best_effort(
            window,
            self.atoms.motif_wm_hints,
            AtomEnum::ANY.into(),
            5,
        )?
        else {
            return Ok(false);
        };
        if reply.format != 32 || reply.value.len() < 12 {
            return Ok(false);
        }
        let Some(mut iter) = reply.value32() else {
            return Ok(false);
        };
        let flags = iter.next().unwrap_or(0);
        let _functions = iter.next().unwrap_or(0);
        let decorations = iter.next().unwrap_or(0);
        Ok((flags & 2) != 0 && decorations == 0)
    }

    fn read_normal_hints_min_max(&self, window: Window) -> Result<((i32, i32), (i32, i32)), String> {
        let Some(reply) = self.get_property_best_effort(
            window,
            self.atoms.wm_normal_hints,
            AtomEnum::ANY.into(),
            18,
        )?
        else {
            return Ok(((0, 0), (0, 0)));
        };
        if reply.format != 32 || reply.value.len() < 36 {
            return Ok(((0, 0), (0, 0)));
        }
        let Some(iter) = reply.value32() else {
            return Ok(((0, 0), (0, 0)));
        };
        let vals: Vec<u32> = iter.take(9).collect();
        if vals.len() < 9 {
            return Ok(((0, 0), (0, 0)));
        }
        let flags = vals[0];
        let min_size = if flags & (1 << 4) != 0 {
            ((vals[5] as i32).max(0), (vals[6] as i32).max(0))
        } else {
            (0, 0)
        };
        let max_size = if flags & (1 << 5) != 0 {
            ((vals[7] as i32).max(0), (vals[8] as i32).max(0))
        } else {
            (0, 0)
        };
        Ok((min_size, max_size))
    }

    fn read_window_type(&self, window: Window) -> Result<(bool, bool), String> {
        let Some(reply) = self.get_property_best_effort(
            window,
            self.atoms.net_wm_window_type,
            AtomEnum::ATOM.into(),
            64,
        )?
        else {
            return Ok((false, false));
        };
        let Some(iter) = reply.value32() else {
            return Ok((false, false));
        };
        let mut is_popup = false;
        let mut is_splash = false;
        for atom in iter {
            if atom == self.atoms.net_wm_window_type_menu
                || atom == self.atoms.net_wm_window_type_popup_menu
                || atom == self.atoms.net_wm_window_type_dropdown_menu
                || atom == self.atoms.net_wm_window_type_tooltip
                || atom == self.atoms.net_wm_window_type_combo
                || atom == self.atoms.net_wm_window_type_dnd
            {
                is_popup = true;
            } else if atom == self.atoms.net_wm_window_type_splash {
                is_splash = true;
            }
        }
        Ok((is_popup, is_splash))
    }

    fn effective_size_hints(state: &X11WindowState) -> ((i32, i32), (i32, i32)) {
        if state.is_splash && state.width > 0 && state.height > 0 {
            let fixed = (i32::from(state.width), i32::from(state.height));
            (fixed, fixed)
        } else {
            (state.min_size, state.max_size)
        }
    }
}

fn decode_text_property(bytes: &[u8]) -> String {
    let prefix = bytes.split(|&b| b == 0).next().unwrap_or(&[]);
    String::from_utf8_lossy(prefix).into_owned()
}

fn decode_wm_class(bytes: &[u8]) -> String {
    let mut parts = bytes
        .split(|&b| b == 0)
        .filter(|segment| !segment.is_empty());
    let instance = parts.next();
    let class = parts.next();
    match class.or(instance) {
        Some(raw) => String::from_utf8_lossy(raw).into_owned(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::io::IoSlice;

    use x11rb::connection::{
        BufWithFds, Connection, DiscardMode, RawEventAndSeqNumber, ReplyOrError,
        RequestConnection, RequestKind, SequenceNumber,
    };
    use x11rb::cookie::{Cookie, CookieWithFds, VoidCookie};
    use x11rb::errors::{ConnectionError, ParseError, ReplyOrIdError};
    use x11rb::extension_manager::ExtensionManager;
    use x11rb::protocol::composite;
    use x11rb::protocol::xfixes;
    use x11rb::protocol::Event;
    use x11rb::protocol::xproto::{
        Atom, ClientMessageData, ClientMessageEvent, ConfigWindow, ConfigureNotifyEvent,
        ConfigureRequestEvent, CreateNotifyEvent, DestroyNotifyEvent, MapNotifyEvent,
        MapRequestEvent, Property, PropertyNotifyEvent, ReparentNotifyEvent, Screen,
        SelectionClearEvent, SelectionNotifyEvent, SelectionRequestEvent, Setup, StackMode,
        UnmapNotifyEvent, Window, SELECTION_CLEAR_EVENT, SELECTION_NOTIFY_EVENT,
        SELECTION_REQUEST_EVENT,
    };
    use x11rb::utils::RawFdContainer;
    use x11rb::x11_utils::{ExtInfoProvider, ExtensionInformation, TryParse, TryParseFd, X11Error};

    use super::*;
    use crate::wire::{
        WlMsg, encode_wl_message, parse_wl_messages, put_i32, put_string, put_u32, read_i32,
        read_string, read_u32,
    };
    use crate::wl_proxy::{
        WL_DATA_DEVICE_EVT_DATA_OFFER, WL_DATA_DEVICE_EVT_DROP, WL_DATA_DEVICE_EVT_ENTER,
        WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY, WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE,
        WL_DATA_DEVICE_MANAGER_REQ_CREATE_DATA_SOURCE, WL_DATA_DEVICE_REQ_SET_SELECTION,
        WL_DATA_OFFER_EVT_OFFER, WL_DATA_OFFER_EVT_SOURCE_ACTIONS, WL_DATA_OFFER_REQ_ACCEPT,
        WL_DATA_OFFER_REQ_DESTROY, WL_DATA_OFFER_REQ_FINISH, WL_DATA_OFFER_REQ_SET_ACTIONS,
        WL_DATA_SOURCE_REQ_OFFER, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY,
        WL_KEYBOARD_EVT_ENTER, WL_POINTER_EVT_BUTTON, WL_REGISTRY_EVT_GLOBAL,
        WL_REGISTRY_REQ_BIND, WL_SEAT_REQ_GET_KEYBOARD, WL_SEAT_REQ_GET_POINTER,
        WL_SURFACE_REQ_ATTACH, WL_SURFACE_REQ_COMMIT, WlProxyEvent, XDG_POPUP_REQ_DESTROY,
        XDG_POPUP_REQ_REPOSITION, XDG_POSITIONER_REQ_DESTROY,
        XDG_POSITIONER_REQ_SET_ANCHOR_RECT, XDG_POSITIONER_REQ_SET_SIZE, XDG_SURFACE_REQ_DESTROY,
        XDG_SURFACE_REQ_GET_POPUP, XDG_SURFACE_REQ_GET_TOPLEVEL, XDG_TOPLEVEL_REQ_DESTROY,
        XDG_TOPLEVEL_REQ_MOVE, XDG_TOPLEVEL_REQ_RESIZE, XDG_TOPLEVEL_REQ_SET_APP_ID,
        XDG_TOPLEVEL_REQ_SET_FULLSCREEN, XDG_TOPLEVEL_REQ_SET_MAX_SIZE,
        XDG_TOPLEVEL_REQ_SET_MIN_SIZE, XDG_TOPLEVEL_REQ_SET_PARENT, XDG_TOPLEVEL_REQ_SET_TITLE,
        XDG_TOPLEVEL_REQ_UNSET_FULLSCREEN, XDG_ACTIVATION_TOKEN_V1_REQ_COMMIT,
        XDG_ACTIVATION_V1_REQ_GET_ACTIVATION_TOKEN, XDG_WM_BASE_REQ_CREATE_POSITIONER,
        XDG_WM_BASE_REQ_GET_XDG_SURFACE, ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE,
        ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE, ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE,
        ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_REQ_CREATE_SOURCE,
        ZWP_PRIMARY_SELECTION_DEVICE_V1_REQ_SET_SELECTION,
    };

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        opcode: u8,
        bytes: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    struct MockProp {
        format: u8,
        type_: Atom,
        value: Vec<u8>,
    }

    struct MockState {
        next_seq: SequenceNumber,
        next_id: u32,
        next_atom: Atom,
        atoms: HashMap<String, Atom>,
        atom_names: HashMap<Atom, String>,
        props: HashMap<(Window, Atom), MockProp>,
        error_props: HashMap<(Window, Atom), u8>,
        geometries: HashMap<Window, (i16, i16, u16, u16)>,
        replies: HashMap<SequenceNumber, ReplyOrError<Vec<u8>, Vec<u8>>>,
        events: VecDeque<Vec<u8>>,
        requests: Vec<RecordedRequest>,
        flushes: usize,
        reject_root_mask: bool,
        composite_opcode: Option<u8>,
        xfixes_ext: Option<ExtensionInformation>,
        max_request_bytes: usize,
    }

    struct MockExtInfo {
        xfixes_ext: Option<ExtensionInformation>,
    }

    impl ExtInfoProvider for MockExtInfo {
        fn get_from_major_opcode(&self, major_opcode: u8) -> Option<(&str, ExtensionInformation)> {
            self.xfixes_ext
                .filter(|ext| ext.major_opcode == major_opcode)
                .map(|ext| (xfixes::X11_EXTENSION_NAME, ext))
        }

        fn get_from_event_code(&self, event_code: u8) -> Option<(&str, ExtensionInformation)> {
            self.xfixes_ext
                .filter(|ext| {
                    event_code >= ext.first_event && event_code < ext.first_event.saturating_add(2)
                })
                .map(|ext| (xfixes::X11_EXTENSION_NAME, ext))
        }

        fn get_from_error_code(&self, _error_code: u8) -> Option<(&str, ExtensionInformation)> {
            None
        }
    }

    struct MockX11Connection {
        setup: Setup,
        state: RefCell<MockState>,
    }

    impl MockX11Connection {
        fn new(root: Window) -> Self {
            let screen = Screen {
                root,
                default_colormap: 1,
                white_pixel: 0x00FF_FFFF,
                black_pixel: 0,
                current_input_masks: EventMask::NO_EVENT,
                width_in_pixels: 1920,
                height_in_pixels: 1080,
                width_in_millimeters: 500,
                height_in_millimeters: 280,
                min_installed_maps: 1,
                max_installed_maps: 1,
                root_visual: 1,
                backing_stores: x11rb::protocol::xproto::BackingStore::NOT_USEFUL,
                save_unders: false,
                root_depth: 24,
                allowed_depths: vec![],
            };
            let setup = Setup {
                status: 1,
                protocol_major_version: 11,
                protocol_minor_version: 0,
                length: 0,
                release_number: 0,
                resource_id_base: 0x0020_0000,
                resource_id_mask: 0x001F_FFFF,
                motion_buffer_size: 0,
                maximum_request_length: u16::MAX,
                image_byte_order: x11rb::protocol::xproto::ImageOrder::LSB_FIRST,
                bitmap_format_bit_order: x11rb::protocol::xproto::ImageOrder::LSB_FIRST,
                bitmap_format_scanline_unit: 32,
                bitmap_format_scanline_pad: 32,
                min_keycode: 8,
                max_keycode: 255,
                vendor: b"mock".to_vec(),
                pixmap_formats: vec![],
                roots: vec![screen],
            };
            Self {
                setup,
                state: RefCell::new(MockState {
                    next_seq: 1,
                    next_id: 0x0020_0001,
                    next_atom: 100,
                    atoms: HashMap::new(),
                    atom_names: HashMap::new(),
                    props: HashMap::new(),
                    error_props: HashMap::new(),
                    geometries: HashMap::new(),
                    replies: HashMap::new(),
                    events: VecDeque::new(),
                    requests: Vec::new(),
                    flushes: 0,
                    reject_root_mask: false,
                    composite_opcode: None,
                    xfixes_ext: None,
                    max_request_bytes: 262_144,
                }),
            }
        }

        fn push_event(&self, bytes: [u8; 32]) {
            self.state.borrow_mut().events.push_back(bytes.to_vec());
        }

        fn set_prop_bytes(&self, win: Window, prop: Atom, type_: Atom, data: &[u8]) {
            self.state.borrow_mut().props.insert(
                (win, prop),
                MockProp {
                    format: 8,
                    type_,
                    value: data.to_vec(),
                },
            );
        }

        fn set_prop_u32(&self, win: Window, prop: Atom, type_: Atom, vals: &[u32]) {
            let mut bytes = Vec::with_capacity(vals.len() * 4);
            for v in vals {
                bytes.extend_from_slice(&v.to_ne_bytes());
            }
            self.state.borrow_mut().props.insert(
                (win, prop),
                MockProp {
                    format: 32,
                    type_,
                    value: bytes,
                },
            );
        }

        fn set_prop_error(&self, win: Window, prop: Atom, error_code: u8) {
            self.state
                .borrow_mut()
                .error_props
                .insert((win, prop), error_code);
        }

        fn set_geometry(&self, win: Window, x: i16, y: i16, width: u16, height: u16) {
            self.state
                .borrow_mut()
                .geometries
                .insert(win, (x, y, width, height));
        }

        fn set_composite_opcode(&self, opcode: Option<u8>) {
            self.state.borrow_mut().composite_opcode = opcode;
        }

        fn set_xfixes(&self, major_opcode: u8, first_event: u8) {
            self.state.borrow_mut().xfixes_ext = Some(ExtensionInformation {
                major_opcode,
                first_event,
                first_error: 0,
            });
        }

        fn set_max_request_bytes(&self, n: usize) {
            self.state.borrow_mut().max_request_bytes = n;
        }

        fn take_requests(&self) -> Vec<RecordedRequest> {
            std::mem::take(&mut self.state.borrow_mut().requests)
        }

        fn atom(&self, name: &str) -> Option<Atom> {
            self.state.borrow().atoms.get(name).copied()
        }

        fn flushes(&self) -> usize {
            self.state.borrow().flushes
        }

        fn encode_error(error_code: u8, seq: SequenceNumber) -> Vec<u8> {
            let mut raw = vec![0u8; 32];
            raw[0] = 0; // Error response
            raw[1] = error_code;
            raw[2..4].copy_from_slice(&(seq as u16).to_ne_bytes());
            raw
        }

        fn encode_intern_atom_reply(atom: Atom, seq: SequenceNumber) -> Vec<u8> {
            let mut raw = vec![0u8; 32];
            raw[0] = 1; // Reply
            raw[2..4].copy_from_slice(&(seq as u16).to_ne_bytes());
            raw[8..12].copy_from_slice(&atom.to_ne_bytes());
            raw
        }

        fn encode_get_atom_name_reply(name: &[u8], seq: SequenceNumber) -> Vec<u8> {
            let padded_len = (name.len() + 3) & !3;
            let reply_words = (padded_len / 4) as u32;
            let mut raw = vec![0u8; 32 + padded_len];
            raw[0] = 1; // Reply
            raw[2..4].copy_from_slice(&(seq as u16).to_ne_bytes());
            raw[4..8].copy_from_slice(&reply_words.to_ne_bytes());
            raw[8..10].copy_from_slice(&(name.len() as u16).to_ne_bytes());
            raw[32..32 + name.len()].copy_from_slice(name);
            raw
        }

        fn encode_get_geometry_reply(
            root: Window,
            x: i16,
            y: i16,
            width: u16,
            height: u16,
            seq: SequenceNumber,
        ) -> Vec<u8> {
            let mut raw = vec![0u8; 32];
            raw[0] = 1; // Reply
            raw[1] = 24; // depth
            raw[2..4].copy_from_slice(&(seq as u16).to_ne_bytes());
            raw[8..12].copy_from_slice(&root.to_ne_bytes());
            raw[12..14].copy_from_slice(&x.to_ne_bytes());
            raw[14..16].copy_from_slice(&y.to_ne_bytes());
            raw[16..18].copy_from_slice(&width.to_ne_bytes());
            raw[18..20].copy_from_slice(&height.to_ne_bytes());
            raw
        }

        fn encode_get_property_reply(prop: Option<&MockProp>, seq: SequenceNumber) -> Vec<u8> {
            let (format, type_, value) = match prop {
                Some(p) => (p.format, p.type_, p.value.as_slice()),
                None => (0, 0, &[][..]),
            };
            let value_len = match format {
                8 => value.len() as u32,
                16 => (value.len() / 2) as u32,
                32 => (value.len() / 4) as u32,
                _ => 0,
            };
            let padded_len = (value.len() + 3) & !3;
            let reply_words = (padded_len / 4) as u32;
            let mut raw = vec![0u8; 32 + padded_len];
            raw[0] = 1; // Reply
            raw[1] = format;
            raw[2..4].copy_from_slice(&(seq as u16).to_ne_bytes());
            raw[4..8].copy_from_slice(&reply_words.to_ne_bytes());
            raw[8..12].copy_from_slice(&type_.to_ne_bytes());
            raw[12..16].copy_from_slice(&0u32.to_ne_bytes()); // bytes_after
            raw[16..20].copy_from_slice(&value_len.to_ne_bytes());
            raw[32..32 + value.len()].copy_from_slice(value);
            raw
        }
    }

    impl RequestConnection for MockX11Connection {
        type Buf = Vec<u8>;

        fn send_request_with_reply<R>(
            &self,
            bufs: &[IoSlice<'_>],
            _fds: Vec<RawFdContainer>,
        ) -> Result<Cookie<'_, Self, R>, ConnectionError>
        where
            R: TryParse,
        {
            let mut bytes = Vec::new();
            for s in bufs {
                bytes.extend_from_slice(s);
            }
            let mut st = self.state.borrow_mut();
            let seq = st.next_seq;
            st.next_seq += 1;
            let opcode = bytes[0];
            st.requests.push(RecordedRequest {
                opcode,
                bytes: bytes.clone(),
            });

            let reply = match opcode {
                // GetGeometry = 14
                14 => {
                    let window = u32::from_ne_bytes(bytes[4..8].try_into().unwrap());
                    let root = self.setup.roots[0].root;
                    if let Some(&(x, y, width, height)) = st.geometries.get(&window) {
                        ReplyOrError::Reply(Self::encode_get_geometry_reply(
                            root, x, y, width, height, seq,
                        ))
                    } else {
                        ReplyOrError::Error(Self::encode_error(3, seq))
                    }
                }
                // InternAtom = 16
                16 => {
                    let name_len = u16::from_ne_bytes([bytes[4], bytes[5]]) as usize;
                    let name = String::from_utf8_lossy(&bytes[8..8 + name_len]).into_owned();
                    let atom = if let Some(&existing) = st.atoms.get(&name) {
                        existing
                    } else {
                        let a = st.next_atom;
                        st.next_atom += 1;
                        st.atoms.insert(name.clone(), a);
                        st.atom_names.insert(a, name);
                        a
                    };
                    ReplyOrError::Reply(Self::encode_intern_atom_reply(atom, seq))
                }
                // GetAtomName = 17
                17 => {
                    let atom = u32::from_ne_bytes(bytes[4..8].try_into().unwrap());
                    if let Some(name) = st.atom_names.get(&atom) {
                        ReplyOrError::Reply(Self::encode_get_atom_name_reply(name.as_bytes(), seq))
                    } else {
                        ReplyOrError::Error(Self::encode_error(5, seq))
                    }
                }
                // GetProperty = 20
                20 => {
                    let window = u32::from_ne_bytes(bytes[4..8].try_into().unwrap());
                    let property = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
                    if let Some(&err_code) = st.error_props.get(&(window, property)) {
                        ReplyOrError::Error(Self::encode_error(err_code, seq))
                    } else {
                        let prop = st.props.get(&(window, property)).cloned();
                        ReplyOrError::Reply(Self::encode_get_property_reply(prop.as_ref(), seq))
                    }
                }
                op if st
                    .xfixes_ext
                    .is_some_and(|ext| op == ext.major_opcode && bytes.get(1) == Some(&0)) =>
                {
                    let mut raw = vec![0u8; 32];
                    raw[0] = 1; // Reply
                    raw[2..4].copy_from_slice(&(seq as u16).to_ne_bytes());
                    raw[8..12].copy_from_slice(&5u32.to_ne_bytes());
                    raw[12..16].copy_from_slice(&0u32.to_ne_bytes());
                    ReplyOrError::Reply(raw)
                }
                _ => ReplyOrError::Reply(vec![1u8; 32]),
            };
            st.replies.insert(seq, reply);
            Ok(Cookie::new(self, seq))
        }

        fn send_request_with_reply_with_fds<R>(
            &self,
            _bufs: &[IoSlice<'_>],
            _fds: Vec<RawFdContainer>,
        ) -> Result<CookieWithFds<'_, Self, R>, ConnectionError>
        where
            R: TryParseFd,
        {
            Err(ConnectionError::UnsupportedExtension)
        }

        fn send_request_without_reply(
            &self,
            bufs: &[IoSlice<'_>],
            _fds: Vec<RawFdContainer>,
        ) -> Result<VoidCookie<'_, Self>, ConnectionError> {
            let mut bytes = Vec::new();
            for s in bufs {
                bytes.extend_from_slice(s);
            }
            let mut st = self.state.borrow_mut();
            let seq = st.next_seq;
            st.next_seq += 1;
            let opcode = bytes[0];
            if opcode == 2 && st.reject_root_mask {
                st.replies
                    .insert(seq, ReplyOrError::Error(Self::encode_error(10, seq)));
            }
            st.requests.push(RecordedRequest { opcode, bytes });
            Ok(VoidCookie::new(self, seq))
        }

        fn discard_reply(&self, sequence: SequenceNumber, _kind: RequestKind, _mode: DiscardMode) {
            self.state.borrow_mut().replies.remove(&sequence);
        }

        fn prefetch_extension_information(
            &self,
            _extension_name: &'static str,
        ) -> Result<(), ConnectionError> {
            Ok(())
        }

        fn extension_information(
            &self,
            extension_name: &'static str,
        ) -> Result<Option<ExtensionInformation>, ConnectionError> {
            if extension_name == composite::X11_EXTENSION_NAME {
                return Ok(self.state.borrow().composite_opcode.map(|major_opcode| {
                    ExtensionInformation {
                        major_opcode,
                        first_event: 0,
                        first_error: 0,
                    }
                }));
            }
            if extension_name == xfixes::X11_EXTENSION_NAME {
                return Ok(self.state.borrow().xfixes_ext);
            }
            Ok(None)
        }

        fn wait_for_reply_or_raw_error(
            &self,
            sequence: SequenceNumber,
        ) -> Result<ReplyOrError<Self::Buf>, ConnectionError> {
            Ok(self
                .state
                .borrow_mut()
                .replies
                .remove(&sequence)
                .unwrap_or_else(|| ReplyOrError::Reply(vec![1u8; 32])))
        }

        fn wait_for_reply(
            &self,
            sequence: SequenceNumber,
        ) -> Result<Option<Self::Buf>, ConnectionError> {
            match self.wait_for_reply_or_raw_error(sequence)? {
                ReplyOrError::Reply(r) => Ok(Some(r)),
                ReplyOrError::Error(_) => Ok(None),
            }
        }

        fn wait_for_reply_with_fds_raw(
            &self,
            _sequence: SequenceNumber,
        ) -> Result<ReplyOrError<BufWithFds<Self::Buf>, Self::Buf>, ConnectionError> {
            Err(ConnectionError::UnsupportedExtension)
        }

        fn check_for_raw_error(
            &self,
            sequence: SequenceNumber,
        ) -> Result<Option<Self::Buf>, ConnectionError> {
            match self.state.borrow_mut().replies.remove(&sequence) {
                Some(ReplyOrError::Error(e)) => Ok(Some(e)),
                _ => Ok(None),
            }
        }

        fn prefetch_maximum_request_bytes(&self) {}

        fn maximum_request_bytes(&self) -> usize {
            self.state.borrow().max_request_bytes
        }

        fn parse_error(&self, error: &[u8]) -> Result<X11Error, ParseError> {
            X11Error::try_parse(error, &ExtensionManager::default())
        }

        fn parse_event(&self, event: &[u8]) -> Result<Event, ParseError> {
            let ext_info = MockExtInfo {
                xfixes_ext: self.state.borrow().xfixes_ext,
            };
            Event::parse(event, &ext_info)
        }
    }

    impl Connection for MockX11Connection {
        fn wait_for_raw_event_with_sequence(
            &self,
        ) -> Result<RawEventAndSeqNumber<Self::Buf>, ConnectionError> {
            Err(ConnectionError::UnknownError)
        }

        fn poll_for_raw_event_with_sequence(
            &self,
        ) -> Result<Option<RawEventAndSeqNumber<Self::Buf>>, ConnectionError> {
            let mut st = self.state.borrow_mut();
            Ok(st.events.pop_front().map(|ev| (ev, 0)))
        }

        fn flush(&self) -> Result<(), ConnectionError> {
            self.state.borrow_mut().flushes += 1;
            Ok(())
        }

        fn setup(&self) -> &Setup {
            &self.setup
        }

        fn generate_id(&self) -> Result<u32, ReplyOrIdError> {
            let mut st = self.state.borrow_mut();
            let id = st.next_id;
            st.next_id += 1;
            Ok(id)
        }
    }

    fn setup_wl_proxy() -> WlProxyState {
        let mut proxy = WlProxyState::new();
        let mut req = Vec::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        let mut g = Vec::new();
        put_u32(&mut g, 1);
        put_string(&mut g, "xdg_wm_base");
        put_u32(&mut g, 5);
        encode_wl_message(&mut up, 2, WL_REGISTRY_EVT_GLOBAL, &g);
        proxy.process_upstream(&up, Vec::new()).unwrap();
        proxy
    }

    fn parse_all_wl(bytes: &[u8]) -> Vec<WlMsg> {
        let mut buf = bytes.to_vec();
        let msgs = parse_wl_messages(&mut buf).unwrap();
        assert!(buf.is_empty());
        msgs
    }

    #[test]
    fn init_interns_atoms_sets_root_mask_and_ewmh_properties() {
        let conn = MockX11Connection::new(0x100);
        let wm = X11Wm::init(conn, 0).expect("X11Wm::init should succeed");
        assert!(wm.conn().flushes() >= 1);

        let reqs = wm.conn().take_requests();
        // 58 InternAtom (55 X11Atoms + WM_S0 + _NET_WM_CM_S0 + _XSETTINGS_S0)
        // + 2 ChangeWindowAttributes(root: EventMask, Cursor) + CreateWindow(check)
        // + 7 ChangeProperty (5 EWMH/WM_NAME + _XSETTINGS_SETTINGS + RESOURCE_MANAGER)
        // + SetSelectionOwner(WM_S0, _NET_WM_CM_S0, _XSETTINGS_S0)
        assert_eq!(reqs.iter().filter(|r| r.opcode == 16).count(), 58);
        let wm_s0_atom = wm
            .conn()
            .atom("WM_S0")
            .expect("WM_S0 should be interned during init");
        let cm_s0_atom = wm
            .conn()
            .atom("_NET_WM_CM_S0")
            .expect("_NET_WM_CM_S0 should be interned during init");
        assert!(reqs.iter().any(|r| {
            r.opcode == 16 && {
                let name_len = u16::from_ne_bytes([r.bytes[4], r.bytes[5]]) as usize;
                &r.bytes[8..8 + name_len] == b"WM_S0"
            }
        }));
        assert!(reqs.iter().any(|r| {
            r.opcode == 16 && {
                let name_len = u16::from_ne_bytes([r.bytes[4], r.bytes[5]]) as usize;
                &r.bytes[8..8 + name_len] == b"_NET_WM_CM_S0"
            }
        }));
        let root_cwa = reqs.iter().find(|r| r.opcode == 2).unwrap();
        assert_eq!(u32::from_ne_bytes(root_cwa.bytes[4..8].try_into().unwrap()), 0x100);
        let expected_mask = u32::from(
            EventMask::SUBSTRUCTURE_REDIRECT
                | EventMask::SUBSTRUCTURE_NOTIFY
                | EventMask::PROPERTY_CHANGE,
        );
        assert_eq!(
            u32::from_ne_bytes(root_cwa.bytes[12..16].try_into().unwrap()),
            expected_mask
        );
        let create_idx = reqs
            .iter()
            .position(|r| r.opcode == 1)
            .expect("CreateWindow should be sent");
        let prop_reqs: Vec<_> = reqs.iter().filter(|r| r.opcode == 18).collect();
        assert_eq!(prop_reqs.len(), 7); // ChangeProperty
        assert!(
            prop_reqs
                .iter()
                .any(|r| r.bytes.windows(12).any(|w| w == b"microbox-xwm"))
        );
        let set_sel_idx = reqs
            .iter()
            .position(|r| r.opcode == 22)
            .expect("SetSelectionOwner should be sent");
        assert!(set_sel_idx > create_idx);
        let set_sel = &reqs[set_sel_idx];
        assert_eq!(
            u32::from_ne_bytes(set_sel.bytes[4..8].try_into().unwrap()),
            wm.wm_check_window
        );
        assert_eq!(
            u32::from_ne_bytes(set_sel.bytes[8..12].try_into().unwrap()),
            wm_s0_atom
        );
        assert_eq!(
            u32::from_ne_bytes(set_sel.bytes[12..16].try_into().unwrap()),
            x11rb::CURRENT_TIME
        );
        let set_cm_sel = reqs
            .iter()
            .skip(set_sel_idx + 1)
            .find(|r| r.opcode == 22)
            .expect("SetSelectionOwner(_NET_WM_CM_S0) should be sent after WM_S0");
        assert_eq!(
            u32::from_ne_bytes(set_cm_sel.bytes[4..8].try_into().unwrap()),
            wm.wm_check_window
        );
        assert_eq!(
            u32::from_ne_bytes(set_cm_sel.bytes[8..12].try_into().unwrap()),
            cm_s0_atom
        );
        assert_eq!(
            u32::from_ne_bytes(set_cm_sel.bytes[12..16].try_into().unwrap()),
            x11rb::CURRENT_TIME
        );
    }

    #[test]
    fn init_redirects_root_subwindows_when_composite_extension_present() {
        const COMPOSITE_OPCODE: u8 = 140;
        let conn = MockX11Connection::new(0x100);
        conn.set_composite_opcode(Some(COMPOSITE_OPCODE));
        let wm = X11Wm::init(conn, 0).expect("X11Wm::init should succeed");

        let reqs = wm.conn().take_requests();
        let redirect_req = reqs
            .iter()
            .find(|r| r.opcode == COMPOSITE_OPCODE)
            .expect("Composite RedirectSubwindows request should be sent");
        assert_eq!(redirect_req.bytes[1], 2); // minor opcode: RedirectSubwindows
        assert_eq!(
            u32::from_ne_bytes(redirect_req.bytes[4..8].try_into().unwrap()),
            0x100
        );
        assert_eq!(redirect_req.bytes[8], u8::from(composite::Redirect::MANUAL));
        assert_eq!(redirect_req.bytes[8], 1);
    }

    #[test]
    fn pairs_wl_surface_serial_wayland_first_and_x11_first() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        // Parent window 0x200: Wayland-first ordering
        // 1. Wayland xwayland_surface_v1.set_serial arrives before X11 events
        let serial1: u64 = 0x1122_3344_5566_7788;
        assert!(wm.on_wl_surface_serial(20, serial1, &mut wl_proxy).is_empty());

        // 2. X11 ClientMessage(WL_SURFACE_SERIAL) + MapRequest arrive
        wm.conn()
            .set_prop_bytes(0x200, atoms.net_wm_name, atoms.utf8_string, b"Main Window\0");
        wm.conn().set_prop_bytes(
            0x200,
            atoms.wm_class,
            u32::from(AtomEnum::STRING),
            b"xterm\0XTerm\0",
        );
        wm.conn()
            .set_prop_u32(0x200, atoms.wm_protocols, u32::from(AtomEnum::ATOM), &[atoms.wm_delete_window]);

        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x200,
                atoms.wl_surface_serial,
                ClientMessageData::from([
                    (serial1 & 0xFFFF_FFFF) as u32,
                    (serial1 >> 32) as u32,
                    0,
                    0,
                    0,
                ]),
            )
            .into(),
        );
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x200,
            }
            .into(),
        );

        let wl_bytes = wm.drain_events(&mut wl_proxy).unwrap();
        let msgs = parse_all_wl(&wl_bytes);
        assert_eq!(msgs[0].opcode, WL_SURFACE_REQ_ATTACH);
        assert_eq!(read_u32(&msgs[0].payload, 0).unwrap(), 0);
        assert_eq!(msgs[1].opcode, WL_SURFACE_REQ_COMMIT);
        assert_eq!(msgs[2].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        assert_eq!(read_u32(&msgs[2].payload, 4).unwrap(), 20);
        let toplevel_id = read_u32(&msgs[3].payload, 0).unwrap();
        let title_msg = msgs
            .iter()
            .find(|m| m.obj_id == toplevel_id && m.opcode == XDG_TOPLEVEL_REQ_SET_TITLE)
            .unwrap();
        assert_eq!(read_string(&title_msg.payload, 0).unwrap().0, "Main Window");
        let app_msg = msgs
            .iter()
            .find(|m| m.obj_id == toplevel_id && m.opcode == XDG_TOPLEVEL_REQ_SET_APP_ID)
            .unwrap();
        assert_eq!(read_string(&app_msg.payload, 0).unwrap().0, "XTerm");

        // Child window 0x201: X11-first ordering (with WM_TRANSIENT_FOR -> 0x200)
        let serial2: u64 = 0xDEAD_BEEF_CAFE_BABE;
        wm.conn()
            .set_prop_bytes(0x201, atoms.wm_name, u32::from(AtomEnum::STRING), b"Find");
        wm.conn()
            .set_prop_u32(0x201, atoms.wm_transient_for, u32::from(AtomEnum::WINDOW), &[0x200]);

        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x201,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x201,
                atoms.wl_surface_serial,
                ClientMessageData::from([
                    (serial2 & 0xFFFF_FFFF) as u32,
                    (serial2 >> 32) as u32,
                    0,
                    0,
                    0,
                ]),
            )
            .into(),
        );
        // Not paired with Wayland yet -> drain_events emits no toplevel
        assert!(wm.drain_events(&mut wl_proxy).unwrap().is_empty());

        // Now Wayland set_serial arrives -> immediately creates child toplevel with set_parent
        let child_bytes = wm.on_wl_surface_serial(21, serial2, &mut wl_proxy);
        let child_msgs = parse_all_wl(&child_bytes);
        assert_eq!(child_msgs[2].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        assert_eq!(read_u32(&child_msgs[2].payload, 4).unwrap(), 21);
        let child_toplevel_id = read_u32(&child_msgs[3].payload, 0).unwrap();
        assert!(
            child_msgs
                .iter()
                .any(|m| m.obj_id == child_toplevel_id && m.opcode == XDG_TOPLEVEL_REQ_SET_PARENT)
        );
        let child_title = child_msgs
            .iter()
            .find(|m| m.obj_id == child_toplevel_id && m.opcode == XDG_TOPLEVEL_REQ_SET_TITLE)
            .unwrap();
        assert_eq!(read_string(&child_title.payload, 0).unwrap().0, "Find");

        // Legacy WL_SURFACE_ID fallback on window 0x202
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x202,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x202,
                atoms.wl_surface_id,
                ClientMessageData::from([22, 0, 0, 0, 0]),
            )
            .into(),
        );
        let legacy_bytes = wm.drain_events(&mut wl_proxy).unwrap();
        let legacy_msgs = parse_all_wl(&legacy_bytes);
        assert_eq!(legacy_msgs[2].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        assert_eq!(read_u32(&legacy_msgs[2].payload, 4).unwrap(), 22);
    }

    #[test]
    fn decodes_titles_wm_class_and_updates_on_property_notify() {
        assert_eq!(decode_wm_class(b"geany\0Geany\0"), "Geany");
        assert_eq!(decode_wm_class(b"xeyes\0"), "xeyes");
        assert_eq!(decode_wm_class(b"\0\0"), "");
        assert_eq!(decode_text_property(b"Hello \xE2\x9C\x93\0"), "Hello ✓");
        assert_eq!(decode_text_property(b"Title\0TrailingGarbage\0"), "Title");

        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        wm.on_wl_surface_serial(30, 7, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x300,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x300,
                atoms.wl_surface_serial,
                ClientMessageData::from([7, 0, 0, 0, 0]),
            )
            .into(),
        );
        assert!(!wm.drain_events(&mut wl_proxy).unwrap().is_empty());

        // Update _NET_WM_NAME and WM_CLASS via PropertyNotify
        wm.conn()
            .set_prop_bytes(0x300, atoms.net_wm_name, atoms.utf8_string, b"New Title");
        wm.conn().set_prop_bytes(
            0x300,
            atoms.wm_class,
            u32::from(AtomEnum::STRING),
            b"inst\0MyApp\0",
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x300,
                atom: atoms.net_wm_name,
                time: 0,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x300,
                atom: atoms.wm_class,
                time: 0,
                state: Property::NEW_VALUE,
            }
            .into(),
        );

        let upd = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(upd.len(), 2);
        assert_eq!(upd[0].opcode, XDG_TOPLEVEL_REQ_SET_TITLE);
        assert_eq!(read_string(&upd[0].payload, 0).unwrap().0, "New Title");
        assert_eq!(upd[1].opcode, XDG_TOPLEVEL_REQ_SET_APP_ID);
        assert_eq!(read_string(&upd[1].payload, 0).unwrap().0, "MyApp");
    }

    #[test]
    fn handles_configure_request_toplevel_configure_and_close() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        // Map window 0x400 with WM_DELETE_WINDOW, and window 0x401 without
        wm.conn()
            .set_prop_u32(0x400, atoms.wm_protocols, u32::from(AtomEnum::ATOM), &[atoms.wm_delete_window]);
        wm.on_wl_surface_serial(40, 10, &mut wl_proxy);
        wm.on_wl_surface_serial(41, 11, &mut wl_proxy);

        for (win, serial) in [(0x400, 10u32), (0x401, 11u32)] {
            wm.conn().push_event(
                MapRequestEvent {
                    response_type: 20,
                    sequence: 0,
                    parent: 0x100,
                    window: win,
                }
                .into(),
            );
            wm.conn().push_event(
                ClientMessageEvent::new(
                    32,
                    win,
                    atoms.wl_surface_serial,
                    ClientMessageData::from([serial, 0, 0, 0, 0]),
                )
                .into(),
            );
        }
        wm.drain_events(&mut wl_proxy).unwrap();
        wm.conn().take_requests();

        // ConfigureRequest
        wm.conn().push_event(
            ConfigureRequestEvent {
                response_type: 23,
                stack_mode: StackMode::ABOVE,
                sequence: 0,
                parent: 0x100,
                window: 0x400,
                sibling: 0,
                x: 10,
                y: 20,
                width: 640,
                height: 480,
                border_width: 0,
                value_mask: ConfigWindow::X
                    | ConfigWindow::Y
                    | ConfigWindow::WIDTH
                    | ConfigWindow::HEIGHT
                    | ConfigWindow::STACK_MODE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let cfg_req = reqs.iter().find(|r| r.opcode == 12).unwrap(); // ConfigureWindow
        assert_eq!(u32::from_ne_bytes(cfg_req.bytes[4..8].try_into().unwrap()), 0x400);
        assert_eq!(
            u16::from_ne_bytes(cfg_req.bytes[8..10].try_into().unwrap()),
            u16::from(ConfigWindow::WIDTH | ConfigWindow::HEIGHT | ConfigWindow::STACK_MODE)
        );

        // on_toplevel_configure ignores 0x0 and forwards 800x600
        let flushes_before = wm.conn().flushes();
        wm.on_toplevel_configure(40, 0, 0, false, false);
        assert_eq!(wm.conn().flushes(), flushes_before);
        wm.on_toplevel_configure(40, 800, 600, false, false);
        assert_eq!(wm.conn().flushes(), flushes_before + 1);
        let cfg_reqs = wm.conn().take_requests();
        let toplevel_cfg = cfg_reqs.iter().find(|r| r.opcode == 12).unwrap();
        assert_eq!(u32::from_ne_bytes(toplevel_cfg.bytes[4..8].try_into().unwrap()), 0x400);
        assert_eq!(
            u16::from_ne_bytes(toplevel_cfg.bytes[8..10].try_into().unwrap()),
            u16::from(ConfigWindow::WIDTH | ConfigWindow::HEIGHT)
        );
        assert_eq!(u32::from_ne_bytes(toplevel_cfg.bytes[12..16].try_into().unwrap()), 800);
        assert_eq!(u32::from_ne_bytes(toplevel_cfg.bytes[16..20].try_into().unwrap()), 600);

        // on_toplevel_close sends SendEvent(25) for 0x400 and KillClient(113) for 0x401
        wm.on_toplevel_close(40);
        let close0 = wm.conn().take_requests();
        let send_ev = close0.iter().find(|r| r.opcode == 25).unwrap(); // SendEvent
        assert_eq!(u32::from_ne_bytes(send_ev.bytes[4..8].try_into().unwrap()), 0x400);
        assert_eq!(
            u32::from_ne_bytes(send_ev.bytes[24..28].try_into().unwrap()),
            atoms.wm_delete_window
        );

        wm.on_toplevel_close(41);
        let close1 = wm.conn().take_requests();
        let kill_req = close1.iter().find(|r| r.opcode == 113).unwrap(); // KillClient
        assert_eq!(u32::from_ne_bytes(kill_req.bytes[4..8].try_into().unwrap()), 0x401);
    }

    #[test]
    fn unmap_clears_wl_surface_pairing_and_destroy_cleans_up_state() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        wm.on_wl_surface_serial(50, 100, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x500,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x500,
                atoms.wl_surface_serial,
                ClientMessageData::from([100, 0, 0, 0, 0]),
            )
            .into(),
        );
        assert!(!wm.drain_events(&mut wl_proxy).unwrap().is_empty());

        // UnmapNotify destroys xdg_toplevel and clears wl_surface_id association
        wm.conn().push_event(
            UnmapNotifyEvent {
                response_type: 18,
                sequence: 0,
                event: 0x100,
                window: 0x500,
                from_configure: false,
            }
            .into(),
        );
        let unmap_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert!(unmap_msgs.iter().any(|m| m.opcode == XDG_TOPLEVEL_REQ_DESTROY));
        assert!(!wm.surface_to_window.contains_key(&50));
        assert_eq!(wm.windows.get(&0x500).unwrap().wl_surface_id, None);
        assert!(!wm.windows.get(&0x500).unwrap().mapped);

        // Remap the same X11 window with a new WL_SURFACE_SERIAL -> pairs with new surface#51
        wm.on_wl_surface_serial(51, 101, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x500,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x500,
                atoms.wl_surface_serial,
                ClientMessageData::from([101, 0, 0, 0, 0]),
            )
            .into(),
        );
        let remap_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(remap_msgs[0].opcode, WL_SURFACE_REQ_ATTACH);
        assert_eq!(read_u32(&remap_msgs[0].payload, 0).unwrap(), 0);
        assert_eq!(remap_msgs[1].opcode, WL_SURFACE_REQ_COMMIT);
        assert_eq!(remap_msgs[2].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        assert_eq!(read_u32(&remap_msgs[2].payload, 4).unwrap(), 51);

        // DestroyNotify destroys xdg_toplevel and removes all state for 0x500
        wm.conn().push_event(
            DestroyNotifyEvent {
                response_type: 17,
                sequence: 0,
                event: 0x100,
                window: 0x500,
            }
            .into(),
        );
        let destroy_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert!(destroy_msgs.iter().any(|m| m.opcode == XDG_TOPLEVEL_REQ_DESTROY));
        assert!(!wm.surface_to_window.contains_key(&51));
        assert!(!wm.windows.contains_key(&0x500));
    }

    #[test]
    fn drain_events_treats_per_window_x11_errors_as_best_effort() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        // Simulate BadWindow (3) when querying properties and async X11 error event
        wm.conn().set_prop_error(0x600, atoms.net_wm_name, 3);
        wm.conn().set_prop_error(0x600, atoms.wm_name, 3);
        wm.conn().set_prop_error(0x600, atoms.wm_class, 3);
        wm.conn().set_prop_error(0x600, atoms.wm_transient_for, 3);
        wm.conn().set_prop_error(0x600, atoms.wm_protocols, 3);
        wm.conn().set_prop_error(0x600, atoms.wm_hints, 3);
        wm.conn().set_prop_error(0x600, atoms.motif_wm_hints, 3);
        wm.conn().set_prop_error(0x600, atoms.wm_normal_hints, 3);
        wm.conn().set_prop_error(0x600, atoms.net_wm_window_type, 3);

        let mut err_ev = [0u8; 32];
        err_ev[0] = 0; // X11 Error
        err_ev[1] = 3; // BadWindow
        wm.conn().push_event(err_ev);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x600,
            }
            .into(),
        );

        let res = wm.drain_events(&mut wl_proxy);
        assert!(res.is_ok(), "per-window X11 errors must not abort drain_events");
    }

    #[test]
    fn focus_sync_sets_input_focus_active_window_and_wm_take_focus() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        wm.conn().set_prop_u32(
            0x450,
            atoms.wm_protocols,
            u32::from(AtomEnum::ATOM),
            &[atoms.wm_delete_window, atoms.wm_take_focus],
        );
        wm.on_wl_surface_serial(45, 55, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x450,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x450,
                atoms.wl_surface_serial,
                ClientMessageData::from([55, 0, 0, 0, 0]),
            )
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        wm.conn().take_requests();

        // Activating sends SetInputFocus(POINTER_ROOT, 0x450), _NET_ACTIVE_WINDOW = [0x450],
        // and WM_TAKE_FOCUS ClientMessage.
        let flushes_before = wm.conn().flushes();
        wm.on_toplevel_configure(45, 0, 0, true, false);
        assert_eq!(wm.active_window, Some(0x450));
        assert_eq!(wm.conn().flushes(), flushes_before + 1);
        let act_reqs = wm.conn().take_requests();
        let focus_req = act_reqs.iter().find(|r| r.opcode == 42).unwrap(); // SetInputFocus
        assert_eq!(focus_req.bytes[1], u8::from(InputFocus::POINTER_ROOT));
        assert_eq!(u32::from_ne_bytes(focus_req.bytes[4..8].try_into().unwrap()), 0x450);

        let prop_req = act_reqs.iter().find(|r| r.opcode == 18).unwrap(); // ChangeProperty
        assert_eq!(u32::from_ne_bytes(prop_req.bytes[4..8].try_into().unwrap()), 0x100);
        assert_eq!(
            u32::from_ne_bytes(prop_req.bytes[8..12].try_into().unwrap()),
            atoms.net_active_window
        );
        assert_eq!(u32::from_ne_bytes(prop_req.bytes[24..28].try_into().unwrap()), 0x450);

        let send_ev = act_reqs.iter().find(|r| r.opcode == 25).unwrap(); // SendEvent
        assert_eq!(u32::from_ne_bytes(send_ev.bytes[4..8].try_into().unwrap()), 0x450);
        assert_eq!(
            u32::from_ne_bytes(send_ev.bytes[24..28].try_into().unwrap()),
            atoms.wm_take_focus
        );

        // Redundant activation of already-active window is a no-op.
        wm.on_toplevel_configure(45, 0, 0, true, false);
        assert_eq!(wm.conn().flushes(), flushes_before + 1);
        assert!(wm.conn().take_requests().is_empty());

        // Deactivating sends SetInputFocus(NONE, NONE) and _NET_ACTIVE_WINDOW = [0].
        wm.on_toplevel_configure(45, 0, 0, false, false);
        assert_eq!(wm.active_window, None);
        assert_eq!(wm.conn().flushes(), flushes_before + 2);
        let deact_reqs = wm.conn().take_requests();
        let unfocus_req = deact_reqs.iter().find(|r| r.opcode == 42).unwrap();
        assert_eq!(unfocus_req.bytes[1], u8::from(InputFocus::NONE));
        assert_eq!(
            u32::from_ne_bytes(unfocus_req.bytes[4..8].try_into().unwrap()),
            x11rb::NONE
        );
        let clear_prop = deact_reqs.iter().find(|r| r.opcode == 18).unwrap();
        assert_eq!(
            u32::from_ne_bytes(clear_prop.bytes[8..12].try_into().unwrap()),
            atoms.net_active_window
        );
        assert_eq!(
            u32::from_ne_bytes(clear_prop.bytes[24..28].try_into().unwrap()),
            x11rb::NONE
        );

        // Re-activate, then UnmapNotify on active window clears _NET_ACTIVE_WINDOW and flushes.
        wm.on_toplevel_configure(45, 0, 0, true, false);
        wm.conn().take_requests();
        let flushes_before_unmap = wm.conn().flushes();

        wm.conn().push_event(
            UnmapNotifyEvent {
                response_type: 18,
                sequence: 0,
                event: 0x100,
                window: 0x450,
                from_configure: false,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert_eq!(wm.active_window, None);
        assert_eq!(wm.conn().flushes(), flushes_before_unmap + 1);
        let unmap_reqs = wm.conn().take_requests();
        let unmap_prop = unmap_reqs.iter().find(|r| r.opcode == 18).unwrap();
        assert_eq!(
            u32::from_ne_bytes(unmap_prop.bytes[8..12].try_into().unwrap()),
            atoms.net_active_window
        );
        assert_eq!(
            u32::from_ne_bytes(unmap_prop.bytes[24..28].try_into().unwrap()),
            x11rb::NONE
        );
    }

    #[test]
    fn override_redirect_map_notify_creates_popup_and_popup_done_unmaps() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        // Map parent toplevel 0x700 at (100, 200, 800, 600) and activate it
        wm.on_wl_surface_serial(70, 700, &mut wl_proxy);
        wm.conn().push_event(
            CreateNotifyEvent {
                response_type: 16,
                sequence: 0,
                parent: 0x100,
                window: 0x700,
                x: 100,
                y: 200,
                width: 800,
                height: 600,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x700,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x700,
                atoms.wl_surface_serial,
                ClientMessageData::from([700, 0, 0, 0, 0]),
            )
            .into(),
        );
        let parent_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        let parent_xdg_surface_id = read_u32(&parent_msgs[2].payload, 0).unwrap();
        wm.on_toplevel_configure(70, 800, 600, true, false);
        wm.conn().take_requests();

        // Map override-redirect popup 0x701 without WM_TRANSIENT_FOR -> falls back to active_window 0x700
        wm.conn().set_geometry(0x701, 150, 260, 220, 180);
        wm.on_wl_surface_serial(71, 701, &mut wl_proxy);
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x701,
                atoms.wl_surface_serial,
                ClientMessageData::from([701, 0, 0, 0, 0]),
            )
            .into(),
        );
        wm.conn().push_event(
            MapNotifyEvent {
                response_type: 19,
                sequence: 0,
                event: 0x100,
                window: 0x701,
                override_redirect: true,
            }
            .into(),
        );

        let popup_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(popup_msgs.len(), 12);
        assert_eq!(popup_msgs[0].opcode, WL_SURFACE_REQ_ATTACH);
        assert_eq!(popup_msgs[1].opcode, WL_SURFACE_REQ_COMMIT);
        assert_eq!(popup_msgs[2].opcode, XDG_WM_BASE_REQ_CREATE_POSITIONER);
        assert_eq!(popup_msgs[3].opcode, XDG_POSITIONER_REQ_SET_SIZE);
        assert_eq!(read_i32(&popup_msgs[3].payload, 0).unwrap(), 220);
        assert_eq!(read_i32(&popup_msgs[3].payload, 4).unwrap(), 180);
        assert_eq!(popup_msgs[4].opcode, XDG_POSITIONER_REQ_SET_ANCHOR_RECT);
        assert_eq!(read_i32(&popup_msgs[4].payload, 0).unwrap(), 50);
        assert_eq!(read_i32(&popup_msgs[4].payload, 4).unwrap(), 60);
        assert_eq!(popup_msgs[8].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        assert_eq!(read_u32(&popup_msgs[8].payload, 4).unwrap(), 71);
        assert_eq!(popup_msgs[9].opcode, XDG_SURFACE_REQ_GET_POPUP);
        assert_eq!(
            read_u32(&popup_msgs[9].payload, 4).unwrap(),
            parent_xdg_surface_id
        );
        assert_eq!(popup_msgs[10].opcode, XDG_POSITIONER_REQ_DESTROY);
        assert_eq!(popup_msgs[11].opcode, WL_SURFACE_REQ_COMMIT);
        assert!(wm.windows.get(&0x701).unwrap().popup_created);
        assert!(!wm.windows.get(&0x701).unwrap().toplevel_created);

        // popup_done sends UnmapWindow (opcode 10) for 0x701 and flushes
        wm.conn().take_requests();
        let flushes_before = wm.conn().flushes();
        wm.on_popup_done(71);
        assert_eq!(wm.conn().flushes(), flushes_before + 1);
        let unmap_reqs = wm.conn().take_requests();
        let unmap_win = unmap_reqs.iter().find(|r| r.opcode == 10).unwrap();
        assert_eq!(u32::from_ne_bytes(unmap_win.bytes[4..8].try_into().unwrap()), 0x701);

        // UnmapNotify destroys xdg_popup + xdg_surface (never xdg_toplevel) and clears pairing
        wm.conn().push_event(
            UnmapNotifyEvent {
                response_type: 18,
                sequence: 0,
                event: 0x100,
                window: 0x701,
                from_configure: false,
            }
            .into(),
        );
        let unmap_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(unmap_wl.len(), 2);
        assert_eq!(unmap_wl[0].opcode, XDG_POPUP_REQ_DESTROY);
        assert_eq!(unmap_wl[1].opcode, XDG_SURFACE_REQ_DESTROY);
        assert!(!wm.surface_to_window.contains_key(&71));
        assert!(!wm.windows.get(&0x701).unwrap().popup_created);

        // Second toplevel 0x702 (not active) targeted explicitly via WM_TRANSIENT_FOR,
        // with geometry updated via ConfigureNotify and DestroyNotify cleanup.
        wm.on_wl_surface_serial(72, 702, &mut wl_proxy);
        wm.conn().push_event(
            ConfigureNotifyEvent {
                response_type: 22,
                sequence: 0,
                event: 0x100,
                window: 0x702,
                above_sibling: 0,
                x: 400,
                y: 300,
                width: 500,
                height: 400,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x702,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x702,
                atoms.wl_surface_serial,
                ClientMessageData::from([702, 0, 0, 0, 0]),
            )
            .into(),
        );
        let p2_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        let p2_xdg_surface_id = read_u32(&p2_msgs[2].payload, 0).unwrap();

        wm.conn()
            .set_prop_u32(0x703, atoms.wm_transient_for, u32::from(AtomEnum::WINDOW), &[0x702]);
        // No GetGeometry entry -> falls back to ConfigureNotify geometry without failing
        wm.conn().push_event(
            ConfigureNotifyEvent {
                response_type: 22,
                sequence: 0,
                event: 0x100,
                window: 0x703,
                above_sibling: 0,
                x: 420,
                y: 330,
                width: 120,
                height: 90,
                border_width: 0,
                override_redirect: true,
            }
            .into(),
        );
        wm.conn().push_event(
            MapNotifyEvent {
                response_type: 19,
                sequence: 0,
                event: 0x100,
                window: 0x703,
                override_redirect: true,
            }
            .into(),
        );
        wm.on_wl_surface_serial(73, 703, &mut wl_proxy);
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x703,
                atoms.wl_surface_serial,
                ClientMessageData::from([703, 0, 0, 0, 0]),
            )
            .into(),
        );
        let popup2_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(read_i32(&popup2_msgs[4].payload, 0).unwrap(), 20);
        assert_eq!(read_i32(&popup2_msgs[4].payload, 4).unwrap(), 30);
        assert_eq!(
            read_u32(&popup2_msgs[9].payload, 4).unwrap(),
            p2_xdg_surface_id
        );

        wm.conn().push_event(
            DestroyNotifyEvent {
                response_type: 17,
                sequence: 0,
                event: 0x100,
                window: 0x703,
            }
            .into(),
        );
        let destroy_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(destroy_wl.len(), 2);
        assert_eq!(destroy_wl[0].opcode, XDG_POPUP_REQ_DESTROY);
        assert_eq!(destroy_wl[1].opcode, XDG_SURFACE_REQ_DESTROY);
        assert!(!wm.windows.contains_key(&0x703));
    }

    fn setup_wl_proxy_with_clipboard() -> WlProxyState {
        let mut proxy = WlProxyState::new();
        let mut req = Vec::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);

        p.clear();
        put_u32(&mut p, 1);
        put_string(&mut p, "wl_seat");
        put_u32(&mut p, 7);
        put_u32(&mut p, 10);
        encode_wl_message(&mut req, 2, WL_REGISTRY_REQ_BIND, &p);

        p.clear();
        put_u32(&mut p, 11);
        encode_wl_message(&mut req, 10, WL_SEAT_REQ_GET_KEYBOARD, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        for (name, iface, ver) in [
            (1, "wl_seat", 7),
            (2, "wl_data_device_manager", 3),
            (3, "xdg_wm_base", 5),
        ] {
            let mut g = Vec::new();
            put_u32(&mut g, name);
            put_string(&mut g, iface);
            put_u32(&mut g, ver);
            encode_wl_message(&mut up, 2, WL_REGISTRY_EVT_GLOBAL, &g);
        }

        let mut enter = Vec::new();
        put_u32(&mut enter, 42); // serial
        put_u32(&mut enter, 5); // surface
        put_u32(&mut enter, 0); // empty keys array
        encode_wl_message(&mut up, 11, WL_KEYBOARD_EVT_ENTER, &enter);

        proxy.process_upstream(&up, Vec::new()).unwrap();
        proxy
    }

    #[test]
    fn wayland_selection_to_x11_targets_and_paste() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy_with_clipboard();
        let atoms = *wm.atoms();
        wm.conn().take_requests();

        // Wayland announces an offer with UTF-8 text and HTML
        wm.on_wayland_selection_offer(
            SelectionKind::Clipboard,
            vec![
                "text/plain;charset=utf-8".to_string(),
                "text/html".to_string(),
            ],
        );
        let reqs = wm.conn().take_requests();
        let set_owner = reqs.iter().find(|r| r.opcode == 22).unwrap();
        assert_eq!(
            u32::from_ne_bytes(set_owner.bytes[4..8].try_into().unwrap()),
            wm.wm_check_window
        );
        assert_eq!(
            u32::from_ne_bytes(set_owner.bytes[8..12].try_into().unwrap()),
            atoms.clipboard
        );

        // X11 client requests TARGETS
        let paste_prop = 9001;
        wm.conn().push_event(
            SelectionRequestEvent {
                response_type: SELECTION_REQUEST_EVENT,
                sequence: 0,
                time: 123,
                owner: wm.wm_check_window,
                requestor: 0x800,
                selection: atoms.clipboard,
                target: atoms.targets,
                property: paste_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let html_atom = wm.conn().atom("text/html").unwrap();
        let change_prop = reqs.iter().find(|r| r.opcode == 18).unwrap();
        assert_eq!(
            u32::from_ne_bytes(change_prop.bytes[4..8].try_into().unwrap()),
            0x800
        );
        assert_eq!(
            u32::from_ne_bytes(change_prop.bytes[8..12].try_into().unwrap()),
            paste_prop
        );
        let num_atoms = u32::from_ne_bytes(change_prop.bytes[20..24].try_into().unwrap()) as usize;
        let advertised: Vec<Atom> = change_prop.bytes[24..24 + num_atoms * 4]
            .chunks_exact(4)
            .map(|c| u32::from_ne_bytes(c.try_into().unwrap()))
            .collect();
        assert_eq!(
            advertised,
            vec![
                atoms.targets,
                atoms.timestamp,
                atoms.utf8_string,
                atoms.string,
                atoms.text,
                html_atom,
            ]
        );
        let send_ev = reqs.iter().find(|r| r.opcode == 25).unwrap();
        let notify = SelectionNotifyEvent::try_parse(&send_ev.bytes[12..44]).unwrap().0;
        assert_eq!(notify.requestor, 0x800);
        assert_eq!(notify.property, paste_prop);

        // X11 client requests UTF8_STRING -> queues ClipboardIoAction::ReceiveFromWayland
        wm.conn().push_event(
            SelectionRequestEvent {
                response_type: SELECTION_REQUEST_EVENT,
                sequence: 0,
                time: 124,
                owner: wm.wm_check_window,
                requestor: 0x800,
                selection: atoms.clipboard,
                target: atoms.utf8_string,
                property: paste_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        let paste = match actions.into_iter().next().unwrap() {
            ClipboardIoAction::ReceiveFromWayland {
                kind: SelectionKind::Clipboard,
                mime_type,
                paste,
            } => {
                assert_eq!(mime_type, "text/plain;charset=utf-8");
                assert_eq!(paste.requestor, 0x800);
                assert_eq!(paste.target, atoms.utf8_string);
                assert_eq!(paste.property, paste_prop);
                paste
            }
            other => panic!("unexpected action: {other:?}"),
        };

        // Complete X11 paste with payload -> ChangeProperty8 + SelectionNotify
        wm.complete_x11_paste(paste, Some(b"hello from wayland"));
        let reqs = wm.conn().take_requests();
        let data_prop = reqs.iter().find(|r| r.opcode == 18).unwrap();
        assert_eq!(data_prop.bytes[16], 8); // format = 8
        let len = u32::from_ne_bytes(data_prop.bytes[20..24].try_into().unwrap()) as usize;
        assert_eq!(&data_prop.bytes[24..24 + len], b"hello from wayland");
        let send_ev = reqs.iter().find(|r| r.opcode == 25).unwrap();
        let notify = SelectionNotifyEvent::try_parse(&send_ev.bytes[12..44]).unwrap().0;
        assert_eq!(notify.property, paste_prop);

        // Unsupported target replies with NONE without queueing ReceiveFromWayland
        let bogus_target = 9999;
        wm.conn().push_event(
            SelectionRequestEvent {
                response_type: SELECTION_REQUEST_EVENT,
                sequence: 0,
                time: 125,
                owner: wm.wm_check_window,
                requestor: 0x800,
                selection: atoms.clipboard,
                target: bogus_target,
                property: paste_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(wm.take_clipboard_actions().is_empty());
        let reqs = wm.conn().take_requests();
        let send_ev = reqs.iter().find(|r| r.opcode == 25).unwrap();
        let notify = SelectionNotifyEvent::try_parse(&send_ev.bytes[12..44]).unwrap().0;
        assert_eq!(notify.property, x11rb::NONE);

        // Wayland selection cleared releases X11 CLIPBOARD ownership
        wm.on_wayland_selection_cleared(SelectionKind::Clipboard);
        let reqs = wm.conn().take_requests();
        let clear_owner = reqs.iter().find(|r| r.opcode == 22).unwrap();
        assert_eq!(
            u32::from_ne_bytes(clear_owner.bytes[4..8].try_into().unwrap()),
            x11rb::NONE
        );
        assert_eq!(
            u32::from_ne_bytes(clear_owner.bytes[8..12].try_into().unwrap()),
            atoms.clipboard
        );
    }

    #[test]
    fn x11_copy_to_wayland_data_source_and_send() {
        const XFIXES_OPCODE: u8 = 141;
        const XFIXES_FIRST_EVENT: u8 = 80;

        let conn = MockX11Connection::new(0x100);
        conn.set_xfixes(XFIXES_OPCODE, XFIXES_FIRST_EVENT);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy_with_clipboard();
        let atoms = *wm.atoms();

        // Verify XFixesQueryVersion (minor 0) and XFixesSelectSelectionInput (minor 2) for CLIPBOARD and PRIMARY
        let init_reqs = wm.conn().take_requests();
        let xfixes_reqs: Vec<_> = init_reqs
            .iter()
            .filter(|r| r.opcode == XFIXES_OPCODE)
            .collect();
        assert_eq!(xfixes_reqs.len(), 3);
        assert_eq!(xfixes_reqs[0].bytes[1], 0); // QueryVersion
        assert_eq!(xfixes_reqs[1].bytes[1], 2); // SelectSelectionInput(CLIPBOARD)
        assert_eq!(
            u32::from_ne_bytes(xfixes_reqs[1].bytes[4..8].try_into().unwrap()),
            0x100
        );
        assert_eq!(
            u32::from_ne_bytes(xfixes_reqs[1].bytes[8..12].try_into().unwrap()),
            atoms.clipboard
        );
        assert_eq!(xfixes_reqs[2].bytes[1], 2); // SelectSelectionInput(PRIMARY)
        assert_eq!(
            u32::from_ne_bytes(xfixes_reqs[2].bytes[4..8].try_into().unwrap()),
            0x100
        );
        assert_eq!(
            u32::from_ne_bytes(xfixes_reqs[2].bytes[8..12].try_into().unwrap()),
            atoms.primary
        );

        // Self-owned XfixesSelectionNotify (owner == wm_check_window) is ignored
        wm.conn().push_event(
            xfixes::SelectionNotifyEvent {
                response_type: XFIXES_FIRST_EVENT + xfixes::SELECTION_NOTIFY_EVENT,
                subtype: xfixes::SelectionEvent::SET_SELECTION_OWNER,
                sequence: 0,
                window: 0x100,
                owner: wm.wm_check_window,
                selection: atoms.clipboard,
                timestamp: 10,
                selection_timestamp: 10,
            }
            .into(),
        );
        assert!(wm.drain_events(&mut wl_proxy).unwrap().is_empty());
        assert!(wm.conn().take_requests().is_empty());

        // Foreign X11 app 0x500 claims CLIPBOARD -> triggers ConvertSelection(TARGETS)
        wm.conn().push_event(
            xfixes::SelectionNotifyEvent {
                response_type: XFIXES_FIRST_EVENT + xfixes::SELECTION_NOTIFY_EVENT,
                subtype: xfixes::SelectionEvent::SET_SELECTION_OWNER,
                sequence: 0,
                window: 0x100,
                owner: 0x500,
                selection: atoms.clipboard,
                timestamp: 11,
                selection_timestamp: 11,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let conv = reqs.iter().find(|r| r.opcode == 24).unwrap(); // ConvertSelection
        assert_eq!(
            u32::from_ne_bytes(conv.bytes[4..8].try_into().unwrap()),
            wm.wm_check_window
        );
        assert_eq!(
            u32::from_ne_bytes(conv.bytes[8..12].try_into().unwrap()),
            atoms.clipboard
        );
        assert_eq!(
            u32::from_ne_bytes(conv.bytes[12..16].try_into().unwrap()),
            atoms.targets
        );
        assert_eq!(
            u32::from_ne_bytes(conv.bytes[16..20].try_into().unwrap()),
            atoms.microbox_clip_prop
        );

        // X11 owner answers TARGETS with [UTF8_STRING, STRING, text/html]
        let html_atom = wm
            .conn()
            .intern_atom(false, b"text/html")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        wm.conn().take_requests();
        wm.conn().set_prop_u32(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            u32::from(AtomEnum::ATOM),
            &[atoms.utf8_string, atoms.string, html_atom],
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 12,
                requestor: wm.wm_check_window,
                selection: atoms.clipboard,
                target: atoms.targets,
                property: atoms.microbox_clip_prop,
            }
            .into(),
        );
        let wl_bytes = wm.drain_events(&mut wl_proxy).unwrap();
        let wl_msgs = parse_all_wl(&wl_bytes);
        let create_msg = wl_msgs
            .iter()
            .find(|m| m.opcode == WL_DATA_DEVICE_MANAGER_REQ_CREATE_DATA_SOURCE)
            .expect("create_data_source should be emitted");
        let source_id = read_u32(&create_msg.payload, 0).unwrap();
        let offered_mimes: Vec<String> = wl_msgs
            .iter()
            .filter(|m| m.obj_id == source_id && m.opcode == WL_DATA_SOURCE_REQ_OFFER)
            .map(|m| read_string(&m.payload, 0).unwrap().0.to_string())
            .collect();
        assert_eq!(
            offered_mimes,
            vec!["text/plain;charset=utf-8", "text/plain", "text/html"]
        );
        assert!(wl_msgs.iter().any(|m| {
            m.opcode == WL_DATA_DEVICE_REQ_SET_SELECTION
                && read_u32(&m.payload, 0).unwrap() == source_id
        }));

        // TARGETS property is deleted after reading
        let reqs = wm.conn().take_requests();
        assert!(reqs.iter().any(|r| r.opcode == 19)); // DeleteProperty

        // Wayland requests wl_data_source.send("text/plain", fd) -> ConvertSelection(UTF8_STRING)
        let (sock, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        wm.on_wayland_data_source_send(SelectionKind::Clipboard, "text/plain", sock.into());
        let reqs = wm.conn().take_requests();
        let conv_data = reqs.iter().find(|r| r.opcode == 24).unwrap();
        assert_eq!(
            u32::from_ne_bytes(conv_data.bytes[12..16].try_into().unwrap()),
            atoms.utf8_string
        );

        // X11 owner delivers payload -> ClipboardIoAction::WriteToWayland
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.utf8_string,
            b"copied from x11",
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 13,
                requestor: wm.wm_check_window,
                selection: atoms.clipboard,
                target: atoms.utf8_string,
                property: atoms.microbox_clip_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            ClipboardIoAction::WriteToWayland { data, .. } => {
                assert_eq!(data, b"copied from x11");
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // SelectionClear clears owns_x11
        wm.clipboard_sel.owns_x11 = true;
        wm.conn().push_event(
            SelectionClearEvent {
                response_type: SELECTION_CLEAR_EVENT,
                sequence: 0,
                time: 14,
                owner: wm.wm_check_window,
                selection: atoms.clipboard,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(!wm.clipboard_sel.owns_x11);
    }

    #[test]
    fn clipboard_fifo_queue_serializes_concurrent_sends() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy_with_clipboard();
        let atoms = *wm.atoms();
        let html_atom = wm
            .conn()
            .intern_atom(false, b"text/html")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        wm.clipboard_sel.x11_targets = vec![atoms.utf8_string, html_atom];
        wm.conn().take_requests();

        // Queue 3 concurrent wl_data_source.send requests: only the first issues ConvertSelection.
        let (s1, _p1) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s2, _p2) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s3, _p3) = std::os::unix::net::UnixStream::pair().unwrap();
        wm.on_wayland_data_source_send(SelectionKind::Clipboard, "text/plain", s1.into());
        wm.on_wayland_data_source_send(SelectionKind::Clipboard, "text/html", s2.into());
        wm.on_wayland_data_source_send(
            SelectionKind::Clipboard,
            "text/plain;charset=utf-8",
            s3.into(),
        );

        let reqs = wm.conn().take_requests();
        let convs: Vec<_> = reqs.iter().filter(|r| r.opcode == 24).collect();
        assert_eq!(convs.len(), 1);
        assert_eq!(
            u32::from_ne_bytes(convs[0].bytes[12..16].try_into().unwrap()),
            atoms.utf8_string
        );
        assert_eq!(wm.clipboard_sel.queued_x11_sends.len(), 2);

        // First SelectionNotify delivers UTF8_STRING and pumps the second (text/html).
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.utf8_string,
            b"first-payload",
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 20,
                requestor: wm.wm_check_window,
                selection: atoms.clipboard,
                target: atoms.utf8_string,
                property: atoms.microbox_clip_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            ClipboardIoAction::WriteToWayland { data, .. } => assert_eq!(data, b"first-payload"),
            other => panic!("unexpected action: {other:?}"),
        }
        let reqs = wm.conn().take_requests();
        let convs: Vec<_> = reqs.iter().filter(|r| r.opcode == 24).collect();
        assert_eq!(convs.len(), 1);
        assert_eq!(
            u32::from_ne_bytes(convs[0].bytes[12..16].try_into().unwrap()),
            html_atom
        );
        assert_eq!(wm.clipboard_sel.queued_x11_sends.len(), 1);

        // Second SelectionNotify fails with property == NONE -> drops FD and still pumps third!
        let flushes_before = wm.conn().flushes();
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 21,
                requestor: wm.wm_check_window,
                selection: atoms.clipboard,
                target: html_atom,
                property: x11rb::NONE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(wm.take_clipboard_actions().is_empty());
        assert!(wm.conn().flushes() > flushes_before);
        let reqs = wm.conn().take_requests();
        let convs: Vec<_> = reqs.iter().filter(|r| r.opcode == 24).collect();
        assert_eq!(convs.len(), 1);
        assert_eq!(
            u32::from_ne_bytes(convs[0].bytes[12..16].try_into().unwrap()),
            atoms.utf8_string
        );
        assert!(wm.clipboard_sel.queued_x11_sends.is_empty());

        // Third SelectionNotify finishes -> active_x11_send becomes None.
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.utf8_string,
            b"third-payload",
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 22,
                requestor: wm.wm_check_window,
                selection: atoms.clipboard,
                target: atoms.utf8_string,
                property: atoms.microbox_clip_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            ClipboardIoAction::WriteToWayland { data, .. } => assert_eq!(data, b"third-payload"),
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(wm.clipboard_sel.active_x11_send.is_none());

        // on_wayland_data_source_cancelled clears both active and queued sends.
        let (s4, _p4) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s5, _p5) = std::os::unix::net::UnixStream::pair().unwrap();
        wm.on_wayland_data_source_send(SelectionKind::Clipboard, "text/plain", s4.into());
        wm.on_wayland_data_source_send(SelectionKind::Clipboard, "text/html", s5.into());
        assert!(wm.clipboard_sel.active_x11_send.is_some());
        assert_eq!(wm.clipboard_sel.queued_x11_sends.len(), 1);
        wm.on_wayland_data_source_cancelled(SelectionKind::Clipboard);
        assert!(wm.clipboard_sel.active_x11_send.is_none());
        assert!(wm.clipboard_sel.queued_x11_sends.is_empty());
    }

    #[test]
    fn clipboard_incr_transfers_work_in_both_directions() {
        const XFIXES_OPCODE: u8 = 141;
        const XFIXES_FIRST_EVENT: u8 = 80;

        let conn = MockX11Connection::new(0x100);
        conn.set_xfixes(XFIXES_OPCODE, XFIXES_FIRST_EVENT);
        // incr_chunk_size() = (4160 - 64).clamp(4096, 262_144) = 4096
        conn.set_max_request_bytes(4096 + 64);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy_with_clipboard();
        let atoms = *wm.atoms();
        assert_eq!(wm.incr_chunk_size(), 4096);
        wm.conn().take_requests();

        // 1. Wayland -> X11: TIMESTAMP request and outgoing INCR for 5000-byte payload.
        wm.on_wayland_selection_offer(
            SelectionKind::Clipboard,
            vec!["text/plain;charset=utf-8".to_string()],
        );
        wm.conn().take_requests();

        let ts_prop = 9001;
        wm.conn().push_event(
            SelectionRequestEvent {
                response_type: SELECTION_REQUEST_EVENT,
                sequence: 0,
                time: 30,
                owner: wm.wm_check_window,
                requestor: 0x800,
                selection: atoms.clipboard,
                target: atoms.timestamp,
                property: ts_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let ts_cp = reqs.iter().find(|r| r.opcode == 18).unwrap();
        assert_eq!(
            u32::from_ne_bytes(ts_cp.bytes[12..16].try_into().unwrap()),
            u32::from(AtomEnum::INTEGER)
        );
        assert_eq!(
            u32::from_ne_bytes(ts_cp.bytes[24..28].try_into().unwrap()),
            0
        );
        let ts_notify = reqs.iter().find(|r| r.opcode == 25).unwrap();
        assert_eq!(
            SelectionNotifyEvent::try_parse(&ts_notify.bytes[12..44])
                .unwrap()
                .0
                .property,
            ts_prop
        );

        let paste_prop = 9002;
        wm.conn().push_event(
            SelectionRequestEvent {
                response_type: SELECTION_REQUEST_EVENT,
                sequence: 0,
                time: 31,
                owner: wm.wm_check_window,
                requestor: 0x800,
                selection: atoms.clipboard,
                target: atoms.utf8_string,
                property: paste_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let paste = match wm.take_clipboard_actions().into_iter().next().unwrap() {
            ClipboardIoAction::ReceiveFromWayland { paste, .. } => paste,
            other => panic!("unexpected action: {other:?}"),
        };
        wm.conn().take_requests();

        let payload: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
        wm.complete_x11_paste(paste, Some(&payload));
        let reqs = wm.conn().take_requests();
        // Subscribes PropertyChange on requestor 0x800 != root
        assert!(reqs.iter().any(|r| {
            r.opcode == 2
                && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == 0x800
                && u32::from_ne_bytes(r.bytes[12..16].try_into().unwrap())
                    == u32::from(EventMask::PROPERTY_CHANGE)
        }));
        // Writes INCR size property (32-bit, type = atoms.incr, value = [5000])
        let incr_prop = reqs.iter().find(|r| r.opcode == 18).unwrap();
        assert_eq!(
            u32::from_ne_bytes(incr_prop.bytes[12..16].try_into().unwrap()),
            atoms.incr
        );
        assert_eq!(
            u32::from_ne_bytes(incr_prop.bytes[24..28].try_into().unwrap()),
            5000
        );
        let notify = SelectionNotifyEvent::try_parse(
            &reqs.iter().find(|r| r.opcode == 25).unwrap().bytes[12..44],
        )
        .unwrap()
        .0;
        assert_eq!(notify.property, paste_prop);
        assert_eq!(wm.outgoing_incrs.len(), 1);

        // Chunk 1: requestor deletes property -> WM writes bytes[0..4096]
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x800,
                atom: paste_prop,
                time: 32,
                state: Property::DELETE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let chunk1 = reqs.iter().find(|r| r.opcode == 18).unwrap();
        let len1 = u32::from_ne_bytes(chunk1.bytes[20..24].try_into().unwrap()) as usize;
        assert_eq!(len1, 4096);
        assert_eq!(&chunk1.bytes[24..24 + len1], &payload[0..4096]);

        // Chunk 2: requestor deletes property -> WM writes bytes[4096..5000]
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x800,
                atom: paste_prop,
                time: 33,
                state: Property::DELETE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let chunk2 = reqs.iter().find(|r| r.opcode == 18).unwrap();
        let len2 = u32::from_ne_bytes(chunk2.bytes[20..24].try_into().unwrap()) as usize;
        assert_eq!(len2, 904);
        assert_eq!(&chunk2.bytes[24..24 + len2], &payload[4096..5000]);

        // Terminator: requestor deletes property -> WM writes 0 bytes and removes outgoing_incr
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x800,
                atom: paste_prop,
                time: 34,
                state: Property::DELETE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let term = reqs.iter().find(|r| r.opcode == 18).unwrap();
        assert_eq!(
            u32::from_ne_bytes(term.bytes[20..24].try_into().unwrap()),
            0
        );
        assert!(wm.outgoing_incrs.is_empty());

        // 2. X11 -> Wayland: meta-target filtering and incoming INCR with queued follow-up.
        let image_atom = wm
            .conn()
            .intern_atom(false, b"image/png")
            .unwrap()
            .reply()
            .unwrap()
            .atom;
        wm.conn().set_prop_u32(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            u32::from(AtomEnum::ATOM),
            &[
                atoms.targets,
                atoms.multiple,
                atoms.save_targets,
                atoms.timestamp,
                atoms.incr,
                atoms.utf8_string,
                image_atom,
            ],
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 40,
                requestor: wm.wm_check_window,
                selection: atoms.clipboard,
                target: atoms.targets,
                property: atoms.microbox_clip_prop,
            }
            .into(),
        );
        let wl_bytes = wm.drain_events(&mut wl_proxy).unwrap();
        let wl_msgs = parse_all_wl(&wl_bytes);
        let create_msg = wl_msgs
            .iter()
            .find(|m| m.opcode == WL_DATA_DEVICE_MANAGER_REQ_CREATE_DATA_SOURCE)
            .expect("create_data_source should be emitted");
        let source_id = read_u32(&create_msg.payload, 0).unwrap();
        let offered: Vec<String> = wl_msgs
            .iter()
            .filter(|m| m.obj_id == source_id && m.opcode == WL_DATA_SOURCE_REQ_OFFER)
            .map(|m| read_string(&m.payload, 0).unwrap().0.to_string())
            .collect();
        assert_eq!(
            offered,
            vec!["text/plain;charset=utf-8", "text/plain", "image/png"]
        );
        wm.conn().take_requests();

        let (s1, _p1) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s2, _p2) = std::os::unix::net::UnixStream::pair().unwrap();
        wm.on_wayland_data_source_send(SelectionKind::Clipboard, "text/plain", s1.into());
        wm.on_wayland_data_source_send(SelectionKind::Clipboard, "image/png", s2.into());
        wm.conn().take_requests();

        // Owner responds with INCR sentinel
        wm.conn().set_prop_u32(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.incr,
            &[5000],
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 41,
                requestor: wm.wm_check_window,
                selection: atoms.clipboard,
                target: atoms.utf8_string,
                property: atoms.microbox_clip_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(wm.take_clipboard_actions().is_empty());
        assert!(matches!(
            wm.clipboard_sel.active_x11_send,
            Some(ActiveX11Send::ReadingIncr { .. })
        ));
        let reqs = wm.conn().take_requests();
        assert!(reqs.iter().any(|r| r.opcode == 19)); // DeleteProperty acks INCR
        assert!(!reqs.iter().any(|r| r.opcode == 24)); // Queued image/png waits

        // Chunk 1 (4096 bytes)
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.utf8_string,
            &payload[0..4096],
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: wm.wm_check_window,
                atom: atoms.microbox_clip_prop,
                time: 42,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(wm.take_clipboard_actions().is_empty());
        assert!(wm.conn().take_requests().iter().any(|r| r.opcode == 19));

        // Chunk 2 (904 bytes)
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.utf8_string,
            &payload[4096..5000],
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: wm.wm_check_window,
                atom: atoms.microbox_clip_prop,
                time: 43,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(wm.take_clipboard_actions().is_empty());
        wm.conn().take_requests();

        // EOF chunk (0 bytes) -> emits WriteToWayland(5000 bytes) and pumps queued image/png!
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.utf8_string,
            &[],
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: wm.wm_check_window,
                atom: atoms.microbox_clip_prop,
                time: 44,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            ClipboardIoAction::WriteToWayland { data, .. } => assert_eq!(data, &payload),
            other => panic!("unexpected action: {other:?}"),
        }
        let reqs = wm.conn().take_requests();
        let next_conv = reqs.iter().find(|r| r.opcode == 24).unwrap();
        assert_eq!(
            u32::from_ne_bytes(next_conv.bytes[12..16].try_into().unwrap()),
            image_atom
        );
        assert!(matches!(
            wm.clipboard_sel.active_x11_send,
            Some(ActiveX11Send::WaitingNotify { target, .. }) if target == image_atom
        ));

        // New XFixes owner cancels in-flight send/queue before requesting TARGETS
        wm.conn().push_event(
            xfixes::SelectionNotifyEvent {
                response_type: XFIXES_FIRST_EVENT + xfixes::SELECTION_NOTIFY_EVENT,
                subtype: xfixes::SelectionEvent::SET_SELECTION_OWNER,
                sequence: 0,
                window: 0x100,
                owner: 0x600,
                selection: atoms.clipboard,
                timestamp: 45,
                selection_timestamp: 45,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(wm.clipboard_sel.active_x11_send.is_none());
        assert!(wm.clipboard_sel.queued_x11_sends.is_empty());
    }

    #[test]
    fn primary_selection_bridges_both_directions() {
        const XFIXES_OPCODE: u8 = 141;
        const XFIXES_FIRST_EVENT: u8 = 80;

        let conn = MockX11Connection::new(0x100);
        conn.set_xfixes(XFIXES_OPCODE, XFIXES_FIRST_EVENT);
        conn.set_max_request_bytes(4096 + 64);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let atoms = *wm.atoms();
        wm.conn().take_requests();

        // Set up WlProxyState with wl_seat, wl_data_device_manager, zwp_primary_selection_device_manager_v1,
        // and a pointer button serial (NO keyboard focus!) to verify PRIMARY does not require keyboard focus.
        let mut wl_proxy = WlProxyState::new();
        let mut req = Vec::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        p.clear();
        put_u32(&mut p, 1);
        put_string(&mut p, "wl_seat");
        put_u32(&mut p, 7);
        put_u32(&mut p, 10);
        encode_wl_message(&mut req, 2, WL_REGISTRY_REQ_BIND, &p);
        p.clear();
        put_u32(&mut p, 11);
        encode_wl_message(&mut req, 10, WL_SEAT_REQ_GET_POINTER, &p);
        wl_proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        for (name, iface, ver) in [
            (1, "wl_seat", 7),
            (2, "wl_data_device_manager", 3),
            (3, "zwp_primary_selection_device_manager_v1", 1),
        ] {
            let mut g = Vec::new();
            put_u32(&mut g, name);
            put_string(&mut g, iface);
            put_u32(&mut g, ver);
            encode_wl_message(&mut up, 2, WL_REGISTRY_EVT_GLOBAL, &g);
        }
        p.clear();
        put_u32(&mut p, 77); // serial
        put_u32(&mut p, 0);
        put_u32(&mut p, 272);
        put_u32(&mut p, 1);
        encode_wl_message(&mut up, 11, WL_POINTER_EVT_BUTTON, &p);
        let (_, syn_up, _, _) = wl_proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_msgs = parse_all_wl(&syn_up);
        let pm_id = read_u32(
            &syn_msgs[3].payload,
            read_string(&syn_msgs[3].payload, 4).unwrap().1 + 4,
        )
        .unwrap();
        let pd_id = read_u32(&syn_msgs[4].payload, 0).unwrap();

        // 1. Wayland -> X11 PRIMARY: offer, TARGETS, paste, and clear.
        wm.on_wayland_selection_offer(
            SelectionKind::Primary,
            vec!["text/plain;charset=utf-8".to_string()],
        );
        let reqs = wm.conn().take_requests();
        let set_owner = reqs.iter().find(|r| r.opcode == 22).unwrap();
        assert_eq!(
            u32::from_ne_bytes(set_owner.bytes[8..12].try_into().unwrap()),
            atoms.primary
        );

        let paste_prop = 9100;
        wm.conn().push_event(
            SelectionRequestEvent {
                response_type: SELECTION_REQUEST_EVENT,
                sequence: 0,
                time: 50,
                owner: wm.wm_check_window,
                requestor: 0x801,
                selection: atoms.primary,
                target: atoms.utf8_string,
                property: paste_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        let paste = match actions.into_iter().next().unwrap() {
            ClipboardIoAction::ReceiveFromWayland {
                kind: SelectionKind::Primary,
                mime_type,
                paste,
            } => {
                assert_eq!(mime_type, "text/plain;charset=utf-8");
                assert_eq!(paste.selection, atoms.primary);
                paste
            }
            other => panic!("unexpected action: {other:?}"),
        };
        wm.complete_x11_paste(paste, Some(b"middle-click paste"));
        let reqs = wm.conn().take_requests();
        let data_prop = reqs.iter().find(|r| r.opcode == 18).unwrap();
        let len = u32::from_ne_bytes(data_prop.bytes[20..24].try_into().unwrap()) as usize;
        assert_eq!(&data_prop.bytes[24..24 + len], b"middle-click paste");

        wm.on_wayland_selection_cleared(SelectionKind::Primary);
        assert!(!wm.primary_sel.owns_x11);
        wm.conn().take_requests();

        // 2. X11 -> Wayland PRIMARY: XFixesSelectionNotify -> ConvertSelection(_MICROBOX_PRIMARY) ->
        //    zwp_primary_selection_device_v1.set_selection -> send + concurrent INCR isolation!
        wm.conn().push_event(
            xfixes::SelectionNotifyEvent {
                response_type: XFIXES_FIRST_EVENT + xfixes::SELECTION_NOTIFY_EVENT,
                subtype: xfixes::SelectionEvent::SET_SELECTION_OWNER,
                sequence: 0,
                window: 0x100,
                owner: 0x501,
                selection: atoms.primary,
                timestamp: 51,
                selection_timestamp: 51,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let conv = reqs.iter().find(|r| r.opcode == 24).unwrap();
        assert_eq!(
            u32::from_ne_bytes(conv.bytes[8..12].try_into().unwrap()),
            atoms.primary
        );
        assert_eq!(
            u32::from_ne_bytes(conv.bytes[16..20].try_into().unwrap()),
            atoms.microbox_primary_prop
        );

        wm.conn().set_prop_u32(
            wm.wm_check_window,
            atoms.microbox_primary_prop,
            u32::from(AtomEnum::ATOM),
            &[atoms.utf8_string],
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 52,
                requestor: wm.wm_check_window,
                selection: atoms.primary,
                target: atoms.targets,
                property: atoms.microbox_primary_prop,
            }
            .into(),
        );
        let wl_bytes = wm.drain_events(&mut wl_proxy).unwrap();
        let wl_msgs = parse_all_wl(&wl_bytes);
        let create_src = wl_msgs
            .iter()
            .find(|m| {
                m.obj_id == pm_id
                    && m.opcode == ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_REQ_CREATE_SOURCE
            })
            .expect("primary create_source should be emitted without keyboard focus");
        let psrc_id = read_u32(&create_src.payload, 0).unwrap();
        assert!(wl_msgs.iter().any(|m| {
            m.obj_id == pd_id
                && m.opcode == ZWP_PRIMARY_SELECTION_DEVICE_V1_REQ_SET_SELECTION
                && read_u32(&m.payload, 0).unwrap() == psrc_id
                && read_u32(&m.payload, 4).unwrap() == 77
        }));
        wm.conn().take_requests();

        // Start concurrent ReadingIncr on BOTH CLIPBOARD and PRIMARY to verify property isolation.
        let (s_clip, _p_clip) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s_prim, _p_prim) = std::os::unix::net::UnixStream::pair().unwrap();
        wm.on_wayland_data_source_send(SelectionKind::Clipboard, "text/plain", s_clip.into());
        wm.on_wayland_data_source_send(SelectionKind::Primary, "text/plain", s_prim.into());
        wm.conn().take_requests();

        wm.conn().set_prop_u32(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.incr,
            &[4],
        );
        wm.conn().set_prop_u32(
            wm.wm_check_window,
            atoms.microbox_primary_prop,
            atoms.incr,
            &[7],
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 53,
                requestor: wm.wm_check_window,
                selection: atoms.clipboard,
                target: atoms.utf8_string,
                property: atoms.microbox_clip_prop,
            }
            .into(),
        );
        wm.conn().push_event(
            SelectionNotifyEvent {
                response_type: SELECTION_NOTIFY_EVENT,
                sequence: 0,
                time: 54,
                requestor: wm.wm_check_window,
                selection: atoms.primary,
                target: atoms.utf8_string,
                property: atoms.microbox_primary_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(matches!(
            wm.clipboard_sel.active_x11_send,
            Some(ActiveX11Send::ReadingIncr { .. })
        ));
        assert!(matches!(
            wm.primary_sel.active_x11_send,
            Some(ActiveX11Send::ReadingIncr { .. })
        ));

        // Deliver PRIMARY chunk + EOF on _MICROBOX_PRIMARY, then CLIPBOARD chunk + EOF on _MICROBOX_CLIPBOARD.
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_primary_prop,
            atoms.utf8_string,
            b"prim123",
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: wm.wm_check_window,
                atom: atoms.microbox_primary_prop,
                time: 55,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_primary_prop,
            atoms.utf8_string,
            &[],
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: wm.wm_check_window,
                atom: atoms.microbox_primary_prop,
                time: 56,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            ClipboardIoAction::WriteToWayland { data, .. } => assert_eq!(data, b"prim123"),
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(wm.primary_sel.active_x11_send.is_none());
        assert!(matches!(
            wm.clipboard_sel.active_x11_send,
            Some(ActiveX11Send::ReadingIncr { .. })
        ));

        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.utf8_string,
            b"clip",
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: wm.wm_check_window,
                atom: atoms.microbox_clip_prop,
                time: 57,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        wm.conn().set_prop_bytes(
            wm.wm_check_window,
            atoms.microbox_clip_prop,
            atoms.utf8_string,
            &[],
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: wm.wm_check_window,
                atom: atoms.microbox_clip_prop,
                time: 58,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        match &actions[0] {
            ClipboardIoAction::WriteToWayland { data, .. } => assert_eq!(data, b"clip"),
            other => panic!("unexpected action: {other:?}"),
        }
        assert!(wm.clipboard_sel.active_x11_send.is_none());
    }

    #[test]
    fn globally_active_icccm_focus_sends_only_take_focus_sets_wm_state_and_restores_mru_focus() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();
        wm.conn().take_requests();

        // Map window 0x810 (normal input model, WM_DELETE_WINDOW only)
        wm.conn().set_prop_u32(
            0x810,
            atoms.wm_protocols,
            u32::from(AtomEnum::ATOM),
            &[atoms.wm_delete_window],
        );
        wm.on_wl_surface_serial(81, 810, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x810,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x810,
                atoms.wl_surface_serial,
                ClientMessageData::from([810, 0, 0, 0, 0]),
            )
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let map1_reqs = wm.conn().take_requests();
        let wm_state_normal = map1_reqs
            .iter()
            .find(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == 0x810
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == atoms.wm_state
            })
            .expect("MapRequest must set WM_STATE");
        assert_eq!(
            u32::from_ne_bytes(wm_state_normal.bytes[24..28].try_into().unwrap()),
            1
        );
        assert_eq!(
            u32::from_ne_bytes(wm_state_normal.bytes[28..32].try_into().unwrap()),
            0
        );

        // Activate 0x810 -> focus_history = [0x810], SetInputFocus sent
        wm.on_toplevel_configure(81, 0, 0, true, false);
        assert_eq!(wm.active_window, Some(0x810));
        assert_eq!(wm.focus_history, vec![0x810]);
        let act1_reqs = wm.conn().take_requests();
        assert!(act1_reqs.iter().any(|r| r.opcode == 42));

        // Map window 0x820 as ICCCM Globally Active (WM_HINTS: flags=1, input=0; WM_TAKE_FOCUS)
        wm.conn().set_prop_u32(
            0x820,
            atoms.wm_hints,
            atoms.wm_hints,
            &[1, 0, 1, 0, 0, 0, 0, 0, 0],
        );
        wm.conn().set_prop_u32(
            0x820,
            atoms.wm_protocols,
            u32::from(AtomEnum::ATOM),
            &[atoms.wm_take_focus],
        );
        wm.on_wl_surface_serial(82, 820, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x820,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x820,
                atoms.wl_surface_serial,
                ClientMessageData::from([820, 0, 0, 0, 0]),
            )
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(wm.windows.get(&0x820).unwrap().no_input);
        wm.conn().take_requests();

        // Activate 0x820 -> must NOT send SetInputFocus, MUST update _NET_ACTIVE_WINDOW and send WM_TAKE_FOCUS
        wm.on_toplevel_configure(82, 0, 0, true, false);
        assert_eq!(wm.active_window, Some(0x820));
        assert_eq!(wm.focus_history, vec![0x810, 0x820]);
        let act2_reqs = wm.conn().take_requests();
        assert!(
            !act2_reqs.iter().any(|r| r.opcode == 42),
            "Globally Active window with WM_HINTS.input == 0 must not receive SetInputFocus"
        );
        let active_prop = act2_reqs
            .iter()
            .find(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap())
                        == atoms.net_active_window
            })
            .unwrap();
        assert_eq!(
            u32::from_ne_bytes(active_prop.bytes[24..28].try_into().unwrap()),
            0x820
        );
        let take_focus = act2_reqs.iter().find(|r| r.opcode == 25).unwrap();
        assert_eq!(
            u32::from_ne_bytes(take_focus.bytes[4..8].try_into().unwrap()),
            0x820
        );
        assert_eq!(
            u32::from_ne_bytes(take_focus.bytes[24..28].try_into().unwrap()),
            atoms.wm_take_focus
        );

        // Unmap 0x820 -> restores MRU focus to 0x810 and sets WM_STATE = 0 (Withdrawn) on 0x820
        wm.conn().push_event(
            UnmapNotifyEvent {
                response_type: 18,
                sequence: 0,
                event: 0x100,
                window: 0x820,
                from_configure: false,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert_eq!(wm.active_window, Some(0x810));
        assert_eq!(wm.focus_history, vec![0x810]);
        let unmap2_reqs = wm.conn().take_requests();
        let restored_focus = unmap2_reqs.iter().find(|r| r.opcode == 42).unwrap();
        assert_eq!(
            u32::from_ne_bytes(restored_focus.bytes[4..8].try_into().unwrap()),
            0x810
        );
        let restored_prop_idx = unmap2_reqs
            .iter()
            .position(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap())
                        == atoms.net_active_window
            })
            .unwrap();
        assert_eq!(
            u32::from_ne_bytes(unmap2_reqs[restored_prop_idx].bytes[24..28].try_into().unwrap()),
            0x810
        );
        let withdrawn_idx = unmap2_reqs
            .iter()
            .position(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == 0x820
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == atoms.wm_state
            })
            .unwrap();
        assert!(withdrawn_idx > restored_prop_idx);
        assert_eq!(
            u32::from_ne_bytes(unmap2_reqs[withdrawn_idx].bytes[24..28].try_into().unwrap()),
            0
        );

        // Toggle PropertyNotify(WM_HINTS) on 0x810 to no_input=true
        wm.conn().set_prop_u32(
            0x810,
            atoms.wm_hints,
            atoms.wm_hints,
            &[1, 0, 1, 0, 0, 0, 0, 0, 0],
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x810,
                atom: atoms.wm_hints,
                time: 0,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(wm.windows.get(&0x810).unwrap().no_input);
    }

    #[test]
    fn pointer_enter_raises_window_and_reparent_away_destroys_role() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        wm.on_wl_surface_serial(90, 900, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x900,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x900,
                atoms.wl_surface_serial,
                ClientMessageData::from([900, 0, 0, 0, 0]),
            )
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        wm.on_toplevel_configure(90, 0, 0, true, false);
        wm.conn().take_requests();

        // Pointer enter raises window 0x900 with StackMode::ABOVE and records hovered_window
        let flushes_before = wm.conn().flushes();
        wm.on_surface_pointer_enter(90);
        assert_eq!(wm.hovered_window, Some(0x900));
        assert_eq!(wm.conn().flushes(), flushes_before + 1);
        let raise_reqs = wm.conn().take_requests();
        let cfg_req = raise_reqs.iter().find(|r| r.opcode == 12).unwrap();
        assert_eq!(
            u32::from_ne_bytes(cfg_req.bytes[4..8].try_into().unwrap()),
            0x900
        );
        assert_eq!(
            u16::from_ne_bytes(cfg_req.bytes[8..10].try_into().unwrap()),
            u16::from(ConfigWindow::STACK_MODE)
        );
        assert_eq!(
            u32::from_ne_bytes(cfg_req.bytes[12..16].try_into().unwrap()),
            u32::from(StackMode::ABOVE)
        );

        // ReparentNotify to root updates x/y without destroying the Wayland role
        wm.conn().push_event(
            ReparentNotifyEvent {
                response_type: 21,
                sequence: 0,
                event: 0x100,
                window: 0x900,
                parent: 0x100,
                x: 42,
                y: 84,
                override_redirect: false,
            }
            .into(),
        );
        assert!(wm.drain_events(&mut wl_proxy).unwrap().is_empty());
        assert_eq!(wm.windows.get(&0x900).unwrap().x, 42);
        assert_eq!(wm.windows.get(&0x900).unwrap().y, 84);
        assert!(wm.windows.get(&0x900).unwrap().toplevel_created);

        // ReparentNotify away from root destroys Wayland role, clears hover/active/surface, sets WM_STATE=0
        wm.conn().take_requests();
        wm.conn().push_event(
            ReparentNotifyEvent {
                response_type: 21,
                sequence: 0,
                event: 0x100,
                window: 0x900,
                parent: 0x999,
                x: 0,
                y: 0,
                override_redirect: false,
            }
            .into(),
        );
        let reparent_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert!(reparent_wl.iter().any(|m| m.opcode == XDG_TOPLEVEL_REQ_DESTROY));
        assert!(reparent_wl.iter().any(|m| m.opcode == XDG_SURFACE_REQ_DESTROY));
        assert_eq!(wm.hovered_window, None);
        assert_eq!(wm.active_window, None);
        assert!(!wm.surface_to_window.contains_key(&90));
        let st = wm.windows.get(&0x900).unwrap();
        assert!(!st.mapped);
        assert!(!st.toplevel_created);
        assert_eq!(st.wl_surface_id, None);
        let reparent_reqs = wm.conn().take_requests();
        let wm_state_withdrawn = reparent_reqs
            .iter()
            .find(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == 0x900
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == atoms.wm_state
            })
            .unwrap();
        assert_eq!(
            u32::from_ne_bytes(wm_state_withdrawn.bytes[24..28].try_into().unwrap()),
            0
        );
    }

    #[test]
    fn parentless_or_promotes_to_toplevel_and_popup_configure_syncs_geometry() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        // 1. Parentless override-redirect window 0x710 (no active/hovered/transient parent)
        // must fall back to creating an xdg_toplevel instead of being dropped.
        wm.conn().set_geometry(0x710, 100, 200, 400, 300);
        wm.on_wl_surface_serial(100, 1000, &mut wl_proxy);
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x710,
                atoms.wl_surface_serial,
                ClientMessageData::from([1000, 0, 0, 0, 0]),
            )
            .into(),
        );
        wm.conn().push_event(
            MapNotifyEvent {
                response_type: 19,
                sequence: 0,
                event: 0x100,
                window: 0x710,
                override_redirect: true,
            }
            .into(),
        );
        let splash_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(splash_msgs[2].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        assert_eq!(splash_msgs[3].opcode, XDG_SURFACE_REQ_GET_TOPLEVEL);
        let st_710 = wm.windows.get(&0x710).unwrap();
        assert!(st_710.toplevel_created);
        assert!(!st_710.popup_created);
        assert_eq!(st_710.popup_parent, None);

        // Activate 0x710 as the active parent toplevel
        wm.on_toplevel_configure(100, 400, 300, true, false);
        wm.conn().take_requests();

        // 2. Non-OR window 0x711 with _NET_WM_WINDOW_TYPE_POPUP_MENU maps as a popup
        // parented to active window 0x710.
        wm.conn().set_prop_u32(
            0x711,
            atoms.net_wm_window_type,
            u32::from(AtomEnum::ATOM),
            &[atoms.net_wm_window_type_popup_menu],
        );
        wm.conn().push_event(
            CreateNotifyEvent {
                response_type: 16,
                sequence: 0,
                parent: 0x100,
                window: 0x711,
                x: 150,
                y: 250,
                width: 180,
                height: 220,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x711,
            }
            .into(),
        );
        wm.on_wl_surface_serial(101, 1001, &mut wl_proxy);
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x711,
                atoms.wl_surface_serial,
                ClientMessageData::from([1001, 0, 0, 0, 0]),
            )
            .into(),
        );
        let menu_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(menu_msgs[9].opcode, XDG_SURFACE_REQ_GET_POPUP);
        let menu_xdg_surf = read_u32(&menu_msgs[8].payload, 0).unwrap();
        let st_711 = wm.windows.get(&0x711).unwrap();
        assert!(st_711.window_type_is_popup);
        assert!(st_711.popup_created);
        assert!(!st_711.toplevel_created);
        assert_eq!(st_711.popup_parent, Some(0x710));

        // 3. Nested OR submenu 0x712 with WM_TRANSIENT_FOR -> popup 0x711 (popup-of-popup)
        wm.conn().set_prop_u32(
            0x712,
            atoms.wm_transient_for,
            u32::from(AtomEnum::WINDOW),
            &[0x711],
        );
        wm.conn().set_geometry(0x712, 320, 290, 120, 90);
        wm.on_wl_surface_serial(102, 1002, &mut wl_proxy);
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x712,
                atoms.wl_surface_serial,
                ClientMessageData::from([1002, 0, 0, 0, 0]),
            )
            .into(),
        );
        wm.conn().push_event(
            MapNotifyEvent {
                response_type: 19,
                sequence: 0,
                event: 0x100,
                window: 0x712,
                override_redirect: true,
            }
            .into(),
        );
        let submenu_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(submenu_msgs[9].opcode, XDG_SURFACE_REQ_GET_POPUP);
        assert_eq!(read_u32(&submenu_msgs[9].payload, 4).unwrap(), menu_xdg_surf);
        assert_eq!(read_i32(&submenu_msgs[4].payload, 0).unwrap(), 170);
        assert_eq!(read_i32(&submenu_msgs[4].payload, 4).unwrap(), 40);
        assert_eq!(wm.windows.get(&0x712).unwrap().popup_parent, Some(0x711));

        // 4. on_popup_configure translates compositor parent-relative coords back to X11 root coords
        wm.conn().take_requests();
        let flushes_before = wm.conn().flushes();
        wm.on_popup_configure(101, 20, 30, 190, 240);
        assert_eq!(wm.conn().flushes(), flushes_before + 1);
        let cfg_reqs = wm.conn().take_requests();
        let cfg = cfg_reqs.iter().find(|r| r.opcode == 12).unwrap();
        assert_eq!(u32::from_ne_bytes(cfg.bytes[4..8].try_into().unwrap()), 0x711);
        assert_eq!(
            u16::from_ne_bytes(cfg.bytes[8..10].try_into().unwrap()),
            u16::from(
                ConfigWindow::X | ConfigWindow::Y | ConfigWindow::WIDTH | ConfigWindow::HEIGHT
            )
        );
        assert_eq!(i32::from_ne_bytes(cfg.bytes[12..16].try_into().unwrap()), 120);
        assert_eq!(i32::from_ne_bytes(cfg.bytes[16..20].try_into().unwrap()), 230);
        assert_eq!(u32::from_ne_bytes(cfg.bytes[20..24].try_into().unwrap()), 190);
        assert_eq!(u32::from_ne_bytes(cfg.bytes[24..28].try_into().unwrap()), 240);
        assert_eq!(
            wm.windows.get(&0x711).unwrap().last_configured_geom,
            Some((120, 230, 190, 240))
        );

        // No-op on_popup_configure with unchanged geometry does nothing
        wm.on_popup_configure(101, 20, 30, 190, 240);
        assert_eq!(wm.conn().flushes(), flushes_before + 1);
        assert!(wm.conn().take_requests().is_empty());

        // Echo ConfigureNotify matching last_configured_geom clears it and skips reposition_popup
        wm.conn().push_event(
            ConfigureNotifyEvent {
                response_type: 22,
                sequence: 0,
                event: 0x100,
                window: 0x711,
                above_sibling: 0,
                x: 120,
                y: 230,
                width: 190,
                height: 240,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        assert!(wm.drain_events(&mut wl_proxy).unwrap().is_empty());
        assert_eq!(wm.windows.get(&0x711).unwrap().last_configured_geom, None);

        // Stacking-only ConfigureNotify (same geometry) does NOT emit reposition_popup
        wm.conn().push_event(
            ConfigureNotifyEvent {
                response_type: 22,
                sequence: 0,
                event: 0x100,
                window: 0x711,
                above_sibling: 0x710,
                x: 120,
                y: 230,
                width: 190,
                height: 240,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        assert!(wm.drain_events(&mut wl_proxy).unwrap().is_empty());

        // Geometry-changing ConfigureNotify DOES emit reposition_popup with parent-relative coords
        wm.conn().push_event(
            ConfigureNotifyEvent {
                response_type: 22,
                sequence: 0,
                event: 0x100,
                window: 0x711,
                above_sibling: 0,
                x: 165,
                y: 275,
                width: 210,
                height: 250,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        let repo_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(repo_msgs.len(), 8);
        assert_eq!(repo_msgs[1].opcode, XDG_POSITIONER_REQ_SET_SIZE);
        assert_eq!(read_i32(&repo_msgs[1].payload, 0).unwrap(), 210);
        assert_eq!(read_i32(&repo_msgs[1].payload, 4).unwrap(), 250);
        assert_eq!(repo_msgs[2].opcode, XDG_POSITIONER_REQ_SET_ANCHOR_RECT);
        assert_eq!(read_i32(&repo_msgs[2].payload, 0).unwrap(), 65);
        assert_eq!(read_i32(&repo_msgs[2].payload, 4).unwrap(), 75);
        assert_eq!(repo_msgs[6].opcode, XDG_POPUP_REQ_REPOSITION);
        assert_eq!(repo_msgs[7].opcode, XDG_POSITIONER_REQ_DESTROY);

        // PropertyNotify(_NET_WM_WINDOW_TYPE) clears window_type_is_popup when changed to normal
        wm.conn().set_prop_u32(
            0x711,
            atoms.net_wm_window_type,
            u32::from(AtomEnum::ATOM),
            &[99999],
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x711,
                atom: atoms.net_wm_window_type,
                time: 0,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        assert!(!wm.windows.get(&0x711).unwrap().window_type_is_popup);
    }

    #[test]
    fn configure_request_ignores_xy_on_mapped_toplevel_but_allows_unmapped_and_resize() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let mut wl_proxy = setup_wl_proxy();
        let atoms = *wm.atoms();

        // Pre-map ConfigureRequest on 0x500 allows X/Y and WIDTH/HEIGHT (10, 20, 400, 300)
        wm.conn().push_event(
            ConfigureRequestEvent {
                response_type: 23,
                stack_mode: StackMode::ABOVE,
                sequence: 0,
                parent: 0x100,
                window: 0x500,
                sibling: 0,
                x: 10,
                y: 20,
                width: 400,
                height: 300,
                border_width: 0,
                value_mask: ConfigWindow::X
                    | ConfigWindow::Y
                    | ConfigWindow::WIDTH
                    | ConfigWindow::HEIGHT,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let pre_reqs = wm.conn().take_requests();
        let pre_cfg = pre_reqs.iter().find(|r| r.opcode == 12).unwrap();
        assert_eq!(
            u16::from_ne_bytes(pre_cfg.bytes[8..10].try_into().unwrap()),
            u16::from(
                ConfigWindow::X
                    | ConfigWindow::Y
                    | ConfigWindow::WIDTH
                    | ConfigWindow::HEIGHT
            )
        );
        assert_eq!(
            (
                wm.windows.get(&0x500).unwrap().x,
                wm.windows.get(&0x500).unwrap().y,
            ),
            (10, 20)
        );

        // Map toplevel 0x500
        wm.on_wl_surface_serial(50, 500, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x500,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x500,
                atoms.wl_surface_serial,
                ClientMessageData::from([500, 0, 0, 0, 0]),
            )
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        wm.conn().take_requests();

        // ConfigureRequest on mapped toplevel 0x500 strips X/Y while honoring WIDTH/HEIGHT/STACK_MODE
        wm.conn().push_event(
            ConfigureRequestEvent {
                response_type: 23,
                stack_mode: StackMode::ABOVE,
                sequence: 0,
                parent: 0x100,
                window: 0x500,
                sibling: 0,
                x: 250,
                y: 350,
                width: 800,
                height: 600,
                border_width: 0,
                value_mask: ConfigWindow::X
                    | ConfigWindow::Y
                    | ConfigWindow::WIDTH
                    | ConfigWindow::HEIGHT
                    | ConfigWindow::STACK_MODE,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs = wm.conn().take_requests();
        let cfg = reqs.iter().find(|r| r.opcode == 12).unwrap();
        assert_eq!(u32::from_ne_bytes(cfg.bytes[4..8].try_into().unwrap()), 0x500);
        assert_eq!(
            u16::from_ne_bytes(cfg.bytes[8..10].try_into().unwrap()),
            u16::from(ConfigWindow::WIDTH | ConfigWindow::HEIGHT | ConfigWindow::STACK_MODE)
        );
        assert_eq!(u32::from_ne_bytes(cfg.bytes[12..16].try_into().unwrap()), 800);
        assert_eq!(u32::from_ne_bytes(cfg.bytes[16..20].try_into().unwrap()), 600);
        let st500 = wm.windows.get(&0x500).unwrap();
        assert_eq!((st500.x, st500.y, st500.width, st500.height), (10, 20, 800, 600));

        // ConfigureRequest on unmapped window 0x501 allows X/Y and WIDTH/HEIGHT
        wm.conn().push_event(
            ConfigureRequestEvent {
                response_type: 23,
                stack_mode: StackMode::ABOVE,
                sequence: 0,
                parent: 0x100,
                window: 0x501,
                sibling: 0,
                x: 40,
                y: 60,
                width: 320,
                height: 240,
                border_width: 0,
                value_mask: ConfigWindow::X
                    | ConfigWindow::Y
                    | ConfigWindow::WIDTH
                    | ConfigWindow::HEIGHT,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let reqs_unmapped = wm.conn().take_requests();
        let cfg_unmapped = reqs_unmapped.iter().find(|r| r.opcode == 12).unwrap();
        assert_eq!(
            u32::from_ne_bytes(cfg_unmapped.bytes[4..8].try_into().unwrap()),
            0x501
        );
        assert_eq!(
            u16::from_ne_bytes(cfg_unmapped.bytes[8..10].try_into().unwrap()),
            u16::from(
                ConfigWindow::X
                    | ConfigWindow::Y
                    | ConfigWindow::WIDTH
                    | ConfigWindow::HEIGHT
            )
        );
        let st501 = wm.windows.get(&0x501).unwrap();
        assert_eq!((st501.x, st501.y, st501.width, st501.height), (40, 60, 320, 240));
    }

    #[test]
    fn motif_csd_normal_hints_and_moveresize_forward_to_wayland() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let atoms = *wm.atoms();
        let init_reqs = wm.conn().take_requests();

        // _NET_SUPPORTED includes _NET_WM_MOVERESIZE
        let net_supported_req = init_reqs
            .iter()
            .find(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == 0x100
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == atoms.net_supported
            })
            .expect("_NET_SUPPORTED should be set on root");
        let num_atoms =
            u32::from_ne_bytes(net_supported_req.bytes[20..24].try_into().unwrap()) as usize;
        let supported: Vec<Atom> = net_supported_req.bytes[24..24 + num_atoms * 4]
            .chunks_exact(4)
            .map(|c| u32::from_ne_bytes(c.try_into().unwrap()))
            .collect();
        assert!(supported.contains(&atoms.net_wm_moveresize));

        // Setup wl_proxy with xdg_wm_base, zxdg_decoration_manager_v1, wl_seat, and pointer press serial
        let mut wl_proxy = WlProxyState::new();
        let mut req = Vec::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        wl_proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        for (name, iface, ver) in [
            (1, "xdg_wm_base", 5),
            (2, "zxdg_decoration_manager_v1", 1),
            (3, "wl_seat", 7),
        ] {
            let mut g = Vec::new();
            put_u32(&mut g, name);
            put_string(&mut g, iface);
            put_u32(&mut g, ver);
            encode_wl_message(&mut up, 2, WL_REGISTRY_EVT_GLOBAL, &g);
        }
        wl_proxy.process_upstream(&up, Vec::new()).unwrap();

        let mut ds = Vec::new();
        let mut bp = Vec::new();
        put_u32(&mut bp, 3);
        put_string(&mut bp, "wl_seat");
        put_u32(&mut bp, 7);
        put_u32(&mut bp, 50);
        encode_wl_message(&mut ds, 2, WL_REGISTRY_REQ_BIND, &bp);
        bp.clear();
        put_u32(&mut bp, 52);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_POINTER, &bp);
        wl_proxy.process_downstream(&ds).unwrap();

        let mut btn_ev = Vec::new();
        bp.clear();
        put_u32(&mut bp, 777); // serial
        put_u32(&mut bp, 10); // time
        put_u32(&mut bp, 272); // BTN_LEFT
        put_u32(&mut bp, 1); // pressed
        encode_wl_message(&mut btn_ev, 52, WL_POINTER_EVT_BUTTON, &bp);
        wl_proxy.process_upstream(&btn_ev, Vec::new()).unwrap();

        // 1. Window 0x500 with _MOTIF_WM_HINTS.decorations == 0 and WM_NORMAL_HINTS PMinSize|PMaxSize
        wm.conn().set_prop_u32(
            0x500,
            atoms.motif_wm_hints,
            atoms.motif_wm_hints,
            &[2, 0, 0, 0, 0],
        );
        wm.conn().set_prop_u32(
            0x500,
            atoms.wm_normal_hints,
            atoms.wm_normal_hints,
            &[(1 << 4) | (1 << 5), 0, 0, 0, 0, 320, 240, 1600, 900],
        );
        wm.on_wl_surface_serial(60, 600, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x500,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x500,
                atoms.wl_surface_serial,
                ClientMessageData::from([600, 0, 0, 0, 0]),
            )
            .into(),
        );
        let create_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        let toplevel_id = read_u32(&create_msgs[3].payload, 0).unwrap();
        let deco_id = read_u32(&create_msgs[4].payload, 0).unwrap();
        assert_eq!(create_msgs[5].obj_id, deco_id);
        assert_eq!(create_msgs[5].opcode, ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE);
        assert_eq!(
            read_u32(&create_msgs[5].payload, 0).unwrap(),
            ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE
        );
        let min_msg = create_msgs
            .iter()
            .find(|m| m.obj_id == toplevel_id && m.opcode == XDG_TOPLEVEL_REQ_SET_MIN_SIZE)
            .unwrap();
        assert_eq!(read_i32(&min_msg.payload, 0).unwrap(), 320);
        assert_eq!(read_i32(&min_msg.payload, 4).unwrap(), 240);
        let max_msg = create_msgs
            .iter()
            .find(|m| m.obj_id == toplevel_id && m.opcode == XDG_TOPLEVEL_REQ_SET_MAX_SIZE)
            .unwrap();
        assert_eq!(read_i32(&max_msg.payload, 0).unwrap(), 1600);
        assert_eq!(read_i32(&max_msg.payload, 4).unwrap(), 900);

        // 2. Live PropertyNotify updates for _MOTIF_WM_HINTS (SSD) and WM_NORMAL_HINTS
        wm.conn().set_prop_u32(
            0x500,
            atoms.motif_wm_hints,
            atoms.motif_wm_hints,
            &[2, 0, 1, 0, 0],
        );
        wm.conn().set_prop_u32(
            0x500,
            atoms.wm_normal_hints,
            atoms.wm_normal_hints,
            &[1 << 4, 0, 0, 0, 0, 400, 300, 999, 999],
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x500,
                atom: atoms.motif_wm_hints,
                time: 0,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        wm.conn().push_event(
            PropertyNotifyEvent {
                response_type: 28,
                sequence: 0,
                window: 0x500,
                atom: atoms.wm_normal_hints,
                time: 0,
                state: Property::NEW_VALUE,
            }
            .into(),
        );
        let prop_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(prop_msgs[0].obj_id, deco_id);
        assert_eq!(prop_msgs[0].opcode, ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE);
        assert_eq!(
            read_u32(&prop_msgs[0].payload, 0).unwrap(),
            ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE
        );
        assert_eq!(prop_msgs[1].opcode, XDG_TOPLEVEL_REQ_SET_MIN_SIZE);
        assert_eq!(read_i32(&prop_msgs[1].payload, 0).unwrap(), 400);
        assert_eq!(read_i32(&prop_msgs[1].payload, 4).unwrap(), 300);
        assert_eq!(prop_msgs[2].opcode, XDG_TOPLEVEL_REQ_SET_MAX_SIZE);
        assert_eq!(read_i32(&prop_msgs[2].payload, 0).unwrap(), 0);
        assert_eq!(read_i32(&prop_msgs[2].payload, 4).unwrap(), 0);

        // 3. _NET_WM_MOVERESIZE ClientMessage: move (8), bottom-right resize (4 -> 10), top-left resize (0 -> 5), cancel (11)
        for dir in [8u32, 4, 0, 11] {
            wm.conn().push_event(
                ClientMessageEvent::new(
                    32,
                    0x500,
                    atoms.net_wm_moveresize,
                    ClientMessageData::from([100, 100, dir, 1, 1]),
                )
                .into(),
            );
        }
        let mr_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(mr_msgs.len(), 3);
        assert_eq!(mr_msgs[0].obj_id, toplevel_id);
        assert_eq!(mr_msgs[0].opcode, XDG_TOPLEVEL_REQ_MOVE);
        assert_eq!(read_u32(&mr_msgs[0].payload, 4).unwrap(), 777);
        assert_eq!(mr_msgs[1].obj_id, toplevel_id);
        assert_eq!(mr_msgs[1].opcode, XDG_TOPLEVEL_REQ_RESIZE);
        assert_eq!(read_u32(&mr_msgs[1].payload, 4).unwrap(), 777);
        assert_eq!(read_u32(&mr_msgs[1].payload, 8).unwrap(), 10);
        assert_eq!(mr_msgs[2].obj_id, toplevel_id);
        assert_eq!(mr_msgs[2].opcode, XDG_TOPLEVEL_REQ_RESIZE);
        assert_eq!(read_u32(&mr_msgs[2].payload, 8).unwrap(), 5);

        // 4. _NET_WM_WINDOW_TYPE_SPLASH locks min_size and max_size to initial window geometry (480x320)
        wm.conn().set_prop_u32(
            0x501,
            atoms.net_wm_window_type,
            u32::from(AtomEnum::ATOM),
            &[atoms.net_wm_window_type_splash],
        );
        wm.on_wl_surface_serial(61, 601, &mut wl_proxy);
        wm.conn().push_event(
            CreateNotifyEvent {
                response_type: 16,
                sequence: 0,
                parent: 0x100,
                window: 0x501,
                x: 0,
                y: 0,
                width: 480,
                height: 320,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x501,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x501,
                atoms.wl_surface_serial,
                ClientMessageData::from([601, 0, 0, 0, 0]),
            )
            .into(),
        );
        let splash_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        let splash_toplevel_id = read_u32(&splash_msgs[3].payload, 0).unwrap();
        let splash_min = splash_msgs
            .iter()
            .find(|m| m.obj_id == splash_toplevel_id && m.opcode == XDG_TOPLEVEL_REQ_SET_MIN_SIZE)
            .unwrap();
        assert_eq!(read_i32(&splash_min.payload, 0).unwrap(), 480);
        assert_eq!(read_i32(&splash_min.payload, 4).unwrap(), 320);
        let splash_max = splash_msgs
            .iter()
            .find(|m| m.obj_id == splash_toplevel_id && m.opcode == XDG_TOPLEVEL_REQ_SET_MAX_SIZE)
            .unwrap();
        assert_eq!(read_i32(&splash_max.payload, 0).unwrap(), 480);
        assert_eq!(read_i32(&splash_max.payload, 4).unwrap(), 320);
    }

    #[test]
    fn fullscreen_sync_net_active_window_and_window_group_fallback() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let atoms = *wm.atoms();
        let init_reqs = wm.conn().take_requests();

        // _NET_SUPPORTED includes _NET_WM_STATE and _NET_WM_STATE_FULLSCREEN
        let net_supported_req = init_reqs
            .iter()
            .find(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == 0x100
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == atoms.net_supported
            })
            .expect("_NET_SUPPORTED should be set on root");
        let num_atoms =
            u32::from_ne_bytes(net_supported_req.bytes[20..24].try_into().unwrap()) as usize;
        let supported: Vec<Atom> = net_supported_req.bytes[24..24 + num_atoms * 4]
            .chunks_exact(4)
            .map(|c| u32::from_ne_bytes(c.try_into().unwrap()))
            .collect();
        assert!(supported.contains(&atoms.net_wm_state));
        assert!(supported.contains(&atoms.net_wm_state_fullscreen));

        // Setup wl_proxy with xdg_wm_base, wl_seat, xdg_activation_v1, and input serial
        let mut wl_proxy = WlProxyState::new();
        let mut req = Vec::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        wl_proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        for (name, iface, ver) in [
            (1, "xdg_wm_base", 5),
            (2, "wl_seat", 7),
            (3, "xdg_activation_v1", 1),
        ] {
            let mut g = Vec::new();
            put_u32(&mut g, name);
            put_string(&mut g, iface);
            put_u32(&mut g, ver);
            encode_wl_message(&mut up, 2, WL_REGISTRY_EVT_GLOBAL, &g);
        }
        wl_proxy.process_upstream(&up, Vec::new()).unwrap();

        // 1. Group leader 0x600 mapped initially fullscreen (_NET_WM_STATE = [_NET_WM_STATE_FULLSCREEN])
        wm.conn()
            .set_prop_bytes(0x600, atoms.net_wm_name, atoms.utf8_string, b"Leader App");
        wm.conn()
            .set_prop_bytes(0x600, atoms.wm_class, atoms.wm_class, b"leader\0Leader\0");
        wm.conn().set_prop_u32(
            0x600,
            atoms.net_wm_state,
            u32::from(AtomEnum::ATOM),
            &[atoms.net_wm_state_fullscreen],
        );
        wm.on_wl_surface_serial(70, 700, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x600,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x600,
                atoms.wl_surface_serial,
                ClientMessageData::from([700, 0, 0, 0, 0]),
            )
            .into(),
        );
        let create_600 = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        let toplevel_600 = read_u32(&create_600[3].payload, 0).unwrap();
        assert!(
            create_600
                .iter()
                .any(|m| m.obj_id == toplevel_600 && m.opcode == XDG_TOPLEVEL_REQ_SET_FULLSCREEN),
            "initial _NET_WM_STATE_FULLSCREEN should send xdg_toplevel.set_fullscreen"
        );
        assert!(wm.windows.get(&0x600).unwrap().fullscreen);
        wm.conn().take_requests();

        // Toggle fullscreen off (action 0) via _NET_WM_STATE ClientMessage, then toggle on (action 2)
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x600,
                atoms.net_wm_state,
                ClientMessageData::from([0, atoms.net_wm_state_fullscreen, 0, 1, 0]),
            )
            .into(),
        );
        let fs_off_msgs = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(fs_off_msgs.len(), 1);
        assert_eq!(fs_off_msgs[0].obj_id, toplevel_600);
        assert_eq!(fs_off_msgs[0].opcode, XDG_TOPLEVEL_REQ_UNSET_FULLSCREEN);
        assert!(!wm.windows.get(&0x600).unwrap().fullscreen);
        let fs_off_x11 = wm.conn().take_requests();
        let prop_off = fs_off_x11
            .iter()
            .find(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == 0x600
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == atoms.net_wm_state
            })
            .unwrap();
        assert_eq!(
            u32::from_ne_bytes(prop_off.bytes[20..24].try_into().unwrap()),
            0
        );

        // Compositor configures fullscreen = true -> writes _NET_WM_STATE = [_NET_WM_STATE_FULLSCREEN] and activates 0x600
        wm.on_toplevel_configure(70, 1920, 1080, true, true);
        assert!(wm.windows.get(&0x600).unwrap().fullscreen);
        assert_eq!(wm.active_window, Some(0x600));
        let cfg_x11 = wm.conn().take_requests();
        let prop_on = cfg_x11
            .iter()
            .find(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == 0x600
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == atoms.net_wm_state
            })
            .unwrap();
        assert_eq!(
            u32::from_ne_bytes(prop_on.bytes[20..24].try_into().unwrap()),
            1
        );
        assert_eq!(
            u32::from_ne_bytes(prop_on.bytes[24..28].try_into().unwrap()),
            atoms.net_wm_state_fullscreen
        );

        // 2. Dialog 0x601 without WM_NAME/WM_CLASS inherits from WM_HINTS.window_group = 0x600
        wm.conn().set_prop_u32(
            0x601,
            atoms.wm_hints,
            atoms.wm_hints,
            &[1 | (1 << 6), 1, 1, 0, 0, 0, 0, 0, 0x600],
        );
        wm.on_wl_surface_serial(71, 701, &mut wl_proxy);
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 0,
                parent: 0x100,
                window: 0x601,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x601,
                atoms.wl_surface_serial,
                ClientMessageData::from([701, 0, 0, 0, 0]),
            )
            .into(),
        );
        let create_601 = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        let toplevel_601 = read_u32(&create_601[3].payload, 0).unwrap();
        let title_msg = create_601
            .iter()
            .find(|m| m.obj_id == toplevel_601 && m.opcode == XDG_TOPLEVEL_REQ_SET_TITLE)
            .unwrap();
        assert_eq!(read_string(&title_msg.payload, 0).unwrap().0, "Leader App");
        let app_msg = create_601
            .iter()
            .find(|m| m.obj_id == toplevel_601 && m.opcode == XDG_TOPLEVEL_REQ_SET_APP_ID)
            .unwrap();
        assert_eq!(read_string(&app_msg.payload, 0).unwrap().0, "Leader");

        // 3. _NET_ACTIVE_WINDOW ClientMessage on 0x601 issues xdg_activation_v1.get_activation_token + commit
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x601,
                atoms.net_active_window,
                ClientMessageData::from([1, 0, 0x600, 0, 0]),
            )
            .into(),
        );
        let act_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert!(
            act_wl
                .iter()
                .any(|m| m.opcode == XDG_ACTIVATION_V1_REQ_GET_ACTIVATION_TOKEN)
        );
        assert!(
            act_wl
                .iter()
                .any(|m| m.opcode == XDG_ACTIVATION_TOKEN_V1_REQ_COMMIT)
        );

        // _NET_ACTIVE_WINDOW on unknown window is a no-op
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x9999,
                atoms.net_active_window,
                ClientMessageData::from([1, 0, 0, 0, 0]),
            )
            .into(),
        );
        assert!(wm.drain_events(&mut wl_proxy).unwrap().is_empty());
    }

    #[test]
    fn init_publishes_xsettings_cursor_and_updates_dpi_on_scale_change() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).expect("X11Wm::init should succeed");
        let atoms = *wm.atoms();
        let xsettings_s0 = wm
            .conn()
            .atom("_XSETTINGS_S0")
            .expect("_XSETTINGS_S0 should be interned during init");
        let init_reqs = wm.conn().take_requests();

        // Default root cursor: OpenFont("cursor"), CreateGlyphCursor(68, 69),
        // ChangeWindowAttributes(root, cursor), CloseFont.
        let open_font = init_reqs
            .iter()
            .find(|r| r.opcode == 45)
            .expect("OpenFont should be sent");
        let font_id = u32::from_ne_bytes(open_font.bytes[4..8].try_into().unwrap());
        let font_name_len = u16::from_ne_bytes([open_font.bytes[8], open_font.bytes[9]]) as usize;
        assert_eq!(&open_font.bytes[12..12 + font_name_len], b"cursor");

        let create_cursor = init_reqs
            .iter()
            .find(|r| r.opcode == 94)
            .expect("CreateGlyphCursor should be sent");
        let cursor_id = u32::from_ne_bytes(create_cursor.bytes[4..8].try_into().unwrap());
        assert_eq!(
            u32::from_ne_bytes(create_cursor.bytes[8..12].try_into().unwrap()),
            font_id
        );
        assert_eq!(
            u16::from_ne_bytes(create_cursor.bytes[16..18].try_into().unwrap()),
            68
        );
        assert_eq!(
            u16::from_ne_bytes(create_cursor.bytes[18..20].try_into().unwrap()),
            69
        );

        let root_cursor_cwa = init_reqs
            .iter()
            .filter(|r| r.opcode == 2)
            .nth(1)
            .expect("second root ChangeWindowAttributes should set cursor");
        assert_eq!(
            u32::from_ne_bytes(root_cursor_cwa.bytes[4..8].try_into().unwrap()),
            0x100
        );
        assert_eq!(
            u32::from_ne_bytes(root_cursor_cwa.bytes[8..12].try_into().unwrap()),
            1 << 14 // CWCursor
        );
        assert_eq!(
            u32::from_ne_bytes(root_cursor_cwa.bytes[12..16].try_into().unwrap()),
            cursor_id
        );
        assert!(init_reqs.iter().any(|r| {
            r.opcode == 46 && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == font_id
        }));

        // _XSETTINGS_S0 selection owner and MANAGER ClientMessage on root.
        assert!(init_reqs.iter().any(|r| {
            r.opcode == 22
                && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == wm.wm_check_window
                && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == xsettings_s0
        }));
        let manager_send = init_reqs
            .iter()
            .find(|r| r.opcode == 25)
            .expect("MANAGER SendEvent should be sent");
        assert_eq!(
            u32::from_ne_bytes(manager_send.bytes[4..8].try_into().unwrap()),
            0x100
        );
        assert_eq!(
            u32::from_ne_bytes(manager_send.bytes[8..12].try_into().unwrap()),
            u32::from(EventMask::STRUCTURE_NOTIFY)
        );
        let ev_bytes = &manager_send.bytes[12..44];
        assert_eq!(ev_bytes[0], 33); // ClientMessage
        assert_eq!(
            u32::from_ne_bytes(ev_bytes[8..12].try_into().unwrap()),
            atoms.manager
        );
        assert_eq!(
            u32::from_ne_bytes(ev_bytes[16..20].try_into().unwrap()),
            xsettings_s0
        );
        assert_eq!(
            u32::from_ne_bytes(ev_bytes[20..24].try_into().unwrap()),
            wm.wm_check_window
        );

        // Initial _XSETTINGS_SETTINGS and RESOURCE_MANAGER properties at 1x (scale_120 = 120).
        let extract_prop_data = |reqs: &[RecordedRequest], win: Window, prop: Atom| -> Vec<u8> {
            let req = reqs
                .iter()
                .find(|r| {
                    r.opcode == 18
                        && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == win
                        && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == prop
                })
                .expect("ChangeProperty request should be present");
            let data_len = u32::from_ne_bytes(req.bytes[20..24].try_into().unwrap()) as usize;
            req.bytes[24..24 + data_len].to_vec()
        };
        assert_eq!(
            extract_prop_data(&init_reqs, wm.wm_check_window, atoms.xsettings_settings),
            crate::xsettings::encode_xsettings(0, 120)
        );
        assert_eq!(
            extract_prop_data(&init_reqs, 0x100, atoms.resource_manager),
            b"Xft.dpi:\t96\n"
        );

        // No-op when scale is unchanged.
        let flushes_before_noop = wm.conn().flushes();
        wm.set_dpi_scale(120);
        assert!(wm.conn().take_requests().is_empty());
        assert_eq!(wm.conn().flushes(), flushes_before_noop);

        // Scale change merges existing RESOURCE_MANAGER and bumps XSETTINGS serial.
        wm.conn().set_prop_bytes(
            0x100,
            atoms.resource_manager,
            u32::from(AtomEnum::STRING),
            b"*antialias:\t1\nXft.dpi:\t96\n",
        );
        wm.set_dpi_scale(180);
        let update_reqs = wm.conn().take_requests();
        assert_eq!(wm.conn().flushes(), flushes_before_noop + 1);
        assert_eq!(
            extract_prop_data(&update_reqs, wm.wm_check_window, atoms.xsettings_settings),
            crate::xsettings::encode_xsettings(1, 180)
        );
        assert_eq!(
            extract_prop_data(&update_reqs, 0x100, atoms.resource_manager),
            b"*antialias:\t1\nXft.dpi:\t144\n"
        );

        // Clamps scales below 60 to 60 and bumps serial again.
        wm.set_dpi_scale(30);
        let clamped_reqs = wm.conn().take_requests();
        assert_eq!(
            extract_prop_data(&clamped_reqs, wm.wm_check_window, atoms.xsettings_settings),
            crate::xsettings::encode_xsettings(2, 60)
        );
        assert_eq!(
            extract_prop_data(&clamped_reqs, 0x100, atoms.resource_manager),
            b"*antialias:\t1\nXft.dpi:\t48\n"
        );
    }

    #[test]
    fn scale_change_updates_xsettings_and_viewport() {
        use crate::wire::{parse_wl_messages, put_string, put_u32, read_i32, read_u32};
        use crate::wl_proxy::{
            WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, WL_REGISTRY_EVT_GLOBAL,
            WL_REGISTRY_REQ_BIND, WL_SURFACE_REQ_COMMIT, WP_FRACTIONAL_SCALE_MANAGER_V1_REQ_GET_FRACTIONAL_SCALE,
            WP_FRACTIONAL_SCALE_V1_EVT_PREFERRED_SCALE, WP_VIEWPORTER_REQ_GET_VIEWPORT,
            WP_VIEWPORT_REQ_SET_DESTINATION, WlProxyEvent, XDG_SURFACE_EVT_CONFIGURE,
            XDG_WM_BASE_REQ_GET_XDG_SURFACE,
        };

        let parse_all = |bytes: &[u8]| {
            let mut buf = bytes.to_vec();
            let msgs = parse_wl_messages(&mut buf).unwrap();
            assert!(buf.is_empty());
            msgs
        };

        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).expect("X11Wm::init should succeed");
        let atoms = *wm.atoms();
        let _ = wm.conn().take_requests();

        // Set up WlProxyState with xdg_wm_base, wp_viewporter, wp_fractional_scale_manager_v1.
        let mut wl_proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        crate::wire::encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        wl_proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        for (name, iface, ver) in [
            (1, "xdg_wm_base", 5),
            (2, "wp_viewporter", 1),
            (3, "wp_fractional_scale_manager_v1", 1),
        ] {
            p.clear();
            put_u32(&mut p, name);
            put_string(&mut p, iface);
            put_u32(&mut p, ver);
            crate::wire::encode_wl_message(&mut up, 2, WL_REGISTRY_EVT_GLOBAL, &p);
        }
        let (_, syn_up, _, _) = wl_proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_msgs = parse_all(&syn_up);
        let mut vp_mgr_id = 0;
        let mut fs_mgr_id = 0;
        for m in &syn_msgs {
            assert_eq!(m.opcode, WL_REGISTRY_REQ_BIND);
            let (iface, next) = crate::wire::read_string(&m.payload, 4).unwrap();
            let id = read_u32(&m.payload, next + 4).unwrap();
            if iface == "wp_viewporter" {
                vp_mgr_id = id;
            } else if iface == "wp_fractional_scale_manager_v1" {
                fs_mgr_id = id;
            }
        }
        assert_ne!(vp_mgr_id, 0);
        assert_ne!(fs_mgr_id, 0);

        // Create and map X11 window 0x200 at 1200x900, then pair with wl_surface#20.
        wm.conn().push_event(
            CreateNotifyEvent {
                response_type: 16,
                sequence: 1,
                parent: 0x100,
                window: 0x200,
                x: 0,
                y: 0,
                width: 1200,
                height: 900,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        wm.conn().push_event(
            MapRequestEvent {
                response_type: 20,
                sequence: 2,
                parent: 0x100,
                window: 0x200,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x200,
                atoms.wl_surface_serial,
                ClientMessageData::from([42, 0, 0, 0, 0]),
            )
            .into(),
        );
        assert!(wm.drain_events(&mut wl_proxy).unwrap().is_empty());

        let create_bytes = wm.on_wl_surface_serial(20, 42, &mut wl_proxy);
        let create_msgs = parse_all(&create_bytes);
        let xdg_surface_20 = read_u32(
            &create_msgs
                .iter()
                .find(|m| m.opcode == XDG_WM_BASE_REQ_GET_XDG_SURFACE)
                .unwrap()
                .payload,
            0,
        )
        .unwrap();
        let vp_20 = read_u32(
            &create_msgs
                .iter()
                .find(|m| m.obj_id == vp_mgr_id && m.opcode == WP_VIEWPORTER_REQ_GET_VIEWPORT)
                .unwrap()
                .payload,
            0,
        )
        .unwrap();
        let fs_20 = read_u32(
            &create_msgs
                .iter()
                .find(|m| {
                    m.obj_id == fs_mgr_id
                        && m.opcode == WP_FRACTIONAL_SCALE_MANAGER_V1_REQ_GET_FRACTIONAL_SCALE
                })
                .unwrap()
                .payload,
            0,
        )
        .unwrap();
        assert!(
            !create_msgs
                .iter()
                .any(|m| m.obj_id == vp_20 && m.opcode == WP_VIEWPORT_REQ_SET_DESTINATION)
        );

        // Configure surface 20 so viewport updates emit wl_surface.commit.
        let mut cfg = Vec::new();
        p.clear();
        put_u32(&mut p, 10);
        crate::wire::encode_wl_message(&mut cfg, xdg_surface_20, XDG_SURFACE_EVT_CONFIGURE, &p);
        wl_proxy.process_upstream(&cfg, Vec::new()).unwrap();
        let _ = wm.conn().take_requests();

        // Preferred scale 180 (1.5x) updates XSETTINGS/RESOURCE_MANAGER and emits viewport 800x600 + commit.
        let mut scale_ev = Vec::new();
        p.clear();
        put_u32(&mut p, 180);
        crate::wire::encode_wl_message(
            &mut scale_ev,
            fs_20,
            WP_FRACTIONAL_SCALE_V1_EVT_PREFERRED_SCALE,
            &p,
        );
        let (_, _, _, evs) = wl_proxy.process_upstream(&scale_ev, Vec::new()).unwrap();
        assert!(matches!(
            evs.as_slice(),
            [WlProxyEvent::ScaleChanged {
                wl_surface_id: 20,
                scale_120: 180,
                global_changed: true,
            }]
        ));
        wm.set_dpi_scale(180);
        let x11_reqs = wm.conn().take_requests();
        assert!(x11_reqs.iter().any(|r| {
            r.opcode == 18
                && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap())
                    == atoms.xsettings_settings
        }));
        assert!(x11_reqs.iter().any(|r| {
            r.opcode == 18
                && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap())
                    == atoms.resource_manager
                && {
                    let len = u32::from_ne_bytes(r.bytes[20..24].try_into().unwrap()) as usize;
                    &r.bytes[24..24 + len] == b"Xft.dpi:\t144\n"
                }
        }));

        let vp_msgs = parse_all(&wm.on_surface_scale_changed(20, &mut wl_proxy));
        assert_eq!(vp_msgs.len(), 2);
        assert_eq!(vp_msgs[0].obj_id, vp_20);
        assert_eq!(vp_msgs[0].opcode, WP_VIEWPORT_REQ_SET_DESTINATION);
        assert_eq!(read_i32(&vp_msgs[0].payload, 0).unwrap(), 800);
        assert_eq!(read_i32(&vp_msgs[0].payload, 4).unwrap(), 600);
        assert_eq!(vp_msgs[1].obj_id, 20);
        assert_eq!(vp_msgs[1].opcode, WL_SURFACE_REQ_COMMIT);

        // ConfigureNotify resizing 0x200 to 1500x1200 updates viewport to 1000x800 + commit;
        // repeated ConfigureNotify with same geometry is deduplicated.
        wm.conn().push_event(
            ConfigureNotifyEvent {
                response_type: 22,
                sequence: 3,
                event: 0x100,
                window: 0x200,
                above_sibling: 0,
                x: 0,
                y: 0,
                width: 1500,
                height: 1200,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        let resize_msgs = parse_all(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(resize_msgs.len(), 2);
        assert_eq!(resize_msgs[0].obj_id, vp_20);
        assert_eq!(resize_msgs[0].opcode, WP_VIEWPORT_REQ_SET_DESTINATION);
        assert_eq!(read_i32(&resize_msgs[0].payload, 0).unwrap(), 1000);
        assert_eq!(read_i32(&resize_msgs[0].payload, 4).unwrap(), 800);
        assert_eq!(resize_msgs[1].obj_id, 20);
        assert_eq!(resize_msgs[1].opcode, WL_SURFACE_REQ_COMMIT);

        wm.conn().push_event(
            ConfigureNotifyEvent {
                response_type: 22,
                sequence: 4,
                event: 0x100,
                window: 0x200,
                above_sibling: 0,
                x: 0,
                y: 0,
                width: 1500,
                height: 1200,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        assert!(wm.drain_events(&mut wl_proxy).unwrap().is_empty());
    }

    #[test]
    fn xdnd_enter_position_status_drop_selection_and_finished() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let atoms = *wm.atoms();

        // Set up WlProxyState with wl_seat, wl_data_device_manager v3, and xdg_wm_base v5,
        // capturing the synthetic wl_data_device ID so we can feed real DnD offers.
        let mut wl_proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        wl_proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        for (name, iface, ver) in [
            (1, "wl_seat", 7),
            (2, "wl_data_device_manager", 3),
            (3, "xdg_wm_base", 5),
        ] {
            let mut g = Vec::new();
            put_u32(&mut g, name);
            put_string(&mut g, iface);
            put_u32(&mut g, ver);
            encode_wl_message(&mut up, 2, WL_REGISTRY_EVT_GLOBAL, &g);
        }
        let (_, syn_init, _, _) = wl_proxy.process_upstream(&up, Vec::new()).unwrap();
        let init_msgs = parse_all_wl(&syn_init);
        let dd_id = read_u32(&init_msgs[2].payload, 0).unwrap();

        // Pair X11 window 0x200 with wl_surface 20 at signed origin (-10, 20) and XdndAware = 5.
        let serial: u64 = 0x1234_5678_9ABC_DEF0;
        assert!(wm.on_wl_surface_serial(20, serial, &mut wl_proxy).is_empty());
        wm.conn().set_prop_u32(
            0x200,
            atoms.xdnd_aware,
            Atom::from(AtomEnum::ATOM),
            &[5],
        );
        wm.conn().push_event(
            ConfigureNotifyEvent {
                response_type: 22,
                sequence: 1,
                event: 0x100,
                window: 0x200,
                above_sibling: 0,
                x: -10,
                y: 20,
                width: 800,
                height: 600,
                border_width: 0,
                override_redirect: false,
            }
            .into(),
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x200,
                atoms.wl_surface_serial,
                ClientMessageData::from([
                    (serial & 0xFFFF_FFFF) as u32,
                    (serial >> 32) as u32,
                    0,
                    0,
                    0,
                ]),
            )
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        wm.conn().take_requests();

        // Feed Wayland DnD offer with 4 MIME types (>3 -> triggers XdndTypeList) and COPY|MOVE.
        let mut up_dnd = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0020);
        encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        for mime in [
            "text/uri-list",
            "text/plain;charset=utf-8",
            "text/html",
            "application/octet-stream",
        ] {
            p.clear();
            put_string(&mut p, mime);
            encode_wl_message(&mut up_dnd, 0xFF00_0020, WL_DATA_OFFER_EVT_OFFER, &p);
        }
        p.clear();
        put_u32(
            &mut p,
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE,
        );
        encode_wl_message(&mut up_dnd, 0xFF00_0020, WL_DATA_OFFER_EVT_SOURCE_ACTIONS, &p);
        p.clear();
        put_u32(&mut p, 99); // serial
        put_u32(&mut p, 20); // wl_surface_id
        put_i32(&mut p, 5 << 8); // rel_x = 5 -> root_x = -10 + 5 = -5
        put_i32(&mut p, 15 << 8); // rel_y = 15 -> root_y = 20 + 15 = 35
        put_u32(&mut p, 0xFF00_0020);
        encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);

        let (_, _, _, wl_events) = wl_proxy.process_upstream(&up_dnd, Vec::new()).unwrap();
        assert_eq!(wl_events.len(), 1);
        let WlProxyEvent::DndEnter {
            wl_surface_id,
            serial: enter_serial,
            x,
            y,
            mime_types,
            source_actions,
        } = wl_events.into_iter().next().unwrap()
        else {
            panic!("expected DndEnter");
        };

        let enter_syn = wm
            .handle_wayland_dnd_enter(
                &mut wl_proxy,
                wl_surface_id,
                enter_serial,
                x,
                y,
                mime_types,
                source_actions,
            )
            .unwrap();
        assert!(enter_syn.is_empty());

        let reqs = wm.conn().take_requests();
        // SetSelectionOwner(wm_check_window, XdndSelection)
        let set_owner = reqs.iter().find(|r| r.opcode == 22).unwrap();
        assert_eq!(
            u32::from_ne_bytes(set_owner.bytes[4..8].try_into().unwrap()),
            wm.wm_check_window
        );
        assert_eq!(
            u32::from_ne_bytes(set_owner.bytes[8..12].try_into().unwrap()),
            atoms.xdnd_selection
        );

        // XdndTypeList property on wm_check_window (>3 targets, without TARGETS/TIMESTAMP)
        let uri_list_atom = wm.conn().atom("text/uri-list").unwrap();
        let html_atom = wm.conn().atom("text/html").unwrap();
        let octet_atom = wm.conn().atom("application/octet-stream").unwrap();
        let expected_targets = vec![
            atoms.utf8_string,
            atoms.string,
            atoms.text,
            uri_list_atom,
            html_atom,
            octet_atom,
        ];
        let type_list_prop = reqs
            .iter()
            .find(|r| {
                r.opcode == 18
                    && u32::from_ne_bytes(r.bytes[4..8].try_into().unwrap()) == wm.wm_check_window
                    && u32::from_ne_bytes(r.bytes[8..12].try_into().unwrap()) == atoms.xdnd_type_list
            })
            .expect("XdndTypeList ChangeProperty should be sent");
        let n_atoms =
            u32::from_ne_bytes(type_list_prop.bytes[20..24].try_into().unwrap()) as usize;
        let prop_atoms: Vec<Atom> = type_list_prop.bytes[24..24 + n_atoms * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_ne_bytes(*c))
            .collect();
        assert_eq!(prop_atoms, expected_targets);

        // XdndEnter + initial XdndPosition
        let sent_msgs: Vec<ClientMessageEvent> = reqs
            .iter()
            .filter(|r| r.opcode == 25)
            .map(|r| ClientMessageEvent::try_parse(&r.bytes[12..44]).unwrap().0)
            .collect();
        assert_eq!(sent_msgs.len(), 2);
        assert_eq!(sent_msgs[0].window, 0x200);
        assert_eq!(sent_msgs[0].type_, atoms.xdnd_enter);
        assert_eq!(
            sent_msgs[0].data.as_data32(),
            [
                wm.wm_check_window,
                (5 << 24) | 1,
                expected_targets[0],
                expected_targets[1],
                expected_targets[2],
            ]
        );
        let expected_xy = (u32::from((-5i16) as u16) << 16) | u32::from(35u16);
        assert_eq!(sent_msgs[1].window, 0x200);
        assert_eq!(sent_msgs[1].type_, atoms.xdnd_position);
        assert_eq!(
            sent_msgs[1].data.as_data32(),
            [
                wm.wm_check_window,
                0,
                expected_xy,
                x11rb::CURRENT_TIME,
                atoms.xdnd_action_copy,
            ]
        );

        // XdndStatus on wm_check_window (accepted=1, action=XdndActionMove) -> accept + set_actions
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_status,
                ClientMessageData::from([0x200, 1, 0, 0, atoms.xdnd_action_move]),
            )
            .into(),
        );
        let status_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(status_wl.len(), 2);
        assert_eq!(status_wl[0].obj_id, 0xFF00_0020);
        assert_eq!(status_wl[0].opcode, WL_DATA_OFFER_REQ_ACCEPT);
        assert_eq!(read_u32(&status_wl[0].payload, 0).unwrap(), 99);
        assert_eq!(
            read_string(&status_wl[0].payload, 4).unwrap().0,
            "text/uri-list"
        );
        assert_eq!(status_wl[1].obj_id, 0xFF00_0020);
        assert_eq!(status_wl[1].opcode, WL_DATA_OFFER_REQ_SET_ACTIONS);
        assert_eq!(
            read_u32(&status_wl[1].payload, 0).unwrap(),
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE
        );
        assert_eq!(
            read_u32(&status_wl[1].payload, 4).unwrap(),
            WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE
        );

        // Wayland wl_data_device.drop -> handle_wayland_dnd_drop -> sends XdndDrop
        let mut up_drop = Vec::new();
        encode_wl_message(&mut up_drop, dd_id, WL_DATA_DEVICE_EVT_DROP, &[]);
        let (_, _, _, drop_wl_ev) = wl_proxy.process_upstream(&up_drop, Vec::new()).unwrap();
        assert!(matches!(drop_wl_ev.as_slice(), [WlProxyEvent::DndDrop]));
        let drop_syn = wm.handle_wayland_dnd_drop(&mut wl_proxy).unwrap();
        assert!(drop_syn.is_empty());
        let drop_reqs = wm.conn().take_requests();
        let drop_ev = drop_reqs
            .iter()
            .find(|r| r.opcode == 25)
            .map(|r| ClientMessageEvent::try_parse(&r.bytes[12..44]).unwrap().0)
            .unwrap();
        assert_eq!(drop_ev.window, 0x200);
        assert_eq!(drop_ev.type_, atoms.xdnd_drop);
        assert_eq!(
            drop_ev.data.as_data32(),
            [wm.wm_check_window, 0, x11rb::CURRENT_TIME, 0, 0]
        );

        // SelectionRequest(XdndSelection, TARGETS) -> writes active.target_atoms + SelectionNotify
        let dnd_prop = 9100;
        wm.conn().push_event(
            SelectionRequestEvent {
                response_type: SELECTION_REQUEST_EVENT,
                sequence: 0,
                time: 200,
                owner: wm.wm_check_window,
                requestor: 0x200,
                selection: atoms.xdnd_selection,
                target: atoms.targets,
                property: dnd_prop,
            }
            .into(),
        );
        // SelectionRequest(XdndSelection, text/uri-list) -> queues ReceiveDndFromWayland
        wm.conn().push_event(
            SelectionRequestEvent {
                response_type: SELECTION_REQUEST_EVENT,
                sequence: 0,
                time: 201,
                owner: wm.wm_check_window,
                requestor: 0x200,
                selection: atoms.xdnd_selection,
                target: uri_list_atom,
                property: dnd_prop,
            }
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let sel_reqs = wm.conn().take_requests();
        let targets_prop = sel_reqs.iter().find(|r| r.opcode == 18).unwrap();
        let n_targets =
            u32::from_ne_bytes(targets_prop.bytes[20..24].try_into().unwrap()) as usize;
        let written_targets: Vec<Atom> = targets_prop.bytes[24..24 + n_targets * 4]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_ne_bytes(*c))
            .collect();
        assert_eq!(written_targets, expected_targets);
        let notify_ev = sel_reqs
            .iter()
            .find(|r| r.opcode == 25)
            .map(|r| SelectionNotifyEvent::try_parse(&r.bytes[12..44]).unwrap().0)
            .unwrap();
        assert_eq!(notify_ev.selection, atoms.xdnd_selection);
        assert_eq!(notify_ev.property, dnd_prop);

        let actions = wm.take_clipboard_actions();
        assert_eq!(actions.len(), 1);
        match actions.into_iter().next().unwrap() {
            ClipboardIoAction::ReceiveDndFromWayland { mime_type, paste } => {
                assert_eq!(mime_type, "text/uri-list");
                assert_eq!(paste.requestor, 0x200);
                assert_eq!(paste.selection, atoms.xdnd_selection);
                assert_eq!(paste.target, uri_list_atom);
                assert_eq!(paste.property, dnd_prop);
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // XdndFinished (v5 accepted: data32[1] & 1 != 0) -> finish + destroy
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_finished,
                ClientMessageData::from([0x200, 1, atoms.xdnd_action_move, 0, 0]),
            )
            .into(),
        );
        let fin_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(fin_wl.len(), 2);
        assert_eq!(fin_wl[0].obj_id, 0xFF00_0020);
        assert_eq!(fin_wl[0].opcode, WL_DATA_OFFER_REQ_FINISH);
        assert_eq!(fin_wl[1].obj_id, 0xFF00_0020);
        assert_eq!(fin_wl[1].opcode, WL_DATA_OFFER_REQ_DESTROY);

        // Second drag: XdndFinished (v5 rejected: data32[1] == 0) -> destroy only (no finish)
        let mut up_dnd2 = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0021);
        encode_wl_message(&mut up_dnd2, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_string(&mut p, "text/uri-list");
        encode_wl_message(&mut up_dnd2, 0xFF00_0021, WL_DATA_OFFER_EVT_OFFER, &p);
        p.clear();
        put_u32(&mut p, WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY);
        encode_wl_message(&mut up_dnd2, 0xFF00_0021, WL_DATA_OFFER_EVT_SOURCE_ACTIONS, &p);
        p.clear();
        put_u32(&mut p, 100);
        put_u32(&mut p, 20);
        put_i32(&mut p, 0);
        put_i32(&mut p, 0);
        put_u32(&mut p, 0xFF00_0021);
        encode_wl_message(&mut up_dnd2, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);
        let (_, _, _, ev2) = wl_proxy.process_upstream(&up_dnd2, Vec::new()).unwrap();
        let WlProxyEvent::DndEnter {
            wl_surface_id,
            serial: s2,
            x,
            y,
            mime_types,
            source_actions,
        } = ev2.into_iter().next().unwrap()
        else {
            panic!("expected DndEnter");
        };
        wm.handle_wayland_dnd_enter(
            &mut wl_proxy,
            wl_surface_id,
            s2,
            x,
            y,
            mime_types,
            source_actions,
        )
        .unwrap();
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_status,
                ClientMessageData::from([0x200, 1, 0, 0, atoms.xdnd_action_copy]),
            )
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        let mut up_drop2 = Vec::new();
        encode_wl_message(&mut up_drop2, dd_id, WL_DATA_DEVICE_EVT_DROP, &[]);
        let (_, _, _, drop_wl_ev2) = wl_proxy.process_upstream(&up_drop2, Vec::new()).unwrap();
        assert!(matches!(drop_wl_ev2.as_slice(), [WlProxyEvent::DndDrop]));
        wm.handle_wayland_dnd_drop(&mut wl_proxy).unwrap();
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_finished,
                ClientMessageData::from([0x200, 0, 0, 0, 0]),
            )
            .into(),
        );
        let rej_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(rej_wl.len(), 1);
        assert_eq!(rej_wl[0].obj_id, 0xFF00_0021);
        assert_eq!(rej_wl[0].opcode, WL_DATA_OFFER_REQ_DESTROY);
    }

    #[test]
    fn xdnd_post_enter_source_actions_and_finish_guards() {
        let conn = MockX11Connection::new(0x100);
        let mut wm = X11Wm::init(conn, 0).unwrap();
        let atoms = *wm.atoms();

        let mut wl_proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        wl_proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        for (name, iface, ver) in [
            (1, "wl_seat", 7),
            (2, "wl_data_device_manager", 3),
            (3, "xdg_wm_base", 5),
        ] {
            let mut g = Vec::new();
            put_u32(&mut g, name);
            put_string(&mut g, iface);
            put_u32(&mut g, ver);
            encode_wl_message(&mut up, 2, WL_REGISTRY_EVT_GLOBAL, &g);
        }
        let (_, syn_init, _, _) = wl_proxy.process_upstream(&up, Vec::new()).unwrap();
        let dd_id = read_u32(&parse_all_wl(&syn_init)[2].payload, 0).unwrap();

        let serial: u64 = 0x1111_2222_3333_4444;
        assert!(wm.on_wl_surface_serial(20, serial, &mut wl_proxy).is_empty());
        wm.conn().set_prop_u32(
            0x200,
            atoms.xdnd_aware,
            Atom::from(AtomEnum::ATOM),
            &[5],
        );
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                0x200,
                atoms.wl_surface_serial,
                ClientMessageData::from([
                    (serial & 0xFFFF_FFFF) as u32,
                    (serial >> 32) as u32,
                    0,
                    0,
                    0,
                ]),
            )
            .into(),
        );
        wm.drain_events(&mut wl_proxy).unwrap();
        wm.conn().take_requests();

        // Enter without pre-enter source_actions.
        let mut up_dnd = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0050);
        encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_string(&mut p, "text/plain");
        encode_wl_message(&mut up_dnd, 0xFF00_0050, WL_DATA_OFFER_EVT_OFFER, &p);
        p.clear();
        put_u32(&mut p, 200);
        put_u32(&mut p, 20);
        put_i32(&mut p, 0);
        put_i32(&mut p, 0);
        put_u32(&mut p, 0xFF00_0050);
        encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);
        let (_, _, _, ev) = wl_proxy.process_upstream(&up_dnd, Vec::new()).unwrap();
        let WlProxyEvent::DndEnter {
            wl_surface_id,
            serial: enter_serial,
            x,
            y,
            mime_types,
            source_actions,
        } = ev.into_iter().next().unwrap()
        else {
            panic!("expected DndEnter");
        };
        assert_eq!(source_actions, 0);
        wm.handle_wayland_dnd_enter(
            &mut wl_proxy,
            wl_surface_id,
            enter_serial,
            x,
            y,
            mime_types,
            source_actions,
        )
        .unwrap();

        // Post-enter WL_DATA_OFFER_EVT_SOURCE_ACTIONS updates active_xdnd.source_actions.
        let mut up_act = Vec::new();
        p.clear();
        put_u32(
            &mut p,
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE,
        );
        encode_wl_message(&mut up_act, 0xFF00_0050, WL_DATA_OFFER_EVT_SOURCE_ACTIONS, &p);
        let (_, _, _, ev_act) = wl_proxy.process_upstream(&up_act, Vec::new()).unwrap();
        assert_eq!(ev_act.len(), 1);
        let WlProxyEvent::DndSourceActions { source_actions } = ev_act[0] else {
            panic!("expected DndSourceActions");
        };
        wm.handle_wayland_dnd_source_actions(source_actions);
        assert_eq!(
            wm.active_xdnd.as_ref().unwrap().source_actions,
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE
        );

        // Premature XdndFinished before XdndDrop must be ignored (no finish/destroy, drag stays active).
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_finished,
                ClientMessageData::from([0x200, 1, atoms.xdnd_action_move, 0, 0]),
            )
            .into(),
        );
        let premature_wl = wm.drain_events(&mut wl_proxy).unwrap();
        assert!(premature_wl.is_empty());
        assert!(wm.active_xdnd.is_some());

        // Pre-drop XdndStatus(accepted=1, Move) uses updated source_actions (COPY | MOVE).
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_status,
                ClientMessageData::from([0x200, 1, 0, 0, atoms.xdnd_action_move]),
            )
            .into(),
        );
        let status_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(status_wl.len(), 2);
        assert_eq!(status_wl[0].opcode, WL_DATA_OFFER_REQ_ACCEPT);
        assert_eq!(status_wl[1].opcode, WL_DATA_OFFER_REQ_SET_ACTIONS);
        assert_eq!(
            read_u32(&status_wl[1].payload, 0).unwrap(),
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE
        );
        assert_eq!(
            read_u32(&status_wl[1].payload, 4).unwrap(),
            WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE
        );

        // Drop transitions active_xdnd.dropped = true and marks wl_proxy offer dropped.
        let mut up_drop = Vec::new();
        encode_wl_message(&mut up_drop, dd_id, WL_DATA_DEVICE_EVT_DROP, &[]);
        let (_, _, _, drop_ev) = wl_proxy.process_upstream(&up_drop, Vec::new()).unwrap();
        assert!(matches!(drop_ev.as_slice(), [WlProxyEvent::DndDrop]));
        wm.handle_wayland_dnd_drop(&mut wl_proxy).unwrap();
        assert!(wm.active_xdnd.as_ref().unwrap().dropped);

        // Late XdndStatus(accepted=0) after XdndDrop must be ignored completely.
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_status,
                ClientMessageData::from([0x200, 0, 0, 0, 0]),
            )
            .into(),
        );
        let late_status_wl = wm.drain_events(&mut wl_proxy).unwrap();
        assert!(late_status_wl.is_empty());

        // Subsequent XdndFinished(accepted=1) still sends FINISH + DESTROY cleanly.
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_finished,
                ClientMessageData::from([0x200, 1, atoms.xdnd_action_move, 0, 0]),
            )
            .into(),
        );
        let fin_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(fin_wl.len(), 2);
        assert_eq!(fin_wl[0].opcode, WL_DATA_OFFER_REQ_FINISH);
        assert_eq!(fin_wl[1].opcode, WL_DATA_OFFER_REQ_DESTROY);

        // Empty mime_types forces XdndStatus accepted=false (accept(None) + set_actions(0, 0)).
        let mut up_empty = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0051);
        encode_wl_message(&mut up_empty, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_u32(&mut p, 201);
        put_u32(&mut p, 20);
        put_i32(&mut p, 0);
        put_i32(&mut p, 0);
        put_u32(&mut p, 0xFF00_0051);
        encode_wl_message(&mut up_empty, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);
        let (_, _, _, ev_empty) = wl_proxy.process_upstream(&up_empty, Vec::new()).unwrap();
        let WlProxyEvent::DndEnter {
            wl_surface_id,
            serial: s_empty,
            x,
            y,
            mime_types,
            source_actions,
        } = ev_empty.into_iter().next().unwrap()
        else {
            panic!("expected DndEnter");
        };
        assert!(mime_types.is_empty());
        wm.handle_wayland_dnd_enter(
            &mut wl_proxy,
            wl_surface_id,
            s_empty,
            x,
            y,
            mime_types,
            source_actions,
        )
        .unwrap();
        wm.conn().push_event(
            ClientMessageEvent::new(
                32,
                wm.wm_check_window,
                atoms.xdnd_status,
                ClientMessageData::from([0x200, 1, 0, 0, atoms.xdnd_action_copy]),
            )
            .into(),
        );
        let empty_status_wl = parse_all_wl(&wm.drain_events(&mut wl_proxy).unwrap());
        assert_eq!(empty_status_wl.len(), 2);
        assert_eq!(empty_status_wl[0].opcode, WL_DATA_OFFER_REQ_ACCEPT);
        assert_eq!(read_u32(&empty_status_wl[0].payload, 4).unwrap(), 0);
        assert_eq!(empty_status_wl[1].opcode, WL_DATA_OFFER_REQ_SET_ACTIONS);
        assert_eq!(read_u32(&empty_status_wl[1].payload, 0).unwrap(), 0);
        assert_eq!(read_u32(&empty_status_wl[1].payload, 4).unwrap(), 0);
        assert!(!wm.active_xdnd.as_ref().unwrap().last_accepted);
    }
}
