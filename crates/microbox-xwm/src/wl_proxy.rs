use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::os::fd::OwnedFd;

use crate::wire::{
    encode_wl_message, parse_wl_messages, put_i32, put_string, put_u32, read_array, read_i32,
    read_string, read_u32,
};

pub const WL_DISPLAY_ID: u32 = 1;
pub const WL_DISPLAY_REQ_GET_REGISTRY: u16 = 1;
pub const WL_DISPLAY_EVT_DELETE_ID: u16 = 1;

pub const WL_REGISTRY_REQ_BIND: u16 = 0;
pub const WL_REGISTRY_EVT_GLOBAL: u16 = 0;

pub const XWAYLAND_SHELL_GLOBAL_NAME: u32 = 0x7FFF_FFFE;
pub const XWAYLAND_SHELL_VERSION: u32 = 1;
pub const XWAYLAND_SHELL_REQ_DESTROY: u16 = 0;
pub const XWAYLAND_SHELL_REQ_GET_XWAYLAND_SURFACE: u16 = 1;

pub const XWAYLAND_SURFACE_REQ_SET_SERIAL: u16 = 0;
pub const XWAYLAND_SURFACE_REQ_DESTROY: u16 = 1;

pub const XDG_WM_BASE_REQ_DESTROY: u16 = 0;
pub const XDG_WM_BASE_REQ_CREATE_POSITIONER: u16 = 1;
pub const XDG_WM_BASE_REQ_GET_XDG_SURFACE: u16 = 2;
pub const XDG_WM_BASE_REQ_PONG: u16 = 3;
pub const XDG_WM_BASE_EVT_PING: u16 = 0;

pub const XDG_POSITIONER_REQ_DESTROY: u16 = 0;
pub const XDG_POSITIONER_REQ_SET_SIZE: u16 = 1;
pub const XDG_POSITIONER_REQ_SET_ANCHOR_RECT: u16 = 2;
pub const XDG_POSITIONER_REQ_SET_ANCHOR: u16 = 3;
pub const XDG_POSITIONER_ANCHOR_TOP_LEFT: u32 = 5;
pub const XDG_POSITIONER_REQ_SET_GRAVITY: u16 = 4;
pub const XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT: u32 = 8;
pub const XDG_POSITIONER_REQ_SET_CONSTRAINT_ADJUSTMENT: u16 = 5;
pub const XDG_POSITIONER_CONSTRAINT_SLIDE_FLIP: u32 = 0x0F;

pub const XDG_SURFACE_REQ_DESTROY: u16 = 0;
pub const XDG_SURFACE_REQ_GET_TOPLEVEL: u16 = 1;
pub const XDG_SURFACE_REQ_GET_POPUP: u16 = 2;
pub const XDG_SURFACE_REQ_ACK_CONFIGURE: u16 = 4;
pub const XDG_SURFACE_EVT_CONFIGURE: u16 = 0;

pub const XDG_POPUP_REQ_DESTROY: u16 = 0;
pub const XDG_POPUP_REQ_REPOSITION: u16 = 2;
pub const XDG_POPUP_EVT_CONFIGURE: u16 = 0;
pub const XDG_POPUP_EVT_POPUP_DONE: u16 = 1;
pub const XDG_POPUP_EVT_REPOSITIONED: u16 = 2;

pub const XDG_TOPLEVEL_REQ_DESTROY: u16 = 0;
pub const XDG_TOPLEVEL_REQ_SET_PARENT: u16 = 1;
pub const XDG_TOPLEVEL_REQ_SET_TITLE: u16 = 2;
pub const XDG_TOPLEVEL_REQ_SET_APP_ID: u16 = 3;
pub const XDG_TOPLEVEL_REQ_MOVE: u16 = 5;
pub const XDG_TOPLEVEL_REQ_RESIZE: u16 = 6;
pub const XDG_TOPLEVEL_REQ_SET_MAX_SIZE: u16 = 7;
pub const XDG_TOPLEVEL_REQ_SET_MIN_SIZE: u16 = 8;
pub const XDG_TOPLEVEL_REQ_SET_FULLSCREEN: u16 = 11;
pub const XDG_TOPLEVEL_REQ_UNSET_FULLSCREEN: u16 = 12;
pub const XDG_TOPLEVEL_EVT_CONFIGURE: u16 = 0;
pub const XDG_TOPLEVEL_EVT_CLOSE: u16 = 1;
pub const XDG_TOPLEVEL_STATE_FULLSCREEN: u32 = 2;
pub const XDG_TOPLEVEL_STATE_ACTIVATED: u32 = 4;

pub const XDG_ACTIVATION_V1_REQ_GET_ACTIVATION_TOKEN: u16 = 1;
pub const XDG_ACTIVATION_V1_REQ_ACTIVATE: u16 = 2;
pub const XDG_ACTIVATION_TOKEN_V1_REQ_SET_SERIAL: u16 = 0;
pub const XDG_ACTIVATION_TOKEN_V1_REQ_SET_SURFACE: u16 = 2;
pub const XDG_ACTIVATION_TOKEN_V1_REQ_COMMIT: u16 = 3;
pub const XDG_ACTIVATION_TOKEN_V1_REQ_DESTROY: u16 = 4;
pub const XDG_ACTIVATION_TOKEN_V1_EVT_DONE: u16 = 0;

pub const ZXDG_DECORATION_MANAGER_REQ_DESTROY: u16 = 0;
pub const ZXDG_DECORATION_MANAGER_REQ_GET_TOPLEVEL_DECORATION: u16 = 1;

pub const ZXDG_TOPLEVEL_DECORATION_REQ_DESTROY: u16 = 0;
pub const ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE: u16 = 1;
pub const ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE: u32 = 1;
pub const ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE: u32 = 2;

pub const WL_SURFACE_REQ_DESTROY: u16 = 0;
pub const WL_SURFACE_REQ_ATTACH: u16 = 1;
pub const WL_SURFACE_REQ_DAMAGE: u16 = 2;
pub const WL_SURFACE_REQ_FRAME: u16 = 3;
pub const WL_SURFACE_REQ_SET_OPAQUE_REGION: u16 = 4;
pub const WL_SURFACE_REQ_SET_INPUT_REGION: u16 = 5;
pub const WL_SURFACE_REQ_COMMIT: u16 = 6;
pub const WL_SURFACE_REQ_SET_BUFFER_TRANSFORM: u16 = 7;
pub const WL_SURFACE_REQ_SET_BUFFER_SCALE: u16 = 8;
pub const WL_SURFACE_REQ_DAMAGE_BUFFER: u16 = 9;
pub const WL_SURFACE_REQ_OFFSET: u16 = 10;
pub const WL_SURFACE_REQ_GET_RELEASE: u16 = 11;

pub const WL_SEAT_REQ_GET_POINTER: u16 = 0;
pub const WL_SEAT_REQ_GET_KEYBOARD: u16 = 1;
pub const WL_SEAT_REQ_GET_TOUCH: u16 = 2;
pub const WL_POINTER_EVT_ENTER: u16 = 0;
pub const WL_POINTER_EVT_LEAVE: u16 = 1;
pub const WL_POINTER_EVT_MOTION: u16 = 2;
pub const WL_POINTER_EVT_BUTTON: u16 = 3;
pub const WL_POINTER_EVT_AXIS: u16 = 4;
pub const WL_KEYBOARD_EVT_KEYMAP: u16 = 0;
pub const WL_KEYBOARD_EVT_ENTER: u16 = 1;
pub const WL_KEYBOARD_EVT_LEAVE: u16 = 2;
pub const WL_KEYBOARD_EVT_KEY: u16 = 3;
pub const WL_TOUCH_EVT_DOWN: u16 = 0;
pub const WL_TOUCH_EVT_UP: u16 = 1;
pub const WL_TOUCH_EVT_MOTION: u16 = 2;
pub const WL_TOUCH_EVT_CANCEL: u16 = 4;

pub const WP_VIEWPORTER_REQ_GET_VIEWPORT: u16 = 1;
pub const WP_VIEWPORT_REQ_DESTROY: u16 = 0;
pub const WP_VIEWPORT_REQ_SET_DESTINATION: u16 = 2;

pub const WP_FRACTIONAL_SCALE_MANAGER_V1_REQ_GET_FRACTIONAL_SCALE: u16 = 1;
pub const WP_FRACTIONAL_SCALE_V1_REQ_DESTROY: u16 = 0;
pub const WP_FRACTIONAL_SCALE_V1_EVT_PREFERRED_SCALE: u16 = 0;

pub const ZWP_LINUX_DMABUF_V1_REQ_GET_DEFAULT_FEEDBACK: u16 = 2;
pub const ZWP_LINUX_DMABUF_V1_REQ_GET_SURFACE_FEEDBACK: u16 = 3;
pub const ZWP_LINUX_DMABUF_FEEDBACK_V1_EVT_FORMAT_TABLE: u16 = 1;

pub const WL_DATA_DEVICE_MANAGER_REQ_CREATE_DATA_SOURCE: u16 = 0;
pub const WL_DATA_DEVICE_MANAGER_REQ_GET_DATA_DEVICE: u16 = 1;
pub const WL_DATA_DEVICE_REQ_SET_SELECTION: u16 = 1;
pub const WL_DATA_DEVICE_EVT_DATA_OFFER: u16 = 0;
pub const WL_DATA_DEVICE_EVT_ENTER: u16 = 1;
pub const WL_DATA_DEVICE_EVT_LEAVE: u16 = 2;
pub const WL_DATA_DEVICE_EVT_MOTION: u16 = 3;
pub const WL_DATA_DEVICE_EVT_DROP: u16 = 4;
pub const WL_DATA_DEVICE_EVT_SELECTION: u16 = 5;
pub const WL_DATA_OFFER_REQ_ACCEPT: u16 = 0;
pub const WL_DATA_OFFER_REQ_RECEIVE: u16 = 1;
pub const WL_DATA_OFFER_REQ_DESTROY: u16 = 2;
pub const WL_DATA_OFFER_REQ_FINISH: u16 = 3;
pub const WL_DATA_OFFER_REQ_SET_ACTIONS: u16 = 4;
pub const WL_DATA_OFFER_EVT_OFFER: u16 = 0;
pub const WL_DATA_OFFER_EVT_SOURCE_ACTIONS: u16 = 1;
pub const WL_DATA_OFFER_EVT_ACTION: u16 = 2;
pub const WL_DATA_DEVICE_MANAGER_DND_ACTION_NONE: u32 = 0;
pub const WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY: u32 = 1;
pub const WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE: u32 = 2;
pub const WL_DATA_DEVICE_MANAGER_DND_ACTION_ASK: u32 = 4;
pub const WL_DATA_SOURCE_REQ_OFFER: u16 = 0;
pub const WL_DATA_SOURCE_REQ_DESTROY: u16 = 1;
pub const WL_DATA_SOURCE_EVT_SEND: u16 = 1;
pub const WL_DATA_SOURCE_EVT_CANCELLED: u16 = 2;

pub const ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_REQ_CREATE_SOURCE: u16 = 0;
pub const ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_REQ_GET_DEVICE: u16 = 1;
pub const ZWP_PRIMARY_SELECTION_DEVICE_V1_REQ_SET_SELECTION: u16 = 0;
pub const ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_DATA_OFFER: u16 = 0;
pub const ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_SELECTION: u16 = 1;
pub const ZWP_PRIMARY_SELECTION_OFFER_V1_REQ_RECEIVE: u16 = 0;
pub const ZWP_PRIMARY_SELECTION_OFFER_V1_REQ_DESTROY: u16 = 1;
pub const ZWP_PRIMARY_SELECTION_OFFER_V1_EVT_OFFER: u16 = 0;
pub const ZWP_PRIMARY_SELECTION_SOURCE_V1_REQ_OFFER: u16 = 0;
pub const ZWP_PRIMARY_SELECTION_SOURCE_V1_REQ_DESTROY: u16 = 1;
pub const ZWP_PRIMARY_SELECTION_SOURCE_V1_EVT_SEND: u16 = 0;
pub const ZWP_PRIMARY_SELECTION_SOURCE_V1_EVT_CANCELLED: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionKind {
    Clipboard,
    Primary,
}

struct SelectionProtocol {
    manager_req_create_source: u16,
    manager_req_get_device: u16,
    device_req_set_selection: u16,
    device_evt_data_offer: u16,
    device_evt_selection: u16,
    offer_req_receive: u16,
    offer_req_destroy: u16,
    offer_evt_offer: u16,
    source_req_offer: u16,
    source_req_destroy: u16,
    source_evt_send: u16,
    source_evt_cancelled: u16,
    requires_keyboard_focus: bool,
}

impl SelectionKind {
    const fn protocol(self) -> SelectionProtocol {
        match self {
            Self::Clipboard => SelectionProtocol {
                manager_req_create_source: WL_DATA_DEVICE_MANAGER_REQ_CREATE_DATA_SOURCE,
                manager_req_get_device: WL_DATA_DEVICE_MANAGER_REQ_GET_DATA_DEVICE,
                device_req_set_selection: WL_DATA_DEVICE_REQ_SET_SELECTION,
                device_evt_data_offer: WL_DATA_DEVICE_EVT_DATA_OFFER,
                device_evt_selection: WL_DATA_DEVICE_EVT_SELECTION,
                offer_req_receive: WL_DATA_OFFER_REQ_RECEIVE,
                offer_req_destroy: WL_DATA_OFFER_REQ_DESTROY,
                offer_evt_offer: WL_DATA_OFFER_EVT_OFFER,
                source_req_offer: WL_DATA_SOURCE_REQ_OFFER,
                source_req_destroy: WL_DATA_SOURCE_REQ_DESTROY,
                source_evt_send: WL_DATA_SOURCE_EVT_SEND,
                source_evt_cancelled: WL_DATA_SOURCE_EVT_CANCELLED,
                requires_keyboard_focus: true,
            },
            Self::Primary => SelectionProtocol {
                manager_req_create_source: ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_REQ_CREATE_SOURCE,
                manager_req_get_device: ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_REQ_GET_DEVICE,
                device_req_set_selection: ZWP_PRIMARY_SELECTION_DEVICE_V1_REQ_SET_SELECTION,
                device_evt_data_offer: ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_DATA_OFFER,
                device_evt_selection: ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_SELECTION,
                offer_req_receive: ZWP_PRIMARY_SELECTION_OFFER_V1_REQ_RECEIVE,
                offer_req_destroy: ZWP_PRIMARY_SELECTION_OFFER_V1_REQ_DESTROY,
                offer_evt_offer: ZWP_PRIMARY_SELECTION_OFFER_V1_EVT_OFFER,
                source_req_offer: ZWP_PRIMARY_SELECTION_SOURCE_V1_REQ_OFFER,
                source_req_destroy: ZWP_PRIMARY_SELECTION_SOURCE_V1_REQ_DESTROY,
                source_evt_send: ZWP_PRIMARY_SELECTION_SOURCE_V1_EVT_SEND,
                source_evt_cancelled: ZWP_PRIMARY_SELECTION_SOURCE_V1_EVT_CANCELLED,
                requires_keyboard_focus: false,
            },
        }
    }
}

pub const XWM_ID_START: u32 = 0xFD00_0000;
pub const XWM_ID_MAX: u32 = 0xFDFF_FFFF;

#[derive(Debug)]
pub enum WlProxyEvent {
    SurfaceSerial { wl_surface_id: u32, serial: u64 },
    ToplevelConfigure {
        wl_surface_id: u32,
        width: i32,
        height: i32,
        activated: bool,
        fullscreen: bool,
    },
    ToplevelClose { wl_surface_id: u32 },
    PopupConfigure {
        wl_surface_id: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    },
    PopupDone { wl_surface_id: u32 },
    PointerEnter { wl_surface_id: u32 },
    TouchDown { wl_surface_id: u32 },
    ScaleChanged {
        wl_surface_id: u32,
        scale_120: u32,
        global_changed: bool,
    },
    SelectionOffer {
        kind: SelectionKind,
        mime_types: Vec<String>,
    },
    SelectionCleared {
        kind: SelectionKind,
    },
    DataSourceSend {
        kind: SelectionKind,
        mime_type: String,
        fd: OwnedFd,
    },
    DataSourceCancelled {
        kind: SelectionKind,
    },
    DndEnter {
        wl_surface_id: u32,
        serial: u32,
        x: i32,
        y: i32,
        mime_types: Vec<String>,
        source_actions: u32,
    },
    DndSourceActions {
        source_actions: u32,
    },
    DndMotion {
        time: u32,
        x: i32,
        y: i32,
    },
    DndLeave,
    DndDrop,
}

#[derive(Debug, Clone)]
struct PopupState {
    xdg_surface_id: u32,
    xdg_popup_id: u32,
    parent_surface_id: u32,
    pending_x: i32,
    pending_y: i32,
    pending_width: i32,
    pending_height: i32,
    has_pending_configure: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ToplevelParams<'a> {
    pub title: &'a str,
    pub app_id: &'a str,
    pub parent_surface_id: Option<u32>,
    pub client_side_decorations: bool,
    pub min_size: (i32, i32),
    pub max_size: (i32, i32),
}

#[derive(Debug, Clone)]
struct ToplevelState {
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    decoration_id: Option<u32>,
    pending_width: i32,
    pending_height: i32,
    pending_activated: bool,
    pending_fullscreen: bool,
}

struct DndOfferState {
    offer_id: u32,
    wl_surface_id: u32,
    mime_types: Vec<String>,
    dropped: bool,
    accepted_mime: bool,
    accepted_actions: u32,
}

#[derive(Default)]
struct WlSelectionSlot {
    manager_id: Option<u32>,
    device_id: Option<u32>,
    offers: HashSet<u32>,
    pending_offers: HashMap<u32, Vec<String>>,
    current_offer: Option<(u32, Vec<String>)>,
    active_source_id: Option<u32>,
    stale_sources: HashSet<u32>,
    last_serial: Option<u32>,
}

/// Transparent Wayland wire pass-through proxy between Xwayland and upstream
/// `microbox-wl-proxy`, handling `xwayland_shell_v1` locally and managing
/// `xdg_wm_base` / `xdg_surface` / `xdg_toplevel` objects in `XWM_ID_START..=XWM_ID_MAX`.
pub struct WlProxyState {
    downstream_buf: Vec<u8>,
    upstream_buf: Vec<u8>,
    upstream_fds: VecDeque<OwnedFd>,
    next_xwm_id: u32,
    next_reposition_token: u32,
    registries: HashSet<u32>,
    injected_registries: HashSet<u32>,
    xwayland_shells: HashSet<u32>,
    xwayland_surfaces: HashMap<u32, u32>,
    unconfigured_surfaces: HashMap<u32, Vec<u8>>,
    xdg_wm_base_id: Option<u32>,
    decoration_manager_id: Option<u32>,
    activation_id: Option<u32>,
    pending_activation_tokens: HashMap<u32, u32>,
    toplevels_by_surface: HashMap<u32, ToplevelState>,
    popups_by_surface: HashMap<u32, PopupState>,
    xdg_surface_to_surface: HashMap<u32, u32>,
    xdg_toplevel_to_surface: HashMap<u32, u32>,
    xdg_popup_to_surface: HashMap<u32, u32>,
    popup_stack_by_parent: HashMap<u32, Vec<u32>>,
    fresh_popups: HashSet<u32>,
    pending_popup_enter: Option<(u32, Vec<u8>)>,
    downstream_seats: HashSet<u32>,
    downstream_pointers: HashSet<u32>,
    downstream_keyboards: HashSet<u32>,
    downstream_touches: HashSet<u32>,
    downstream_dmabufs: HashSet<u32>,
    downstream_dmabuf_feedbacks: HashSet<u32>,
    keyboard_focused: bool,
    last_input_serial: Option<u32>,
    last_pointer_button_serial: Option<u32>,
    seat_id: Option<u32>,
    viewporter_id: Option<u32>,
    fractional_scale_manager_id: Option<u32>,
    viewport_by_surface: HashMap<u32, u32>,
    viewport_dst_by_surface: HashMap<u32, (i32, i32)>,
    fractional_scale_by_surface: HashMap<u32, u32>,
    fractional_scale_to_surface: HashMap<u32, u32>,
    surface_scale_120: HashMap<u32, u32>,
    global_scale_120: u32,
    pointer_focus_surface: Option<u32>,
    touch_focus_surfaces: HashMap<i32, u32>,
    clipboard_sel: WlSelectionSlot,
    primary_sel: WlSelectionSlot,
    ddm_version: u32,
    pending_source_actions: HashMap<u32, u32>,
    dnd_offer: Option<DndOfferState>,
}

impl Default for WlProxyState {
    fn default() -> Self {
        Self::new()
    }
}

impl WlProxyState {
    pub fn new() -> Self {
        Self {
            downstream_buf: Vec::new(),
            upstream_buf: Vec::new(),
            upstream_fds: VecDeque::new(),
            next_xwm_id: XWM_ID_START,
            next_reposition_token: 1,
            registries: HashSet::new(),
            injected_registries: HashSet::new(),
            xwayland_shells: HashSet::new(),
            xwayland_surfaces: HashMap::new(),
            unconfigured_surfaces: HashMap::new(),
            xdg_wm_base_id: None,
            decoration_manager_id: None,
            activation_id: None,
            pending_activation_tokens: HashMap::new(),
            toplevels_by_surface: HashMap::new(),
            popups_by_surface: HashMap::new(),
            xdg_surface_to_surface: HashMap::new(),
            xdg_toplevel_to_surface: HashMap::new(),
            xdg_popup_to_surface: HashMap::new(),
            popup_stack_by_parent: HashMap::new(),
            fresh_popups: HashSet::new(),
            pending_popup_enter: None,
            downstream_seats: HashSet::new(),
            downstream_pointers: HashSet::new(),
            downstream_keyboards: HashSet::new(),
            downstream_touches: HashSet::new(),
            downstream_dmabufs: HashSet::new(),
            downstream_dmabuf_feedbacks: HashSet::new(),
            keyboard_focused: false,
            last_input_serial: None,
            last_pointer_button_serial: None,
            seat_id: None,
            viewporter_id: None,
            fractional_scale_manager_id: None,
            viewport_by_surface: HashMap::new(),
            viewport_dst_by_surface: HashMap::new(),
            fractional_scale_by_surface: HashMap::new(),
            fractional_scale_to_surface: HashMap::new(),
            surface_scale_120: HashMap::new(),
            global_scale_120: 120,
            pointer_focus_surface: None,
            touch_focus_surfaces: HashMap::new(),
            clipboard_sel: WlSelectionSlot::default(),
            primary_sel: WlSelectionSlot::default(),
            ddm_version: 0,
            pending_source_actions: HashMap::new(),
            dnd_offer: None,
        }
    }

    fn scale_for_surface(&self, wl_surface_id: u32) -> u32 {
        self.surface_scale_120
            .get(&wl_surface_id)
            .copied()
            .unwrap_or(self.global_scale_120)
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_xwm_id;
        self.next_xwm_id = if self.next_xwm_id >= XWM_ID_MAX {
            XWM_ID_START
        } else {
            self.next_xwm_id + 1
        };
        id
    }

    /// Processes bytes received from Xwayland, returning
    /// `(to_upstream_bytes, synthetic_to_downstream_bytes, events)`.
    pub fn process_downstream(
        &mut self,
        bytes: &[u8],
    ) -> io::Result<(Vec<u8>, Vec<u8>, Vec<WlProxyEvent>)> {
        self.downstream_buf.extend_from_slice(bytes);
        let msgs = parse_wl_messages(&mut self.downstream_buf)?;

        let mut to_upstream = Vec::new();
        let mut synthetic_to_downstream = Vec::new();
        let mut events = Vec::new();

        for msg in msgs {
            if msg.obj_id == WL_DISPLAY_ID && msg.opcode == WL_DISPLAY_REQ_GET_REGISTRY {
                let registry_id = read_u32(&msg.payload, 0)?;
                self.registries.insert(registry_id);
                encode_wl_message(&mut to_upstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if self.registries.contains(&msg.obj_id) && msg.opcode == WL_REGISTRY_REQ_BIND {
                let name = read_u32(&msg.payload, 0)?;
                let (interface, next_off) = read_string(&msg.payload, 4)?;
                let _version = read_u32(&msg.payload, next_off)?;
                let new_id = read_u32(&msg.payload, next_off + 4)?;
                if name == XWAYLAND_SHELL_GLOBAL_NAME {
                    self.xwayland_shells.insert(new_id);
                    continue;
                }
                match interface {
                    "wl_seat" => {
                        self.downstream_seats.insert(new_id);
                    }
                    "zwp_linux_dmabuf_v1" => {
                        self.downstream_dmabufs.insert(new_id);
                    }
                    _ => {}
                }
                encode_wl_message(&mut to_upstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if self.downstream_seats.contains(&msg.obj_id) {
                match msg.opcode {
                    WL_SEAT_REQ_GET_POINTER => {
                        self.downstream_pointers.insert(read_u32(&msg.payload, 0)?);
                    }
                    WL_SEAT_REQ_GET_KEYBOARD => {
                        self.downstream_keyboards.insert(read_u32(&msg.payload, 0)?);
                    }
                    WL_SEAT_REQ_GET_TOUCH => {
                        self.downstream_touches.insert(read_u32(&msg.payload, 0)?);
                    }
                    _ => {}
                }
                encode_wl_message(&mut to_upstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if self.downstream_dmabufs.contains(&msg.obj_id) {
                if matches!(
                    msg.opcode,
                    ZWP_LINUX_DMABUF_V1_REQ_GET_DEFAULT_FEEDBACK
                        | ZWP_LINUX_DMABUF_V1_REQ_GET_SURFACE_FEEDBACK
                ) {
                    self.downstream_dmabuf_feedbacks
                        .insert(read_u32(&msg.payload, 0)?);
                }
                encode_wl_message(&mut to_upstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if self.xwayland_shells.contains(&msg.obj_id) {
                match msg.opcode {
                    XWAYLAND_SHELL_REQ_DESTROY => {
                        self.xwayland_shells.remove(&msg.obj_id);
                        let mut payload = Vec::with_capacity(4);
                        put_u32(&mut payload, msg.obj_id);
                        encode_wl_message(
                            &mut synthetic_to_downstream,
                            WL_DISPLAY_ID,
                            WL_DISPLAY_EVT_DELETE_ID,
                            &payload,
                        );
                    }
                    XWAYLAND_SHELL_REQ_GET_XWAYLAND_SURFACE => {
                        let xwayland_surface_id = read_u32(&msg.payload, 0)?;
                        let wl_surface_id = read_u32(&msg.payload, 4)?;
                        self.xwayland_surfaces
                            .insert(xwayland_surface_id, wl_surface_id);
                        self.unconfigured_surfaces.entry(wl_surface_id).or_default();
                    }
                    _ => {}
                }
                continue;
            }

            if let Some(&wl_surface_id) = self.xwayland_surfaces.get(&msg.obj_id) {
                match msg.opcode {
                    XWAYLAND_SURFACE_REQ_SET_SERIAL => {
                        let lo = read_u32(&msg.payload, 0)? as u64;
                        let hi = read_u32(&msg.payload, 4)? as u64;
                        events.push(WlProxyEvent::SurfaceSerial {
                            wl_surface_id,
                            serial: lo | (hi << 32),
                        });
                    }
                    XWAYLAND_SURFACE_REQ_DESTROY => {
                        self.xwayland_surfaces.remove(&msg.obj_id);
                        let mut payload = Vec::with_capacity(4);
                        put_u32(&mut payload, msg.obj_id);
                        encode_wl_message(
                            &mut synthetic_to_downstream,
                            WL_DISPLAY_ID,
                            WL_DISPLAY_EVT_DELETE_ID,
                            &payload,
                        );
                    }
                    _ => {}
                }
                continue;
            }

            if msg.opcode == WL_SURFACE_REQ_DESTROY
                && (self.unconfigured_surfaces.contains_key(&msg.obj_id)
                    || self.toplevels_by_surface.contains_key(&msg.obj_id)
                    || self.popups_by_surface.contains_key(&msg.obj_id))
            {
                self.unconfigured_surfaces.remove(&msg.obj_id);
                if self.popups_by_surface.contains_key(&msg.obj_id) {
                    let destroy_bytes = self.destroy_popup(msg.obj_id);
                    to_upstream.extend_from_slice(&destroy_bytes);
                }
                if self.toplevels_by_surface.contains_key(&msg.obj_id) {
                    let destroy_bytes = self.destroy_toplevel(msg.obj_id);
                    to_upstream.extend_from_slice(&destroy_bytes);
                }
                encode_wl_message(&mut to_upstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if let Some(buf) = self.unconfigured_surfaces.get_mut(&msg.obj_id) {
                // Buffer only buffer/commit opcodes so temporary wl_region objects passed
                // to set_opaque_region/set_input_region (4, 5) and transform/scale (7, 8)
                // execute immediately before Xwayland destroys the region.
                if matches!(
                    msg.opcode,
                    WL_SURFACE_REQ_ATTACH
                        | WL_SURFACE_REQ_DAMAGE
                        | WL_SURFACE_REQ_FRAME
                        | WL_SURFACE_REQ_COMMIT
                        | WL_SURFACE_REQ_DAMAGE_BUFFER
                        | WL_SURFACE_REQ_OFFSET
                        | WL_SURFACE_REQ_GET_RELEASE
                ) {
                    encode_wl_message(buf, msg.obj_id, msg.opcode, &msg.payload);
                    continue;
                }
            }

            encode_wl_message(&mut to_upstream, msg.obj_id, msg.opcode, &msg.payload);
        }

        Ok((to_upstream, synthetic_to_downstream, events))
    }

    fn bind_global(
        &mut self,
        out: &mut Vec<u8>,
        registry_id: u32,
        name: u32,
        interface: &str,
        version: u32,
    ) -> u32 {
        let id = self.alloc_id();
        let mut payload = Vec::new();
        put_u32(&mut payload, name);
        put_string(&mut payload, interface);
        put_u32(&mut payload, version);
        put_u32(&mut payload, id);
        encode_wl_message(out, registry_id, WL_REGISTRY_REQ_BIND, &payload);
        id
    }

    fn slot(&self, kind: SelectionKind) -> &WlSelectionSlot {
        match kind {
            SelectionKind::Clipboard => &self.clipboard_sel,
            SelectionKind::Primary => &self.primary_sel,
        }
    }

    fn slot_mut(&mut self, kind: SelectionKind) -> &mut WlSelectionSlot {
        match kind {
            SelectionKind::Clipboard => &mut self.clipboard_sel,
            SelectionKind::Primary => &mut self.primary_sel,
        }
    }

    fn maybe_create_selection_device(&mut self, kind: SelectionKind, out: &mut Vec<u8>) {
        let Some(seat_id) = self.seat_id else {
            return;
        };
        let (manager_id, device_exists) = {
            let slot = self.slot(kind);
            (slot.manager_id, slot.device_id.is_some())
        };
        if device_exists {
            return;
        }
        let Some(mgr_id) = manager_id else {
            return;
        };
        let dev_id = self.alloc_id();
        let mut payload = Vec::with_capacity(8);
        put_u32(&mut payload, dev_id);
        put_u32(&mut payload, seat_id);
        encode_wl_message(
            out,
            mgr_id,
            kind.protocol().manager_req_get_device,
            &payload,
        );
        self.slot_mut(kind).device_id = Some(dev_id);
    }

    /// Processes bytes and file descriptors received from upstream `microbox-wl-proxy`,
    /// returning `(to_downstream_bytes, synthetic_to_upstream_bytes, fds_for_downstream, events)`.
    pub fn process_upstream(
        &mut self,
        bytes: &[u8],
        fds: Vec<OwnedFd>,
    ) -> io::Result<(Vec<u8>, Vec<u8>, Vec<OwnedFd>, Vec<WlProxyEvent>)> {
        self.upstream_fds.extend(fds);
        self.upstream_buf.extend_from_slice(bytes);
        let msgs = parse_wl_messages(&mut self.upstream_buf)?;

        let mut to_downstream = Vec::new();
        let mut synthetic_to_upstream = Vec::new();
        let mut fds_for_downstream = Vec::new();
        let mut events = Vec::new();

        for msg in msgs {
            if msg.obj_id == WL_DISPLAY_ID && msg.opcode == WL_DISPLAY_EVT_DELETE_ID {
                let deleted_id = read_u32(&msg.payload, 0)?;
                self.downstream_seats.remove(&deleted_id);
                self.downstream_pointers.remove(&deleted_id);
                self.downstream_keyboards.remove(&deleted_id);
                self.downstream_touches.remove(&deleted_id);
                self.downstream_dmabufs.remove(&deleted_id);
                self.downstream_dmabuf_feedbacks.remove(&deleted_id);
                self.pending_source_actions.remove(&deleted_id);
                let mut removed_offer = false;
                let mut removed_source = false;
                for slot in [&mut self.clipboard_sel, &mut self.primary_sel] {
                    if slot.offers.remove(&deleted_id) {
                        slot.pending_offers.remove(&deleted_id);
                        removed_offer = true;
                    }
                    if slot.stale_sources.remove(&deleted_id) {
                        removed_source = true;
                    }
                }
                if removed_offer
                    || removed_source
                    || (XWM_ID_START..=XWM_ID_MAX).contains(&deleted_id)
                {
                    continue;
                }
                encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if self.registries.contains(&msg.obj_id) && msg.opcode == WL_REGISTRY_EVT_GLOBAL {
                let name = read_u32(&msg.payload, 0)?;
                let (interface, next_off) = read_string(&msg.payload, 4)?;
                let version = read_u32(&msg.payload, next_off)?;

                let hide_from_downstream = matches!(
                    interface,
                    "wp_viewporter" | "wp_fractional_scale_manager_v1"
                );
                if !hide_from_downstream {
                    encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
                }

                if self.injected_registries.insert(msg.obj_id) {
                    let mut payload = Vec::new();
                    put_u32(&mut payload, XWAYLAND_SHELL_GLOBAL_NAME);
                    put_string(&mut payload, "xwayland_shell_v1");
                    put_u32(&mut payload, XWAYLAND_SHELL_VERSION);
                    encode_wl_message(
                        &mut to_downstream,
                        msg.obj_id,
                        WL_REGISTRY_EVT_GLOBAL,
                        &payload,
                    );
                }

                if interface == "xdg_wm_base" && self.xdg_wm_base_id.is_none() {
                    let id = self.bind_global(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        name,
                        "xdg_wm_base",
                        version.min(5),
                    );
                    self.xdg_wm_base_id = Some(id);
                } else if interface == "zxdg_decoration_manager_v1"
                    && self.decoration_manager_id.is_none()
                {
                    let id = self.bind_global(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        name,
                        "zxdg_decoration_manager_v1",
                        version.min(1),
                    );
                    self.decoration_manager_id = Some(id);
                } else if interface == "xdg_activation_v1" && self.activation_id.is_none() {
                    let id = self.bind_global(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        name,
                        "xdg_activation_v1",
                        version.min(1),
                    );
                    self.activation_id = Some(id);
                } else if interface == "wp_viewporter" && self.viewporter_id.is_none() {
                    let id = self.bind_global(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        name,
                        "wp_viewporter",
                        version.min(1),
                    );
                    self.viewporter_id = Some(id);
                } else if interface == "wp_fractional_scale_manager_v1"
                    && self.fractional_scale_manager_id.is_none()
                {
                    let id = self.bind_global(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        name,
                        "wp_fractional_scale_manager_v1",
                        version.min(1),
                    );
                    self.fractional_scale_manager_id = Some(id);
                } else if interface == "wl_seat" && self.seat_id.is_none() {
                    let id = self.bind_global(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        name,
                        "wl_seat",
                        version.min(7),
                    );
                    self.seat_id = Some(id);
                    self.maybe_create_selection_device(
                        SelectionKind::Clipboard,
                        &mut synthetic_to_upstream,
                    );
                    self.maybe_create_selection_device(
                        SelectionKind::Primary,
                        &mut synthetic_to_upstream,
                    );
                } else if interface == "wl_data_device_manager"
                    && self.clipboard_sel.manager_id.is_none()
                {
                    let ver = version.min(3);
                    let id = self.bind_global(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        name,
                        "wl_data_device_manager",
                        ver,
                    );
                    self.ddm_version = ver;
                    self.clipboard_sel.manager_id = Some(id);
                    self.maybe_create_selection_device(
                        SelectionKind::Clipboard,
                        &mut synthetic_to_upstream,
                    );
                } else if interface == "zwp_primary_selection_device_manager_v1"
                    && self.primary_sel.manager_id.is_none()
                {
                    let id = self.bind_global(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        name,
                        "zwp_primary_selection_device_manager_v1",
                        version.min(1),
                    );
                    self.primary_sel.manager_id = Some(id);
                    self.maybe_create_selection_device(
                        SelectionKind::Primary,
                        &mut synthetic_to_upstream,
                    );
                }
                continue;
            }

            if self.downstream_pointers.contains(&msg.obj_id) {
                if msg.opcode == WL_POINTER_EVT_ENTER {
                    self.last_input_serial = Some(read_u32(&msg.payload, 0)?);
                } else if msg.opcode == WL_POINTER_EVT_BUTTON {
                    let serial = read_u32(&msg.payload, 0)?;
                    self.last_input_serial = Some(serial);
                    if read_u32(&msg.payload, 12)? == 1 {
                        self.last_pointer_button_serial = Some(serial);
                    }
                }
                match msg.opcode {
                    WL_POINTER_EVT_ENTER => {
                        let surface_id = read_u32(&msg.payload, 4)?;
                        self.pointer_focus_surface = if surface_id != 0 {
                            Some(surface_id)
                        } else {
                            None
                        };
                        if surface_id != 0 {
                            events.push(WlProxyEvent::PointerEnter {
                                wl_surface_id: surface_id,
                            });
                        }
                        let scale = if surface_id != 0 {
                            self.scale_for_surface(surface_id)
                        } else {
                            120
                        };
                        let scaled_payload;
                        let payload = if scale != 120 {
                            scaled_payload = scale_payload_fixed_pair(&msg.payload, 8, 12, scale)?;
                            &scaled_payload
                        } else {
                            &msg.payload
                        };
                        if self.fresh_popups.contains(&surface_id) {
                            let mut encoded_msg = Vec::new();
                            encode_wl_message(
                                &mut encoded_msg,
                                msg.obj_id,
                                msg.opcode,
                                payload,
                            );
                            self.pending_popup_enter = Some((surface_id, encoded_msg));
                        } else {
                            self.pending_popup_enter = None;
                            encode_wl_message(
                                &mut to_downstream,
                                msg.obj_id,
                                msg.opcode,
                                payload,
                            );
                        }
                    }
                    WL_POINTER_EVT_LEAVE => {
                        let surface_id = read_u32(&msg.payload, 4)?;
                        self.pointer_focus_surface = None;
                        if self
                            .pending_popup_enter
                            .as_ref()
                            .is_some_and(|(sid, _)| *sid == surface_id)
                        {
                            self.pending_popup_enter = None;
                            self.fresh_popups.remove(&surface_id);
                        } else {
                            encode_wl_message(
                                &mut to_downstream,
                                msg.obj_id,
                                msg.opcode,
                                &msg.payload,
                            );
                        }
                    }
                    WL_POINTER_EVT_MOTION => {
                        if let Some((sid, enter_bytes)) = self.pending_popup_enter.take() {
                            to_downstream.extend_from_slice(&enter_bytes);
                            self.fresh_popups.remove(&sid);
                        }
                        let scale = self
                            .pointer_focus_surface
                            .map_or(120, |sid| self.scale_for_surface(sid));
                        if scale != 120 {
                            let scaled = scale_payload_fixed_pair(&msg.payload, 4, 8, scale)?;
                            encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &scaled);
                        } else {
                            encode_wl_message(
                                &mut to_downstream,
                                msg.obj_id,
                                msg.opcode,
                                &msg.payload,
                            );
                        }
                    }
                    WL_POINTER_EVT_BUTTON | WL_POINTER_EVT_AXIS => {
                        if let Some((sid, enter_bytes)) = self.pending_popup_enter.take() {
                            to_downstream.extend_from_slice(&enter_bytes);
                            self.fresh_popups.remove(&sid);
                        }
                        encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
                    }
                    _ => {
                        encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
                    }
                }
                continue;
            }

            if self.downstream_keyboards.contains(&msg.obj_id) {
                match msg.opcode {
                    WL_KEYBOARD_EVT_KEYMAP => {
                        if let Some(fd) = self.upstream_fds.pop_front() {
                            fds_for_downstream.push(fd);
                        }
                    }
                    WL_KEYBOARD_EVT_ENTER => {
                        self.keyboard_focused = true;
                        self.last_input_serial = Some(read_u32(&msg.payload, 0)?);
                    }
                    WL_KEYBOARD_EVT_LEAVE => {
                        self.keyboard_focused = false;
                    }
                    WL_KEYBOARD_EVT_KEY => {
                        self.last_input_serial = Some(read_u32(&msg.payload, 0)?);
                    }
                    _ => {}
                }
                encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if self.downstream_touches.contains(&msg.obj_id) {
                match msg.opcode {
                    WL_TOUCH_EVT_DOWN => {
                        self.last_input_serial = Some(read_u32(&msg.payload, 0)?);
                        let surface_id = read_u32(&msg.payload, 8)?;
                        let touch_id = read_i32(&msg.payload, 12)?;
                        if surface_id != 0 {
                            self.touch_focus_surfaces.insert(touch_id, surface_id);
                            events.push(WlProxyEvent::TouchDown {
                                wl_surface_id: surface_id,
                            });
                            let scale = self.scale_for_surface(surface_id);
                            if scale != 120 {
                                let scaled =
                                    scale_payload_fixed_pair(&msg.payload, 16, 20, scale)?;
                                encode_wl_message(
                                    &mut to_downstream,
                                    msg.obj_id,
                                    msg.opcode,
                                    &scaled,
                                );
                                continue;
                            }
                        } else {
                            self.touch_focus_surfaces.remove(&touch_id);
                        }
                    }
                    WL_TOUCH_EVT_UP => {
                        let touch_id = read_i32(&msg.payload, 8)?;
                        self.touch_focus_surfaces.remove(&touch_id);
                    }
                    WL_TOUCH_EVT_MOTION => {
                        let touch_id = read_i32(&msg.payload, 4)?;
                        if let Some(&surface_id) = self.touch_focus_surfaces.get(&touch_id) {
                            let scale = self.scale_for_surface(surface_id);
                            if scale != 120 {
                                let scaled =
                                    scale_payload_fixed_pair(&msg.payload, 8, 12, scale)?;
                                encode_wl_message(
                                    &mut to_downstream,
                                    msg.obj_id,
                                    msg.opcode,
                                    &scaled,
                                );
                                continue;
                            }
                        }
                    }
                    WL_TOUCH_EVT_CANCEL => {
                        self.touch_focus_surfaces.clear();
                    }
                    _ => {}
                }
                encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if self.downstream_dmabuf_feedbacks.contains(&msg.obj_id) {
                if msg.opcode == ZWP_LINUX_DMABUF_FEEDBACK_V1_EVT_FORMAT_TABLE
                    && let Some(fd) = self.upstream_fds.pop_front()
                {
                    fds_for_downstream.push(fd);
                }
                encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if let Some(kind) = [SelectionKind::Clipboard, SelectionKind::Primary]
                .into_iter()
                .find(|&k| Some(msg.obj_id) == self.slot(k).device_id)
            {
                let proto = kind.protocol();
                if msg.opcode == proto.device_evt_data_offer {
                    let offer_id = read_u32(&msg.payload, 0)?;
                    let slot = self.slot_mut(kind);
                    slot.offers.insert(offer_id);
                    slot.pending_offers.insert(offer_id, Vec::new());
                } else if kind == SelectionKind::Clipboard && msg.opcode == WL_DATA_DEVICE_EVT_ENTER
                {
                    let serial = read_u32(&msg.payload, 0)?;
                    let wl_surface_id = read_u32(&msg.payload, 4)?;
                    let x_fixed = read_i32(&msg.payload, 8)?;
                    let y_fixed = read_i32(&msg.payload, 12)?;
                    let offer_id = read_u32(&msg.payload, 16)?;
                    let had_prior_offer = self.dnd_offer.is_some();
                    if let Some(prev) = self.dnd_offer.take() {
                        encode_wl_message(
                            &mut synthetic_to_upstream,
                            prev.offer_id,
                            WL_DATA_OFFER_REQ_DESTROY,
                            &[],
                        );
                    }
                    if offer_id != 0 {
                        let mime_types = self
                            .slot_mut(kind)
                            .pending_offers
                            .remove(&offer_id)
                            .unwrap_or_default();
                        let source_actions =
                            self.pending_source_actions.remove(&offer_id).unwrap_or(0);
                        self.dnd_offer = Some(DndOfferState {
                            offer_id,
                            wl_surface_id,
                            mime_types: mime_types.clone(),
                            dropped: false,
                            accepted_mime: false,
                            accepted_actions: 0,
                        });
                        let scale = self.scale_for_surface(wl_surface_id);
                        let x = scale_wl_fixed(x_fixed, scale) >> 8;
                        let y = scale_wl_fixed(y_fixed, scale) >> 8;
                        events.push(WlProxyEvent::DndEnter {
                            wl_surface_id,
                            serial,
                            x,
                            y,
                            mime_types,
                            source_actions,
                        });
                    } else if had_prior_offer {
                        events.push(WlProxyEvent::DndLeave);
                    }
                } else if kind == SelectionKind::Clipboard
                    && msg.opcode == WL_DATA_DEVICE_EVT_MOTION
                {
                    let time = read_u32(&msg.payload, 0)?;
                    let x_fixed = read_i32(&msg.payload, 4)?;
                    let y_fixed = read_i32(&msg.payload, 8)?;
                    if let Some(ref dnd) = self.dnd_offer {
                        let scale = self.scale_for_surface(dnd.wl_surface_id);
                        let x = scale_wl_fixed(x_fixed, scale) >> 8;
                        let y = scale_wl_fixed(y_fixed, scale) >> 8;
                        events.push(WlProxyEvent::DndMotion { time, x, y });
                    }
                } else if kind == SelectionKind::Clipboard && msg.opcode == WL_DATA_DEVICE_EVT_LEAVE
                {
                    if self.dnd_offer.as_ref().is_some_and(|dnd| !dnd.dropped)
                        && let Some(dnd) = self.dnd_offer.take()
                    {
                        encode_wl_message(
                            &mut synthetic_to_upstream,
                            dnd.offer_id,
                            WL_DATA_OFFER_REQ_DESTROY,
                            &[],
                        );
                    }
                    events.push(WlProxyEvent::DndLeave);
                } else if kind == SelectionKind::Clipboard && msg.opcode == WL_DATA_DEVICE_EVT_DROP
                {
                    if let Some(ref mut dnd) = self.dnd_offer {
                        dnd.dropped = true;
                    }
                    events.push(WlProxyEvent::DndDrop);
                } else if msg.opcode == proto.device_evt_selection {
                    let offer_id = read_u32(&msg.payload, 0)?;
                    let slot = self.slot_mut(kind);
                    if slot.active_source_id.is_some() {
                        if offer_id != 0 {
                            slot.pending_offers.remove(&offer_id);
                            encode_wl_message(
                                &mut synthetic_to_upstream,
                                offer_id,
                                proto.offer_req_destroy,
                                &[],
                            );
                        }
                    } else {
                        if let Some((old_id, _)) = slot.current_offer.take() {
                            encode_wl_message(
                                &mut synthetic_to_upstream,
                                old_id,
                                proto.offer_req_destroy,
                                &[],
                            );
                        }
                        if offer_id == 0 {
                            events.push(WlProxyEvent::SelectionCleared { kind });
                        } else {
                            let mimes = slot.pending_offers.remove(&offer_id).unwrap_or_default();
                            slot.current_offer = Some((offer_id, mimes.clone()));
                            events.push(WlProxyEvent::SelectionOffer {
                                kind,
                                mime_types: mimes,
                            });
                        }
                    }
                }
                continue;
            }

            if let Some(kind) = [SelectionKind::Clipboard, SelectionKind::Primary]
                .into_iter()
                .find(|&k| self.slot(k).offers.contains(&msg.obj_id))
            {
                let proto = kind.protocol();
                if msg.opcode == proto.offer_evt_offer {
                    let mime_type = read_string(&msg.payload, 0)?.0.to_string();
                    let slot = self.slot_mut(kind);
                    if let Some(mimes) = slot.pending_offers.get_mut(&msg.obj_id) {
                        if !mimes.contains(&mime_type) {
                            mimes.push(mime_type);
                        }
                    } else if let Some((cur_id, cur_mimes)) = slot.current_offer.as_mut()
                        && *cur_id == msg.obj_id
                        && !cur_mimes.contains(&mime_type)
                    {
                        cur_mimes.push(mime_type);
                    } else if kind == SelectionKind::Clipboard
                        && let Some(dnd) = self.dnd_offer.as_mut()
                        && dnd.offer_id == msg.obj_id
                        && !dnd.mime_types.contains(&mime_type)
                    {
                        dnd.mime_types.push(mime_type);
                    }
                } else if kind == SelectionKind::Clipboard
                    && msg.opcode == WL_DATA_OFFER_EVT_SOURCE_ACTIONS
                {
                    let actions = read_u32(&msg.payload, 0)?;
                    if self
                        .dnd_offer
                        .as_ref()
                        .is_some_and(|dnd| dnd.offer_id == msg.obj_id)
                    {
                        events.push(WlProxyEvent::DndSourceActions {
                            source_actions: actions,
                        });
                    } else {
                        self.pending_source_actions.insert(msg.obj_id, actions);
                    }
                }
                continue;
            }

            if let Some(kind) = [SelectionKind::Clipboard, SelectionKind::Primary]
                .into_iter()
                .find(|&k| Some(msg.obj_id) == self.slot(k).active_source_id)
            {
                let proto = kind.protocol();
                if msg.opcode == proto.source_evt_send {
                    let mime_type = read_string(&msg.payload, 0)?.0.to_string();
                    if let Some(fd) = self.upstream_fds.pop_front() {
                        events.push(WlProxyEvent::DataSourceSend {
                            kind,
                            mime_type,
                            fd,
                        });
                    }
                } else if msg.opcode == proto.source_evt_cancelled {
                    let slot = self.slot_mut(kind);
                    slot.active_source_id = None;
                    slot.stale_sources.insert(msg.obj_id);
                    encode_wl_message(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        proto.source_req_destroy,
                        &[],
                    );
                    events.push(WlProxyEvent::DataSourceCancelled { kind });
                }
                continue;
            }

            if let Some(kind) = [SelectionKind::Clipboard, SelectionKind::Primary]
                .into_iter()
                .find(|&k| self.slot(k).stale_sources.contains(&msg.obj_id))
            {
                if msg.opcode == kind.protocol().source_evt_send {
                    let _ = self.upstream_fds.pop_front();
                }
                continue;
            }

            if let Some(&wl_surface_id) = self.fractional_scale_to_surface.get(&msg.obj_id) {
                if msg.opcode == WP_FRACTIONAL_SCALE_V1_EVT_PREFERRED_SCALE {
                    let scale_120 = read_u32(&msg.payload, 0)?.max(60);
                    let prev_surface_scale = self.surface_scale_120.insert(wl_surface_id, scale_120);
                    let global_changed = scale_120 != self.global_scale_120;
                    if global_changed {
                        self.global_scale_120 = scale_120;
                    }
                    if prev_surface_scale != Some(scale_120) || global_changed {
                        events.push(WlProxyEvent::ScaleChanged {
                            wl_surface_id,
                            scale_120,
                            global_changed,
                        });
                    }
                }
                continue;
            }

            if Some(msg.obj_id) == self.xdg_wm_base_id {
                if msg.opcode == XDG_WM_BASE_EVT_PING {
                    let serial = read_u32(&msg.payload, 0)?;
                    let mut payload = Vec::with_capacity(4);
                    put_u32(&mut payload, serial);
                    encode_wl_message(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        XDG_WM_BASE_REQ_PONG,
                        &payload,
                    );
                }
                continue;
            }

            if let Some(&wl_surface_id) = self.xdg_surface_to_surface.get(&msg.obj_id) {
                if msg.opcode == XDG_SURFACE_EVT_CONFIGURE {
                    let serial = read_u32(&msg.payload, 0)?;
                    let mut payload = Vec::with_capacity(4);
                    put_u32(&mut payload, serial);
                    encode_wl_message(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        XDG_SURFACE_REQ_ACK_CONFIGURE,
                        &payload,
                    );

                    if let Some(queued) = self.unconfigured_surfaces.remove(&wl_surface_id) {
                        synthetic_to_upstream.extend_from_slice(&queued);
                    } else if self.popups_by_surface.contains_key(&wl_surface_id) {
                        encode_wl_message(
                            &mut synthetic_to_upstream,
                            wl_surface_id,
                            WL_SURFACE_REQ_COMMIT,
                            &[],
                        );
                    }

                    let scale = self.scale_for_surface(wl_surface_id);
                    if let Some(t) = self.toplevels_by_surface.get(&wl_surface_id) {
                        events.push(WlProxyEvent::ToplevelConfigure {
                            wl_surface_id,
                            width: wl_to_x11_coord(t.pending_width, scale),
                            height: wl_to_x11_coord(t.pending_height, scale),
                            activated: t.pending_activated,
                            fullscreen: t.pending_fullscreen,
                        });
                    } else if let Some(p) = self.popups_by_surface.get_mut(&wl_surface_id)
                        && p.has_pending_configure
                    {
                        p.has_pending_configure = false;
                        events.push(WlProxyEvent::PopupConfigure {
                            wl_surface_id,
                            x: wl_to_x11_coord(p.pending_x, scale),
                            y: wl_to_x11_coord(p.pending_y, scale),
                            width: wl_to_x11_coord(p.pending_width, scale),
                            height: wl_to_x11_coord(p.pending_height, scale),
                        });
                    }
                }
                continue;
            }

            if let Some(&wl_surface_id) = self.xdg_popup_to_surface.get(&msg.obj_id) {
                match msg.opcode {
                    XDG_POPUP_EVT_CONFIGURE => {
                        let x = read_i32(&msg.payload, 0)?;
                        let y = read_i32(&msg.payload, 4)?;
                        let width = read_i32(&msg.payload, 8)?;
                        let height = read_i32(&msg.payload, 12)?;
                        if let Some(p) = self.popups_by_surface.get_mut(&wl_surface_id) {
                            p.pending_x = x;
                            p.pending_y = y;
                            p.pending_width = width;
                            p.pending_height = height;
                            p.has_pending_configure = true;
                        }
                    }
                    XDG_POPUP_EVT_POPUP_DONE => {
                        events.push(WlProxyEvent::PopupDone { wl_surface_id });
                    }
                    XDG_POPUP_EVT_REPOSITIONED => {}
                    _ => {}
                }
                continue;
            }

            if let Some(&wl_surface_id) = self.xdg_toplevel_to_surface.get(&msg.obj_id) {
                match msg.opcode {
                    XDG_TOPLEVEL_EVT_CONFIGURE => {
                        let width = read_i32(&msg.payload, 0)?;
                        let height = read_i32(&msg.payload, 4)?;
                        let (states, _) = read_array(&msg.payload, 8)?;
                        let mut activated = false;
                        let mut fullscreen = false;
                        for chunk in states.chunks_exact(4) {
                            match u32::from_ne_bytes(chunk.try_into().unwrap()) {
                                XDG_TOPLEVEL_STATE_ACTIVATED => activated = true,
                                XDG_TOPLEVEL_STATE_FULLSCREEN => fullscreen = true,
                                _ => {}
                            }
                        }
                        if let Some(t) = self.toplevels_by_surface.get_mut(&wl_surface_id) {
                            t.pending_width = width;
                            t.pending_height = height;
                            t.pending_activated = activated;
                            t.pending_fullscreen = fullscreen;
                        }
                    }
                    XDG_TOPLEVEL_EVT_CLOSE => {
                        events.push(WlProxyEvent::ToplevelClose { wl_surface_id });
                    }
                    _ => {}
                }
                continue;
            }

            if self.pending_activation_tokens.contains_key(&msg.obj_id) {
                if msg.opcode == XDG_ACTIVATION_TOKEN_V1_EVT_DONE
                    && let Some(target_sid) = self.pending_activation_tokens.remove(&msg.obj_id)
                {
                    let token = read_string(&msg.payload, 0)?.0;
                    if let Some(act_id) = self.activation_id
                        && self.toplevels_by_surface.contains_key(&target_sid)
                    {
                        let mut payload = Vec::new();
                        put_string(&mut payload, token);
                        put_u32(&mut payload, target_sid);
                        encode_wl_message(
                            &mut synthetic_to_upstream,
                            act_id,
                            XDG_ACTIVATION_V1_REQ_ACTIVATE,
                            &payload,
                        );
                    }
                    encode_wl_message(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        XDG_ACTIVATION_TOKEN_V1_REQ_DESTROY,
                        &[],
                    );
                }
                continue;
            }

            if (XWM_ID_START..=XWM_ID_MAX).contains(&msg.obj_id) {
                continue;
            }

            encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
        }

        if self.upstream_buf.is_empty() {
            fds_for_downstream.extend(self.upstream_fds.drain(..));
        }

        Ok((
            to_downstream,
            synthetic_to_upstream,
            fds_for_downstream,
            events,
        ))
    }

    fn encode_null_attach_commit(out: &mut Vec<u8>, wl_surface_id: u32) {
        let mut payload = Vec::with_capacity(12);
        put_u32(&mut payload, 0);
        put_i32(&mut payload, 0);
        put_i32(&mut payload, 0);
        encode_wl_message(out, wl_surface_id, WL_SURFACE_REQ_ATTACH, &payload);
        encode_wl_message(out, wl_surface_id, WL_SURFACE_REQ_COMMIT, &[]);
    }

    fn encode_positioner_setup(
        &mut self,
        out: &mut Vec<u8>,
        xdg_wm_base_id: u32,
        rel_x: i32,
        rel_y: i32,
        width: i32,
        height: i32,
        scale_120: u32,
    ) -> u32 {
        let positioner_id = self.alloc_id();
        let mut payload = Vec::with_capacity(16);
        let wl_w = x11_to_wl_coord(width, scale_120).max(1);
        let wl_h = x11_to_wl_coord(height, scale_120).max(1);
        let wl_x = x11_to_wl_coord(rel_x, scale_120);
        let wl_y = x11_to_wl_coord(rel_y, scale_120);

        // xdg_wm_base.create_positioner(positioner_id)
        put_u32(&mut payload, positioner_id);
        encode_wl_message(
            out,
            xdg_wm_base_id,
            XDG_WM_BASE_REQ_CREATE_POSITIONER,
            &payload,
        );

        // xdg_positioner.set_size(wl_w, wl_h)
        payload.clear();
        put_i32(&mut payload, wl_w);
        put_i32(&mut payload, wl_h);
        encode_wl_message(out, positioner_id, XDG_POSITIONER_REQ_SET_SIZE, &payload);

        // xdg_positioner.set_anchor_rect(wl_x, wl_y, 1, 1)
        payload.clear();
        put_i32(&mut payload, wl_x);
        put_i32(&mut payload, wl_y);
        put_i32(&mut payload, 1);
        put_i32(&mut payload, 1);
        encode_wl_message(
            out,
            positioner_id,
            XDG_POSITIONER_REQ_SET_ANCHOR_RECT,
            &payload,
        );

        // xdg_positioner.set_anchor(TOP_LEFT)
        payload.clear();
        put_u32(&mut payload, XDG_POSITIONER_ANCHOR_TOP_LEFT);
        encode_wl_message(out, positioner_id, XDG_POSITIONER_REQ_SET_ANCHOR, &payload);

        // xdg_positioner.set_gravity(BOTTOM_RIGHT)
        payload.clear();
        put_u32(&mut payload, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
        encode_wl_message(out, positioner_id, XDG_POSITIONER_REQ_SET_GRAVITY, &payload);

        // xdg_positioner.set_constraint_adjustment(SLIDE_FLIP)
        payload.clear();
        put_u32(&mut payload, XDG_POSITIONER_CONSTRAINT_SLIDE_FLIP);
        encode_wl_message(
            out,
            positioner_id,
            XDG_POSITIONER_REQ_SET_CONSTRAINT_ADJUSTMENT,
            &payload,
        );

        positioner_id
    }

    fn attach_surface_scale_objects(&mut self, out: &mut Vec<u8>, wl_surface_id: u32) {
        if let Some(vp_mgr_id) = self.viewporter_id
            && !self.viewport_by_surface.contains_key(&wl_surface_id)
        {
            let vp_id = self.alloc_id();
            let mut payload = Vec::with_capacity(8);
            put_u32(&mut payload, vp_id);
            put_u32(&mut payload, wl_surface_id);
            encode_wl_message(out, vp_mgr_id, WP_VIEWPORTER_REQ_GET_VIEWPORT, &payload);
            self.viewport_by_surface.insert(wl_surface_id, vp_id);
        }
        if let Some(fs_mgr_id) = self.fractional_scale_manager_id
            && !self.fractional_scale_by_surface.contains_key(&wl_surface_id)
        {
            let fs_id = self.alloc_id();
            let mut payload = Vec::with_capacity(8);
            put_u32(&mut payload, fs_id);
            put_u32(&mut payload, wl_surface_id);
            encode_wl_message(
                out,
                fs_mgr_id,
                WP_FRACTIONAL_SCALE_MANAGER_V1_REQ_GET_FRACTIONAL_SCALE,
                &payload,
            );
            self.fractional_scale_by_surface
                .insert(wl_surface_id, fs_id);
            self.fractional_scale_to_surface
                .insert(fs_id, wl_surface_id);
        }
    }

    fn destroy_surface_scale_objects(&mut self, wl_surface_id: u32, out: &mut Vec<u8>) {
        if let Some(vp_id) = self.viewport_by_surface.remove(&wl_surface_id) {
            encode_wl_message(out, vp_id, WP_VIEWPORT_REQ_DESTROY, &[]);
        }
        self.viewport_dst_by_surface.remove(&wl_surface_id);
        if let Some(fs_id) = self.fractional_scale_by_surface.remove(&wl_surface_id) {
            self.fractional_scale_to_surface.remove(&fs_id);
            encode_wl_message(out, fs_id, WP_FRACTIONAL_SCALE_V1_REQ_DESTROY, &[]);
        }
        self.surface_scale_120.remove(&wl_surface_id);
    }

    pub fn update_surface_viewport(
        &mut self,
        wl_surface_id: u32,
        x11_w: i32,
        x11_h: i32,
    ) -> Vec<u8> {
        let Some(&vp_id) = self.viewport_by_surface.get(&wl_surface_id) else {
            return Vec::new();
        };
        let scale = self.scale_for_surface(wl_surface_id);
        let target = if scale != 120 && x11_w > 0 && x11_h > 0 {
            Some((
                x11_to_wl_coord(x11_w, scale).max(1),
                x11_to_wl_coord(x11_h, scale).max(1),
            ))
        } else {
            None
        };
        let current = self.viewport_dst_by_surface.get(&wl_surface_id).copied();
        if target == current {
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut payload = Vec::with_capacity(8);
        match target {
            Some((dst_w, dst_h)) => {
                self.viewport_dst_by_surface
                    .insert(wl_surface_id, (dst_w, dst_h));
                put_i32(&mut payload, dst_w);
                put_i32(&mut payload, dst_h);
            }
            None => {
                self.viewport_dst_by_surface.remove(&wl_surface_id);
                put_i32(&mut payload, -1);
                put_i32(&mut payload, -1);
            }
        }
        encode_wl_message(&mut out, vp_id, WP_VIEWPORT_REQ_SET_DESTINATION, &payload);
        if !self.unconfigured_surfaces.contains_key(&wl_surface_id) {
            encode_wl_message(&mut out, wl_surface_id, WL_SURFACE_REQ_COMMIT, &[]);
        }
        out
    }

    /// Creates an `xdg_surface` + `xdg_toplevel` (and optional decoration)
    /// for `wl_surface_id`, returning upstream Wayland wire bytes.
    pub fn create_toplevel(
        &mut self,
        wl_surface_id: u32,
        params: &ToplevelParams<'_>,
    ) -> Vec<u8> {
        let Some(xdg_wm_base_id) = self.xdg_wm_base_id else {
            return Vec::new();
        };
        if self.toplevels_by_surface.contains_key(&wl_surface_id)
            || self.popups_by_surface.contains_key(&wl_surface_id)
        {
            return Vec::new();
        }

        self.unconfigured_surfaces.entry(wl_surface_id).or_default();
        let xdg_surface_id = self.alloc_id();
        let xdg_toplevel_id = self.alloc_id();
        let mut out = Vec::new();

        // Clear any prior buffer on reused Xwayland wl_surfaces before get_xdg_surface.
        Self::encode_null_attach_commit(&mut out, wl_surface_id);

        // xdg_wm_base.get_xdg_surface(xdg_surface_id, wl_surface_id)
        let mut payload = Vec::with_capacity(8);
        put_u32(&mut payload, xdg_surface_id);
        put_u32(&mut payload, wl_surface_id);
        encode_wl_message(
            &mut out,
            xdg_wm_base_id,
            XDG_WM_BASE_REQ_GET_XDG_SURFACE,
            &payload,
        );

        // xdg_surface.get_toplevel(xdg_toplevel_id)
        payload.clear();
        put_u32(&mut payload, xdg_toplevel_id);
        encode_wl_message(
            &mut out,
            xdg_surface_id,
            XDG_SURFACE_REQ_GET_TOPLEVEL,
            &payload,
        );

        let decoration_mode = if params.client_side_decorations {
            ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE
        } else {
            ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE
        };
        let decoration_id = self.decoration_manager_id.map(|deco_mgr_id| {
            let deco_id = self.alloc_id();
            payload.clear();
            put_u32(&mut payload, deco_id);
            put_u32(&mut payload, xdg_toplevel_id);
            encode_wl_message(
                &mut out,
                deco_mgr_id,
                ZXDG_DECORATION_MANAGER_REQ_GET_TOPLEVEL_DECORATION,
                &payload,
            );

            payload.clear();
            put_u32(&mut payload, decoration_mode);
            encode_wl_message(
                &mut out,
                deco_id,
                ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE,
                &payload,
            );
            deco_id
        });

        payload.clear();
        put_string(&mut payload, params.title);
        encode_wl_message(&mut out, xdg_toplevel_id, XDG_TOPLEVEL_REQ_SET_TITLE, &payload);

        payload.clear();
        put_string(&mut payload, params.app_id);
        encode_wl_message(
            &mut out,
            xdg_toplevel_id,
            XDG_TOPLEVEL_REQ_SET_APP_ID,
            &payload,
        );

        if let Some(parent_surf) = params.parent_surface_id
            && let Some(parent_state) = self.toplevels_by_surface.get(&parent_surf)
        {
            payload.clear();
            put_u32(&mut payload, parent_state.xdg_toplevel_id);
            encode_wl_message(
                &mut out,
                xdg_toplevel_id,
                XDG_TOPLEVEL_REQ_SET_PARENT,
                &payload,
            );
        }

        let scale = self.scale_for_surface(wl_surface_id);
        if params.min_size.0 > 0 || params.min_size.1 > 0 {
            payload.clear();
            put_i32(&mut payload, x11_to_wl_coord(params.min_size.0.max(0), scale));
            put_i32(&mut payload, x11_to_wl_coord(params.min_size.1.max(0), scale));
            encode_wl_message(
                &mut out,
                xdg_toplevel_id,
                XDG_TOPLEVEL_REQ_SET_MIN_SIZE,
                &payload,
            );
        }

        if params.max_size.0 > 0 || params.max_size.1 > 0 {
            payload.clear();
            put_i32(&mut payload, x11_to_wl_coord(params.max_size.0.max(0), scale));
            put_i32(&mut payload, x11_to_wl_coord(params.max_size.1.max(0), scale));
            encode_wl_message(
                &mut out,
                xdg_toplevel_id,
                XDG_TOPLEVEL_REQ_SET_MAX_SIZE,
                &payload,
            );
        }

        self.attach_surface_scale_objects(&mut out, wl_surface_id);

        // Initial empty commit to trigger compositor configure sequence.
        encode_wl_message(&mut out, wl_surface_id, WL_SURFACE_REQ_COMMIT, &[]);

        self.toplevels_by_surface.insert(
            wl_surface_id,
            ToplevelState {
                xdg_surface_id,
                xdg_toplevel_id,
                decoration_id,
                pending_width: 0,
                pending_height: 0,
                pending_activated: false,
                pending_fullscreen: false,
            },
        );
        self.xdg_surface_to_surface
            .insert(xdg_surface_id, wl_surface_id);
        self.xdg_toplevel_to_surface
            .insert(xdg_toplevel_id, wl_surface_id);

        out
    }

    pub fn update_toplevel_title(&self, wl_surface_id: u32, title: &str) -> Vec<u8> {
        let Some(state) = self.toplevels_by_surface.get(&wl_surface_id) else {
            return Vec::new();
        };
        let mut payload = Vec::new();
        put_string(&mut payload, title);
        let mut out = Vec::new();
        encode_wl_message(
            &mut out,
            state.xdg_toplevel_id,
            XDG_TOPLEVEL_REQ_SET_TITLE,
            &payload,
        );
        out
    }

    pub fn update_toplevel_app_id(&self, wl_surface_id: u32, app_id: &str) -> Vec<u8> {
        let Some(state) = self.toplevels_by_surface.get(&wl_surface_id) else {
            return Vec::new();
        };
        let mut payload = Vec::new();
        put_string(&mut payload, app_id);
        let mut out = Vec::new();
        encode_wl_message(
            &mut out,
            state.xdg_toplevel_id,
            XDG_TOPLEVEL_REQ_SET_APP_ID,
            &payload,
        );
        out
    }

    pub fn update_toplevel_decoration_mode(&self, wl_surface_id: u32, client_side: bool) -> Vec<u8> {
        let Some(deco_id) = self
            .toplevels_by_surface
            .get(&wl_surface_id)
            .and_then(|state| state.decoration_id)
        else {
            return Vec::new();
        };
        let mode = if client_side {
            ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE
        } else {
            ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE
        };
        let mut payload = Vec::with_capacity(4);
        put_u32(&mut payload, mode);
        let mut out = Vec::new();
        encode_wl_message(
            &mut out,
            deco_id,
            ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE,
            &payload,
        );
        out
    }

    pub fn update_toplevel_size_hints(
        &self,
        wl_surface_id: u32,
        min_size: (i32, i32),
        max_size: (i32, i32),
    ) -> Vec<u8> {
        let Some(state) = self.toplevels_by_surface.get(&wl_surface_id) else {
            return Vec::new();
        };
        let scale = self.scale_for_surface(wl_surface_id);
        let mut out = Vec::new();
        let mut payload = Vec::with_capacity(8);
        put_i32(&mut payload, x11_to_wl_coord(min_size.0.max(0), scale));
        put_i32(&mut payload, x11_to_wl_coord(min_size.1.max(0), scale));
        encode_wl_message(
            &mut out,
            state.xdg_toplevel_id,
            XDG_TOPLEVEL_REQ_SET_MIN_SIZE,
            &payload,
        );

        payload.clear();
        put_i32(&mut payload, x11_to_wl_coord(max_size.0.max(0), scale));
        put_i32(&mut payload, x11_to_wl_coord(max_size.1.max(0), scale));
        encode_wl_message(
            &mut out,
            state.xdg_toplevel_id,
            XDG_TOPLEVEL_REQ_SET_MAX_SIZE,
            &payload,
        );

        if !self.unconfigured_surfaces.contains_key(&wl_surface_id) {
            encode_wl_message(&mut out, wl_surface_id, WL_SURFACE_REQ_COMMIT, &[]);
        }
        out
    }

    pub fn start_toplevel_move(&self, wl_surface_id: u32) -> Vec<u8> {
        let Some(state) = self.toplevels_by_surface.get(&wl_surface_id) else {
            return Vec::new();
        };
        let (Some(seat_id), Some(serial)) = (self.seat_id, self.last_pointer_button_serial) else {
            return Vec::new();
        };
        let mut payload = Vec::with_capacity(8);
        put_u32(&mut payload, seat_id);
        put_u32(&mut payload, serial);
        let mut out = Vec::new();
        encode_wl_message(&mut out, state.xdg_toplevel_id, XDG_TOPLEVEL_REQ_MOVE, &payload);
        out
    }

    pub fn start_toplevel_resize(&self, wl_surface_id: u32, edges: u32) -> Vec<u8> {
        let Some(state) = self.toplevels_by_surface.get(&wl_surface_id) else {
            return Vec::new();
        };
        let (Some(seat_id), Some(serial)) = (self.seat_id, self.last_pointer_button_serial) else {
            return Vec::new();
        };
        let mut payload = Vec::with_capacity(12);
        put_u32(&mut payload, seat_id);
        put_u32(&mut payload, serial);
        put_u32(&mut payload, edges);
        let mut out = Vec::new();
        encode_wl_message(
            &mut out,
            state.xdg_toplevel_id,
            XDG_TOPLEVEL_REQ_RESIZE,
            &payload,
        );
        out
    }

    pub fn set_toplevel_fullscreen(&self, wl_surface_id: u32, fullscreen: bool) -> Vec<u8> {
        let Some(state) = self.toplevels_by_surface.get(&wl_surface_id) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if fullscreen {
            let mut payload = Vec::with_capacity(4);
            put_u32(&mut payload, 0);
            encode_wl_message(
                &mut out,
                state.xdg_toplevel_id,
                XDG_TOPLEVEL_REQ_SET_FULLSCREEN,
                &payload,
            );
        } else {
            encode_wl_message(
                &mut out,
                state.xdg_toplevel_id,
                XDG_TOPLEVEL_REQ_UNSET_FULLSCREEN,
                &[],
            );
        }
        out
    }

    pub fn activate_surface(
        &mut self,
        target_wl_surface_id: u32,
        requester_wl_surface_id: Option<u32>,
    ) -> Vec<u8> {
        if !self.toplevels_by_surface.contains_key(&target_wl_surface_id) {
            return Vec::new();
        }
        let Some(act_id) = self.activation_id else {
            return Vec::new();
        };

        let token_id = self.alloc_id();
        let mut out = Vec::new();
        let mut payload = Vec::with_capacity(8);

        put_u32(&mut payload, token_id);
        encode_wl_message(
            &mut out,
            act_id,
            XDG_ACTIVATION_V1_REQ_GET_ACTIVATION_TOKEN,
            &payload,
        );

        if let (Some(serial), Some(seat_id)) = (self.last_input_serial, self.seat_id) {
            payload.clear();
            put_u32(&mut payload, serial);
            put_u32(&mut payload, seat_id);
            encode_wl_message(
                &mut out,
                token_id,
                XDG_ACTIVATION_TOKEN_V1_REQ_SET_SERIAL,
                &payload,
            );
        }

        if let Some(req_sid) = requester_wl_surface_id
            && self.toplevels_by_surface.contains_key(&req_sid)
        {
            payload.clear();
            put_u32(&mut payload, req_sid);
            encode_wl_message(
                &mut out,
                token_id,
                XDG_ACTIVATION_TOKEN_V1_REQ_SET_SURFACE,
                &payload,
            );
        }

        encode_wl_message(&mut out, token_id, XDG_ACTIVATION_TOKEN_V1_REQ_COMMIT, &[]);
        self.pending_activation_tokens
            .insert(token_id, target_wl_surface_id);
        out
    }

    /// Creates an `xdg_positioner` + `xdg_surface` + `xdg_popup` anchored to
    /// `parent_surface_id` (a toplevel or parent popup), immediately destroys the
    /// `xdg_positioner`, and commits `wl_surface_id`.
    pub fn create_popup(
        &mut self,
        wl_surface_id: u32,
        parent_surface_id: u32,
        rel_x: i32,
        rel_y: i32,
        width: i32,
        height: i32,
    ) -> Vec<u8> {
        let Some(xdg_wm_base_id) = self.xdg_wm_base_id else {
            return Vec::new();
        };
        if self.toplevels_by_surface.contains_key(&wl_surface_id)
            || self.popups_by_surface.contains_key(&wl_surface_id)
        {
            return Vec::new();
        }
        let Some(parent_xdg_surface_id) = self
            .toplevels_by_surface
            .get(&parent_surface_id)
            .map(|t| t.xdg_surface_id)
            .or_else(|| {
                self.popups_by_surface
                    .get(&parent_surface_id)
                    .map(|p| p.xdg_surface_id)
            })
        else {
            return Vec::new();
        };

        self.unconfigured_surfaces.entry(wl_surface_id).or_default();
        let mut out = Vec::new();
        Self::encode_null_attach_commit(&mut out, wl_surface_id);

        let scale = self.scale_for_surface(wl_surface_id);
        let positioner_id = self.encode_positioner_setup(
            &mut out,
            xdg_wm_base_id,
            rel_x,
            rel_y,
            width,
            height,
            scale,
        );
        let xdg_surface_id = self.alloc_id();
        let xdg_popup_id = self.alloc_id();
        let mut payload = Vec::with_capacity(12);

        // xdg_wm_base.get_xdg_surface(xdg_surface_id, wl_surface_id)
        put_u32(&mut payload, xdg_surface_id);
        put_u32(&mut payload, wl_surface_id);
        encode_wl_message(
            &mut out,
            xdg_wm_base_id,
            XDG_WM_BASE_REQ_GET_XDG_SURFACE,
            &payload,
        );

        // xdg_surface.get_popup(xdg_popup_id, parent_xdg_surface_id, positioner_id)
        payload.clear();
        put_u32(&mut payload, xdg_popup_id);
        put_u32(&mut payload, parent_xdg_surface_id);
        put_u32(&mut payload, positioner_id);
        encode_wl_message(&mut out, xdg_surface_id, XDG_SURFACE_REQ_GET_POPUP, &payload);

        // xdg_positioner.destroy()
        encode_wl_message(&mut out, positioner_id, XDG_POSITIONER_REQ_DESTROY, &[]);

        self.attach_surface_scale_objects(&mut out, wl_surface_id);

        // wl_surface.commit()
        encode_wl_message(&mut out, wl_surface_id, WL_SURFACE_REQ_COMMIT, &[]);

        self.popups_by_surface.insert(
            wl_surface_id,
            PopupState {
                xdg_surface_id,
                xdg_popup_id,
                parent_surface_id,
                pending_x: 0,
                pending_y: 0,
                pending_width: 0,
                pending_height: 0,
                has_pending_configure: false,
            },
        );
        self.xdg_surface_to_surface
            .insert(xdg_surface_id, wl_surface_id);
        self.xdg_popup_to_surface
            .insert(xdg_popup_id, wl_surface_id);
        self.popup_stack_by_parent
            .entry(parent_surface_id)
            .or_default()
            .push(wl_surface_id);
        self.fresh_popups.insert(wl_surface_id);

        out
    }

    /// Repositions an existing `xdg_popup` via a fresh `xdg_positioner`.
    pub fn reposition_popup(
        &mut self,
        wl_surface_id: u32,
        rel_x: i32,
        rel_y: i32,
        width: i32,
        height: i32,
    ) -> Vec<u8> {
        let Some(xdg_wm_base_id) = self.xdg_wm_base_id else {
            return Vec::new();
        };
        let Some(xdg_popup_id) = self
            .popups_by_surface
            .get(&wl_surface_id)
            .map(|p| p.xdg_popup_id)
        else {
            return Vec::new();
        };

        let scale = self.scale_for_surface(wl_surface_id);
        let mut out = Vec::new();
        let positioner_id = self.encode_positioner_setup(
            &mut out,
            xdg_wm_base_id,
            rel_x,
            rel_y,
            width,
            height,
            scale,
        );
        let token = self.next_reposition_token;
        self.next_reposition_token = self.next_reposition_token.wrapping_add(1).max(1);

        let mut payload = Vec::with_capacity(8);
        put_u32(&mut payload, positioner_id);
        put_u32(&mut payload, token);
        encode_wl_message(&mut out, xdg_popup_id, XDG_POPUP_REQ_REPOSITION, &payload);
        encode_wl_message(&mut out, positioner_id, XDG_POSITIONER_REQ_DESTROY, &[]);
        out
    }

    fn cleanup_popup_surface(&mut self, sid: u32, out: &mut Vec<u8>) {
        self.unconfigured_surfaces.remove(&sid);
        self.fresh_popups.remove(&sid);
        if self
            .pending_popup_enter
            .as_ref()
            .is_some_and(|(pending_sid, _)| *pending_sid == sid)
        {
            self.pending_popup_enter = None;
        }
        if let Some(popup) = self.popups_by_surface.remove(&sid) {
            self.xdg_surface_to_surface.remove(&popup.xdg_surface_id);
            self.xdg_popup_to_surface.remove(&popup.xdg_popup_id);
            encode_wl_message(out, popup.xdg_popup_id, XDG_POPUP_REQ_DESTROY, &[]);
            encode_wl_message(out, popup.xdg_surface_id, XDG_SURFACE_REQ_DESTROY, &[]);
        }
        self.destroy_surface_scale_objects(sid, out);
    }

    fn destroy_popup_subtree(&mut self, sid: u32, out: &mut Vec<u8>) {
        if let Some(mut children) = self.popup_stack_by_parent.remove(&sid) {
            while let Some(child_sid) = children.pop() {
                self.destroy_popup_subtree(child_sid, out);
            }
        }
        self.cleanup_popup_surface(sid, out);
    }

    /// Destroys `wl_surface_id`'s popup, any descendant popups, and any newer
    /// sibling popups stacked above it on the same parent in strict reverse LIFO order.
    pub fn destroy_popup(&mut self, wl_surface_id: u32) -> Vec<u8> {
        self.unconfigured_surfaces.remove(&wl_surface_id);
        let Some(parent_surface_id) = self
            .popups_by_surface
            .get(&wl_surface_id)
            .map(|p| p.parent_surface_id)
        else {
            return Vec::new();
        };

        let mut to_destroy = Vec::new();
        let mut stack_empty = false;
        if let Some(stack) = self.popup_stack_by_parent.get_mut(&parent_surface_id) {
            while let Some(sid) = stack.pop() {
                to_destroy.push(sid);
                if sid == wl_surface_id {
                    break;
                }
            }
            stack_empty = stack.is_empty();
        }
        if stack_empty {
            self.popup_stack_by_parent.remove(&parent_surface_id);
        }
        let mut out = Vec::new();
        for sid in to_destroy {
            self.destroy_popup_subtree(sid, &mut out);
        }
        out
    }

    /// Destroys any remaining child popups (recursively in reverse LIFO), decoration
    /// (if any), `xdg_toplevel`, and `xdg_surface` for `wl_surface_id`.
    pub fn destroy_toplevel(&mut self, wl_surface_id: u32) -> Vec<u8> {
        self.unconfigured_surfaces.remove(&wl_surface_id);
        let Some(state) = self.toplevels_by_surface.remove(&wl_surface_id) else {
            return Vec::new();
        };
        self.xdg_surface_to_surface.remove(&state.xdg_surface_id);
        self.xdg_toplevel_to_surface.remove(&state.xdg_toplevel_id);

        let mut out = Vec::new();
        if let Some(mut children) = self.popup_stack_by_parent.remove(&wl_surface_id) {
            while let Some(child_sid) = children.pop() {
                self.destroy_popup_subtree(child_sid, &mut out);
            }
        }
        if let Some(deco_id) = state.decoration_id {
            encode_wl_message(&mut out, deco_id, ZXDG_TOPLEVEL_DECORATION_REQ_DESTROY, &[]);
        }
        encode_wl_message(&mut out, state.xdg_toplevel_id, XDG_TOPLEVEL_REQ_DESTROY, &[]);
        encode_wl_message(&mut out, state.xdg_surface_id, XDG_SURFACE_REQ_DESTROY, &[]);
        self.destroy_surface_scale_objects(wl_surface_id, &mut out);
        out
    }

    pub fn current_selection_mimes(&self, kind: SelectionKind) -> Option<Vec<String>> {
        self.slot(kind).current_offer.as_ref().map(|(_, m)| m.clone())
    }

    pub fn set_selection(&mut self, kind: SelectionKind, mime_types: &[String]) -> Vec<u8> {
        let proto = kind.protocol();
        if proto.requires_keyboard_focus && !self.keyboard_focused {
            return Vec::new();
        }
        let Some(serial) = self.last_input_serial else {
            return Vec::new();
        };
        let (mgr_id, dev_id, last_serial) = {
            let slot = self.slot(kind);
            (slot.manager_id, slot.device_id, slot.last_serial)
        };
        let (Some(mgr_id), Some(dev_id)) = (mgr_id, dev_id) else {
            return Vec::new();
        };
        if last_serial == Some(serial) {
            return Vec::new();
        }

        let source_id = self.alloc_id();
        let mut out = Vec::new();
        {
            let slot = self.slot_mut(kind);
            if let Some((old_offer_id, _)) = slot.current_offer.take() {
                encode_wl_message(&mut out, old_offer_id, proto.offer_req_destroy, &[]);
            }
            if let Some(old) = slot.active_source_id.take() {
                slot.stale_sources.insert(old);
                encode_wl_message(&mut out, old, proto.source_req_destroy, &[]);
            }

            let mut payload = Vec::new();
            put_u32(&mut payload, source_id);
            encode_wl_message(&mut out, mgr_id, proto.manager_req_create_source, &payload);

            for mime in mime_types {
                payload.clear();
                put_string(&mut payload, mime);
                encode_wl_message(&mut out, source_id, proto.source_req_offer, &payload);
            }

            payload.clear();
            put_u32(&mut payload, source_id);
            put_u32(&mut payload, serial);
            encode_wl_message(&mut out, dev_id, proto.device_req_set_selection, &payload);

            slot.active_source_id = Some(source_id);
            slot.last_serial = Some(serial);
        }
        out
    }

    pub fn clear_selection(&mut self, kind: SelectionKind) -> Vec<u8> {
        let proto = kind.protocol();
        let keyboard_focused = self.keyboard_focused;
        let last_input_serial = self.last_input_serial;
        let slot = self.slot_mut(kind);
        let mut out = Vec::new();
        if let Some(old) = slot.active_source_id.take() {
            slot.stale_sources.insert(old);
            if let (Some(dev_id), Some(serial)) = (slot.device_id, last_input_serial)
                && (!proto.requires_keyboard_focus || keyboard_focused)
                && slot.last_serial != Some(serial)
            {
                let mut payload = Vec::with_capacity(8);
                put_u32(&mut payload, 0);
                put_u32(&mut payload, serial);
                encode_wl_message(&mut out, dev_id, proto.device_req_set_selection, &payload);
                slot.last_serial = Some(serial);
            }
            encode_wl_message(&mut out, old, proto.source_req_destroy, &[]);
        }
        out
    }

    pub fn receive_selection(&self, kind: SelectionKind, mime_type: &str) -> Option<Vec<u8>> {
        let (offer_id, _) = self.slot(kind).current_offer.as_ref()?;
        let mut payload = Vec::new();
        put_string(&mut payload, mime_type);
        let mut out = Vec::new();
        encode_wl_message(
            &mut out,
            *offer_id,
            kind.protocol().offer_req_receive,
            &payload,
        );
        Some(out)
    }

    pub fn accept_dnd_offer(&mut self, serial: u32, mime_type: Option<&str>) -> Vec<u8> {
        let Some(ref mut dnd) = self.dnd_offer else {
            return Vec::new();
        };
        dnd.accepted_mime = mime_type.is_some();
        let mut payload = Vec::new();
        put_u32(&mut payload, serial);
        match mime_type {
            Some(m) => put_string(&mut payload, m),
            None => put_u32(&mut payload, 0),
        }
        let mut out = Vec::new();
        encode_wl_message(&mut out, dnd.offer_id, WL_DATA_OFFER_REQ_ACCEPT, &payload);
        out
    }

    pub fn set_dnd_actions(&mut self, dnd_actions: u32, preferred_action: u32) -> Vec<u8> {
        if self.ddm_version < 3 {
            return Vec::new();
        }
        let Some(ref mut dnd) = self.dnd_offer else {
            return Vec::new();
        };
        dnd.accepted_actions = if dnd_actions != 0 && preferred_action != 0 {
            preferred_action
        } else {
            0
        };
        let mut payload = Vec::with_capacity(8);
        put_u32(&mut payload, dnd_actions);
        put_u32(&mut payload, preferred_action);
        let mut out = Vec::new();
        encode_wl_message(
            &mut out,
            dnd.offer_id,
            WL_DATA_OFFER_REQ_SET_ACTIONS,
            &payload,
        );
        out
    }

    pub fn receive_dnd_offer(&self, mime_type: &str) -> Option<Vec<u8>> {
        let dnd = self.dnd_offer.as_ref()?;
        let mut payload = Vec::new();
        put_string(&mut payload, mime_type);
        let mut out = Vec::new();
        encode_wl_message(&mut out, dnd.offer_id, WL_DATA_OFFER_REQ_RECEIVE, &payload);
        Some(out)
    }

    pub fn finish_dnd_offer(&mut self, accepted: bool) -> Vec<u8> {
        let Some(dnd) = self.dnd_offer.take() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if accepted
            && dnd.dropped
            && dnd.accepted_mime
            && dnd.accepted_actions != 0
            && self.ddm_version >= 3
        {
            encode_wl_message(&mut out, dnd.offer_id, WL_DATA_OFFER_REQ_FINISH, &[]);
        }
        encode_wl_message(&mut out, dnd.offer_id, WL_DATA_OFFER_REQ_DESTROY, &[]);
        out
    }
}

pub fn x11_to_wl_coord(v: i32, scale_120: u32) -> i32 {
    if scale_120 == 0 || scale_120 == 120 {
        return v;
    }
    ((i64::from(v) * 120 + (i64::from(scale_120) / 2) * i64::from(v.signum()))
        / i64::from(scale_120))
    .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

pub fn wl_to_x11_coord(v: i32, scale_120: u32) -> i32 {
    if scale_120 == 0 || scale_120 == 120 {
        return v;
    }
    ((i64::from(v) * i64::from(scale_120) + 60 * i64::from(v.signum())) / 120)
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

fn scale_wl_fixed(fixed: i32, scale_120: u32) -> i32 {
    if scale_120 == 0 || scale_120 == 120 {
        return fixed;
    }
    ((i64::from(fixed) * i64::from(scale_120) + 60 * i64::from(fixed.signum())) / 120)
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

fn scale_payload_fixed_pair(
    payload: &[u8],
    off_x: usize,
    off_y: usize,
    scale_120: u32,
) -> io::Result<Vec<u8>> {
    let x = read_i32(payload, off_x)?;
    let y = read_i32(payload, off_y)?;
    let mut out = payload.to_vec();
    out[off_x..off_x + 4].copy_from_slice(&scale_wl_fixed(x, scale_120).to_ne_bytes());
    out[off_y..off_y + 4].copy_from_slice(&scale_wl_fixed(y, scale_120).to_ne_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::WlMsg;

    fn parse_all(bytes: &[u8]) -> Vec<WlMsg> {
        let mut buf = bytes.to_vec();
        let msgs = parse_wl_messages(&mut buf).unwrap();
        assert!(buf.is_empty());
        msgs
    }

    fn encode_global(out: &mut Vec<u8>, registry_id: u32, name: u32, iface: &str, version: u32) {
        let mut payload = Vec::new();
        put_u32(&mut payload, name);
        put_string(&mut payload, iface);
        put_u32(&mut payload, version);
        encode_wl_message(out, registry_id, WL_REGISTRY_EVT_GLOBAL, &payload);
    }

    fn encode_bind(out: &mut Vec<u8>, registry_id: u32, name: u32, iface: &str, ver: u32, id: u32) {
        let mut payload = Vec::new();
        put_u32(&mut payload, name);
        put_string(&mut payload, iface);
        put_u32(&mut payload, ver);
        put_u32(&mut payload, id);
        encode_wl_message(out, registry_id, WL_REGISTRY_REQ_BIND, &payload);
    }

    #[test]
    fn injects_xwayland_shell_binds_xdg_wm_base_and_captures_surface_serial() {
        let mut proxy = WlProxyState::new();

        // 1. Xwayland requests wl_display.get_registry(2)
        let mut req = Vec::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);

        let (to_up, syn_down, events) = proxy.process_downstream(&req).unwrap();
        assert_eq!(to_up, req);
        assert!(syn_down.is_empty());
        assert!(events.is_empty());

        // 2. Upstream advertises wl_compositor, xdg_wm_base v6, zxdg_decoration_manager_v1 v2
        let mut up = Vec::new();
        encode_global(&mut up, 2, 1, "wl_compositor", 6);
        encode_global(&mut up, 2, 2, "xdg_wm_base", 6);
        encode_global(&mut up, 2, 3, "zxdg_decoration_manager_v1", 2);

        let (to_down, syn_up, fds_down, events) = proxy.process_upstream(&up, Vec::new()).unwrap();
        assert!(fds_down.is_empty());
        assert!(events.is_empty());

        // Downstream gets the 3 real globals + synthetic xwayland_shell_v1 injected once
        let down_msgs = parse_all(&to_down);
        assert_eq!(down_msgs.len(), 4);
        assert_eq!(down_msgs[1].obj_id, 2);
        assert_eq!(down_msgs[1].opcode, WL_REGISTRY_EVT_GLOBAL);
        assert_eq!(
            read_u32(&down_msgs[1].payload, 0).unwrap(),
            XWAYLAND_SHELL_GLOBAL_NAME
        );
        let (iface, next) = read_string(&down_msgs[1].payload, 4).unwrap();
        assert_eq!(iface, "xwayland_shell_v1");
        assert_eq!(read_u32(&down_msgs[1].payload, next).unwrap(), 1);

        // Synthetic upstream binds xdg_wm_base@v5 and zxdg_decoration_manager_v1@v1
        let syn_up_msgs = parse_all(&syn_up);
        assert_eq!(syn_up_msgs.len(), 2);
        assert_eq!(syn_up_msgs[0].opcode, WL_REGISTRY_REQ_BIND);
        assert_eq!(read_u32(&syn_up_msgs[0].payload, 0).unwrap(), 2);
        let (bind0_iface, next0) = read_string(&syn_up_msgs[0].payload, 4).unwrap();
        assert_eq!(bind0_iface, "xdg_wm_base");
        assert_eq!(read_u32(&syn_up_msgs[0].payload, next0).unwrap(), 5);
        let xdg_wm_base_id = read_u32(&syn_up_msgs[0].payload, next0 + 4).unwrap();
        assert!((XWM_ID_START..=XWM_ID_MAX).contains(&xdg_wm_base_id));

        assert_eq!(syn_up_msgs[1].opcode, WL_REGISTRY_REQ_BIND);
        let (bind1_iface, next1) = read_string(&syn_up_msgs[1].payload, 4).unwrap();
        assert_eq!(bind1_iface, "zxdg_decoration_manager_v1");
        assert_eq!(read_u32(&syn_up_msgs[1].payload, next1).unwrap(), 1);
        let deco_mgr_id = read_u32(&syn_up_msgs[1].payload, next1 + 4).unwrap();
        assert!((XWM_ID_START..=XWM_ID_MAX).contains(&deco_mgr_id));
        assert_ne!(xdg_wm_base_id, deco_mgr_id);

        // 3. Xwayland binds xwayland_shell_v1, gets xwayland_surface_v1, sets serial, and destroys both
        let mut down_req = Vec::new();
        encode_bind(
            &mut down_req,
            2,
            XWAYLAND_SHELL_GLOBAL_NAME,
            "xwayland_shell_v1",
            1,
            10,
        );
        // xwayland_shell_v1#10.get_xwayland_surface(11, 20)
        p.clear();
        put_u32(&mut p, 11);
        put_u32(&mut p, 20);
        encode_wl_message(&mut down_req, 10, XWAYLAND_SHELL_REQ_GET_XWAYLAND_SURFACE, &p);
        // xwayland_surface_v1#11.set_serial(0x5566_7788, 0x1122_3344)
        p.clear();
        put_u32(&mut p, 0x5566_7788);
        put_u32(&mut p, 0x1122_3344);
        encode_wl_message(&mut down_req, 11, XWAYLAND_SURFACE_REQ_SET_SERIAL, &p);
        // destroy xwayland_surface_v1#11 and xwayland_shell_v1#10
        encode_wl_message(&mut down_req, 11, XWAYLAND_SURFACE_REQ_DESTROY, &[]);
        encode_wl_message(&mut down_req, 10, XWAYLAND_SHELL_REQ_DESTROY, &[]);

        let (to_up, syn_down, events) = proxy.process_downstream(&down_req).unwrap();
        assert!(to_up.is_empty());
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events[0],
            WlProxyEvent::SurfaceSerial {
                wl_surface_id: 20,
                serial: 0x1122_3344_5566_7788,
            }
        ));
        let syn_down_msgs = parse_all(&syn_down);
        assert_eq!(syn_down_msgs.len(), 2);
        assert_eq!(syn_down_msgs[0].obj_id, WL_DISPLAY_ID);
        assert_eq!(syn_down_msgs[0].opcode, WL_DISPLAY_EVT_DELETE_ID);
        assert_eq!(read_u32(&syn_down_msgs[0].payload, 0).unwrap(), 11);
        assert_eq!(syn_down_msgs[1].obj_id, WL_DISPLAY_ID);
        assert_eq!(syn_down_msgs[1].opcode, WL_DISPLAY_EVT_DELETE_ID);
        assert_eq!(read_u32(&syn_down_msgs[1].payload, 0).unwrap(), 10);
    }

    #[test]
    fn toplevel_lifecycle_configure_ack_close_and_delete_id_filtering() {
        let mut proxy = WlProxyState::new();

        // Register registry + bind xdg_wm_base & decoration manager
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        encode_global(&mut up, 2, 1, "xdg_wm_base", 5);
        encode_global(&mut up, 2, 2, "zxdg_decoration_manager_v1", 1);
        let (_, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_up_msgs = parse_all(&syn_up);
        let xdg_wm_base_id = read_u32(
            &syn_up_msgs[0].payload,
            read_string(&syn_up_msgs[0].payload, 4).unwrap().1 + 4,
        )
        .unwrap();

        // Create toplevel for wl_surface#20 (with unmapped parent 999 omitted)
        let create_bytes = proxy.create_toplevel(
            20,
            &ToplevelParams {
                title: "xterm",
                app_id: "XTerm",
                parent_surface_id: Some(999),
                ..Default::default()
            },
        );
        let create_msgs = parse_all(&create_bytes);
        assert_eq!(create_msgs.len(), 9);
        assert_eq!(create_msgs[0].obj_id, 20);
        assert_eq!(create_msgs[0].opcode, WL_SURFACE_REQ_ATTACH);
        assert_eq!(read_u32(&create_msgs[0].payload, 0).unwrap(), 0);
        assert_eq!(create_msgs[1].obj_id, 20);
        assert_eq!(create_msgs[1].opcode, WL_SURFACE_REQ_COMMIT);

        assert_eq!(create_msgs[2].obj_id, xdg_wm_base_id);
        assert_eq!(create_msgs[2].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        let xdg_surface_id = read_u32(&create_msgs[2].payload, 0).unwrap();
        assert_eq!(read_u32(&create_msgs[2].payload, 4).unwrap(), 20);

        assert_eq!(create_msgs[3].obj_id, xdg_surface_id);
        assert_eq!(create_msgs[3].opcode, XDG_SURFACE_REQ_GET_TOPLEVEL);
        let xdg_toplevel_id = read_u32(&create_msgs[3].payload, 0).unwrap();

        assert_eq!(
            create_msgs[4].opcode,
            ZXDG_DECORATION_MANAGER_REQ_GET_TOPLEVEL_DECORATION
        );
        let deco_id = read_u32(&create_msgs[4].payload, 0).unwrap();
        assert_eq!(read_u32(&create_msgs[4].payload, 4).unwrap(), xdg_toplevel_id);

        assert_eq!(create_msgs[5].obj_id, deco_id);
        assert_eq!(create_msgs[5].opcode, ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE);
        assert_eq!(
            read_u32(&create_msgs[5].payload, 0).unwrap(),
            ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE
        );

        assert_eq!(create_msgs[6].obj_id, xdg_toplevel_id);
        assert_eq!(create_msgs[6].opcode, XDG_TOPLEVEL_REQ_SET_TITLE);
        assert_eq!(read_string(&create_msgs[6].payload, 0).unwrap().0, "xterm");

        assert_eq!(create_msgs[7].obj_id, xdg_toplevel_id);
        assert_eq!(create_msgs[7].opcode, XDG_TOPLEVEL_REQ_SET_APP_ID);
        assert_eq!(read_string(&create_msgs[7].payload, 0).unwrap().0, "XTerm");

        assert_eq!(create_msgs[8].obj_id, 20);
        assert_eq!(create_msgs[8].opcode, WL_SURFACE_REQ_COMMIT);

        // Child toplevel with mapped parent 20 includes set_parent
        let child_bytes = proxy.create_toplevel(
            21,
            &ToplevelParams {
                title: "Dialog",
                app_id: "XTerm",
                parent_surface_id: Some(20),
                ..Default::default()
            },
        );
        let child_msgs = parse_all(&child_bytes);
        assert_eq!(child_msgs.len(), 10);
        assert_eq!(child_msgs[8].opcode, XDG_TOPLEVEL_REQ_SET_PARENT);
        assert_eq!(read_u32(&child_msgs[8].payload, 0).unwrap(), xdg_toplevel_id);

        // Title/app_id updates
        let upd_title = parse_all(&proxy.update_toplevel_title(20, "bash"));
        assert_eq!(upd_title.len(), 1);
        assert_eq!(upd_title[0].obj_id, xdg_toplevel_id);
        assert_eq!(upd_title[0].opcode, XDG_TOPLEVEL_REQ_SET_TITLE);
        assert_eq!(read_string(&upd_title[0].payload, 0).unwrap().0, "bash");

        let upd_app = parse_all(&proxy.update_toplevel_app_id(20, "org.xterm"));
        assert_eq!(upd_app.len(), 1);
        assert_eq!(upd_app[0].obj_id, xdg_toplevel_id);
        assert_eq!(upd_app[0].opcode, XDG_TOPLEVEL_REQ_SET_APP_ID);

        // Upstream ping + decoration configure + toplevel configure + configure_bounds + surface configure + close + delete_ids
        let mut up_ev = Vec::new();
        p.clear();
        put_u32(&mut p, 42);
        encode_wl_message(&mut up_ev, xdg_wm_base_id, XDG_WM_BASE_EVT_PING, &p);

        p.clear();
        put_u32(&mut p, ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE);
        encode_wl_message(&mut up_ev, deco_id, 0, &p);

        p.clear();
        put_i32(&mut p, 800);
        put_i32(&mut p, 600);
        put_u32(&mut p, 4);
        put_u32(&mut p, 4); // activated
        encode_wl_message(&mut up_ev, xdg_toplevel_id, XDG_TOPLEVEL_EVT_CONFIGURE, &p);

        // xdg_toplevel.configure_bounds (opcode 2) on xdg_toplevel_id
        p.clear();
        put_i32(&mut p, 1920);
        put_i32(&mut p, 1080);
        encode_wl_message(&mut up_ev, xdg_toplevel_id, 2, &p);

        p.clear();
        put_u32(&mut p, 77);
        encode_wl_message(&mut up_ev, xdg_surface_id, XDG_SURFACE_EVT_CONFIGURE, &p);

        encode_wl_message(&mut up_ev, xdg_toplevel_id, XDG_TOPLEVEL_EVT_CLOSE, &[]);

        // delete_id for XWM ID (must be filtered) vs server-allocated 0xFF00_0001 and client 20 (forwarded)
        for id in [xdg_surface_id, 0xFF00_0001, 20] {
            p.clear();
            put_u32(&mut p, id);
            encode_wl_message(&mut up_ev, WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID, &p);
        }

        let (to_down, syn_up, fds_down, events) = proxy.process_upstream(&up_ev, Vec::new()).unwrap();
        assert!(fds_down.is_empty());
        assert_eq!(events.len(), 2);
        assert!(matches!(
            events[0],
            WlProxyEvent::ToplevelConfigure {
                wl_surface_id: 20,
                width: 800,
                height: 600,
                activated: true,
                fullscreen: false,
            }
        ));
        assert!(matches!(
            events[1],
            WlProxyEvent::ToplevelClose { wl_surface_id: 20 }
        ));

        let syn_up_msgs = parse_all(&syn_up);
        assert_eq!(syn_up_msgs.len(), 2);
        assert_eq!(syn_up_msgs[0].obj_id, xdg_wm_base_id);
        assert_eq!(syn_up_msgs[0].opcode, XDG_WM_BASE_REQ_PONG);
        assert_eq!(read_u32(&syn_up_msgs[0].payload, 0).unwrap(), 42);
        assert_eq!(syn_up_msgs[1].obj_id, xdg_surface_id);
        assert_eq!(syn_up_msgs[1].opcode, XDG_SURFACE_REQ_ACK_CONFIGURE);
        assert_eq!(read_u32(&syn_up_msgs[1].payload, 0).unwrap(), 77);

        let down_msgs = parse_all(&to_down);
        assert_eq!(down_msgs.len(), 2);
        assert_eq!(down_msgs[0].obj_id, WL_DISPLAY_ID);
        assert_eq!(down_msgs[0].opcode, WL_DISPLAY_EVT_DELETE_ID);
        assert_eq!(read_u32(&down_msgs[0].payload, 0).unwrap(), 0xFF00_0001);
        assert_eq!(read_u32(&down_msgs[1].payload, 0).unwrap(), 20);

        // wl_surface#20.destroy prepends destroy_toplevel before wl_surface.destroy
        let mut destroy_surf = Vec::new();
        encode_wl_message(&mut destroy_surf, 20, WL_SURFACE_REQ_DESTROY, &[]);
        let (to_up, _, _) = proxy.process_downstream(&destroy_surf).unwrap();
        let destroy_msgs = parse_all(&to_up);
        assert_eq!(destroy_msgs.len(), 4);
        assert_eq!(destroy_msgs[0].obj_id, deco_id);
        assert_eq!(destroy_msgs[0].opcode, ZXDG_TOPLEVEL_DECORATION_REQ_DESTROY);
        assert_eq!(destroy_msgs[1].obj_id, xdg_toplevel_id);
        assert_eq!(destroy_msgs[1].opcode, XDG_TOPLEVEL_REQ_DESTROY);
        assert_eq!(destroy_msgs[2].obj_id, xdg_surface_id);
        assert_eq!(destroy_msgs[2].opcode, XDG_SURFACE_REQ_DESTROY);
        assert_eq!(destroy_msgs[3].obj_id, 20);
        assert_eq!(destroy_msgs[3].opcode, WL_SURFACE_REQ_DESTROY);
    }

    #[test]
    fn buffers_xwayland_surface_attach_and_commit_until_initial_ack_configure() {
        let mut proxy = WlProxyState::new();

        // Setup registry + xdg_wm_base + xwayland_shell_v1
        let mut init_down = Vec::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        encode_wl_message(&mut init_down, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&init_down).unwrap();

        let mut init_up = Vec::new();
        encode_global(&mut init_up, 2, 1, "xdg_wm_base", 5);
        proxy.process_upstream(&init_up, Vec::new()).unwrap();

        let mut bind_shell = Vec::new();
        encode_bind(
            &mut bind_shell,
            2,
            XWAYLAND_SHELL_GLOBAL_NAME,
            "xwayland_shell_v1",
            1,
            10,
        );
        p.clear();
        put_u32(&mut p, 11);
        put_u32(&mut p, 20);
        encode_wl_message(
            &mut bind_shell,
            10,
            XWAYLAND_SHELL_REQ_GET_XWAYLAND_SURFACE,
            &p,
        );
        proxy.process_downstream(&bind_shell).unwrap();

        // Send all wl_surface#20 requests before initial xdg_surface.configure,
        // plus an unrelated cursor wl_surface#30 attach+commit.
        let mut surf_reqs = Vec::new();
        let mut payload4 = Vec::new();
        put_u32(&mut payload4, 55);

        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_ATTACH, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_DAMAGE, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_FRAME, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_SET_OPAQUE_REGION, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_SET_INPUT_REGION, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_COMMIT, &[]);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_SET_BUFFER_TRANSFORM, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_SET_BUFFER_SCALE, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_DAMAGE_BUFFER, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_OFFSET, &payload4);
        encode_wl_message(&mut surf_reqs, 20, WL_SURFACE_REQ_GET_RELEASE, &payload4);

        // Unrelated cursor surface#30 passes straight through
        encode_wl_message(&mut surf_reqs, 30, WL_SURFACE_REQ_ATTACH, &payload4);
        encode_wl_message(&mut surf_reqs, 30, WL_SURFACE_REQ_COMMIT, &[]);

        let (to_up, _, _) = proxy.process_downstream(&surf_reqs).unwrap();
        let immediate_msgs = parse_all(&to_up);
        let immediate_ops: Vec<(u32, u16)> =
            immediate_msgs.iter().map(|m| (m.obj_id, m.opcode)).collect();
        assert_eq!(
            immediate_ops,
            vec![
                (20, WL_SURFACE_REQ_SET_OPAQUE_REGION),
                (20, WL_SURFACE_REQ_SET_INPUT_REGION),
                (20, WL_SURFACE_REQ_SET_BUFFER_TRANSFORM),
                (20, WL_SURFACE_REQ_SET_BUFFER_SCALE),
                (30, WL_SURFACE_REQ_ATTACH),
                (30, WL_SURFACE_REQ_COMMIT),
            ]
        );

        // Create toplevel for wl_surface#20 and simulate compositor xdg_surface.configure
        let create_bytes = proxy.create_toplevel(
            20,
            &ToplevelParams {
                title: "App",
                app_id: "app",
                ..Default::default()
            },
        );
        let create_msgs = parse_all(&create_bytes);
        let xdg_surface_id = read_u32(&create_msgs[2].payload, 0).unwrap();

        let mut cfg = Vec::new();
        p.clear();
        put_u32(&mut p, 99);
        encode_wl_message(&mut cfg, xdg_surface_id, XDG_SURFACE_EVT_CONFIGURE, &p);

        let (to_down, syn_up, _, events) = proxy.process_upstream(&cfg, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events[0],
            WlProxyEvent::ToplevelConfigure {
                wl_surface_id: 20,
                width: 0,
                height: 0,
                activated: false,
                fullscreen: false,
            }
        ));

        let flushed = parse_all(&syn_up);
        let flushed_ops: Vec<(u32, u16)> = flushed.iter().map(|m| (m.obj_id, m.opcode)).collect();
        assert_eq!(
            flushed_ops,
            vec![
                (xdg_surface_id, XDG_SURFACE_REQ_ACK_CONFIGURE),
                (20, WL_SURFACE_REQ_ATTACH),
                (20, WL_SURFACE_REQ_DAMAGE),
                (20, WL_SURFACE_REQ_FRAME),
                (20, WL_SURFACE_REQ_COMMIT),
                (20, WL_SURFACE_REQ_DAMAGE_BUFFER),
                (20, WL_SURFACE_REQ_OFFSET),
                (20, WL_SURFACE_REQ_GET_RELEASE),
            ]
        );
        assert_eq!(read_u32(&flushed[0].payload, 0).unwrap(), 99);

        // Subsequent attach + commit on wl_surface#20 are forwarded immediately
        let mut post_reqs = Vec::new();
        encode_wl_message(&mut post_reqs, 20, WL_SURFACE_REQ_ATTACH, &payload4);
        encode_wl_message(&mut post_reqs, 20, WL_SURFACE_REQ_COMMIT, &[]);
        let (to_up2, _, _) = proxy.process_downstream(&post_reqs).unwrap();
        let post_msgs = parse_all(&to_up2);
        assert_eq!(post_msgs.len(), 2);
        assert_eq!(post_msgs[0].opcode, WL_SURFACE_REQ_ATTACH);
        assert_eq!(post_msgs[1].opcode, WL_SURFACE_REQ_COMMIT);
    }

    fn setup_proxy_with_toplevel(parent_surface_id: u32) -> (WlProxyState, u32, u32, u32) {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        encode_global(&mut up, 2, 1, "xdg_wm_base", 5);
        let (_, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_up_msgs = parse_all(&syn_up);
        let xdg_wm_base_id = read_u32(
            &syn_up_msgs[0].payload,
            read_string(&syn_up_msgs[0].payload, 4).unwrap().1 + 4,
        )
        .unwrap();

        let mut shell_req = Vec::new();
        encode_bind(
            &mut shell_req,
            2,
            XWAYLAND_SHELL_GLOBAL_NAME,
            "xwayland_shell_v1",
            1,
            10,
        );
        proxy.process_downstream(&shell_req).unwrap();

        let create_bytes = proxy.create_toplevel(
            parent_surface_id,
            &ToplevelParams {
                title: "Parent",
                app_id: "app",
                ..Default::default()
            },
        );
        let create_msgs = parse_all(&create_bytes);
        let parent_xdg_surface_id = read_u32(&create_msgs[2].payload, 0).unwrap();
        let parent_xdg_toplevel_id = read_u32(&create_msgs[3].payload, 0).unwrap();
        (
            proxy,
            xdg_wm_base_id,
            parent_xdg_surface_id,
            parent_xdg_toplevel_id,
        )
    }

    #[test]
    fn popup_lifecycle_creates_positioner_flushes_on_configure_and_handles_popup_done() {
        let (mut proxy, xdg_wm_base_id, parent_xdg_surface_id, _) = setup_proxy_with_toplevel(20);

        // Register popup wl_surface#21 via xwayland_shell_v1 so it starts unconfigured
        let mut bind_surf = Vec::new();
        let mut p = Vec::new();
        put_u32(&mut p, 12);
        put_u32(&mut p, 21);
        encode_wl_message(
            &mut bind_surf,
            10,
            XWAYLAND_SHELL_REQ_GET_XWAYLAND_SURFACE,
            &p,
        );
        let mut payload4 = Vec::new();
        put_u32(&mut payload4, 77);
        encode_wl_message(&mut bind_surf, 21, WL_SURFACE_REQ_ATTACH, &payload4);
        encode_wl_message(&mut bind_surf, 21, WL_SURFACE_REQ_COMMIT, &[]);
        let (to_up, _, _) = proxy.process_downstream(&bind_surf).unwrap();
        assert!(to_up.is_empty());

        // Guards: non-toplevel parent or duplicate role returns empty
        assert!(proxy.create_popup(21, 999, 0, 0, 100, 100).is_empty());
        assert!(proxy.create_popup(20, 20, 0, 0, 100, 100).is_empty());

        let popup_bytes = proxy.create_popup(21, 20, 100, 50, 200, 300);
        assert!(
            proxy
                .create_toplevel(
                    21,
                    &ToplevelParams {
                        title: "Nope",
                        app_id: "app",
                        ..Default::default()
                    },
                )
                .is_empty()
        );
        assert!(proxy.create_popup(21, 20, 0, 0, 10, 10).is_empty());

        let msgs = parse_all(&popup_bytes);
        assert_eq!(msgs.len(), 12);

        assert_eq!(msgs[0].obj_id, 21);
        assert_eq!(msgs[0].opcode, WL_SURFACE_REQ_ATTACH);
        assert_eq!(read_u32(&msgs[0].payload, 0).unwrap(), 0);
        assert_eq!(msgs[1].obj_id, 21);
        assert_eq!(msgs[1].opcode, WL_SURFACE_REQ_COMMIT);

        assert_eq!(msgs[2].obj_id, xdg_wm_base_id);
        assert_eq!(msgs[2].opcode, XDG_WM_BASE_REQ_CREATE_POSITIONER);
        let positioner_id = read_u32(&msgs[2].payload, 0).unwrap();

        assert_eq!(msgs[3].obj_id, positioner_id);
        assert_eq!(msgs[3].opcode, XDG_POSITIONER_REQ_SET_SIZE);
        assert_eq!(read_i32(&msgs[3].payload, 0).unwrap(), 200);
        assert_eq!(read_i32(&msgs[3].payload, 4).unwrap(), 300);

        assert_eq!(msgs[4].obj_id, positioner_id);
        assert_eq!(msgs[4].opcode, XDG_POSITIONER_REQ_SET_ANCHOR_RECT);
        assert_eq!(read_i32(&msgs[4].payload, 0).unwrap(), 100);
        assert_eq!(read_i32(&msgs[4].payload, 4).unwrap(), 50);
        assert_eq!(read_i32(&msgs[4].payload, 8).unwrap(), 1);
        assert_eq!(read_i32(&msgs[4].payload, 12).unwrap(), 1);

        assert_eq!(msgs[5].obj_id, positioner_id);
        assert_eq!(msgs[5].opcode, XDG_POSITIONER_REQ_SET_ANCHOR);
        assert_eq!(
            read_u32(&msgs[5].payload, 0).unwrap(),
            XDG_POSITIONER_ANCHOR_TOP_LEFT
        );

        assert_eq!(msgs[6].obj_id, positioner_id);
        assert_eq!(msgs[6].opcode, XDG_POSITIONER_REQ_SET_GRAVITY);
        assert_eq!(
            read_u32(&msgs[6].payload, 0).unwrap(),
            XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT
        );

        assert_eq!(msgs[7].obj_id, positioner_id);
        assert_eq!(msgs[7].opcode, XDG_POSITIONER_REQ_SET_CONSTRAINT_ADJUSTMENT);
        assert_eq!(
            read_u32(&msgs[7].payload, 0).unwrap(),
            XDG_POSITIONER_CONSTRAINT_SLIDE_FLIP
        );

        assert_eq!(msgs[8].obj_id, xdg_wm_base_id);
        assert_eq!(msgs[8].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        let xdg_surface_id = read_u32(&msgs[8].payload, 0).unwrap();
        assert_eq!(read_u32(&msgs[8].payload, 4).unwrap(), 21);

        assert_eq!(msgs[9].obj_id, xdg_surface_id);
        assert_eq!(msgs[9].opcode, XDG_SURFACE_REQ_GET_POPUP);
        let xdg_popup_id = read_u32(&msgs[9].payload, 0).unwrap();
        assert_eq!(read_u32(&msgs[9].payload, 4).unwrap(), parent_xdg_surface_id);
        assert_eq!(read_u32(&msgs[9].payload, 8).unwrap(), positioner_id);

        assert_eq!(msgs[10].obj_id, positioner_id);
        assert_eq!(msgs[10].opcode, XDG_POSITIONER_REQ_DESTROY);

        assert_eq!(msgs[11].obj_id, 21);
        assert_eq!(msgs[11].opcode, WL_SURFACE_REQ_COMMIT);

        // Upstream xdg_popup.configure + xdg_surface.configure flushes queued attach+commit
        // and emits PopupConfigure (never ToplevelConfigure), and xdg_popup.popup_done emits PopupDone.
        let mut up = Vec::new();
        p.clear();
        put_i32(&mut p, 100);
        put_i32(&mut p, 50);
        put_i32(&mut p, 200);
        put_i32(&mut p, 300);
        encode_wl_message(&mut up, xdg_popup_id, XDG_POPUP_EVT_CONFIGURE, &p);
        p.clear();
        put_u32(&mut p, 123);
        encode_wl_message(&mut up, xdg_surface_id, XDG_SURFACE_EVT_CONFIGURE, &p);
        encode_wl_message(&mut up, xdg_popup_id, XDG_POPUP_EVT_POPUP_DONE, &[]);

        let (to_down, syn_up, _, events) = proxy.process_upstream(&up, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert_eq!(events.len(), 2);
        assert!(matches!(
            events[0],
            WlProxyEvent::PopupConfigure {
                wl_surface_id: 21,
                x: 100,
                y: 50,
                width: 200,
                height: 300,
            }
        ));
        assert!(matches!(
            events[1],
            WlProxyEvent::PopupDone { wl_surface_id: 21 }
        ));

        let flushed = parse_all(&syn_up);
        let flushed_ops: Vec<(u32, u16)> = flushed.iter().map(|m| (m.obj_id, m.opcode)).collect();
        assert_eq!(
            flushed_ops,
            vec![
                (xdg_surface_id, XDG_SURFACE_REQ_ACK_CONFIGURE),
                (21, WL_SURFACE_REQ_ATTACH),
                (21, WL_SURFACE_REQ_COMMIT),
            ]
        );
        assert_eq!(read_u32(&flushed[0].payload, 0).unwrap(), 123);

        // Downstream wl_surface#21.destroy prepends xdg_popup.destroy + xdg_surface.destroy
        let mut destroy_req = Vec::new();
        encode_wl_message(&mut destroy_req, 21, WL_SURFACE_REQ_DESTROY, &[]);
        let (to_up2, _, _) = proxy.process_downstream(&destroy_req).unwrap();
        let destroy_ops: Vec<(u32, u16)> = parse_all(&to_up2)
            .iter()
            .map(|m| (m.obj_id, m.opcode))
            .collect();
        assert_eq!(
            destroy_ops,
            vec![
                (xdg_popup_id, XDG_POPUP_REQ_DESTROY),
                (xdg_surface_id, XDG_SURFACE_REQ_DESTROY),
                (21, WL_SURFACE_REQ_DESTROY),
            ]
        );
    }

    #[test]
    fn destroy_popup_enforces_lifo_order_on_shared_parent() {
        let (mut proxy, _, parent_xdg_surface_id, parent_xdg_toplevel_id) =
            setup_proxy_with_toplevel(20);

        let msgs21 = parse_all(&proxy.create_popup(21, 20, 10, 10, 100, 100));
        let surf21 = read_u32(&msgs21[8].payload, 0).unwrap();
        let popup21 = read_u32(&msgs21[9].payload, 0).unwrap();

        let msgs22 = parse_all(&proxy.create_popup(22, 20, 20, 20, 100, 100));
        let surf22 = read_u32(&msgs22[8].payload, 0).unwrap();
        let popup22 = read_u32(&msgs22[9].payload, 0).unwrap();

        let msgs23 = parse_all(&proxy.create_popup(23, 20, 30, 30, 100, 100));
        let surf23 = read_u32(&msgs23[8].payload, 0).unwrap();
        let popup23 = read_u32(&msgs23[9].payload, 0).unwrap();

        // Destroying bottom-most popup 21 must destroy 23, then 22, then 21 in LIFO order
        let destroy_bytes = proxy.destroy_popup(21);
        let ops: Vec<(u32, u16)> = parse_all(&destroy_bytes)
            .iter()
            .map(|m| (m.obj_id, m.opcode))
            .collect();
        assert_eq!(
            ops,
            vec![
                (popup23, XDG_POPUP_REQ_DESTROY),
                (surf23, XDG_SURFACE_REQ_DESTROY),
                (popup22, XDG_POPUP_REQ_DESTROY),
                (surf22, XDG_SURFACE_REQ_DESTROY),
                (popup21, XDG_POPUP_REQ_DESTROY),
                (surf21, XDG_SURFACE_REQ_DESTROY),
            ]
        );
        assert!(proxy.destroy_popup(22).is_empty());
        assert!(proxy.destroy_popup(23).is_empty());

        // destroy_toplevel cleans up remaining stacked child popups in reverse LIFO order first
        let msgs24 = parse_all(&proxy.create_popup(24, 20, 0, 0, 0, 0));
        let surf24 = read_u32(&msgs24[8].payload, 0).unwrap();
        let popup24 = read_u32(&msgs24[9].payload, 0).unwrap();
        assert_eq!(read_i32(&msgs24[3].payload, 0).unwrap(), 1);
        assert_eq!(read_i32(&msgs24[3].payload, 4).unwrap(), 1);

        let msgs25 = parse_all(&proxy.create_popup(25, 20, 5, 5, 50, 50));
        let surf25 = read_u32(&msgs25[8].payload, 0).unwrap();
        let popup25 = read_u32(&msgs25[9].payload, 0).unwrap();

        let toplevel_destroy_ops: Vec<(u32, u16)> = parse_all(&proxy.destroy_toplevel(20))
            .iter()
            .map(|m| (m.obj_id, m.opcode))
            .collect();
        assert_eq!(
            toplevel_destroy_ops,
            vec![
                (popup25, XDG_POPUP_REQ_DESTROY),
                (surf25, XDG_SURFACE_REQ_DESTROY),
                (popup24, XDG_POPUP_REQ_DESTROY),
                (surf24, XDG_SURFACE_REQ_DESTROY),
                (parent_xdg_toplevel_id, XDG_TOPLEVEL_REQ_DESTROY),
                (parent_xdg_surface_id, XDG_SURFACE_REQ_DESTROY),
            ]
        );
    }

    fn dummy_fd() -> OwnedFd {
        use std::os::fd::{FromRawFd, RawFd};
        let mut fds = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe {
            libc::close(fds[1]);
            OwnedFd::from_raw_fd(fds[0])
        }
    }

    fn fd_inode(fd: &OwnedFd) -> (u64, u64) {
        use std::os::fd::AsRawFd;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) }, 0);
        (st.st_dev, st.st_ino)
    }

    #[test]
    fn data_device_binds_filters_offer_ids_and_emits_selection_offer_and_cleared() {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        // Advertise wl_seat v9 and wl_data_device_manager v4.
        let mut up = Vec::new();
        encode_global(&mut up, 2, 10, "wl_seat", 9);
        encode_global(&mut up, 2, 11, "wl_data_device_manager", 4);
        let (_, syn_up, fds_down, events) = proxy.process_upstream(&up, Vec::new()).unwrap();
        assert!(fds_down.is_empty());
        assert!(events.is_empty());

        let syn_msgs = parse_all(&syn_up);
        assert_eq!(syn_msgs.len(), 3);
        let (iface0, next0) = read_string(&syn_msgs[0].payload, 4).unwrap();
        assert_eq!(iface0, "wl_seat");
        assert_eq!(read_u32(&syn_msgs[0].payload, next0).unwrap(), 7);
        let seat_id = read_u32(&syn_msgs[0].payload, next0 + 4).unwrap();

        let (iface1, next1) = read_string(&syn_msgs[1].payload, 4).unwrap();
        assert_eq!(iface1, "wl_data_device_manager");
        assert_eq!(read_u32(&syn_msgs[1].payload, next1).unwrap(), 3);
        let ddm_id = read_u32(&syn_msgs[1].payload, next1 + 4).unwrap();

        assert_eq!(syn_msgs[2].obj_id, ddm_id);
        assert_eq!(syn_msgs[2].opcode, WL_DATA_DEVICE_MANAGER_REQ_GET_DATA_DEVICE);
        let dd_id = read_u32(&syn_msgs[2].payload, 0).unwrap();
        assert_eq!(read_u32(&syn_msgs[2].payload, 4).unwrap(), seat_id);
        assert!((XWM_ID_START..=XWM_ID_MAX).contains(&dd_id));

        // Upstream creates server-allocated offer 0xFF00_0001 with duplicate MIMEs + source_actions,
        // plus a DnD enter offer 0xFF00_0002 (tracked separately from clipboard selection).
        let mut up_offer = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0001);
        encode_wl_message(&mut up_offer, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);

        for mime in ["text/plain;charset=utf-8", "text/plain;charset=utf-8", "text/html"] {
            p.clear();
            put_string(&mut p, mime);
            encode_wl_message(&mut up_offer, 0xFF00_0001, WL_DATA_OFFER_EVT_OFFER, &p);
        }
        p.clear();
        put_u32(&mut p, 3);
        encode_wl_message(&mut up_offer, 0xFF00_0001, 1 /* source_actions */, &p);

        // DnD enter with offer 0xFF00_0002
        p.clear();
        put_u32(&mut p, 0xFF00_0002);
        encode_wl_message(&mut up_offer, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_u32(&mut p, 1); // serial
        put_u32(&mut p, 20); // surface
        put_u32(&mut p, 0); // x
        put_u32(&mut p, 0); // y
        put_u32(&mut p, 0xFF00_0002);
        encode_wl_message(&mut up_offer, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);

        // Selection points to 0xFF00_0001
        p.clear();
        put_u32(&mut p, 0xFF00_0001);
        encode_wl_message(&mut up_offer, dd_id, WL_DATA_DEVICE_EVT_SELECTION, &p);

        let (to_down, syn_up2, fds_down2, events2) =
            proxy.process_upstream(&up_offer, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert!(fds_down2.is_empty());
        assert!(syn_up2.is_empty());
        assert_eq!(events2.len(), 2);
        assert!(matches!(
            &events2[0],
            WlProxyEvent::DndEnter {
                wl_surface_id: 20,
                serial: 1,
                x: 0,
                y: 0,
                mime_types,
                source_actions: 0,
            } if mime_types.is_empty()
        ));
        match &events2[1] {
            WlProxyEvent::SelectionOffer {
                kind: SelectionKind::Clipboard,
                mime_types,
            } => {
                assert_eq!(
                    mime_types,
                    &vec![
                        "text/plain;charset=utf-8".to_string(),
                        "text/html".to_string()
                    ]
                );
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert_eq!(
            proxy.current_selection_mimes(SelectionKind::Clipboard),
            Some(vec![
                "text/plain;charset=utf-8".to_string(),
                "text/html".to_string()
            ])
        );

        // receive_selection encodes wl_data_offer.receive on 0xFF00_0001
        let recv_bytes = proxy
            .receive_selection(SelectionKind::Clipboard, "text/html")
            .unwrap();
        let recv_msgs = parse_all(&recv_bytes);
        assert_eq!(recv_msgs.len(), 1);
        assert_eq!(recv_msgs[0].obj_id, 0xFF00_0001);
        assert_eq!(recv_msgs[0].opcode, WL_DATA_OFFER_REQ_RECEIVE);
        assert_eq!(read_string(&recv_msgs[0].payload, 0).unwrap().0, "text/html");

        // Replacing with new offer 0xFF00_0003 destroys old 0xFF00_0001, then clearing destroys 0xFF00_0003.
        let mut up_replace = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0003);
        encode_wl_message(&mut up_replace, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_string(&mut p, "image/png");
        encode_wl_message(&mut up_replace, 0xFF00_0003, WL_DATA_OFFER_EVT_OFFER, &p);
        p.clear();
        put_u32(&mut p, 0xFF00_0003);
        encode_wl_message(&mut up_replace, dd_id, WL_DATA_DEVICE_EVT_SELECTION, &p);

        // delete_id for 0xFF00_0001 and 0xFF00_0002 must be suppressed; unrelated ID 99 is forwarded.
        for id in [0xFF00_0001, 0xFF00_0002, 99] {
            p.clear();
            put_u32(&mut p, id);
            encode_wl_message(&mut up_replace, WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID, &p);
        }

        let (to_down3, syn_up3, _, events3) =
            proxy.process_upstream(&up_replace, Vec::new()).unwrap();
        let down3_msgs = parse_all(&to_down3);
        assert_eq!(down3_msgs.len(), 1);
        assert_eq!(down3_msgs[0].obj_id, WL_DISPLAY_ID);
        assert_eq!(down3_msgs[0].opcode, WL_DISPLAY_EVT_DELETE_ID);
        assert_eq!(read_u32(&down3_msgs[0].payload, 0).unwrap(), 99);

        let syn3_msgs = parse_all(&syn_up3);
        assert_eq!(syn3_msgs.len(), 1);
        assert_eq!(syn3_msgs[0].obj_id, 0xFF00_0001);
        assert_eq!(syn3_msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);

        assert_eq!(events3.len(), 1);
        assert!(matches!(
            &events3[0],
            WlProxyEvent::SelectionOffer {
                kind: SelectionKind::Clipboard,
                mime_types
            } if mime_types == &vec!["image/png".to_string()]
        ));

        // Clear selection (offer_id = 0)
        let mut up_clear = Vec::new();
        p.clear();
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_clear, dd_id, WL_DATA_DEVICE_EVT_SELECTION, &p);
        let (to_down4, syn_up4, _, events4) =
            proxy.process_upstream(&up_clear, Vec::new()).unwrap();
        assert!(to_down4.is_empty());
        let syn4_msgs = parse_all(&syn_up4);
        assert_eq!(syn4_msgs.len(), 1);
        assert_eq!(syn4_msgs[0].obj_id, 0xFF00_0003);
        assert_eq!(syn4_msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);
        assert_eq!(events4.len(), 1);
        assert!(matches!(
            events4[0],
            WlProxyEvent::SelectionCleared {
                kind: SelectionKind::Clipboard
            }
        ));
        assert!(proxy.current_selection_mimes(SelectionKind::Clipboard).is_none());
        assert!(proxy.receive_selection(SelectionKind::Clipboard, "image/png").is_none());
    }

    #[test]
    fn dnd_offer_lifecycle_enter_motion_drop_receive_and_finish() {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        encode_global(&mut up, 2, 10, "wl_seat", 7);
        encode_global(&mut up, 2, 11, "wl_data_device_manager", 3);
        let (_, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_msgs = parse_all(&syn_up);
        let dd_id = read_u32(&syn_msgs[2].payload, 0).unwrap();

        // Set 1.5x fractional scale on surface 20 to verify HiDPI fixed-point coordinate scaling.
        proxy.surface_scale_120.insert(20, 180);

        let mut up_dnd = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0010);
        encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_string(&mut p, "text/uri-list");
        encode_wl_message(&mut up_dnd, 0xFF00_0010, WL_DATA_OFFER_EVT_OFFER, &p);
        p.clear();
        put_u32(&mut p, WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY);
        encode_wl_message(&mut up_dnd, 0xFF00_0010, WL_DATA_OFFER_EVT_SOURCE_ACTIONS, &p);

        p.clear();
        put_u32(&mut p, 77); // serial
        put_u32(&mut p, 20); // wl_surface_id
        put_i32(&mut p, 10 << 8); // x_fixed = 10.0 -> 15
        put_i32(&mut p, 20 << 8); // y_fixed = 20.0 -> 30
        put_u32(&mut p, 0xFF00_0010);
        encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);

        p.clear();
        put_u32(&mut p, 500); // time
        put_i32(&mut p, 40 << 8); // x_fixed = 40.0 -> 60
        put_i32(&mut p, 50 << 8); // y_fixed = 50.0 -> 75
        encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_MOTION, &p);

        encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_DROP, &[]);

        let (to_down, syn_up2, fds_down, events) =
            proxy.process_upstream(&up_dnd, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert!(syn_up2.is_empty());
        assert!(fds_down.is_empty());
        assert_eq!(events.len(), 3);
        assert!(matches!(
            &events[0],
            WlProxyEvent::DndEnter {
                wl_surface_id: 20,
                serial: 77,
                x: 15,
                y: 30,
                mime_types,
                source_actions,
            } if mime_types == &vec!["text/uri-list".to_string()]
                && *source_actions == WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY
        ));
        assert!(matches!(
            events[1],
            WlProxyEvent::DndMotion {
                time: 500,
                x: 60,
                y: 75,
            }
        ));
        assert!(matches!(events[2], WlProxyEvent::DndDrop));

        // accept_dnd_offer(serial, None) encodes 0u32 for null string.
        let acc_none = parse_all(&proxy.accept_dnd_offer(77, None));
        assert_eq!(acc_none.len(), 1);
        assert_eq!(acc_none[0].obj_id, 0xFF00_0010);
        assert_eq!(acc_none[0].opcode, WL_DATA_OFFER_REQ_ACCEPT);
        assert_eq!(read_u32(&acc_none[0].payload, 0).unwrap(), 77);
        assert_eq!(read_u32(&acc_none[0].payload, 4).unwrap(), 0);
        assert_eq!(acc_none[0].payload.len(), 8);

        // accept_dnd_offer(serial, Some("text/uri-list")) encodes the MIME string.
        let acc_some = parse_all(&proxy.accept_dnd_offer(77, Some("text/uri-list")));
        assert_eq!(acc_some.len(), 1);
        assert_eq!(acc_some[0].obj_id, 0xFF00_0010);
        assert_eq!(acc_some[0].opcode, WL_DATA_OFFER_REQ_ACCEPT);
        assert_eq!(read_u32(&acc_some[0].payload, 0).unwrap(), 77);
        assert_eq!(
            read_string(&acc_some[0].payload, 4).unwrap().0,
            "text/uri-list"
        );

        // set_dnd_actions encodes dnd_actions and preferred_action on ddm v3.
        let set_act = parse_all(&proxy.set_dnd_actions(
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE,
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY,
        ));
        assert_eq!(set_act.len(), 1);
        assert_eq!(set_act[0].obj_id, 0xFF00_0010);
        assert_eq!(set_act[0].opcode, WL_DATA_OFFER_REQ_SET_ACTIONS);
        assert_eq!(read_u32(&set_act[0].payload, 0).unwrap(), 3);
        assert_eq!(read_u32(&set_act[0].payload, 4).unwrap(), 1);

        // receive_dnd_offer encodes WL_DATA_OFFER_REQ_RECEIVE on 0xFF00_0010.
        let recv_msgs = parse_all(&proxy.receive_dnd_offer("text/uri-list").unwrap());
        assert_eq!(recv_msgs.len(), 1);
        assert_eq!(recv_msgs[0].obj_id, 0xFF00_0010);
        assert_eq!(recv_msgs[0].opcode, WL_DATA_OFFER_REQ_RECEIVE);
        assert_eq!(
            read_string(&recv_msgs[0].payload, 0).unwrap().0,
            "text/uri-list"
        );

        // finish_dnd_offer(true) sends finish then destroy, and clears dnd_offer.
        let fin_msgs = parse_all(&proxy.finish_dnd_offer(true));
        assert_eq!(fin_msgs.len(), 2);
        assert_eq!(fin_msgs[0].obj_id, 0xFF00_0010);
        assert_eq!(fin_msgs[0].opcode, WL_DATA_OFFER_REQ_FINISH);
        assert_eq!(fin_msgs[1].obj_id, 0xFF00_0010);
        assert_eq!(fin_msgs[1].opcode, WL_DATA_OFFER_REQ_DESTROY);
        assert!(proxy.receive_dnd_offer("text/uri-list").is_none());

        // leave before drop destroys the offer and clears dnd_offer.
        let mut up_leave = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0011);
        encode_wl_message(&mut up_leave, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_u32(&mut p, 78);
        put_u32(&mut p, 20);
        put_i32(&mut p, 0);
        put_i32(&mut p, 0);
        put_u32(&mut p, 0xFF00_0011);
        encode_wl_message(&mut up_leave, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);
        encode_wl_message(&mut up_leave, dd_id, WL_DATA_DEVICE_EVT_LEAVE, &[]);
        let (_, syn_leave, _, ev_leave) = proxy.process_upstream(&up_leave, Vec::new()).unwrap();
        assert_eq!(ev_leave.len(), 2);
        assert!(matches!(ev_leave[0], WlProxyEvent::DndEnter { .. }));
        assert!(matches!(ev_leave[1], WlProxyEvent::DndLeave));
        let syn_leave_msgs = parse_all(&syn_leave);
        assert_eq!(syn_leave_msgs.len(), 1);
        assert_eq!(syn_leave_msgs[0].obj_id, 0xFF00_0011);
        assert_eq!(syn_leave_msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);
        assert!(proxy.receive_dnd_offer("text/uri-list").is_none());

        // delete_id for DnD offer IDs must be suppressed from downstream.
        let mut up_del = Vec::new();
        for id in [0xFF00_0010, 0xFF00_0011] {
            p.clear();
            put_u32(&mut p, id);
            encode_wl_message(&mut up_del, WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID, &p);
        }
        let (down_del, _, _, _) = proxy.process_upstream(&up_del, Vec::new()).unwrap();
        assert!(down_del.is_empty());
    }

    #[test]
    fn dnd_post_enter_source_actions_and_null_enter_leave() {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        encode_global(&mut up, 2, 10, "wl_seat", 7);
        encode_global(&mut up, 2, 11, "wl_data_device_manager", 3);
        let (_, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_msgs = parse_all(&syn_up);
        let dd_id = read_u32(&syn_msgs[2].payload, 0).unwrap();

        // Enter before source_actions arrives.
        let mut up_enter = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0030);
        encode_wl_message(&mut up_enter, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_string(&mut p, "text/plain");
        encode_wl_message(&mut up_enter, 0xFF00_0030, WL_DATA_OFFER_EVT_OFFER, &p);
        p.clear();
        put_u32(&mut p, 55);
        put_u32(&mut p, 20);
        put_i32(&mut p, 0);
        put_i32(&mut p, 0);
        put_u32(&mut p, 0xFF00_0030);
        encode_wl_message(&mut up_enter, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);
        let (_, _, _, ev_enter) = proxy.process_upstream(&up_enter, Vec::new()).unwrap();
        assert!(matches!(
            ev_enter.as_slice(),
            [WlProxyEvent::DndEnter {
                source_actions: 0,
                ..
            }]
        ));

        // Post-enter WL_DATA_OFFER_EVT_SOURCE_ACTIONS emits DndSourceActions.
        let mut up_actions = Vec::new();
        p.clear();
        put_u32(
            &mut p,
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY | WL_DATA_DEVICE_MANAGER_DND_ACTION_MOVE,
        );
        encode_wl_message(
            &mut up_actions,
            0xFF00_0030,
            WL_DATA_OFFER_EVT_SOURCE_ACTIONS,
            &p,
        );
        let (_, _, _, ev_actions) = proxy.process_upstream(&up_actions, Vec::new()).unwrap();
        assert!(matches!(
            ev_actions.as_slice(),
            [WlProxyEvent::DndSourceActions { source_actions: 3 }]
        ));

        // Null-offer enter destroys prior offer and emits DndLeave.
        let mut up_null_enter = Vec::new();
        p.clear();
        put_u32(&mut p, 56);
        put_u32(&mut p, 20);
        put_i32(&mut p, 0);
        put_i32(&mut p, 0);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_null_enter, dd_id, WL_DATA_DEVICE_EVT_ENTER, &p);
        let (_, syn_null, _, ev_null) = proxy.process_upstream(&up_null_enter, Vec::new()).unwrap();
        assert!(matches!(ev_null.as_slice(), [WlProxyEvent::DndLeave]));
        let syn_null_msgs = parse_all(&syn_null);
        assert_eq!(syn_null_msgs.len(), 1);
        assert_eq!(syn_null_msgs[0].obj_id, 0xFF00_0030);
        assert_eq!(syn_null_msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);

        // Null-offer enter with no prior offer does not emit DndLeave.
        let (_, syn_null2, _, ev_null2) =
            proxy.process_upstream(&up_null_enter, Vec::new()).unwrap();
        assert!(syn_null2.is_empty());
        assert!(ev_null2.is_empty());
    }

    #[test]
    fn finish_dnd_offer_guards_against_invalid_finish() {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        encode_global(&mut up, 2, 10, "wl_seat", 7);
        encode_global(&mut up, 2, 11, "wl_data_device_manager", 3);
        let (_, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();
        let dd_id = read_u32(&parse_all(&syn_up)[2].payload, 0).unwrap();

        let enter_offer = |proxy: &mut WlProxyState, offer_id: u32, with_drop: bool| {
            let mut up_dnd = Vec::new();
            let mut buf = Vec::new();
            put_u32(&mut buf, offer_id);
            encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &buf);
            buf.clear();
            put_string(&mut buf, "text/plain");
            encode_wl_message(&mut up_dnd, offer_id, WL_DATA_OFFER_EVT_OFFER, &buf);
            buf.clear();
            put_u32(&mut buf, 1);
            put_u32(&mut buf, 20);
            put_i32(&mut buf, 0);
            put_i32(&mut buf, 0);
            put_u32(&mut buf, offer_id);
            encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_ENTER, &buf);
            if with_drop {
                encode_wl_message(&mut up_dnd, dd_id, WL_DATA_DEVICE_EVT_DROP, &[]);
            }
            proxy.process_upstream(&up_dnd, Vec::new()).unwrap();
        };

        // 1. Not dropped: finish_dnd_offer(true) must only send destroy.
        enter_offer(&mut proxy, 0xFF00_0040, false);
        proxy.accept_dnd_offer(1, Some("text/plain"));
        proxy.set_dnd_actions(
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY,
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY,
        );
        let msgs = parse_all(&proxy.finish_dnd_offer(true));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);

        // 2. Dropped, but MIME not accepted (None): must only send destroy.
        enter_offer(&mut proxy, 0xFF00_0041, true);
        proxy.accept_dnd_offer(1, None);
        proxy.set_dnd_actions(
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY,
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY,
        );
        let msgs = parse_all(&proxy.finish_dnd_offer(true));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);

        // 3. Dropped and MIME accepted, but preferred action is 0: must only send destroy.
        enter_offer(&mut proxy, 0xFF00_0042, true);
        proxy.accept_dnd_offer(1, Some("text/plain"));
        proxy.set_dnd_actions(0, 0);
        let msgs = parse_all(&proxy.finish_dnd_offer(true));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);

        // 4. Dropped, MIME accepted, action set, but accepted=false: must only send destroy.
        enter_offer(&mut proxy, 0xFF00_0043, true);
        proxy.accept_dnd_offer(1, Some("text/plain"));
        proxy.set_dnd_actions(
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY,
            WL_DATA_DEVICE_MANAGER_DND_ACTION_COPY,
        );
        let msgs = parse_all(&proxy.finish_dnd_offer(false));
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);
    }

    #[test]
    fn set_selection_requires_focus_suppresses_echo_extracts_send_fd_and_handles_cancelled() {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        encode_global(&mut up, 2, 10, "wl_seat", 7);
        encode_global(&mut up, 2, 11, "wl_data_device_manager", 3);
        encode_global(&mut up, 2, 12, "zwp_linux_dmabuf_v1", 4);
        let (_, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_msgs = parse_all(&syn_up);
        let ddm_id = read_u32(
            &syn_msgs[1].payload,
            read_string(&syn_msgs[1].payload, 4).unwrap().1 + 4,
        )
        .unwrap();
        let dd_id = read_u32(&syn_msgs[2].payload, 0).unwrap();

        // Downstream binds wl_seat#50 and zwp_linux_dmabuf_v1#51 and creates pointer/keyboard/touch/feedback.
        let mut ds = Vec::new();
        encode_bind(&mut ds, 2, 10, "wl_seat", 7, 50);
        encode_bind(&mut ds, 2, 12, "zwp_linux_dmabuf_v1", 4, 51);
        p.clear();
        put_u32(&mut p, 52);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_POINTER, &p);
        p.clear();
        put_u32(&mut p, 53);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_KEYBOARD, &p);
        p.clear();
        put_u32(&mut p, 54);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_TOUCH, &p);
        p.clear();
        put_u32(&mut p, 55);
        encode_wl_message(&mut ds, 51, ZWP_LINUX_DMABUF_V1_REQ_GET_DEFAULT_FEEDBACK, &p);
        proxy.process_downstream(&ds).unwrap();

        // Without keyboard focus or input serial, set_selection returns empty.
        assert!(
            proxy
                .set_selection(SelectionKind::Clipboard, &["text/plain".to_string()])
                .is_empty()
        );

        // Test FD demuxing across partial message splits:
        // keymap(fd_keymap) + format_table(fd_table) + unknown message(fd_other) split mid-message.
        let fd_keymap = dummy_fd();
        let fd_table = dummy_fd();
        let fd_other = dummy_fd();
        let id_keymap = fd_inode(&fd_keymap);
        let id_table = fd_inode(&fd_table);
        let id_other = fd_inode(&fd_other);

        let mut up_fds_msg = Vec::new();
        p.clear();
        put_u32(&mut p, 1); // format
        put_u32(&mut p, 4096); // size
        encode_wl_message(&mut up_fds_msg, 53, WL_KEYBOARD_EVT_KEYMAP, &p);
        p.clear();
        put_u32(&mut p, 1024); // size
        encode_wl_message(
            &mut up_fds_msg,
            55,
            ZWP_LINUX_DMABUF_FEEDBACK_V1_EVT_FORMAT_TABLE,
            &p,
        );
        p.clear();
        put_u32(&mut p, 7);
        encode_wl_message(&mut up_fds_msg, 99, 0, &p);

        // Split inside the final unknown message so upstream_buf is non-empty on first call.
        let split = up_fds_msg.len() - 4;
        let (_, _, fds_part1, _) = proxy
            .process_upstream(&up_fds_msg[..split], vec![fd_keymap, fd_table, fd_other])
            .unwrap();
        assert_eq!(fds_part1.len(), 2);
        assert_eq!(fd_inode(&fds_part1[0]), id_keymap);
        assert_eq!(fd_inode(&fds_part1[1]), id_table);

        // Sending remainder finishes parsing and drains fd_other to downstream.
        let (_, _, fds_part2, _) = proxy
            .process_upstream(&up_fds_msg[split..], Vec::new())
            .unwrap();
        assert_eq!(fds_part2.len(), 1);
        assert_eq!(fd_inode(&fds_part2[0]), id_other);

        // Receive an upstream selection offer first (0xFF00_0010), then keyboard focus + serial 101.
        let mut up_input = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0010);
        encode_wl_message(&mut up_input, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_string(&mut p, "text/plain");
        encode_wl_message(&mut up_input, 0xFF00_0010, WL_DATA_OFFER_EVT_OFFER, &p);
        p.clear();
        put_u32(&mut p, 0xFF00_0010);
        encode_wl_message(&mut up_input, dd_id, WL_DATA_DEVICE_EVT_SELECTION, &p);

        // Pointer enter alone (serial 100) without keyboard focus still blocks set_selection,
        // and emits PointerEnter for surface 20.
        p.clear();
        put_u32(&mut p, 100);
        put_u32(&mut p, 20);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_input, 52, WL_POINTER_EVT_ENTER, &p);
        let (_, _, _, ptr_events) = proxy.process_upstream(&up_input, Vec::new()).unwrap();
        assert!(ptr_events.iter().any(|e| matches!(
            e,
            WlProxyEvent::PointerEnter { wl_surface_id: 20 }
        )));
        assert!(
            proxy
                .set_selection(SelectionKind::Clipboard, &["text/plain".to_string()])
                .is_empty()
        );

        // Keyboard enter (serial 100) + key (serial 101)
        let mut up_kbd = Vec::new();
        p.clear();
        put_u32(&mut p, 100);
        put_u32(&mut p, 20);
        put_u32(&mut p, 0); // empty keys array
        encode_wl_message(&mut up_kbd, 53, WL_KEYBOARD_EVT_ENTER, &p);
        p.clear();
        put_u32(&mut p, 101);
        put_u32(&mut p, 0);
        put_u32(&mut p, 30);
        put_u32(&mut p, 1);
        encode_wl_message(&mut up_kbd, 53, WL_KEYBOARD_EVT_KEY, &p);
        proxy.process_upstream(&up_kbd, Vec::new()).unwrap();

        // set_selection destroys current offer 0xFF00_0010, creates source, offers MIMEs, sets selection.
        let set_bytes = proxy.set_selection(
            SelectionKind::Clipboard,
            &[
                "text/plain;charset=utf-8".to_string(),
                "text/plain".to_string(),
            ],
        );
        let set_msgs = parse_all(&set_bytes);
        assert_eq!(set_msgs.len(), 5);
        assert_eq!(set_msgs[0].obj_id, 0xFF00_0010);
        assert_eq!(set_msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);
        assert_eq!(set_msgs[1].obj_id, ddm_id);
        assert_eq!(
            set_msgs[1].opcode,
            WL_DATA_DEVICE_MANAGER_REQ_CREATE_DATA_SOURCE
        );
        let src1 = read_u32(&set_msgs[1].payload, 0).unwrap();
        assert_eq!(set_msgs[2].obj_id, src1);
        assert_eq!(set_msgs[2].opcode, WL_DATA_SOURCE_REQ_OFFER);
        assert_eq!(
            read_string(&set_msgs[2].payload, 0).unwrap().0,
            "text/plain;charset=utf-8"
        );
        assert_eq!(set_msgs[3].obj_id, src1);
        assert_eq!(set_msgs[3].opcode, WL_DATA_SOURCE_REQ_OFFER);
        assert_eq!(read_string(&set_msgs[3].payload, 0).unwrap().0, "text/plain");
        assert_eq!(set_msgs[4].obj_id, dd_id);
        assert_eq!(set_msgs[4].opcode, WL_DATA_DEVICE_REQ_SET_SELECTION);
        assert_eq!(read_u32(&set_msgs[4].payload, 0).unwrap(), src1);
        assert_eq!(read_u32(&set_msgs[4].payload, 4).unwrap(), 101);
        assert!(proxy.current_selection_mimes(SelectionKind::Clipboard).is_none());

        // Same serial 101 cannot be reused for another set_selection.
        assert!(
            proxy
                .set_selection(SelectionKind::Clipboard, &["text/plain".to_string()])
                .is_empty()
        );

        // Echo of our own selection (0xFF00_0011) is suppressed and destroyed.
        let mut up_echo = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0011);
        encode_wl_message(&mut up_echo, dd_id, WL_DATA_DEVICE_EVT_DATA_OFFER, &p);
        p.clear();
        put_u32(&mut p, 0xFF00_0011);
        encode_wl_message(&mut up_echo, dd_id, WL_DATA_DEVICE_EVT_SELECTION, &p);

        // wl_data_source.send on src1 + keymap on 53 arrive together: FDs are demuxed cleanly.
        let fd_send = dummy_fd();
        let fd_keymap2 = dummy_fd();
        let id_send = fd_inode(&fd_send);
        let id_keymap2 = fd_inode(&fd_keymap2);

        p.clear();
        put_string(&mut p, "text/plain;charset=utf-8");
        encode_wl_message(&mut up_echo, src1, WL_DATA_SOURCE_EVT_SEND, &p);
        p.clear();
        put_u32(&mut p, 1);
        put_u32(&mut p, 4096);
        encode_wl_message(&mut up_echo, 53, WL_KEYBOARD_EVT_KEYMAP, &p);

        let (to_down_echo, syn_up_echo, fds_echo, events_echo) = proxy
            .process_upstream(&up_echo, vec![fd_send, fd_keymap2])
            .unwrap();
        let down_echo_msgs = parse_all(&to_down_echo);
        assert_eq!(down_echo_msgs.len(), 1);
        assert_eq!(down_echo_msgs[0].obj_id, 53);
        assert_eq!(down_echo_msgs[0].opcode, WL_KEYBOARD_EVT_KEYMAP);
        assert_eq!(fds_echo.len(), 1);
        assert_eq!(fd_inode(&fds_echo[0]), id_keymap2);

        let syn_echo_msgs = parse_all(&syn_up_echo);
        assert_eq!(syn_echo_msgs.len(), 1);
        assert_eq!(syn_echo_msgs[0].obj_id, 0xFF00_0011);
        assert_eq!(syn_echo_msgs[0].opcode, WL_DATA_OFFER_REQ_DESTROY);

        assert_eq!(events_echo.len(), 1);
        match &events_echo[0] {
            WlProxyEvent::DataSourceSend {
                kind: SelectionKind::Clipboard,
                mime_type,
                fd,
            } => {
                assert_eq!(mime_type, "text/plain;charset=utf-8");
                assert_eq!(fd_inode(fd), id_send);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // New touch serial 102 allows replacing src1 -> src2; src1 becomes stale.
        let mut up_touch = Vec::new();
        p.clear();
        put_u32(&mut p, 102);
        put_u32(&mut p, 0);
        put_u32(&mut p, 20);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_touch, 54, WL_TOUCH_EVT_DOWN, &p);
        let (_, _, _, touch_events) = proxy.process_upstream(&up_touch, Vec::new()).unwrap();
        assert!(matches!(
            touch_events.as_slice(),
            [WlProxyEvent::TouchDown { wl_surface_id: 20 }]
        ));

        let set_bytes2 = proxy.set_selection(SelectionKind::Clipboard, &["text/html".to_string()]);
        let set_msgs2 = parse_all(&set_bytes2);
        assert_eq!(set_msgs2[0].obj_id, src1);
        assert_eq!(set_msgs2[0].opcode, WL_DATA_SOURCE_REQ_DESTROY);
        let src2 = read_u32(&set_msgs2[1].payload, 0).unwrap();
        assert_ne!(src1, src2);

        // Late send on stale src1 pops/drops its FD without emitting DataSourceSend or forwarding FD;
        // cancelled on active src2 destroys src2, moves it to stale_data_sources, and emits DataSourceCancelled.
        let fd_stale = dummy_fd();
        let mut up_late_and_cancel = Vec::new();
        p.clear();
        put_string(&mut p, "text/plain");
        encode_wl_message(&mut up_late_and_cancel, src1, WL_DATA_SOURCE_EVT_SEND, &p);
        encode_wl_message(
            &mut up_late_and_cancel,
            src2,
            WL_DATA_SOURCE_EVT_CANCELLED,
            &[],
        );
        for id in [src1, src2, 53] {
            p.clear();
            put_u32(&mut p, id);
            encode_wl_message(
                &mut up_late_and_cancel,
                WL_DISPLAY_ID,
                WL_DISPLAY_EVT_DELETE_ID,
                &p,
            );
        }

        let (to_down_lc, syn_up_lc, fds_lc, events_lc) = proxy
            .process_upstream(&up_late_and_cancel, vec![fd_stale])
            .unwrap();
        assert!(fds_lc.is_empty());
        let down_lc_msgs = parse_all(&to_down_lc);
        assert_eq!(down_lc_msgs.len(), 1);
        assert_eq!(down_lc_msgs[0].obj_id, WL_DISPLAY_ID);
        assert_eq!(down_lc_msgs[0].opcode, WL_DISPLAY_EVT_DELETE_ID);
        assert_eq!(read_u32(&down_lc_msgs[0].payload, 0).unwrap(), 53);

        let syn_lc_msgs = parse_all(&syn_up_lc);
        assert_eq!(syn_lc_msgs.len(), 1);
        assert_eq!(syn_lc_msgs[0].obj_id, src2);
        assert_eq!(syn_lc_msgs[0].opcode, WL_DATA_SOURCE_REQ_DESTROY);

        assert_eq!(events_lc.len(), 1);
        assert_eq!(events_lc.len(), 1);
        assert!(matches!(
            events_lc[0],
            WlProxyEvent::DataSourceCancelled {
                kind: SelectionKind::Clipboard
            }
        ));

        // Re-register keyboard 56 via get_keyboard to test leave/re-enter + clear_selection.
        let mut ds2 = Vec::new();
        p.clear();
        put_u32(&mut p, 56);
        encode_wl_message(&mut ds2, 50, WL_SEAT_REQ_GET_KEYBOARD, &p);
        proxy.process_downstream(&ds2).unwrap();

        let mut up_focus = Vec::new();
        p.clear();
        put_u32(&mut p, 103);
        put_u32(&mut p, 20);
        encode_wl_message(&mut up_focus, 56, WL_KEYBOARD_EVT_LEAVE, &p);
        proxy.process_upstream(&up_focus, Vec::new()).unwrap();
        assert!(
            proxy
                .set_selection(SelectionKind::Clipboard, &["text/plain".to_string()])
                .is_empty()
        );

        let mut up_refocus = Vec::new();
        p.clear();
        put_u32(&mut p, 104);
        put_u32(&mut p, 20);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_refocus, 56, WL_KEYBOARD_EVT_ENTER, &p);
        proxy.process_upstream(&up_refocus, Vec::new()).unwrap();

        let set_bytes3 =
            proxy.set_selection(SelectionKind::Clipboard, &["text/plain".to_string()]);
        let set_msgs3 = parse_all(&set_bytes3);
        let src3 = read_u32(&set_msgs3[0].payload, 0).unwrap();

        // Pointer button serial 105 allows clear_selection to send set_selection(0, 105) + destroy(src3).
        let mut up_btn = Vec::new();
        p.clear();
        put_u32(&mut p, 105);
        put_u32(&mut p, 0);
        put_u32(&mut p, 272);
        put_u32(&mut p, 1);
        encode_wl_message(&mut up_btn, 52, WL_POINTER_EVT_BUTTON, &p);
        proxy.process_upstream(&up_btn, Vec::new()).unwrap();

        let clear_bytes = proxy.clear_selection(SelectionKind::Clipboard);
        let clear_msgs = parse_all(&clear_bytes);
        assert_eq!(clear_msgs.len(), 2);
        assert_eq!(clear_msgs[0].obj_id, dd_id);
        assert_eq!(clear_msgs[0].opcode, WL_DATA_DEVICE_REQ_SET_SELECTION);
        assert_eq!(read_u32(&clear_msgs[0].payload, 0).unwrap(), 0);
        assert_eq!(read_u32(&clear_msgs[0].payload, 4).unwrap(), 105);
        assert_eq!(clear_msgs[1].obj_id, src3);
        assert_eq!(clear_msgs[1].opcode, WL_DATA_SOURCE_REQ_DESTROY);
    }

    #[test]
    fn primary_selection_offer_set_send_and_cancelled() {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        // Advertise zwp_primary_selection_device_manager_v1 BEFORE wl_seat to verify either order works.
        let mut up = Vec::new();
        encode_global(&mut up, 2, 10, "zwp_primary_selection_device_manager_v1", 2);
        encode_global(&mut up, 2, 11, "wl_seat", 8);
        let (_, syn_up, fds_down, events) = proxy.process_upstream(&up, Vec::new()).unwrap();
        assert!(fds_down.is_empty());
        assert!(events.is_empty());

        let syn_msgs = parse_all(&syn_up);
        assert_eq!(syn_msgs.len(), 3);
        let (iface0, next0) = read_string(&syn_msgs[0].payload, 4).unwrap();
        assert_eq!(iface0, "zwp_primary_selection_device_manager_v1");
        assert_eq!(read_u32(&syn_msgs[0].payload, next0).unwrap(), 1);
        let pm_id = read_u32(&syn_msgs[0].payload, next0 + 4).unwrap();

        let (iface1, next1) = read_string(&syn_msgs[1].payload, 4).unwrap();
        assert_eq!(iface1, "wl_seat");
        let seat_id = read_u32(&syn_msgs[1].payload, next1 + 4).unwrap();

        assert_eq!(syn_msgs[2].obj_id, pm_id);
        assert_eq!(
            syn_msgs[2].opcode,
            ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_REQ_GET_DEVICE
        );
        let pd_id = read_u32(&syn_msgs[2].payload, 0).unwrap();
        assert_eq!(read_u32(&syn_msgs[2].payload, 4).unwrap(), seat_id);

        // Downstream binds seat#50 + pointer#52 (NO keyboard focus!)
        let mut ds = Vec::new();
        encode_bind(&mut ds, 2, 11, "wl_seat", 7, 50);
        p.clear();
        put_u32(&mut p, 52);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_POINTER, &p);
        proxy.process_downstream(&ds).unwrap();

        // Upstream advertises primary selection offer 0xFF00_0100 with duplicate MIME.
        let mut up_offer = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0100);
        encode_wl_message(
            &mut up_offer,
            pd_id,
            ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_DATA_OFFER,
            &p,
        );
        for mime in ["text/plain;charset=utf-8", "text/plain;charset=utf-8", "text/plain"] {
            p.clear();
            put_string(&mut p, mime);
            encode_wl_message(
                &mut up_offer,
                0xFF00_0100,
                ZWP_PRIMARY_SELECTION_OFFER_V1_EVT_OFFER,
                &p,
            );
        }
        p.clear();
        put_u32(&mut p, 0xFF00_0100);
        encode_wl_message(
            &mut up_offer,
            pd_id,
            ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_SELECTION,
            &p,
        );

        let (_, _, _, evs) = proxy.process_upstream(&up_offer, Vec::new()).unwrap();
        assert_eq!(evs.len(), 1);
        match &evs[0] {
            WlProxyEvent::SelectionOffer {
                kind: SelectionKind::Primary,
                mime_types,
            } => {
                assert_eq!(
                    mime_types,
                    &vec![
                        "text/plain;charset=utf-8".to_string(),
                        "text/plain".to_string()
                    ]
                );
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert_eq!(
            proxy.current_selection_mimes(SelectionKind::Primary),
            Some(vec![
                "text/plain;charset=utf-8".to_string(),
                "text/plain".to_string()
            ])
        );
        assert!(proxy.current_selection_mimes(SelectionKind::Clipboard).is_none());

        // receive_selection encodes zwp_primary_selection_offer_v1.receive (opcode 0)
        let recv_msgs = parse_all(
            &proxy
                .receive_selection(SelectionKind::Primary, "text/plain")
                .unwrap(),
        );
        assert_eq!(recv_msgs.len(), 1);
        assert_eq!(recv_msgs[0].obj_id, 0xFF00_0100);
        assert_eq!(
            recv_msgs[0].opcode,
            ZWP_PRIMARY_SELECTION_OFFER_V1_REQ_RECEIVE
        );
        assert_eq!(read_string(&recv_msgs[0].payload, 0).unwrap().0, "text/plain");

        // Pointer button press (serial 200) without keyboard focus suffices for Primary set_selection.
        let mut up_btn = Vec::new();
        p.clear();
        put_u32(&mut p, 200);
        put_u32(&mut p, 0);
        put_u32(&mut p, 272);
        put_u32(&mut p, 1);
        encode_wl_message(&mut up_btn, 52, WL_POINTER_EVT_BUTTON, &p);
        proxy.process_upstream(&up_btn, Vec::new()).unwrap();

        let set_bytes = proxy.set_selection(
            SelectionKind::Primary,
            &["text/plain;charset=utf-8".to_string()],
        );
        let set_msgs = parse_all(&set_bytes);
        assert_eq!(set_msgs.len(), 4);
        assert_eq!(set_msgs[0].obj_id, 0xFF00_0100);
        assert_eq!(
            set_msgs[0].opcode,
            ZWP_PRIMARY_SELECTION_OFFER_V1_REQ_DESTROY
        );
        assert_eq!(set_msgs[1].obj_id, pm_id);
        assert_eq!(
            set_msgs[1].opcode,
            ZWP_PRIMARY_SELECTION_DEVICE_MANAGER_V1_REQ_CREATE_SOURCE
        );
        let psrc1 = read_u32(&set_msgs[1].payload, 0).unwrap();
        assert_eq!(set_msgs[2].obj_id, psrc1);
        assert_eq!(set_msgs[2].opcode, ZWP_PRIMARY_SELECTION_SOURCE_V1_REQ_OFFER);
        assert_eq!(set_msgs[3].obj_id, pd_id);
        assert_eq!(
            set_msgs[3].opcode,
            ZWP_PRIMARY_SELECTION_DEVICE_V1_REQ_SET_SELECTION
        );
        assert_eq!(read_u32(&set_msgs[3].payload, 0).unwrap(), psrc1);
        assert_eq!(read_u32(&set_msgs[3].payload, 4).unwrap(), 200);

        // Same serial 200 cannot be reused for Primary.
        assert!(
            proxy
                .set_selection(SelectionKind::Primary, &["text/plain".to_string()])
                .is_empty()
        );

        // Echoed primary selection offer 0xFF00_0101 is destroyed and suppressed.
        // SEND (opcode 0) on psrc1 extracts FD and emits DataSourceSend { kind: Primary }.
        let fd_send = dummy_fd();
        let id_send = fd_inode(&fd_send);
        let mut up_echo_send = Vec::new();
        p.clear();
        put_u32(&mut p, 0xFF00_0101);
        encode_wl_message(
            &mut up_echo_send,
            pd_id,
            ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_DATA_OFFER,
            &p,
        );
        p.clear();
        put_u32(&mut p, 0xFF00_0101);
        encode_wl_message(
            &mut up_echo_send,
            pd_id,
            ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_SELECTION,
            &p,
        );
        p.clear();
        put_string(&mut p, "text/plain;charset=utf-8");
        encode_wl_message(
            &mut up_echo_send,
            psrc1,
            ZWP_PRIMARY_SELECTION_SOURCE_V1_EVT_SEND,
            &p,
        );
        let (_, syn_echo, fds_echo, evs_echo) = proxy
            .process_upstream(&up_echo_send, vec![fd_send])
            .unwrap();
        assert!(fds_echo.is_empty());
        let syn_echo_msgs = parse_all(&syn_echo);
        assert_eq!(syn_echo_msgs.len(), 1);
        assert_eq!(syn_echo_msgs[0].obj_id, 0xFF00_0101);
        assert_eq!(
            syn_echo_msgs[0].opcode,
            ZWP_PRIMARY_SELECTION_OFFER_V1_REQ_DESTROY
        );
        assert_eq!(evs_echo.len(), 1);
        match &evs_echo[0] {
            WlProxyEvent::DataSourceSend {
                kind: SelectionKind::Primary,
                mime_type,
                fd,
            } => {
                assert_eq!(mime_type, "text/plain;charset=utf-8");
                assert_eq!(fd_inode(fd), id_send);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        // CANCELLED (opcode 1) on psrc1 destroys psrc1, marks it stale, and emits DataSourceCancelled { kind: Primary }.
        let mut up_cancel = Vec::new();
        encode_wl_message(
            &mut up_cancel,
            psrc1,
            ZWP_PRIMARY_SELECTION_SOURCE_V1_EVT_CANCELLED,
            &[],
        );
        let (_, syn_cancel, _, evs_cancel) =
            proxy.process_upstream(&up_cancel, Vec::new()).unwrap();
        let syn_cancel_msgs = parse_all(&syn_cancel);
        assert_eq!(syn_cancel_msgs.len(), 1);
        assert_eq!(syn_cancel_msgs[0].obj_id, psrc1);
        assert_eq!(
            syn_cancel_msgs[0].opcode,
            ZWP_PRIMARY_SELECTION_SOURCE_V1_REQ_DESTROY
        );
        assert!(matches!(
            evs_cancel.as_slice(),
            [WlProxyEvent::DataSourceCancelled {
                kind: SelectionKind::Primary
            }]
        ));

        // Late SEND on stale psrc1 drops FD; delete_id on psrc1 and 0xFF00_0100 are suppressed.
        let fd_stale = dummy_fd();
        let mut up_stale = Vec::new();
        p.clear();
        put_string(&mut p, "text/plain");
        encode_wl_message(
            &mut up_stale,
            psrc1,
            ZWP_PRIMARY_SELECTION_SOURCE_V1_EVT_SEND,
            &p,
        );
        for id in [psrc1, 0xFF00_0100] {
            p.clear();
            put_u32(&mut p, id);
            encode_wl_message(&mut up_stale, WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID, &p);
        }
        let (to_down_s, _, fds_s, evs_s) =
            proxy.process_upstream(&up_stale, vec![fd_stale]).unwrap();
        assert!(to_down_s.is_empty());
        assert!(fds_s.is_empty());
        assert!(evs_s.is_empty());

        // SelectionCleared { kind: Primary } when offer_id == 0
        let mut up_clr = Vec::new();
        p.clear();
        put_u32(&mut p, 0);
        encode_wl_message(
            &mut up_clr,
            pd_id,
            ZWP_PRIMARY_SELECTION_DEVICE_V1_EVT_SELECTION,
            &p,
        );
        let (_, _, _, evs_clr) = proxy.process_upstream(&up_clr, Vec::new()).unwrap();
        assert!(matches!(
            evs_clr.as_slice(),
            [WlProxyEvent::SelectionCleared {
                kind: SelectionKind::Primary
            }]
        ));

        // New pointer serial 201 allows set_selection then clear_selection without keyboard focus.
        let mut up_btn2 = Vec::new();
        p.clear();
        put_u32(&mut p, 201);
        put_u32(&mut p, 0);
        put_u32(&mut p, 272);
        put_u32(&mut p, 1);
        encode_wl_message(&mut up_btn2, 52, WL_POINTER_EVT_BUTTON, &p);
        proxy.process_upstream(&up_btn2, Vec::new()).unwrap();
        let set2 = parse_all(&proxy.set_selection(SelectionKind::Primary, &["text/plain".to_string()]));
        let psrc2 = read_u32(&set2[0].payload, 0).unwrap();

        let mut up_btn3 = Vec::new();
        p.clear();
        put_u32(&mut p, 202);
        put_u32(&mut p, 0);
        put_u32(&mut p, 272);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_btn3, 52, WL_POINTER_EVT_BUTTON, &p);
        proxy.process_upstream(&up_btn3, Vec::new()).unwrap();
        let clr2 = parse_all(&proxy.clear_selection(SelectionKind::Primary));
        assert_eq!(clr2.len(), 2);
        assert_eq!(clr2[0].obj_id, pd_id);
        assert_eq!(
            clr2[0].opcode,
            ZWP_PRIMARY_SELECTION_DEVICE_V1_REQ_SET_SELECTION
        );
        assert_eq!(read_u32(&clr2[0].payload, 0).unwrap(), 0);
        assert_eq!(read_u32(&clr2[0].payload, 4).unwrap(), 202);
        assert_eq!(clr2[1].obj_id, psrc2);
        assert_eq!(clr2[1].opcode, ZWP_PRIMARY_SELECTION_SOURCE_V1_REQ_DESTROY);
    }

    #[test]
    fn nested_popup_reposition_and_recursive_lifo_destroy() {
        let (mut proxy, xdg_wm_base_id, parent_xdg_surface_id, parent_xdg_toplevel_id) =
            setup_proxy_with_toplevel(20);

        // Build nested popup tree: 20 -> 21 -> {22 -> 23, 24}
        let msgs21 = parse_all(&proxy.create_popup(21, 20, 10, 20, 180, 200));
        let surf21 = read_u32(&msgs21[8].payload, 0).unwrap();
        let popup21 = read_u32(&msgs21[9].payload, 0).unwrap();
        assert_eq!(read_u32(&msgs21[9].payload, 4).unwrap(), parent_xdg_surface_id);

        let msgs22 = parse_all(&proxy.create_popup(22, 21, 160, 40, 140, 120));
        let surf22 = read_u32(&msgs22[8].payload, 0).unwrap();
        let popup22 = read_u32(&msgs22[9].payload, 0).unwrap();
        assert_eq!(read_u32(&msgs22[9].payload, 4).unwrap(), surf21);

        let msgs23 = parse_all(&proxy.create_popup(23, 22, 120, 10, 100, 80));
        let surf23 = read_u32(&msgs23[8].payload, 0).unwrap();
        let popup23 = read_u32(&msgs23[9].payload, 0).unwrap();
        assert_eq!(read_u32(&msgs23[9].payload, 4).unwrap(), surf22);

        let msgs24 = parse_all(&proxy.create_popup(24, 21, 160, 80, 140, 90));
        let surf24 = read_u32(&msgs24[8].payload, 0).unwrap();
        let popup24 = read_u32(&msgs24[9].payload, 0).unwrap();
        assert_eq!(read_u32(&msgs24[9].payload, 4).unwrap(), surf21);

        // Initial configure on 22 clears unconfigured_surfaces without synthesizing an extra commit
        let mut up_init = Vec::new();
        let mut p = Vec::new();
        put_i32(&mut p, 160);
        put_i32(&mut p, 40);
        put_i32(&mut p, 140);
        put_i32(&mut p, 120);
        encode_wl_message(&mut up_init, popup22, XDG_POPUP_EVT_CONFIGURE, &p);
        p.clear();
        put_u32(&mut p, 500);
        encode_wl_message(&mut up_init, surf22, XDG_SURFACE_EVT_CONFIGURE, &p);
        let (_, syn_init, _, ev_init) = proxy.process_upstream(&up_init, Vec::new()).unwrap();
        assert_eq!(
            parse_all(&syn_init)
                .iter()
                .map(|m| (m.obj_id, m.opcode))
                .collect::<Vec<_>>(),
            vec![(surf22, XDG_SURFACE_REQ_ACK_CONFIGURE)]
        );
        assert!(matches!(
            ev_init.as_slice(),
            [WlProxyEvent::PopupConfigure {
                wl_surface_id: 22,
                x: 160,
                y: 40,
                width: 140,
                height: 120
            }]
        ));

        // reposition_popup returns empty for unknown or toplevel surfaces
        assert!(proxy.reposition_popup(999, 0, 0, 10, 10).is_empty());
        assert!(proxy.reposition_popup(20, 0, 0, 10, 10).is_empty());

        // Reposition popup 22 twice -> verifies token increments (1, then 2) and positioner setup
        let repo1 = parse_all(&proxy.reposition_popup(22, 175, 55, 150, 130));
        assert_eq!(repo1.len(), 8);
        assert_eq!(repo1[0].obj_id, xdg_wm_base_id);
        assert_eq!(repo1[0].opcode, XDG_WM_BASE_REQ_CREATE_POSITIONER);
        let pos1 = read_u32(&repo1[0].payload, 0).unwrap();
        assert_eq!(repo1[1].opcode, XDG_POSITIONER_REQ_SET_SIZE);
        assert_eq!(read_i32(&repo1[1].payload, 0).unwrap(), 150);
        assert_eq!(read_i32(&repo1[1].payload, 4).unwrap(), 130);
        assert_eq!(repo1[2].opcode, XDG_POSITIONER_REQ_SET_ANCHOR_RECT);
        assert_eq!(read_i32(&repo1[2].payload, 0).unwrap(), 175);
        assert_eq!(read_i32(&repo1[2].payload, 4).unwrap(), 55);
        assert_eq!(repo1[6].obj_id, popup22);
        assert_eq!(repo1[6].opcode, XDG_POPUP_REQ_REPOSITION);
        assert_eq!(read_u32(&repo1[6].payload, 0).unwrap(), pos1);
        assert_eq!(read_u32(&repo1[6].payload, 4).unwrap(), 1);
        assert_eq!(repo1[7].obj_id, pos1);
        assert_eq!(repo1[7].opcode, XDG_POSITIONER_REQ_DESTROY);

        let repo2 = parse_all(&proxy.reposition_popup(22, 180, 60, 150, 130));
        assert_eq!(read_u32(&repo2[6].payload, 4).unwrap(), 2);

        // Upstream repositioned + configure + xdg_surface.configure on already-configured popup 22
        // must send ack_configure followed by wl_surface.commit() and emit PopupConfigure.
        let mut up_repo = Vec::new();
        p.clear();
        put_u32(&mut p, 2);
        encode_wl_message(&mut up_repo, popup22, XDG_POPUP_EVT_REPOSITIONED, &p);
        p.clear();
        put_i32(&mut p, 170);
        put_i32(&mut p, 60);
        put_i32(&mut p, 150);
        put_i32(&mut p, 130);
        encode_wl_message(&mut up_repo, popup22, XDG_POPUP_EVT_CONFIGURE, &p);
        p.clear();
        put_u32(&mut p, 501);
        encode_wl_message(&mut up_repo, surf22, XDG_SURFACE_EVT_CONFIGURE, &p);

        let (to_down, syn_repo, _, ev_repo) = proxy.process_upstream(&up_repo, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert_eq!(
            parse_all(&syn_repo)
                .iter()
                .map(|m| (m.obj_id, m.opcode))
                .collect::<Vec<_>>(),
            vec![
                (surf22, XDG_SURFACE_REQ_ACK_CONFIGURE),
                (22, WL_SURFACE_REQ_COMMIT),
            ]
        );
        assert!(matches!(
            ev_repo.as_slice(),
            [WlProxyEvent::PopupConfigure {
                wl_surface_id: 22,
                x: 170,
                y: 60,
                width: 150,
                height: 130,
            }]
        ));

        // Destroying popup 22 must destroy sibling 24 above it on parent 21,
        // then child 23 of 22, then 22 itself (never touching parent 21).
        let destroy22_ops: Vec<(u32, u16)> = parse_all(&proxy.destroy_popup(22))
            .iter()
            .map(|m| (m.obj_id, m.opcode))
            .collect();
        assert_eq!(
            destroy22_ops,
            vec![
                (popup24, XDG_POPUP_REQ_DESTROY),
                (surf24, XDG_SURFACE_REQ_DESTROY),
                (popup23, XDG_POPUP_REQ_DESTROY),
                (surf23, XDG_SURFACE_REQ_DESTROY),
                (popup22, XDG_POPUP_REQ_DESTROY),
                (surf22, XDG_SURFACE_REQ_DESTROY),
            ]
        );

        // Create a fresh nested child 25 under 21, then destroy_toplevel(20) must destroy 25 -> 21 -> 20.
        let msgs25 = parse_all(&proxy.create_popup(25, 21, 5, 5, 50, 50));
        let surf25 = read_u32(&msgs25[8].payload, 0).unwrap();
        let popup25 = read_u32(&msgs25[9].payload, 0).unwrap();

        let destroy20_ops: Vec<(u32, u16)> = parse_all(&proxy.destroy_toplevel(20))
            .iter()
            .map(|m| (m.obj_id, m.opcode))
            .collect();
        assert_eq!(
            destroy20_ops,
            vec![
                (popup25, XDG_POPUP_REQ_DESTROY),
                (surf25, XDG_SURFACE_REQ_DESTROY),
                (popup21, XDG_POPUP_REQ_DESTROY),
                (surf21, XDG_SURFACE_REQ_DESTROY),
                (parent_xdg_toplevel_id, XDG_TOPLEVEL_REQ_DESTROY),
                (parent_xdg_surface_id, XDG_SURFACE_REQ_DESTROY),
            ]
        );
    }

    #[test]
    fn defers_pointer_enter_on_fresh_popup_until_motion_or_cancels_on_leave() {
        let (mut proxy, _, _, _) = setup_proxy_with_toplevel(20);

        let mut up_seat = Vec::new();
        encode_global(&mut up_seat, 2, 10, "wl_seat", 7);
        proxy.process_upstream(&up_seat, Vec::new()).unwrap();

        let mut ds = Vec::new();
        encode_bind(&mut ds, 2, 10, "wl_seat", 7, 50);
        let mut p = Vec::new();
        put_u32(&mut p, 52);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_POINTER, &p);
        proxy.process_downstream(&ds).unwrap();

        // Non-fresh toplevel surface 20 forwards pointer enter immediately.
        let mut up_enter_toplevel = Vec::new();
        p.clear();
        put_u32(&mut p, 100);
        put_u32(&mut p, 20);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_enter_toplevel, 52, WL_POINTER_EVT_ENTER, &p);
        let (to_down, _, _, ev) = proxy.process_upstream(&up_enter_toplevel, Vec::new()).unwrap();
        assert_eq!(
            parse_all(&to_down)
                .iter()
                .map(|m| (m.obj_id, m.opcode))
                .collect::<Vec<_>>(),
            vec![(52, WL_POINTER_EVT_ENTER)]
        );
        assert!(matches!(
            ev.as_slice(),
            [WlProxyEvent::PointerEnter { wl_surface_id: 20 }]
        ));

        // Fresh popup 21 defers pointer enter until motion/button/axis.
        assert!(!proxy.create_popup(21, 20, 10, 10, 120, 160).is_empty());

        let mut up_enter_21 = Vec::new();
        p.clear();
        put_u32(&mut p, 101);
        put_u32(&mut p, 21);
        put_u32(&mut p, 5 << 8);
        put_u32(&mut p, 5 << 8);
        encode_wl_message(&mut up_enter_21, 52, WL_POINTER_EVT_ENTER, &p);
        let (to_down, _, _, ev) = proxy.process_upstream(&up_enter_21, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert!(matches!(
            ev.as_slice(),
            [WlProxyEvent::PointerEnter { wl_surface_id: 21 }]
        ));

        // First motion flushes the deferred enter right before the motion event.
        let mut up_motion = Vec::new();
        p.clear();
        put_u32(&mut p, 1000);
        put_u32(&mut p, 10 << 8);
        put_u32(&mut p, 12 << 8);
        encode_wl_message(&mut up_motion, 52, WL_POINTER_EVT_MOTION, &p);
        let (to_down, _, _, _) = proxy.process_upstream(&up_motion, Vec::new()).unwrap();
        let down_msgs = parse_all(&to_down);
        assert_eq!(
            down_msgs
                .iter()
                .map(|m| (m.obj_id, m.opcode))
                .collect::<Vec<_>>(),
            vec![(52, WL_POINTER_EVT_ENTER), (52, WL_POINTER_EVT_MOTION)]
        );
        assert_eq!(read_u32(&down_msgs[0].payload, 0).unwrap(), 101);
        assert_eq!(read_u32(&down_msgs[0].payload, 4).unwrap(), 21);

        // Subsequent enter on popup 21 is no longer fresh and forwards immediately.
        let mut up_reenter_21 = Vec::new();
        p.clear();
        put_u32(&mut p, 102);
        put_u32(&mut p, 21);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_reenter_21, 52, WL_POINTER_EVT_ENTER, &p);
        let (to_down, _, _, _) = proxy.process_upstream(&up_reenter_21, Vec::new()).unwrap();
        assert_eq!(
            parse_all(&to_down)
                .iter()
                .map(|m| (m.obj_id, m.opcode))
                .collect::<Vec<_>>(),
            vec![(52, WL_POINTER_EVT_ENTER)]
        );

        // Fresh popup 22: enter is deferred, then leave cancels both enter and leave.
        assert!(!proxy.create_popup(22, 20, 20, 20, 120, 160).is_empty());
        let mut up_enter_22 = Vec::new();
        p.clear();
        put_u32(&mut p, 103);
        put_u32(&mut p, 22);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_enter_22, 52, WL_POINTER_EVT_ENTER, &p);
        let (to_down, _, _, ev) = proxy.process_upstream(&up_enter_22, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert!(matches!(
            ev.as_slice(),
            [WlProxyEvent::PointerEnter { wl_surface_id: 22 }]
        ));

        let mut up_leave_22 = Vec::new();
        p.clear();
        put_u32(&mut p, 104);
        put_u32(&mut p, 22);
        encode_wl_message(&mut up_leave_22, 52, WL_POINTER_EVT_LEAVE, &p);
        let (to_down, _, _, _) = proxy.process_upstream(&up_leave_22, Vec::new()).unwrap();
        assert!(to_down.is_empty());

        // Re-entering 22 after leave cancellation forwards immediately (no longer fresh).
        let (to_down, _, _, _) = proxy.process_upstream(&up_enter_22, Vec::new()).unwrap();
        assert_eq!(
            parse_all(&to_down)
                .iter()
                .map(|m| (m.obj_id, m.opcode))
                .collect::<Vec<_>>(),
            vec![(52, WL_POINTER_EVT_ENTER)]
        );

        // Fresh popup 23: axis also flushes deferred enter; destroy cleans up pending enter on 24.
        assert!(!proxy.create_popup(23, 20, 30, 30, 100, 100).is_empty());
        let mut up_enter_23 = Vec::new();
        p.clear();
        put_u32(&mut p, 105);
        put_u32(&mut p, 23);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_enter_23, 52, WL_POINTER_EVT_ENTER, &p);
        let (to_down, _, _, _) = proxy.process_upstream(&up_enter_23, Vec::new()).unwrap();
        assert!(to_down.is_empty());

        let mut up_axis = Vec::new();
        p.clear();
        put_u32(&mut p, 1001);
        put_u32(&mut p, 0);
        put_i32(&mut p, 10 << 8);
        encode_wl_message(&mut up_axis, 52, WL_POINTER_EVT_AXIS, &p);
        let (to_down, _, _, _) = proxy.process_upstream(&up_axis, Vec::new()).unwrap();
        assert_eq!(
            parse_all(&to_down)
                .iter()
                .map(|m| (m.obj_id, m.opcode))
                .collect::<Vec<_>>(),
            vec![(52, WL_POINTER_EVT_ENTER), (52, WL_POINTER_EVT_AXIS)]
        );

        assert!(!proxy.create_popup(24, 20, 40, 40, 100, 100).is_empty());
        let mut up_enter_24 = Vec::new();
        p.clear();
        put_u32(&mut p, 106);
        put_u32(&mut p, 24);
        put_u32(&mut p, 0);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_enter_24, 52, WL_POINTER_EVT_ENTER, &p);
        let (to_down, _, _, _) = proxy.process_upstream(&up_enter_24, Vec::new()).unwrap();
        assert!(to_down.is_empty());

        assert!(!proxy.destroy_popup(24).is_empty());
        let (to_down, _, _, _) = proxy.process_upstream(&up_motion, Vec::new()).unwrap();
        assert_eq!(
            parse_all(&to_down)
                .iter()
                .map(|m| (m.obj_id, m.opcode))
                .collect::<Vec<_>>(),
            vec![(52, WL_POINTER_EVT_MOTION)]
        );
    }

    #[test]
    fn toplevel_csd_size_hints_and_interactive_move_resize() {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        encode_global(&mut up, 2, 1, "xdg_wm_base", 5);
        encode_global(&mut up, 2, 2, "zxdg_decoration_manager_v1", 1);
        encode_global(&mut up, 2, 3, "wl_seat", 7);
        let (_, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_up_msgs = parse_all(&syn_up);
        let seat_id = read_u32(
            &syn_up_msgs[2].payload,
            read_string(&syn_up_msgs[2].payload, 4).unwrap().1 + 4,
        )
        .unwrap();

        // Downstream binds wl_seat#50 and gets wl_pointer#52
        let mut ds = Vec::new();
        encode_bind(&mut ds, 2, 3, "wl_seat", 7, 50);
        p.clear();
        put_u32(&mut p, 52);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_POINTER, &p);
        proxy.process_downstream(&ds).unwrap();

        // Create toplevel with CSD and min/max size hints
        let create_bytes = proxy.create_toplevel(
            20,
            &ToplevelParams {
                title: "VS Code",
                app_id: "code",
                parent_surface_id: None,
                client_side_decorations: true,
                min_size: (320, 240),
                max_size: (1920, 1080),
            },
        );
        let msgs = parse_all(&create_bytes);
        assert_eq!(msgs.len(), 11);
        let xdg_surface_id = read_u32(&msgs[2].payload, 0).unwrap();
        let xdg_toplevel_id = read_u32(&msgs[3].payload, 0).unwrap();
        let deco_id = read_u32(&msgs[4].payload, 0).unwrap();
        assert_eq!(msgs[5].obj_id, deco_id);
        assert_eq!(msgs[5].opcode, ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE);
        assert_eq!(
            read_u32(&msgs[5].payload, 0).unwrap(),
            ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE
        );
        assert_eq!(msgs[8].obj_id, xdg_toplevel_id);
        assert_eq!(msgs[8].opcode, XDG_TOPLEVEL_REQ_SET_MIN_SIZE);
        assert_eq!(read_i32(&msgs[8].payload, 0).unwrap(), 320);
        assert_eq!(read_i32(&msgs[8].payload, 4).unwrap(), 240);
        assert_eq!(msgs[9].obj_id, xdg_toplevel_id);
        assert_eq!(msgs[9].opcode, XDG_TOPLEVEL_REQ_SET_MAX_SIZE);
        assert_eq!(read_i32(&msgs[9].payload, 0).unwrap(), 1920);
        assert_eq!(read_i32(&msgs[9].payload, 4).unwrap(), 1080);
        assert_eq!(msgs[10].obj_id, 20);
        assert_eq!(msgs[10].opcode, WL_SURFACE_REQ_COMMIT);

        // Live decoration toggle -> SERVER_SIDE, then back to CLIENT_SIDE
        let ssd_msgs = parse_all(&proxy.update_toplevel_decoration_mode(20, false));
        assert_eq!(ssd_msgs.len(), 1);
        assert_eq!(ssd_msgs[0].obj_id, deco_id);
        assert_eq!(ssd_msgs[0].opcode, ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE);
        assert_eq!(
            read_u32(&ssd_msgs[0].payload, 0).unwrap(),
            ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE
        );
        assert!(proxy.update_toplevel_decoration_mode(999, true).is_empty());

        // Size hint update before initial xdg_surface.configure omits wl_surface.commit
        let pre_cfg = parse_all(&proxy.update_toplevel_size_hints(20, (-5, 100), (800, -1)));
        assert_eq!(pre_cfg.len(), 2);
        assert_eq!(pre_cfg[0].opcode, XDG_TOPLEVEL_REQ_SET_MIN_SIZE);
        assert_eq!(read_i32(&pre_cfg[0].payload, 0).unwrap(), 0);
        assert_eq!(read_i32(&pre_cfg[0].payload, 4).unwrap(), 100);
        assert_eq!(pre_cfg[1].opcode, XDG_TOPLEVEL_REQ_SET_MAX_SIZE);
        assert_eq!(read_i32(&pre_cfg[1].payload, 0).unwrap(), 800);
        assert_eq!(read_i32(&pre_cfg[1].payload, 4).unwrap(), 0);

        // Initial xdg_surface.configure removes surface 20 from unconfigured_surfaces
        let mut cfg = Vec::new();
        p.clear();
        put_u32(&mut p, 77);
        encode_wl_message(&mut cfg, xdg_surface_id, XDG_SURFACE_EVT_CONFIGURE, &p);
        proxy.process_upstream(&cfg, Vec::new()).unwrap();

        // Post-configure size hint update appends wl_surface.commit
        let post_cfg = parse_all(&proxy.update_toplevel_size_hints(20, (400, 300), (0, 0)));
        assert_eq!(post_cfg.len(), 3);
        assert_eq!(post_cfg[0].opcode, XDG_TOPLEVEL_REQ_SET_MIN_SIZE);
        assert_eq!(post_cfg[1].opcode, XDG_TOPLEVEL_REQ_SET_MAX_SIZE);
        assert_eq!(post_cfg[2].obj_id, 20);
        assert_eq!(post_cfg[2].opcode, WL_SURFACE_REQ_COMMIT);

        // No button press serial yet -> move/resize return empty
        assert!(proxy.start_toplevel_move(20).is_empty());
        assert!(proxy.start_toplevel_resize(20, 10).is_empty());

        // Pointer button release (state = 0) does NOT record last_pointer_button_serial
        let mut up_rel = Vec::new();
        p.clear();
        put_u32(&mut p, 500);
        put_u32(&mut p, 0);
        put_u32(&mut p, 272);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_rel, 52, WL_POINTER_EVT_BUTTON, &p);
        proxy.process_upstream(&up_rel, Vec::new()).unwrap();
        assert!(proxy.start_toplevel_move(20).is_empty());

        // Pointer button press (state = 1, serial = 501) records serial, and subsequent release (502) keeps 501
        let mut up_press_rel = Vec::new();
        p.clear();
        put_u32(&mut p, 501);
        put_u32(&mut p, 1);
        put_u32(&mut p, 272);
        put_u32(&mut p, 1);
        encode_wl_message(&mut up_press_rel, 52, WL_POINTER_EVT_BUTTON, &p);
        p.clear();
        put_u32(&mut p, 502);
        put_u32(&mut p, 2);
        put_u32(&mut p, 272);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_press_rel, 52, WL_POINTER_EVT_BUTTON, &p);
        proxy.process_upstream(&up_press_rel, Vec::new()).unwrap();

        let move_msgs = parse_all(&proxy.start_toplevel_move(20));
        assert_eq!(move_msgs.len(), 1);
        assert_eq!(move_msgs[0].obj_id, xdg_toplevel_id);
        assert_eq!(move_msgs[0].opcode, XDG_TOPLEVEL_REQ_MOVE);
        assert_eq!(read_u32(&move_msgs[0].payload, 0).unwrap(), seat_id);
        assert_eq!(read_u32(&move_msgs[0].payload, 4).unwrap(), 501);

        let resize_msgs = parse_all(&proxy.start_toplevel_resize(20, 10));
        assert_eq!(resize_msgs.len(), 1);
        assert_eq!(resize_msgs[0].obj_id, xdg_toplevel_id);
        assert_eq!(resize_msgs[0].opcode, XDG_TOPLEVEL_REQ_RESIZE);
        assert_eq!(read_u32(&resize_msgs[0].payload, 0).unwrap(), seat_id);
        assert_eq!(read_u32(&resize_msgs[0].payload, 4).unwrap(), 501);
        assert_eq!(read_u32(&resize_msgs[0].payload, 8).unwrap(), 10);
        assert!(proxy.start_toplevel_move(999).is_empty());
        assert!(proxy.start_toplevel_resize(999, 10).is_empty());
    }

    #[test]
    fn fullscreen_and_xdg_activation_token_roundtrip() {
        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        let mut up = Vec::new();
        encode_global(&mut up, 2, 1, "xdg_wm_base", 5);
        encode_global(&mut up, 2, 2, "wl_seat", 7);
        encode_global(&mut up, 2, 3, "xdg_activation_v1", 1);
        let (_, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();
        let syn_up_msgs = parse_all(&syn_up);
        assert_eq!(syn_up_msgs.len(), 3);
        let seat_id = read_u32(
            &syn_up_msgs[1].payload,
            read_string(&syn_up_msgs[1].payload, 4).unwrap().1 + 4,
        )
        .unwrap();
        let activation_id = read_u32(
            &syn_up_msgs[2].payload,
            read_string(&syn_up_msgs[2].payload, 4).unwrap().1 + 4,
        )
        .unwrap();

        // Downstream binds wl_seat and gets keyboard so we can record last_input_serial
        let mut ds = Vec::new();
        encode_bind(&mut ds, 2, 2, "wl_seat", 7, 50);
        p.clear();
        put_u32(&mut p, 51);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_KEYBOARD, &p);
        proxy.process_downstream(&ds).unwrap();

        let mut kbd_ev = Vec::new();
        p.clear();
        put_u32(&mut p, 901); // serial
        put_u32(&mut p, 20); // surface
        put_u32(&mut p, 0); // keys array len 0
        encode_wl_message(&mut kbd_ev, 51, WL_KEYBOARD_EVT_ENTER, &p);
        proxy.process_upstream(&kbd_ev, Vec::new()).unwrap();

        // Create two toplevels: requester 20 and target 21
        let create20 = parse_all(&proxy.create_toplevel(
            20,
            &ToplevelParams {
                title: "Req",
                app_id: "req",
                ..Default::default()
            },
        ));
        let xdg_surface_20 = read_u32(&create20[2].payload, 0).unwrap();
        let xdg_toplevel_20 = read_u32(&create20[3].payload, 0).unwrap();
        assert!(!proxy
            .create_toplevel(
                21,
                &ToplevelParams {
                    title: "Target",
                    app_id: "target",
                    ..Default::default()
                },
            )
            .is_empty());

        // Fullscreen set/unset requests
        let fs_on = parse_all(&proxy.set_toplevel_fullscreen(20, true));
        assert_eq!(fs_on.len(), 1);
        assert_eq!(fs_on[0].obj_id, xdg_toplevel_20);
        assert_eq!(fs_on[0].opcode, XDG_TOPLEVEL_REQ_SET_FULLSCREEN);
        assert_eq!(read_u32(&fs_on[0].payload, 0).unwrap(), 0);

        let fs_off = parse_all(&proxy.set_toplevel_fullscreen(20, false));
        assert_eq!(fs_off.len(), 1);
        assert_eq!(fs_off[0].obj_id, xdg_toplevel_20);
        assert_eq!(fs_off[0].opcode, XDG_TOPLEVEL_REQ_UNSET_FULLSCREEN);
        assert!(fs_off[0].payload.is_empty());
        assert!(proxy.set_toplevel_fullscreen(999, true).is_empty());

        // Upstream configure with XDG_TOPLEVEL_STATE_FULLSCREEN (2)
        let mut cfg = Vec::new();
        p.clear();
        put_i32(&mut p, 1920);
        put_i32(&mut p, 1080);
        put_u32(&mut p, 8);
        put_u32(&mut p, XDG_TOPLEVEL_STATE_FULLSCREEN);
        put_u32(&mut p, XDG_TOPLEVEL_STATE_ACTIVATED);
        encode_wl_message(&mut cfg, xdg_toplevel_20, XDG_TOPLEVEL_EVT_CONFIGURE, &p);
        p.clear();
        put_u32(&mut p, 12);
        encode_wl_message(&mut cfg, xdg_surface_20, XDG_SURFACE_EVT_CONFIGURE, &p);
        let (_, _, _, events) = proxy.process_upstream(&cfg, Vec::new()).unwrap();
        assert!(matches!(
            events[0],
            WlProxyEvent::ToplevelConfigure {
                wl_surface_id: 20,
                width: 1920,
                height: 1080,
                activated: true,
                fullscreen: true,
            }
        ));

        // activate_surface returns empty for unknown target; ignores unknown requester
        assert!(proxy.activate_surface(999, Some(20)).is_empty());
        let act_msgs = parse_all(&proxy.activate_surface(21, Some(20)));
        assert_eq!(act_msgs.len(), 4);
        assert_eq!(act_msgs[0].obj_id, activation_id);
        assert_eq!(act_msgs[0].opcode, XDG_ACTIVATION_V1_REQ_GET_ACTIVATION_TOKEN);
        let token_id = read_u32(&act_msgs[0].payload, 0).unwrap();
        assert_eq!(act_msgs[1].obj_id, token_id);
        assert_eq!(act_msgs[1].opcode, XDG_ACTIVATION_TOKEN_V1_REQ_SET_SERIAL);
        assert_eq!(read_u32(&act_msgs[1].payload, 0).unwrap(), 901);
        assert_eq!(read_u32(&act_msgs[1].payload, 4).unwrap(), seat_id);
        assert_eq!(act_msgs[2].obj_id, token_id);
        assert_eq!(act_msgs[2].opcode, XDG_ACTIVATION_TOKEN_V1_REQ_SET_SURFACE);
        assert_eq!(read_u32(&act_msgs[2].payload, 0).unwrap(), 20);
        assert_eq!(act_msgs[3].obj_id, token_id);
        assert_eq!(act_msgs[3].opcode, XDG_ACTIVATION_TOKEN_V1_REQ_COMMIT);

        // Non-toplevel requester omits set_surface
        let act_no_req = parse_all(&proxy.activate_surface(21, Some(888)));
        assert_eq!(act_no_req.len(), 3);
        let token_id_no_req = read_u32(&act_no_req[0].payload, 0).unwrap();

        // Non-DONE event on pending token does not remove token
        let mut non_done = Vec::new();
        encode_wl_message(&mut non_done, token_id_no_req, 9, &[]);
        let (to_down, syn_up_nd, _, _) = proxy.process_upstream(&non_done, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert!(syn_up_nd.is_empty());

        // DONE on token_id emits activate(token, 21) + destroy(token_id) and never forwards downstream
        let mut done_ev = Vec::new();
        p.clear();
        put_string(&mut p, "tok-abc");
        encode_wl_message(&mut done_ev, token_id, XDG_ACTIVATION_TOKEN_V1_EVT_DONE, &p);
        let (to_down, syn_up, _, _) = proxy.process_upstream(&done_ev, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        let syn_msgs = parse_all(&syn_up);
        assert_eq!(syn_msgs.len(), 2);
        assert_eq!(syn_msgs[0].obj_id, activation_id);
        assert_eq!(syn_msgs[0].opcode, XDG_ACTIVATION_V1_REQ_ACTIVATE);
        let (tok, off) = read_string(&syn_msgs[0].payload, 0).unwrap();
        assert_eq!(tok, "tok-abc");
        assert_eq!(read_u32(&syn_msgs[0].payload, off).unwrap(), 21);
        assert_eq!(syn_msgs[1].obj_id, token_id);
        assert_eq!(syn_msgs[1].opcode, XDG_ACTIVATION_TOKEN_V1_REQ_DESTROY);

        // If target surface is destroyed before DONE arrives, only destroy(token) is emitted
        assert!(!proxy.destroy_toplevel(21).is_empty());
        let mut done_destroyed = Vec::new();
        p.clear();
        put_string(&mut p, "tok-stale");
        encode_wl_message(
            &mut done_destroyed,
            token_id_no_req,
            XDG_ACTIVATION_TOKEN_V1_EVT_DONE,
            &p,
        );
        let (to_down, syn_up2, _, _) = proxy.process_upstream(&done_destroyed, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        let syn_msgs2 = parse_all(&syn_up2);
        assert_eq!(syn_msgs2.len(), 1);
        assert_eq!(syn_msgs2[0].obj_id, token_id_no_req);
        assert_eq!(syn_msgs2[0].opcode, XDG_ACTIVATION_TOKEN_V1_REQ_DESTROY);
    }

    #[test]
    fn fractional_scale_scales_pointer_configure_and_viewport() {
        // Coordinate conversion & extreme clamping (no i32 wrap on max_size near i32::MAX)
        assert_eq!(x11_to_wl_coord(0, 180), 0);
        assert_eq!(x11_to_wl_coord(1200, 180), 800);
        assert_eq!(x11_to_wl_coord(-15, 180), -10);
        assert_eq!(wl_to_x11_coord(800, 180), 1200);
        assert_eq!(wl_to_x11_coord(-10, 180), -15);
        assert_eq!(x11_to_wl_coord(i32::MAX, 60), i32::MAX);
        assert_eq!(x11_to_wl_coord(i32::MIN, 60), i32::MIN);
        assert_eq!(wl_to_x11_coord(i32::MAX, 240), i32::MAX);
        assert_eq!(wl_to_x11_coord(i32::MIN, 240), i32::MIN);

        let mut proxy = WlProxyState::new();
        let mut p = Vec::new();
        put_u32(&mut p, 2);
        let mut req = Vec::new();
        encode_wl_message(&mut req, WL_DISPLAY_ID, WL_DISPLAY_REQ_GET_REGISTRY, &p);
        proxy.process_downstream(&req).unwrap();

        // Advertise wp_viewporter & wp_fractional_scale_manager_v1 first: both must be hidden
        // from downstream while xwayland_shell_v1 is still injected and XWM binds both.
        let mut up = Vec::new();
        encode_global(&mut up, 2, 1, "wp_viewporter", 1);
        encode_global(&mut up, 2, 2, "wp_fractional_scale_manager_v1", 1);
        encode_global(&mut up, 2, 3, "xdg_wm_base", 5);
        encode_global(&mut up, 2, 4, "wl_seat", 7);
        let (to_down, syn_up, _, _) = proxy.process_upstream(&up, Vec::new()).unwrap();

        let down_msgs = parse_all(&to_down);
        let down_ifaces: Vec<String> = down_msgs
            .iter()
            .map(|m| read_string(&m.payload, 4).unwrap().0.to_string())
            .collect();
        assert_eq!(
            down_ifaces,
            vec!["xwayland_shell_v1", "xdg_wm_base", "wl_seat"]
        );

        let syn_up_msgs = parse_all(&syn_up);
        let mut bound_ids = HashMap::new();
        for m in &syn_up_msgs {
            assert_eq!(m.opcode, WL_REGISTRY_REQ_BIND);
            let (iface, next) = read_string(&m.payload, 4).unwrap();
            let ver = read_u32(&m.payload, next).unwrap();
            let id = read_u32(&m.payload, next + 4).unwrap();
            bound_ids.insert(iface.to_string(), (ver, id));
        }
        assert_eq!(bound_ids["wp_viewporter"].0, 1);
        assert_eq!(bound_ids["wp_fractional_scale_manager_v1"].0, 1);
        let xdg_wm_base_id = bound_ids["xdg_wm_base"].1;
        let vp_mgr_id = bound_ids["wp_viewporter"].1;
        let fs_mgr_id = bound_ids["wp_fractional_scale_manager_v1"].1;

        // Bind xwayland_shell_v1 and mark surface 20 unconfigured; bind wl_seat#50 -> pointer#52, touch#54
        let mut ds = Vec::new();
        encode_bind(
            &mut ds,
            2,
            XWAYLAND_SHELL_GLOBAL_NAME,
            "xwayland_shell_v1",
            1,
            10,
        );
        p.clear();
        put_u32(&mut p, 11);
        put_u32(&mut p, 20);
        encode_wl_message(&mut ds, 10, XWAYLAND_SHELL_REQ_GET_XWAYLAND_SURFACE, &p);
        encode_bind(&mut ds, 2, 4, "wl_seat", 7, 50);
        p.clear();
        put_u32(&mut p, 52);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_POINTER, &p);
        p.clear();
        put_u32(&mut p, 54);
        encode_wl_message(&mut ds, 50, WL_SEAT_REQ_GET_TOUCH, &p);
        proxy.process_downstream(&ds).unwrap();

        // Create toplevel 20: attaches wp_viewport and wp_fractional_scale_v1 before initial commit.
        let create_bytes = proxy.create_toplevel(
            20,
            &ToplevelParams {
                title: "Scaled",
                app_id: "scaled",
                min_size: (300, 150),
                max_size: (i32::MAX, 900),
                ..Default::default()
            },
        );
        let create_msgs = parse_all(&create_bytes);
        let xdg_surface_20 = read_u32(&create_msgs[2].payload, 0).unwrap();
        let xdg_toplevel_20 = read_u32(&create_msgs[3].payload, 0).unwrap();
        let get_vp_idx = create_msgs
            .iter()
            .position(|m| m.obj_id == vp_mgr_id && m.opcode == WP_VIEWPORTER_REQ_GET_VIEWPORT)
            .expect("get_viewport should be emitted");
        let get_fs_idx = create_msgs
            .iter()
            .position(|m| {
                m.obj_id == fs_mgr_id
                    && m.opcode == WP_FRACTIONAL_SCALE_MANAGER_V1_REQ_GET_FRACTIONAL_SCALE
            })
            .expect("get_fractional_scale should be emitted");
        let commit_idx = create_msgs.len() - 1;
        assert_eq!(create_msgs[commit_idx].obj_id, 20);
        assert_eq!(create_msgs[commit_idx].opcode, WL_SURFACE_REQ_COMMIT);
        assert!(get_vp_idx < commit_idx);
        assert!(get_fs_idx < commit_idx);
        let vp_20 = read_u32(&create_msgs[get_vp_idx].payload, 0).unwrap();
        let fs_20 = read_u32(&create_msgs[get_fs_idx].payload, 0).unwrap();
        assert_eq!(read_u32(&create_msgs[get_vp_idx].payload, 4).unwrap(), 20);
        assert_eq!(read_u32(&create_msgs[get_fs_idx].payload, 4).unwrap(), 20);

        // At 1x (120), update_surface_viewport is a zero-overhead no-op.
        assert!(proxy.update_surface_viewport(20, 1200, 900).is_empty());

        // Compositor sends preferred_scale(180) (1.5x) -> emits ScaleChanged, never forwarded downstream.
        let mut up_scale = Vec::new();
        p.clear();
        put_u32(&mut p, 180);
        encode_wl_message(
            &mut up_scale,
            fs_20,
            WP_FRACTIONAL_SCALE_V1_EVT_PREFERRED_SCALE,
            &p,
        );
        let (to_down, _, _, ev) = proxy.process_upstream(&up_scale, Vec::new()).unwrap();
        assert!(to_down.is_empty());
        assert!(matches!(
            ev.as_slice(),
            [WlProxyEvent::ScaleChanged {
                wl_surface_id: 20,
                scale_120: 180,
                global_changed: true,
            }]
        ));

        // Duplicate preferred_scale(180) emits nothing.
        let (_, _, _, ev_dup) = proxy.process_upstream(&up_scale, Vec::new()).unwrap();
        assert!(ev_dup.is_empty());

        // While unconfigured, update_surface_viewport emits set_destination(800, 600) without commit,
        // and repeats are deduplicated.
        let vp_pre = parse_all(&proxy.update_surface_viewport(20, 1200, 900));
        assert_eq!(vp_pre.len(), 1);
        assert_eq!(vp_pre[0].obj_id, vp_20);
        assert_eq!(vp_pre[0].opcode, WP_VIEWPORT_REQ_SET_DESTINATION);
        assert_eq!(read_i32(&vp_pre[0].payload, 0).unwrap(), 800);
        assert_eq!(read_i32(&vp_pre[0].payload, 4).unwrap(), 600);
        assert!(proxy.update_surface_viewport(20, 1200, 900).is_empty());

        // Size hints scale X11 -> Wayland logical (and clamp cleanly without wrapping negative).
        let hints = parse_all(&proxy.update_toplevel_size_hints(20, (300, 150), (i32::MAX, 900)));
        assert_eq!(hints.len(), 2);
        assert_eq!(read_i32(&hints[0].payload, 0).unwrap(), 200);
        assert_eq!(read_i32(&hints[0].payload, 4).unwrap(), 100);
        assert_eq!(
            read_i32(&hints[1].payload, 0).unwrap(),
            x11_to_wl_coord(i32::MAX, 180)
        );
        assert_eq!(read_i32(&hints[1].payload, 4).unwrap(), 600);

        // Compositor configure(800x600 logical) -> ToplevelConfigure(1200x900 X11) and marks configured.
        let mut up_cfg = Vec::new();
        p.clear();
        put_i32(&mut p, 800);
        put_i32(&mut p, 600);
        put_u32(&mut p, 0);
        encode_wl_message(&mut up_cfg, xdg_toplevel_20, XDG_TOPLEVEL_EVT_CONFIGURE, &p);
        p.clear();
        put_u32(&mut p, 77);
        encode_wl_message(&mut up_cfg, xdg_surface_20, XDG_SURFACE_EVT_CONFIGURE, &p);
        let (_, _, _, cfg_ev) = proxy.process_upstream(&up_cfg, Vec::new()).unwrap();
        assert!(matches!(
            cfg_ev.as_slice(),
            [WlProxyEvent::ToplevelConfigure {
                wl_surface_id: 20,
                width: 1200,
                height: 900,
                ..
            }]
        ));

        // Now configured: update_surface_viewport appends wl_surface.commit().
        let vp_post = parse_all(&proxy.update_surface_viewport(20, 1500, 1200));
        assert_eq!(vp_post.len(), 2);
        assert_eq!(vp_post[0].obj_id, vp_20);
        assert_eq!(vp_post[0].opcode, WP_VIEWPORT_REQ_SET_DESTINATION);
        assert_eq!(read_i32(&vp_post[0].payload, 0).unwrap(), 1000);
        assert_eq!(read_i32(&vp_post[0].payload, 4).unwrap(), 800);
        assert_eq!(vp_post[1].obj_id, 20);
        assert_eq!(vp_post[1].opcode, WL_SURFACE_REQ_COMMIT);

        // Create popup 21: positioner scales (150, 90, 300, 180) -> (100, 60, 200, 120),
        // and reposition scales (300, 150, 360, 240) -> (200, 100, 240, 160).
        let popup_msgs = parse_all(&proxy.create_popup(21, 20, 150, 90, 300, 180));
        let pos_id = read_u32(
            &popup_msgs
                .iter()
                .find(|m| m.obj_id == xdg_wm_base_id && m.opcode == XDG_WM_BASE_REQ_CREATE_POSITIONER)
                .unwrap()
                .payload,
            0,
        )
        .unwrap();
        let set_size_msg = popup_msgs
            .iter()
            .find(|m| m.obj_id == pos_id && m.opcode == XDG_POSITIONER_REQ_SET_SIZE)
            .unwrap();
        assert_eq!(read_i32(&set_size_msg.payload, 0).unwrap(), 200);
        assert_eq!(read_i32(&set_size_msg.payload, 4).unwrap(), 120);
        let set_anchor_msg = popup_msgs
            .iter()
            .find(|m| m.obj_id == pos_id && m.opcode == XDG_POSITIONER_REQ_SET_ANCHOR_RECT)
            .unwrap();
        assert_eq!(read_i32(&set_anchor_msg.payload, 0).unwrap(), 100);
        assert_eq!(read_i32(&set_anchor_msg.payload, 4).unwrap(), 60);
        let vp_21 = read_u32(
            &popup_msgs
                .iter()
                .find(|m| m.obj_id == vp_mgr_id && m.opcode == WP_VIEWPORTER_REQ_GET_VIEWPORT)
                .unwrap()
                .payload,
            0,
        )
        .unwrap();
        let fs_21 = read_u32(
            &popup_msgs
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

        let repo_msgs = parse_all(&proxy.reposition_popup(21, 300, 150, 360, 240));
        let repo_pos_id = read_u32(
            &repo_msgs
                .iter()
                .find(|m| m.obj_id == xdg_wm_base_id && m.opcode == XDG_WM_BASE_REQ_CREATE_POSITIONER)
                .unwrap()
                .payload,
            0,
        )
        .unwrap();
        let repo_size = repo_msgs
            .iter()
            .find(|m| m.obj_id == repo_pos_id && m.opcode == XDG_POSITIONER_REQ_SET_SIZE)
            .unwrap();
        assert_eq!(read_i32(&repo_size.payload, 0).unwrap(), 240);
        assert_eq!(read_i32(&repo_size.payload, 4).unwrap(), 160);
        let repo_anchor = repo_msgs
            .iter()
            .find(|m| m.obj_id == repo_pos_id && m.opcode == XDG_POSITIONER_REQ_SET_ANCHOR_RECT)
            .unwrap();
        assert_eq!(read_i32(&repo_anchor.payload, 0).unwrap(), 200);
        assert_eq!(read_i32(&repo_anchor.payload, 4).unwrap(), 100);

        // Popup configure scales back to X11 coords.
        let xdg_surface_21 = read_u32(
            &popup_msgs
                .iter()
                .find(|m| m.obj_id == xdg_wm_base_id && m.opcode == XDG_WM_BASE_REQ_GET_XDG_SURFACE)
                .unwrap()
                .payload,
            0,
        )
        .unwrap();
        let xdg_popup_21 = read_u32(
            &popup_msgs
                .iter()
                .find(|m| m.obj_id == xdg_surface_21 && m.opcode == XDG_SURFACE_REQ_GET_POPUP)
                .unwrap()
                .payload,
            0,
        )
        .unwrap();
        let mut up_popup_cfg = Vec::new();
        p.clear();
        put_i32(&mut p, 100);
        put_i32(&mut p, 60);
        put_i32(&mut p, 200);
        put_i32(&mut p, 120);
        encode_wl_message(&mut up_popup_cfg, xdg_popup_21, XDG_POPUP_EVT_CONFIGURE, &p);
        p.clear();
        put_u32(&mut p, 78);
        encode_wl_message(&mut up_popup_cfg, xdg_surface_21, XDG_SURFACE_EVT_CONFIGURE, &p);
        let (_, _, _, popup_ev) = proxy.process_upstream(&up_popup_cfg, Vec::new()).unwrap();
        assert!(matches!(
            popup_ev.as_slice(),
            [WlProxyEvent::PopupConfigure {
                wl_surface_id: 21,
                x: 150,
                y: 90,
                width: 300,
                height: 180,
            }]
        ));

        // Fresh popup enter deferred + scaled, flushed with scaled motion.
        let mut up_enter = Vec::new();
        p.clear();
        put_u32(&mut p, 200);
        put_u32(&mut p, 21);
        put_i32(&mut p, 10 << 8);
        put_i32(&mut p, 20 << 8);
        encode_wl_message(&mut up_enter, 52, WL_POINTER_EVT_ENTER, &p);
        let (to_down_enter, _, _, _) = proxy.process_upstream(&up_enter, Vec::new()).unwrap();
        assert!(to_down_enter.is_empty());

        let mut up_motion = Vec::new();
        p.clear();
        put_u32(&mut p, 201);
        put_i32(&mut p, 30 << 8);
        put_i32(&mut p, 40 << 8);
        encode_wl_message(&mut up_motion, 52, WL_POINTER_EVT_MOTION, &p);
        let (to_down_pm, _, _, _) = proxy.process_upstream(&up_motion, Vec::new()).unwrap();
        let pm_msgs = parse_all(&to_down_pm);
        assert_eq!(pm_msgs.len(), 2);
        assert_eq!(pm_msgs[0].opcode, WL_POINTER_EVT_ENTER);
        assert_eq!(read_i32(&pm_msgs[0].payload, 8).unwrap(), 15 << 8);
        assert_eq!(read_i32(&pm_msgs[0].payload, 12).unwrap(), 30 << 8);
        assert_eq!(pm_msgs[1].opcode, WL_POINTER_EVT_MOTION);
        assert_eq!(read_i32(&pm_msgs[1].payload, 4).unwrap(), 45 << 8);
        assert_eq!(read_i32(&pm_msgs[1].payload, 8).unwrap(), 60 << 8);

        // Pointer leave clears focus so subsequent motion is unscaled.
        let mut up_leave = Vec::new();
        p.clear();
        put_u32(&mut p, 202);
        put_u32(&mut p, 21);
        encode_wl_message(&mut up_leave, 52, WL_POINTER_EVT_LEAVE, &p);
        proxy.process_upstream(&up_leave, Vec::new()).unwrap();
        let (to_down_unfocused, _, _, _) = proxy.process_upstream(&up_motion, Vec::new()).unwrap();
        let unfocused_msgs = parse_all(&to_down_unfocused);
        assert_eq!(read_i32(&unfocused_msgs[0].payload, 4).unwrap(), 30 << 8);

        // Touch down/motion scale by surface scale; touch up clears tracking.
        let mut up_touch = Vec::new();
        p.clear();
        put_u32(&mut p, 300);
        put_u32(&mut p, 10);
        put_u32(&mut p, 20);
        put_i32(&mut p, 7);
        put_i32(&mut p, 10 << 8);
        put_i32(&mut p, 20 << 8);
        encode_wl_message(&mut up_touch, 54, WL_TOUCH_EVT_DOWN, &p);
        p.clear();
        put_u32(&mut p, 11);
        put_i32(&mut p, 7);
        put_i32(&mut p, 20 << 8);
        put_i32(&mut p, 30 << 8);
        encode_wl_message(&mut up_touch, 54, WL_TOUCH_EVT_MOTION, &p);
        p.clear();
        put_u32(&mut p, 301);
        put_u32(&mut p, 12);
        put_i32(&mut p, 7);
        encode_wl_message(&mut up_touch, 54, WL_TOUCH_EVT_UP, &p);
        p.clear();
        put_u32(&mut p, 13);
        put_i32(&mut p, 7);
        put_i32(&mut p, 20 << 8);
        put_i32(&mut p, 30 << 8);
        encode_wl_message(&mut up_touch, 54, WL_TOUCH_EVT_MOTION, &p);

        let (to_down_touch, _, _, _) = proxy.process_upstream(&up_touch, Vec::new()).unwrap();
        let touch_msgs = parse_all(&to_down_touch);
        assert_eq!(touch_msgs.len(), 4);
        assert_eq!(read_i32(&touch_msgs[0].payload, 16).unwrap(), 15 << 8);
        assert_eq!(read_i32(&touch_msgs[0].payload, 20).unwrap(), 30 << 8);
        assert_eq!(read_i32(&touch_msgs[1].payload, 8).unwrap(), 30 << 8);
        assert_eq!(read_i32(&touch_msgs[1].payload, 12).unwrap(), 45 << 8);
        assert_eq!(read_i32(&touch_msgs[3].payload, 8).unwrap(), 20 << 8);
        assert_eq!(read_i32(&touch_msgs[3].payload, 12).unwrap(), 30 << 8);

        // Returning to 1x (120) emits set_destination(-1, -1) + commit, then deduplicates.
        let mut up_1x = Vec::new();
        p.clear();
        put_u32(&mut p, 120);
        encode_wl_message(&mut up_1x, fs_20, WP_FRACTIONAL_SCALE_V1_EVT_PREFERRED_SCALE, &p);
        let (_, _, _, ev_1x) = proxy.process_upstream(&up_1x, Vec::new()).unwrap();
        assert!(matches!(
            ev_1x.as_slice(),
            [WlProxyEvent::ScaleChanged {
                wl_surface_id: 20,
                scale_120: 120,
                global_changed: true,
            }]
        ));
        let vp_reset = parse_all(&proxy.update_surface_viewport(20, 1500, 1200));
        assert_eq!(vp_reset.len(), 2);
        assert_eq!(vp_reset[0].opcode, WP_VIEWPORT_REQ_SET_DESTINATION);
        assert_eq!(read_i32(&vp_reset[0].payload, 0).unwrap(), -1);
        assert_eq!(read_i32(&vp_reset[0].payload, 4).unwrap(), -1);
        assert_eq!(vp_reset[1].opcode, WL_SURFACE_REQ_COMMIT);
        assert!(proxy.update_surface_viewport(20, 1500, 1200).is_empty());

        // Destroying toplevel 20 destroys both child popup 21's and toplevel 20's viewport & fractional_scale.
        let destroy_msgs = parse_all(&proxy.destroy_toplevel(20));
        let destroyed: Vec<(u32, u16)> =
            destroy_msgs.iter().map(|m| (m.obj_id, m.opcode)).collect();
        assert!(destroyed.contains(&(vp_21, WP_VIEWPORT_REQ_DESTROY)));
        assert!(destroyed.contains(&(fs_21, WP_FRACTIONAL_SCALE_V1_REQ_DESTROY)));
        assert!(destroyed.contains(&(vp_20, WP_VIEWPORT_REQ_DESTROY)));
        assert!(destroyed.contains(&(fs_20, WP_FRACTIONAL_SCALE_V1_REQ_DESTROY)));
    }
}
