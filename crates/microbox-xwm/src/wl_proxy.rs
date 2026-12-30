use std::collections::{HashMap, HashSet};
use std::io;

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
pub const XDG_POPUP_EVT_CONFIGURE: u16 = 0;
pub const XDG_POPUP_EVT_POPUP_DONE: u16 = 1;

pub const XDG_TOPLEVEL_REQ_DESTROY: u16 = 0;
pub const XDG_TOPLEVEL_REQ_SET_PARENT: u16 = 1;
pub const XDG_TOPLEVEL_REQ_SET_TITLE: u16 = 2;
pub const XDG_TOPLEVEL_REQ_SET_APP_ID: u16 = 3;
pub const XDG_TOPLEVEL_EVT_CONFIGURE: u16 = 0;
pub const XDG_TOPLEVEL_EVT_CLOSE: u16 = 1;
pub const XDG_TOPLEVEL_STATE_ACTIVATED: u32 = 4;

pub const ZXDG_DECORATION_MANAGER_REQ_DESTROY: u16 = 0;
pub const ZXDG_DECORATION_MANAGER_REQ_GET_TOPLEVEL_DECORATION: u16 = 1;

pub const ZXDG_TOPLEVEL_DECORATION_REQ_DESTROY: u16 = 0;
pub const ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE: u16 = 1;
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

pub const XWM_ID_START: u32 = 0xFD00_0000;
pub const XWM_ID_MAX: u32 = 0xFDFF_FFFF;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WlProxyEvent {
    SurfaceSerial { wl_surface_id: u32, serial: u64 },
    ToplevelConfigure {
        wl_surface_id: u32,
        width: i32,
        height: i32,
        activated: bool,
    },
    ToplevelClose { wl_surface_id: u32 },
    PopupDone { wl_surface_id: u32 },
}

#[derive(Debug, Clone)]
struct PopupState {
    xdg_surface_id: u32,
    xdg_popup_id: u32,
    parent_surface_id: u32,
}

#[derive(Debug, Clone)]
struct ToplevelState {
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    decoration_id: Option<u32>,
    pending_width: i32,
    pending_height: i32,
    pending_activated: bool,
}

/// Transparent Wayland wire pass-through proxy between Xwayland and upstream
/// `microbox-wl-proxy`, handling `xwayland_shell_v1` locally and managing
/// `xdg_wm_base` / `xdg_surface` / `xdg_toplevel` objects in `XWM_ID_START..=XWM_ID_MAX`.
pub struct WlProxyState {
    downstream_buf: Vec<u8>,
    upstream_buf: Vec<u8>,
    next_xwm_id: u32,
    registries: HashSet<u32>,
    injected_registries: HashSet<u32>,
    xwayland_shells: HashSet<u32>,
    xwayland_surfaces: HashMap<u32, u32>,
    unconfigured_surfaces: HashMap<u32, Vec<u8>>,
    xdg_wm_base_id: Option<u32>,
    decoration_manager_id: Option<u32>,
    toplevels_by_surface: HashMap<u32, ToplevelState>,
    popups_by_surface: HashMap<u32, PopupState>,
    xdg_surface_to_surface: HashMap<u32, u32>,
    xdg_toplevel_to_surface: HashMap<u32, u32>,
    xdg_popup_to_surface: HashMap<u32, u32>,
    popup_stack_by_parent: HashMap<u32, Vec<u32>>,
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
            next_xwm_id: XWM_ID_START,
            registries: HashSet::new(),
            injected_registries: HashSet::new(),
            xwayland_shells: HashSet::new(),
            xwayland_surfaces: HashMap::new(),
            unconfigured_surfaces: HashMap::new(),
            xdg_wm_base_id: None,
            decoration_manager_id: None,
            toplevels_by_surface: HashMap::new(),
            popups_by_surface: HashMap::new(),
            xdg_surface_to_surface: HashMap::new(),
            xdg_toplevel_to_surface: HashMap::new(),
            xdg_popup_to_surface: HashMap::new(),
            popup_stack_by_parent: HashMap::new(),
        }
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
                if name == XWAYLAND_SHELL_GLOBAL_NAME {
                    let (_interface, next_off) = read_string(&msg.payload, 4)?;
                    let _version = read_u32(&msg.payload, next_off)?;
                    let new_id = read_u32(&msg.payload, next_off + 4)?;
                    self.xwayland_shells.insert(new_id);
                    continue;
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

    /// Processes bytes received from upstream `microbox-wl-proxy`, returning
    /// `(to_downstream_bytes, synthetic_to_upstream_bytes, events)`.
    pub fn process_upstream(
        &mut self,
        bytes: &[u8],
    ) -> io::Result<(Vec<u8>, Vec<u8>, Vec<WlProxyEvent>)> {
        self.upstream_buf.extend_from_slice(bytes);
        let msgs = parse_wl_messages(&mut self.upstream_buf)?;

        let mut to_downstream = Vec::new();
        let mut synthetic_to_upstream = Vec::new();
        let mut events = Vec::new();

        for msg in msgs {
            if msg.obj_id == WL_DISPLAY_ID && msg.opcode == WL_DISPLAY_EVT_DELETE_ID {
                let deleted_id = read_u32(&msg.payload, 0)?;
                if (XWM_ID_START..=XWM_ID_MAX).contains(&deleted_id) {
                    continue;
                }
                encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
                continue;
            }

            if self.registries.contains(&msg.obj_id) && msg.opcode == WL_REGISTRY_EVT_GLOBAL {
                let name = read_u32(&msg.payload, 0)?;
                let (interface, next_off) = read_string(&msg.payload, 4)?;
                let version = read_u32(&msg.payload, next_off)?;

                encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);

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
                    let id = self.alloc_id();
                    let ver = version.min(5);
                    let mut payload = Vec::new();
                    put_u32(&mut payload, name);
                    put_string(&mut payload, "xdg_wm_base");
                    put_u32(&mut payload, ver);
                    put_u32(&mut payload, id);
                    encode_wl_message(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        WL_REGISTRY_REQ_BIND,
                        &payload,
                    );
                    self.xdg_wm_base_id = Some(id);
                } else if interface == "zxdg_decoration_manager_v1"
                    && self.decoration_manager_id.is_none()
                {
                    let id = self.alloc_id();
                    let ver = version.min(1);
                    let mut payload = Vec::new();
                    put_u32(&mut payload, name);
                    put_string(&mut payload, "zxdg_decoration_manager_v1");
                    put_u32(&mut payload, ver);
                    put_u32(&mut payload, id);
                    encode_wl_message(
                        &mut synthetic_to_upstream,
                        msg.obj_id,
                        WL_REGISTRY_REQ_BIND,
                        &payload,
                    );
                    self.decoration_manager_id = Some(id);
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
                    }

                    if let Some(t) = self.toplevels_by_surface.get(&wl_surface_id) {
                        events.push(WlProxyEvent::ToplevelConfigure {
                            wl_surface_id,
                            width: t.pending_width,
                            height: t.pending_height,
                            activated: t.pending_activated,
                        });
                    }
                }
                continue;
            }

            if let Some(&wl_surface_id) = self.xdg_popup_to_surface.get(&msg.obj_id) {
                match msg.opcode {
                    XDG_POPUP_EVT_CONFIGURE => {}
                    XDG_POPUP_EVT_POPUP_DONE => {
                        events.push(WlProxyEvent::PopupDone { wl_surface_id });
                    }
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
                        let activated = states.chunks_exact(4).any(|chunk| {
                            u32::from_ne_bytes(chunk.try_into().unwrap())
                                == XDG_TOPLEVEL_STATE_ACTIVATED
                        });
                        if let Some(t) = self.toplevels_by_surface.get_mut(&wl_surface_id) {
                            t.pending_width = width;
                            t.pending_height = height;
                            t.pending_activated = activated;
                        }
                    }
                    XDG_TOPLEVEL_EVT_CLOSE => {
                        events.push(WlProxyEvent::ToplevelClose { wl_surface_id });
                    }
                    _ => {}
                }
                continue;
            }

            if (XWM_ID_START..=XWM_ID_MAX).contains(&msg.obj_id) {
                continue;
            }

            encode_wl_message(&mut to_downstream, msg.obj_id, msg.opcode, &msg.payload);
        }

        Ok((to_downstream, synthetic_to_upstream, events))
    }

    /// Creates an `xdg_surface` + `xdg_toplevel` (and optional server-side decoration)
    /// for `wl_surface_id`, returning upstream Wayland wire bytes.
    pub fn create_toplevel(
        &mut self,
        wl_surface_id: u32,
        title: &str,
        app_id: &str,
        parent_surface_id: Option<u32>,
    ) -> Vec<u8> {
        let Some(xdg_wm_base_id) = self.xdg_wm_base_id else {
            return Vec::new();
        };
        if self.toplevels_by_surface.contains_key(&wl_surface_id)
            || self.popups_by_surface.contains_key(&wl_surface_id)
        {
            return Vec::new();
        }

        let xdg_surface_id = self.alloc_id();
        let xdg_toplevel_id = self.alloc_id();
        let mut out = Vec::new();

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
            put_u32(&mut payload, ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE);
            encode_wl_message(
                &mut out,
                deco_id,
                ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE,
                &payload,
            );
            deco_id
        });

        payload.clear();
        put_string(&mut payload, title);
        encode_wl_message(&mut out, xdg_toplevel_id, XDG_TOPLEVEL_REQ_SET_TITLE, &payload);

        payload.clear();
        put_string(&mut payload, app_id);
        encode_wl_message(
            &mut out,
            xdg_toplevel_id,
            XDG_TOPLEVEL_REQ_SET_APP_ID,
            &payload,
        );

        if let Some(parent_surf) = parent_surface_id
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

    /// Creates an `xdg_positioner` + `xdg_surface` + `xdg_popup` anchored to
    /// `parent_surface_id`, immediately destroys the `xdg_positioner`, and
    /// commits `wl_surface_id`.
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
        else {
            return Vec::new();
        };

        let positioner_id = self.alloc_id();
        let xdg_surface_id = self.alloc_id();
        let xdg_popup_id = self.alloc_id();
        let mut out = Vec::new();
        let mut payload = Vec::with_capacity(16);

        // 1. xdg_wm_base.create_positioner(positioner_id)
        put_u32(&mut payload, positioner_id);
        encode_wl_message(
            &mut out,
            xdg_wm_base_id,
            XDG_WM_BASE_REQ_CREATE_POSITIONER,
            &payload,
        );

        // 2. xdg_positioner.set_size(width.max(1), height.max(1))
        payload.clear();
        put_i32(&mut payload, width.max(1));
        put_i32(&mut payload, height.max(1));
        encode_wl_message(&mut out, positioner_id, XDG_POSITIONER_REQ_SET_SIZE, &payload);

        // 3. xdg_positioner.set_anchor_rect(rel_x, rel_y, 1, 1)
        payload.clear();
        put_i32(&mut payload, rel_x);
        put_i32(&mut payload, rel_y);
        put_i32(&mut payload, 1);
        put_i32(&mut payload, 1);
        encode_wl_message(
            &mut out,
            positioner_id,
            XDG_POSITIONER_REQ_SET_ANCHOR_RECT,
            &payload,
        );

        // 4. xdg_positioner.set_anchor(TOP_LEFT)
        payload.clear();
        put_u32(&mut payload, XDG_POSITIONER_ANCHOR_TOP_LEFT);
        encode_wl_message(&mut out, positioner_id, XDG_POSITIONER_REQ_SET_ANCHOR, &payload);

        // 5. xdg_positioner.set_gravity(BOTTOM_RIGHT)
        payload.clear();
        put_u32(&mut payload, XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT);
        encode_wl_message(&mut out, positioner_id, XDG_POSITIONER_REQ_SET_GRAVITY, &payload);

        // 6. xdg_positioner.set_constraint_adjustment(SLIDE_FLIP)
        payload.clear();
        put_u32(&mut payload, XDG_POSITIONER_CONSTRAINT_SLIDE_FLIP);
        encode_wl_message(
            &mut out,
            positioner_id,
            XDG_POSITIONER_REQ_SET_CONSTRAINT_ADJUSTMENT,
            &payload,
        );

        // 7. xdg_wm_base.get_xdg_surface(xdg_surface_id, wl_surface_id)
        payload.clear();
        put_u32(&mut payload, xdg_surface_id);
        put_u32(&mut payload, wl_surface_id);
        encode_wl_message(
            &mut out,
            xdg_wm_base_id,
            XDG_WM_BASE_REQ_GET_XDG_SURFACE,
            &payload,
        );

        // 8. xdg_surface.get_popup(xdg_popup_id, parent_xdg_surface_id, positioner_id)
        payload.clear();
        put_u32(&mut payload, xdg_popup_id);
        put_u32(&mut payload, parent_xdg_surface_id);
        put_u32(&mut payload, positioner_id);
        encode_wl_message(&mut out, xdg_surface_id, XDG_SURFACE_REQ_GET_POPUP, &payload);

        // 9. xdg_positioner.destroy()
        encode_wl_message(&mut out, positioner_id, XDG_POSITIONER_REQ_DESTROY, &[]);

        // 10. wl_surface.commit()
        encode_wl_message(&mut out, wl_surface_id, WL_SURFACE_REQ_COMMIT, &[]);

        self.popups_by_surface.insert(
            wl_surface_id,
            PopupState {
                xdg_surface_id,
                xdg_popup_id,
                parent_surface_id,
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

        out
    }

    fn cleanup_popup_surface(&mut self, sid: u32, out: &mut Vec<u8>) {
        self.unconfigured_surfaces.remove(&sid);
        if let Some(popup) = self.popups_by_surface.remove(&sid) {
            self.xdg_surface_to_surface.remove(&popup.xdg_surface_id);
            self.xdg_popup_to_surface.remove(&popup.xdg_popup_id);
            encode_wl_message(out, popup.xdg_popup_id, XDG_POPUP_REQ_DESTROY, &[]);
            encode_wl_message(out, popup.xdg_surface_id, XDG_SURFACE_REQ_DESTROY, &[]);
        }
    }

    /// Destroys `wl_surface_id`'s popup and any newer sibling popups stacked above
    /// it on the same parent toplevel in strict reverse LIFO order.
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
            self.cleanup_popup_surface(sid, &mut out);
        }
        out
    }

    /// Destroys any remaining child popups (LIFO), decoration (if any),
    /// `xdg_toplevel`, and `xdg_surface` for `wl_surface_id`.
    pub fn destroy_toplevel(&mut self, wl_surface_id: u32) -> Vec<u8> {
        self.unconfigured_surfaces.remove(&wl_surface_id);
        let Some(state) = self.toplevels_by_surface.remove(&wl_surface_id) else {
            return Vec::new();
        };
        self.xdg_surface_to_surface.remove(&state.xdg_surface_id);
        self.xdg_toplevel_to_surface.remove(&state.xdg_toplevel_id);

        let mut out = Vec::new();
        if let Some(children) = self.popup_stack_by_parent.remove(&wl_surface_id) {
            for child_sid in children.into_iter().rev() {
                self.cleanup_popup_surface(child_sid, &mut out);
            }
        }
        if let Some(deco_id) = state.decoration_id {
            encode_wl_message(&mut out, deco_id, ZXDG_TOPLEVEL_DECORATION_REQ_DESTROY, &[]);
        }
        encode_wl_message(&mut out, state.xdg_toplevel_id, XDG_TOPLEVEL_REQ_DESTROY, &[]);
        encode_wl_message(&mut out, state.xdg_surface_id, XDG_SURFACE_REQ_DESTROY, &[]);
        out
    }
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

        let (to_down, syn_up, events) = proxy.process_upstream(&up).unwrap();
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
        assert_eq!(
            events,
            vec![WlProxyEvent::SurfaceSerial {
                wl_surface_id: 20,
                serial: 0x1122_3344_5566_7788,
            }]
        );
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
        let (_, syn_up, _) = proxy.process_upstream(&up).unwrap();
        let syn_up_msgs = parse_all(&syn_up);
        let xdg_wm_base_id = read_u32(
            &syn_up_msgs[0].payload,
            read_string(&syn_up_msgs[0].payload, 4).unwrap().1 + 4,
        )
        .unwrap();

        // Create toplevel for wl_surface#20 (with unmapped parent 999 omitted)
        let create_bytes = proxy.create_toplevel(20, "xterm", "XTerm", Some(999));
        let create_msgs = parse_all(&create_bytes);
        assert_eq!(create_msgs.len(), 7);
        assert_eq!(create_msgs[0].obj_id, xdg_wm_base_id);
        assert_eq!(create_msgs[0].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        let xdg_surface_id = read_u32(&create_msgs[0].payload, 0).unwrap();
        assert_eq!(read_u32(&create_msgs[0].payload, 4).unwrap(), 20);

        assert_eq!(create_msgs[1].obj_id, xdg_surface_id);
        assert_eq!(create_msgs[1].opcode, XDG_SURFACE_REQ_GET_TOPLEVEL);
        let xdg_toplevel_id = read_u32(&create_msgs[1].payload, 0).unwrap();

        assert_eq!(
            create_msgs[2].opcode,
            ZXDG_DECORATION_MANAGER_REQ_GET_TOPLEVEL_DECORATION
        );
        let deco_id = read_u32(&create_msgs[2].payload, 0).unwrap();
        assert_eq!(read_u32(&create_msgs[2].payload, 4).unwrap(), xdg_toplevel_id);

        assert_eq!(create_msgs[3].obj_id, deco_id);
        assert_eq!(create_msgs[3].opcode, ZXDG_TOPLEVEL_DECORATION_REQ_SET_MODE);
        assert_eq!(
            read_u32(&create_msgs[3].payload, 0).unwrap(),
            ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE
        );

        assert_eq!(create_msgs[4].obj_id, xdg_toplevel_id);
        assert_eq!(create_msgs[4].opcode, XDG_TOPLEVEL_REQ_SET_TITLE);
        assert_eq!(read_string(&create_msgs[4].payload, 0).unwrap().0, "xterm");

        assert_eq!(create_msgs[5].obj_id, xdg_toplevel_id);
        assert_eq!(create_msgs[5].opcode, XDG_TOPLEVEL_REQ_SET_APP_ID);
        assert_eq!(read_string(&create_msgs[5].payload, 0).unwrap().0, "XTerm");

        assert_eq!(create_msgs[6].obj_id, 20);
        assert_eq!(create_msgs[6].opcode, WL_SURFACE_REQ_COMMIT);

        // Child toplevel with mapped parent 20 includes set_parent
        let child_bytes = proxy.create_toplevel(21, "Dialog", "XTerm", Some(20));
        let child_msgs = parse_all(&child_bytes);
        assert_eq!(child_msgs.len(), 8);
        assert_eq!(child_msgs[6].opcode, XDG_TOPLEVEL_REQ_SET_PARENT);
        assert_eq!(read_u32(&child_msgs[6].payload, 0).unwrap(), xdg_toplevel_id);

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

        let (to_down, syn_up, events) = proxy.process_upstream(&up_ev).unwrap();
        assert_eq!(
            events,
            vec![
                WlProxyEvent::ToplevelConfigure {
                    wl_surface_id: 20,
                    width: 800,
                    height: 600,
                    activated: true,
                },
                WlProxyEvent::ToplevelClose { wl_surface_id: 20 },
            ]
        );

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
        proxy.process_upstream(&init_up).unwrap();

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
        let create_bytes = proxy.create_toplevel(20, "App", "app", None);
        let create_msgs = parse_all(&create_bytes);
        let xdg_surface_id = read_u32(&create_msgs[0].payload, 0).unwrap();

        let mut cfg = Vec::new();
        p.clear();
        put_u32(&mut p, 99);
        encode_wl_message(&mut cfg, xdg_surface_id, XDG_SURFACE_EVT_CONFIGURE, &p);

        let (to_down, syn_up, events) = proxy.process_upstream(&cfg).unwrap();
        assert!(to_down.is_empty());
        assert_eq!(
            events,
            vec![WlProxyEvent::ToplevelConfigure {
                wl_surface_id: 20,
                width: 0,
                height: 0,
                activated: false,
            }]
        );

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
        let (_, syn_up, _) = proxy.process_upstream(&up).unwrap();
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

        let create_bytes = proxy.create_toplevel(parent_surface_id, "Parent", "app", None);
        let create_msgs = parse_all(&create_bytes);
        let parent_xdg_surface_id = read_u32(&create_msgs[0].payload, 0).unwrap();
        let parent_xdg_toplevel_id = read_u32(&create_msgs[1].payload, 0).unwrap();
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
        assert!(proxy.create_toplevel(21, "Nope", "app", None).is_empty());
        assert!(proxy.create_popup(21, 20, 0, 0, 10, 10).is_empty());

        let msgs = parse_all(&popup_bytes);
        assert_eq!(msgs.len(), 10);

        assert_eq!(msgs[0].obj_id, xdg_wm_base_id);
        assert_eq!(msgs[0].opcode, XDG_WM_BASE_REQ_CREATE_POSITIONER);
        let positioner_id = read_u32(&msgs[0].payload, 0).unwrap();

        assert_eq!(msgs[1].obj_id, positioner_id);
        assert_eq!(msgs[1].opcode, XDG_POSITIONER_REQ_SET_SIZE);
        assert_eq!(read_i32(&msgs[1].payload, 0).unwrap(), 200);
        assert_eq!(read_i32(&msgs[1].payload, 4).unwrap(), 300);

        assert_eq!(msgs[2].obj_id, positioner_id);
        assert_eq!(msgs[2].opcode, XDG_POSITIONER_REQ_SET_ANCHOR_RECT);
        assert_eq!(read_i32(&msgs[2].payload, 0).unwrap(), 100);
        assert_eq!(read_i32(&msgs[2].payload, 4).unwrap(), 50);
        assert_eq!(read_i32(&msgs[2].payload, 8).unwrap(), 1);
        assert_eq!(read_i32(&msgs[2].payload, 12).unwrap(), 1);

        assert_eq!(msgs[3].obj_id, positioner_id);
        assert_eq!(msgs[3].opcode, XDG_POSITIONER_REQ_SET_ANCHOR);
        assert_eq!(
            read_u32(&msgs[3].payload, 0).unwrap(),
            XDG_POSITIONER_ANCHOR_TOP_LEFT
        );

        assert_eq!(msgs[4].obj_id, positioner_id);
        assert_eq!(msgs[4].opcode, XDG_POSITIONER_REQ_SET_GRAVITY);
        assert_eq!(
            read_u32(&msgs[4].payload, 0).unwrap(),
            XDG_POSITIONER_GRAVITY_BOTTOM_RIGHT
        );

        assert_eq!(msgs[5].obj_id, positioner_id);
        assert_eq!(msgs[5].opcode, XDG_POSITIONER_REQ_SET_CONSTRAINT_ADJUSTMENT);
        assert_eq!(
            read_u32(&msgs[5].payload, 0).unwrap(),
            XDG_POSITIONER_CONSTRAINT_SLIDE_FLIP
        );

        assert_eq!(msgs[6].obj_id, xdg_wm_base_id);
        assert_eq!(msgs[6].opcode, XDG_WM_BASE_REQ_GET_XDG_SURFACE);
        let xdg_surface_id = read_u32(&msgs[6].payload, 0).unwrap();
        assert_eq!(read_u32(&msgs[6].payload, 4).unwrap(), 21);

        assert_eq!(msgs[7].obj_id, xdg_surface_id);
        assert_eq!(msgs[7].opcode, XDG_SURFACE_REQ_GET_POPUP);
        let xdg_popup_id = read_u32(&msgs[7].payload, 0).unwrap();
        assert_eq!(read_u32(&msgs[7].payload, 4).unwrap(), parent_xdg_surface_id);
        assert_eq!(read_u32(&msgs[7].payload, 8).unwrap(), positioner_id);

        assert_eq!(msgs[8].obj_id, positioner_id);
        assert_eq!(msgs[8].opcode, XDG_POSITIONER_REQ_DESTROY);

        assert_eq!(msgs[9].obj_id, 21);
        assert_eq!(msgs[9].opcode, WL_SURFACE_REQ_COMMIT);

        // Upstream xdg_popup.configure + xdg_surface.configure flushes queued attach+commit
        // without emitting ToplevelConfigure, and xdg_popup.popup_done emits PopupDone.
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

        let (to_down, syn_up, events) = proxy.process_upstream(&up).unwrap();
        assert!(to_down.is_empty());
        assert_eq!(events, vec![WlProxyEvent::PopupDone { wl_surface_id: 21 }]);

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
        let surf21 = read_u32(&msgs21[6].payload, 0).unwrap();
        let popup21 = read_u32(&msgs21[7].payload, 0).unwrap();

        let msgs22 = parse_all(&proxy.create_popup(22, 20, 20, 20, 100, 100));
        let surf22 = read_u32(&msgs22[6].payload, 0).unwrap();
        let popup22 = read_u32(&msgs22[7].payload, 0).unwrap();

        let msgs23 = parse_all(&proxy.create_popup(23, 20, 30, 30, 100, 100));
        let surf23 = read_u32(&msgs23[6].payload, 0).unwrap();
        let popup23 = read_u32(&msgs23[7].payload, 0).unwrap();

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
        let surf24 = read_u32(&msgs24[6].payload, 0).unwrap();
        let popup24 = read_u32(&msgs24[7].payload, 0).unwrap();
        assert_eq!(read_i32(&msgs24[1].payload, 0).unwrap(), 1);
        assert_eq!(read_i32(&msgs24[1].payload, 4).unwrap(), 1);

        let msgs25 = parse_all(&proxy.create_popup(25, 20, 5, 5, 50, 50));
        let surf25 = read_u32(&msgs25[6].payload, 0).unwrap();
        let popup25 = read_u32(&msgs25[7].payload, 0).unwrap();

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
}
