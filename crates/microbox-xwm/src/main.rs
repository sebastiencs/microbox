use std::collections::{HashMap, VecDeque};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::rc::Rc;
use std::time::{Duration, Instant};

use microbox_xwm::wl_proxy::{SelectionKind, WlProxyEvent, WlProxyState};
use microbox_xwm::x11_wm::{ClipboardIoAction, MAX_CLIPBOARD_BYTES, PendingX11Paste, X11Wm};
use tema_runner::io_uring::model::{IoUringAction, IoUringState};
use tema_runner::io_uring::ring::{
    PollCompleted, ReadWriteCompleted, RecvmsgCompleted, SendmsgCompleted,
};
use tema_runner::{
    DefaultShutdown, Dispatcher, Model, ModelAction, ModelFailure, Redispatcher, Runner,
    RunnerState, ShutdownReason,
};
use x11rb::rust_connection::{DefaultStream, RustConnection};

const XWAYLAND_BIN: &str = "/usr/bin/Xwayland";
const HOST_USR_DIR: &str = "/run/host-usr";
const INTERNAL_WL_SOCK_NAME: &str = "microbox-xwm-wl.sock";
const DEFAULT_RUNTIME_DIR: &str = "/run/user/1000";

#[derive(Debug, PartialEq, Eq)]
struct Args {
    upstream: PathBuf,
    display: u32,
    listen_fds: Vec<RawFd>,
}

fn parse_fd(val: &str, flag: &str) -> Result<RawFd, String> {
    let fd: RawFd = val
        .parse()
        .map_err(|_| format!("invalid {flag} '{val}': expected integer >= 3"))?;
    if fd < 3 {
        return Err(format!("invalid {flag} '{fd}': must be >= 3"));
    }
    Ok(fd)
}

fn parse_display(val: &str) -> Result<u32, String> {
    let trimmed = val.strip_prefix(':').unwrap_or(val);
    if trimmed.is_empty() {
        return Err("invalid --display '': expected integer display number".to_string());
    }
    trimmed
        .parse::<u32>()
        .map_err(|_| format!("invalid --display '{val}': expected unsigned integer"))
}

fn parse_args_from<I, S>(args: I) -> Result<Args, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut args = args.into_iter().map(Into::into);
    let _program = args.next();

    let mut upstream: Option<PathBuf> = None;
    let mut display: u32 = 0;
    let mut listen_fds: Vec<RawFd> = Vec::new();

    while let Some(arg) = args.next() {
        let s = arg.to_string_lossy();
        if s == "--upstream" {
            let val = args
                .next()
                .ok_or_else(|| "--upstream requires a path argument".to_string())?;
            if val.is_empty() {
                return Err("--upstream requires a non-empty path".to_string());
            }
            upstream = Some(PathBuf::from(val));
        } else if let Some(rest) = s.strip_prefix("--upstream=") {
            if rest.is_empty() {
                return Err("--upstream= requires a non-empty path".to_string());
            }
            upstream = Some(PathBuf::from(rest));
        } else if s == "--display" {
            let val = args
                .next()
                .ok_or_else(|| "--display requires a display number".to_string())?;
            display = parse_display(&val.to_string_lossy())?;
        } else if let Some(rest) = s.strip_prefix("--display=") {
            display = parse_display(rest)?;
        } else if s == "-listenfd" || s == "--listenfd" {
            let flag = s.as_ref();
            let val = args
                .next()
                .ok_or_else(|| format!("{flag} requires a file descriptor argument"))?;
            let fd = parse_fd(&val.to_string_lossy(), flag)?;
            if !listen_fds.contains(&fd) {
                listen_fds.push(fd);
            }
        } else if let Some(rest) = s.strip_prefix("--listenfd=") {
            let fd = parse_fd(rest, "--listenfd=")?;
            if !listen_fds.contains(&fd) {
                listen_fds.push(fd);
            }
        } else if let Some(rest) = s.strip_prefix("-listenfd=") {
            let fd = parse_fd(rest, "-listenfd=")?;
            if !listen_fds.contains(&fd) {
                listen_fds.push(fd);
            }
        } else {
            return Err(format!("unexpected argument: {s}"));
        }
    }

    let upstream = upstream.ok_or_else(|| "missing required --upstream <path>".to_string())?;
    Ok(Args {
        upstream,
        display,
        listen_fds,
    })
}

#[derive(Clone, Copy, Debug)]
enum Direction {
    Upstream,
    Downstream,
}

/// Serializes `IoUringAction::Sendmsg` per direction and queues `SCM_RIGHTS`
/// file descriptors across empty forwarded chunks so 0-byte `Sendmsg` is never issued.
struct DirectionTx {
    fd: RawFd,
    out_queue: VecDeque<(Vec<u8>, Vec<Rc<OwnedFd>>)>,
    pending_fds: Vec<Rc<OwnedFd>>,
    send_in_flight: bool,
}

impl DirectionTx {
    fn new(fd: RawFd) -> Self {
        Self {
            fd,
            out_queue: VecDeque::new(),
            pending_fds: Vec::new(),
            send_in_flight: false,
        }
    }

    fn enqueue(
        &mut self,
        dir: Direction,
        bytes: Vec<u8>,
        fds: Vec<Rc<OwnedFd>>,
        dispatcher: &mut Dispatcher<XwmState>,
    ) {
        if !fds.is_empty() {
            self.pending_fds.extend(fds);
        }
        if bytes.is_empty() {
            return;
        }
        let attached_fds = std::mem::take(&mut self.pending_fds);
        self.out_queue.push_back((bytes, attached_fds));
        self.maybe_flush(dir, dispatcher);
    }

    fn maybe_flush(&mut self, dir: Direction, dispatcher: &mut Dispatcher<XwmState>) {
        if self.send_in_flight {
            return;
        }
        let Some((bytes, fds)) = self.out_queue.pop_front() else {
            return;
        };
        self.send_in_flight = true;
        dispatcher.dispatch(IoUringAction::Sendmsg {
            id: None,
            fd: self.fd,
            buffer: bytes.into_boxed_slice(),
            fds,
            dispatch_to: Redispatcher::to::<XwmModel>(move |res| XwmAction::SendmsgDone {
                dir,
                res,
            }),
        });
    }

    fn on_sendmsg_done(&mut self, dir: Direction, dispatcher: &mut Dispatcher<XwmState>) {
        self.send_in_flight = false;
        self.maybe_flush(dir, dispatcher);
    }
}

struct ClipReadTransfer {
    read_fd: OwnedFd,
    buf: Vec<u8>,
    paste: PendingX11Paste,
}

struct ClipWriteTransfer {
    write_fd: OwnedFd,
    data: Vec<u8>,
    offset: usize,
}

struct XwmState {
    _upstream_stream: UnixStream,
    _downstream_stream: UnixStream,
    display_r: OwnedFd,
    wm_stream: Option<UnixStream>,
    wl_proxy: WlProxyState,
    x11_wm: Option<X11Wm<RustConnection<DefaultStream>>>,
    upstream_tx: DirectionTx,
    downstream_tx: DirectionTx,
    pending_surface_serials: Vec<(u32, u64)>,
    next_clip_id: u64,
    clip_reads: HashMap<u64, ClipReadTransfer>,
    clip_writes: HashMap<u64, ClipWriteTransfer>,
}

impl RunnerState for XwmState {
    type Shutdown = DefaultShutdown;
}

enum XwmAction {
    Start,
    UpstreamRecv(io::Result<RecvmsgCompleted>),
    DownstreamRecv(io::Result<RecvmsgCompleted>),
    SendmsgDone {
        dir: Direction,
        res: io::Result<SendmsgCompleted>,
    },
    DisplayReady(io::Result<ReadWriteCompleted>),
    X11Poll(io::Result<PollCompleted>),
    ClipRead {
        id: u64,
        res: io::Result<ReadWriteCompleted>,
    },
    ClipWritePoll {
        id: u64,
        res: io::Result<PollCompleted>,
    },
}

impl ModelAction for XwmAction {}

struct XwmModel;

impl XwmModel {
    fn arm_recvmsg(
        fd: RawFd,
        map: fn(io::Result<RecvmsgCompleted>) -> XwmAction,
        dispatcher: &mut Dispatcher<XwmState>,
    ) {
        dispatcher.dispatch(IoUringAction::Recvmsg {
            id: None,
            fd,
            dispatch_to: Redispatcher::to::<XwmModel>(map),
        });
    }

    fn handle_wl_events(
        state: &mut XwmState,
        events: Vec<WlProxyEvent>,
        dispatcher: &mut Dispatcher<XwmState>,
    ) {
        for event in events {
            match event {
                WlProxyEvent::SurfaceSerial {
                    wl_surface_id,
                    serial,
                } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        let bytes = x11_wm.on_wl_surface_serial(
                            wl_surface_id,
                            serial,
                            &mut state.wl_proxy,
                        );
                        if !bytes.is_empty() {
                            state.upstream_tx.enqueue(
                                Direction::Upstream,
                                bytes,
                                Vec::new(),
                                dispatcher,
                            );
                        }
                    } else {
                        state.pending_surface_serials.push((wl_surface_id, serial));
                    }
                }
                WlProxyEvent::ToplevelConfigure {
                    wl_surface_id,
                    width,
                    height,
                    activated,
                    fullscreen,
                } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_toplevel_configure(
                            wl_surface_id,
                            width,
                            height,
                            activated,
                            fullscreen,
                        );
                    }
                }
                WlProxyEvent::ToplevelClose { wl_surface_id } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_toplevel_close(wl_surface_id);
                    }
                }
                WlProxyEvent::PopupConfigure {
                    wl_surface_id,
                    x,
                    y,
                    width,
                    height,
                } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_popup_configure(wl_surface_id, x, y, width, height);
                    }
                }
                WlProxyEvent::PopupDone { wl_surface_id } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_popup_done(wl_surface_id);
                    }
                }
                WlProxyEvent::PointerEnter { wl_surface_id }
                | WlProxyEvent::TouchDown { wl_surface_id } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_surface_pointer_enter(wl_surface_id);
                    }
                }
                WlProxyEvent::ScaleChanged {
                    wl_surface_id,
                    scale_120,
                    global_changed,
                } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        if global_changed {
                            x11_wm.set_dpi_scale(scale_120);
                        }
                        let vp_bytes =
                            x11_wm.on_surface_scale_changed(wl_surface_id, &mut state.wl_proxy);
                        if !vp_bytes.is_empty() {
                            state.upstream_tx.enqueue(
                                Direction::Upstream,
                                vp_bytes,
                                Vec::new(),
                                dispatcher,
                            );
                        }
                    }
                }
                WlProxyEvent::SelectionOffer { kind, mime_types } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_wayland_selection_offer(kind, mime_types);
                    }
                }
                WlProxyEvent::SelectionCleared { kind } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_wayland_selection_cleared(kind);
                    }
                }
                WlProxyEvent::DataSourceSend {
                    kind,
                    mime_type,
                    fd,
                } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_wayland_data_source_send(kind, &mime_type, fd);
                        match x11_wm.drain_events(&mut state.wl_proxy) {
                            Ok(up) => {
                                if !up.is_empty() {
                                    state.upstream_tx.enqueue(
                                        Direction::Upstream,
                                        up,
                                        Vec::new(),
                                        dispatcher,
                                    );
                                }
                            }
                            Err(err) => {
                                eprintln!("microbox-xwm: X11 event error: {err}");
                                dispatcher.request_shutdown(ShutdownReason::Quit);
                            }
                        }
                    }
                }
                WlProxyEvent::DataSourceCancelled { kind } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.on_wayland_data_source_cancelled(kind);
                    }
                }
                WlProxyEvent::DndEnter {
                    wl_surface_id,
                    serial,
                    x,
                    y,
                    mime_types,
                    source_actions,
                } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        match x11_wm.handle_wayland_dnd_enter(
                            &mut state.wl_proxy,
                            wl_surface_id,
                            serial,
                            x,
                            y,
                            mime_types,
                            source_actions,
                        ) {
                            Ok(bytes) if !bytes.is_empty() => {
                                state.upstream_tx.enqueue(
                                    Direction::Upstream,
                                    bytes,
                                    Vec::new(),
                                    dispatcher,
                                );
                            }
                            Ok(_) => {}
                            Err(err) => {
                                eprintln!("microbox-xwm: X11 DnD enter error: {err}");
                                dispatcher.request_shutdown(ShutdownReason::Quit);
                            }
                        }
                    }
                }
                WlProxyEvent::DndSourceActions { source_actions } => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        x11_wm.handle_wayland_dnd_source_actions(source_actions);
                    }
                }
                WlProxyEvent::DndMotion { time, x, y } => {
                    if let Some(ref mut x11_wm) = state.x11_wm
                        && let Err(err) = x11_wm.handle_wayland_dnd_motion(time, x, y)
                    {
                        eprintln!("microbox-xwm: X11 DnD motion error: {err}");
                        dispatcher.request_shutdown(ShutdownReason::Quit);
                    }
                }
                WlProxyEvent::DndLeave => {
                    if let Some(ref mut x11_wm) = state.x11_wm
                        && let Err(err) = x11_wm.handle_wayland_dnd_leave()
                    {
                        eprintln!("microbox-xwm: X11 DnD leave error: {err}");
                        dispatcher.request_shutdown(ShutdownReason::Quit);
                    }
                }
                WlProxyEvent::DndDrop => {
                    if let Some(ref mut x11_wm) = state.x11_wm {
                        match x11_wm.handle_wayland_dnd_drop(&mut state.wl_proxy) {
                            Ok(bytes) if !bytes.is_empty() => {
                                state.upstream_tx.enqueue(
                                    Direction::Upstream,
                                    bytes,
                                    Vec::new(),
                                    dispatcher,
                                );
                            }
                            Ok(_) => {}
                            Err(err) => {
                                eprintln!("microbox-xwm: X11 DnD drop error: {err}");
                                dispatcher.request_shutdown(ShutdownReason::Quit);
                            }
                        }
                    }
                }
            }
        }
        Self::drain_clipboard_actions(state, dispatcher);
    }

    fn start_x11_paste_from_wayland(
        state: &mut XwmState,
        bytes: Option<Vec<u8>>,
        paste: PendingX11Paste,
        dispatcher: &mut Dispatcher<XwmState>,
    ) {
        let Some(bytes) = bytes else {
            if let Some(ref mut x11_wm) = state.x11_wm {
                x11_wm.complete_x11_paste(paste, None);
            }
            return;
        };
        let Ok((read_fd, write_fd)) = create_cloexec_pipe() else {
            if let Some(ref mut x11_wm) = state.x11_wm {
                x11_wm.complete_x11_paste(paste, None);
            }
            return;
        };
        state.upstream_tx.enqueue(
            Direction::Upstream,
            bytes,
            vec![Rc::new(write_fd)],
            dispatcher,
        );
        let id = state.next_clip_id;
        state.next_clip_id += 1;
        let raw_read_fd = read_fd.as_raw_fd();
        state.clip_reads.insert(
            id,
            ClipReadTransfer {
                read_fd,
                buf: Vec::new(),
                paste,
            },
        );
        dispatcher.dispatch(IoUringAction::ReadSome {
            id: None,
            fd: raw_read_fd,
            offset: 0,
            length: 65536,
            dispatch_to: Redispatcher::to::<XwmModel>(move |res| XwmAction::ClipRead { id, res }),
        });
    }

    fn drain_clipboard_actions(state: &mut XwmState, dispatcher: &mut Dispatcher<XwmState>) {
        let actions = match state.x11_wm.as_mut() {
            Some(x11_wm) => x11_wm.take_clipboard_actions(),
            None => return,
        };
        for action in actions {
            match action {
                ClipboardIoAction::ReceiveFromWayland {
                    kind,
                    mime_type,
                    paste,
                } => {
                    let bytes = state.wl_proxy.receive_selection(kind, &mime_type);
                    Self::start_x11_paste_from_wayland(state, bytes, paste, dispatcher);
                }
                ClipboardIoAction::ReceiveDndFromWayland { mime_type, paste } => {
                    let bytes = state.wl_proxy.receive_dnd_offer(&mime_type);
                    Self::start_x11_paste_from_wayland(state, bytes, paste, dispatcher);
                }
                ClipboardIoAction::WriteToWayland { fd, data } => {
                    if data.is_empty() || !set_nonblocking(fd.as_raw_fd()) {
                        drop(fd);
                        continue;
                    }
                    let id = state.next_clip_id;
                    state.next_clip_id += 1;
                    state.clip_writes.insert(
                        id,
                        ClipWriteTransfer {
                            write_fd: fd,
                            data,
                            offset: 0,
                        },
                    );
                    Self::drive_clip_write(state, id, dispatcher);
                }
            }
        }
    }

    fn drive_clip_write(state: &mut XwmState, id: u64, dispatcher: &mut Dispatcher<XwmState>) {
        let Some(transfer) = state.clip_writes.get_mut(&id) else {
            return;
        };
        let raw_fd = transfer.write_fd.as_raw_fd();
        loop {
            if transfer.offset >= transfer.data.len() {
                state.clip_writes.remove(&id);
                return;
            }
            let remaining = &transfer.data[transfer.offset..];
            let rc = unsafe {
                libc::write(
                    raw_fd,
                    remaining.as_ptr().cast::<libc::c_void>(),
                    remaining.len(),
                )
            };
            if rc > 0 {
                transfer.offset += rc as usize;
                if transfer.offset >= transfer.data.len() {
                    state.clip_writes.remove(&id);
                    return;
                }
            } else if rc == 0 {
                state.clip_writes.remove(&id);
                return;
            } else {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => {
                        dispatcher.dispatch(IoUringAction::PollOut {
                            id: None,
                            fd: raw_fd,
                            dispatch_to: Redispatcher::to::<XwmModel>(move |res| {
                                XwmAction::ClipWritePoll { id, res }
                            }),
                        });
                        return;
                    }
                    _ => {
                        state.clip_writes.remove(&id);
                        return;
                    }
                }
            }
        }
    }

    fn init_x11_wm(state: &mut XwmState, dispatcher: &mut Dispatcher<XwmState>) -> Result<(), String> {
        let wm_stream = state
            .wm_stream
            .take()
            .ok_or_else(|| "X11 WM stream already consumed".to_string())?;
        let (stream, _) = DefaultStream::from_unix_stream(wm_stream)
            .map_err(|e| format!("DefaultStream::from_unix_stream failed: {e}"))?;
        let conn = RustConnection::connect_to_stream(stream, 0)
            .map_err(|e| format!("RustConnection::connect_to_stream failed: {e}"))?;
        let mut x11_wm = X11Wm::init(conn, 0)?;

        let pending = std::mem::take(&mut state.pending_surface_serials);
        for (wl_surface_id, serial) in pending {
            let bytes = x11_wm.on_wl_surface_serial(wl_surface_id, serial, &mut state.wl_proxy);
            if !bytes.is_empty() {
                state.upstream_tx.enqueue(
                    Direction::Upstream,
                    bytes,
                    Vec::new(),
                    dispatcher,
                );
            }
        }

        let initial_up = x11_wm.drain_events(&mut state.wl_proxy)?;
        if !initial_up.is_empty() {
            state.upstream_tx.enqueue(
                Direction::Upstream,
                initial_up,
                Vec::new(),
                dispatcher,
            );
        }

        for kind in [SelectionKind::Clipboard, SelectionKind::Primary] {
            if let Some(mimes) = state.wl_proxy.current_selection_mimes(kind) {
                x11_wm.on_wayland_selection_offer(kind, mimes);
            }
        }

        let x11_fd = x11_wm.conn().stream().as_raw_fd();
        state.x11_wm = Some(x11_wm);
        Self::drain_clipboard_actions(state, dispatcher);

        // IoUringAction::Poll uses IORING_POLL_ADD_MULTI (multishot) and stays armed
        // across completions, so submit it exactly once.
        dispatcher.dispatch(IoUringAction::Poll {
            id: None,
            fd: x11_fd,
            dispatch_to: Redispatcher::to::<XwmModel>(XwmAction::X11Poll),
        });

        Ok(())
    }
}

impl Model for XwmModel {
    type State = XwmState;
    type Action = XwmAction;
    const START: Option<Self::Action> = Some(XwmAction::Start);

    fn process(
        &mut self,
        state: &mut XwmState,
        action: XwmAction,
        dispatcher: &mut Dispatcher<XwmState>,
    ) -> Result<(), ModelFailure> {
        match action {
            XwmAction::Start => {
                Self::arm_recvmsg(state.upstream_tx.fd, XwmAction::UpstreamRecv, dispatcher);
                Self::arm_recvmsg(state.downstream_tx.fd, XwmAction::DownstreamRecv, dispatcher);
                dispatcher.dispatch(IoUringAction::ReadSome {
                    id: None,
                    fd: state.display_r.as_raw_fd(),
                    offset: 0,
                    length: 64,
                    dispatch_to: Redispatcher::to::<XwmModel>(XwmAction::DisplayReady),
                });
            }
            XwmAction::DownstreamRecv(res) => match res {
                Ok(RecvmsgCompleted { buffer, fds, .. }) => {
                    if buffer.is_empty() {
                        dispatcher.request_shutdown(ShutdownReason::Quit);
                        return Ok(());
                    }
                    Self::arm_recvmsg(
                        state.downstream_tx.fd,
                        XwmAction::DownstreamRecv,
                        dispatcher,
                    );
                    let wrapped_fds: Vec<Rc<OwnedFd>> = fds.into_iter().map(Rc::new).collect();
                    match state.wl_proxy.process_downstream(&buffer) {
                        Ok((to_up, syn_down, events)) => {
                            state.upstream_tx.enqueue(
                                Direction::Upstream,
                                to_up,
                                wrapped_fds,
                                dispatcher,
                            );
                            if !syn_down.is_empty() {
                                state.downstream_tx.enqueue(
                                    Direction::Downstream,
                                    syn_down,
                                    Vec::new(),
                                    dispatcher,
                                );
                            }
                            Self::handle_wl_events(state, events, dispatcher);
                        }
                        Err(err) => {
                            eprintln!("microbox-xwm: downstream Wayland wire error: {err}");
                            dispatcher.request_shutdown(ShutdownReason::Quit);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("microbox-xwm: downstream recvmsg error: {err}");
                    dispatcher.request_shutdown(ShutdownReason::Quit);
                }
            },
            XwmAction::UpstreamRecv(res) => match res {
                Ok(RecvmsgCompleted { buffer, fds, .. }) => {
                    if buffer.is_empty() {
                        dispatcher.request_shutdown(ShutdownReason::Quit);
                        return Ok(());
                    }
                    Self::arm_recvmsg(state.upstream_tx.fd, XwmAction::UpstreamRecv, dispatcher);
                    match state.wl_proxy.process_upstream(&buffer, fds) {
                        Ok((to_down, syn_up, fds_for_downstream, events)) => {
                            let wrapped_fds: Vec<Rc<OwnedFd>> =
                                fds_for_downstream.into_iter().map(Rc::new).collect();
                            state.downstream_tx.enqueue(
                                Direction::Downstream,
                                to_down,
                                wrapped_fds,
                                dispatcher,
                            );
                            if !syn_up.is_empty() {
                                state.upstream_tx.enqueue(
                                    Direction::Upstream,
                                    syn_up,
                                    Vec::new(),
                                    dispatcher,
                                );
                            }
                            Self::handle_wl_events(state, events, dispatcher);
                        }
                        Err(err) => {
                            eprintln!("microbox-xwm: upstream Wayland wire error: {err}");
                            dispatcher.request_shutdown(ShutdownReason::Quit);
                        }
                    }
                }
                Err(err) => {
                    eprintln!("microbox-xwm: upstream recvmsg error: {err}");
                    dispatcher.request_shutdown(ShutdownReason::Quit);
                }
            },
            XwmAction::SendmsgDone { dir, res } => {
                if let Err(err) = res {
                    eprintln!("microbox-xwm: sendmsg ({dir:?}) error: {err}");
                    dispatcher.request_shutdown(ShutdownReason::Quit);
                    return Ok(());
                }
                match dir {
                    Direction::Upstream => state.upstream_tx.on_sendmsg_done(dir, dispatcher),
                    Direction::Downstream => state.downstream_tx.on_sendmsg_done(dir, dispatcher),
                }
            }
            XwmAction::DisplayReady(res) => match res {
                Ok(ReadWriteCompleted { buffer, .. }) => {
                    if buffer.is_empty() {
                        eprintln!("microbox-xwm: Xwayland closed displayfd without readiness");
                        dispatcher.request_shutdown(ShutdownReason::Quit);
                        return Ok(());
                    }
                    if let Err(err) = Self::init_x11_wm(state, dispatcher) {
                        eprintln!("microbox-xwm: failed to initialize X11 WM: {err}");
                        dispatcher.request_shutdown(ShutdownReason::Quit);
                    }
                }
                Err(err) => {
                    eprintln!("microbox-xwm: displayfd read failed: {err}");
                    dispatcher.request_shutdown(ShutdownReason::Quit);
                }
            },
            XwmAction::X11Poll(res) => {
                if let Err(err) = res {
                    eprintln!("microbox-xwm: X11 poll error: {err}");
                    dispatcher.request_shutdown(ShutdownReason::Quit);
                    return Ok(());
                }
                if let Some(ref mut x11_wm) = state.x11_wm {
                    match x11_wm.drain_events(&mut state.wl_proxy) {
                        Ok(up_bytes) => {
                            if !up_bytes.is_empty() {
                                state.upstream_tx.enqueue(
                                    Direction::Upstream,
                                    up_bytes,
                                    Vec::new(),
                                    dispatcher,
                                );
                            }
                            Self::drain_clipboard_actions(state, dispatcher);
                        }
                        Err(err) => {
                            eprintln!("microbox-xwm: X11 event error: {err}");
                            dispatcher.request_shutdown(ShutdownReason::Quit);
                        }
                    }
                }
            }
            XwmAction::ClipRead { id, res } => match res {
                Ok(completed) if !completed.buffer.is_empty() => {
                    let mut exceeded = false;
                    let mut next_fd = None;
                    if let Some(transfer) = state.clip_reads.get_mut(&id) {
                        transfer.buf.extend_from_slice(&completed.buffer);
                        if transfer.buf.len() > MAX_CLIPBOARD_BYTES {
                            exceeded = true;
                        } else {
                            next_fd = Some(transfer.read_fd.as_raw_fd());
                        }
                    }
                    if exceeded {
                        if let Some(transfer) = state.clip_reads.remove(&id)
                            && let Some(ref mut x11_wm) = state.x11_wm
                        {
                            x11_wm.complete_x11_paste(transfer.paste, None);
                        }
                    } else if let Some(fd) = next_fd {
                        dispatcher.dispatch(IoUringAction::ReadSome {
                            id: None,
                            fd,
                            offset: 0,
                            length: 65536,
                            dispatch_to: Redispatcher::to::<XwmModel>(move |res| {
                                XwmAction::ClipRead { id, res }
                            }),
                        });
                    }
                }
                Ok(_) => {
                    if let Some(transfer) = state.clip_reads.remove(&id)
                        && let Some(ref mut x11_wm) = state.x11_wm
                    {
                        x11_wm.complete_x11_paste(transfer.paste, Some(&transfer.buf));
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    if let Some(transfer) = state.clip_reads.remove(&id)
                        && let Some(ref mut x11_wm) = state.x11_wm
                    {
                        x11_wm.complete_x11_paste(transfer.paste, Some(&transfer.buf));
                    }
                }
                Err(_) => {
                    if let Some(transfer) = state.clip_reads.remove(&id)
                        && let Some(ref mut x11_wm) = state.x11_wm
                    {
                        x11_wm.complete_x11_paste(transfer.paste, None);
                    }
                }
            },
            XwmAction::ClipWritePoll { id, res } => match res {
                Ok(_) => Self::drive_clip_write(state, id, dispatcher),
                Err(_) => {
                    state.clip_writes.remove(&id);
                }
            },
        }
        Ok(())
    }
}

fn create_cloexec_socketpair() -> io::Result<(UnixStream, OwnedFd)> {
    let mut sv = [0 as RawFd; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let parent = unsafe { UnixStream::from_raw_fd(sv[0]) };
    let child = unsafe { OwnedFd::from_raw_fd(sv[1]) };
    Ok((parent, child))
}

fn create_cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as RawFd; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_end, write_end))
}

fn set_nonblocking(fd: RawFd) -> bool {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return false;
    }
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) >= 0 }
}

#[derive(Debug, PartialEq, Eq)]
struct XwaylandLaunch {
    program: PathBuf,
    prefix_args: Vec<String>,
    extra_env: Vec<(&'static str, String)>,
    clear_ld_library_path: bool,
}

#[cfg(target_arch = "aarch64")]
const HOST_USR_LIB_DIRS: &[&str] = &["lib/aarch64-linux-gnu", "lib64", "lib"];
#[cfg(not(target_arch = "aarch64"))]
const HOST_USR_LIB_DIRS: &[&str] = &["lib/x86_64-linux-gnu", "lib64", "lib"];

#[cfg(target_arch = "aarch64")]
const HOST_LD_SO: &str = "ld-linux-aarch64.so.1";
#[cfg(not(target_arch = "aarch64"))]
const HOST_LD_SO: &str = "ld-linux-x86-64.so.2";

fn join_existing_host_usr_subdirs(
    host_usr: &Path,
    subdir: &str,
    fallback_dir: &Path,
) -> String {
    let dirs: Vec<String> = HOST_USR_LIB_DIRS
        .iter()
        .map(|dir| host_usr.join(dir).join(subdir))
        .filter(|p| p.is_dir())
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if dirs.is_empty() {
        fallback_dir.join(subdir).to_string_lossy().into_owned()
    } else {
        dirs.join(":")
    }
}

fn resolve_xwayland_launch(
    native_bin: &Path,
    host_usr: &Path,
    runtime_dir: &Path,
    use_venus: bool,
) -> io::Result<XwaylandLaunch> {
    if native_bin.is_file() {
        return Ok(XwaylandLaunch {
            program: native_bin.to_path_buf(),
            prefix_args: Vec::new(),
            extra_env: Vec::new(),
            clear_ld_library_path: false,
        });
    }

    let host_xwayland = host_usr.join("bin/Xwayland");
    let host_ld = HOST_USR_LIB_DIRS.iter().find_map(|dir| {
        let lib_dir = host_usr.join(dir);
        let ld_so = lib_dir.join(HOST_LD_SO);
        ld_so.is_file().then_some((lib_dir, ld_so))
    });
    if host_xwayland.is_file()
        && let Some((ld_so_dir, host_ld_so)) = host_ld
    {
        let lib_path = HOST_USR_LIB_DIRS
            .iter()
            .map(|dir| host_usr.join(dir))
            .filter(|p| p.is_dir())
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(":");

        let mut extra_env = vec![
            (
                "LIBGL_DRIVERS_PATH",
                join_existing_host_usr_subdirs(host_usr, "dri", &ld_so_dir),
            ),
            (
                "GBM_BACKENDS_PATH",
                join_existing_host_usr_subdirs(host_usr, "gbm", &ld_so_dir),
            ),
            (
                "__EGL_VENDOR_LIBRARY_DIRS",
                host_usr
                    .join("share/glvnd/egl_vendor.d")
                    .to_string_lossy()
                    .into_owned(),
            ),
        ];

        let virtio_icd_lib = HOST_USR_LIB_DIRS
            .iter()
            .map(|dir| host_usr.join(dir).join("libvulkan_virtio.so"))
            .find(|p| p.is_file());
        if use_venus && let Some(virtio_icd_lib) = virtio_icd_lib {
            let icd_path = runtime_dir.join("host-virtio-icd.json");
            let icd_json = format!(
                r#"{{"file_format_version":"1.0.1","ICD":{{"library_path":"{}","api_version":"1.4.363","library_arch":"64"}}}}"#,
                virtio_icd_lib.display()
            );
            fs::write(&icd_path, icd_json)?;
            extra_env.push(("VK_DRIVER_FILES", icd_path.to_string_lossy().into_owned()));
        }

        return Ok(XwaylandLaunch {
            program: host_ld_so,
            prefix_args: vec![
                "--library-path".to_string(),
                lib_path,
                host_xwayland.to_string_lossy().into_owned(),
            ],
            extra_env,
            clear_ld_library_path: true,
        });
    }

    Ok(XwaylandLaunch {
        program: native_bin.to_path_buf(),
        prefix_args: Vec::new(),
        extra_env: Vec::new(),
        clear_ld_library_path: false,
    })
}

fn spawn_xwayland(
    display: u32,
    runtime_dir: &Path,
    listen_fds: &[RawFd],
    wm_child_fd: RawFd,
    display_w_fd: RawFd,
) -> io::Result<Child> {
    let use_venus =
        env::var_os("MESA_LOADER_DRIVER_OVERRIDE").as_deref() == Some(std::ffi::OsStr::new("zink"));
    let launch = resolve_xwayland_launch(
        Path::new(XWAYLAND_BIN),
        Path::new(HOST_USR_DIR),
        runtime_dir,
        use_venus,
    )?;

    let mut cmd = Command::new(&launch.program);
    cmd.args(&launch.prefix_args)
        .arg(format!(":{display}"))
        .arg("-rootless")
        .arg("-noreset")
        .arg("-force-xrandr-emulation")
        .arg("-nolisten")
        .arg("tcp");
    for fd in listen_fds {
        cmd.arg("-listenfd").arg(fd.to_string());
    }
    cmd.arg("-wm")
        .arg(wm_child_fd.to_string())
        .arg("-displayfd")
        .arg(display_w_fd.to_string())
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("WAYLAND_DISPLAY", INTERNAL_WL_SOCK_NAME);
    for (k, v) in &launch.extra_env {
        cmd.env(k, v);
    }
    if launch.clear_ld_library_path {
        cmd.env_remove("LD_LIBRARY_PATH");
    }

    let mut inherit_fds = Vec::with_capacity(listen_fds.len() + 2);
    inherit_fds.extend_from_slice(listen_fds);
    inherit_fds.push(wm_child_fd);
    inherit_fds.push(display_w_fd);

    // SAFETY: `pre_exec` runs after `fork` and before `execve`, using only async-signal-safe
    // `fcntl` calls over a preallocated slice of FDs.
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &inherit_fds {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }

    cmd.spawn()
}

fn accept_xwayland_wayland(listener: &UnixListener, display_r: &OwnedFd) -> io::Result<UnixStream> {
    let mut pfds = [
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: display_r.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    loop {
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as _, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if (pfds[0].revents & libc::POLLIN) != 0 {
            let (stream, _) = listener.accept()?;
            return Ok(stream);
        }
        if (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            return Err(io::Error::other("internal Wayland listener failed"));
        }
        if (pfds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return Err(io::Error::other(
                "Xwayland exited before connecting to internal Wayland socket",
            ));
        }
    }
}

fn terminate_and_reap_xwayland(mut child: Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    let pid = child.id() as libc::pid_t;
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run() -> Result<(), String> {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let args = parse_args_from(env::args_os())?;
    let upstream_stream = UnixStream::connect(&args.upstream)
        .map_err(|e| format!("connect upstream {}: {e}", args.upstream.display()))?;

    let runtime_dir = env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_RUNTIME_DIR));
    fs::create_dir_all(&runtime_dir)
        .map_err(|e| format!("create runtime dir {}: {e}", runtime_dir.display()))?;

    let wl_sock_path = runtime_dir.join(INTERNAL_WL_SOCK_NAME);
    let _ = fs::remove_file(&wl_sock_path);
    let wl_listener = UnixListener::bind(&wl_sock_path)
        .map_err(|e| format!("bind {}: {e}", wl_sock_path.display()))?;
    fs::set_permissions(&wl_sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {}: {e}", wl_sock_path.display()))?;

    let (wm_stream, wm_child) =
        create_cloexec_socketpair().map_err(|e| format!("socketpair failed: {e}"))?;
    let (display_r, display_w) =
        create_cloexec_pipe().map_err(|e| format!("pipe2 failed: {e}"))?;

    let xwayland_child = match spawn_xwayland(
        args.display,
        &runtime_dir,
        &args.listen_fds,
        wm_child.as_raw_fd(),
        display_w.as_raw_fd(),
    ) {
        Ok(child) => child,
        Err(e) => {
            let _ = fs::remove_file(&wl_sock_path);
            return Err(format!("spawn {XWAYLAND_BIN}: {e}"));
        }
    };

    drop(wm_child);
    drop(display_w);
    for fd in args.listen_fds {
        // SAFETY: Each inherited `-listenfd` is owned by the spawned `Xwayland` child now.
        unsafe { drop(OwnedFd::from_raw_fd(fd)) };
    }

    let downstream_stream = match accept_xwayland_wayland(&wl_listener, &display_r) {
        Ok(stream) => stream,
        Err(e) => {
            drop(wl_listener);
            let _ = fs::remove_file(&wl_sock_path);
            terminate_and_reap_xwayland(xwayland_child);
            return Err(format!("accept Xwayland connection: {e}"));
        }
    };
    drop(wl_listener);
    let _ = fs::remove_file(&wl_sock_path);

    let ring = match IoUringState::<XwmState>::try_new() {
        Ok(ring) => ring,
        Err(e) => {
            terminate_and_reap_xwayland(xwayland_child);
            return Err(format!("init io_uring: {e}"));
        }
    };

    let upstream_fd = upstream_stream.as_raw_fd();
    let downstream_fd = downstream_stream.as_raw_fd();
    let state = XwmState {
        _upstream_stream: upstream_stream,
        _downstream_stream: downstream_stream,
        display_r,
        wm_stream: Some(wm_stream),
        wl_proxy: WlProxyState::new(),
        x11_wm: None,
        upstream_tx: DirectionTx::new(upstream_fd),
        downstream_tx: DirectionTx::new(downstream_fd),
        pending_surface_serials: Vec::new(),
        next_clip_id: 1,
        clip_reads: HashMap::new(),
        clip_writes: HashMap::new(),
    };

    let mut runner = Runner::with_state(state);
    runner.add_model(Box::new(ring));
    runner.add_model(Box::new(XwmModel));

    let mut dispatcher = Dispatcher::default();
    dispatcher.start::<XwmModel>();

    let outcome = runner.run(dispatcher);
    terminate_and_reap_xwayland(xwayland_child);

    if outcome.code != 0 {
        return Err(outcome.reason.to_string());
    }
    Ok(())
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("microbox-xwm: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_fd() -> OwnedFd {
        let mut fds = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        unsafe {
            libc::close(fds[1]);
            OwnedFd::from_raw_fd(fds[0])
        }
    }

    #[test]
    fn parse_args_accepts_single_and_double_dash_listenfd_and_display() {
        let args = parse_args_from([
            "microbox-xwm",
            "--upstream",
            "/run/user/1000/wayland-0",
            "--display",
            "0",
            "-listenfd",
            "4",
            "--listenfd",
            "5",
            "-listenfd=6",
            "--listenfd=7",
        ])
        .unwrap();
        assert_eq!(
            args,
            Args {
                upstream: PathBuf::from("/run/user/1000/wayland-0"),
                display: 0,
                listen_fds: vec![4, 5, 6, 7],
            }
        );

        let colon_display = parse_args_from([
            "microbox-xwm",
            "--upstream=/tmp/wl.sock",
            "--display=:2",
            "-listenfd",
            "4",
            "-listenfd",
            "4",
        ])
        .unwrap();
        assert_eq!(
            colon_display,
            Args {
                upstream: PathBuf::from("/tmp/wl.sock"),
                display: 2,
                listen_fds: vec![4],
            }
        );
    }

    #[test]
    fn parse_args_rejects_missing_upstream_bad_fds_and_unknown_flags() {
        assert!(parse_args_from(["microbox-xwm", "--display", "0"]).is_err());
        assert!(
            parse_args_from(["microbox-xwm", "--upstream", "/tmp/wl", "-listenfd", "2"]).is_err()
        );
        assert!(
            parse_args_from(["microbox-xwm", "--upstream", "/tmp/wl", "--display", "abc"]).is_err()
        );
        assert!(parse_args_from(["microbox-xwm", "--upstream", "/tmp/wl", "--bogus"]).is_err());
    }

    #[test]
    fn direction_tx_serializes_sendmsg_and_holds_fds_across_empty_chunks() {
        let mut tx = DirectionTx::new(10);
        let mut dispatcher = Dispatcher::<XwmState>::default();

        let fd1 = Rc::new(dummy_fd());
        let fd2 = Rc::new(dummy_fd());

        // Empty chunk with FDs must NOT dispatch Sendmsg; FDs wait in pending_fds.
        tx.enqueue(
            Direction::Upstream,
            Vec::new(),
            vec![Rc::clone(&fd1)],
            &mut dispatcher,
        );
        assert!(!tx.send_in_flight);
        assert!(tx.out_queue.is_empty());
        assert_eq!(tx.pending_fds.len(), 1);

        // Next non-empty chunk drains pending_fds and starts a single in-flight Sendmsg.
        tx.enqueue(
            Direction::Upstream,
            vec![1, 2, 3, 4, 5, 6, 7, 8],
            vec![Rc::clone(&fd2)],
            &mut dispatcher,
        );
        assert!(tx.send_in_flight);
        assert!(tx.pending_fds.is_empty());
        assert!(tx.out_queue.is_empty());

        // Subsequent non-empty chunk queues in out_queue while send_in_flight is true.
        tx.enqueue(
            Direction::Upstream,
            vec![9, 10, 11, 12, 13, 14, 15, 16],
            Vec::new(),
            &mut dispatcher,
        );
        assert!(tx.send_in_flight);
        assert_eq!(tx.out_queue.len(), 1);

        // Completing the first Sendmsg pops the queued chunk and keeps send_in_flight true.
        tx.on_sendmsg_done(Direction::Upstream, &mut dispatcher);
        assert!(tx.send_in_flight);
        assert!(tx.out_queue.is_empty());

        // Completing the second Sendmsg clears send_in_flight.
        tx.on_sendmsg_done(Direction::Upstream, &mut dispatcher);
        assert!(!tx.send_in_flight);
    }

    #[test]
    fn resolve_xwayland_launch_prefers_native_and_falls_back_to_host_usr() {
        let base = env::temp_dir().join(format!(
            "microbox-xwm-resolve-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let native_dir = base.join("native");
        let host_usr = base.join("host-usr");
        let runtime_dir = base.join("runtime");

        fs::create_dir_all(&native_dir).unwrap();
        fs::create_dir_all(host_usr.join("bin")).unwrap();
        fs::create_dir_all(host_usr.join("lib64")).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();

        let native_bin = native_dir.join("Xwayland");
        let host_xwayland = host_usr.join("bin/Xwayland");
        let host_ld_so = host_usr.join("lib64").join(HOST_LD_SO);
        let host_virtio = host_usr.join("lib64/libvulkan_virtio.so");

        // 1. Neither native nor host_usr exists -> falls back to native path for NotFound on spawn.
        let missing = resolve_xwayland_launch(&native_bin, &host_usr, &runtime_dir, true).unwrap();
        assert_eq!(
            missing,
            XwaylandLaunch {
                program: native_bin.clone(),
                prefix_args: Vec::new(),
                extra_env: Vec::new(),
                clear_ld_library_path: false,
            }
        );

        // 2. Host_usr exists without native_bin; use_venus = false omits VK_DRIVER_FILES.
        fs::write(&host_xwayland, b"").unwrap();
        fs::write(&host_ld_so, b"").unwrap();
        fs::write(&host_virtio, b"").unwrap();

        let fallback_no_venus =
            resolve_xwayland_launch(&native_bin, &host_usr, &runtime_dir, false).unwrap();
        assert_eq!(fallback_no_venus.program, host_ld_so);
        assert_eq!(
            fallback_no_venus.prefix_args,
            vec![
                "--library-path".to_string(),
                host_usr.join("lib64").to_string_lossy().into_owned(),
                host_xwayland.to_string_lossy().into_owned(),
            ]
        );
        assert!(fallback_no_venus.clear_ld_library_path);
        assert_eq!(
            fallback_no_venus.extra_env,
            vec![
                (
                    "LIBGL_DRIVERS_PATH",
                    host_usr.join("lib64/dri").to_string_lossy().into_owned(),
                ),
                (
                    "GBM_BACKENDS_PATH",
                    host_usr.join("lib64/gbm").to_string_lossy().into_owned(),
                ),
                (
                    "__EGL_VENDOR_LIBRARY_DIRS",
                    host_usr
                        .join("share/glvnd/egl_vendor.d")
                        .to_string_lossy()
                        .into_owned(),
                ),
            ]
        );
        assert!(!runtime_dir.join("host-virtio-icd.json").exists());

        // 3. Host_usr exists with use_venus = true -> writes host-virtio-icd.json and sets VK_DRIVER_FILES.
        let fallback_venus =
            resolve_xwayland_launch(&native_bin, &host_usr, &runtime_dir, true).unwrap();
        let icd_path = runtime_dir.join("host-virtio-icd.json");
        assert!(icd_path.is_file());
        let icd_contents = fs::read_to_string(&icd_path).unwrap();
        assert_eq!(
            icd_contents,
            format!(
                r#"{{"file_format_version":"1.0.1","ICD":{{"library_path":"{}","api_version":"1.4.363","library_arch":"64"}}}}"#,
                host_virtio.display()
            )
        );
        assert_eq!(
            fallback_venus.extra_env.last(),
            Some(&(
                "VK_DRIVER_FILES",
                icd_path.to_string_lossy().into_owned()
            ))
        );

        // 4. Native binary exists -> preferred over host_usr even when host_usr is present.
        fs::write(&native_bin, b"").unwrap();
        let native_preferred =
            resolve_xwayland_launch(&native_bin, &host_usr, &runtime_dir, true).unwrap();
        assert_eq!(
            native_preferred,
            XwaylandLaunch {
                program: native_bin,
                prefix_args: Vec::new(),
                extra_env: Vec::new(),
                clear_ld_library_path: false,
            }
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_xwayland_launch_supports_debian_multiarch_host_usr_layout() {
        let base = env::temp_dir().join(format!(
            "microbox-xwm-resolve-deb-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let native_bin = base.join("native/Xwayland");
        let host_usr = base.join("host-usr");
        let runtime_dir = base.join("runtime");

        let multiarch = host_usr.join(HOST_USR_LIB_DIRS[0]);
        fs::create_dir_all(host_usr.join("bin")).unwrap();
        fs::create_dir_all(multiarch.join("dri")).unwrap();
        fs::create_dir_all(multiarch.join("gbm")).unwrap();
        fs::create_dir_all(&runtime_dir).unwrap();

        let host_xwayland = host_usr.join("bin/Xwayland");
        let host_ld_so = multiarch.join(HOST_LD_SO);
        let host_virtio = multiarch.join("libvulkan_virtio.so");
        fs::write(&host_xwayland, b"").unwrap();
        fs::write(&host_ld_so, b"").unwrap();
        fs::write(&host_virtio, b"").unwrap();

        let launch = resolve_xwayland_launch(&native_bin, &host_usr, &runtime_dir, true).unwrap();
        assert_eq!(launch.program, host_ld_so);
        assert_eq!(
            launch.prefix_args,
            vec![
                "--library-path".to_string(),
                format!("{}:{}", multiarch.display(), host_usr.join("lib").display()),
                host_xwayland.to_string_lossy().into_owned(),
            ]
        );
        assert!(launch.clear_ld_library_path);
        let icd_path = runtime_dir.join("host-virtio-icd.json");
        assert_eq!(
            launch.extra_env,
            vec![
                (
                    "LIBGL_DRIVERS_PATH",
                    multiarch.join("dri").to_string_lossy().into_owned(),
                ),
                (
                    "GBM_BACKENDS_PATH",
                    multiarch.join("gbm").to_string_lossy().into_owned(),
                ),
                (
                    "__EGL_VENDOR_LIBRARY_DIRS",
                    host_usr
                        .join("share/glvnd/egl_vendor.d")
                        .to_string_lossy()
                        .into_owned(),
                ),
                ("VK_DRIVER_FILES", icd_path.to_string_lossy().into_owned()),
            ]
        );
        let icd_contents = fs::read_to_string(&icd_path).unwrap();
        assert_eq!(
            icd_contents,
            format!(
                r#"{{"file_format_version":"1.0.1","ICD":{{"library_path":"{}","api_version":"1.4.363","library_arch":"64"}}}}"#,
                host_virtio.display()
            )
        );

        let _ = fs::remove_dir_all(&base);
    }
}
