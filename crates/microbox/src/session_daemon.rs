use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use microbox_core::{
    ExecParams, FrameKind, GuestControl, HostControl, SessionInfo, VmmLaunchSpec,
    default_runtime_dir, profile_lock_path, profile_socket_path, profile_vsock_path,
    profile_wayland_path, read_frame, read_json_frame, validate_profile_name, write_frame,
    write_json_frame,
};
use tema_dbus::bridge::{CommandBridgeModel, command_bridge};
use tema_runner::{
    DefaultShutdown, Dispatcher, Model, ModelAction, ModelFailure, Redispatcher, Runner,
    RunnerState, ShutdownReason, io_uring::model::IoUringState,
};

use crate::audio_bridge::AudioBridgeRuntime;
use crate::net_proxy::ProxyBridgeRuntime;
use crate::portal_bridge::{PortalBridgeConfig, PortalBridgeRuntime};
use crate::pw_bridge::PwBridgeGuard;
use crate::ring_accept::{UnixAcceptId, UnixAcceptModel, bind_unix_listener_0600};
use crate::supervisor::{SupervisorError, create_spec_memfd, io_err};
use crate::wayland_dnd_proxy::WaylandDndProxyGuard;
use crate::{audio_bridge, net_pasta, wayland_ctx};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const STARTUP_POLL_FAST: Duration = Duration::from_millis(2);
const STARTUP_POLL_SLOW: Duration = Duration::from_millis(10);
const STARTUP_FAST_WINDOW: Duration = Duration::from_millis(300);
const VSOCK_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const STATUS_TIMEOUT: Duration = Duration::from_secs(2);
const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const HANDLER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

const ACCEPT_ID_CONTROL: UnixAcceptId<SupervisorState> = UnixAcceptId::new(1);
const ACCEPT_ID_PROXY: UnixAcceptId<SupervisorState> = UnixAcceptId::new(2);
const ACCEPT_ID_AUDIO: UnixAcceptId<SupervisorState> = UnixAcceptId::new(3);
const ACCEPT_ID_PORTAL: UnixAcceptId<SupervisorState> = UnixAcceptId::new(4);

struct SupervisorState;

impl RunnerState for SupervisorState {
    type Shutdown = DefaultShutdown;
}

enum SupervisorEvent {
    VmmExited,
    Terminate,
}

enum SupervisorModelAction {
    Accepted((UnixAcceptId<SupervisorState>, UnixStream)),
    Event(SupervisorEvent),
}

impl ModelAction for SupervisorModelAction {}

struct SupervisorModel {
    ctx: Arc<DaemonContext>,
    active_handlers: Arc<(Mutex<usize>, Condvar)>,
    proxy_rt: Option<ProxyBridgeRuntime>,
    audio_rt: Option<AudioBridgeRuntime>,
    portal_rt: Option<PortalBridgeRuntime>,
}

impl SupervisorModel {
    fn request_stop(&self, dispatcher: &mut Dispatcher<SupervisorState>) {
        dispatcher.stop_model(ACCEPT_ID_CONTROL);
        if self.proxy_rt.is_some() {
            dispatcher.stop_model(ACCEPT_ID_PROXY);
        }
        if self.audio_rt.is_some() {
            dispatcher.stop_model(ACCEPT_ID_AUDIO);
        }
        if self.portal_rt.is_some() {
            dispatcher.stop_model(ACCEPT_ID_PORTAL);
        }
        dispatcher.stop_singleton::<CommandBridgeModel<SupervisorState, SupervisorEvent>>();
        dispatcher.request_shutdown(ShutdownReason::Quit);
    }
}

impl Model for SupervisorModel {
    type State = SupervisorState;
    type Action = SupervisorModelAction;

    fn process(
        &mut self,
        _state: &mut SupervisorState,
        action: Self::Action,
        dispatcher: &mut Dispatcher<SupervisorState>,
    ) -> Result<(), ModelFailure> {
        match action {
            SupervisorModelAction::Accepted((id, stream)) => {
                if id == ACCEPT_ID_CONTROL {
                    let guard = ActiveHandlerGuard::acquire(&self.active_handlers);
                    let client_ctx = Arc::clone(&self.ctx);
                    thread::spawn(move || {
                        let _guard = guard;
                        handle_client(stream, &client_ctx);
                    });
                } else if id == ACCEPT_ID_PROXY {
                    if let Some(ref proxy_rt) = self.proxy_rt {
                        proxy_rt.handle_stream(stream);
                    }
                } else if id == ACCEPT_ID_AUDIO {
                    if let Some(ref audio_rt) = self.audio_rt {
                        audio_rt.handle_stream(stream);
                    }
                } else if id == ACCEPT_ID_PORTAL
                    && let Some(ref portal_rt) = self.portal_rt
                {
                    portal_rt.handle_stream(stream);
                }
            }
            SupervisorModelAction::Event(SupervisorEvent::VmmExited) => {
                self.request_stop(dispatcher);
            }
            SupervisorModelAction::Event(SupervisorEvent::Terminate) => {
                let vsock_path = self.ctx.vsock_path.clone();
                let _ = thread::Builder::new()
                    .name("microbox-guest-shutdown".to_string())
                    .spawn(move || {
                        let _ = send_guest_shutdown(&vsock_path);
                    });
                self.request_stop(dispatcher);
            }
        }
        Ok(())
    }
}

struct DaemonContext {
    profile: String,
    supervisor_pid: u32,
    vmm_pid: u32,
    vsock_path: PathBuf,
    vmm_exited: Arc<(Mutex<bool>, Condvar)>,
}

struct ActiveHandlerGuard {
    counter: Arc<(Mutex<usize>, Condvar)>,
}

impl ActiveHandlerGuard {
    fn acquire(counter: &Arc<(Mutex<usize>, Condvar)>) -> Self {
        let (lock, _) = &**counter;
        let mut count = lock.lock().expect("active handler lock poisoned");
        *count += 1;
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ActiveHandlerGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.counter;
        let mut count = lock.lock().expect("active handler lock poisoned");
        *count = count.saturating_sub(1);
        cvar.notify_all();
    }
}

fn remove_if_exists(path: &Path) -> Result<(), SupervisorError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(format!("remove `{}`", path.display()), err)),
    }
}

fn read_spec_from_fd(spec_fd: RawFd) -> Result<VmmLaunchSpec, SupervisorError> {
    if spec_fd < 3 {
        return Err(SupervisorError::Protocol(format!(
            "invalid --spec-fd `{spec_fd}`: must be >= 3"
        )));
    }
    // SAFETY: `--spec-fd` is inherited from the parent `microbox run` process.
    let file = unsafe { File::from_raw_fd(spec_fd) };
    serde_json::from_reader(file)
        .map_err(|e| SupervisorError::Protocol(format!("decode VmmLaunchSpec: {e}")))
}

fn probe_vsock_ready(vsock_path: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(vsock_path) else {
        return false;
    };
    if stream.set_read_timeout(Some(VSOCK_PROBE_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(VSOCK_PROBE_TIMEOUT)).is_err()
    {
        return false;
    }
    if write_json_frame(&mut stream, &GuestControl::Status).is_err() {
        return false;
    }
    matches!(
        read_json_frame::<_, GuestControl>(&mut stream),
        Ok(Some(GuestControl::StatusReply { .. }))
    )
}

fn wait_for_vmm_startup(
    profile: &str,
    vmm_child: &mut Child,
    vsock_path: &Path,
) -> Result<(), SupervisorError> {
    let started = Instant::now();
    let deadline = started + STARTUP_TIMEOUT;
    loop {
        if let Some(status) = vmm_child
            .try_wait()
            .map_err(|e| io_err("poll microbox-vmm status", e))?
        {
            return Err(SupervisorError::Protocol(format!(
                "microbox-vmm exited prematurely with {status}"
            )));
        }

        if probe_vsock_ready(vsock_path) {
            return Ok(());
        }

        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(SupervisorError::SessionStartupTimeout(profile.to_string()));
        };
        if remaining.is_zero() {
            return Err(SupervisorError::SessionStartupTimeout(profile.to_string()));
        }
        let poll_interval = if started.elapsed() < STARTUP_FAST_WINDOW {
            STARTUP_POLL_FAST
        } else {
            STARTUP_POLL_SLOW
        };
        thread::sleep(remaining.min(poll_interval));
    }
}

fn wait_for_vmm_exit_flag(vmm_exited: &(Mutex<bool>, Condvar), timeout: Duration) -> bool {
    let (lock, cvar) = vmm_exited;
    let deadline = Instant::now() + timeout;
    let mut exited = lock.lock().expect("vmm_exited lock poisoned");
    while !*exited {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        let (next, timeout_res) = cvar
            .wait_timeout(exited, remaining)
            .expect("vmm_exited lock poisoned");
        exited = next;
        if timeout_res.timed_out() {
            return *exited;
        }
    }
    true
}

fn kill_vmm_if_alive(vmm_pid: u32, vmm_exited: &(Mutex<bool>, Condvar)) {
    let (lock, _) = vmm_exited;
    let exited = lock.lock().expect("vmm_exited lock poisoned");
    if !*exited
        && let Ok(pid) = libc::pid_t::try_from(vmm_pid)
        && pid > 0
    {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
}

fn send_guest_shutdown(vsock_path: &Path) -> Result<(), SupervisorError> {
    let mut vsock_stream = UnixStream::connect(vsock_path)
        .map_err(|e| io_err(format!("connect guest vsock `{}`", vsock_path.display()), e))?;
    vsock_stream
        .set_write_timeout(Some(STATUS_TIMEOUT))
        .map_err(|e| io_err("set guest vsock write timeout", e))?;
    write_json_frame(&mut vsock_stream, &GuestControl::Shutdown)
        .map_err(|e| io_err("send guest shutdown request", e))?;
    Ok(())
}

fn block_termination_signals_signalfd() -> Result<OwnedFd, SupervisorError> {
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut prev_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        if libc::sigemptyset(&mut mask) != 0 {
            return Err(io_err("sigemptyset", io::Error::last_os_error()));
        }
        if libc::sigaddset(&mut mask, libc::SIGTERM) != 0 {
            return Err(io_err("sigaddset SIGTERM", io::Error::last_os_error()));
        }
        if libc::sigaddset(&mut mask, libc::SIGINT) != 0 {
            return Err(io_err("sigaddset SIGINT", io::Error::last_os_error()));
        }
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut prev_mask);
        if rc != 0 {
            return Err(io_err(
                "pthread_sigmask SIG_BLOCK",
                io::Error::from_raw_os_error(rc),
            ));
        }
        let fd = libc::signalfd(-1, &mask, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
        if fd < 0 {
            let err = io::Error::last_os_error();
            let _ = libc::pthread_sigmask(libc::SIG_SETMASK, &prev_mask, std::ptr::null_mut());
            return Err(io_err("create termination signalfd", err));
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn query_guest_status(vsock_path: &Path) -> Result<Vec<microbox_core::GuestProcInfo>, String> {
    let mut stream = UnixStream::connect(vsock_path).map_err(|e| format!("connect vsock: {e}"))?;
    stream
        .set_read_timeout(Some(STATUS_TIMEOUT))
        .map_err(|e| format!("set vsock read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(STATUS_TIMEOUT))
        .map_err(|e| format!("set vsock write timeout: {e}"))?;
    write_json_frame(&mut stream, &GuestControl::Status)
        .map_err(|e| format!("send guest status request: {e}"))?;
    match read_json_frame::<_, GuestControl>(&mut stream) {
        Ok(Some(GuestControl::StatusReply { active_procs })) => Ok(active_procs),
        Ok(Some(GuestControl::Error { message })) => Err(message),
        Ok(Some(other)) => Err(format!("unexpected guest status reply: {other:?}")),
        Ok(None) => Err("guest closed vsock before status reply".to_string()),
        Err(err) => Err(format!("read guest status reply: {err}")),
    }
}

fn relay_exec(mut cli_stream: UnixStream, vsock_path: &Path, params: ExecParams) {
    let mut vsock_stream = match UnixStream::connect(vsock_path) {
        Ok(s) => s,
        Err(err) => {
            let _ = write_json_frame(
                &mut cli_stream,
                &HostControl::Error {
                    message: format!("connect guest vsock: {err}"),
                },
            );
            return;
        }
    };

    let detach = params.detach;
    if let Err(err) = write_json_frame(&mut vsock_stream, &GuestControl::Exec(params)) {
        let _ = write_json_frame(
            &mut cli_stream,
            &HostControl::Error {
                message: format!("send exec request to guest: {err}"),
            },
        );
        return;
    }

    let Ok(mut vsock_reader) = vsock_stream.try_clone() else {
        let _ = write_json_frame(
            &mut cli_stream,
            &HostControl::Error {
                message: "clone guest vsock stream failed".to_string(),
            },
        );
        return;
    };
    let mut vsock_writer = vsock_stream;

    let Ok(mut cli_reader) = cli_stream.try_clone() else {
        let _ = write_json_frame(
            &mut cli_stream,
            &HostControl::Error {
                message: "clone client socket failed".to_string(),
            },
        );
        return;
    };
    let cli_writer = Arc::new(Mutex::new(cli_stream));
    let cli_writer_in = Arc::clone(&cli_writer);

    let input_handle = thread::spawn(move || {
        loop {
            match read_frame(&mut cli_reader) {
                Ok(None) | Err(_) => break,
                Ok(Some((FrameKind::StdinData, payload))) => {
                    if write_frame(&mut vsock_writer, FrameKind::StdinData, &payload).is_err() {
                        break;
                    }
                }
                Ok(Some((FrameKind::ControlJson, payload))) => {
                    let Ok(ctrl) = serde_json::from_slice::<HostControl>(&payload) else {
                        let mut w = cli_writer_in.lock().expect("cli writer lock poisoned");
                        let _ = write_json_frame(
                            &mut *w,
                            &HostControl::Error {
                                message: "invalid control JSON from client".to_string(),
                            },
                        );
                        let _ = w.shutdown(Shutdown::Both);
                        break;
                    };
                    let guest_ctrl = match ctrl {
                        HostControl::StdinEof => GuestControl::StdinEof,
                        HostControl::Resize { cols, rows } => GuestControl::Resize { cols, rows },
                        HostControl::Signal { sig } => GuestControl::Signal { sig },
                        _ => {
                            let mut w = cli_writer_in.lock().expect("cli writer lock poisoned");
                            let _ = write_json_frame(
                                &mut *w,
                                &HostControl::Error {
                                    message: "disallowed control frame during exec".to_string(),
                                },
                            );
                            let _ = w.shutdown(Shutdown::Both);
                            break;
                        }
                    };
                    if write_json_frame(&mut vsock_writer, &guest_ctrl).is_err() {
                        break;
                    }
                }
                Ok(Some((FrameKind::StdoutData | FrameKind::StderrData, _))) => {
                    let mut w = cli_writer_in.lock().expect("cli writer lock poisoned");
                    let _ = write_json_frame(
                        &mut *w,
                        &HostControl::Error {
                            message: "unexpected output frame from client".to_string(),
                        },
                    );
                    let _ = w.shutdown(Shutdown::Both);
                    break;
                }
            }
        }
        let _ = vsock_writer.shutdown(Shutdown::Write);
    });

    let mut saw_terminal_reply = false;
    loop {
        match read_frame(&mut vsock_reader) {
            Ok(None) | Err(_) => break,
            Ok(Some((FrameKind::StdoutData, payload))) => {
                let mut w = cli_writer.lock().expect("cli writer lock poisoned");
                if write_frame(&mut *w, FrameKind::StdoutData, &payload).is_err() {
                    break;
                }
            }
            Ok(Some((FrameKind::StderrData, payload))) => {
                let mut w = cli_writer.lock().expect("cli writer lock poisoned");
                if write_frame(&mut *w, FrameKind::StderrData, &payload).is_err() {
                    break;
                }
            }
            Ok(Some((FrameKind::ControlJson, payload))) => {
                let Ok(ctrl) = serde_json::from_slice::<GuestControl>(&payload) else {
                    continue;
                };
                let host_ctrl = match ctrl {
                    GuestControl::Started { id, pid } => {
                        if detach {
                            saw_terminal_reply = true;
                        }
                        Some(HostControl::Started { id, pid })
                    }
                    GuestControl::Exited { code } => {
                        saw_terminal_reply = true;
                        Some(HostControl::Exited { code })
                    }
                    GuestControl::Error { message } => {
                        saw_terminal_reply = true;
                        Some(HostControl::Error { message })
                    }
                    _ => None,
                };
                if let Some(msg) = host_ctrl {
                    let mut w = cli_writer.lock().expect("cli writer lock poisoned");
                    let write_err = write_json_frame(&mut *w, &msg).is_err();
                    if saw_terminal_reply || write_err {
                        break;
                    }
                }
            }
            Ok(Some((FrameKind::StdinData, _))) => {}
        }
    }

    if !saw_terminal_reply {
        let mut w = cli_writer.lock().expect("cli writer lock poisoned");
        let _ = write_json_frame(
            &mut *w,
            &HostControl::Error {
                message: "guest connection closed before exit status".to_string(),
            },
        );
    }

    {
        let mut w = cli_writer.lock().expect("cli writer lock poisoned");
        let _ = std::io::Write::flush(&mut *w);
        let _ = w.shutdown(Shutdown::Both);
    }
    let _ = vsock_reader.shutdown(Shutdown::Both);
    let _ = input_handle.join();
}

fn handle_client(mut cli_stream: UnixStream, ctx: &DaemonContext) {
    let initial = read_json_frame::<_, HostControl>(&mut cli_stream);
    let msg = match initial {
        Ok(Some(msg)) => msg,
        // Clean EOF with zero bytes is a benign probe (e.g. `microbox run` checking liveness).
        Ok(None) => return,
        Err(err) => {
            let _ = write_json_frame(
                &mut cli_stream,
                &HostControl::Error {
                    message: format!("invalid control frame: {err}"),
                },
            );
            return;
        }
    };

    match msg {
        HostControl::Status => match query_guest_status(&ctx.vsock_path) {
            Ok(active_procs) => {
                let info = SessionInfo {
                    profile: ctx.profile.clone(),
                    supervisor_pid: ctx.supervisor_pid,
                    vmm_pid: ctx.vmm_pid,
                    active_procs,
                };
                let _ = write_json_frame(&mut cli_stream, &HostControl::StatusReply(info));
            }
            Err(message) => {
                let _ = write_json_frame(&mut cli_stream, &HostControl::Error { message });
            }
        },
        HostControl::Stop { force } => {
            if force {
                kill_vmm_if_alive(ctx.vmm_pid, &ctx.vmm_exited);
                let _ = wait_for_vmm_exit_flag(&ctx.vmm_exited, Duration::from_secs(2));
            } else {
                let _ = send_guest_shutdown(&ctx.vsock_path);
                if !wait_for_vmm_exit_flag(&ctx.vmm_exited, GRACEFUL_STOP_TIMEOUT) {
                    kill_vmm_if_alive(ctx.vmm_pid, &ctx.vmm_exited);
                    let _ = wait_for_vmm_exit_flag(&ctx.vmm_exited, Duration::from_secs(1));
                }
            }
            let _ = write_json_frame(&mut cli_stream, &HostControl::Stopped);
        }
        HostControl::Exec(params) => {
            relay_exec(cli_stream, &ctx.vsock_path, params);
        }
        _ => {
            let _ = write_json_frame(
                &mut cli_stream,
                &HostControl::Error {
                    message: "unexpected initial control message".to_string(),
                },
            );
        }
    }
}

fn drain_active_handlers(counter: &(Mutex<usize>, Condvar), timeout: Duration) {
    let (lock, cvar) = counter;
    let deadline = Instant::now() + timeout;
    let mut count = lock.lock().expect("active handler lock poisoned");
    while *count > 0 {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let (next, timeout_res) = cvar
            .wait_timeout(count, remaining)
            .expect("active handler lock poisoned");
        count = next;
        if timeout_res.timed_out() {
            break;
        }
    }
}

struct CleanupGuard {
    sock_path: PathBuf,
    vsock_path: PathBuf,
    // Kept alive until after `.sock` and `.vsock` are unlinked; `.lock` is never unlinked.
    _lock_file: File,
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        let _ = remove_if_exists(&self.sock_path);
        let _ = remove_if_exists(&self.vsock_path);
    }
}

/// Runs the per-profile Session VM supervisor daemon until `microbox-vmm` exits.
pub fn run_supervisor(
    profile: &str,
    vmm_bin: &Path,
    spec_fd: RawFd,
    allow_hosts: Vec<String>,
    allow_microphone: bool,
    ready_fd: Option<RawFd>,
    virglrenderer_lib_dir: Option<PathBuf>,
) -> Result<(), SupervisorError> {
    let mut ready_fd_owned = match ready_fd {
        Some(fd) => {
            if fd < 3 || fd == spec_fd {
                return Err(SupervisorError::Protocol(format!(
                    "invalid --ready-fd `{fd}`: must be >= 3 and distinct from --spec-fd"
                )));
            }
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
                return Err(io_err(
                    "set FD_CLOEXEC on ready_fd",
                    io::Error::last_os_error(),
                ));
            }
            // SAFETY: `fd` was validated (`>= 3` and `!= spec_fd`) and confirmed open by `fcntl`.
            Some(unsafe { OwnedFd::from_raw_fd(fd) })
        }
        None => None,
    };

    validate_profile_name(profile)?;
    let mut spec = read_spec_from_fd(spec_fd)?;

    let uid = unsafe { libc::geteuid() };
    let runtime_dir = default_runtime_dir(uid);
    fs::create_dir_all(&runtime_dir).map_err(|e| {
        io_err(
            format!("create runtime directory `{}`", runtime_dir.display()),
            e,
        )
    })?;
    fs::set_permissions(&runtime_dir, Permissions::from_mode(0o700)).map_err(|e| {
        io_err(
            format!(
                "set permissions on runtime directory `{}`",
                runtime_dir.display()
            ),
            e,
        )
    })?;

    let lock_path = profile_lock_path(&runtime_dir, profile)?;
    let sock_path = profile_socket_path(&runtime_dir, profile)?;
    let vsock_path = match spec.vsock_exec_socket {
        Some(ref path) => path.clone(),
        None => profile_vsock_path(&runtime_dir, profile)?,
    };

    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| io_err(format!("open lock `{}`", lock_path.display()), e))?;

    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            // Another supervisor already owns this profile; exit 0 cleanly without removing anything.
            return Ok(());
        }
        return Err(io_err(format!("flock `{}`", lock_path.display()), err));
    }

    // Hold lock until all sockets are cleaned up (lock file itself is never unlinked).
    let _cleanup_guard = CleanupGuard {
        sock_path: sock_path.clone(),
        vsock_path: vsock_path.clone(),
        _lock_file: lock_file,
    };

    remove_if_exists(&sock_path)?;
    remove_if_exists(&vsock_path)?;

    let _pasta_guard = match spec.net {
        Some(ref net_cfg) => Some(net_pasta::spawn_isolated_internet(
            &net_cfg.passt_socket,
            net_cfg.allow_lan,
        )?),
        None => None,
    };
    let signal_fd = block_termination_signals_signalfd()?;
    let (proxy_rt, proxy_listener) = match spec.vsock_proxy_socket {
        Some(ref proxy_sock) => {
            let (rt, listener) = ProxyBridgeRuntime::bind(proxy_sock, allow_hosts)?;
            (Some(rt), Some(listener))
        }
        None => (None, None),
    };
    let _wl_guard = if spec.guest_config.wayland {
        let host_wl_sock = wayland_ctx::resolve_host_wayland_socket()?;
        let listener_sock = match spec.wayland_socket.clone() {
            Some(path) => path,
            None => profile_wayland_path(&runtime_dir, profile)?,
        };
        let guard = wayland_ctx::create_wayland_context(
            &host_wl_sock,
            &listener_sock,
            profile,
            &std::process::id().to_string(),
        )?;
        spec.wayland_socket = Some(guard.socket_path().to_path_buf());
        Some(guard)
    } else {
        None
    };
    let (pw_guard, pw_handle) = match spec.pw_socket {
        Some(ref pw_sock) => {
            let (guard, handle) = PwBridgeGuard::start(pw_sock)?;
            (Some(guard), Some(handle))
        }
        None => (None, None),
    };
    let (audio_rt, audio_listener) = match spec.vsock_audio_socket {
        Some(ref audio_sock) => {
            let host_pulse = audio_bridge::resolve_host_pulse_socket()?;
            let (rt, listener) =
                AudioBridgeRuntime::bind(audio_sock, &host_pulse, allow_microphone)?;
            (Some(rt), Some(listener))
        }
        None => (None, None),
    };
    let (portal_rt, portal_listener) = match spec.vsock_portal_socket {
        Some(ref portal_sock) => {
            if let Some(ref grants_dir) = spec.grants_dir {
                match fs::remove_dir_all(grants_dir) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        return Err(io_err(
                            format!("remove stale grants directory `{}`", grants_dir.display()),
                            err,
                        ));
                    }
                }
                fs::create_dir_all(grants_dir).map_err(|e| {
                    io_err(
                        format!("create grants directory `{}`", grants_dir.display()),
                        e,
                    )
                })?;
                fs::set_permissions(grants_dir, Permissions::from_mode(0o700)).map_err(|e| {
                    io_err(
                        format!(
                            "set permissions on grants directory `{}`",
                            grants_dir.display()
                        ),
                        e,
                    )
                })?;
            }
            let (rt, listener) = PortalBridgeRuntime::bind(
                portal_sock,
                PortalBridgeConfig {
                    profile: profile.to_string(),
                    open_uri: spec.guest_config.open_uri,
                    notifications: spec.guest_config.notifications,
                    file_chooser: spec.guest_config.file_chooser,
                    grants_dir: spec.grants_dir.clone(),
                    home_dir: spec
                        .fs_shares
                        .iter()
                        .find(|s| s.tag == "home")
                        .map(|s| s.host_path.clone()),
                    camera: spec.guest_config.camera,
                    screen_cast: spec.guest_config.screen_cast,
                    pw_handle,
                },
            )?;
            (Some(rt), Some(listener))
        }
        None => (None, None),
    };
    let wl_dnd_guard = match (
        spec.guest_config.wayland,
        spec.wayland_socket.clone(),
        spec.grants_dir.clone(),
    ) {
        (true, Some(upstream_wl), Some(grants_dir)) => {
            let dnd_proxy_sock = runtime_dir.join(format!("{profile}.wl-dnd.sock"));
            let guard = WaylandDndProxyGuard::start(&upstream_wl, &dnd_proxy_sock, grants_dir)?;
            spec.wayland_socket = Some(guard.socket_path().to_path_buf());
            Some(guard)
        }
        _ => None,
    };

    let ring = IoUringState::<SupervisorState>::try_new()
        .map_err(|e| io_err("create io_uring ring", e))?;
    let (event_tx, event_bridge) = command_bridge::<SupervisorState, SupervisorEvent>(
        Redispatcher::to::<SupervisorModel>(SupervisorModelAction::Event),
    )
    .map_err(|e| io_err("create supervisor event bridge", e))?;

    let memfd = create_spec_memfd(&spec)?;
    let mut vmm_cmd = Command::new(vmm_bin);
    vmm_cmd
        .arg("--spec-fd")
        .arg(memfd.as_raw_fd().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Some(ref dir) = virglrenderer_lib_dir {
        vmm_cmd.env(
            "LD_LIBRARY_PATH",
            crate::amdgpu_virtio::prepend_ld_library_path(
                dir,
                std::env::var("LD_LIBRARY_PATH").ok().as_deref(),
            ),
        );
    }
    // SAFETY: `pre_exec` runs in the forked child before `execve` and only calls
    // async-signal-safe `sigemptyset` / `sigaddset` / `sigprocmask`.
    unsafe {
        vmm_cmd.pre_exec(|| {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            if libc::sigemptyset(&mut mask) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::sigaddset(&mut mask, libc::SIGTERM) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::sigaddset(&mut mask, libc::SIGINT) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::sigprocmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut vmm_child = vmm_cmd
        .spawn()
        .map_err(|e| io_err(format!("spawn `{}`", vmm_bin.display()), e))?;
    drop(memfd);

    if let Err(err) = wait_for_vmm_startup(profile, &mut vmm_child, &vsock_path) {
        let _ = vmm_child.kill();
        let _ = vmm_child.wait();
        return Err(err);
    }

    let listener = match bind_unix_listener_0600(&sock_path) {
        Ok(l) => l,
        Err(err) => {
            let _ = vmm_child.kill();
            let _ = vmm_child.wait();
            return Err(err);
        }
    };

    if let Some(fd) = ready_fd_owned.take() {
        let mut file = File::from(fd);
        let payload = b"1\n";
        let mut written = 0;
        while written < payload.len() {
            match file.write(&payload[written..]) {
                Ok(0) => break,
                Ok(n) => written += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::BrokenPipe => break,
                Err(err) => {
                    let _ = vmm_child.kill();
                    let _ = vmm_child.wait();
                    return Err(io_err("write supervisor ready_fd", err));
                }
            }
        }
        drop(file);
    }

    let vmm_pid = vmm_child.id();
    let supervisor_pid = std::process::id();
    let vmm_exited = Arc::new((Mutex::new(false), Condvar::new()));

    let reaper_exited = Arc::clone(&vmm_exited);
    let reaper_event_tx = event_tx.clone();
    let reaper_handle = thread::spawn(move || {
        let _ = vmm_child.wait();
        {
            let (lock, cvar) = &*reaper_exited;
            let mut exited = lock.lock().expect("vmm_exited lock poisoned");
            *exited = true;
            cvar.notify_all();
        }
        let _ = reaper_event_tx.send(SupervisorEvent::VmmExited);
    });

    let sig_stop = Arc::new(AtomicBool::new(false));
    let sig_watcher_stop = Arc::clone(&sig_stop);
    let sig_event_tx = event_tx.clone();
    let sig_watcher_handle = match thread::Builder::new()
        .name("microbox-sig-watcher".to_string())
        .spawn(move || {
            let mut pfd = libc::pollfd {
                fd: signal_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            while !sig_watcher_stop.load(Ordering::Acquire) {
                pfd.revents = 0;
                let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    continue;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    let mut siginfo: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
                    let siginfo_size = std::mem::size_of::<libc::signalfd_siginfo>();
                    loop {
                        let n = unsafe {
                            libc::read(
                                signal_fd.as_raw_fd(),
                                (&raw mut siginfo).cast(),
                                siginfo_size,
                            )
                        };
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            if err.kind() == io::ErrorKind::WouldBlock {
                                break;
                            }
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                    }
                    let _ = sig_event_tx.send(SupervisorEvent::Terminate);
                    break;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    break;
                }
            }
        }) {
        Ok(h) => h,
        Err(e) => {
            kill_vmm_if_alive(vmm_pid, &vmm_exited);
            let _ = reaper_handle.join();
            return Err(io_err("spawn microbox-sig-watcher", e));
        }
    };

    let ctx = Arc::new(DaemonContext {
        profile: profile.to_string(),
        supervisor_pid,
        vmm_pid,
        vsock_path,
        vmm_exited: Arc::clone(&vmm_exited),
    });
    let active_handlers = Arc::new((Mutex::new(0usize), Condvar::new()));

    let mut runner = Runner::with_state(SupervisorState);
    runner.add_model(Box::new(ring));
    runner.add_model(Box::new(SupervisorModel {
        ctx: Arc::clone(&ctx),
        active_handlers: Arc::clone(&active_handlers),
        proxy_rt,
        audio_rt,
        portal_rt,
    }));

    let mut kept_listeners: Vec<Arc<UnixListener>> = Vec::new();
    let mut dispatcher = Dispatcher::default();
    dispatcher.start_model2(event_bridge);
    let accept_dispatch = Redispatcher::to::<SupervisorModel>(SupervisorModelAction::Accepted);
    {
        let mut start_accept = |id, listener: UnixListener| {
            let listener = Arc::new(listener);
            kept_listeners.push(Arc::clone(&listener));
            dispatcher.start_model(
                id,
                UnixAcceptModel::new(id, listener, accept_dispatch.clone()),
            );
        };
        start_accept(ACCEPT_ID_CONTROL, listener);
        if let Some(listener) = proxy_listener {
            start_accept(ACCEPT_ID_PROXY, listener);
        }
        if let Some(listener) = audio_listener {
            start_accept(ACCEPT_ID_AUDIO, listener);
        }
        if let Some(listener) = portal_listener {
            start_accept(ACCEPT_ID_PORTAL, listener);
        }
    }

    let _outcome = runner.run(dispatcher);
    drop(kept_listeners);

    sig_stop.store(true, Ordering::Release);
    let _ = sig_watcher_handle.join();

    drain_active_handlers(&active_handlers, HANDLER_DRAIN_TIMEOUT);
    let _ = wait_for_vmm_exit_flag(&vmm_exited, GRACEFUL_STOP_TIMEOUT);
    kill_vmm_if_alive(vmm_pid, &vmm_exited);
    let _ = wait_for_vmm_exit_flag(&vmm_exited, Duration::from_secs(1));
    let _ = reaper_handle.join();
    drop(wl_dnd_guard);
    drop(pw_guard);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "microbox-session-daemon-{prefix}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn supervisor_model_terminate_event_requests_clean_shutdown() {
        let dir = TempDir::new("terminate");
        let sock_path = dir.0.join("ctrl.sock");
        let listener = Arc::new(bind_unix_listener_0600(&sock_path).expect("bind unix listener"));
        let kept_listener = Arc::clone(&listener);

        let ring = IoUringState::<SupervisorState>::try_new().expect("create io_uring ring");
        let (event_tx, event_bridge) = command_bridge::<SupervisorState, SupervisorEvent>(
            Redispatcher::to::<SupervisorModel>(SupervisorModelAction::Event),
        )
        .expect("create event bridge");

        let ctx = Arc::new(DaemonContext {
            profile: "test".to_string(),
            supervisor_pid: std::process::id(),
            vmm_pid: 0,
            vsock_path: dir.0.join("missing.vsock"),
            vmm_exited: Arc::new((Mutex::new(true), Condvar::new())),
        });
        let active_handlers = Arc::new((Mutex::new(0usize), Condvar::new()));

        let mut runner = Runner::with_state(SupervisorState);
        runner.add_model(Box::new(ring));
        runner.add_model(Box::new(SupervisorModel {
            ctx,
            active_handlers,
            proxy_rt: None,
            audio_rt: None,
            portal_rt: None,
        }));

        let mut dispatcher = Dispatcher::default();
        dispatcher.start_model2(event_bridge);
        dispatcher.start_model(
            ACCEPT_ID_CONTROL,
            UnixAcceptModel::new(
                ACCEPT_ID_CONTROL,
                listener,
                Redispatcher::to::<SupervisorModel>(SupervisorModelAction::Accepted),
            ),
        );

        event_tx
            .send(SupervisorEvent::Terminate)
            .expect("send terminate event");

        let start = Instant::now();
        let outcome = runner.run(dispatcher);
        drop(kept_listener);
        assert_eq!(outcome.code, 0);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
