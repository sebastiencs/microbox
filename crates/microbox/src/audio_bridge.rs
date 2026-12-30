use std::ffi::OsStr;
use std::fs;
#[cfg(test)]
use std::fs::Permissions;
use std::io::{self, Read, Write};
use std::net::Shutdown;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
#[cfg(test)]
use std::thread::JoinHandle;

use crate::supervisor::{SupervisorError, io_err};

pub const PA_DESCRIPTOR_LEN: usize = 20;
pub const PA_CHANNEL_CONTROL: u32 = 0xFFFF_FFFF;
pub const PA_FLAG_SHM_MASK: u32 = 0xFF00_0000;
pub const PA_MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
pub const PA_TAG_U32: u8 = b'L';
pub const PA_COMMAND_ERROR: u32 = 0;
pub const PA_ERR_ACCESS: u32 = 1;

// Always-blocked PulseAudio commands.
pub const PA_COMMAND_EXIT: u32 = 7;
pub const PA_COMMAND_LOAD_MODULE: u32 = 51;
pub const PA_COMMAND_UNLOAD_MODULE: u32 = 52;
pub const PA_COMMAND_EXTENSION: u32 = 87;
pub const PA_COMMAND_ENABLE_SRBCHANNEL: u32 = 101;
pub const PA_COMMAND_REGISTER_MEMFD_SHMID: u32 = 103;
pub const PA_COMMAND_SEND_OBJECT_MESSAGE: u32 = 104;

// Capture and source-control commands blocked when `microphone == false`.
pub const PA_COMMAND_CREATE_RECORD_STREAM: u32 = 5;
pub const PA_COMMAND_LOOKUP_SOURCE: u32 = 11;
pub const PA_COMMAND_GET_SOURCE_INFO: u32 = 23;
pub const PA_COMMAND_GET_SOURCE_INFO_LIST: u32 = 24;
pub const PA_COMMAND_GET_SOURCE_OUTPUT_INFO: u32 = 31;
pub const PA_COMMAND_GET_SOURCE_OUTPUT_INFO_LIST: u32 = 32;
pub const PA_COMMAND_SET_SOURCE_VOLUME: u32 = 38;
pub const PA_COMMAND_SET_SOURCE_MUTE: u32 = 40;
pub const PA_COMMAND_SET_DEFAULT_SOURCE: u32 = 45;
pub const PA_COMMAND_KILL_SOURCE_OUTPUT: u32 = 50;
pub const PA_COMMAND_MOVE_SOURCE_OUTPUT: u32 = 68;
pub const PA_COMMAND_SUSPEND_SOURCE: u32 = 71;
pub const PA_COMMAND_SET_SOURCE_PORT: u32 = 97;
pub const PA_COMMAND_SET_SOURCE_OUTPUT_VOLUME: u32 = 98;
pub const PA_COMMAND_SET_SOURCE_OUTPUT_MUTE: u32 = 99;

const MAX_CONCURRENT_AUDIO_CONNS: usize = 32;

/// Parses `(command, tag)` from a PulseAudio `PA_CHANNEL_CONTROL` packet (`L <u32 cmd> L <u32 tag>`).
pub fn parse_pa_control_command(descriptor: &[u8; 20], payload: &[u8]) -> Option<(u32, u32)> {
    let channel = u32::from_be_bytes([descriptor[4], descriptor[5], descriptor[6], descriptor[7]]);
    if channel != PA_CHANNEL_CONTROL {
        return None;
    }
    if payload.len() < 10 || payload[0] != PA_TAG_U32 || payload[5] != PA_TAG_U32 {
        return None;
    }
    let command = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let tag = u32::from_be_bytes([payload[6], payload[7], payload[8], payload[9]]);
    Some((command, tag))
}

/// Returns `true` if `command` must be rejected with `PA_ERR_ACCESS` under the given microphone policy.
pub fn is_blocked_pa_command(command: u32, allow_microphone: bool) -> bool {
    match command {
        PA_COMMAND_EXIT
        | PA_COMMAND_LOAD_MODULE
        | PA_COMMAND_UNLOAD_MODULE
        | PA_COMMAND_EXTENSION
        | PA_COMMAND_ENABLE_SRBCHANNEL
        | PA_COMMAND_REGISTER_MEMFD_SHMID
        | PA_COMMAND_SEND_OBJECT_MESSAGE => true,
        PA_COMMAND_CREATE_RECORD_STREAM
        | PA_COMMAND_LOOKUP_SOURCE
        | PA_COMMAND_GET_SOURCE_INFO
        | PA_COMMAND_GET_SOURCE_INFO_LIST
        | PA_COMMAND_GET_SOURCE_OUTPUT_INFO
        | PA_COMMAND_GET_SOURCE_OUTPUT_INFO_LIST
        | PA_COMMAND_SET_SOURCE_VOLUME
        | PA_COMMAND_SET_SOURCE_MUTE
        | PA_COMMAND_SET_DEFAULT_SOURCE
        | PA_COMMAND_KILL_SOURCE_OUTPUT
        | PA_COMMAND_MOVE_SOURCE_OUTPUT
        | PA_COMMAND_SUSPEND_SOURCE
        | PA_COMMAND_SET_SOURCE_PORT
        | PA_COMMAND_SET_SOURCE_OUTPUT_VOLUME
        | PA_COMMAND_SET_SOURCE_OUTPUT_MUTE => !allow_microphone,
        _ => false,
    }
}

/// Encodes a synthetic 35-byte `PA_COMMAND_ERROR` pstream reply (`length = 15`, `channel = 0xFFFF_FFFF`).
pub fn encode_pa_error_reply(tag: u32, err_code: u32) -> [u8; 35] {
    let mut out = [0u8; 35];
    out[0..4].copy_from_slice(&15u32.to_be_bytes());
    out[4..8].copy_from_slice(&PA_CHANNEL_CONTROL.to_be_bytes());
    // bytes 8..20 remain 0 (offset_hi, offset_lo, flags)
    out[20] = PA_TAG_U32;
    out[21..25].copy_from_slice(&PA_COMMAND_ERROR.to_be_bytes());
    out[25] = PA_TAG_U32;
    out[26..30].copy_from_slice(&tag.to_be_bytes());
    out[30] = PA_TAG_U32;
    out[31..35].copy_from_slice(&err_code.to_be_bytes());
    out
}

fn resolve_host_pulse_socket_from(
    pulse_server: Option<&OsStr>,
    xdg_runtime_dir: Option<&OsStr>,
) -> Result<PathBuf, SupervisorError> {
    if let Some(raw) = pulse_server.filter(|v| !v.is_empty()) {
        let s = raw.to_str().ok_or_else(|| {
            SupervisorError::Protocol("PULSE_SERVER contains non-UTF-8 bytes".to_string())
        })?;
        if let Some(path) = s.strip_prefix("unix:") {
            if path.is_empty() {
                return Err(SupervisorError::Protocol(
                    "PULSE_SERVER `unix:` address has empty path".to_string(),
                ));
            }
            return Ok(PathBuf::from(path));
        }
        if s.starts_with('/') {
            return Ok(PathBuf::from(s));
        }
        return Err(SupervisorError::Protocol(format!(
            "unsupported PULSE_SERVER `{s}`: expected `unix:<path>` or absolute path"
        )));
    }

    let runtime_dir = xdg_runtime_dir.filter(|v| !v.is_empty()).ok_or_else(|| {
        SupervisorError::Protocol("PULSE_SERVER and XDG_RUNTIME_DIR are unset or empty".to_string())
    })?;
    Ok(PathBuf::from(runtime_dir).join("pulse/native"))
}

/// Resolves the host PulseAudio/PipeWire-pulse Unix socket from `$PULSE_SERVER` or `$XDG_RUNTIME_DIR/pulse/native`.
pub fn resolve_host_pulse_socket() -> Result<PathBuf, SupervisorError> {
    let pulse_server = std::env::var_os("PULSE_SERVER");
    let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
    resolve_host_pulse_socket_from(pulse_server.as_deref(), xdg_runtime_dir.as_deref())
}

/// Host-side PulseAudio pstream gate runtime driven by `session_daemon`'s `tema-runner` loop.
pub(crate) struct AudioBridgeRuntime {
    sock_path: PathBuf,
    host_pulse: PathBuf,
    allow_microphone: bool,
    active_conns: Arc<AtomicUsize>,
}

impl AudioBridgeRuntime {
    /// Binds the audio bridge Unix socket at `sock_path` (`0o600`).
    pub(crate) fn bind(
        sock_path: &Path,
        host_pulse: &Path,
        allow_microphone: bool,
    ) -> Result<(Self, UnixListener), SupervisorError> {
        let listener = crate::ring_accept::bind_unix_listener_0600(sock_path)?;
        Ok((
            Self {
                sock_path: sock_path.to_path_buf(),
                host_pulse: host_pulse.to_path_buf(),
                allow_microphone,
                active_conns: Arc::new(AtomicUsize::new(0)),
            },
            listener,
        ))
    }

    /// Spawns a bounded worker thread to handle an accepted PulseAudio client stream.
    pub(crate) fn handle_stream(&self, stream: UnixStream) {
        let Some(conn_guard) = AudioConnGuard::try_acquire(&self.active_conns) else {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        let target_sock = self.host_pulse.clone();
        let allow_microphone = self.allow_microphone;
        let _ = thread::Builder::new()
            .name("microbox-audio-conn".to_string())
            .spawn(move || {
                let _guard = conn_guard;
                handle_audio_connection(stream, &target_sock, allow_microphone);
            });
    }
}

impl Drop for AudioBridgeRuntime {
    fn drop(&mut self) {
        let _ = remove_if_exists(&self.sock_path);
    }
}

/// Owns the host-side PulseAudio gate listener thread and removes its socket on drop.
#[cfg(test)]
pub struct AudioBridgeGuard {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(test)]
impl Drop for AudioBridgeGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.sock_path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = remove_if_exists(&self.sock_path);
    }
}

struct AudioConnGuard {
    active: Arc<AtomicUsize>,
}

impl AudioConnGuard {
    fn try_acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_AUDIO_CONNS {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for AudioConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Release);
    }
}

fn remove_if_exists(path: &Path) -> Result<(), SupervisorError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(format!("remove `{}`", path.display()), err)),
    }
}

fn read_descriptor<R: Read>(reader: &mut R) -> io::Result<Option<[u8; PA_DESCRIPTOR_LEN]>> {
    let mut desc = [0u8; PA_DESCRIPTOR_LEN];
    loop {
        match reader.read(&mut desc[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    reader.read_exact(&mut desc[1..])?;
    Ok(Some(desc))
}

fn descriptor_len_and_flags(desc: &[u8; PA_DESCRIPTOR_LEN]) -> (usize, u32) {
    let length = u32::from_be_bytes([desc[0], desc[1], desc[2], desc[3]]) as usize;
    let flags = u32::from_be_bytes([desc[16], desc[17], desc[18], desc[19]]);
    (length, flags)
}

fn handle_audio_connection(
    mut guest_reader: UnixStream,
    host_pulse_sock: &Path,
    allow_microphone: bool,
) {
    let Ok(mut host_writer) = UnixStream::connect(host_pulse_sock) else {
        let _ = guest_reader.shutdown(Shutdown::Both);
        return;
    };
    let Ok(mut host_reader) = host_writer.try_clone() else {
        let _ = guest_reader.shutdown(Shutdown::Both);
        let _ = host_writer.shutdown(Shutdown::Both);
        return;
    };
    let Ok(guest_writer_raw) = guest_reader.try_clone() else {
        let _ = guest_reader.shutdown(Shutdown::Both);
        let _ = host_writer.shutdown(Shutdown::Both);
        return;
    };
    let guest_writer = Arc::new(std::sync::Mutex::new(guest_writer_raw));
    let guest_writer_host = Arc::clone(&guest_writer);

    // Host -> guest forwarding thread: frame-aligned and holds `guest_writer` lock across
    // each complete `[descriptor + payload]` so synthetic errors never interleave mid-frame.
    let host_to_guest = match thread::Builder::new()
        .name("microbox-audio-h2g".to_string())
        .spawn(move || {
            let mut clean_eof = false;
            loop {
                let desc = match read_descriptor(&mut host_reader) {
                    Ok(Some(d)) => d,
                    Ok(None) => {
                        clean_eof = true;
                        break;
                    }
                    Err(_) => break,
                };
                let (length, flags) = descriptor_len_and_flags(&desc);
                if (flags & PA_FLAG_SHM_MASK) != 0 || length > PA_MAX_FRAME_LEN {
                    break;
                }
                let mut payload = vec![0u8; length];
                if host_reader.read_exact(&mut payload).is_err() {
                    break;
                }
                let Ok(mut gw) = guest_writer_host.lock() else {
                    break;
                };
                if gw.write_all(&desc).is_err() || gw.write_all(&payload).is_err() {
                    break;
                }
            }
            if let Ok(gw) = guest_writer_host.lock() {
                let how = if clean_eof {
                    Shutdown::Write
                } else {
                    Shutdown::Both
                };
                let _ = gw.shutdown(how);
            }
        }) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = guest_reader.shutdown(Shutdown::Both);
            let _ = host_writer.shutdown(Shutdown::Both);
            return;
        }
    };

    let mut clean_eof = false;
    loop {
        let desc = match read_descriptor(&mut guest_reader) {
            Ok(Some(d)) => d,
            Ok(None) => {
                clean_eof = true;
                break;
            }
            Err(_) => break,
        };
        let (length, flags) = descriptor_len_and_flags(&desc);
        // Reject SHM or oversized frames BEFORE reading payload bytes (SHM descriptors report
        // memblock size in `length` while sending only 16 bytes on the wire).
        if (flags & PA_FLAG_SHM_MASK) != 0 || length > PA_MAX_FRAME_LEN {
            break;
        }

        let mut payload = vec![0u8; length];
        if guest_reader.read_exact(&mut payload).is_err() {
            break;
        }

        let channel = u32::from_be_bytes([desc[4], desc[5], desc[6], desc[7]]);
        if channel == PA_CHANNEL_CONTROL {
            let Some((cmd, tag)) = parse_pa_control_command(&desc, &payload) else {
                // Fail closed on malformed control frames: never forward verbatim.
                break;
            };
            if is_blocked_pa_command(cmd, allow_microphone) {
                let reply = encode_pa_error_reply(tag, PA_ERR_ACCESS);
                let Ok(mut gw) = guest_writer.lock() else {
                    break;
                };
                if gw.write_all(&reply).is_err() {
                    break;
                }
                continue;
            }
        }

        if host_writer.write_all(&desc).is_err() || host_writer.write_all(&payload).is_err() {
            break;
        }
    }

    if clean_eof {
        let _ = host_writer.shutdown(Shutdown::Write);
    } else {
        let _ = host_writer.shutdown(Shutdown::Both);
        if let Ok(gw) = guest_writer.lock() {
            let _ = gw.shutdown(Shutdown::Both);
        }
    }
    let _ = host_to_guest.join();
}

/// Starts the host-side PulseAudio pstream gate proxy on `sock_path`.
#[cfg(test)]
pub fn start_audio_bridge(
    sock_path: &Path,
    host_pulse_sock: &Path,
    allow_microphone: bool,
) -> Result<AudioBridgeGuard, SupervisorError> {
    remove_if_exists(sock_path)?;

    let listener = UnixListener::bind(sock_path)
        .map_err(|e| io_err(format!("bind audio bridge `{}`", sock_path.display()), e))?;
    if let Err(err) = fs::set_permissions(sock_path, Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = remove_if_exists(sock_path);
        return Err(io_err(
            format!("chmod audio bridge `{}`", sock_path.display()),
            err,
        ));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let host_sock = host_pulse_sock.to_path_buf();
    let active_conns = Arc::new(AtomicUsize::new(0));

    let handle = thread::Builder::new()
        .name("microbox-audio-accept".to_string())
        .spawn(move || {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if thread_stop.load(Ordering::Acquire) {
                            break;
                        }
                        let Some(conn_guard) = AudioConnGuard::try_acquire(&active_conns) else {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        };
                        let target_sock = host_sock.clone();
                        let _ = thread::Builder::new()
                            .name("microbox-audio-conn".to_string())
                            .spawn(move || {
                                let _guard = conn_guard;
                                handle_audio_connection(stream, &target_sock, allow_microphone);
                            });
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| io_err("spawn audio bridge accept thread", e))?;

    Ok(AudioBridgeGuard {
        sock_path: sock_path.to_path_buf(),
        stop,
        thread: Some(handle),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicI32;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicI32 = AtomicI32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "microbox-audio-{prefix}-{}-{nanos}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn build_pa_control_packet(command: u32, tag: u32, flags: u32, extra: &[u8]) -> Vec<u8> {
        let payload_len = 10 + extra.len();
        let mut out = Vec::with_capacity(PA_DESCRIPTOR_LEN + payload_len);
        out.extend_from_slice(&(payload_len as u32).to_be_bytes());
        out.extend_from_slice(&PA_CHANNEL_CONTROL.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.push(PA_TAG_U32);
        out.extend_from_slice(&command.to_be_bytes());
        out.push(PA_TAG_U32);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(extra);
        out
    }

    fn read_pa_packet(stream: &mut UnixStream) -> io::Result<([u8; PA_DESCRIPTOR_LEN], Vec<u8>)> {
        let mut desc = [0u8; PA_DESCRIPTOR_LEN];
        stream.read_exact(&mut desc)?;
        let len = u32::from_be_bytes([desc[0], desc[1], desc[2], desc[3]]) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload)?;
        Ok((desc, payload))
    }

    #[test]
    fn pa_helpers_parse_block_and_encode_errors() {
        let pkt = build_pa_control_packet(PA_COMMAND_CREATE_RECORD_STREAM, 42, 0, b"extra");
        let desc: [u8; 20] = pkt[..20].try_into().unwrap();
        assert_eq!(
            parse_pa_control_command(&desc, &pkt[20..]),
            Some((PA_COMMAND_CREATE_RECORD_STREAM, 42))
        );

        let mut audio_desc = desc;
        audio_desc[4..8].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(parse_pa_control_command(&audio_desc, &pkt[20..]), None);
        assert_eq!(parse_pa_control_command(&desc, &pkt[20..29]), None);
        let mut bad_tag_payload = pkt[20..].to_vec();
        bad_tag_payload[5] = b't';
        assert_eq!(parse_pa_control_command(&desc, &bad_tag_payload), None);

        for cmd in [
            PA_COMMAND_EXIT,
            PA_COMMAND_LOAD_MODULE,
            PA_COMMAND_UNLOAD_MODULE,
            PA_COMMAND_EXTENSION,
            PA_COMMAND_ENABLE_SRBCHANNEL,
            PA_COMMAND_REGISTER_MEMFD_SHMID,
            PA_COMMAND_SEND_OBJECT_MESSAGE,
        ] {
            assert!(is_blocked_pa_command(cmd, false));
            assert!(is_blocked_pa_command(cmd, true));
        }
        for cmd in [
            PA_COMMAND_CREATE_RECORD_STREAM,
            PA_COMMAND_LOOKUP_SOURCE,
            PA_COMMAND_GET_SOURCE_INFO,
            PA_COMMAND_GET_SOURCE_INFO_LIST,
            PA_COMMAND_GET_SOURCE_OUTPUT_INFO,
            PA_COMMAND_GET_SOURCE_OUTPUT_INFO_LIST,
            PA_COMMAND_SET_SOURCE_VOLUME,
            PA_COMMAND_SET_SOURCE_MUTE,
            PA_COMMAND_SET_DEFAULT_SOURCE,
            PA_COMMAND_KILL_SOURCE_OUTPUT,
            PA_COMMAND_MOVE_SOURCE_OUTPUT,
            PA_COMMAND_SUSPEND_SOURCE,
            PA_COMMAND_SET_SOURCE_PORT,
            PA_COMMAND_SET_SOURCE_OUTPUT_VOLUME,
            PA_COMMAND_SET_SOURCE_OUTPUT_MUTE,
        ] {
            assert!(is_blocked_pa_command(cmd, false));
            assert!(!is_blocked_pa_command(cmd, true));
        }
        assert!(!is_blocked_pa_command(3, false)); // PA_COMMAND_CREATE_PLAYBACK_STREAM

        let err = encode_pa_error_reply(99, PA_ERR_ACCESS);
        let err_desc: [u8; 20] = err[..20].try_into().unwrap();
        assert_eq!(u32::from_be_bytes(err[0..4].try_into().unwrap()), 15);
        assert_eq!(
            parse_pa_control_command(&err_desc, &err[20..]),
            Some((PA_COMMAND_ERROR, 99))
        );
        assert_eq!(err[30], PA_TAG_U32);
        assert_eq!(
            u32::from_be_bytes(err[31..35].try_into().unwrap()),
            PA_ERR_ACCESS
        );
    }

    #[test]
    fn resolve_host_pulse_socket_supports_unix_prefix_abs_path_and_xdg_fallback() {
        assert_eq!(
            resolve_host_pulse_socket_from(
                Some(OsStr::new("unix:/run/user/1000/pulse/custom")),
                Some(OsStr::new("/run/user/1000")),
            )
            .unwrap(),
            PathBuf::from("/run/user/1000/pulse/custom")
        );
        assert_eq!(
            resolve_host_pulse_socket_from(Some(OsStr::new("/tmp/pulse.sock")), None).unwrap(),
            PathBuf::from("/tmp/pulse.sock")
        );
        assert_eq!(
            resolve_host_pulse_socket_from(None, Some(OsStr::new("/run/user/1000"))).unwrap(),
            PathBuf::from("/run/user/1000/pulse/native")
        );
        assert!(resolve_host_pulse_socket_from(Some(OsStr::new("tcp:127.0.0.1")), None).is_err());
        assert!(resolve_host_pulse_socket_from(None, None).is_err());
    }

    #[test]
    fn pa_capture_and_module_commands_blocked_when_microphone_disabled() {
        let dir = TempDir::new("pa-gate");
        let host_sock = dir.path().join("host-pulse.sock");
        let bridge_sock = dir.path().join("guest-pulse.sock");

        let host_listener = UnixListener::bind(&host_sock).expect("bind mock host pulse");
        let seen_cmds = Arc::new(std::sync::Mutex::new(Vec::<(u32, u32)>::new()));
        let seen_clone = Arc::clone(&seen_cmds);

        let host_thread = thread::spawn(move || {
            for conn in host_listener.incoming().take(2) {
                let mut stream = conn.expect("accept host conn");
                while let Ok((desc, payload)) = read_pa_packet(&mut stream) {
                    if let Some((cmd, tag)) = parse_pa_control_command(&desc, &payload) {
                        seen_clone.lock().unwrap().push((cmd, tag));
                        // Echo an empty PA_COMMAND_REPLY (2) with the same tag.
                        let reply = build_pa_control_packet(2, tag, 0, &[]);
                        stream.write_all(&reply).expect("write host reply");
                    }
                }
            }
        });

        // 1. `allow_microphone == false`: CREATE_RECORD_STREAM (5) and LOAD_MODULE (51) are
        //    blocked synthetically without reaching host; CREATE_PLAYBACK_STREAM (3) is forwarded.
        let guard = start_audio_bridge(&bridge_sock, &host_sock, false).expect("start audio gate");
        {
            let mut client = UnixStream::connect(&bridge_sock).expect("connect to audio gate");
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();

            client
                .write_all(&build_pa_control_packet(
                    PA_COMMAND_CREATE_RECORD_STREAM,
                    11,
                    0,
                    b"rec",
                ))
                .unwrap();
            let (desc1, pay1) = read_pa_packet(&mut client).unwrap();
            assert_eq!(
                parse_pa_control_command(&desc1, &pay1),
                Some((PA_COMMAND_ERROR, 11))
            );
            assert_eq!(
                u32::from_be_bytes(pay1[11..15].try_into().unwrap()),
                PA_ERR_ACCESS
            );

            client
                .write_all(&build_pa_control_packet(
                    PA_COMMAND_LOAD_MODULE,
                    12,
                    0,
                    b"mod",
                ))
                .unwrap();
            let (desc2, pay2) = read_pa_packet(&mut client).unwrap();
            assert_eq!(
                parse_pa_control_command(&desc2, &pay2),
                Some((PA_COMMAND_ERROR, 12))
            );
            assert_eq!(
                u32::from_be_bytes(pay2[11..15].try_into().unwrap()),
                PA_ERR_ACCESS
            );

            client
                .write_all(&build_pa_control_packet(3, 13, 0, b"play"))
                .unwrap();
            let (desc3, pay3) = read_pa_packet(&mut client).unwrap();
            assert_eq!(parse_pa_control_command(&desc3, &pay3), Some((2, 13)));
        }
        drop(guard);

        // 2. `allow_microphone == true`: CREATE_RECORD_STREAM (5) IS forwarded, while LOAD_MODULE (51) remains blocked.
        let guard2 =
            start_audio_bridge(&bridge_sock, &host_sock, true).expect("start audio gate mic=true");
        {
            let mut client = UnixStream::connect(&bridge_sock).expect("connect mic=true");
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();

            client
                .write_all(&build_pa_control_packet(
                    PA_COMMAND_CREATE_RECORD_STREAM,
                    21,
                    0,
                    b"rec",
                ))
                .unwrap();
            let (desc1, pay1) = read_pa_packet(&mut client).unwrap();
            assert_eq!(parse_pa_control_command(&desc1, &pay1), Some((2, 21)));

            client
                .write_all(&build_pa_control_packet(
                    PA_COMMAND_LOAD_MODULE,
                    22,
                    0,
                    b"mod",
                ))
                .unwrap();
            let (desc2, pay2) = read_pa_packet(&mut client).unwrap();
            assert_eq!(
                parse_pa_control_command(&desc2, &pay2),
                Some((PA_COMMAND_ERROR, 22))
            );
        }
        drop(guard2);
        host_thread.join().expect("join mock host");

        let recorded = seen_cmds.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![(3, 13), (PA_COMMAND_CREATE_RECORD_STREAM, 21)]
        );
    }

    #[test]
    fn pa_bridge_rejects_shm_flags_and_malformed_control_frames() {
        let dir = TempDir::new("pa-fail-closed");
        let host_sock = dir.path().join("host-pulse.sock");
        let bridge_sock = dir.path().join("guest-pulse.sock");

        let host_listener = UnixListener::bind(&host_sock).expect("bind mock host");
        let received_any = Arc::new(AtomicBool::new(false));
        let received_clone = Arc::clone(&received_any);

        let host_thread = thread::spawn(move || {
            for conn in host_listener.incoming().take(2) {
                let mut stream = conn.expect("accept");
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf)
                    && n > 0
                {
                    received_clone.store(true, Ordering::Relaxed);
                }
            }
        });

        let guard = start_audio_bridge(&bridge_sock, &host_sock, true).expect("start audio gate");

        // 1. SHM flag with huge descriptor length must close immediately without blocking for payload.
        {
            let mut client = UnixStream::connect(&bridge_sock).expect("connect shm test");
            client
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut desc = [0u8; 20];
            desc[0..4].copy_from_slice(&(64u32 * 1024 * 1024).to_be_bytes());
            desc[4..8].copy_from_slice(&0u32.to_be_bytes());
            desc[16..20].copy_from_slice(&PA_FLAG_SHM_MASK.to_be_bytes());
            client.write_all(&desc).unwrap();
            let mut buf = [0u8; 16];
            assert_eq!(client.read(&mut buf).unwrap(), 0);
        }

        // 2. Malformed control frame (< 10 bytes) must fail closed without forwarding.
        {
            let mut client = UnixStream::connect(&bridge_sock).expect("connect malformed test");
            client
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut pkt = [0u8; 24];
            pkt[0..4].copy_from_slice(&4u32.to_be_bytes());
            pkt[4..8].copy_from_slice(&PA_CHANNEL_CONTROL.to_be_bytes());
            pkt[20..24].copy_from_slice(b"bad!");
            client.write_all(&pkt).unwrap();
            let mut buf = [0u8; 16];
            assert_eq!(client.read(&mut buf).unwrap(), 0);
        }

        drop(guard);
        host_thread.join().expect("join mock host");
        assert!(!received_any.load(Ordering::Relaxed));
    }
}
