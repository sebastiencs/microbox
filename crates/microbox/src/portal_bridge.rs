use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions};
#[cfg(test)]
use std::fs::Permissions;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
#[cfg(test)]
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use microbox_core::{
    FileFilter, GUEST_GRANTS_DIR, MAX_OAUTH_HTTP_BYTES, PortalRequest, PortalResponse,
    SettingValue, read_json_frame, sanitize_file_filter, sanitize_file_filters, write_json_frame,
};
use tema_dbus::blocking::BlockingClient;
use tema_dbus::wire::{Message, Value};

use crate::supervisor::{SupervisorError, io_err};
use crate::theme::{MAX_THEME_VALUE_LEN, extract_accent_color_rgb, sanitize_theme_value};

const MAX_OPEN_URI_LEN: usize = 4096;
const MAX_CONCURRENT_PORTAL_CONNS: usize = 32;
pub const MAX_CONCURRENT_OAUTH_RELAYS: usize = 4;
pub const MAX_CONCURRENT_SAVE_WATCHERS: usize = 8;
const SAVE_WATCHER_TIMEOUT: Duration = Duration::from_secs(600);
const SAVE_WATCHER_POLL_MS: libc::c_int = 100;
const SETTINGS_POLL_INTERVAL: Duration = Duration::from_millis(250);
const DBUS_PORTAL_CALL_TIMEOUT: Duration = Duration::from_secs(2);
const DBUS_FILE_CHOOSER_TIMEOUT: Duration = Duration::from_secs(300);
const OAUTH_POLL_INTERVAL: Duration = Duration::from_millis(100);
const OAUTH_RELAY_TIMEOUT: Duration = Duration::from_secs(120);
const OAUTH_GUEST_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const OAUTH_FALLBACK_HTTP_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nMicrobox OAuth callback received. You may close this tab.\n";

/// Configuration for the host-side desktop portal bridge.
#[derive(Debug, Clone)]
pub struct PortalBridgeConfig {
    pub profile: String,
    pub open_uri: bool,
    pub notifications: bool,
    pub file_chooser: bool,
    pub grants_dir: Option<PathBuf>,
}

/// Validates that an `OpenUri` target is an `http://` or `https://` URL with a non-empty host,
/// bounded length, and no whitespace or ASCII control characters.
pub fn validate_open_uri(uri: &str) -> Result<(), String> {
    if uri.len() > MAX_OPEN_URI_LEN {
        return Err(format!("URI exceeds {MAX_OPEN_URI_LEN} bytes"));
    }
    if uri.is_empty() {
        return Err("URI must not be empty".to_string());
    }
    if uri
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
        || uri.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("URI must not contain control characters or whitespace".to_string());
    }
    let rest = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
        .ok_or_else(|| "URI must start with http:// or https://".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host_port.is_empty() {
        return Err("URI must include a non-empty host".to_string());
    }
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((inner, _)) = bracketed.split_once(']') else {
            return Err("URI has malformed IPv6 host".to_string());
        };
        if inner.is_empty() {
            return Err("URI must include a non-empty host".to_string());
        }
    } else {
        let host_only = host_port.split(':').next().unwrap_or("");
        if host_only.is_empty() {
            return Err("URI must include a non-empty host".to_string());
        }
    }
    Ok(())
}

/// Prepends `[microbox:<profile>] ` to a desktop notification summary.
pub fn format_notification_summary(profile: &str, summary: &str) -> String {
    format!("[microbox:{profile}] {summary}")
}

/// Escapes a string into GVariant single-quoted text syntax (`'...'`) for `gdbus call`.
pub fn format_gvariant_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\0' => {}
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Parses `(uint32 <N>,)` stdout returned by `gdbus call` for `org.freedesktop.Notifications.Notify`.
pub fn parse_gdbus_uint32_reply(stdout: &str) -> Option<u32> {
    let trimmed = stdout.trim();
    let inner = trimmed.strip_prefix('(')?.strip_suffix(')')?.trim();
    let inner = inner.strip_suffix(',').unwrap_or(inner).trim();
    let rest = inner.strip_prefix("uint32")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    rest.trim().parse::<u32>().ok()
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn random_16_hex() -> Result<String, SupervisorError> {
    let mut entropy = [0u8; 8];
    let mut urandom = File::open("/dev/urandom").map_err(|e| io_err("open /dev/urandom", e))?;
    urandom
        .read_exact(&mut entropy)
        .map_err(|e| io_err("read /dev/urandom", e))?;
    Ok(encode_lower_hex(&entropy))
}

fn sanitize_basename(raw: &str) -> String {
    let mut cleaned: String = raw
        .chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.starts_with(['.', '-']) {
        cleaned.remove(0);
    }
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    if cleaned.len() > 128 {
        cleaned.truncate(128);
    }
    if cleaned.is_empty() {
        "file".to_string()
    } else {
        cleaned
    }
}

/// Copies a host regular file into `grants_dir` under an unpredictable non-symlink filename
/// (`O_NOFOLLOW | create_new`) and returns `(staged_name, guest_path)` under `/run/microbox-grants`.
pub fn stage_granted_open_file(
    grants_dir: &Path,
    host_file: &Path,
) -> Result<(String, PathBuf), SupervisorError> {
    let mut src_file = File::open(host_file)
        .map_err(|e| io_err(format!("open granted file `{}`", host_file.display()), e))?;
    let meta = src_file
        .metadata()
        .map_err(|e| io_err(format!("stat granted file `{}`", host_file.display()), e))?;
    if !meta.file_type().is_file() {
        return Err(SupervisorError::Protocol(format!(
            "granted path `{}` is not a regular file",
            host_file.display()
        )));
    }

    let raw_base = host_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let sanitized_base = sanitize_basename(raw_base);
    let prefix = random_16_hex()?;
    let staged_name = format!("{prefix}-{sanitized_base}");
    let dest_path = grants_dir.join(&staged_name);

    let mut dest_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&dest_path)
        .map_err(|e| io_err(format!("create staged grant `{}`", dest_path.display()), e))?;

    if let Err(err) = io::copy(&mut src_file, &mut dest_file).and_then(|_| dest_file.flush()) {
        let _ = fs::remove_file(&dest_path);
        return Err(io_err(
            format!("copy granted file to `{}`", dest_path.display()),
            err,
        ));
    }

    let guest_path = PathBuf::from(GUEST_GRANTS_DIR).join(&staged_name);
    Ok((staged_name, guest_path))
}

fn validate_staged_filename(staged_file: &str) -> Result<(), SupervisorError> {
    if staged_file.is_empty()
        || staged_file == "."
        || staged_file == ".."
        || staged_file.contains(['/', '\\', '\0'])
    {
        return Err(SupervisorError::Protocol(format!(
            "invalid staged_file `{staged_file}`: must be a single filename"
        )));
    }
    let mut comps = Path::new(staged_file).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(SupervisorError::Protocol(format!(
            "invalid staged_file `{staged_file}`: must be a single normal path component"
        ))),
    }
}

/// Validates `staged_file` is a single non-symlink regular file in `grants_dir` and copies it to `dest_host_file`.
pub fn copy_out_saved_file(
    grants_dir: &Path,
    staged_file: &str,
    dest_host_file: &Path,
) -> Result<(), SupervisorError> {
    validate_staged_filename(staged_file)?;
    let src_path = grants_dir.join(staged_file);
    let mut src_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&src_path)
        .map_err(|e| io_err(format!("open staged file `{}`", src_path.display()), e))?;
    let meta = src_file
        .metadata()
        .map_err(|e| io_err(format!("stat staged file `{}`", src_path.display()), e))?;
    if !meta.file_type().is_file() {
        return Err(SupervisorError::Protocol(format!(
            "staged file `{}` is not a regular file",
            src_path.display()
        )));
    }

    let mut dest_file = File::create(dest_host_file).map_err(|e| {
        io_err(
            format!("create destination file `{}`", dest_host_file.display()),
            e,
        )
    })?;
    io::copy(&mut src_file, &mut dest_file)
        .and_then(|_| dest_file.flush())
        .map_err(|e| {
            io_err(
                format!("copy saved file to `{}`", dest_host_file.display()),
                e,
            )
        })?;
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes a `file://` URI (with empty or `localhost` authority) into an absolute host `PathBuf`.
pub fn decode_file_uri(uri: &str) -> Option<PathBuf> {
    let rest = uri.strip_prefix("file://")?;
    let path_part = if let Some(after_host) = rest.strip_prefix("localhost") {
        if !after_host.starts_with('/') {
            return None;
        }
        after_host
    } else {
        if !rest.starts_with('/') {
            return None;
        }
        rest
    };

    let raw = path_part.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            let hi = *raw.get(i + 1)?;
            let lo = *raw.get(i + 2)?;
            let byte = (hex_nibble(hi)? << 4) | hex_nibble(lo)?;
            if byte == 0 {
                return None;
            }
            out.push(byte);
            i += 3;
        } else {
            if raw[i] == 0 {
                return None;
            }
            out.push(raw[i]);
            i += 1;
        }
    }

    Some(PathBuf::from(OsString::from_vec(out)))
}

/// Filters and validates a host `org.freedesktop.portal.Settings::SettingChanged` value
/// against the M5b allowlist and bounds.
pub fn filter_allowlisted_setting(
    namespace: &str,
    key: &str,
    val: &Value,
) -> Option<SettingValue> {
    let mut inner = val;
    while let Value::Variant(nested) = inner {
        inner = nested.as_ref();
    }

    match (namespace, key) {
        ("org.freedesktop.appearance", "color-scheme") => match inner {
            Value::Uint32(n) if *n <= 2 => Some(SettingValue::Uint32(*n)),
            _ => None,
        },
        ("org.freedesktop.appearance", "contrast") => match inner {
            Value::Uint32(n) if *n <= 1 => Some(SettingValue::Uint32(*n)),
            _ => None,
        },
        ("org.freedesktop.appearance", "accent-color") => {
            extract_accent_color_rgb(inner).map(SettingValue::AccentColorRgb)
        }
        (
            "org.gnome.desktop.interface",
            "color-scheme" | "gtk-theme" | "icon-theme" | "cursor-theme" | "font-name",
        ) => match inner {
            Value::String(s) => {
                sanitize_theme_value(s, MAX_THEME_VALUE_LEN).map(SettingValue::String)
            }
            _ => None,
        },
        ("org.gnome.desktop.interface", "cursor-size") => match inner {
            Value::Int32(n) if (1..=256).contains(n) => Some(SettingValue::Int32(*n)),
            Value::Uint32(n) if (1..=256).contains(n) => Some(SettingValue::Int32(*n as i32)),
            _ => None,
        },
        _ => None,
    }
}

/// Creates an empty staged save file (`O_NOFOLLOW | create_new`, mode `0o600`) in `grants_dir`
/// and returns `(staged_name, PathBuf::from(GUEST_GRANTS_DIR).join(&staged_name))`.
pub fn create_empty_staged_save_file(
    grants_dir: &Path,
    suggested_name: &str,
) -> Result<(String, PathBuf), SupervisorError> {
    let leaf = suggested_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(suggested_name);
    let sanitized_base = sanitize_basename(leaf);
    let prefix = random_16_hex()?;
    let staged_name = format!("{prefix}-{sanitized_base}");
    let host_path = grants_dir.join(&staged_name);

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&host_path)
        .map_err(|e| io_err(format!("create staged save file `{}`", host_path.display()), e))?;

    let guest_path = PathBuf::from(GUEST_GRANTS_DIR).join(&staged_name);
    Ok((staged_name, guest_path))
}

/// Spawns a bounded `inotify` `IN_CLOSE_WRITE | IN_MOVED_TO` watcher on `grants_dir` that copies
/// `staged_name` out to `dest_host_file` whenever the guest closes it after writing or atomically renames it into place.
pub fn spawn_save_file_inotify_watcher(
    grants_dir: PathBuf,
    staged_name: String,
    dest_host_file: PathBuf,
    stop: Arc<AtomicBool>,
    active_watchers: Arc<AtomicUsize>,
) -> Result<(), SupervisorError> {
    let watcher_guard = ActiveCountGuard::try_acquire(&active_watchers, MAX_CONCURRENT_SAVE_WATCHERS)
        .ok_or_else(|| {
            SupervisorError::Protocol(format!(
                "maximum concurrent save watchers ({MAX_CONCURRENT_SAVE_WATCHERS}) reached"
            ))
        })?;

    let raw_fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if raw_fd < 0 {
        return Err(io_err("inotify_init1", io::Error::last_os_error()));
    }
    let inotify_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let grants_cstr = CString::new(grants_dir.as_os_str().as_bytes()).map_err(|_| {
        SupervisorError::Protocol(format!(
            "grants_dir `{}` contains interior NUL byte",
            grants_dir.display()
        ))
    })?;
    let wd = unsafe {
        libc::inotify_add_watch(
            inotify_fd.as_raw_fd(),
            grants_cstr.as_ptr(),
            libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO,
        )
    };
    if wd < 0 {
        return Err(io_err(
            format!("inotify_add_watch `{}`", grants_dir.display()),
            io::Error::last_os_error(),
        ));
    }

    thread::Builder::new()
        .name("microbox-save-watcher".to_string())
        .spawn(move || {
            let _guard = watcher_guard;
            let deadline = Instant::now() + SAVE_WATCHER_TIMEOUT;
            let mut buf = [0u8; 4096];

            'watcher: loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                let timeout_ms = remaining
                    .as_millis()
                    .min(SAVE_WATCHER_POLL_MS as u128) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd: inotify_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let poll_rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                if poll_rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if poll_rc == 0 {
                    continue;
                }

                let n = unsafe {
                    libc::read(
                        inotify_fd.as_raw_fd(),
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }
                let n = n as usize;

                let event_size = std::mem::size_of::<libc::inotify_event>();
                let mut offset = 0usize;
                while let Some(header_end) = offset.checked_add(event_size) {
                    if header_end > n {
                        break;
                    }
                    let ev = unsafe {
                        std::ptr::read_unaligned(
                            buf.as_ptr().add(offset).cast::<libc::inotify_event>(),
                        )
                    };
                    let Some(next_offset) = header_end.checked_add(ev.len as usize) else {
                        break;
                    };
                    if next_offset > n {
                        break;
                    }
                    let raw_name = &buf[header_end..next_offset];
                    let name = raw_name.split(|&b| b == 0).next().unwrap_or(&[]);
                    if (ev.mask & (libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO)) != 0
                        && name == staged_name.as_bytes()
                    {
                        if let Err(err) =
                            copy_out_saved_file(&grants_dir, &staged_name, &dest_host_file)
                        {
                            eprintln!("microbox: save-file copy-out failed for `{staged_name}`: {err}");
                        }
                    }
                    if (ev.mask & libc::IN_IGNORED) != 0 {
                        break 'watcher;
                    }
                    offset = next_offset;
                }
            }
        })
        .map_err(|e| io_err("spawn save file inotify watcher", e))?;

    Ok(())
}

struct ActiveCountGuard {
    active: Arc<AtomicUsize>,
}

impl ActiveCountGuard {
    fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= limit {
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

impl Drop for ActiveCountGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Release);
    }
}

fn read_bounded_http_request(stream: &mut TcpStream, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut target_len: Option<usize> = None;

    while buf.len() < max_bytes {
        let to_read = (max_bytes - buf.len()).min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if target_len.is_none()
                    && let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    let header_end = idx + 4;
                    let headers = String::from_utf8_lossy(&buf[..idx]);
                    let mut content_len: Option<usize> = None;
                    for line in headers.split("\r\n") {
                        if let Some((name, val)) = line.split_once(':')
                            && name.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = val.trim().parse::<usize>().ok();
                            break;
                        }
                    }
                    let desired = content_len
                        .map_or(header_end, |cl| header_end.saturating_add(cl))
                        .min(max_bytes);
                    target_len = Some(desired);
                }
                if let Some(target) = target_len
                    && buf.len() >= target
                {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if buf.is_empty() {
                    return Err(err);
                }
                break;
            }
            Err(err) => return Err(err),
        }
    }

    Ok(buf)
}

fn bind_oauth_listener(
    port: u16,
    active_relays: &Arc<AtomicUsize>,
) -> Result<(TcpListener, ActiveCountGuard), SupervisorError> {
    #[cfg(not(test))]
    if port < 1024 {
        return Err(SupervisorError::Protocol(format!(
            "oauth_port {port} must be >= 1024"
        )));
    }
    #[cfg(test)]
    if port != 0 && port < 1024 {
        return Err(SupervisorError::Protocol(format!(
            "oauth_port {port} must be >= 1024"
        )));
    }

    let relay_guard = ActiveCountGuard::try_acquire(active_relays, MAX_CONCURRENT_OAUTH_RELAYS)
        .ok_or_else(|| {
            SupervisorError::Protocol(format!(
                "maximum concurrent OAuth callback relays ({MAX_CONCURRENT_OAUTH_RELAYS}) reached"
            ))
        })?;

    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| io_err(format!("bind OAuth relay 127.0.0.1:{port}"), e))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| io_err("set OAuth relay nonblocking", e))?;

    Ok((listener, relay_guard))
}

fn relay_oauth_callback(stream: &mut UnixStream, listener: TcpListener, stop: &Arc<AtomicBool>) {
    let deadline = Instant::now() + OAUTH_RELAY_TIMEOUT;
    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        match listener.accept() {
            Ok((mut browser_stream, _)) => {
                let _ = browser_stream.set_nonblocking(false);
                let _ = browser_stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = browser_stream.set_write_timeout(Some(Duration::from_secs(2)));
                let request = match read_bounded_http_request(
                    &mut browser_stream,
                    MAX_OAUTH_HTTP_BYTES,
                ) {
                    Ok(req) if !req.is_empty() => req,
                    _ => {
                        let _ = browser_stream.shutdown(Shutdown::Both);
                        return;
                    }
                };

                let _ = stream.set_write_timeout(Some(OAUTH_GUEST_REPLY_TIMEOUT));
                let _ = stream.set_read_timeout(Some(OAUTH_GUEST_REPLY_TIMEOUT));

                let guest_response =
                    if write_json_frame(stream, &PortalResponse::OAuthCallback { request }).is_ok() {
                        match read_json_frame::<_, PortalRequest>(stream) {
                            Ok(Some(PortalRequest::OAuthResponse { response }))
                                if !response.is_empty()
                                    && response.len() <= MAX_OAUTH_HTTP_BYTES =>
                            {
                                Some(response)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };

                let reply_bytes = guest_response
                    .as_deref()
                    .unwrap_or(OAUTH_FALLBACK_HTTP_RESPONSE);
                let _ = browser_stream.write_all(reply_bytes);
                let _ = browser_stream.flush();
                let _ = browser_stream.shutdown(Shutdown::Both);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(remaining.min(OAUTH_POLL_INTERVAL));
            }
            Err(_) => break,
        }
    }
}

#[derive(Debug, Clone)]
struct PortalBinaries {
    xdg_open: PathBuf,
    gdbus: PathBuf,
    zenity: PathBuf,
    prefer_dbus: bool,
}

impl Default for PortalBinaries {
    fn default() -> Self {
        Self {
            xdg_open: PathBuf::from("/usr/bin/xdg-open"),
            gdbus: PathBuf::from("/usr/bin/gdbus"),
            zenity: PathBuf::from("/usr/bin/zenity"),
            prefer_dbus: true,
        }
    }
}

/// Host-side desktop portal bridge runtime driven by `session_daemon`'s `tema-runner` loop.
pub(crate) struct PortalBridgeRuntime {
    sock_path: PathBuf,
    grants_dir: Option<PathBuf>,
    cfg: PortalBridgeConfig,
    bins: PortalBinaries,
    stop: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    active_relays: Arc<AtomicUsize>,
    active_watchers: Arc<AtomicUsize>,
}

impl PortalBridgeRuntime {
    /// Binds the portal bridge Unix socket at `sock_path` (`0o600`).
    pub(crate) fn bind(
        sock_path: &Path,
        cfg: PortalBridgeConfig,
    ) -> Result<(Self, UnixListener), SupervisorError> {
        let listener = crate::ring_accept::bind_unix_listener_0600(sock_path)?;
        let grants_dir = if cfg.file_chooser {
            cfg.grants_dir.clone()
        } else {
            None
        };
        Ok((
            Self {
                sock_path: sock_path.to_path_buf(),
                grants_dir,
                cfg,
                bins: PortalBinaries::default(),
                stop: Arc::new(AtomicBool::new(false)),
                active_conns: Arc::new(AtomicUsize::new(0)),
                active_relays: Arc::new(AtomicUsize::new(0)),
                active_watchers: Arc::new(AtomicUsize::new(0)),
            },
            listener,
        ))
    }

    /// Spawns a bounded worker thread to handle an accepted portal client stream.
    pub(crate) fn handle_stream(&self, stream: UnixStream) {
        let Some(conn_guard) =
            ActiveCountGuard::try_acquire(&self.active_conns, MAX_CONCURRENT_PORTAL_CONNS)
        else {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        let conn_cfg = self.cfg.clone();
        let conn_bins = self.bins.clone();
        let conn_stop = Arc::clone(&self.stop);
        let conn_relays = Arc::clone(&self.active_relays);
        let conn_watchers = Arc::clone(&self.active_watchers);
        let _ = thread::Builder::new()
            .name("microbox-portal-conn".to_string())
            .spawn(move || {
                let _guard = conn_guard;
                handle_portal_connection(
                    stream,
                    &conn_cfg,
                    &conn_bins,
                    &conn_stop,
                    &conn_relays,
                    &conn_watchers,
                );
            });
    }
}

impl Drop for PortalBridgeRuntime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = remove_if_exists(&self.sock_path);
        if let Some(ref grants_dir) = self.grants_dir {
            cleanup_dir_contents(grants_dir);
        }
    }
}

/// Owns the host desktop portal bridge thread, cleans up its Unix socket, and removes
/// owned `grants_dir` contents on drop.
#[cfg(test)]
pub struct PortalBridgeGuard {
    sock_path: PathBuf,
    grants_dir: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(test)]
impl Drop for PortalBridgeGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.sock_path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = remove_if_exists(&self.sock_path);
        if let Some(ref grants_dir) = self.grants_dir {
            cleanup_dir_contents(grants_dir);
        }
    }
}

fn remove_if_exists(path: &Path) -> Result<(), SupervisorError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(format!("remove `{}`", path.display()), err)),
    }
}

fn cleanup_dir_contents(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn sanitize_picker_title(title: &str) -> String {
    let cleaned: String = title
        .chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .take(200)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "Select file".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_suggested_filename(name: &str) -> String {
    let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut cleaned: String = leaf
        .chars()
        .filter(|&c| c != '\0' && !c.is_control())
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    while cleaned.starts_with(['-', '.']) {
        cleaned.remove(0);
    }
    if cleaned.len() > 200 {
        let end = cleaned.floor_char_boundary(200);
        cleaned.truncate(end);
    }
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "file".to_string()
    } else {
        cleaned
    }
}

fn err_resp(message: impl Into<String>) -> PortalResponse {
    PortalResponse::Error {
        message: message.into(),
    }
}

enum FilePickerOutcome {
    Selected(Vec<PathBuf>),
    Cancelled,
}

enum DbusPickerError {
    Fallback,
    PortalError(String),
}

fn dbus_notify(
    app_name: &str,
    replaces_id: u32,
    summary: &str,
    body: &str,
    expire_timeout_ms: i32,
) -> Result<u32, String> {
    let mut client = BlockingClient::connect_session(DBUS_PORTAL_CALL_TIMEOUT)
        .map_err(|e| format!("connect session D-Bus: {e}"))?;
    let msg = Message::method_call(
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
        "Notify",
    )
    .arg(app_name)
    .arg(replaces_id)
    .arg("")
    .arg(summary)
    .arg(body)
    .arg(Value::string_array(Vec::new()))
    .arg(Value::dict_sv(Vec::new()))
    .arg(expire_timeout_ms);

    let reply = client
        .call(msg, &[], DBUS_PORTAL_CALL_TIMEOUT)
        .map_err(|e| format!("D-Bus Notify failed: {e}"))?;
    match reply.msg.body.as_slice() {
        [Value::Uint32(id)] => Ok(*id),
        other => Err(format!("unexpected D-Bus Notify reply: {other:?}")),
    }
}

fn dbus_close_notification(id: u32) -> Result<(), String> {
    let mut client = BlockingClient::connect_session(DBUS_PORTAL_CALL_TIMEOUT)
        .map_err(|e| format!("connect session D-Bus: {e}"))?;
    let msg = Message::method_call(
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
        "CloseNotification",
    )
    .arg(id);

    client
        .call(msg, &[], DBUS_PORTAL_CALL_TIMEOUT)
        .map_err(|e| format!("D-Bus CloseNotification failed: {e}"))?;
    Ok(())
}

struct FilePickerOptions<'a> {
    is_save: bool,
    title: &'a str,
    multiple: bool,
    directory: bool,
    suggested_name: Option<&'a str>,
    filters: &'a [FileFilter],
    current_filter: Option<&'a FileFilter>,
}

pub fn file_filter_to_dbus_value(filter: &FileFilter) -> Value {
    Value::Struct(vec![
        Value::String(filter.name.clone()),
        Value::Array {
            elem_sig: "(us)".to_string(),
            items: filter
                .patterns
                .iter()
                .map(|p| {
                    Value::Struct(vec![
                        Value::Uint32(p.kind),
                        Value::String(p.pattern.clone()),
                    ])
                })
                .collect(),
        },
    ])
}

pub fn file_filters_to_dbus_value(filters: &[FileFilter]) -> Value {
    Value::Array {
        elem_sig: "(sa(us))".to_string(),
        items: filters.iter().map(file_filter_to_dbus_value).collect(),
    }
}

fn zenity_filter_args(filters: &[FileFilter]) -> Vec<String> {
    let sanitized = sanitize_file_filters(filters);
    let mut args = Vec::new();
    for filter in sanitized {
        let globs: Vec<String> = filter
            .patterns
            .iter()
            .filter(|p| p.kind == 0)
            .filter_map(|p| {
                let cleaned: String = p
                    .pattern
                    .chars()
                    .filter(|&c| !matches!(c, '\0' | '\r' | '\n' | '|'))
                    .collect();
                if cleaned.is_empty() {
                    None
                } else {
                    Some(cleaned)
                }
            })
            .collect();
        if globs.is_empty() {
            continue;
        }
        let name: String = filter
            .name
            .chars()
            .filter(|&c| !matches!(c, '\0' | '\r' | '\n' | '|'))
            .collect();
        let name = if name.is_empty() {
            "Files".to_string()
        } else {
            name
        };
        args.push(format!("--file-filter={name} | {}", globs.join(" ")));
    }
    args
}

fn dbus_file_chooser(opts: &FilePickerOptions<'_>) -> Result<FilePickerOutcome, DbusPickerError> {
    let mut client = BlockingClient::connect_session(DBUS_PORTAL_CALL_TIMEOUT)
        .map_err(|_| DbusPickerError::Fallback)?;
    client
        .add_match(
            "type='signal',interface='org.freedesktop.portal.Request',member='Response'",
            DBUS_PORTAL_CALL_TIMEOUT,
        )
        .map_err(|_| DbusPickerError::Fallback)?;

    let filters = sanitize_file_filters(opts.filters);
    let current_filter = opts.current_filter.and_then(sanitize_file_filter);

    let mut options = Vec::new();
    if opts.is_save {
        if let Some(name) = opts.suggested_name {
            options.push((
                "current_name".to_string(),
                Value::String(sanitize_suggested_filename(name)),
            ));
        }
    } else {
        options.push(("multiple".to_string(), Value::Boolean(opts.multiple)));
        if opts.directory {
            options.push(("directory".to_string(), Value::Boolean(true)));
        }
    }
    if !filters.is_empty() {
        options.push(("filters".to_string(), file_filters_to_dbus_value(&filters)));
    }
    if let Some(ref cf) = current_filter {
        options.push(("current_filter".to_string(), file_filter_to_dbus_value(cf)));
    }

    let method = if opts.is_save { "SaveFile" } else { "OpenFile" };
    let msg = Message::method_call(
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.FileChooser",
        method,
    )
    .arg("")
    .arg(sanitize_picker_title(opts.title))
    .arg(Value::dict_sv(options));

    let reply = client
        .call(msg, &[], DBUS_PORTAL_CALL_TIMEOUT)
        .map_err(|_| DbusPickerError::Fallback)?;
    let handle_path = match reply.msg.body.as_slice() {
        [Value::ObjectPath(path)] => path.clone(),
        _ => return Err(DbusPickerError::Fallback),
    };

    let signal = client
        .wait_for_signal(
            |m| {
                m.msg.path.as_deref() == Some(handle_path.as_str())
                    && m.msg.interface.as_deref() == Some("org.freedesktop.portal.Request")
                    && m.msg.member.as_deref() == Some("Response")
            },
            Some(DBUS_FILE_CHOOSER_TIMEOUT),
        )
        .map_err(|e| DbusPickerError::PortalError(format!("wait for file chooser response: {e}")))?
        .ok_or_else(|| DbusPickerError::PortalError("file chooser timed out".to_string()))?;

    match signal.msg.body.as_slice() {
        [Value::Uint32(1), _] => Ok(FilePickerOutcome::Cancelled),
        [Value::Uint32(0), Value::Array { items, .. }] => {
            let mut paths = Vec::new();
            for item in items {
                let Value::DictEntry(k, v) = item else {
                    continue;
                };
                if !matches!(k.as_ref(), Value::String(s) if s == "uris") {
                    continue;
                }
                let mut inner = v.as_ref();
                while let Value::Variant(nested) = inner {
                    inner = nested.as_ref();
                }
                let Value::Array { items: uri_items, .. } = inner else {
                    return Err(DbusPickerError::PortalError(
                        "malformed file chooser uris field".to_string(),
                    ));
                };
                for u in uri_items {
                    if let Value::String(uri_str) = u
                        && let Some(path) = decode_file_uri(uri_str)
                    {
                        paths.push(path);
                    }
                }
            }
            if paths.is_empty() {
                Ok(FilePickerOutcome::Cancelled)
            } else {
                Ok(FilePickerOutcome::Selected(paths))
            }
        }
        [Value::Uint32(code), _] => Err(DbusPickerError::PortalError(format!(
            "file chooser failed with portal response code {code}"
        ))),
        other => Err(DbusPickerError::PortalError(format!(
            "unexpected file chooser Response payload: {other:?}"
        ))),
    }
}

fn run_zenity_file_picker(
    zenity: &Path,
    opts: &FilePickerOptions<'_>,
) -> Result<FilePickerOutcome, String> {
    let mut cmd = Command::new(zenity);
    cmd.arg("--file-selection");
    if opts.is_save {
        cmd.arg("--save");
    }
    cmd.arg("--separator=\n")
        .arg(format!("--title={}", sanitize_picker_title(opts.title)))
        .stdin(Stdio::null());
    if opts.is_save {
        if let Some(name) = opts.suggested_name {
            cmd.arg(format!("--filename={}", sanitize_suggested_filename(name)));
        }
    } else {
        if opts.multiple {
            cmd.arg("--multiple");
        }
        if opts.directory {
            cmd.arg("--directory");
        }
    }
    for arg in zenity_filter_args(opts.filters) {
        cmd.arg(arg);
    }

    let output = match cmd.output() {
        Ok(out) => out,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err("no interactive file picker binary (zenity) available on host".to_string());
        }
        Err(err) => {
            return Err(format!("run `{}`: {err}", zenity.display()));
        }
    };
    if output.status.code() == Some(1) {
        return Ok(FilePickerOutcome::Cancelled);
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "file picker failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let selected: Vec<PathBuf> = stdout
        .split('\n')
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect();
    if selected.is_empty() {
        Ok(FilePickerOutcome::Cancelled)
    } else {
        Ok(FilePickerOutcome::Selected(selected))
    }
}

fn pick_host_files(
    bins: &PortalBinaries,
    opts: &FilePickerOptions<'_>,
) -> Result<Vec<PathBuf>, String> {
    let outcome = if bins.prefer_dbus {
        match dbus_file_chooser(opts) {
            Ok(outcome) => outcome,
            Err(DbusPickerError::Fallback) => run_zenity_file_picker(&bins.zenity, opts)?,
            Err(DbusPickerError::PortalError(msg)) => return Err(msg),
        }
    } else {
        run_zenity_file_picker(&bins.zenity, opts)?
    };

    match outcome {
        FilePickerOutcome::Selected(paths) if !paths.is_empty() => Ok(paths),
        FilePickerOutcome::Selected(_) | FilePickerOutcome::Cancelled => {
            Err("file selection cancelled".to_string())
        }
    }
}

fn handle_portal_request(
    req: PortalRequest,
    cfg: &PortalBridgeConfig,
    bins: &PortalBinaries,
    stop: &Arc<AtomicBool>,
    active_watchers: &Arc<AtomicUsize>,
) -> PortalResponse {
    match req {
        PortalRequest::OpenUri { uri, oauth_port: _ } => {
            if !cfg.open_uri {
                return err_resp("open-uri bridge is disabled");
            }
            if let Err(msg) = validate_open_uri(&uri) {
                return err_resp(msg);
            }
            match Command::new(&bins.xdg_open)
                .arg(&uri)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(mut child) => {
                    let _ = thread::Builder::new()
                        .name("microbox-xdg-open-reap".to_string())
                        .spawn(move || {
                            let _ = child.wait();
                        });
                    PortalResponse::Ok
                }
                Err(err) => err_resp(format!("spawn `{}`: {err}", bins.xdg_open.display())),
            }
        }
        PortalRequest::Notify {
            app_name,
            summary,
            body,
            replaces_id,
            expire_timeout_ms,
        } => {
            if !cfg.notifications {
                return err_resp("notifications bridge is disabled");
            }
            let tagged_summary = format_notification_summary(&cfg.profile, &summary);
            if bins.prefer_dbus {
                return match dbus_notify(
                    &app_name,
                    replaces_id,
                    &tagged_summary,
                    &body,
                    expire_timeout_ms,
                ) {
                    Ok(id) => PortalResponse::NotificationId { id },
                    Err(msg) => err_resp(msg),
                };
            }
            let output = match Command::new(&bins.gdbus)
                .arg("call")
                .arg("--session")
                .arg("--dest")
                .arg("org.freedesktop.Notifications")
                .arg("--object-path")
                .arg("/org/freedesktop/Notifications")
                .arg("--method")
                .arg("org.freedesktop.Notifications.Notify")
                .arg("--")
                .arg(format_gvariant_string(&app_name))
                .arg(format!("uint32 {replaces_id}"))
                .arg("''")
                .arg(format_gvariant_string(&tagged_summary))
                .arg(format_gvariant_string(&body))
                .arg("@as []")
                .arg("@a{sv} {}")
                .arg(format!("int32 {expire_timeout_ms}"))
                .stdin(Stdio::null())
                .output()
            {
                Ok(output) => output,
                Err(err) => {
                    return err_resp(format!("run `{}`: {err}", bins.gdbus.display()));
                }
            };
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return err_resp(format!(
                    "gdbus Notify failed ({}): {}",
                    output.status,
                    stderr.trim()
                ));
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            match parse_gdbus_uint32_reply(&stdout) {
                Some(id) => PortalResponse::NotificationId { id },
                None => err_resp(format!("unexpected gdbus Notify output: {}", stdout.trim())),
            }
        }
        PortalRequest::CloseNotification { id } => {
            if !cfg.notifications {
                return err_resp("notifications bridge is disabled");
            }
            if bins.prefer_dbus {
                return match dbus_close_notification(id) {
                    Ok(()) => PortalResponse::Ok,
                    Err(msg) => err_resp(msg),
                };
            }
            let output = match Command::new(&bins.gdbus)
                .arg("call")
                .arg("--session")
                .arg("--dest")
                .arg("org.freedesktop.Notifications")
                .arg("--object-path")
                .arg("/org/freedesktop/Notifications")
                .arg("--method")
                .arg("org.freedesktop.Notifications.CloseNotification")
                .arg("--")
                .arg(format!("uint32 {id}"))
                .stdin(Stdio::null())
                .output()
            {
                Ok(output) => output,
                Err(err) => {
                    return err_resp(format!("run `{}`: {err}", bins.gdbus.display()));
                }
            };
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return err_resp(format!(
                    "gdbus CloseNotification failed ({}): {}",
                    output.status,
                    stderr.trim()
                ));
            }
            PortalResponse::Ok
        }
        PortalRequest::OpenFile {
            title,
            multiple,
            directory,
            filters,
            current_filter,
        } => {
            if !cfg.file_chooser {
                return err_resp("file-chooser bridge is disabled");
            }
            let Some(ref grants_dir) = cfg.grants_dir else {
                return err_resp("grants directory is not configured");
            };
            let opts = FilePickerOptions {
                is_save: false,
                title: &title,
                multiple,
                directory,
                suggested_name: None,
                filters: &filters,
                current_filter: current_filter.as_ref(),
            };
            let selected = match pick_host_files(bins, &opts) {
                Ok(paths) => paths,
                Err(msg) => return err_resp(msg),
            };
            let mut guest_paths = Vec::with_capacity(selected.len());
            for host_path in selected {
                let (staged_name, guest_path) = match stage_granted_open_file(grants_dir, &host_path) {
                    Ok(staged) => staged,
                    Err(err) => return err_resp(err.to_string()),
                };
                if let Err(err) = spawn_save_file_inotify_watcher(
                    grants_dir.clone(),
                    staged_name,
                    host_path,
                    Arc::clone(stop),
                    Arc::clone(active_watchers),
                ) {
                    eprintln!("microbox: save-back watcher unavailable for OpenFile grant: {err}");
                }
                guest_paths.push(guest_path);
            }
            PortalResponse::GrantedFiles { guest_paths }
        }
        PortalRequest::SaveFile {
            title,
            suggested_name,
            staged_file,
        } => {
            if !cfg.file_chooser {
                return err_resp("file-chooser bridge is disabled");
            }
            let Some(ref grants_dir) = cfg.grants_dir else {
                return err_resp("grants directory is not configured");
            };
            if let Err(err) = validate_staged_filename(&staged_file) {
                return err_resp(err.to_string());
            }
            let opts = FilePickerOptions {
                is_save: true,
                title: &title,
                multiple: false,
                directory: false,
                suggested_name: Some(&suggested_name),
                filters: &[],
                current_filter: None,
            };
            let selected = match pick_host_files(bins, &opts) {
                Ok(paths) => paths,
                Err(msg) => return err_resp(msg),
            };
            let Some(dest_path) = selected.into_iter().next() else {
                return err_resp("file selection cancelled");
            };
            match copy_out_saved_file(grants_dir, &staged_file, &dest_path) {
                Ok(()) => PortalResponse::Ok,
                Err(err) => err_resp(err.to_string()),
            }
        }
        PortalRequest::PrepareSaveFile {
            title,
            suggested_name,
            filters,
            current_filter,
        } => {
            if !cfg.file_chooser {
                return err_resp("file-chooser bridge is disabled");
            }
            let Some(ref grants_dir) = cfg.grants_dir else {
                return err_resp("grants directory is not configured");
            };
            let opts = FilePickerOptions {
                is_save: true,
                title: &title,
                multiple: false,
                directory: false,
                suggested_name: Some(&suggested_name),
                filters: &filters,
                current_filter: current_filter.as_ref(),
            };
            let selected = match pick_host_files(bins, &opts) {
                Ok(paths) => paths,
                Err(msg) => return err_resp(msg),
            };
            let Some(dest_host_file) = selected.into_iter().next() else {
                return err_resp("file selection cancelled");
            };
            let (staged_name, guest_path) =
                match create_empty_staged_save_file(grants_dir, &suggested_name) {
                    Ok(created) => created,
                    Err(err) => return err_resp(err.to_string()),
                };
            if let Err(err) = spawn_save_file_inotify_watcher(
                grants_dir.clone(),
                staged_name.clone(),
                dest_host_file,
                Arc::clone(stop),
                Arc::clone(active_watchers),
            ) {
                let _ = remove_if_exists(&grants_dir.join(&staged_name));
                return err_resp(err.to_string());
            }
            PortalResponse::GrantedFiles {
                guest_paths: vec![guest_path],
            }
        }
        PortalRequest::SubscribeSettings => {
            err_resp("subscribe-settings must be handled on connection")
        }
        PortalRequest::OAuthResponse { .. } => {
            err_resp("unexpected oauth-response outside active OAuth relay")
        }
    }
}

fn peer_disconnected(stream: &UnixStream) -> bool {
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLIN | libc::POLLRDHUP,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc > 0 {
        if (pfd.revents & (libc::POLLHUP | libc::POLLRDHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            return true;
        }
        if (pfd.revents & libc::POLLIN) != 0 {
            let mut byte = 0u8;
            let n = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    (&mut byte as *mut u8).cast::<libc::c_void>(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if n == 0 {
                return true;
            }
        }
    }
    false
}

fn handle_subscribe_settings(stream: &mut UnixStream, stop: &Arc<AtomicBool>) {
    let Ok(mut client) = BlockingClient::connect_session(DBUS_PORTAL_CALL_TIMEOUT) else {
        return;
    };
    if client
        .add_match(
            "type='signal',interface='org.freedesktop.portal.Settings',member='SettingChanged'",
            DBUS_PORTAL_CALL_TIMEOUT,
        )
        .is_err()
    {
        return;
    }

    while !stop.load(Ordering::Acquire) {
        if peer_disconnected(stream) {
            break;
        }
        let sig = client.wait_for_signal(
            |m| {
                m.msg.interface.as_deref() == Some("org.freedesktop.portal.Settings")
                    && m.msg.member.as_deref() == Some("SettingChanged")
            },
            Some(SETTINGS_POLL_INTERVAL),
        );
        if peer_disconnected(stream) {
            break;
        }
        match sig {
            Ok(None) => continue,
            Ok(Some(received)) => {
                let mut body = received.msg.body.into_iter();
                let (Some(Value::String(ns)), Some(Value::String(key)), Some(val)) =
                    (body.next(), body.next(), body.next())
                else {
                    continue;
                };
                if body.next().is_some() {
                    continue;
                }
                if let Some(sv) = filter_allowlisted_setting(&ns, &key, &val) {
                    let _ = stream.set_write_timeout(Some(DBUS_PORTAL_CALL_TIMEOUT));
                    if write_json_frame(
                        stream,
                        &PortalResponse::SettingChanged {
                            namespace: ns,
                            key,
                            value: sv,
                        },
                    )
                    .is_err()
                    {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
}

fn handle_portal_connection(
    mut stream: UnixStream,
    cfg: &PortalBridgeConfig,
    bins: &PortalBinaries,
    stop: &Arc<AtomicBool>,
    active_relays: &Arc<AtomicUsize>,
    active_watchers: &Arc<AtomicUsize>,
) {
    loop {
        match read_json_frame::<_, PortalRequest>(&mut stream) {
            Ok(Some(PortalRequest::OpenUri {
                uri,
                oauth_port: Some(port),
            })) => {
                if !cfg.open_uri {
                    if write_json_frame(&mut stream, &err_resp("open-uri bridge is disabled"))
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                if let Err(msg) = validate_open_uri(&uri) {
                    if write_json_frame(&mut stream, &err_resp(msg)).is_err() {
                        break;
                    }
                    continue;
                }
                let (listener, relay_guard) = match bind_oauth_listener(port, active_relays) {
                    Ok(bound) => bound,
                    Err(err) => {
                        if write_json_frame(&mut stream, &err_resp(err.to_string())).is_err() {
                            break;
                        }
                        continue;
                    }
                };
                match Command::new(&bins.xdg_open)
                    .arg(&uri)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(mut child) => {
                        let _ = thread::Builder::new()
                            .name("microbox-xdg-open-reap".to_string())
                            .spawn(move || {
                                let _ = child.wait();
                            });
                    }
                    Err(err) => {
                        drop(listener);
                        drop(relay_guard);
                        if write_json_frame(
                            &mut stream,
                            &err_resp(format!("spawn `{}`: {err}", bins.xdg_open.display())),
                        )
                        .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                }
                if write_json_frame(&mut stream, &PortalResponse::Ok).is_err() {
                    break;
                }
                relay_oauth_callback(&mut stream, listener, stop);
                drop(relay_guard);
                break;
            }
            Ok(Some(PortalRequest::SubscribeSettings)) => {
                handle_subscribe_settings(&mut stream, stop);
                break;
            }
            Ok(Some(req)) => {
                let resp = handle_portal_request(req, cfg, bins, stop, active_watchers);
                if write_json_frame(&mut stream, &resp).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                let _ = write_json_frame(
                    &mut stream,
                    &err_resp(format!("invalid portal request: {err}")),
                );
                break;
            }
        }
    }
}

/// Starts the host-side desktop portal bridge listening on `sock_path`.
#[cfg(test)]
pub fn start_portal_bridge(
    sock_path: &Path,
    cfg: PortalBridgeConfig,
) -> Result<PortalBridgeGuard, SupervisorError> {
    start_portal_bridge_with_bins(sock_path, cfg, PortalBinaries::default())
}

#[cfg(test)]
fn start_portal_bridge_with_bins(
    sock_path: &Path,
    cfg: PortalBridgeConfig,
    bins: PortalBinaries,
) -> Result<PortalBridgeGuard, SupervisorError> {
    remove_if_exists(sock_path)?;

    let listener = UnixListener::bind(sock_path)
        .map_err(|e| io_err(format!("bind portal bridge `{}`", sock_path.display()), e))?;
    if let Err(err) = fs::set_permissions(sock_path, Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = remove_if_exists(sock_path);
        return Err(io_err(
            format!("chmod portal bridge `{}`", sock_path.display()),
            err,
        ));
    }

    let owned_grants_dir = if cfg.file_chooser {
        cfg.grants_dir.clone()
    } else {
        None
    };
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let active_conns = Arc::new(AtomicUsize::new(0));
    let active_relays = Arc::new(AtomicUsize::new(0));
    let active_watchers = Arc::new(AtomicUsize::new(0));

    let handle = thread::Builder::new()
        .name("microbox-portal-accept".to_string())
        .spawn(move || {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if thread_stop.load(Ordering::Acquire) {
                            break;
                        }
                        let Some(conn_guard) = ActiveCountGuard::try_acquire(
                            &active_conns,
                            MAX_CONCURRENT_PORTAL_CONNS,
                        ) else {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        };
                        let conn_cfg = cfg.clone();
                        let conn_bins = bins.clone();
                        let conn_stop = Arc::clone(&thread_stop);
                        let conn_relays = Arc::clone(&active_relays);
                        let conn_watchers = Arc::clone(&active_watchers);
                        let _ = thread::Builder::new()
                            .name("microbox-portal-conn".to_string())
                            .spawn(move || {
                                let _guard = conn_guard;
                                handle_portal_connection(
                                    stream,
                                    &conn_cfg,
                                    &conn_bins,
                                    &conn_stop,
                                    &conn_relays,
                                    &conn_watchers,
                                );
                            });
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| io_err("spawn portal bridge accept thread", e))?;

    Ok(PortalBridgeGuard {
        sock_path: sock_path.to_path_buf(),
        grants_dir: owned_grants_dir,
        stop,
        thread: Some(handle),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::AtomicI32;
    use std::time::{SystemTime, UNIX_EPOCH};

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
                "microbox-portal-{prefix}-{}-{nanos}-{n}",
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

    fn write_exec_script(path: &Path, contents: &str) {
        fs::write(path, contents).expect("write script");
        fs::set_permissions(path, Permissions::from_mode(0o755)).expect("chmod script");
    }

    fn roundtrip_portal(stream: &mut UnixStream, req: &PortalRequest) -> PortalResponse {
        write_json_frame(stream, req).expect("write PortalRequest");
        read_json_frame::<_, PortalResponse>(stream)
            .expect("read PortalResponse")
            .expect("expected PortalResponse frame")
    }

    #[test]
    fn validate_open_uri_rejects_non_http_and_control_chars() {
        assert!(validate_open_uri("https://example.com/oauth?code=123&state=abc#frag").is_ok());
        assert!(validate_open_uri("http://127.0.0.1:8080/callback").is_ok());
        assert!(validate_open_uri("http://[::1]:9000/cb").is_ok());

        for bad in [
            "",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.com/file",
            "HTTP://example.com",
            "http://",
            "https:///path",
            "https://?q=1",
            "https://:8080/a",
            "https://[]/a",
            "https://user@/a",
            "https://example.com/with space",
            "https://example.com/with\ttab",
            "https://example.com/with\nnewline",
            "https://example.com/with\rreturn",
            "https://example.com/with\0nul",
            "https://example.com/with\x7fdel",
        ] {
            assert!(
                validate_open_uri(bad).is_err(),
                "expected URI `{bad:?}` to be rejected"
            );
        }

        let too_long = format!("https://example.com/{}", "a".repeat(MAX_OPEN_URI_LEN));
        assert!(validate_open_uri(&too_long).is_err());
    }

    #[test]
    fn file_chooser_grants_copy_in_and_copy_out_reject_traversal_and_symlinks() {
        let dir = TempDir::new("grants");
        let host_dir = dir.path().join("host");
        let grants_dir = dir.path().join("grants");
        fs::create_dir_all(&host_dir).unwrap();
        fs::create_dir_all(&grants_dir).unwrap();

        let src_file = host_dir.join("My .. Report (final).txt");
        fs::write(&src_file, b"granted-open-payload").unwrap();

        let (_staged_name, guest_path) =
            stage_granted_open_file(&grants_dir, &src_file).expect("stage open file");
        assert!(guest_path.starts_with(GUEST_GRANTS_DIR));
        let staged_name = guest_path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("staged file name");
        assert_eq!(staged_name.split('-').next().unwrap().len(), 16);
        let staged_host_path = grants_dir.join(staged_name);
        assert_eq!(
            fs::read(&staged_host_path).unwrap(),
            b"granted-open-payload"
        );
        let mode = fs::metadata(&staged_host_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // Non-regular file rejected.
        assert!(stage_granted_open_file(&grants_dir, &host_dir).is_err());

        // Copy out succeeds for normal regular staged file.
        let save_staged = grants_dir.join("save-out.txt");
        fs::write(&save_staged, b"saved-from-guest").unwrap();
        let dest_file = host_dir.join("saved.txt");
        copy_out_saved_file(&grants_dir, "save-out.txt", &dest_file).expect("copy out saved");
        assert_eq!(fs::read(&dest_file).unwrap(), b"saved-from-guest");

        // Reject traversal / invalid filenames.
        for bad_name in [
            "",
            ".",
            "..",
            "../host/secret",
            "sub/file",
            "sub\\file",
            "bad\0name",
        ] {
            assert!(
                copy_out_saved_file(&grants_dir, bad_name, &dest_file).is_err(),
                "expected `{bad_name:?}` to be rejected"
            );
        }

        // Reject symlink inside grants_dir via O_NOFOLLOW.
        let secret = host_dir.join("secret.txt");
        fs::write(&secret, b"host-secret").unwrap();
        let sym_staged = grants_dir.join("evil-link");
        symlink(&secret, &sym_staged).unwrap();
        assert!(copy_out_saved_file(&grants_dir, "evil-link", &dest_file).is_err());
    }

    #[test]
    fn portal_bridge_rejects_disabled_capabilities_and_formats_notification() {
        assert_eq!(
            format_notification_summary("dev", "Build finished"),
            "[microbox:dev] Build finished"
        );
        assert_eq!(
            format_gvariant_string("hi '\\\n\r\t\0!"),
            "'hi \\'\\\\\\n\\r\\t!'"
        );
        assert_eq!(parse_gdbus_uint32_reply("(uint32 42,)\n"), Some(42));
        assert_eq!(parse_gdbus_uint32_reply("(uint32 0,)"), Some(0));
        assert_eq!(parse_gdbus_uint32_reply("(string 'nope',)"), None);
        assert_eq!(parse_gdbus_uint32_reply("(uint32x 5,)"), None);

        let dir = TempDir::new("portal-disabled");
        let sock = dir.path().join("portal.sock");
        let guard = start_portal_bridge(
            &sock,
            PortalBridgeConfig {
                profile: "dev".to_string(),
                open_uri: false,
                notifications: false,
                file_chooser: false,
                grants_dir: None,
            },
        )
        .expect("start disabled portal bridge");

        let mut client = UnixStream::connect(&sock).expect("connect portal");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        for req in [
            PortalRequest::OpenUri {
                uri: "https://example.com".to_string(),
                oauth_port: None,
            },
            PortalRequest::Notify {
                app_name: "app".to_string(),
                summary: "sum".to_string(),
                body: "body".to_string(),
                replaces_id: 0,
                expire_timeout_ms: -1,
            },
            PortalRequest::CloseNotification { id: 77 },
            PortalRequest::OpenFile {
                title: "Open".to_string(),
                multiple: false,
                directory: false,
                filters: Vec::new(),
                current_filter: None,
            },
            PortalRequest::SaveFile {
                title: "Save".to_string(),
                suggested_name: "out.txt".to_string(),
                staged_file: "staged.txt".to_string(),
            },
            PortalRequest::PrepareSaveFile {
                title: "Save".to_string(),
                suggested_name: "out.txt".to_string(),
                filters: Vec::new(),
                current_filter: None,
            },
        ] {
            match roundtrip_portal(&mut client, &req) {
                PortalResponse::Error { .. } => {}
                other => panic!("expected Error for disabled capability, got {other:?}"),
            }
        }
        drop(client);
        drop(guard);

        // Exercise enabled portal capabilities using mock host binaries.
        let dir2 = TempDir::new("portal-enabled");
        let sock2 = dir2.path().join("portal.sock");
        let grants_dir = dir2.path().join("grants");
        fs::create_dir_all(&grants_dir).unwrap();

        let argv_log = dir2.path().join("gdbus-argv.txt");
        let mock_gdbus = dir2.path().join("mock-gdbus");
        write_exec_script(
            &mock_gdbus,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nprintf '(uint32 77,)\\n'\n",
                argv_log.display()
            ),
        );

        let sample_open = dir2.path().join("picked.txt");
        fs::write(&sample_open, b"picked-bytes").unwrap();
        let save_dest = dir2.path().join("save-target.txt");
        let zenity_mode_flag = dir2.path().join("zenity-cancel");
        let mock_zenity = dir2.path().join("mock-zenity");
        write_exec_script(
            &mock_zenity,
            &format!(
                "#!/bin/sh\nif [ -f \"{cancel}\" ]; then exit 1; fi\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"--save\" ]; then\n    printf '%s\\n' \"{save}\"\n    exit 0\n  fi\ndone\nprintf '%s\\n' \"{open}\"\n",
                cancel = zenity_mode_flag.display(),
                save = save_dest.display(),
                open = sample_open.display(),
            ),
        );

        let mock_xdg_open = dir2.path().join("mock-xdg-open");
        let xdg_log = dir2.path().join("xdg-open.txt");
        write_exec_script(
            &mock_xdg_open,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$1\" > \"{}\"\n",
                xdg_log.display()
            ),
        );

        let guard2 = start_portal_bridge_with_bins(
            &sock2,
            PortalBridgeConfig {
                profile: "work".to_string(),
                open_uri: true,
                notifications: true,
                file_chooser: true,
                grants_dir: Some(grants_dir.clone()),
            },
            PortalBinaries {
                xdg_open: mock_xdg_open,
                gdbus: mock_gdbus,
                zenity: mock_zenity,
                prefer_dbus: false,
            },
        )
        .expect("start enabled portal bridge");

        let mut client2 = UnixStream::connect(&sock2).expect("connect enabled portal");
        client2
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let notify_resp = roundtrip_portal(
            &mut client2,
            &PortalRequest::Notify {
                app_name: "app'1".to_string(),
                summary: "Hello".to_string(),
                body: "Line1\nLine2".to_string(),
                replaces_id: 3,
                expire_timeout_ms: -1,
            },
        );
        assert_eq!(notify_resp, PortalResponse::NotificationId { id: 77 });
        let logged = fs::read_to_string(&argv_log).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert!(lines.contains(&"--"));
        assert!(lines.contains(&"'app\\'1'"));
        assert!(lines.contains(&"uint32 3"));
        assert!(lines.contains(&"'[microbox:work] Hello'"));
        assert!(lines.contains(&"'Line1\\nLine2'"));
        assert!(lines.contains(&"int32 -1"));

        let close_resp = roundtrip_portal(&mut client2, &PortalRequest::CloseNotification { id: 77 });
        assert_eq!(close_resp, PortalResponse::Ok);
        let close_logged = fs::read_to_string(&argv_log).unwrap();
        let close_lines: Vec<&str> = close_logged.lines().collect();
        assert!(close_lines.contains(&"org.freedesktop.Notifications.CloseNotification"));
        assert!(close_lines.contains(&"--"));
        assert!(close_lines.contains(&"uint32 77"));

        let open_resp = roundtrip_portal(
            &mut client2,
            &PortalRequest::OpenFile {
                title: "Open".to_string(),
                multiple: false,
                directory: false,
                filters: Vec::new(),
                current_filter: None,
            },
        );
        match open_resp {
            PortalResponse::GrantedFiles { guest_paths } => {
                assert_eq!(guest_paths.len(), 1);
                let fname = guest_paths[0].file_name().unwrap();
                assert_eq!(fs::read(grants_dir.join(fname)).unwrap(), b"picked-bytes");
            }
            other => panic!("expected GrantedFiles, got {other:?}"),
        }

        fs::write(grants_dir.join("to-save.txt"), b"saved-payload").unwrap();
        let save_resp = roundtrip_portal(
            &mut client2,
            &PortalRequest::SaveFile {
                title: "Save".to_string(),
                suggested_name: "-bad/../name.txt".to_string(),
                staged_file: "to-save.txt".to_string(),
            },
        );
        assert_eq!(save_resp, PortalResponse::Ok);
        assert_eq!(fs::read(&save_dest).unwrap(), b"saved-payload");

        // Cancel returns clean error message.
        fs::write(&zenity_mode_flag, b"1").unwrap();
        let cancel_resp = roundtrip_portal(
            &mut client2,
            &PortalRequest::OpenFile {
                title: "Open".to_string(),
                multiple: false,
                directory: false,
                filters: Vec::new(),
                current_filter: None,
            },
        );
        assert_eq!(
            cancel_resp,
            PortalResponse::Error {
                message: "file selection cancelled".to_string(),
            }
        );

        let uri_resp = roundtrip_portal(
            &mut client2,
            &PortalRequest::OpenUri {
                uri: "https://example.org/auth".to_string(),
                oauth_port: None,
            },
        );
        assert_eq!(uri_resp, PortalResponse::Ok);

        drop(client2);
        drop(guard2);
        // Drop must clean up `grants_dir` contents.
        assert_eq!(fs::read_dir(&grants_dir).unwrap().count(), 0);
    }

    #[test]
    fn oauth_relay_forwards_http_request_and_guest_response_end_to_end() {
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let (mut host_stream, mut guest_stream) = UnixStream::pair().expect("UnixStream pair");

        let (listener, relay_guard) =
            bind_oauth_listener(0, &active).expect("bind OAuth listener");
        let addr = listener.local_addr().expect("listener local_addr");
        assert_eq!(active.load(Ordering::Acquire), 1);

        let relay_stop = Arc::clone(&stop);
        let relay_thread = thread::spawn(move || {
            let _guard = relay_guard;
            relay_oauth_callback(&mut host_stream, listener, &relay_stop);
        });

        let expected_request =
            b"GET /cb?code=secret123&state=xyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let expected_response = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n<h1>Authenticated!</h1>";

        let guest_thread = thread::spawn(move || {
            guest_stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let frame = read_json_frame::<_, PortalResponse>(&mut guest_stream)
                .expect("read OAuthCallback")
                .expect("expected OAuthCallback frame");
            match frame {
                PortalResponse::OAuthCallback { request } => {
                    assert_eq!(request, expected_request);
                }
                other => panic!("expected OAuthCallback, got {other:?}"),
            }
            write_json_frame(
                &mut guest_stream,
                &PortalRequest::OAuthResponse {
                    response: expected_response.to_vec(),
                },
            )
            .expect("write OAuthResponse");
        });

        let mut browser = TcpStream::connect(addr).expect("connect browser to relay");
        browser
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        browser.write_all(expected_request).unwrap();
        browser.flush().unwrap();

        let mut actual_response = Vec::new();
        browser.read_to_end(&mut actual_response).unwrap();
        assert_eq!(actual_response, expected_response);

        guest_thread.join().expect("join guest thread");
        relay_thread.join().expect("join relay thread");
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn oauth_relay_falls_back_to_static_200_when_guest_disconnects() {
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let (mut host_stream, guest_stream) = UnixStream::pair().expect("UnixStream pair");

        let (listener, relay_guard) =
            bind_oauth_listener(0, &active).expect("bind OAuth listener");
        let addr = listener.local_addr().expect("listener local_addr");

        let relay_stop = Arc::clone(&stop);
        let relay_thread = thread::spawn(move || {
            let _guard = relay_guard;
            relay_oauth_callback(&mut host_stream, listener, &relay_stop);
        });

        // Simulate guest closing the vsock connection without replying.
        drop(guest_stream);

        let mut browser = TcpStream::connect(addr).expect("connect browser to relay");
        browser
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        browser
            .write_all(b"GET /cb?code=xyz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();

        let mut resp = Vec::new();
        browser.read_to_end(&mut resp).unwrap();
        assert_eq!(resp, OAUTH_FALLBACK_HTTP_RESPONSE);

        relay_thread.join().expect("join relay thread");
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[test]
    fn oauth_relay_enforces_port_and_concurrency_limits() {
        let active = Arc::new(AtomicUsize::new(0));

        assert!(bind_oauth_listener(80, &active).is_err());

        let mut guards = Vec::new();
        for _ in 0..MAX_CONCURRENT_OAUTH_RELAYS {
            guards.push(bind_oauth_listener(0, &active).expect("bind within limit"));
        }
        assert_eq!(active.load(Ordering::Acquire), MAX_CONCURRENT_OAUTH_RELAYS);
        assert!(bind_oauth_listener(0, &active).is_err());

        drop(guards);
        assert_eq!(active.load(Ordering::Acquire), 0);

        let (mut client, server) = UnixStream::pair().expect("UnixStream pair");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let cfg = PortalBridgeConfig {
            profile: "oauth-test".to_string(),
            open_uri: true,
            notifications: false,
            file_chooser: false,
            grants_dir: None,
        };
        let bins = PortalBinaries::default();
        let server_stop = Arc::clone(&stop);
        let server_active = Arc::clone(&active);
        let server_watchers = Arc::new(AtomicUsize::new(0));
        let server_thread = thread::spawn(move || {
            handle_portal_connection(
                server,
                &cfg,
                &bins,
                &server_stop,
                &server_active,
                &server_watchers,
            );
        });

        let resp = roundtrip_portal(
            &mut client,
            &PortalRequest::OpenUri {
                uri: "https://example.com/auth".to_string(),
                oauth_port: Some(80),
            },
        );
        assert!(
            matches!(resp, PortalResponse::Error { .. }),
            "expected Error for privileged oauth_port 80, got {resp:?}"
        );
        drop(client);
        server_thread.join().expect("join portal connection thread");
    }

    #[test]
    fn sanitize_suggested_filename_truncates_multibyte_utf8_without_panicking() {
        let input = format!("a{}", "é".repeat(120));
        assert!(input.len() > 200);
        let sanitized = sanitize_suggested_filename(&input);
        assert!(sanitized.len() <= 200);
        assert!(sanitized.starts_with("aé"));
    }

    #[test]
    fn decode_file_uri_handles_percent_encoding_and_rejects_invalid() {
        assert_eq!(
            decode_file_uri("file:///home/user/doc.txt"),
            Some(PathBuf::from("/home/user/doc.txt"))
        );
        assert_eq!(
            decode_file_uri("file://localhost/tmp/My%20Report%20%281%29.pdf"),
            Some(PathBuf::from("/tmp/My Report (1).pdf"))
        );
        assert_eq!(
            decode_file_uri("file:///tmp/caf%C3%A9.txt"),
            Some(PathBuf::from("/tmp/café.txt"))
        );

        for bad in [
            "",
            "http://example.com/a",
            "/abs/path",
            "file://example.com/a",
            "file://localhost.localdomain/a",
            "file://localhost",
            "file://relative",
            "file:///bad%00nul",
            "file:///bad%2",
            "file:///bad%",
            "file:///bad%ZZ",
            "file:///raw\0nul",
        ] {
            assert_eq!(
                decode_file_uri(bad),
                None,
                "expected URI `{bad:?}` to be rejected"
            );
        }
    }

    #[test]
    fn filter_allowlisted_setting_enforces_allowlist_and_bounds() {
        assert_eq!(
            filter_allowlisted_setting(
                "org.freedesktop.appearance",
                "color-scheme",
                &Value::Variant(Box::new(Value::Uint32(1))),
            ),
            Some(SettingValue::Uint32(1))
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.freedesktop.appearance",
                "color-scheme",
                &Value::Uint32(3),
            ),
            None
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.freedesktop.appearance",
                "color-scheme",
                &Value::String("1".to_string()),
            ),
            None
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.freedesktop.appearance",
                "contrast",
                &Value::Uint32(1),
            ),
            Some(SettingValue::Uint32(1))
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.freedesktop.appearance",
                "contrast",
                &Value::Uint32(2),
            ),
            None
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.freedesktop.appearance",
                "accent-color",
                &Value::Variant(Box::new(Value::Struct(vec![
                    Value::Double(0.41960784313725491),
                    Value::Double(0.64313725490196083),
                    Value::Double(1.0),
                ]))),
            ),
            Some(SettingValue::AccentColorRgb([27499, 42148, 65535]))
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.freedesktop.appearance",
                "accent-color",
                &Value::Struct(vec![
                    Value::Double(f64::NAN),
                    Value::Double(0.5),
                    Value::Double(1.5),
                ]),
            ),
            None
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.freedesktop.appearance",
                "unknown",
                &Value::Uint32(0),
            ),
            None
        );

        assert_eq!(
            filter_allowlisted_setting(
                "org.gnome.desktop.interface",
                "color-scheme",
                &Value::String("  prefer-dark ".to_string()),
            ),
            Some(SettingValue::String("prefer-dark".to_string()))
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.gnome.desktop.interface",
                "gtk-theme",
                &Value::String("Bad\x07Theme".to_string()),
            ),
            None
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.gnome.desktop.interface",
                "icon-theme",
                &Value::String(String::new()),
            ),
            None
        );
        let long_font = "é".repeat(80);
        match filter_allowlisted_setting(
            "org.gnome.desktop.interface",
            "font-name",
            &Value::String(long_font),
        ) {
            Some(SettingValue::String(s)) => {
                assert!(s.len() <= MAX_THEME_VALUE_LEN);
                assert_eq!(s.chars().count(), 64);
            }
            other => panic!("expected truncated String, got {other:?}"),
        }
        assert_eq!(
            filter_allowlisted_setting(
                "org.gnome.desktop.interface",
                "cursor-size",
                &Value::Int32(24),
            ),
            Some(SettingValue::Int32(24))
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.gnome.desktop.interface",
                "cursor-size",
                &Value::Uint32(48),
            ),
            Some(SettingValue::Int32(48))
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.gnome.desktop.interface",
                "cursor-size",
                &Value::Int32(0),
            ),
            None
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.gnome.desktop.interface",
                "cursor-size",
                &Value::Int32(257),
            ),
            None
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.gnome.desktop.interface",
                "other-key",
                &Value::String("ok".to_string()),
            ),
            None
        );
        assert_eq!(
            filter_allowlisted_setting(
                "org.other.namespace",
                "color-scheme",
                &Value::Uint32(1),
            ),
            None
        );
    }

    #[test]
    fn prepare_save_file_inotify_watcher_copies_out_on_close_write() {
        let dir = TempDir::new("inotify-save");
        let grants_dir = dir.path().join("grants");
        fs::create_dir_all(&grants_dir).unwrap();
        let dest_file = dir.path().join("dest.txt");

        let (staged_name, guest_path) =
            create_empty_staged_save_file(&grants_dir, "report.txt").expect("create staged save");
        assert!(guest_path.starts_with(GUEST_GRANTS_DIR));
        assert_eq!(
            guest_path.file_name().and_then(|n| n.to_str()),
            Some(staged_name.as_str())
        );

        let stop = Arc::new(AtomicBool::new(false));
        let active_watchers = Arc::new(AtomicUsize::new(0));
        spawn_save_file_inotify_watcher(
            grants_dir.clone(),
            staged_name.clone(),
            dest_file.clone(),
            Arc::clone(&stop),
            Arc::clone(&active_watchers),
        )
        .expect("spawn inotify watcher");
        assert_eq!(active_watchers.load(Ordering::Acquire), 1);

        {
            let mut staged = File::create(grants_dir.join(&staged_name)).expect("open staged");
            staged.write_all(b"saved-via-inotify").expect("write staged");
            staged.flush().expect("flush staged");
        }

        let copy_deadline = Instant::now() + Duration::from_secs(2);
        let copied = loop {
            if fs::read(&dest_file).ok().as_deref() == Some(b"saved-via-inotify") {
                break true;
            }
            if Instant::now() >= copy_deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(copied, "timed out waiting for inotify copy-out to dest_file");

        stop.store(true, Ordering::Release);
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        let drained = loop {
            if active_watchers.load(Ordering::Acquire) == 0 {
                break true;
            }
            if Instant::now() >= drain_deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(drained, "timed out waiting for active_watchers to drain to 0");
    }

    #[test]
    fn save_file_watcher_captures_atomic_rename() {
        let dir = TempDir::new("inotify-save-atomic");
        let grants_dir = dir.path().join("grants");
        let dest_dir = dir.path().join("dest");
        fs::create_dir_all(&grants_dir).unwrap();
        fs::create_dir_all(&dest_dir).unwrap();
        let staged_name = "doc.txt".to_string();
        let dest_host_file = dest_dir.join("out.txt");

        let stop = Arc::new(AtomicBool::new(false));
        let active_watchers = Arc::new(AtomicUsize::new(0));
        spawn_save_file_inotify_watcher(
            grants_dir.clone(),
            staged_name.clone(),
            dest_host_file.clone(),
            Arc::clone(&stop),
            Arc::clone(&active_watchers),
        )
        .expect("spawn inotify watcher");
        assert_eq!(active_watchers.load(Ordering::Acquire), 1);

        let tmp_path = grants_dir.join(".doc.txt.tmp");
        fs::write(&tmp_path, b"atomic-content").expect("write temp file");
        fs::rename(&tmp_path, grants_dir.join(&staged_name)).expect("atomic rename");

        let copy_deadline = Instant::now() + Duration::from_secs(2);
        let copied = loop {
            if fs::read(&dest_host_file).ok().as_deref() == Some(b"atomic-content") {
                break true;
            }
            if Instant::now() >= copy_deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(
            copied,
            "timed out waiting for inotify copy-out after atomic rename"
        );

        stop.store(true, Ordering::Release);
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        let drained = loop {
            if active_watchers.load(Ordering::Acquire) == 0 {
                break true;
            }
            if Instant::now() >= drain_deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(drained, "timed out waiting for active_watchers to drain to 0");
    }

    #[test]
    fn peer_disconnected_detects_closed_unix_stream() {
        let (host, guest) = UnixStream::pair().expect("unix stream pair");
        assert!(!peer_disconnected(&host));
        drop(guest);
        assert!(peer_disconnected(&host));
    }

    #[test]
    fn open_file_grant_copies_edits_back_to_host() {
        let dir = TempDir::new("open-file-saveback");
        let host_dir = dir.path().join("host");
        let grants_dir = dir.path().join("grants");
        fs::create_dir_all(&host_dir).unwrap();
        fs::create_dir_all(&grants_dir).unwrap();

        let host_file = host_dir.join("notes.txt");
        fs::write(&host_file, b"initial-host-content").unwrap();

        let mock_zenity = dir.path().join("mock-zenity");
        write_exec_script(
            &mock_zenity,
            &format!("#!/bin/sh\nprintf '%s\\n' \"{}\"\n", host_file.display()),
        );

        let cfg = PortalBridgeConfig {
            profile: "saveback-test".to_string(),
            open_uri: false,
            notifications: false,
            file_chooser: true,
            grants_dir: Some(grants_dir.clone()),
        };
        let bins = PortalBinaries {
            xdg_open: PathBuf::from("/bin/false"),
            gdbus: PathBuf::from("/bin/false"),
            zenity: mock_zenity,
            prefer_dbus: false,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let active_watchers = Arc::new(AtomicUsize::new(0));

        let resp = handle_portal_request(
            PortalRequest::OpenFile {
                title: "Open".to_string(),
                multiple: false,
                directory: false,
                filters: Vec::new(),
                current_filter: None,
            },
            &cfg,
            &bins,
            &stop,
            &active_watchers,
        );
        let staged_name = match resp {
            PortalResponse::GrantedFiles { guest_paths } => {
                assert_eq!(guest_paths.len(), 1);
                assert!(guest_paths[0].starts_with(GUEST_GRANTS_DIR));
                guest_paths[0]
                    .file_name()
                    .and_then(|n| n.to_str())
                    .expect("staged file name")
                    .to_string()
            }
            other => panic!("expected GrantedFiles, got {other:?}"),
        };
        assert_eq!(active_watchers.load(Ordering::Acquire), 1);
        assert_eq!(
            fs::read(grants_dir.join(&staged_name)).unwrap(),
            b"initial-host-content"
        );

        let tmp_edit = grants_dir.join(format!(".{staged_name}.tmp"));
        fs::write(&tmp_edit, b"edited-in-guest").expect("write temp edit");
        fs::rename(&tmp_edit, grants_dir.join(&staged_name)).expect("atomic rename");

        let copy_deadline = Instant::now() + Duration::from_secs(2);
        let copied = loop {
            if fs::read(&host_file).ok().as_deref() == Some(b"edited-in-guest") {
                break true;
            }
            if Instant::now() >= copy_deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(copied, "timed out waiting for OpenFile save-back to host_file");

        stop.store(true, Ordering::Release);
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        let drained = loop {
            if active_watchers.load(Ordering::Acquire) == 0 {
                break true;
            }
            if Instant::now() >= drain_deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(drained, "timed out waiting for active_watchers to drain to 0");
    }

    #[test]
    fn file_filters_dbus_wire_roundtrip() {
        use microbox_core::FileFilterPattern;

        let filters = vec![
            FileFilter {
                name: "Images".to_string(),
                patterns: vec![
                    FileFilterPattern {
                        kind: 0,
                        pattern: "*.png".to_string(),
                    },
                    FileFilterPattern {
                        kind: 1,
                        pattern: "image/jpeg".to_string(),
                    },
                ],
            },
            FileFilter {
                name: "All".to_string(),
                patterns: vec![FileFilterPattern {
                    kind: 0,
                    pattern: "*".to_string(),
                }],
            },
        ];
        let current_filter = &filters[0];

        let msg = Message::method_call(
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.FileChooser",
            "OpenFile",
        )
        .arg("")
        .arg("Open Folder")
        .arg(Value::dict_sv(vec![
            ("multiple".to_string(), Value::Boolean(false)),
            ("directory".to_string(), Value::Boolean(true)),
            ("filters".to_string(), file_filters_to_dbus_value(&filters)),
            (
                "current_filter".to_string(),
                file_filter_to_dbus_value(current_filter),
            ),
        ]));

        let encoded = msg.encode().expect("encode D-Bus FileChooser message");
        let (decoded, consumed) =
            Message::decode(&encoded).expect("decode D-Bus FileChooser message");
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, msg);
    }

    #[test]
    fn zenity_filter_args_formats_globs_and_skips_mime_only() {
        use microbox_core::FileFilterPattern;

        let filters = vec![
            FileFilter {
                name: "Images|Bad\nName".to_string(),
                patterns: vec![
                    FileFilterPattern {
                        kind: 0,
                        pattern: "*.png".to_string(),
                    },
                    FileFilterPattern {
                        kind: 1,
                        pattern: "image/png".to_string(),
                    },
                    FileFilterPattern {
                        kind: 0,
                        pattern: "*.jpg\n".to_string(),
                    },
                    FileFilterPattern {
                        kind: 0,
                        pattern: "|".to_string(),
                    },
                ],
            },
            FileFilter {
                name: "MimeOnly".to_string(),
                patterns: vec![FileFilterPattern {
                    kind: 1,
                    pattern: "text/plain".to_string(),
                }],
            },
            FileFilter {
                name: "|".to_string(),
                patterns: vec![FileFilterPattern {
                    kind: 0,
                    pattern: "*.txt".to_string(),
                }],
            },
        ];

        let args = zenity_filter_args(&filters);
        assert_eq!(
            args,
            vec![
                "--file-filter=ImagesBadName | *.png *.jpg".to_string(),
                "--file-filter=Files | *.txt".to_string(),
            ]
        );
    }
}
