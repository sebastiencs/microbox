use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use microbox_core::{
    GUEST_GRANTS_DIR, MAX_OAUTH_HTTP_BYTES, PortalRequest, PortalResponse, read_json_frame,
    write_json_frame,
};

use crate::supervisor::{SupervisorError, io_err};

const MAX_OPEN_URI_LEN: usize = 4096;
const MAX_CONCURRENT_PORTAL_CONNS: usize = 32;
pub const MAX_CONCURRENT_OAUTH_RELAYS: usize = 4;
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
/// (`O_NOFOLLOW | create_new`) and returns its guest path under `/run/microbox-grants`.
pub fn stage_granted_open_file(
    grants_dir: &Path,
    host_file: &Path,
) -> Result<PathBuf, SupervisorError> {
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

    Ok(PathBuf::from(GUEST_GRANTS_DIR).join(staged_name))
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
}

impl Default for PortalBinaries {
    fn default() -> Self {
        Self {
            xdg_open: PathBuf::from("/usr/bin/xdg-open"),
            gdbus: PathBuf::from("/usr/bin/gdbus"),
            zenity: PathBuf::from("/usr/bin/zenity"),
        }
    }
}

/// Owns the host desktop portal bridge thread, cleans up its Unix socket, and removes
/// owned `grants_dir` contents on drop.
pub struct PortalBridgeGuard {
    sock_path: PathBuf,
    grants_dir: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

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

fn handle_portal_request(
    req: PortalRequest,
    cfg: &PortalBridgeConfig,
    bins: &PortalBinaries,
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
        PortalRequest::OpenFile { title, multiple } => {
            if !cfg.file_chooser {
                return err_resp("file-chooser bridge is disabled");
            }
            let Some(ref grants_dir) = cfg.grants_dir else {
                return err_resp("grants directory is not configured");
            };
            let mut cmd = Command::new(&bins.zenity);
            cmd.arg("--file-selection")
                .arg("--separator=\n")
                .arg(format!("--title={}", sanitize_picker_title(&title)))
                .stdin(Stdio::null());
            if multiple {
                cmd.arg("--multiple");
            }
            let output = match cmd.output() {
                Ok(out) => out,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return err_resp(
                        "no interactive file picker binary (zenity) available on host",
                    );
                }
                Err(err) => {
                    return err_resp(format!("run `{}`: {err}", bins.zenity.display()));
                }
            };
            if output.status.code() == Some(1) {
                return err_resp("file selection cancelled");
            }
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return err_resp(format!(
                    "file picker failed ({}): {}",
                    output.status,
                    stderr.trim()
                ));
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let selected: Vec<&str> = stdout.split('\n').filter(|line| !line.is_empty()).collect();
            if selected.is_empty() {
                return err_resp("file selection cancelled");
            }
            let mut guest_paths = Vec::with_capacity(selected.len());
            for host_path in selected {
                match stage_granted_open_file(grants_dir, Path::new(host_path)) {
                    Ok(guest_path) => guest_paths.push(guest_path),
                    Err(err) => return err_resp(err.to_string()),
                }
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
            let output = match Command::new(&bins.zenity)
                .arg("--file-selection")
                .arg("--save")
                .arg("--separator=\n")
                .arg(format!("--title={}", sanitize_picker_title(&title)))
                .arg(format!(
                    "--filename={}",
                    sanitize_suggested_filename(&suggested_name)
                ))
                .stdin(Stdio::null())
                .output()
            {
                Ok(out) => out,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    return err_resp(
                        "no interactive file picker binary (zenity) available on host",
                    );
                }
                Err(err) => {
                    return err_resp(format!("run `{}`: {err}", bins.zenity.display()));
                }
            };
            if output.status.code() == Some(1) {
                return err_resp("file selection cancelled");
            }
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return err_resp(format!(
                    "file picker failed ({}): {}",
                    output.status,
                    stderr.trim()
                ));
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let Some(dest_path) = stdout.split('\n').find(|line| !line.is_empty()) else {
                return err_resp("file selection cancelled");
            };
            match copy_out_saved_file(grants_dir, &staged_file, Path::new(dest_path)) {
                Ok(()) => PortalResponse::Ok,
                Err(err) => err_resp(err.to_string()),
            }
        }
        PortalRequest::PrepareSaveFile { .. } => {
            err_resp("prepare-save-file not yet implemented")
        }
        PortalRequest::SubscribeSettings => {
            err_resp("subscribe-settings must be handled on connection")
        }
        PortalRequest::OAuthResponse { .. } => {
            err_resp("unexpected oauth-response outside active OAuth relay")
        }
    }
}

fn handle_portal_connection(
    mut stream: UnixStream,
    cfg: &PortalBridgeConfig,
    bins: &PortalBinaries,
    stop: &Arc<AtomicBool>,
    active_relays: &Arc<AtomicUsize>,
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
            Ok(Some(req)) => {
                let resp = handle_portal_request(req, cfg, bins);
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
pub fn start_portal_bridge(
    sock_path: &Path,
    cfg: PortalBridgeConfig,
) -> Result<PortalBridgeGuard, SupervisorError> {
    start_portal_bridge_with_bins(sock_path, cfg, PortalBinaries::default())
}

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

        let guest_path = stage_granted_open_file(&grants_dir, &src_file).expect("stage open file");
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
            PortalRequest::OpenFile {
                title: "Open".to_string(),
                multiple: false,
            },
            PortalRequest::SaveFile {
                title: "Save".to_string(),
                suggested_name: "out.txt".to_string(),
                staged_file: "staged.txt".to_string(),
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

        let open_resp = roundtrip_portal(
            &mut client2,
            &PortalRequest::OpenFile {
                title: "Open".to_string(),
                multiple: false,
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
        let server_thread = thread::spawn(move || {
            handle_portal_connection(server, &cfg, &bins, &server_stop, &server_active);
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
}
