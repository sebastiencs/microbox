use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use microbox_core::proto::{
    MAX_OAUTH_HTTP_BYTES, PortalRequest, PortalResponse, read_json_frame, write_json_frame,
};
use microbox_core::spec::ThemeSnapshot;
use zbus::names::OwnedBusName;
use zbus::wire::OwnedObjectPath;
use zbus::{OwnedVariant, Variant};

#[derive(Debug, PartialEq, Eq)]
struct CliArgs {
    bus: PathBuf,
    portal_sock: PathBuf,
    theme_json: Option<PathBuf>,
    ready_file: Option<PathBuf>,
    open_uri: bool,
    notifications: bool,
    file_chooser: bool,
}

fn parse_args<I, S>(args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let mut iter = args.into_iter().map(Into::into);
    let _prog = iter.next();

    let mut bus: Option<PathBuf> = None;
    let mut portal_sock: Option<PathBuf> = None;
    let mut theme_json: Option<PathBuf> = None;
    let mut ready_file: Option<PathBuf> = None;
    let mut open_uri = false;
    let mut notifications = false;
    let mut file_chooser = false;

    while let Some(arg) = iter.next() {
        let flag = arg.to_string_lossy();
        match flag.as_ref() {
            "--bus" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --bus".to_string())?;
                bus = Some(PathBuf::from(val));
            }
            "--portal-sock" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --portal-sock".to_string())?;
                portal_sock = Some(PathBuf::from(val));
            }
            "--theme-json" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --theme-json".to_string())?;
                theme_json = Some(PathBuf::from(val));
            }
            "--ready-file" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --ready-file".to_string())?;
                ready_file = Some(PathBuf::from(val));
            }
            "--open-uri" => open_uri = true,
            "--notifications" => notifications = true,
            "--file-chooser" => file_chooser = true,
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    let bus = bus.ok_or_else(|| "missing required --bus <unix_socket_path>".to_string())?;
    let portal_sock =
        portal_sock.ok_or_else(|| "missing required --portal-sock <portal_unix_socket_path>".to_string())?;

    Ok(CliArgs {
        bus,
        portal_sock,
        theme_json,
        ready_file,
        open_uri,
        notifications,
        file_chooser,
    })
}

fn load_theme_best_effort(path: Option<&Path>) -> Option<ThemeSnapshot> {
    let path = path?;
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(err) => {
            eprintln!(
                "microbox-portal: warning: failed to read theme {}: {err}",
                path.display()
            );
            return None;
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(theme) => Some(theme),
        Err(err) => {
            eprintln!(
                "microbox-portal: warning: invalid theme JSON {}: {err}",
                path.display()
            );
            None
        }
    }
}

fn to_owned_variant<'a, T>(val: T) -> OwnedVariant
where
    T: Into<Variant<'a>>,
{
    val.into()
        .try_into_owned()
        .expect("in-memory zbus Variant converts to OwnedVariant")
}

#[derive(Clone)]
struct SettingsStore {
    namespaces: HashMap<String, HashMap<String, OwnedVariant>>,
}

impl SettingsStore {
    fn from_theme(theme: Option<&ThemeSnapshot>) -> Self {
        let color_scheme: u32 = match theme {
            Some(t) => t
                .color_scheme
                .unwrap_or(if t.prefer_dark { 1 } else { 0 }),
            None => 0,
        };
        let contrast: u32 = theme.and_then(|t| t.contrast).unwrap_or(0);

        let mut appearance = HashMap::new();
        appearance.insert("color-scheme".to_string(), to_owned_variant(color_scheme));
        appearance.insert("contrast".to_string(), to_owned_variant(contrast));
        if let Some([r, g, b]) = theme.and_then(|t| t.accent_color_rgb) {
            let accent = (
                f64::from(r) / 65535.0,
                f64::from(g) / 65535.0,
                f64::from(b) / 65535.0,
            );
            appearance.insert("accent-color".to_string(), to_owned_variant(accent));
        }

        let mut gnome = HashMap::new();
        let gnome_color_scheme = match color_scheme {
            1 => "prefer-dark",
            2 => "prefer-light",
            _ => "default",
        };
        gnome.insert(
            "color-scheme".to_string(),
            to_owned_variant(gnome_color_scheme),
        );

        if let Some(t) = theme {
            if let Some(ref gtk_theme) = t.gtk_theme {
                gnome.insert("gtk-theme".to_string(), to_owned_variant(gtk_theme.as_str()));
            }
            if let Some(ref icon_theme) = t.icon_theme {
                gnome.insert(
                    "icon-theme".to_string(),
                    to_owned_variant(icon_theme.as_str()),
                );
            }
            if let Some(ref cursor_theme) = t.cursor_theme {
                gnome.insert(
                    "cursor-theme".to_string(),
                    to_owned_variant(cursor_theme.as_str()),
                );
            }
            if let Some(size) = t.cursor_size
                && (1..=256).contains(&size)
            {
                gnome.insert("cursor-size".to_string(), to_owned_variant(size as i32));
            }
            if let Some(ref font_name) = t.font_name {
                gnome.insert("font-name".to_string(), to_owned_variant(font_name.as_str()));
            }
        }

        let mut namespaces = HashMap::new();
        namespaces.insert("org.freedesktop.appearance".to_string(), appearance);
        namespaces.insert("org.gnome.desktop.interface".to_string(), gnome);
        Self { namespaces }
    }

    fn read_all(&self, namespaces: &[String]) -> HashMap<String, HashMap<String, OwnedVariant>> {
        let mut out = HashMap::new();
        for (ns, entries) in &self.namespaces {
            let matched = namespaces.is_empty()
                || namespaces.iter().any(|pattern| namespace_matches(pattern, ns));
            if matched {
                out.insert(ns.clone(), entries.clone());
            }
        }
        out
    }

    fn get(&self, namespace: &str, key: &str) -> zbus::fdo::Result<&OwnedVariant> {
        self.namespaces
            .get(namespace)
            .and_then(|entries| entries.get(key))
            .ok_or_else(|| zbus::fdo::Error::Failed(format!("setting {namespace}.{key} not found")))
    }

    fn read(&self, namespace: &str, key: &str) -> zbus::fdo::Result<OwnedVariant> {
        let inner = self.get(namespace, key)?;
        Variant::Variant(Box::new(Variant::from(inner.clone())))
            .try_into_owned()
            .map_err(|e| zbus::fdo::Error::Failed(e.to_string()))
    }

    fn read_one(&self, namespace: &str, key: &str) -> zbus::fdo::Result<OwnedVariant> {
        Ok(self.get(namespace, key)?.clone())
    }
}

fn namespace_matches(pattern: &str, namespace: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    if let Some(prefix_without_dot) = pattern.strip_suffix(".*") {
        let prefix_with_dot = &pattern[..pattern.len() - 1];
        return namespace == prefix_without_dot || namespace.starts_with(prefix_with_dot);
    }
    pattern == namespace
}

struct SettingsPortal {
    store: SettingsStore,
}

impl SettingsPortal {
    fn new(theme: Option<&ThemeSnapshot>) -> Self {
        Self {
            store: SettingsStore::from_theme(theme),
        }
    }
}

#[zbus::interface(name = "org.freedesktop.portal.Settings")]
impl SettingsPortal {
    #[zbus(property, name = "version")]
    async fn version(&self) -> u32 {
        2
    }

    async fn read_all(
        &self,
        namespaces: Vec<String>,
    ) -> HashMap<String, HashMap<String, OwnedVariant>> {
        self.store.read_all(&namespaces)
    }

    async fn read(&self, namespace: String, key: String) -> zbus::fdo::Result<OwnedVariant> {
        self.store.read(&namespace, &key)
    }

    async fn read_one(&self, namespace: String, key: String) -> zbus::fdo::Result<OwnedVariant> {
        self.store.read_one(&namespace, &key)
    }
}

fn build_request_handle_path(
    sender: Option<&str>,
    options: &HashMap<String, Variant<'_>>,
    seq: u64,
) -> OwnedObjectPath {
    let sender_raw = sender.unwrap_or("");
    let sender_raw = sender_raw.strip_prefix(':').unwrap_or(sender_raw);
    let sender_clean: String = sender_raw
        .chars()
        .map(|c| if c == '.' { '_' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let sender_clean = if sender_clean.is_empty() {
        "unknown".to_string()
    } else {
        sender_clean
    };

    let token_clean: String = options
        .get("handle_token")
        .and_then(|v| match v {
            Variant::Str(s) => Some(s.as_str()),
            _ => None,
        })
        .map(|s| {
            s.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(64)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("microbox_{seq}"));

    OwnedObjectPath::try_from(format!(
        "/org/freedesktop/portal/desktop/request/{sender_clean}/{token_clean}"
    ))
    .expect("sanitized portal request handle path is a valid D-Bus object path")
}

async fn emit_portal_response(
    conn: &zbus::Connection,
    handle_path: &OwnedObjectPath,
    dest: Option<OwnedBusName>,
    response_code: u32,
    results: HashMap<String, OwnedVariant>,
) -> zbus::Result<()> {
    conn.emit_signal(
        dest.as_ref(),
        handle_path,
        "org.freedesktop.portal.Request",
        "Response",
        &(response_code, results),
    )
    .await
}

fn encode_file_uri(path: &Path) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = path.as_os_str().as_bytes();
    let mut out = String::with_capacity(7 + bytes.len());
    out.push_str("file://");
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((hi << 4) | lo) as u8);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_oauth_redirect_port(uri: &str) -> Option<u16> {
    let before_frag = uri.split('#').next()?;
    let (_, query) = before_frag.split_once('?')?;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key != "redirect_uri" {
            continue;
        }
        let decoded = percent_decode(value);
        let rest = decoded.strip_prefix("http://")?;
        let authority = rest.split(['/', '?', '#']).next()?;
        let (host, port_str) = authority.split_once(':')?;
        if host != "127.0.0.1" && !host.eq_ignore_ascii_case("localhost") {
            return None;
        }
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        return (port >= 1024).then_some(port);
    }
    None
}

fn read_bounded_http_response(stream: &mut TcpStream, max_bytes: usize) -> Vec<u8> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut headers_parsed = false;
    let mut target_len: Option<usize> = None;

    while buf.len() < max_bytes {
        let remaining = max_bytes - buf.len();
        let to_read = remaining.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if !headers_parsed
                    && let Some(idx) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    headers_parsed = true;
                    let header_end = idx + 4;
                    let headers_str = String::from_utf8_lossy(&buf[..idx]);
                    let content_len = headers_str
                        .split("\r\n")
                        .skip(1)
                        .find_map(|line| {
                            let (name, val) = line.split_once(':')?;
                            if name.trim().eq_ignore_ascii_case("content-length") {
                                val.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        });
                    if let Some(len) = content_len {
                        target_len = Some(header_end.saturating_add(len).min(max_bytes));
                    } else {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    }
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
                break;
            }
            Err(_) => break,
        }
    }

    buf
}

fn replay_oauth_callback_to_guest(stream: &mut UnixStream, port: u16) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(125)));
    let Ok(Some(PortalResponse::OAuthCallback { request })) =
        read_json_frame::<_, PortalResponse>(stream)
    else {
        return;
    };
    if request.is_empty() || request.len() > MAX_OAUTH_HTTP_BYTES {
        return;
    }

    let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port)) else {
        return;
    };
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
    if tcp.write_all(&request).is_err() || tcp.flush().is_err() {
        return;
    }

    let response = read_bounded_http_response(&mut tcp, MAX_OAUTH_HTTP_BYTES);
    let _ = tcp.shutdown(Shutdown::Both);

    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _ = write_json_frame(stream, &PortalRequest::OAuthResponse { response });
    let _ = stream.flush();
}

fn portal_roundtrip(
    sock_path: &Path,
    req: &PortalRequest,
    read_timeout: Duration,
) -> Result<(PortalResponse, UnixStream), String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("connect {}: {e}", sock_path.display()))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| format!("set write timeout: {e}"))?;
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|e| format!("set read timeout: {e}"))?;
    write_json_frame(&mut stream, req).map_err(|e| format!("write portal request: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("flush portal request: {e}"))?;
    let resp = read_json_frame::<_, PortalResponse>(&mut stream)
        .map_err(|e| format!("read portal response: {e}"))?
        .ok_or_else(|| "portal closed connection without response".to_string())?;
    Ok((resp, stream))
}

struct PortalCallFuture {
    state: Arc<Mutex<(Option<Result<PortalResponse, String>>, Option<Waker>)>>,
}

impl Future for PortalCallFuture {
    type Output = Result<PortalResponse, String>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(res) = guard.0.take() {
            Poll::Ready(res)
        } else {
            guard.1 = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

fn sender_dest(hdr: &zbus::message::Header<'_>) -> Option<OwnedBusName> {
    hdr.sender()
        .map(|s| OwnedBusName::from(zbus::names::BusName::from(s.to_owned())))
}

struct NotificationsService {
    portal_sock: PathBuf,
}

impl NotificationsService {
    fn new(portal_sock: PathBuf) -> Self {
        Self { portal_sock }
    }
}

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl NotificationsService {
    async fn get_capabilities(&self) -> Vec<String> {
        vec!["body".to_string()]
    }

    async fn get_server_information(&self) -> (String, String, String, String) {
        (
            "microbox-portal".to_string(),
            "microbox".to_string(),
            "0.1.0".to_string(),
            "1.2".to_string(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn notify(
        &self,
        app_name: String,
        replaces_id: u32,
        _app_icon: String,
        summary: String,
        body: String,
        _actions: Vec<String>,
        _hints: HashMap<String, Variant<'_>>,
        expire_timeout: i32,
    ) -> zbus::fdo::Result<u32> {
        let req = PortalRequest::Notify {
            app_name,
            summary,
            body,
            replaces_id,
            expire_timeout_ms: expire_timeout,
        };
        let sock = self.portal_sock.clone();
        let state: Arc<Mutex<(Option<Result<PortalResponse, String>>, Option<Waker>)>> =
            Arc::new(Mutex::new((None, None)));
        let state_bg = Arc::clone(&state);

        std::thread::spawn(move || {
            let res = portal_roundtrip(&sock, &req, Duration::from_secs(30)).map(|(resp, _)| resp);
            let mut guard = state_bg.lock().unwrap_or_else(|e| e.into_inner());
            guard.0 = Some(res);
            if let Some(waker) = guard.1.take() {
                waker.wake();
            }
        });

        match (PortalCallFuture { state }).await {
            Ok(PortalResponse::NotificationId { id }) => Ok(id),
            Ok(PortalResponse::Error { message }) => Err(zbus::fdo::Error::Failed(message)),
            Ok(other) => Err(zbus::fdo::Error::Failed(format!(
                "unexpected portal response: {other:?}"
            ))),
            Err(err) => Err(zbus::fdo::Error::Failed(err)),
        }
    }

    async fn close_notification(&self, _id: u32) -> zbus::fdo::Result<()> {
        Ok(())
    }
}

struct OpenUriPortal {
    portal_sock: PathBuf,
    seq: Arc<AtomicU64>,
}

impl OpenUriPortal {
    fn new(portal_sock: PathBuf, seq: Arc<AtomicU64>) -> Self {
        Self { portal_sock, seq }
    }
}

#[zbus::interface(name = "org.freedesktop.portal.OpenURI")]
impl OpenUriPortal {
    #[zbus(property, name = "version")]
    async fn version(&self) -> u32 {
        4
    }

    #[zbus(name = "OpenURI")]
    async fn open_uri(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        _parent_window: String,
        uri: String,
        options: HashMap<String, Variant<'_>>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let handle_path =
            build_request_handle_path(hdr.sender().map(|s| s.as_str()), &options, seq);
        let dest = sender_dest(&hdr);
        let oauth_port = extract_oauth_redirect_port(&uri);
        let sock = self.portal_sock.clone();
        let conn = conn.clone();
        let handle_clone = handle_path.clone();

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            let req = PortalRequest::OpenUri { uri, oauth_port };
            match portal_roundtrip(&sock, &req, Duration::from_secs(30)) {
                Ok((PortalResponse::Ok, mut stream)) => {
                    let _ = zbus::block_on(emit_portal_response(
                        &conn,
                        &handle_clone,
                        dest,
                        0,
                        HashMap::new(),
                    ));
                    if let Some(port) = oauth_port {
                        replay_oauth_callback_to_guest(&mut stream, port);
                    }
                }
                Ok(_) | Err(_) => {
                    let _ = zbus::block_on(emit_portal_response(
                        &conn,
                        &handle_clone,
                        dest,
                        2,
                        HashMap::new(),
                    ));
                }
            }
        });

        Ok(handle_path)
    }
}

struct FileChooserPortal {
    portal_sock: PathBuf,
    seq: Arc<AtomicU64>,
}

impl FileChooserPortal {
    fn new(portal_sock: PathBuf, seq: Arc<AtomicU64>) -> Self {
        Self { portal_sock, seq }
    }
}

#[zbus::interface(name = "org.freedesktop.portal.FileChooser")]
impl FileChooserPortal {
    #[zbus(property, name = "version")]
    async fn version(&self) -> u32 {
        3
    }

    async fn open_file(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        _parent_window: String,
        title: String,
        options: HashMap<String, Variant<'_>>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let multiple = matches!(options.get("multiple"), Some(Variant::Bool(true)));
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let handle_path =
            build_request_handle_path(hdr.sender().map(|s| s.as_str()), &options, seq);
        let dest = sender_dest(&hdr);
        let sock = self.portal_sock.clone();
        let conn = conn.clone();
        let handle_clone = handle_path.clone();

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            let req = PortalRequest::OpenFile { title, multiple };
            match portal_roundtrip(&sock, &req, Duration::from_secs(300)) {
                Ok((PortalResponse::GrantedFiles { guest_paths }, _)) => {
                    let uris: Vec<String> = guest_paths.iter().map(|p| encode_file_uri(p)).collect();
                    let mut results = HashMap::new();
                    results.insert("uris".to_string(), to_owned_variant(uris));
                    let _ = zbus::block_on(emit_portal_response(
                        &conn,
                        &handle_clone,
                        dest,
                        0,
                        results,
                    ));
                }
                Ok((PortalResponse::Error { message }, _))
                    if message.to_ascii_lowercase().contains("cancelled") =>
                {
                    let _ = zbus::block_on(emit_portal_response(
                        &conn,
                        &handle_clone,
                        dest,
                        1,
                        HashMap::new(),
                    ));
                }
                Ok(_) | Err(_) => {
                    let _ = zbus::block_on(emit_portal_response(
                        &conn,
                        &handle_clone,
                        dest,
                        2,
                        HashMap::new(),
                    ));
                }
            }
        });

        Ok(handle_path)
    }

    async fn save_file(
        &self,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
        _parent_window: String,
        _title: String,
        options: HashMap<String, Variant<'_>>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let handle_path =
            build_request_handle_path(hdr.sender().map(|s| s.as_str()), &options, seq);
        let dest = sender_dest(&hdr);
        let conn = conn.clone();
        let handle_clone = handle_path.clone();

        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            let _ = zbus::block_on(emit_portal_response(
                &conn,
                &handle_clone,
                dest,
                2,
                HashMap::new(),
            ));
        });

        Ok(handle_path)
    }
}

fn write_ready_file(ready_path: &Path) -> io::Result<()> {
    let parent = ready_path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = ready_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("microbox-portal.ready");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    fs::write(&tmp_path, b"ready\n")?;
    if let Err(err) = fs::rename(&tmp_path, ready_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let args = parse_args(std::env::args_os())?;
    let theme = load_theme_best_effort(args.theme_json.as_deref());
    let addr = format!("unix:path={}", args.bus.display());
    let seq = Arc::new(AtomicU64::new(1));

    zbus::block_on(async move {
        let mut builder = zbus::connection::Builder::address(addr.as_str())
            .serve_at("/org/freedesktop/portal/desktop", SettingsPortal::new(theme.as_ref()))
            .name("org.freedesktop.portal.Desktop");

        if args.open_uri {
            builder = builder.serve_at(
                "/org/freedesktop/portal/desktop",
                OpenUriPortal::new(args.portal_sock.clone(), Arc::clone(&seq)),
            );
        }
        if args.file_chooser {
            builder = builder.serve_at(
                "/org/freedesktop/portal/desktop",
                FileChooserPortal::new(args.portal_sock.clone(), Arc::clone(&seq)),
            );
        }
        if args.notifications {
            builder = builder
                .serve_at(
                    "/org/freedesktop/Notifications",
                    NotificationsService::new(args.portal_sock.clone()),
                )
                .name("org.freedesktop.Notifications");
        }

        let _conn = builder
            .build()
            .await
            .map_err(|e| format!("connect D-Bus at {addr}: {e}"))?;

        if let Some(ref ready_path) = args.ready_file {
            write_ready_file(ready_path)
                .map_err(|e| format!("write ready file {}: {e}", ready_path.display()))?;
        }

        std::future::pending::<()>().await;
        Ok(())
    })
}

fn main() {
    if let Err(err) = run() {
        eprintln!("microbox-portal: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_glob_matching_and_read_vs_read_one_wrapping() {
        let theme = ThemeSnapshot {
            color_scheme: None,
            accent_color_rgb: Some([65535, 32768, 0]),
            contrast: Some(1),
            prefer_dark: true,
            gtk_theme: Some("Adwaita-dark".to_string()),
            icon_theme: Some("Adwaita".to_string()),
            cursor_theme: Some("Bibata".to_string()),
            cursor_size: Some(24),
            font_name: Some("Inter 11".to_string()),
        };
        let store = SettingsStore::from_theme(Some(&theme));

        // ReadAll with [] returns all namespaces
        let all = store.read_all(&[]);
        assert_eq!(all.len(), 2);
        assert!(all.contains_key("org.freedesktop.appearance"));
        assert!(all.contains_key("org.gnome.desktop.interface"));

        // ReadAll with ["org.freedesktop.*"] matches only org.freedesktop.appearance
        let fd_only = store.read_all(&["org.freedesktop.*".to_string()]);
        assert_eq!(fd_only.len(), 1);
        assert!(fd_only.contains_key("org.freedesktop.appearance"));
        assert!(!fd_only.contains_key("org.gnome.desktop.interface"));

        // Boundary check: "org.freedesktop.*" must not match "org.freedesktop2.foo"
        assert!(namespace_matches("org.freedesktop.*", "org.freedesktop"));
        assert!(namespace_matches(
            "org.freedesktop.*",
            "org.freedesktop.appearance"
        ));
        assert!(!namespace_matches(
            "org.freedesktop.*",
            "org.freedesktop2.appearance"
        ));

        // Exact namespace
        let gnome_only = store.read_all(&["org.gnome.desktop.interface".to_string()]);
        assert_eq!(gnome_only.len(), 1);
        assert!(gnome_only.contains_key("org.gnome.desktop.interface"));

        // accent-color (f64, f64, f64) conversion
        let accent_one = store
            .read_one("org.freedesktop.appearance", "accent-color")
            .expect("accent-color exists");
        let Variant::Structure(st) = &*accent_one else {
            panic!("expected Structure for accent-color, got {accent_one:?}");
        };
        let fields = st.fields();
        assert_eq!(fields.len(), 3);
        let r = f64::try_from(&fields[0]).expect("r f64");
        let g = f64::try_from(&fields[1]).expect("g f64");
        let b = f64::try_from(&fields[2]).expect("b f64");
        assert!((r - 1.0).abs() < 1e-9);
        assert!((g - (32768.0 / 65535.0)).abs() < 1e-9);
        assert!((b - 0.0).abs() < 1e-9);

        // ReadOne returns single-wrapped Variant (u32), Read returns double-wrapped Variant(Variant(u32))
        let one = store
            .read_one("org.freedesktop.appearance", "color-scheme")
            .expect("read_one color-scheme");
        assert_eq!(u32::try_from(&one).expect("single u32"), 1);

        let wrapped = store
            .read("org.freedesktop.appearance", "color-scheme")
            .expect("read color-scheme");
        match &*wrapped {
            Variant::Variant(inner) => {
                assert_eq!(u32::try_from(&**inner).expect("inner u32"), 1);
            }
            other => panic!("expected double-wrapped Variant::Variant, got {other:?}"),
        }

        // Unknown key returns error
        assert!(store.read_one("org.freedesktop.appearance", "missing").is_err());
        assert!(store.read("org.unknown.ns", "key").is_err());
    }

    #[test]
    fn build_request_handle_path_sanitizes_sender_and_token() {
        let mut opts = HashMap::new();
        opts.insert("handle_token".to_string(), Variant::from("tok!@#_123/abc"));
        let p1 = build_request_handle_path(Some(":1.42"), &opts, 7);
        assert_eq!(
            p1.as_str(),
            "/org/freedesktop/portal/desktop/request/1_42/tok_123abc"
        );

        let mut long_opts = HashMap::new();
        let long_tok = "a".repeat(80);
        long_opts.insert("handle_token".to_string(), Variant::from(long_tok.as_str()));
        let p2 = build_request_handle_path(Some(":1.99"), &long_opts, 8);
        assert_eq!(
            p2.as_str(),
            format!("/org/freedesktop/portal/desktop/request/1_99/{}", "a".repeat(64))
        );

        let empty_opts = HashMap::new();
        let p3 = build_request_handle_path(None, &empty_opts, 9);
        assert_eq!(
            p3.as_str(),
            "/org/freedesktop/portal/desktop/request/unknown/microbox_9"
        );

        let mut bad_tok_opts = HashMap::new();
        bad_tok_opts.insert("handle_token".to_string(), Variant::from("!!!"));
        let p4 = build_request_handle_path(Some(":..."), &bad_tok_opts, 10);
        assert_eq!(
            p4.as_str(),
            "/org/freedesktop/portal/desktop/request/___/microbox_10"
        );
    }

    #[test]
    fn encode_file_uri_percent_encodes_spaces_and_special_chars() {
        assert_eq!(
            encode_file_uri(Path::new("/run/microbox-grants/0/hello world.txt")),
            "file:///run/microbox-grants/0/hello%20world.txt"
        );
        assert_eq!(
            encode_file_uri(Path::new("/run/microbox-grants/1/a#b%c?d[1]~.pdf")),
            "file:///run/microbox-grants/1/a%23b%25c%3Fd%5B1%5D~.pdf"
        );
    }

    #[test]
    fn extract_oauth_redirect_port_parses_and_validates() {
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?client_id=abc&redirect_uri=http%3A%2F%2F127.0.0.1%3A8085%2Fcb&response_type=code"
            ),
            Some(8085)
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?foo&redirect_uri=http://localhost:9000/callback#frag"
            ),
            Some(9000)
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=http://LOCALHOST:1024/cb"
            ),
            Some(1024)
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=http://127.0.0.1:1023/cb"
            ),
            None
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=http://127.0.0.1:+8085/cb"
            ),
            None
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=https://127.0.0.1:8085/cb"
            ),
            None
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?redirect_uri=http://example.com:8085/cb"
            ),
            None
        );
        assert_eq!(
            extract_oauth_redirect_port(
                "https://accounts.example.com/authorize?client_id=abc&response_type=code"
            ),
            None
        );
    }
}
