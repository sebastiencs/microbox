use std::fs;
#[cfg(test)]
use std::fs::Permissions;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
#[cfg(test)]
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::supervisor::{SupervisorError, io_err};

pub const MAX_HEADER_BYTES: usize = 64 * 1024;
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0 // 0.0.0.0/8
        || o[0] == 10 // 10.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 (Tailscale / CGNAT)
        || o[0] == 127 // 127.0.0.0/8
        || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16
        || (o[0] == 172 && (16..=31).contains(&o[1])) // 172.16.0.0/12
        || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16
        || o[0] >= 224 // 224.0.0.0/4 (multicast) + 240.0.0.0/4 (reserved/broadcast)
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_unspecified() // ::/128
        || v6.is_loopback() // ::1/128
        || matches!(segs, [0, 0, 0, 0, 0, 0xffff, _, _]) // ::ffff:0:0/96
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 (ULA)
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 (link-local)
        || (segs[0] & 0xff00) == 0xff00 // ff00::/8 (multicast)
}

/// Returns `true` if `ip` falls into any blocked loopback, private, CGNAT, link-local, multicast, or IPv4-mapped range.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

/// Checks whether `host` matches any lowercase allowlist pattern (`exact` or `*.suffix` on a dot boundary).
pub fn host_matches_allowlist(host: &str, patterns: &[String]) -> bool {
    if host.is_empty() {
        return false;
    }
    let host_lower = host.to_ascii_lowercase();
    for pattern in patterns {
        let pattern_lower = pattern.to_ascii_lowercase();
        if let Some(suffix) = pattern_lower.strip_prefix("*.") {
            if let Some(prefix) = host_lower.strip_suffix(suffix)
                && prefix.len() > 1
                && prefix.ends_with('.')
                && !prefix.starts_with('.')
                && !prefix.contains("..")
            {
                return true;
            }
        } else if host_lower == pattern_lower {
            return true;
        }
    }
    false
}

/// Host-side HTTP/HTTPS CONNECT allowlist proxy runtime driven by `session_daemon`'s `tema-runner` loop.
pub(crate) struct ProxyBridgeRuntime {
    sock_path: PathBuf,
    allow_hosts: Arc<Vec<String>>,
}

impl ProxyBridgeRuntime {
    /// Binds the allowlist proxy Unix socket at `sock_path` (`0o600`).
    pub(crate) fn bind(
        sock_path: &Path,
        allow_hosts: Vec<String>,
    ) -> Result<(Self, UnixListener), SupervisorError> {
        let listener = crate::ring_accept::bind_unix_listener_0600(sock_path)?;
        Ok((
            Self {
                sock_path: sock_path.to_path_buf(),
                allow_hosts: Arc::new(allow_hosts),
            },
            listener,
        ))
    }

    /// Spawns a worker thread to handle an accepted proxy client stream.
    pub(crate) fn handle_stream(&self, stream: UnixStream) {
        let conn_patterns = Arc::clone(&self.allow_hosts);
        let _ = thread::Builder::new()
            .name("microbox-proxy-conn".to_string())
            .spawn(move || {
                handle_proxy_connection(stream, &conn_patterns, true);
            });
    }
}

impl Drop for ProxyBridgeRuntime {
    fn drop(&mut self) {
        let _ = remove_if_exists(&self.sock_path);
    }
}

/// Owns the background allowlist HTTP/CONNECT proxy listener and cleans up its socket on drop.
#[cfg(test)]
pub struct AllowlistProxyGuard {
    sock_path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

#[cfg(test)]
impl Drop for AllowlistProxyGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.sock_path);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = remove_if_exists(&self.sock_path);
    }
}

fn remove_if_exists(path: &Path) -> Result<(), SupervisorError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(format!("remove `{}`", path.display()), err)),
    }
}

/// Starts the host-side HTTP/HTTPS CONNECT allowlist proxy listening on `sock_path`.
#[cfg(test)]
pub fn start_allowlist_proxy(
    sock_path: &Path,
    allow_hosts: Vec<String>,
) -> Result<AllowlistProxyGuard, SupervisorError> {
    start_allowlist_proxy_with_policy(sock_path, allow_hosts, true)
}

#[cfg(test)]
fn start_allowlist_proxy_with_policy(
    sock_path: &Path,
    allow_hosts: Vec<String>,
    block_private_ips: bool,
) -> Result<AllowlistProxyGuard, SupervisorError> {
    remove_if_exists(sock_path)?;

    let listener = UnixListener::bind(sock_path)
        .map_err(|e| io_err(format!("bind allowlist proxy `{}`", sock_path.display()), e))?;
    if let Err(err) = fs::set_permissions(sock_path, Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = remove_if_exists(sock_path);
        return Err(io_err(
            format!("chmod allowlist proxy `{}`", sock_path.display()),
            err,
        ));
    }

    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let patterns = Arc::new(allow_hosts);

    let handle = thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let conn_patterns = Arc::clone(&patterns);
                    thread::spawn(move || {
                        handle_proxy_connection(stream, &conn_patterns, block_private_ips);
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    Ok(AllowlistProxyGuard {
        sock_path: sock_path.to_path_buf(),
        stop,
        thread: Some(handle),
    })
}

fn send_http_error(stream: &mut UnixStream, status: u16, reason: &str) {
    let body = format!("{status} {reason}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn read_http_headers(stream: &mut UnixStream, buf: &mut Vec<u8>) -> io::Result<usize> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok(pos);
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header_too_large",
            ));
        }
        let to_read = chunk
            .len()
            .min((MAX_HEADER_BYTES + 4).saturating_sub(buf.len()));
        if to_read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header_too_large",
            ));
        }

        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "header_timeout"));
        };
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "header_timeout"));
        }
        stream.set_read_timeout(Some(remaining))?;

        let n = match stream.read(&mut chunk[..to_read]) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        if n == 0 {
            if buf.is_empty() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty_eof"));
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete_headers",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn validate_and_split_header<'a>(buf: &'a [u8], header_end: usize) -> Option<(&'a str, &'a [u8])> {
    let header_bytes = &buf[..header_end];
    let leftover = &buf[header_end + 4..];
    let header = std::str::from_utf8(header_bytes).ok()?;

    // Reject bare LF or bare CR anywhere in the header block to prevent smuggling.
    let bytes = header.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(idx + 1) != Some(&b'\n') {
            return None;
        }
        if b == b'\n' && (idx == 0 || bytes[idx - 1] != b'\r') {
            return None;
        }
    }

    Some((header, leftover))
}

fn parse_request_line(line: &str) -> Option<(&str, &str, &str)> {
    let (method, rest) = line.split_once(' ')?;
    let (target, version) = rest.split_once(' ')?;
    if method.is_empty()
        || target.is_empty()
        || version.contains(' ')
        || !method.bytes().all(|b| b.is_ascii_graphic())
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
    {
        return None;
    }
    Some((method, target, version))
}

fn has_invalid_authority_chars(s: &str) -> bool {
    s.is_empty() || s.contains('@') || s.contains('#') || s.bytes().any(|b| b <= b' ' || b == 0x7f)
}

fn parse_connect_authority(authority: &str) -> Option<(&str, u16)> {
    if has_invalid_authority_chars(authority) {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port_str) = rest.split_once("]:")?;
        if host.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some((host, port))
    } else {
        let (host, port_str) = authority.split_once(':')?;
        if host.is_empty() || host.contains(':') || port_str.contains(':') {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some((host, port))
    }
}

fn parse_http_authority(authority: &str) -> Option<(&str, u16)> {
    if has_invalid_authority_chars(authority) {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        if tail.is_empty() {
            return Some((host, 80));
        }
        let port_str = tail.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some((host, port))
    } else if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() || host.contains(':') || port_str.contains(':') {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some((host, port))
    } else {
        Some((authority, 80))
    }
}

fn split_http_url(target: &str) -> Option<(&str, &str, u16, String)> {
    if target.len() < 7 || !target[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &target[7..];
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            if tail.starts_with('?') {
                (auth, format!("/{tail}"))
            } else {
                (auth, tail.to_string())
            }
        }
        None => (rest, "/".to_string()),
    };
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let (host, port) = parse_http_authority(authority)?;
    Some((authority, host, port, path))
}

enum UpstreamError {
    Forbidden,
    BadGateway,
}

fn resolve_and_connect(
    host: &str,
    port: u16,
    allow_hosts: &[String],
    block_private_ips: bool,
) -> Result<TcpStream, UpstreamError> {
    if !host_matches_allowlist(host, allow_hosts) {
        return Err(UpstreamError::Forbidden);
    }

    let Ok(addrs_iter) = (host, port).to_socket_addrs() else {
        return Err(UpstreamError::BadGateway);
    };
    let addrs: Vec<SocketAddr> = addrs_iter.collect();
    if addrs.is_empty() {
        return Err(UpstreamError::BadGateway);
    }

    if block_private_ips && addrs.iter().any(|addr| is_blocked_ip(addr.ip())) {
        return Err(UpstreamError::Forbidden);
    }

    for addr in &addrs {
        if let Ok(stream) = TcpStream::connect_timeout(addr, IO_TIMEOUT) {
            return Ok(stream);
        }
    }

    Err(UpstreamError::BadGateway)
}

fn rewrite_plain_http_headers<'a>(
    method: &str,
    path: &str,
    authority: &str,
    header_lines: impl Iterator<Item = &'a str>,
) -> Option<String> {
    let mut out = format!("{method} {path} HTTP/1.1\r\n");

    for line in header_lines {
        let (name, _) = line.split_once(':')?;
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.eq_ignore_ascii_case("host")
            || trimmed.eq_ignore_ascii_case("proxy-connection")
            || trimmed.eq_ignore_ascii_case("proxy-authorization")
            || trimmed.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }

    out.push_str("Host: ");
    out.push_str(authority);
    out.push_str("\r\nConnection: close\r\n\r\n");
    Some(out)
}

fn relay_bidirectional(mut client: UnixStream, mut upstream: TcpStream) {
    let Ok(mut client_reader) = client.try_clone() else {
        return;
    };
    let Ok(mut upstream_writer) = upstream.try_clone() else {
        return;
    };

    let c2u = thread::spawn(move || {
        let _ = io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(Shutdown::Write);
    });

    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = c2u.join();
}

fn handle_proxy_connection(
    mut client: UnixStream,
    allow_hosts: &[String],
    block_private_ips: bool,
) {
    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));

    let mut buf = Vec::with_capacity(4096);
    let header_end = match read_http_headers(&mut client, &mut buf) {
        Ok(pos) => pos,
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            if err.to_string() == "empty_eof" {
                return;
            }
            send_http_error(&mut client, 400, "Bad Request");
            return;
        }
        Err(err)
            if err.kind() == io::ErrorKind::InvalidData
                && err.to_string() == "header_too_large" =>
        {
            send_http_error(&mut client, 431, "Request Header Fields Too Large");
            return;
        }
        Err(_) => return,
    };

    let Some((header, leftover)) = validate_and_split_header(&buf, header_end) else {
        send_http_error(&mut client, 400, "Bad Request");
        return;
    };

    let mut lines = header.split("\r\n");
    let Some(request_line) = lines.next() else {
        send_http_error(&mut client, 400, "Bad Request");
        return;
    };
    let Some((method, target, _version)) = parse_request_line(request_line) else {
        send_http_error(&mut client, 400, "Bad Request");
        return;
    };

    if method == "CONNECT" {
        let Some((host, port)) = parse_connect_authority(target) else {
            send_http_error(&mut client, 400, "Bad Request");
            return;
        };

        let mut upstream = match resolve_and_connect(host, port, allow_hosts, block_private_ips) {
            Ok(s) => s,
            Err(UpstreamError::Forbidden) => {
                send_http_error(&mut client, 403, "Forbidden");
                return;
            }
            Err(UpstreamError::BadGateway) => {
                send_http_error(&mut client, 502, "Bad Gateway");
                return;
            }
        };

        let _ = client.set_read_timeout(None);
        let _ = client.set_write_timeout(None);
        let _ = upstream.set_read_timeout(None);
        let _ = upstream.set_write_timeout(None);

        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
            || client.flush().is_err()
        {
            return;
        }
        if !leftover.is_empty() && upstream.write_all(leftover).is_err() {
            return;
        }

        relay_bidirectional(client, upstream);
    } else {
        let Some((authority, host, port, path)) = split_http_url(target) else {
            send_http_error(&mut client, 400, "Bad Request");
            return;
        };

        let Some(rewritten_headers) = rewrite_plain_http_headers(method, &path, authority, lines)
        else {
            send_http_error(&mut client, 400, "Bad Request");
            return;
        };

        let mut upstream = match resolve_and_connect(host, port, allow_hosts, block_private_ips) {
            Ok(s) => s,
            Err(UpstreamError::Forbidden) => {
                send_http_error(&mut client, 403, "Forbidden");
                return;
            }
            Err(UpstreamError::BadGateway) => {
                send_http_error(&mut client, 502, "Bad Gateway");
                return;
            }
        };

        let _ = upstream.set_write_timeout(Some(IO_TIMEOUT));
        if upstream.write_all(rewritten_headers.as_bytes()).is_err() {
            return;
        }
        if !leftover.is_empty() && upstream.write_all(leftover).is_err() {
            return;
        }
        let _ = upstream.flush();

        let _ = client.set_read_timeout(None);
        let _ = client.set_write_timeout(None);
        let _ = upstream.set_read_timeout(None);
        let _ = upstream.set_write_timeout(None);

        relay_bidirectional(client, upstream);
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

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
                "microbox-{prefix}-{}-{nanos}-{n}",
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

    fn send_raw_request(sock_path: &Path, request: &[u8]) -> String {
        let mut stream = UnixStream::connect(sock_path).expect("connect proxy socket");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let _ = stream.write_all(request);
        let _ = stream.shutdown(Shutdown::Write);
        let mut response = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => response.extend_from_slice(&chunk[..n]),
                Err(err)
                    if err.kind() == io::ErrorKind::ConnectionReset && !response.is_empty() =>
                {
                    break;
                }
                Err(err) => panic!("read response: {err}"),
            }
        }
        String::from_utf8(response).expect("utf8 response")
    }

    #[test]
    fn is_blocked_ip_rejects_loopback_lan_tailscale_and_ipv4_mapped() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:1.1.1.1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
        ] {
            let ip: IpAddr = blocked.parse().expect("parse blocked IP");
            assert!(is_blocked_ip(ip), "expected `{blocked}` to be blocked");
        }

        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = allowed.parse().expect("parse allowed IP");
            assert!(!is_blocked_ip(ip), "expected `{allowed}` to be allowed");
        }
    }

    #[test]
    fn host_matches_allowlist_enforces_exact_and_subdomain_boundary() {
        let patterns = vec!["api.anthropic.com".to_string(), "*.github.com".to_string()];

        assert!(host_matches_allowlist("api.anthropic.com", &patterns));
        assert!(host_matches_allowlist("API.ANTHROPIC.COM", &patterns));
        assert!(!host_matches_allowlist("evilapi.anthropic.com", &patterns));
        assert!(!host_matches_allowlist("sub.api.anthropic.com", &patterns));

        assert!(host_matches_allowlist("raw.github.com", &patterns));
        assert!(host_matches_allowlist("a.b.github.com", &patterns));
        assert!(!host_matches_allowlist("github.com", &patterns));
        assert!(!host_matches_allowlist("evilgithub.com", &patterns));
        assert!(!host_matches_allowlist(".github.com", &patterns));
        assert!(!host_matches_allowlist("..github.com", &patterns));
        assert!(!host_matches_allowlist(".a.github.com", &patterns));
        assert!(!host_matches_allowlist("a..github.com", &patterns));
    }

    #[test]
    fn allowlist_proxy_rejects_disallowed_host_and_userinfo_with_403_or_400() {
        let dir = TempDir::new("proxy-reject");
        let sock = dir.path().join("test.proxy");
        let _guard = start_allowlist_proxy(
            &sock,
            vec![
                "allowed.example".to_string(),
                "*.microbox.invalid".to_string(),
            ],
        )
        .expect("start proxy");

        let disallowed_connect = send_raw_request(
            &sock,
            b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
        );
        assert!(
            disallowed_connect.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "got: {disallowed_connect}"
        );

        let disallowed_get = send_raw_request(
            &sock,
            b"GET http://evil.example/secret HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        );
        assert!(
            disallowed_get.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "got: {disallowed_get}"
        );

        let userinfo_connect = send_raw_request(
            &sock,
            b"CONNECT allowed.example@evil.example:443 HTTP/1.1\r\n\r\n",
        );
        assert!(
            userinfo_connect.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "got: {userinfo_connect}"
        );

        let userinfo_get = send_raw_request(
            &sock,
            b"GET http://user@allowed.example/path HTTP/1.1\r\n\r\n",
        );
        assert!(
            userinfo_get.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "got: {userinfo_get}"
        );

        let bad_scheme =
            send_raw_request(&sock, b"GET https://allowed.example/path HTTP/1.1\r\n\r\n");
        assert!(
            bad_scheme.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "got: {bad_scheme}"
        );

        let blocked_ip_connect = send_raw_request(&sock, b"CONNECT 127.0.0.1:80 HTTP/1.1\r\n\r\n");
        assert!(
            blocked_ip_connect.starts_with("HTTP/1.1 403 Forbidden\r\n"),
            "got: {blocked_ip_connect}"
        );

        let mut oversized = b"GET http://allowed.example/ HTTP/1.1\r\nX-Pad: ".to_vec();
        oversized.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES + 128));
        oversized.extend_from_slice(b"\r\n\r\n");
        let too_large = send_raw_request(&sock, &oversized);
        assert!(
            too_large.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"),
            "got: {too_large}"
        );

        let dns_fail = send_raw_request(
            &sock,
            b"CONNECT nonexistent.microbox.invalid:443 HTTP/1.1\r\n\r\n",
        );
        assert!(
            dns_fail.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "got: {dns_fail}"
        );
    }

    #[test]
    fn allowlist_proxy_rewrites_plain_http_to_origin_form() {
        let dir = TempDir::new("proxy-http");
        let sock = dir.path().join("test.proxy");

        let upstream = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
        let port = upstream.local_addr().unwrap().port();

        let _guard = start_allowlist_proxy_with_policy(&sock, vec!["127.0.0.1".to_string()], false)
            .expect("start proxy");

        let server_thread = thread::spawn(move || {
            let mut captured = Vec::new();
            for _ in 0..2 {
                let (mut conn, _) = upstream.accept().expect("accept upstream");
                conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut req = Vec::new();
                conn.read_to_end(&mut req).expect("read upstream req");
                conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .expect("write upstream resp");
                captured.push(String::from_utf8(req).expect("utf8 req"));
            }
            captured
        });

        let resp1 = send_raw_request(
            &sock,
            format!(
                "POST http://127.0.0.1:{port}/v1/messages?stream=true HTTP/1.1\r\n\
                 Proxy-Connection: keep-alive\r\n\
                 Proxy-Authorization: Basic secret\r\n\
                 Connection: keep-alive\r\n\
                 Content-Length: 5\r\n\
                 \r\n\
                 hello"
            )
            .as_bytes(),
        );
        assert!(resp1.contains("HTTP/1.1 200 OK\r\n") && resp1.ends_with("ok"));

        let resp2 = send_raw_request(
            &sock,
            format!(
                "GET http://127.0.0.1:{port}?a=1 HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 \r\n"
            )
            .as_bytes(),
        );
        assert!(resp2.contains("HTTP/1.1 200 OK\r\n") && resp2.ends_with("ok"));

        let captured = server_thread.join().expect("join upstream");
        assert_eq!(
            captured[0],
            format!(
                "POST /v1/messages?stream=true HTTP/1.1\r\n\
                 Content-Length: 5\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Connection: close\r\n\
                 \r\n\
                 hello"
            )
        );
        assert_eq!(
            captured[1],
            format!(
                "GET /?a=1 HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Connection: close\r\n\
                 \r\n"
            )
        );
    }

    #[test]
    fn rewrite_plain_http_headers_strips_mismatched_and_duplicate_host() {
        let rewritten = rewrite_plain_http_headers(
            "GET",
            "/v1/models",
            "api.anthropic.com",
            [
                "Host: evil.example",
                "host: another-evil.example",
                "X-Test: 1",
                "Proxy-Connection: keep-alive",
                "Connection: keep-alive",
            ]
            .into_iter(),
        )
        .expect("rewrite headers");

        assert_eq!(
            rewritten,
            "GET /v1/models HTTP/1.1\r\n\
             X-Test: 1\r\n\
             Host: api.anthropic.com\r\n\
             Connection: close\r\n\
             \r\n"
        );
    }

    #[test]
    fn split_http_url_rejects_control_chars_in_path() {
        assert!(split_http_url("http://allowed.example/ok?a=1").is_some());
        assert!(split_http_url("http://allowed.example/bad\tpath").is_none());
        assert!(split_http_url("http://allowed.example/bad\rpath").is_none());
        assert!(split_http_url("http://allowed.example/bad\npath").is_none());
        assert!(split_http_url("http://allowed.example/bad\x7fpath").is_none());
    }

    #[test]
    fn read_http_headers_preserves_bytes_across_reads_and_rejects_oversized() {
        let (mut client, mut server) = UnixStream::pair().expect("unix stream pair");
        let writer = thread::spawn(move || {
            let padding = "a".repeat(5000);
            let req = format!("GET / HTTP/1.1\r\nX-Pad: {padding}\r\n\r\nbody");
            client.write_all(req.as_bytes()).expect("write request");
        });

        let mut buf = Vec::new();
        let header_end = read_http_headers(&mut server, &mut buf).expect("read headers");
        writer.join().expect("join writer");
        assert_eq!(&buf[header_end + 4..], b"body");

        let (mut client, mut server) = UnixStream::pair().expect("unix stream pair");
        let writer = thread::spawn(move || {
            let mut oversized = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
            oversized.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES + 16));
            let _ = client.write_all(&oversized);
        });
        let mut buf = Vec::new();
        let err = read_http_headers(&mut server, &mut buf).expect_err("reject oversized");
        writer.join().expect("join writer");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "header_too_large");
    }
}
