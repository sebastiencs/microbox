use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use microbox_core::proto::{
    MAX_OAUTH_HTTP_BYTES, PortalRequest, PortalResponse, read_json_frame, write_json_frame,
};
use microbox_core::spec::ThemeSnapshot;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CliArgs {
    pub(crate) bus: PathBuf,
    pub(crate) portal_sock: PathBuf,
    pub(crate) theme_json: Option<PathBuf>,
    pub(crate) ready_file: Option<PathBuf>,
    pub(crate) ready_fd: Option<RawFd>,
    pub(crate) secrets_dir: Option<PathBuf>,
    pub(crate) secrets_key_fd: Option<RawFd>,
    pub(crate) open_uri: bool,
    pub(crate) notifications: bool,
    pub(crate) file_chooser: bool,
    pub(crate) camera: bool,
    pub(crate) screen_cast: bool,
    pub(crate) pw_control_sock: Option<PathBuf>,
}

pub(crate) fn parse_args<I, S>(args: I) -> Result<CliArgs, String>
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
    let mut ready_fd: Option<RawFd> = None;
    let mut secrets_dir: Option<PathBuf> = None;
    let mut secrets_key_fd: Option<RawFd> = None;
    let mut open_uri = false;
    let mut notifications = false;
    let mut file_chooser = false;
    let mut camera = false;
    let mut screen_cast = false;
    let mut pw_control_sock: Option<PathBuf> = None;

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
            "--ready-fd" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --ready-fd".to_string())?;
                let val_str = val.to_string_lossy();
                let fd: RawFd = val_str
                    .parse()
                    .map_err(|_| format!("invalid --ready-fd '{val_str}': expected integer >= 3"))?;
                if fd < 3 {
                    return Err(format!("invalid --ready-fd '{fd}': must be >= 3"));
                }
                ready_fd = Some(fd);
            }
            "--secrets-dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --secrets-dir".to_string())?;
                secrets_dir = Some(PathBuf::from(val));
            }
            "--secrets-key-fd" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --secrets-key-fd".to_string())?;
                let val_str = val.to_string_lossy();
                let fd: RawFd = val_str.parse().map_err(|_| {
                    format!("invalid --secrets-key-fd '{val_str}': expected integer >= 3")
                })?;
                if fd < 3 {
                    return Err(format!("invalid --secrets-key-fd '{fd}': must be >= 3"));
                }
                secrets_key_fd = Some(fd);
            }
            "--open-uri" => open_uri = true,
            "--notifications" => notifications = true,
            "--file-chooser" => file_chooser = true,
            "--camera" => camera = true,
            "--screen-cast" => screen_cast = true,
            "--pw-control-sock" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --pw-control-sock".to_string())?;
                pw_control_sock = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    if let (Some(r_fd), Some(k_fd)) = (ready_fd, secrets_key_fd)
        && r_fd == k_fd
    {
        return Err(format!(
            "invalid --secrets-key-fd '{k_fd}': must not equal --ready-fd"
        ));
    }

    let bus = bus.ok_or_else(|| "missing required --bus <unix_socket_path>".to_string())?;
    let portal_sock =
        portal_sock.ok_or_else(|| "missing required --portal-sock <portal_unix_socket_path>".to_string())?;

    Ok(CliArgs {
        bus,
        portal_sock,
        theme_json,
        ready_file,
        ready_fd,
        secrets_dir,
        secrets_key_fd,
        open_uri,
        notifications,
        file_chooser,
        camera,
        screen_cast,
        pw_control_sock,
    })
}

pub(crate) fn load_theme_best_effort(path: Option<&Path>) -> Option<ThemeSnapshot> {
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

pub(crate) fn encode_file_uri(path: &Path) -> String {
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

pub(crate) fn percent_decode(input: &str) -> String {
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

pub(crate) fn extract_oauth_redirect_port(uri: &str) -> Option<u16> {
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

pub(crate) fn read_bounded_http_response(stream: &mut TcpStream, max_bytes: usize) -> Vec<u8> {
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

pub(crate) fn replay_oauth_callback_to_guest(stream: &mut UnixStream, port: u16) {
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

pub(crate) fn portal_roundtrip(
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

pub(crate) fn write_ready_file(ready_path: &Path) -> io::Result<()> {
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

pub(crate) fn signal_ready_fd(fd: RawFd) -> io::Result<()> {
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(b"1\n")?;
    file.flush()
}

pub(crate) fn read_secrets_key_fd(fd: RawFd) -> Result<[u8; 32], String> {
    if fd < 3 {
        return Err(format!("invalid secrets key fd '{fd}': must be >= 3"));
    }
    // SAFETY: `fd` is an open inherited pipe descriptor passed via `--secrets-key-fd`.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut buf = [0u8; 33];
    let mut total = 0usize;
    while total < buf.len() {
        match file.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("read --secrets-key-fd {fd}: {e}")),
        }
    }
    if total != 32 {
        return Err(format!(
            "expected 32-byte key on --secrets-key-fd {fd}, got {total} bytes"
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&buf[..32]);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::IntoRawFd;

    #[test]
    fn parse_args_and_signal_ready_fd() {
        let base = [
            "microbox-portal",
            "--bus",
            "/tmp/bus.sock",
            "--portal-sock",
            "/tmp/portal.sock",
        ];

        let parsed = parse_args(base).expect("parse without --ready-fd");
        assert_eq!(parsed.ready_fd, None);
        assert_eq!(parsed.secrets_dir, None);
        assert_eq!(parsed.secrets_key_fd, None);
        assert!(!parsed.camera);
        assert!(!parsed.screen_cast);
        assert_eq!(parsed.pw_control_sock, None);

        let parsed = parse_args(base.into_iter().chain([
            "--ready-fd",
            "3",
            "--secrets-dir",
            "/home/sandbox/.local/share/microbox-secrets",
            "--secrets-key-fd",
            "4",
            "--camera",
            "--screen-cast",
            "--pw-control-sock",
            "/run/user/1000/microbox-pw-control.sock",
        ]))
        .expect("parse valid --ready-fd 3, --secrets-dir, --secrets-key-fd 4, and pw portal flags");
        assert_eq!(parsed.ready_fd, Some(3));
        assert_eq!(
            parsed.secrets_dir,
            Some(PathBuf::from("/home/sandbox/.local/share/microbox-secrets"))
        );
        assert_eq!(parsed.secrets_key_fd, Some(4));
        assert!(parsed.camera);
        assert!(parsed.screen_cast);
        assert_eq!(
            parsed.pw_control_sock,
            Some(PathBuf::from("/run/user/1000/microbox-pw-control.sock"))
        );
        assert!(parse_args(base.into_iter().chain(["--secrets-dir"])).is_err());
        assert!(parse_args(base.into_iter().chain(["--secrets-key-fd"])).is_err());
        assert!(parse_args(base.into_iter().chain(["--pw-control-sock"])).is_err());

        for bad in ["0", "1", "2", "-1", "abc", ""] {
            assert!(
                parse_args(base.into_iter().chain(["--ready-fd", bad])).is_err(),
                "expected --ready-fd '{bad}' to be rejected"
            );
            assert!(
                parse_args(base.into_iter().chain(["--secrets-key-fd", bad])).is_err(),
                "expected --secrets-key-fd '{bad}' to be rejected"
            );
        }
        assert!(parse_args(base.into_iter().chain(["--ready-fd"])).is_err());
        assert!(
            parse_args(base.into_iter().chain(["--ready-fd", "4", "--secrets-key-fd", "4"]))
                .is_err()
        );
        assert!(
            parse_args(base.into_iter().chain(["--secrets-key-fd", "4", "--ready-fd", "4"]))
                .is_err()
        );

        let (mut reader, writer) = std::io::pipe().expect("create pipe");
        let write_fd = writer.into_raw_fd();
        signal_ready_fd(write_fd).expect("signal_ready_fd succeeds");

        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).expect("read until EOF");
        assert_eq!(buf, b"1\n");
    }

    #[test]
    fn read_secrets_key_fd_reads_32_bytes_and_rejects_short_or_long_input() {
        let key = [0x9du8; 32];
        let (reader, mut writer) = std::io::pipe().expect("create pipe");
        writer.write_all(&key).expect("write 32-byte key");
        drop(writer);
        assert_eq!(
            read_secrets_key_fd(reader.into_raw_fd()).expect("read 32-byte key"),
            key
        );

        let (reader_short, mut writer_short) = std::io::pipe().expect("create pipe");
        writer_short.write_all(&[1u8; 31]).expect("write 31 bytes");
        drop(writer_short);
        assert!(read_secrets_key_fd(reader_short.into_raw_fd()).is_err());

        let (reader_long, mut writer_long) = std::io::pipe().expect("create pipe");
        writer_long.write_all(&[2u8; 33]).expect("write 33 bytes");
        drop(writer_long);
        assert!(read_secrets_key_fd(reader_long.into_raw_fd()).is_err());

        assert!(read_secrets_key_fd(2).is_err());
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
