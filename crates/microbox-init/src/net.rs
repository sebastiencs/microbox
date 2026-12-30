use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use microbox_core::GuestNetworkConfig;

const RELAY_BUF_SIZE: usize = 32 * 1024;
const MAX_CONCURRENT_RELAY_CONNS: usize = 64;

#[repr(C)]
#[allow(dead_code)]
struct RtEntry {
    rt_pad1: libc::c_ulong,
    rt_dst: libc::sockaddr,
    rt_gateway: libc::sockaddr,
    rt_genmask: libc::sockaddr,
    rt_flags: libc::c_ushort,
    rt_pad2: libc::c_short,
    rt_pad3: libc::c_ulong,
    rt_pad4: *mut libc::c_void,
    rt_metric: libc::c_short,
    rt_dev: *mut libc::c_char,
    rt_mtu: libc::c_ulong,
    rt_window: libc::c_ulong,
    rt_irtt: libc::c_ushort,
}

/// Renders `/etc/resolv.conf` contents for the configured guest network mode.
pub fn render_resolv_conf_for_network(net: &GuestNetworkConfig) -> String {
    match net {
        GuestNetworkConfig::StaticIpv4 { dns, .. } => {
            format!("nameserver {}.{}.{}.{}\n", dns[0], dns[1], dns[2], dns[3])
        }
        GuestNetworkConfig::None | GuestNetworkConfig::AllowlistProxy { .. } => {
            "# Offline / proxy-only\n".to_string()
        }
    }
}

/// Configures guest networking: always brings up `lo`, optionally configures `eth0`
/// in `StaticIpv4` mode, or starts the `127.0.0.1 -> AF_VSOCK` relay in `AllowlistProxy` mode.
pub fn configure_guest_network(net: &GuestNetworkConfig) -> Result<(), String> {
    bring_up_interface_ipv4("lo", [127, 0, 0, 1], [255, 0, 0, 0])?;

    match net {
        GuestNetworkConfig::None => Ok(()),
        GuestNetworkConfig::StaticIpv4 {
            ip,
            netmask,
            gateway,
            ..
        } => {
            bring_up_interface_ipv4("eth0", *ip, *netmask)?;
            add_default_route_ipv4("eth0", *gateway)?;
            Ok(())
        }
        GuestNetworkConfig::AllowlistProxy {
            listen_port,
            vsock_port,
        } => start_allowlist_relay(*listen_port, *vsock_port),
    }
}

fn ipv4_sockaddr(ip: [u8; 4]) -> libc::sockaddr {
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_port = 0;
    sin.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip),
    };
    let mut sa: libc::sockaddr = unsafe { std::mem::zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&raw const sin).cast::<u8>(),
            (&raw mut sa).cast::<u8>(),
            std::mem::size_of::<libc::sockaddr>(),
        );
    }
    sa
}

fn open_inet_dgram_socket() -> Result<OwnedFd, String> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_INET, SOCK_DGRAM): {}",
            io::Error::last_os_error()
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn new_ifreq(ifname: &str) -> Result<libc::ifreq, String> {
    let bytes = ifname.as_bytes();
    if bytes.is_empty() || bytes.len() >= libc::IFNAMSIZ || bytes.contains(&0) {
        return Err(format!("invalid interface name: {ifname:?}"));
    }
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(bytes.iter()) {
        *dst = src as libc::c_char;
    }
    Ok(ifr)
}

fn bring_up_interface_ipv4(ifname: &str, ip: [u8; 4], mask: [u8; 4]) -> Result<(), String> {
    let sock = open_inet_dgram_socket()?;

    let mut ifr = new_ifreq(ifname)?;
    ifr.ifr_ifru.ifru_addr = ipv4_sockaddr(ip);
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFADDR as libc::Ioctl, &ifr) } < 0 {
        return Err(format!(
            "SIOCSIFADDR {ifname}: {}",
            io::Error::last_os_error()
        ));
    }

    let mut ifr = new_ifreq(ifname)?;
    ifr.ifr_ifru.ifru_netmask = ipv4_sockaddr(mask);
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFNETMASK as libc::Ioctl, &ifr) } < 0 {
        return Err(format!(
            "SIOCSIFNETMASK {ifname}: {}",
            io::Error::last_os_error()
        ));
    }

    let mut ifr = new_ifreq(ifname)?;
    if unsafe {
        libc::ioctl(
            sock.as_raw_fd(),
            libc::SIOCGIFFLAGS as libc::Ioctl,
            &mut ifr,
        )
    } < 0
    {
        return Err(format!(
            "SIOCGIFFLAGS {ifname}: {}",
            io::Error::last_os_error()
        ));
    }
    let flags = unsafe { ifr.ifr_ifru.ifru_flags };
    ifr.ifr_ifru.ifru_flags = flags | (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as libc::Ioctl, &ifr) } < 0 {
        return Err(format!(
            "SIOCSIFFLAGS {ifname}: {}",
            io::Error::last_os_error()
        ));
    }

    Ok(())
}

fn add_default_route_ipv4(ifname: &str, gateway: [u8; 4]) -> Result<(), String> {
    let sock = open_inet_dgram_socket()?;
    let c_ifname =
        CString::new(ifname).map_err(|e| format!("invalid interface name {ifname:?}: {e}"))?;

    let mut rt: RtEntry = unsafe { std::mem::zeroed() };
    rt.rt_dst = ipv4_sockaddr([0, 0, 0, 0]);
    rt.rt_genmask = ipv4_sockaddr([0, 0, 0, 0]);
    rt.rt_gateway = ipv4_sockaddr(gateway);
    rt.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort;
    rt.rt_dev = c_ifname.as_ptr().cast_mut();

    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCADDRT as libc::Ioctl, &rt) } < 0 {
        return Err(format!(
            "SIOCADDRT {ifname}: {}",
            io::Error::last_os_error()
        ));
    }

    Ok(())
}

fn connect_vsock(cid: u32, port: u32) -> io::Result<OwnedFd> {
    let raw_fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as _;
    addr.svm_port = port;
    addr.svm_cid = cid;

    loop {
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            return Ok(fd);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

fn read_raw_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Ok(n as usize);
    }
}

fn write_all_raw_fd(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            ));
        }
        buf = &buf[n as usize..];
    }
    Ok(())
}

struct RelayConnGuard {
    active: Arc<AtomicUsize>,
}

impl RelayConnGuard {
    fn try_acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_RELAY_CONNS {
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

impl Drop for RelayConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Release);
    }
}

trait RelayStream: Read + Write + Send + Sized + 'static {
    fn clone_stream(&self) -> io::Result<Self>;
    fn shutdown_write(&self) -> io::Result<()>;
}

impl RelayStream for TcpStream {
    fn clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

impl RelayStream for UnixStream {
    fn clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

fn relay_stream_to_vsock<S: RelayStream>(stream: S, vsock_port: u32) -> io::Result<()> {
    let vsock = Arc::new(connect_vsock(libc::VMADDR_CID_HOST, vsock_port)?);
    let mut reader = stream.clone_stream()?;
    let mut writer = stream;

    let vsock_tx = Arc::clone(&vsock);
    let stream_to_vsock = thread::Builder::new().spawn(move || {
        let mut buf = [0u8; RELAY_BUF_SIZE];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if write_all_raw_fd(vsock_tx.as_raw_fd(), &buf[..n]).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        unsafe {
            let _ = libc::shutdown(vsock_tx.as_raw_fd(), libc::SHUT_WR);
        }
    })?;

    let mut buf = [0u8; RELAY_BUF_SIZE];
    loop {
        match read_raw_fd(vsock.as_raw_fd(), &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = writer.shutdown_write();

    let _ = stream_to_vsock.join();
    Ok(())
}

fn start_allowlist_relay(listen_port: u16, vsock_port: u32) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", listen_port))
        .map_err(|e| format!("bind allowlist relay 127.0.0.1:{listen_port}: {e}"))?;
    let active_conns = Arc::new(AtomicUsize::new(0));

    thread::Builder::new()
        .spawn(move || {
            for stream in listener.incoming() {
                let tcp = match stream {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("microbox-init: allowlist relay accept: {err}");
                        if err.kind() != io::ErrorKind::Interrupted {
                            thread::sleep(Duration::from_millis(50));
                        }
                        continue;
                    }
                };
                let Some(guard) = RelayConnGuard::try_acquire(&active_conns) else {
                    drop(tcp);
                    continue;
                };
                if let Err(err) = thread::Builder::new().spawn(move || {
                    let _guard = guard;
                    if let Err(err) = relay_stream_to_vsock(tcp, vsock_port) {
                        eprintln!("microbox-init: allowlist relay: {err}");
                    }
                }) {
                    eprintln!("microbox-init: allowlist relay spawn: {err}");
                }
            }
        })
        .map_err(|e| format!("spawn allowlist relay listener: {e}"))?;

    Ok(())
}

/// Binds `sock_path` (`0o600`, `uid:gid`) and relays accepted Unix connections to host `vsock_port`.
pub fn start_unix_to_vsock_relay(
    sock_path: &Path,
    uid: u32,
    gid: u32,
    vsock_port: u32,
) -> Result<(), String> {
    match fs::remove_file(sock_path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "remove stale unix relay socket {}: {err}",
                sock_path.display()
            ));
        }
    }

    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("bind unix relay {}: {e}", sock_path.display()))?;
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod unix relay {}: {e}", sock_path.display()))?;

    let sock_c = crate::fs_setup::path_to_cstring(sock_path)
        .map_err(|e| format!("unix relay path {}: {e}", sock_path.display()))?;
    if unsafe { libc::chown(sock_c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) } != 0 {
        return Err(format!(
            "chown unix relay {}: {}",
            sock_path.display(),
            io::Error::last_os_error()
        ));
    }

    let active_conns = Arc::new(AtomicUsize::new(0));
    let sock_label = sock_path.display().to_string();
    thread::Builder::new()
        .spawn(move || {
            for stream in listener.incoming() {
                let unix = match stream {
                    Ok(s) => s,
                    Err(err) => {
                        eprintln!("microbox-init: unix relay {sock_label} accept: {err}");
                        if err.kind() != io::ErrorKind::Interrupted {
                            thread::sleep(Duration::from_millis(50));
                        }
                        continue;
                    }
                };
                let Some(guard) = RelayConnGuard::try_acquire(&active_conns) else {
                    drop(unix);
                    continue;
                };
                let conn_label = sock_label.clone();
                if let Err(err) = thread::Builder::new().spawn(move || {
                    let _guard = guard;
                    if let Err(err) = relay_stream_to_vsock(unix, vsock_port) {
                        eprintln!("microbox-init: unix relay {conn_label}: {err}");
                    }
                }) {
                    eprintln!("microbox-init: unix relay {sock_label} spawn: {err}");
                }
            }
        })
        .map_err(|e| format!("spawn unix relay listener {}: {e}", sock_path.display()))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_resolv_conf_formats_static_dns_and_offline() {
        assert_eq!(
            render_resolv_conf_for_network(&GuestNetworkConfig::StaticIpv4 {
                ip: [192, 0, 2, 2],
                netmask: [255, 255, 255, 0],
                gateway: [192, 0, 2, 1],
                dns: [192, 0, 2, 1],
            }),
            "nameserver 192.0.2.1\n"
        );
        assert_eq!(
            render_resolv_conf_for_network(&GuestNetworkConfig::None),
            "# Offline / proxy-only\n"
        );
        assert_eq!(
            render_resolv_conf_for_network(&GuestNetworkConfig::AllowlistProxy {
                listen_port: 3128,
                vsock_port: 5001,
            }),
            "# Offline / proxy-only\n"
        );
    }

    #[test]
    fn relay_conn_guard_bounds_concurrency_to_max() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut guards = Vec::with_capacity(MAX_CONCURRENT_RELAY_CONNS);
        for _ in 0..MAX_CONCURRENT_RELAY_CONNS {
            guards.push(RelayConnGuard::try_acquire(&active).expect("acquire slot"));
        }
        assert_eq!(active.load(Ordering::Acquire), MAX_CONCURRENT_RELAY_CONNS);
        assert!(RelayConnGuard::try_acquire(&active).is_none());

        guards.pop();
        assert_eq!(
            active.load(Ordering::Acquire),
            MAX_CONCURRENT_RELAY_CONNS - 1
        );
        let replacement = RelayConnGuard::try_acquire(&active).expect("re-acquire after drop");
        assert_eq!(active.load(Ordering::Acquire), MAX_CONCURRENT_RELAY_CONNS);

        drop(replacement);
        drop(guards);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }
}
