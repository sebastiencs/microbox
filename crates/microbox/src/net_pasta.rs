use std::fs;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use microbox_core::{GUEST_NET_GATEWAY, GUEST_NET_IP, PASTA_DNS_FORWARD_IP};

use crate::supervisor::{SupervisorError, io_err};

const PASST_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const PASST_POLL_INTERVAL: Duration = Duration::from_millis(20);
const PASTA_STOP_TIMEOUT: Duration = Duration::from_millis(500);

/// Renders the `nftables` egress filter loaded inside `pasta`'s isolated network namespace.
pub fn render_nftables_rules(dns_forward_ip: &str, allow_lan: bool) -> String {
    let (v4_reject_set, v6_reject_set) = if allow_lan {
        (
            "0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 240.0.0.0/4",
            "::/128, ::1/128, ::ffff:0:0/96, fe80::/10, ff00::/8",
        )
    } else {
        (
            "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4",
            "::/128, ::1/128, ::ffff:0:0/96, fc00::/7, fe80::/10, ff00::/8",
        )
    };
    format!(
        "\
table inet microbox_egress {{
    chain output {{
        type filter hook output priority 0; policy accept;
        ip daddr {dns_forward_ip} udp dport 53 accept;
        ip daddr {dns_forward_ip} tcp dport 53 accept;
        ip daddr {{ {v4_reject_set} }} reject;
        ip6 daddr {{ {v6_reject_set} }} reject;
    }}
}}
"
    )
}

/// Owns the background `pasta`/`passt` network namespace process and cleans up its socket on drop.
pub struct PastaNetGuard {
    child: Child,
    passt_sock: PathBuf,
}

impl Drop for PastaNetGuard {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let pid = libc::pid_t::try_from(self.child.id())
                .ok()
                .filter(|&pid| pid > 0);
            if let Some(pid) = pid {
                unsafe {
                    if libc::kill(-pid, libc::SIGTERM) != 0 {
                        libc::kill(pid, libc::SIGTERM);
                    }
                }
            }

            let deadline = Instant::now() + PASTA_STOP_TIMEOUT;
            let mut exited = false;
            loop {
                if !matches!(self.child.try_wait(), Ok(None)) {
                    exited = true;
                    break;
                }
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                thread::sleep(remaining.min(PASST_POLL_INTERVAL));
            }

            if !exited {
                if let Some(pid) = pid {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                }
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }

        if let Err(err) = fs::remove_file(&self.passt_sock)
            && err.kind() != io::ErrorKind::NotFound
        {
            let _ = err;
        }
    }
}

fn format_ipv4(octets: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
}

fn render_pasta_script(
    rules: &str,
    guest_ip: &str,
    gateway_ip: &str,
    dns_forward_ip: &str,
) -> String {
    format!(
        "set -eu\nexport PATH=\"${{PATH:-/usr/bin:/bin}}:/usr/sbin:/sbin\"\nnft -f - <<'EOF'\n{rules}EOF\nexec unshare --user --map-user=1000 --map-group=1000 -- \\\n  passt --foreground --quiet --one-off --no-map-gw \\\n  --no-dhcp --no-dhcpv6 --no-dhcp-search \\\n  -s \"$1\" -a {guest_ip} -n 24 -g {gateway_ip} -D {gateway_ip} \\\n  --dns-forward {gateway_ip} --dns-host {dns_forward_ip}\n"
    )
}

/// Spawns `pasta` with an isolated user+netns, applies `nftables` egress isolation, and execs `passt` in a nested unprivileged userns.
pub fn spawn_isolated_internet(
    passt_sock: &Path,
    allow_lan: bool,
) -> Result<PastaNetGuard, SupervisorError> {
    match fs::remove_file(passt_sock) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(io_err(
                format!("remove stale passt socket `{}`", passt_sock.display()),
                err,
            ));
        }
    }

    let guest_ip = format_ipv4(GUEST_NET_IP);
    let gateway_ip = format_ipv4(GUEST_NET_GATEWAY);
    let rules = render_nftables_rules(PASTA_DNS_FORWARD_IP, allow_lan);
    let script = render_pasta_script(&rules, &guest_ip, &gateway_ip, PASTA_DNS_FORWARD_IP);

    let child = Command::new("pasta")
        .args([
            "--config-net",
            "--no-map-gw",
            "--dns-forward",
            PASTA_DNS_FORWARD_IP,
            "-t",
            "none",
            "-u",
            "none",
            "-T",
            "none",
            "-U",
            "none",
            "--",
            "sh",
            "-c",
        ])
        .arg(&script)
        .arg("_")
        .arg(passt_sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .process_group(0)
        .spawn()
        .map_err(|e| io_err("spawn pasta network namespace", e))?;

    let mut guard = PastaNetGuard {
        child,
        passt_sock: passt_sock.to_path_buf(),
    };

    let deadline = Instant::now() + PASST_WAIT_TIMEOUT;
    loop {
        if let Some(status) = guard
            .child
            .try_wait()
            .map_err(|e| io_err("poll pasta status", e))?
        {
            return Err(SupervisorError::Protocol(format!(
                "pasta/passt exited prematurely with {status}"
            )));
        }

        if passt_sock.exists() {
            return Ok(guard);
        }

        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(SupervisorError::Protocol(format!(
                "timed out waiting for passt socket `{}`",
                passt_sock.display()
            )));
        };
        if remaining.is_zero() {
            return Err(SupervisorError::Protocol(format!(
                "timed out waiting for passt socket `{}`",
                passt_sock.display()
            )));
        }
        thread::sleep(remaining.min(PASST_POLL_INTERVAL));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_nftables_rules_allows_dns_and_blocks_lan_and_tailscale() {
        let rules = render_nftables_rules(PASTA_DNS_FORWARD_IP, false);

        assert!(
            !rules.contains("oifname \"lo\" accept"),
            "must not allow loopback egress"
        );
        assert!(rules.contains("ip daddr 169.254.53.1 udp dport 53 accept;"));
        assert!(rules.contains("ip daddr 169.254.53.1 tcp dport 53 accept;"));

        for blocked in [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "fc00::/7",
            "fe80::/10",
            "ff00::/8",
        ] {
            assert!(
                rules.contains(blocked),
                "expected nftables reject rule to include `{blocked}`"
            );
        }
    }

    #[test]
    fn render_nftables_rules_allow_lan_permits_private_and_blocks_host_local() {
        let rules = render_nftables_rules(PASTA_DNS_FORWARD_IP, true);

        assert!(rules.contains("ip daddr 169.254.53.1 udp dport 53 accept;"));
        assert!(rules.contains("ip daddr 169.254.53.1 tcp dport 53 accept;"));

        for allowed in [
            "10.0.0.0/8",
            "100.64.0.0/10",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
        ] {
            assert!(
                !rules.contains(allowed),
                "expected allow-lan nftables rules to omit `{allowed}`"
            );
        }

        for still_blocked in [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            "::/128",
            "::1/128",
            "::ffff:0:0/96",
            "fe80::/10",
            "ff00::/8",
        ] {
            assert!(
                rules.contains(still_blocked),
                "expected allow-lan nftables rules to keep blocking `{still_blocked}`"
            );
        }
    }

    #[test]
    fn render_pasta_script_prepends_sbin_to_path_before_nft() {
        let rules = render_nftables_rules(PASTA_DNS_FORWARD_IP, false);
        let script = render_pasta_script(&rules, "10.0.2.15", "10.0.2.2", PASTA_DNS_FORWARD_IP);
        let path_line = r#"export PATH="${PATH:-/usr/bin:/bin}:/usr/sbin:/sbin""#;
        let path_pos = script.find(path_line).expect("PATH fallback line present");
        let nft_pos = script.find("nft -f -").expect("nft invocation present");
        assert!(path_pos < nft_pos, "PATH must be updated before calling nft");
        assert!(!script.contains("--no-ra"));
        assert!(!script.contains("--no-ndp"));
        assert!(script.contains("--no-dhcp --no-dhcpv6 --no-dhcp-search"));
    }
}
