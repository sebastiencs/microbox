use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::profile::RootfsMode;

pub const SANDBOX_UID: u32 = 1000;
pub const SANDBOX_GID: u32 = 1000;
pub const SANDBOX_USER: &str = "sandbox";
pub const SANDBOX_HOME: &str = "/home/sandbox";
pub const KRUN_EXIT_CODE_IOCTL: u32 = 0x7602;
pub const VSOCK_EXEC_PORT: u32 = 5000;
pub const VSOCK_GUEST_CID: u64 = 3;
pub const VSOCK_PROXY_LIMIT: u32 = 64;
pub const VSOCK_SEND_QUEUE_BUDGET: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMount {
    pub tag: String,
    pub target: PathBuf,
    pub read_only: bool,
    pub nosuid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestLaunchConfig {
    pub rootfs_mode: RootfsMode,
    pub hostname: String,
    pub machine_id: String, // 32 lowercase hex chars
    pub command: Vec<String>,
    pub workdir: PathBuf, // defaults to PathBuf::from(SANDBOX_HOME)
    pub env: BTreeMap<String, String>,
    pub uid: u32,
    pub gid: u32,
    pub mounts: Vec<GuestMount>,
    pub timezone_link: Option<String>, // normalized absolute path, e.g. "/usr/share/zoneinfo/Europe/Paris"
    pub has_ld_so_cache: bool,
    #[serde(default)]
    pub session_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmmFsShare {
    pub tag: String,
    pub host_path: PathBuf,
    pub read_only: bool,
    pub fixed_owner: Option<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmmLaunchSpec {
    pub vcpus: u8,
    pub memory_mib: u32,
    pub init_binary_path: PathBuf,
    pub ld_so_cache_path: Option<PathBuf>,
    pub guest_config: GuestLaunchConfig,
    pub fs_shares: Vec<VmmFsShare>,
    #[serde(default)]
    pub vsock_exec_socket: Option<PathBuf>,
    #[serde(default)]
    pub console_log_path: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_and_vmm_specs_json_roundtrip() {
        let mut env = BTreeMap::new();
        env.insert("FOO".to_string(), "bar".to_string());
        env.insert("TERM".to_string(), "xterm-256color".to_string());

        let guest_config = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "sandbox-test".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env,
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: vec![
                GuestMount {
                    tag: "usr".to_string(),
                    target: PathBuf::from("/usr"),
                    read_only: true,
                    nosuid: true,
                },
                GuestMount {
                    tag: "mnt-0".to_string(),
                    target: PathBuf::from("/workspace"),
                    read_only: false,
                    nosuid: true,
                },
            ],
            timezone_link: Some("/usr/share/zoneinfo/Europe/Paris".to_string()),
            has_ld_so_cache: true,
            session_mode: false,
        };

        let guest_json = serde_json::to_string(&guest_config).expect("serialize GuestLaunchConfig");
        let guest_decoded: GuestLaunchConfig =
            serde_json::from_str(&guest_json).expect("deserialize GuestLaunchConfig");
        assert_eq!(guest_decoded, guest_config);

        let vmm_spec = VmmLaunchSpec {
            vcpus: 4,
            memory_mib: 4096,
            init_binary_path: PathBuf::from("/usr/libexec/microbox-init"),
            ld_so_cache_path: Some(PathBuf::from("/etc/ld.so.cache")),
            guest_config,
            fs_shares: vec![
                VmmFsShare {
                    tag: "usr".to_string(),
                    host_path: PathBuf::from("/usr"),
                    read_only: true,
                    fixed_owner: Some((0, 0)),
                },
                VmmFsShare {
                    tag: "mnt-0".to_string(),
                    host_path: PathBuf::from("/tmp/project"),
                    read_only: false,
                    fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
                },
            ],
            vsock_exec_socket: None,
            console_log_path: None,
        };

        let vmm_json = serde_json::to_string(&vmm_spec).expect("serialize VmmLaunchSpec");
        let vmm_decoded: VmmLaunchSpec =
            serde_json::from_str(&vmm_json).expect("deserialize VmmLaunchSpec");
        assert_eq!(vmm_decoded, vmm_spec);

        let custom_guest = GuestLaunchConfig {
            rootfs_mode: RootfsMode::Custom(PathBuf::from("/var/lib/oci/alpine")),
            hostname: "custom".to_string(),
            machine_id: "fedcba9876543210fedcba9876543210".to_string(),
            command: vec!["/bin/sh".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: vec![],
            timezone_link: None,
            has_ld_so_cache: false,
            session_mode: true,
        };
        let custom_json = serde_json::to_string(&custom_guest).expect("serialize custom guest");
        let custom_decoded: GuestLaunchConfig =
            serde_json::from_str(&custom_json).expect("deserialize custom guest");
        assert_eq!(custom_decoded, custom_guest);
    }
}
