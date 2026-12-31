use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::profile::{ClipboardPolicy, GpuBackend, RootfsMode};

pub const SANDBOX_UID: u32 = 1000;
pub const SANDBOX_GID: u32 = 1000;
pub const SANDBOX_USER: &str = "sandbox";
pub const SANDBOX_HOME: &str = "/home/sandbox";
pub const KRUN_EXIT_CODE_IOCTL: u32 = 0x7602;
pub const VSOCK_EXEC_PORT: u32 = 5000;
pub const VSOCK_PROXY_PORT: u32 = 5001;
pub const VSOCK_GUEST_CID: u64 = 3;
pub const VSOCK_PROXY_LIMIT: u32 = 64;
pub const VSOCK_SEND_QUEUE_BUDGET: u64 = 16 * 1024 * 1024;
pub const GUEST_PROXY_PORT: u16 = 3128;
pub const GUEST_NET_IP: [u8; 4] = [192, 0, 2, 2];
pub const GUEST_NET_MASK: [u8; 4] = [255, 255, 255, 0];
pub const GUEST_NET_GATEWAY: [u8; 4] = [192, 0, 2, 1];
pub const PASTA_DNS_FORWARD_IP: &str = "169.254.53.1";
pub const GUEST_XDG_RUNTIME_DIR: &str = "/run/user/1000";
pub const GUEST_WAYLAND_DISPLAY: &str = "wayland-0";
pub const VSOCK_AUDIO_PORT: u32 = 5002;
pub const VSOCK_PORTAL_PORT: u32 = 5003;
pub const GUEST_PULSE_SOCKET: &str = "/run/user/1000/pulse-native";
pub const GUEST_PULSE_CLIENT_CONF: &str = "/run/microbox-pulse-client.conf";
pub const GUEST_DBUS_SOCKET: &str = "/run/user/1000/bus";
pub const GUEST_PORTAL_SOCKET: &str = "/run/user/1000/microbox-portal.sock";
pub const GUEST_GRANTS_DIR: &str = "/run/microbox-grants";
pub const GUEST_SHIM_BIN_DIR: &str = "/run/microbox-bin";
pub const GUEST_THEME_JSON_PATH: &str = "/run/microbox-theme.json";
pub const GUEST_PORTAL_READY_PATH: &str = "/run/user/1000/microbox-portal.ready";
pub const GUEST_PW_CONTROL_SOCK: &str = "/run/user/1000/microbox-pw-control.sock";
pub const GUEST_USER_SHARE_DIR: &str = "/run/microbox-user-share";
pub const GUEST_HOST_USR_DIR: &str = "/run/host-usr";
pub const GUEST_FONTCONFIG_FILE: &str = "/run/microbox-fonts.conf";

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum GuestNetworkConfig {
    #[default]
    None,
    StaticIpv4 {
        ip: [u8; 4],
        netmask: [u8; 4],
        gateway: [u8; 4],
        dns: [u8; 4],
    },
    AllowlistProxy {
        listen_port: u16,
        vsock_port: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmmNetConfig {
    pub passt_socket: PathBuf,
    pub mac: [u8; 6],
    #[serde(default)]
    pub allow_lan: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestMount {
    pub tag: String,
    pub target: PathBuf,
    pub read_only: bool,
    pub nosuid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ThemeSnapshot {
    #[serde(default)]
    pub color_scheme: Option<u32>,
    #[serde(default)]
    pub accent_color_rgb: Option<[u16; 3]>,
    #[serde(default)]
    pub contrast: Option<u32>,
    #[serde(default)]
    pub prefer_dark: bool,
    #[serde(default)]
    pub gtk_theme: Option<String>,
    #[serde(default)]
    pub icon_theme: Option<String>,
    #[serde(default)]
    pub cursor_theme: Option<String>,
    #[serde(default)]
    pub cursor_size: Option<u32>,
    #[serde(default)]
    pub font_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlatpakExtensionMount {
    pub tag: String,
    pub guest_rel_dir: PathBuf,
    #[serde(default)]
    pub mount_under_app: bool,
    #[serde(default)]
    pub is_gl_dir: bool,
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
    #[serde(default)]
    pub network: GuestNetworkConfig,
    #[serde(default)]
    pub wayland: bool,
    #[serde(default)]
    pub gpu: bool,
    #[serde(default)]
    pub gpu_backend: GpuBackend,
    #[serde(default)]
    pub clipboard: ClipboardPolicy,
    #[serde(default)]
    pub audio: bool,
    #[serde(default)]
    pub open_uri: bool,
    #[serde(default)]
    pub notifications: bool,
    #[serde(default)]
    pub file_chooser: bool,
    #[serde(default)]
    pub theme: Option<ThemeSnapshot>,
    #[serde(default)]
    pub user_fonts: bool,
    #[serde(default)]
    pub user_themes: bool,
    #[serde(default)]
    pub xwayland: bool,
    #[serde(default)]
    pub camera: bool,
    #[serde(default)]
    pub screen_cast: bool,
    #[serde(default)]
    pub host_lang: Option<String>,
    #[serde(default)]
    pub host_current_desktop: Option<String>,
    #[serde(default)]
    pub flatpak_extensions: Vec<FlatpakExtensionMount>,
    #[serde(default)]
    pub flatpak_app_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmmFsShare {
    pub tag: String,
    pub host_path: PathBuf,
    pub read_only: bool,
    pub fixed_owner: Option<(u32, u32)>,
    #[serde(default)]
    pub zero_cache: bool,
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
    #[serde(default)]
    pub net: Option<VmmNetConfig>,
    #[serde(default)]
    pub vsock_proxy_socket: Option<PathBuf>,
    #[serde(default)]
    pub wayland_socket: Option<PathBuf>,
    #[serde(default)]
    pub wl_proxy_binary_path: Option<PathBuf>,
    #[serde(default)]
    pub gpu_drm: bool,
    #[serde(default)]
    pub gpu_backend: GpuBackend,
    #[serde(default)]
    pub vsock_audio_socket: Option<PathBuf>,
    #[serde(default)]
    pub vsock_portal_socket: Option<PathBuf>,
    #[serde(default)]
    pub grants_dir: Option<PathBuf>,
    #[serde(default)]
    pub portal_binary_path: Option<PathBuf>,
    #[serde(default)]
    pub xwm_binary_path: Option<PathBuf>,
    #[serde(default)]
    pub pw_socket: Option<PathBuf>,
    #[serde(default)]
    pub pw_proxy_binary_path: Option<PathBuf>,
    #[serde(default)]
    pub secrets_key_path: Option<PathBuf>,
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
            network: GuestNetworkConfig::None,
            wayland: false,
            gpu: false,
            gpu_backend: GpuBackend::Venus,
            clipboard: ClipboardPolicy::FocusedPaste,
            audio: false,
            open_uri: false,
            notifications: false,
            file_chooser: false,
            theme: None,
            user_fonts: false,
            user_themes: false,
            xwayland: false,
            camera: false,
            screen_cast: false,
            host_lang: Some("en_US.UTF-8".to_string()),
            host_current_desktop: Some("GNOME".to_string()),
            flatpak_extensions: vec![
                FlatpakExtensionMount {
                    tag: "fp_ext_0".to_string(),
                    guest_rel_dir: PathBuf::from("lib/x86_64-linux-gnu/ffmpeg"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
                FlatpakExtensionMount {
                    tag: "fp_ext_1".to_string(),
                    guest_rel_dir: PathBuf::from("lib/i386-linux-gnu/GL"),
                    mount_under_app: true,
                    is_gl_dir: true,
                },
            ],
            flatpak_app_id: Some("org.example.App".to_string()),
        };

        let guest_json = serde_json::to_string(&guest_config).expect("serialize GuestLaunchConfig");
        let guest_decoded: GuestLaunchConfig =
            serde_json::from_str(&guest_json).expect("deserialize GuestLaunchConfig");
        assert_eq!(guest_decoded, guest_config);

        let mut omitted_val =
            serde_json::to_value(&guest_config).expect("to_value GuestLaunchConfig");
        omitted_val
            .as_object_mut()
            .unwrap()
            .remove("host_lang");
        omitted_val
            .as_object_mut()
            .unwrap()
            .remove("host_current_desktop");
        omitted_val
            .as_object_mut()
            .unwrap()
            .remove("flatpak_extensions");
        omitted_val
            .as_object_mut()
            .unwrap()
            .remove("flatpak_app_id");
        let omitted_decoded: GuestLaunchConfig = serde_json::from_value(omitted_val)
            .expect("deserialize GuestLaunchConfig without host_lang/host_current_desktop");
        assert_eq!(omitted_decoded.host_lang, None);
        assert_eq!(omitted_decoded.host_current_desktop, None);
        assert!(omitted_decoded.flatpak_extensions.is_empty());
        assert_eq!(omitted_decoded.flatpak_app_id, None);

        let legacy_ext_json = r#"{"tag":"fp_ext_0","guest_rel_dir":"lib/x86_64-linux-gnu/ffmpeg"}"#;
        let legacy_ext: FlatpakExtensionMount =
            serde_json::from_str(legacy_ext_json).expect("deserialize FlatpakExtensionMount defaults");
        assert!(!legacy_ext.mount_under_app);
        assert!(!legacy_ext.is_gl_dir);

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
                    zero_cache: false,
                },
                VmmFsShare {
                    tag: "mnt-0".to_string(),
                    host_path: PathBuf::from("/tmp/project"),
                    read_only: false,
                    fixed_owner: Some((SANDBOX_UID, SANDBOX_GID)),
                    zero_cache: false,
                },
            ],
            vsock_exec_socket: None,
            console_log_path: None,
            net: None,
            vsock_proxy_socket: None,
            wayland_socket: None,
            wl_proxy_binary_path: None,
            gpu_drm: false,
            gpu_backend: GpuBackend::Venus,
            vsock_audio_socket: None,
            vsock_portal_socket: None,
            grants_dir: None,
            portal_binary_path: None,
            xwm_binary_path: None,
            pw_socket: None,
            pw_proxy_binary_path: None,
            secrets_key_path: None,
        };

        let vmm_json = serde_json::to_string(&vmm_spec).expect("serialize VmmLaunchSpec");
        let vmm_decoded: VmmLaunchSpec =
            serde_json::from_str(&vmm_json).expect("deserialize VmmLaunchSpec");
        assert_eq!(vmm_decoded, vmm_spec);

        let mut wayland_vmm_spec = vmm_spec.clone();
        wayland_vmm_spec.guest_config.wayland = true;
        wayland_vmm_spec.guest_config.user_fonts = true;
        wayland_vmm_spec.guest_config.user_themes = true;
        wayland_vmm_spec.guest_config.xwayland = true;
        wayland_vmm_spec.wayland_socket =
            Some(PathBuf::from("/run/user/1000/microbox/dev.wayland"));
        wayland_vmm_spec.wl_proxy_binary_path =
            Some(PathBuf::from("/usr/libexec/microbox-wl-proxy"));
        wayland_vmm_spec.portal_binary_path =
            Some(PathBuf::from("/usr/libexec/microbox-portal"));
        wayland_vmm_spec.xwm_binary_path =
            Some(PathBuf::from("/usr/libexec/microbox-xwm"));
        let wayland_vmm_json =
            serde_json::to_string(&wayland_vmm_spec).expect("serialize wayland VmmLaunchSpec");
        let wayland_vmm_decoded: VmmLaunchSpec =
            serde_json::from_str(&wayland_vmm_json).expect("deserialize wayland VmmLaunchSpec");
        assert_eq!(wayland_vmm_decoded, wayland_vmm_spec);

        let mut pw_vmm_spec = wayland_vmm_spec.clone();
        pw_vmm_spec.guest_config.camera = true;
        pw_vmm_spec.guest_config.screen_cast = true;
        pw_vmm_spec.pw_socket = Some(PathBuf::from("/run/user/1000/microbox/dev.pw.sock"));
        pw_vmm_spec.pw_proxy_binary_path =
            Some(PathBuf::from("/usr/libexec/microbox-pw-proxy"));
        let pw_vmm_json =
            serde_json::to_string(&pw_vmm_spec).expect("serialize pipewire VmmLaunchSpec");
        let pw_vmm_decoded: VmmLaunchSpec =
            serde_json::from_str(&pw_vmm_json).expect("deserialize pipewire VmmLaunchSpec");
        assert_eq!(pw_vmm_decoded, pw_vmm_spec);
        assert!(pw_vmm_decoded.guest_config.camera);
        assert!(pw_vmm_decoded.guest_config.screen_cast);
        assert_eq!(
            pw_vmm_decoded.pw_socket,
            Some(PathBuf::from("/run/user/1000/microbox/dev.pw.sock"))
        );
        assert_eq!(
            pw_vmm_decoded.pw_proxy_binary_path,
            Some(PathBuf::from("/usr/libexec/microbox-pw-proxy"))
        );

        let mut gpu_vmm_spec = wayland_vmm_spec.clone();
        gpu_vmm_spec.guest_config.gpu = true;
        gpu_vmm_spec.guest_config.gpu_backend = GpuBackend::Drm;
        gpu_vmm_spec.guest_config.clipboard = ClipboardPolicy::Bidirectional;
        gpu_vmm_spec.gpu_drm = true;
        gpu_vmm_spec.gpu_backend = GpuBackend::Drm;
        let gpu_vmm_json =
            serde_json::to_string(&gpu_vmm_spec).expect("serialize gpu VmmLaunchSpec");
        let gpu_vmm_decoded: VmmLaunchSpec =
            serde_json::from_str(&gpu_vmm_json).expect("deserialize gpu VmmLaunchSpec");
        assert_eq!(gpu_vmm_decoded, gpu_vmm_spec);
        assert!(gpu_vmm_decoded.guest_config.gpu);
        assert_eq!(gpu_vmm_decoded.guest_config.gpu_backend, GpuBackend::Drm);
        assert!(gpu_vmm_decoded.gpu_drm);
        assert_eq!(gpu_vmm_decoded.gpu_backend, GpuBackend::Drm);
        assert_eq!(
            gpu_vmm_decoded.guest_config.clipboard,
            ClipboardPolicy::Bidirectional
        );

        for backend in [GpuBackend::Venus, GpuBackend::Drm] {
            let backend_json = serde_json::to_string(&backend).expect("serialize GpuBackend");
            let backend_decoded: GpuBackend =
                serde_json::from_str(&backend_json).expect("deserialize GpuBackend");
            assert_eq!(backend_decoded, backend);
        }

        for policy in [
            ClipboardPolicy::FocusedPaste,
            ClipboardPolicy::Bidirectional,
            ClipboardPolicy::Disabled,
        ] {
            let policy_json = serde_json::to_string(&policy).expect("serialize ClipboardPolicy");
            let policy_decoded: ClipboardPolicy =
                serde_json::from_str(&policy_json).expect("deserialize ClipboardPolicy");
            assert_eq!(policy_decoded, policy);
        }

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
            network: GuestNetworkConfig::None,
            wayland: false,
            gpu: false,
            gpu_backend: GpuBackend::Venus,
            clipboard: ClipboardPolicy::FocusedPaste,
            audio: false,
            open_uri: false,
            notifications: false,
            file_chooser: false,
            theme: None,
            user_fonts: false,
            user_themes: false,
            xwayland: false,
            camera: false,
            screen_cast: false,
            host_lang: None,
            host_current_desktop: None,
            flatpak_extensions: Vec::new(),
            flatpak_app_id: None,
        };
        let custom_json = serde_json::to_string(&custom_guest).expect("serialize custom guest");
        let custom_decoded: GuestLaunchConfig =
            serde_json::from_str(&custom_json).expect("deserialize custom guest");
        assert_eq!(custom_decoded, custom_guest);
    }

    #[test]
    fn guest_and_vmm_network_specs_roundtrip() {
        for network in [
            GuestNetworkConfig::None,
            GuestNetworkConfig::StaticIpv4 {
                ip: GUEST_NET_IP,
                netmask: GUEST_NET_MASK,
                gateway: GUEST_NET_GATEWAY,
                dns: GUEST_NET_GATEWAY,
            },
            GuestNetworkConfig::AllowlistProxy {
                listen_port: GUEST_PROXY_PORT,
                vsock_port: VSOCK_PROXY_PORT,
            },
        ] {
            let guest = GuestLaunchConfig {
                rootfs_mode: RootfsMode::HostFiltered,
                hostname: "net-test".to_string(),
                machine_id: "0123456789abcdef0123456789abcdef".to_string(),
                command: vec!["/usr/bin/sh".to_string()],
                workdir: PathBuf::from(SANDBOX_HOME),
                env: BTreeMap::new(),
                uid: SANDBOX_UID,
                gid: SANDBOX_GID,
                mounts: vec![],
                timezone_link: None,
                has_ld_so_cache: false,
                session_mode: true,
                network: network.clone(),
                wayland: false,
                gpu: false,
                gpu_backend: GpuBackend::Venus,
                clipboard: ClipboardPolicy::FocusedPaste,
                audio: false,
                open_uri: false,
                notifications: false,
                file_chooser: false,
                theme: None,
                user_fonts: false,
                user_themes: false,
                xwayland: false,
                camera: false,
                screen_cast: false,
                host_lang: None,
                host_current_desktop: None,
                flatpak_extensions: Vec::new(),
                flatpak_app_id: None,
            };

            let json = serde_json::to_string(&guest).expect("serialize GuestLaunchConfig");
            let decoded: GuestLaunchConfig =
                serde_json::from_str(&json).expect("deserialize GuestLaunchConfig");
            assert_eq!(decoded, guest);
        }

        let vmm_internet = VmmLaunchSpec {
            vcpus: 2,
            memory_mib: 2048,
            init_binary_path: PathBuf::from("/usr/libexec/microbox-init"),
            ld_so_cache_path: None,
            guest_config: GuestLaunchConfig {
                rootfs_mode: RootfsMode::HostFiltered,
                hostname: "net-internet".to_string(),
                machine_id: "0123456789abcdef0123456789abcdef".to_string(),
                command: vec!["/usr/bin/sh".to_string()],
                workdir: PathBuf::from(SANDBOX_HOME),
                env: BTreeMap::new(),
                uid: SANDBOX_UID,
                gid: SANDBOX_GID,
                mounts: vec![],
                timezone_link: None,
                has_ld_so_cache: false,
                session_mode: true,
                network: GuestNetworkConfig::StaticIpv4 {
                    ip: GUEST_NET_IP,
                    netmask: GUEST_NET_MASK,
                    gateway: GUEST_NET_GATEWAY,
                    dns: GUEST_NET_GATEWAY,
                },
                wayland: false,
                gpu: false,
                gpu_backend: GpuBackend::Venus,
                clipboard: ClipboardPolicy::FocusedPaste,
                audio: false,
                open_uri: false,
                notifications: false,
                file_chooser: false,
                theme: None,
                user_fonts: false,
                user_themes: false,
                xwayland: false,
                camera: false,
                screen_cast: false,
                host_lang: None,
                host_current_desktop: None,
                flatpak_extensions: Vec::new(),
                flatpak_app_id: None,
            },
            fs_shares: vec![],
            vsock_exec_socket: Some(PathBuf::from("/run/user/1000/microbox/dev.vsock")),
            console_log_path: None,
            net: Some(VmmNetConfig {
                passt_socket: PathBuf::from("/run/user/1000/microbox/dev.passt"),
                mac: [0x02, 0x12, 0x34, 0x56, 0x78, 0x9a],
                allow_lan: false,
            }),
            vsock_proxy_socket: None,
            wayland_socket: None,
            wl_proxy_binary_path: None,
            gpu_drm: false,
            gpu_backend: GpuBackend::Venus,
            vsock_audio_socket: None,
            vsock_portal_socket: None,
            grants_dir: None,
            portal_binary_path: None,
            xwm_binary_path: None,
            pw_socket: None,
            pw_proxy_binary_path: None,
            secrets_key_path: None,
        };
        let vmm_internet_json =
            serde_json::to_string(&vmm_internet).expect("serialize internet VmmLaunchSpec");
        let vmm_internet_decoded: VmmLaunchSpec =
            serde_json::from_str(&vmm_internet_json).expect("deserialize internet VmmLaunchSpec");
        assert_eq!(vmm_internet_decoded, vmm_internet);

        let vmm_allowlist = VmmLaunchSpec {
            vcpus: 2,
            memory_mib: 2048,
            init_binary_path: PathBuf::from("/usr/libexec/microbox-init"),
            ld_so_cache_path: None,
            guest_config: GuestLaunchConfig {
                rootfs_mode: RootfsMode::HostFiltered,
                hostname: "net-allowlist".to_string(),
                machine_id: "0123456789abcdef0123456789abcdef".to_string(),
                command: vec!["/usr/bin/sh".to_string()],
                workdir: PathBuf::from(SANDBOX_HOME),
                env: BTreeMap::new(),
                uid: SANDBOX_UID,
                gid: SANDBOX_GID,
                mounts: vec![],
                timezone_link: None,
                has_ld_so_cache: false,
                session_mode: true,
                network: GuestNetworkConfig::AllowlistProxy {
                    listen_port: GUEST_PROXY_PORT,
                    vsock_port: VSOCK_PROXY_PORT,
                },
                wayland: false,
                gpu: false,
                gpu_backend: GpuBackend::Venus,
                clipboard: ClipboardPolicy::FocusedPaste,
                audio: false,
                open_uri: false,
                notifications: false,
                file_chooser: false,
                theme: None,
                user_fonts: false,
                user_themes: false,
                xwayland: false,
                camera: false,
                screen_cast: false,
                host_lang: None,
                host_current_desktop: None,
                flatpak_extensions: Vec::new(),
                flatpak_app_id: None,
            },
            fs_shares: vec![],
            vsock_exec_socket: Some(PathBuf::from("/run/user/1000/microbox/dev.vsock")),
            console_log_path: None,
            net: None,
            vsock_proxy_socket: Some(PathBuf::from("/run/user/1000/microbox/dev.proxy")),
            wayland_socket: None,
            wl_proxy_binary_path: None,
            gpu_drm: false,
            gpu_backend: GpuBackend::Venus,
            vsock_audio_socket: None,
            vsock_portal_socket: None,
            grants_dir: None,
            portal_binary_path: None,
            xwm_binary_path: None,
            pw_socket: None,
            pw_proxy_binary_path: None,
            secrets_key_path: None,
        };
        let vmm_allowlist_json =
            serde_json::to_string(&vmm_allowlist).expect("serialize allowlist VmmLaunchSpec");
        let vmm_allowlist_decoded: VmmLaunchSpec =
            serde_json::from_str(&vmm_allowlist_json).expect("deserialize allowlist VmmLaunchSpec");
        assert_eq!(vmm_allowlist_decoded, vmm_allowlist);
    }

    #[test]
    fn theme_snapshot_roundtrip_and_defaults() {
        let populated = ThemeSnapshot {
            color_scheme: Some(1),
            accent_color_rgb: Some([27500, 42148, 65535]),
            contrast: Some(0),
            prefer_dark: true,
            gtk_theme: Some("Adwaita:dark".to_string()),
            icon_theme: Some("Papirus-Dark".to_string()),
            cursor_theme: Some("Bibata-Modern-Classic".to_string()),
            cursor_size: Some(24),
            font_name: Some("Cantarell 11".to_string()),
        };

        let json = serde_json::to_string(&populated).expect("serialize ThemeSnapshot");
        let decoded: ThemeSnapshot =
            serde_json::from_str(&json).expect("deserialize ThemeSnapshot");
        assert_eq!(decoded, populated);

        let defaulted: ThemeSnapshot =
            serde_json::from_str("{}").expect("deserialize empty ThemeSnapshot");
        assert_eq!(defaulted, ThemeSnapshot::default());
        assert!(!defaulted.prefer_dark);
        assert_eq!(defaulted.color_scheme, None);

        let mut guest = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "theme-test".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/bin/true".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: vec![],
            timezone_link: None,
            has_ld_so_cache: false,
            session_mode: false,
            network: GuestNetworkConfig::None,
            wayland: true,
            gpu: false,
            gpu_backend: GpuBackend::Venus,
            clipboard: ClipboardPolicy::FocusedPaste,
            audio: false,
            open_uri: false,
            notifications: false,
            file_chooser: false,
            theme: Some(populated),
            user_fonts: false,
            user_themes: false,
            xwayland: false,
            camera: false,
            screen_cast: false,
            host_lang: None,
            host_current_desktop: None,
            flatpak_extensions: Vec::new(),
            flatpak_app_id: None,
        };
        let guest_json = serde_json::to_string(&guest).expect("serialize GuestLaunchConfig");
        let guest_decoded: GuestLaunchConfig =
            serde_json::from_str(&guest_json).expect("deserialize GuestLaunchConfig");
        assert_eq!(guest_decoded, guest);

        guest.theme = None;
        let mut value = serde_json::to_value(&guest).expect("to_value GuestLaunchConfig");
        value.as_object_mut().unwrap().remove("theme");
        let omitted_decoded: GuestLaunchConfig =
            serde_json::from_value(value).expect("deserialize GuestLaunchConfig without theme");
        assert_eq!(omitted_decoded, guest);
    }
}
