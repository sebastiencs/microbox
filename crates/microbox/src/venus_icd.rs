use std::path::{Path, PathBuf};
use std::process::Command;

use microbox_core::{GpuBackend, GuestMount, Profile, RootfsMode, VmmFsShare, VmmLaunchSpec};

use crate::amdgpu_virtio::{BundleHealth, parse_ldd_missing_libs};

pub const VENUS_ICD_DIR_ENV: &str = "MICROBOX_VENUS_ICD_DIR";
pub const GUEST_VENUS_ICD_DIR: &str = "/opt/venus-icd";
pub const VENUS_ICD_MOUNT_TAG: &str = "venus-icd";

#[cfg(target_arch = "aarch64")]
pub const HOST_VENUS_ICD_PATH: &str = "/usr/share/vulkan/icd.d/virtio_icd.aarch64.json";
#[cfg(not(target_arch = "aarch64"))]
pub const HOST_VENUS_ICD_PATH: &str = "/usr/share/vulkan/icd.d/virtio_icd.x86_64.json";

pub const REQUIRED_VENUS_BUNDLE_FILES: &[&str] =
    &["libvulkan_virtio.so", "virtio_icd.guest.json"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VenusIcdBundle {
    pub root: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootVenusResolution {
    pub bundle: Option<VenusIcdBundle>,
    pub warning: Option<String>,
}

/// Returns the default per-user `venus-icd` bundle directory (`$XDG_DATA_HOME/microbox/venus-icd` or `$HOME/.local/share/microbox/venus-icd`).
pub fn default_user_bundle_dir() -> Option<PathBuf> {
    if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg_data).join("microbox/venus-icd"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".local/share/microbox/venus-icd"))
}

/// Returns candidate `venus-icd` bundle directories in priority order.
pub fn candidate_bundle_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Some(env_dir) = std::env::var_os(VENUS_ICD_DIR_ENV).filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(env_dir));
    }

    if let Some(user_dir) = default_user_bundle_dir() {
        dirs.push(user_dir);
    }

    dirs.push(PathBuf::from("/usr/lib64/microbox/venus-icd"));
    dirs.push(PathBuf::from("/usr/local/lib/microbox/venus-icd"));
    dirs
}

/// Returns the first existing bundle directory from `candidates`, even if incomplete or stale.
pub fn discover_bundle_in(candidates: &[PathBuf]) -> Option<VenusIcdBundle> {
    candidates
        .iter()
        .find(|dir| dir.is_dir())
        .map(|dir| VenusIcdBundle { root: dir.clone() })
}

/// Discovers the highest-priority `venus-icd` bundle directory on the host.
pub fn discover_bundle() -> Option<VenusIcdBundle> {
    discover_bundle_in(&candidate_bundle_dirs())
}

/// Returns `true` if a Venus Vulkan ICD JSON file exists at `path`.
pub fn host_has_venus_icd_at(path: &Path) -> bool {
    path.is_file()
}

/// Returns `true` if the host has the Venus Vulkan ICD JSON at `HOST_VENUS_ICD_PATH`.
pub fn host_has_venus_icd() -> bool {
    host_has_venus_icd_at(Path::new(HOST_VENUS_ICD_PATH))
}

/// Verifies required `venus-icd` bundle files exist and checks `libvulkan_virtio.so` dependencies via `ldd`.
pub fn check_bundle_health(bundle: &VenusIcdBundle) -> BundleHealth {
    let missing_files: Vec<PathBuf> = REQUIRED_VENUS_BUNDLE_FILES
        .iter()
        .filter(|rel| !bundle.root.join(rel).exists())
        .map(PathBuf::from)
        .collect();
    if !missing_files.is_empty() {
        return BundleHealth::Incomplete { missing_files };
    }

    let so_path = bundle.root.join("libvulkan_virtio.so");
    if let Ok(output) = Command::new("ldd").arg(&so_path).output() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let missing_libs = parse_ldd_missing_libs(&stdout);
        if !missing_libs.is_empty() {
            return BundleHealth::Stale { missing_libs };
        }
    }

    BundleHealth::Healthy
}

fn applies_to_profile(profile: &Profile) -> bool {
    profile.gpu
        && profile.gpu_backend == GpuBackend::Venus
        && matches!(profile.rootfs, RootfsMode::HostFiltered)
        && profile.flatpak.is_none()
}

/// Resolves optional fallback `venus-icd` bundle and warning for VM boot using injected host/bundle state.
pub fn resolve_for_boot_with(
    profile: &Profile,
    host_icd_present: bool,
    discovered: Option<(VenusIcdBundle, BundleHealth)>,
) -> BootVenusResolution {
    if !applies_to_profile(profile) || host_icd_present {
        return BootVenusResolution {
            bundle: None,
            warning: None,
        };
    }

    match discovered {
        Some((bundle, BundleHealth::Healthy)) => BootVenusResolution {
            bundle: Some(bundle),
            warning: None,
        },
        Some((bundle, BundleHealth::Stale { missing_libs })) => BootVenusResolution {
            bundle: None,
            warning: Some(format!(
                "warning: venus-icd bundle at `{}` has missing shared libraries ({}); GPU may fall back to software — run `microbox setup gpu`",
                bundle.root.display(),
                missing_libs.join(", ")
            )),
        },
        Some((bundle, BundleHealth::Incomplete { missing_files })) => {
            let first = missing_files
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            BootVenusResolution {
                bundle: None,
                warning: Some(format!(
                    "warning: venus-icd bundle at `{}` is incomplete (missing {first}); GPU may fall back to software — run `microbox setup gpu`",
                    bundle.root.display(),
                )),
            }
        }
        None => BootVenusResolution {
            bundle: None,
            warning: Some(format!(
                "warning: Venus Vulkan ICD `{HOST_VENUS_ICD_PATH}` not found on host; GPU may fall back to software — run `microbox setup gpu` or install mesa-vulkan-drivers"
            )),
        },
    }
}

/// Resolves optional fallback `venus-icd` bundle and warning from the live host environment.
pub fn resolve_for_boot(profile: &Profile) -> BootVenusResolution {
    if !applies_to_profile(profile) || host_has_venus_icd() {
        return BootVenusResolution {
            bundle: None,
            warning: None,
        };
    }

    let discovered = discover_bundle().map(|b| {
        let health = check_bundle_health(&b);
        (b, health)
    });
    resolve_for_boot_with(profile, false, discovered)
}

/// Mounts the fallback `venus-icd` bundle at `/opt/venus-icd` and sets `VK_DRIVER_FILES` unless already overridden.
pub fn apply_guest_bundle(spec: &mut VmmLaunchSpec, bundle: &VenusIcdBundle) {
    if !(spec.gpu_drm
        && spec.gpu_backend == GpuBackend::Venus
        && matches!(spec.guest_config.rootfs_mode, RootfsMode::HostFiltered)
        && spec.guest_config.flatpak_app_id.is_none())
    {
        return;
    }

    let target = Path::new(GUEST_VENUS_ICD_DIR);
    if spec
        .guest_config
        .mounts
        .iter()
        .any(|m| m.target == target)
    {
        return;
    }

    spec.fs_shares.push(VmmFsShare {
        tag: VENUS_ICD_MOUNT_TAG.to_string(),
        host_path: bundle.root.clone(),
        read_only: true,
        fixed_owner: Some((0, 0)),
        zero_cache: false,
    });
    spec.guest_config.mounts.push(GuestMount {
        tag: VENUS_ICD_MOUNT_TAG.to_string(),
        target: PathBuf::from(GUEST_VENUS_ICD_DIR),
        read_only: true,
        nosuid: true,
    });
    spec.guest_config
        .env
        .entry("VK_DRIVER_FILES".to_string())
        .or_insert_with(|| format!("{GUEST_VENUS_ICD_DIR}/virtio_icd.guest.json"));
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "microbox-venus-icd-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_bundle() -> VenusIcdBundle {
        VenusIcdBundle {
            root: PathBuf::from("/home/user/.local/share/microbox/venus-icd"),
        }
    }

    fn test_venus_profile() -> Profile {
        let mut profile = Profile::with_defaults("firefox");
        profile.gpu = true;
        profile.gpu_backend = GpuBackend::Venus;
        profile
    }

    fn test_vmm_spec(gpu_drm: bool, gpu_backend: GpuBackend) -> VmmLaunchSpec {
        use microbox_core::{
            ClipboardPolicy, GuestLaunchConfig, GuestNetworkConfig, SANDBOX_GID, SANDBOX_HOME,
            SANDBOX_UID,
        };
        VmmLaunchSpec {
            vcpus: 2,
            memory_mib: 2048,
            init_binary_path: PathBuf::from("/usr/libexec/microbox-init"),
            ld_so_cache_path: None,
            guest_config: GuestLaunchConfig {
                rootfs_mode: RootfsMode::HostFiltered,
                hostname: "firefox".to_string(),
                machine_id: "0123456789abcdef0123456789abcdef".to_string(),
                command: vec!["/usr/bin/firefox".to_string()],
                workdir: PathBuf::from(SANDBOX_HOME),
                env: BTreeMap::new(),
                uid: SANDBOX_UID,
                gid: SANDBOX_GID,
                mounts: vec![],
                timezone_link: None,
                has_ld_so_cache: false,
                session_mode: true,
                network: GuestNetworkConfig::None,
                wayland: true,
                gpu: gpu_drm,
                gpu_backend,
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
            vsock_exec_socket: None,
            console_log_path: None,
            net: None,
            vsock_proxy_socket: None,
            wayland_socket: None,
            wl_proxy_binary_path: None,
            gpu_drm,
            gpu_backend,
            vsock_audio_socket: None,
            vsock_portal_socket: None,
            grants_dir: None,
            portal_binary_path: None,
            xwm_binary_path: None,
            pw_socket: None,
            pw_proxy_binary_path: None,
            secrets_key_path: None,
        }
    }

    #[test]
    fn discover_bundle_in_picks_first_existing_dir_and_skips_missing() {
        let root = unique_temp_dir("discover");
        let missing = root.join("missing");
        let first = root.join("first");
        let second = root.join("second");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();

        let found = discover_bundle_in(&[missing, first.clone(), second])
            .expect("should pick first existing directory");
        assert_eq!(found.root, first);

        assert_eq!(discover_bundle_in(&[root.join("none")]), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn check_bundle_health_reports_incomplete_when_files_missing() {
        let root = unique_temp_dir("incomplete");
        let bundle = VenusIcdBundle { root: root.clone() };

        fs::write(root.join(REQUIRED_VENUS_BUNDLE_FILES[0]), b"").unwrap();

        let health = check_bundle_health(&bundle);
        let BundleHealth::Incomplete { missing_files } = health else {
            panic!("expected Incomplete, got {health:?}");
        };
        assert_eq!(missing_files, vec![PathBuf::from(REQUIRED_VENUS_BUNDLE_FILES[1])]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_for_boot_skips_when_host_icd_present_or_drm_or_flatpak_or_no_gpu() {
        let bundle = test_bundle();

        let venus_profile = test_venus_profile();
        let res_host = resolve_for_boot_with(&venus_profile, true, None);
        assert_eq!(
            res_host,
            BootVenusResolution {
                bundle: None,
                warning: None,
            }
        );

        let mut drm_profile = test_venus_profile();
        drm_profile.gpu_backend = GpuBackend::Drm;
        let res_drm = resolve_for_boot_with(
            &drm_profile,
            false,
            Some((bundle.clone(), BundleHealth::Healthy)),
        );
        assert_eq!(
            res_drm,
            BootVenusResolution {
                bundle: None,
                warning: None,
            }
        );

        let mut flatpak_profile = test_venus_profile();
        flatpak_profile.flatpak = Some("org.mozilla.firefox".to_string());
        let res_fp = resolve_for_boot_with(
            &flatpak_profile,
            false,
            Some((bundle.clone(), BundleHealth::Healthy)),
        );
        assert_eq!(
            res_fp,
            BootVenusResolution {
                bundle: None,
                warning: None,
            }
        );

        let mut custom_profile = test_venus_profile();
        custom_profile.rootfs = RootfsMode::Custom(PathBuf::from("/var/lib/rootfs"));
        let res_custom = resolve_for_boot_with(
            &custom_profile,
            false,
            Some((bundle.clone(), BundleHealth::Healthy)),
        );
        assert_eq!(
            res_custom,
            BootVenusResolution {
                bundle: None,
                warning: None,
            }
        );

        let mut no_gpu_profile = test_venus_profile();
        no_gpu_profile.gpu = false;
        let res_no_gpu = resolve_for_boot_with(
            &no_gpu_profile,
            false,
            Some((bundle, BundleHealth::Healthy)),
        );
        assert_eq!(
            res_no_gpu,
            BootVenusResolution {
                bundle: None,
                warning: None,
            }
        );
    }

    #[test]
    fn resolve_for_boot_selects_healthy_fallback_bundle_when_host_icd_missing() {
        let profile = test_venus_profile();
        let bundle = test_bundle();

        let res = resolve_for_boot_with(
            &profile,
            false,
            Some((bundle.clone(), BundleHealth::Healthy)),
        );
        assert_eq!(
            res,
            BootVenusResolution {
                bundle: Some(bundle),
                warning: None,
            }
        );
    }

    #[test]
    fn resolve_for_boot_warns_when_host_icd_and_bundle_missing_or_stale() {
        let profile = test_venus_profile();
        let bundle = test_bundle();

        let res_missing = resolve_for_boot_with(&profile, false, None);
        assert_eq!(res_missing.bundle, None);
        let warn_missing = res_missing.warning.expect("expected missing ICD warning");
        assert!(warn_missing.contains(HOST_VENUS_ICD_PATH));
        assert!(warn_missing.contains("microbox setup gpu"));

        let res_stale = resolve_for_boot_with(
            &profile,
            false,
            Some((
                bundle.clone(),
                BundleHealth::Stale {
                    missing_libs: vec!["libvulkan.so.1".to_string()],
                },
            )),
        );
        assert_eq!(res_stale.bundle, None);
        let warn_stale = res_stale.warning.expect("expected stale bundle warning");
        assert!(warn_stale.contains("libvulkan.so.1"));
        assert!(warn_stale.contains("microbox setup gpu"));

        let res_inc = resolve_for_boot_with(
            &profile,
            false,
            Some((
                bundle,
                BundleHealth::Incomplete {
                    missing_files: vec![PathBuf::from("virtio_icd.guest.json")],
                },
            )),
        );
        assert_eq!(res_inc.bundle, None);
        let warn_inc = res_inc.warning.expect("expected incomplete bundle warning");
        assert!(warn_inc.contains("virtio_icd.guest.json"));
        assert!(warn_inc.contains("microbox setup gpu"));
    }

    #[test]
    fn apply_guest_bundle_mounts_icd_preserves_user_vk_override_and_skips_existing_mount() {
        let bundle = test_bundle();

        let mut spec = test_vmm_spec(true, GpuBackend::Venus);
        apply_guest_bundle(&mut spec, &bundle);
        assert_eq!(
            spec.fs_shares,
            vec![VmmFsShare {
                tag: VENUS_ICD_MOUNT_TAG.to_string(),
                host_path: bundle.root.clone(),
                read_only: true,
                fixed_owner: Some((0, 0)),
                zero_cache: false,
            }]
        );
        assert_eq!(
            spec.guest_config.mounts,
            vec![GuestMount {
                tag: VENUS_ICD_MOUNT_TAG.to_string(),
                target: PathBuf::from(GUEST_VENUS_ICD_DIR),
                read_only: true,
                nosuid: true,
            }]
        );
        assert_eq!(
            spec.guest_config.env.get("VK_DRIVER_FILES").map(String::as_str),
            Some("/opt/venus-icd/virtio_icd.guest.json")
        );

        let mut override_spec = test_vmm_spec(true, GpuBackend::Venus);
        override_spec.guest_config.env.insert(
            "VK_DRIVER_FILES".to_string(),
            "/custom/icd.json".to_string(),
        );
        apply_guest_bundle(&mut override_spec, &bundle);
        assert_eq!(
            override_spec
                .guest_config
                .env
                .get("VK_DRIVER_FILES")
                .map(String::as_str),
            Some("/custom/icd.json")
        );

        let mut existing_mount_spec = test_vmm_spec(true, GpuBackend::Venus);
        existing_mount_spec.guest_config.mounts.push(GuestMount {
            tag: "custom-venus".to_string(),
            target: PathBuf::from(GUEST_VENUS_ICD_DIR),
            read_only: true,
            nosuid: true,
        });
        apply_guest_bundle(&mut existing_mount_spec, &bundle);
        assert!(existing_mount_spec.fs_shares.is_empty());
        assert_eq!(existing_mount_spec.guest_config.mounts.len(), 1);
        assert!(!existing_mount_spec.guest_config.env.contains_key("VK_DRIVER_FILES"));

        let mut drm_spec = test_vmm_spec(true, GpuBackend::Drm);
        apply_guest_bundle(&mut drm_spec, &bundle);
        assert!(drm_spec.fs_shares.is_empty());

        let mut flatpak_spec = test_vmm_spec(true, GpuBackend::Venus);
        flatpak_spec.guest_config.flatpak_app_id = Some("org.mozilla.firefox".to_string());
        apply_guest_bundle(&mut flatpak_spec, &bundle);
        assert!(flatpak_spec.fs_shares.is_empty());
    }
}
