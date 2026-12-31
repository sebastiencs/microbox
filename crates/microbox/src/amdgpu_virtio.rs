use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use microbox_core::{GpuBackend, GuestMount, Profile, RootfsMode, VmmFsShare, VmmLaunchSpec};

pub const AMDGPU_VIRTIO_DIR_ENV: &str = "MICROBOX_AMDGPU_VIRTIO_DIR";
pub const GUEST_MESA_VIRTIO_DIR: &str = "/opt/mesa-virtio";
pub const AMDGPU_VIRTIO_MESA_TAG: &str = "amdgpu-virtio-mesa";

pub const REQUIRED_BUNDLE_FILES: &[&str] = &[
    "virglrenderer/libvirglrenderer.so.1",
    "mesa/lib64/libEGL_mesa.so.0",
    "mesa/lib64/libvulkan_radeon.so",
    "mesa/lib64/dri/virtio_gpu_drv_video.so",
    "mesa/lib64/gbm/dri_gbm.so",
    "mesa/share/glvnd/egl_vendor.d/50_mesa.json",
    "mesa/share/vulkan/icd.d/radeon_icd.guest.json",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmdgpuVirtioBundle {
    pub root: PathBuf,
    pub virglrenderer_lib_dir: PathBuf,
    pub mesa_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleHealth {
    Healthy,
    Incomplete { missing_files: Vec<PathBuf> },
    Stale { missing_libs: Vec<String> },
}

/// Returns candidate `amdgpu-virtio` bundle directories in priority order.
pub fn candidate_bundle_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Some(env_dir) = std::env::var_os(AMDGPU_VIRTIO_DIR_ENV).filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(env_dir));
    }

    if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(xdg_data).join("microbox/amdgpu-virtio"));
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(home).join(".local/share/microbox/amdgpu-virtio"));
    }

    dirs.push(PathBuf::from("/usr/lib64/microbox/amdgpu-virtio"));
    dirs.push(PathBuf::from("/usr/local/lib/microbox/amdgpu-virtio"));
    dirs
}

/// Returns the first existing bundle directory from `candidates`, even if incomplete or stale.
pub fn discover_bundle_in(candidates: &[PathBuf]) -> Option<AmdgpuVirtioBundle> {
    candidates.iter().find(|dir| dir.is_dir()).map(|dir| {
        AmdgpuVirtioBundle {
            root: dir.clone(),
            virglrenderer_lib_dir: dir.join("virglrenderer"),
            mesa_dir: dir.join("mesa"),
        }
    })
}

/// Discovers the highest-priority `amdgpu-virtio` bundle directory on the host.
pub fn discover_bundle() -> Option<AmdgpuVirtioBundle> {
    discover_bundle_in(&candidate_bundle_dirs())
}

/// Extracts and deduplicates missing shared-library sonames from `ldd` stdout.
pub fn parse_ldd_missing_libs(ldd_stdout: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut missing = Vec::new();

    for line in ldd_stdout.lines() {
        if !line.contains("=> not found") {
            continue;
        }
        let Some(soname) = line.split_whitespace().next().filter(|t| *t != "=>") else {
            continue;
        };
        if seen.insert(soname.to_string()) {
            missing.push(soname.to_string());
        }
    }

    missing
}

/// Verifies required bundle files exist and checks their dynamic library dependencies via `ldd`.
pub fn check_bundle_health(bundle: &AmdgpuVirtioBundle) -> BundleHealth {
    let missing_files: Vec<PathBuf> = REQUIRED_BUNDLE_FILES
        .iter()
        .filter(|rel| !bundle.root.join(rel).exists())
        .map(PathBuf::from)
        .collect();
    if !missing_files.is_empty() {
        return BundleHealth::Incomplete { missing_files };
    }

    let mesa_lib64 = bundle.mesa_dir.join("lib64");
    let targets = [
        (
            bundle.root.join("virglrenderer/libvirglrenderer.so.1"),
            &bundle.virglrenderer_lib_dir,
        ),
        (
            bundle.root.join("mesa/lib64/libEGL_mesa.so.0"),
            &mesa_lib64,
        ),
        (
            bundle.root.join("mesa/lib64/libvulkan_radeon.so"),
            &mesa_lib64,
        ),
    ];

    let mut seen_libs = HashSet::new();
    let mut missing_libs = Vec::new();

    for (so_path, ld_dir) in targets {
        let Ok(output) = Command::new("ldd")
            .arg(&so_path)
            .env("LD_LIBRARY_PATH", ld_dir)
            .output()
        else {
            continue;
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        for lib in parse_ldd_missing_libs(&stdout) {
            if seen_libs.insert(lib.clone()) {
                missing_libs.push(lib);
            }
        }
    }

    if !missing_libs.is_empty() {
        return BundleHealth::Stale { missing_libs };
    }

    BundleHealth::Healthy
}

/// Returns `true` if `drm_sysfs_dir` contains a `renderD*` node bound to the `amdgpu` driver.
pub fn dir_has_amdgpu(drm_sysfs_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(drm_sysfs_dir) else {
        return false;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_str().is_some_and(|s| s.starts_with("renderD")) {
            continue;
        }
        let Ok(driver_target) = fs::read_link(entry.path().join("device/driver")) else {
            continue;
        };
        if driver_target.file_name() == Some(OsStr::new("amdgpu")) {
            return true;
        }
    }

    false
}

/// Returns `true` if the host has an `amdgpu` DRM render node under `/sys/class/drm`.
pub fn host_has_amdgpu() -> bool {
    dir_has_amdgpu(Path::new("/sys/class/drm"))
}

/// Outcome of resolving `amdgpu-virtio` bundle and GPU backend at VM boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootGpuResolution {
    pub bundle: Option<AmdgpuVirtioBundle>,
    pub warning: Option<String>,
}

/// Returns `true` when `profile` qualifies for automatic selection of `GpuBackend::Drm`.
pub fn should_auto_select_drm(
    profile: &Profile,
    gpu_backend_explicit: bool,
    host_is_amdgpu: bool,
    bundle_healthy: bool,
) -> bool {
    profile.gpu
        && !gpu_backend_explicit
        && matches!(profile.rootfs, RootfsMode::HostFiltered)
        && profile.flatpak.is_none()
        && host_is_amdgpu
        && bundle_healthy
}

fn unhealthy_bundle_resolution(
    profile: &Profile,
    gpu_backend_explicit: bool,
    host_is_amdgpu: bool,
    bundle: &AmdgpuVirtioBundle,
    problem: &str,
) -> BootGpuResolution {
    let action = if profile.gpu_backend == GpuBackend::Drm {
        "skipping bundle"
    } else if !gpu_backend_explicit
        && host_is_amdgpu
        && matches!(profile.rootfs, RootfsMode::HostFiltered)
        && profile.flatpak.is_none()
    {
        "falling back to venus"
    } else {
        return BootGpuResolution {
            bundle: None,
            warning: None,
        };
    };

    BootGpuResolution {
        bundle: None,
        warning: Some(format!(
            "warning: amdgpu-virtio bundle at `{}` {problem}; {action} — re-run scripts/build-amdgpu-virtio.sh",
            bundle.root.display()
        )),
    }
}

/// Resolves the `GpuBackend` and optional `amdgpu-virtio` bundle for boot using injected host/bundle state.
pub fn resolve_for_boot_with(
    profile: &mut Profile,
    gpu_backend_explicit: bool,
    host_is_amdgpu: bool,
    discovered: Option<(AmdgpuVirtioBundle, BundleHealth)>,
) -> BootGpuResolution {
    if !profile.gpu {
        return BootGpuResolution {
            bundle: None,
            warning: None,
        };
    }
    if profile.gpu_backend == GpuBackend::Venus && gpu_backend_explicit {
        return BootGpuResolution {
            bundle: None,
            warning: None,
        };
    }

    match discovered {
        Some((bundle, BundleHealth::Healthy)) => {
            if should_auto_select_drm(profile, gpu_backend_explicit, host_is_amdgpu, true) {
                profile.gpu_backend = GpuBackend::Drm;
                BootGpuResolution {
                    bundle: Some(bundle),
                    warning: None,
                }
            } else if profile.gpu_backend == GpuBackend::Drm {
                BootGpuResolution {
                    bundle: Some(bundle),
                    warning: None,
                }
            } else {
                BootGpuResolution {
                    bundle: None,
                    warning: None,
                }
            }
        }
        Some((bundle, BundleHealth::Stale { missing_libs })) => {
            let problem = format!("has missing shared libraries ({})", missing_libs.join(", "));
            unhealthy_bundle_resolution(
                profile,
                gpu_backend_explicit,
                host_is_amdgpu,
                &bundle,
                &problem,
            )
        }
        Some((bundle, BundleHealth::Incomplete { missing_files })) => {
            let first = missing_files
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let problem = format!(
                "is incomplete (missing {} file(s), e.g. {first})",
                missing_files.len()
            );
            unhealthy_bundle_resolution(
                profile,
                gpu_backend_explicit,
                host_is_amdgpu,
                &bundle,
                &problem,
            )
        }
        None => BootGpuResolution {
            bundle: None,
            warning: None,
        },
    }
}

/// Resolves the `GpuBackend` and optional `amdgpu-virtio` bundle from the live host environment.
pub fn resolve_for_boot(
    profile: &mut Profile,
    gpu_backend_explicit: bool,
) -> BootGpuResolution {
    if !profile.gpu || (profile.gpu_backend == GpuBackend::Venus && gpu_backend_explicit) {
        return BootGpuResolution {
            bundle: None,
            warning: None,
        };
    }

    let discovered = discover_bundle().map(|b| {
        let health = check_bundle_health(&b);
        (b, health)
    });
    let host_is_amdgpu = host_has_amdgpu();
    resolve_for_boot_with(profile, gpu_backend_explicit, host_is_amdgpu, discovered)
}

/// Prepends `dir` to a colon-separated `LD_LIBRARY_PATH` value, stripping empty segments and duplicates of `dir`.
pub fn prepend_ld_library_path(dir: &Path, existing: Option<&str>) -> String {
    let dir_str = dir.to_string_lossy();
    let mut parts = Vec::new();
    parts.push(dir_str.as_ref());
    if let Some(existing) = existing {
        for seg in existing
            .split(':')
            .filter(|s| !s.is_empty() && *s != dir_str.as_ref())
        {
            parts.push(seg);
        }
    }
    parts.join(":")
}

/// Mounts the bundle's guest Mesa directory at `/opt/mesa-virtio` and injects Mesa driver env vars.
pub fn apply_guest_bundle(
    spec: &mut VmmLaunchSpec,
    exec_env: &mut BTreeMap<String, String>,
    bundle: &AmdgpuVirtioBundle,
) {
    if !(spec.gpu_drm
        && spec.gpu_backend == GpuBackend::Drm
        && matches!(spec.guest_config.rootfs_mode, RootfsMode::HostFiltered)
        && spec.guest_config.flatpak_app_id.is_none())
    {
        return;
    }

    let mesa_target = Path::new(GUEST_MESA_VIRTIO_DIR);
    if spec
        .guest_config
        .mounts
        .iter()
        .any(|m| m.target == mesa_target)
    {
        return;
    }

    spec.fs_shares.push(VmmFsShare {
        tag: AMDGPU_VIRTIO_MESA_TAG.to_string(),
        host_path: bundle.mesa_dir.clone(),
        read_only: true,
        fixed_owner: Some((0, 0)),
        zero_cache: false,
    });
    spec.guest_config.mounts.push(GuestMount {
        tag: AMDGPU_VIRTIO_MESA_TAG.to_string(),
        target: PathBuf::from(GUEST_MESA_VIRTIO_DIR),
        read_only: true,
        nosuid: true,
    });

    let mesa_lib64 = Path::new("/opt/mesa-virtio/lib64");
    let merged_ld = prepend_ld_library_path(
        mesa_lib64,
        spec.guest_config
            .env
            .get("LD_LIBRARY_PATH")
            .map(String::as_str),
    );
    spec.guest_config
        .env
        .insert("LD_LIBRARY_PATH".to_string(), merged_ld);

    const GUEST_MESA_ENV: &[(&str, &str)] = &[
        ("LIBGL_DRIVERS_PATH", "/opt/mesa-virtio/lib64/dri"),
        ("LIBVA_DRIVERS_PATH", "/opt/mesa-virtio/lib64/dri"),
        ("GBM_BACKENDS_PATH", "/opt/mesa-virtio/lib64/gbm"),
        (
            "__EGL_VENDOR_LIBRARY_DIRS",
            "/opt/mesa-virtio/share/glvnd/egl_vendor.d",
        ),
        (
            "VK_DRIVER_FILES",
            "/opt/mesa-virtio/share/vulkan/icd.d/radeon_icd.guest.json",
        ),
    ];
    for &(key, val) in GUEST_MESA_ENV {
        spec.guest_config
            .env
            .entry(key.to_string())
            .or_insert_with(|| val.to_string());
    }

    if let Some(existing) = exec_env.get_mut("LD_LIBRARY_PATH") {
        *existing = prepend_ld_library_path(mesa_lib64, Some(existing.as_str()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "microbox-amdgpu-virtio-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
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
        assert_eq!(found.virglrenderer_lib_dir, first.join("virglrenderer"));
        assert_eq!(found.mesa_dir, first.join("mesa"));

        assert_eq!(discover_bundle_in(&[root.join("none")]), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn check_bundle_health_reports_incomplete_when_files_missing() {
        let root = unique_temp_dir("incomplete");
        let bundle = AmdgpuVirtioBundle {
            root: root.clone(),
            virglrenderer_lib_dir: root.join("virglrenderer"),
            mesa_dir: root.join("mesa"),
        };

        // Populate only one required file so the rest remain missing.
        let one_file = root.join(REQUIRED_BUNDLE_FILES[0]);
        fs::create_dir_all(one_file.parent().unwrap()).unwrap();
        fs::write(&one_file, b"").unwrap();

        let health = check_bundle_health(&bundle);
        let BundleHealth::Incomplete { missing_files } = health else {
            panic!("expected Incomplete, got {health:?}");
        };
        assert_eq!(missing_files.len(), REQUIRED_BUNDLE_FILES.len() - 1);
        assert!(!missing_files.contains(&PathBuf::from(REQUIRED_BUNDLE_FILES[0])));
        assert!(missing_files.contains(&PathBuf::from(REQUIRED_BUNDLE_FILES[1])));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_ldd_missing_libs_extracts_and_deduplicates_not_found_sonames() {
        let sample = "\
\tlinux-vdso.so.1 (0x00007fff12345000)
\tlibLLVM.so.23.1 => not found
\tlibc.so.6 => /lib64/libc.so.6 (0x00007f0000000000)
\tlibdrm_amdgpu.so.1 => not found
\tlibLLVM.so.23.1 => not found
\t=> not found
";
        assert_eq!(
            parse_ldd_missing_libs(sample),
            vec!["libLLVM.so.23.1".to_string(), "libdrm_amdgpu.so.1".to_string()]
        );
    }

    #[test]
    fn dir_has_amdgpu_detects_amdgpu_symlink_and_ignores_other_drivers() {
        let root = unique_temp_dir("sysfs");

        // Non-render card0 pointing to amdgpu should be ignored.
        let card0_dev = root.join("card0/device");
        fs::create_dir_all(&card0_dev).unwrap();
        symlink("/sys/bus/pci/drivers/amdgpu", card0_dev.join("driver")).unwrap();

        // renderD129 pointing to i915 should not match.
        let render129_dev = root.join("renderD129/device");
        fs::create_dir_all(&render129_dev).unwrap();
        symlink("/sys/bus/pci/drivers/i915", render129_dev.join("driver")).unwrap();
        assert!(!dir_has_amdgpu(&root));

        // renderD128 pointing to amdgpu should match.
        let render128_dev = root.join("renderD128/device");
        fs::create_dir_all(&render128_dev).unwrap();
        symlink("/sys/bus/pci/drivers/amdgpu", render128_dev.join("driver")).unwrap();
        assert!(dir_has_amdgpu(&root));

        assert!(!dir_has_amdgpu(&root.join("does-not-exist")));

        let _ = fs::remove_dir_all(&root);
    }

    fn test_bundle() -> AmdgpuVirtioBundle {
        let root = PathBuf::from("/home/user/.local/share/microbox/amdgpu-virtio");
        AmdgpuVirtioBundle {
            virglrenderer_lib_dir: root.join("virglrenderer"),
            mesa_dir: root.join("mesa"),
            root,
        }
    }

    fn test_gpu_profile() -> Profile {
        let mut profile = Profile::with_defaults("firefox");
        profile.gpu = true;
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
    fn resolve_for_boot_auto_selects_drm_on_amd_host_with_healthy_bundle() {
        let mut profile = test_gpu_profile();
        let bundle = test_bundle();

        let res = resolve_for_boot_with(
            &mut profile,
            false,
            true,
            Some((bundle.clone(), BundleHealth::Healthy)),
        );
        assert_eq!(profile.gpu_backend, GpuBackend::Drm);
        assert_eq!(res.bundle, Some(bundle));
        assert_eq!(res.warning, None);
    }

    #[test]
    fn resolve_for_boot_stays_venus_when_explicit_venus_even_with_healthy_bundle() {
        let mut profile = test_gpu_profile();
        profile.gpu_backend = GpuBackend::Venus;
        let bundle = test_bundle();

        let res = resolve_for_boot_with(
            &mut profile,
            true,
            true,
            Some((bundle, BundleHealth::Healthy)),
        );
        assert_eq!(profile.gpu_backend, GpuBackend::Venus);
        assert_eq!(res.bundle, None);
        assert_eq!(res.warning, None);
    }

    #[test]
    fn resolve_for_boot_stays_venus_for_flatpak_and_custom_rootfs() {
        let bundle = test_bundle();

        let mut flatpak_profile = test_gpu_profile();
        flatpak_profile.flatpak = Some("org.mozilla.firefox".to_string());
        let res_fp = resolve_for_boot_with(
            &mut flatpak_profile,
            false,
            true,
            Some((bundle.clone(), BundleHealth::Healthy)),
        );
        assert_eq!(flatpak_profile.gpu_backend, GpuBackend::Venus);
        assert_eq!(res_fp.bundle, None);
        assert_eq!(res_fp.warning, None);

        let mut custom_profile = test_gpu_profile();
        custom_profile.rootfs = RootfsMode::Custom(PathBuf::from("/var/lib/rootfs"));
        let res_custom = resolve_for_boot_with(
            &mut custom_profile,
            false,
            true,
            Some((bundle, BundleHealth::Healthy)),
        );
        assert_eq!(custom_profile.gpu_backend, GpuBackend::Venus);
        assert_eq!(res_custom.bundle, None);
        assert_eq!(res_custom.warning, None);
    }

    #[test]
    fn resolve_for_boot_stays_venus_on_non_amd_host() {
        let mut profile = test_gpu_profile();
        let bundle = test_bundle();

        let res = resolve_for_boot_with(
            &mut profile,
            false,
            false,
            Some((bundle, BundleHealth::Healthy)),
        );
        assert_eq!(profile.gpu_backend, GpuBackend::Venus);
        assert_eq!(res.bundle, None);
        assert_eq!(res.warning, None);
    }

    #[test]
    fn resolve_for_boot_warns_and_falls_back_to_venus_on_stale_bundle() {
        let mut profile = test_gpu_profile();
        let bundle = test_bundle();

        let res = resolve_for_boot_with(
            &mut profile,
            false,
            true,
            Some((
                bundle.clone(),
                BundleHealth::Stale {
                    missing_libs: vec!["libLLVM.so.23.1".to_string()],
                },
            )),
        );
        assert_eq!(profile.gpu_backend, GpuBackend::Venus);
        assert_eq!(res.bundle, None);
        let warn = res.warning.expect("expected stale bundle warning");
        assert!(warn.contains("libLLVM.so.23.1"));
        assert!(warn.contains("falling back to venus"));

        let res_inc = resolve_for_boot_with(
            &mut profile,
            false,
            true,
            Some((
                bundle,
                BundleHealth::Incomplete {
                    missing_files: vec![PathBuf::from("mesa/lib64/libEGL_mesa.so.0")],
                },
            )),
        );
        assert_eq!(profile.gpu_backend, GpuBackend::Venus);
        assert_eq!(res_inc.bundle, None);
        let warn_inc = res_inc.warning.expect("expected incomplete bundle warning");
        assert!(warn_inc.contains("1 file(s)"));
        assert!(warn_inc.contains("falling back to venus"));
    }

    #[test]
    fn resolve_for_boot_explicit_drm_with_healthy_bundle_uses_bundle_even_without_sysfs_amdgpu() {
        let mut profile = test_gpu_profile();
        profile.gpu_backend = GpuBackend::Drm;
        let bundle = test_bundle();

        let res = resolve_for_boot_with(
            &mut profile,
            true,
            false,
            Some((bundle.clone(), BundleHealth::Healthy)),
        );
        assert_eq!(profile.gpu_backend, GpuBackend::Drm);
        assert_eq!(res.bundle, Some(bundle));
        assert_eq!(res.warning, None);
    }

    #[test]
    fn resolve_for_boot_explicit_drm_with_stale_bundle_warns_and_skips_bundle() {
        let mut profile = test_gpu_profile();
        profile.gpu_backend = GpuBackend::Drm;
        let bundle = test_bundle();

        let res = resolve_for_boot_with(
            &mut profile,
            true,
            true,
            Some((
                bundle.clone(),
                BundleHealth::Stale {
                    missing_libs: vec!["libLLVM.so.23.1".to_string()],
                },
            )),
        );
        assert_eq!(profile.gpu_backend, GpuBackend::Drm);
        assert_eq!(res.bundle, None);
        let warn = res.warning.expect("expected explicit drm stale warning");
        assert!(warn.contains("libLLVM.so.23.1"));
        assert!(warn.contains("skipping bundle"));

        let res_inc = resolve_for_boot_with(
            &mut profile,
            true,
            true,
            Some((
                bundle,
                BundleHealth::Incomplete {
                    missing_files: vec![PathBuf::from("virglrenderer/libvirglrenderer.so.1")],
                },
            )),
        );
        assert_eq!(profile.gpu_backend, GpuBackend::Drm);
        assert_eq!(res_inc.bundle, None);
        let warn_inc = res_inc.warning.expect("expected explicit drm incomplete warning");
        assert!(warn_inc.contains("skipping bundle"));
    }

    #[test]
    fn prepend_ld_library_path_handles_none_empty_existing_and_duplicate() {
        let dir = Path::new("/opt/mesa-virtio/lib64");
        assert_eq!(
            prepend_ld_library_path(dir, None),
            "/opt/mesa-virtio/lib64"
        );
        assert_eq!(
            prepend_ld_library_path(dir, Some("")),
            "/opt/mesa-virtio/lib64"
        );
        assert_eq!(
            prepend_ld_library_path(dir, Some("::/usr/lib64:")),
            "/opt/mesa-virtio/lib64:/usr/lib64"
        );
        assert_eq!(
            prepend_ld_library_path(
                dir,
                Some("/custom/lib:/opt/mesa-virtio/lib64:/usr/lib64")
            ),
            "/opt/mesa-virtio/lib64:/custom/lib:/usr/lib64"
        );
    }

    #[test]
    fn apply_guest_bundle_mounts_mesa_and_preserves_user_env_overrides_and_reconciles_exec_env() {
        let bundle = test_bundle();
        let mut spec = test_vmm_spec(true, GpuBackend::Drm);
        spec.guest_config
            .env
            .insert("LD_LIBRARY_PATH".to_string(), "/custom/lib".to_string());
        spec.guest_config.env.insert(
            "LIBGL_DRIVERS_PATH".to_string(),
            "/custom/dri".to_string(),
        );
        let mut exec_env = BTreeMap::new();
        exec_env.insert("LD_LIBRARY_PATH".to_string(), "/custom/lib".to_string());

        apply_guest_bundle(&mut spec, &mut exec_env, &bundle);

        assert_eq!(
            spec.fs_shares,
            vec![VmmFsShare {
                tag: AMDGPU_VIRTIO_MESA_TAG.to_string(),
                host_path: bundle.mesa_dir.clone(),
                read_only: true,
                fixed_owner: Some((0, 0)),
                zero_cache: false,
            }]
        );
        assert_eq!(
            spec.guest_config.mounts,
            vec![GuestMount {
                tag: AMDGPU_VIRTIO_MESA_TAG.to_string(),
                target: PathBuf::from(GUEST_MESA_VIRTIO_DIR),
                read_only: true,
                nosuid: true,
            }]
        );
        assert_eq!(
            spec.guest_config.env.get("LD_LIBRARY_PATH").map(String::as_str),
            Some("/opt/mesa-virtio/lib64:/custom/lib")
        );
        assert_eq!(
            spec.guest_config
                .env
                .get("LIBGL_DRIVERS_PATH")
                .map(String::as_str),
            Some("/custom/dri")
        );
        assert_eq!(
            spec.guest_config
                .env
                .get("LIBVA_DRIVERS_PATH")
                .map(String::as_str),
            Some("/opt/mesa-virtio/lib64/dri")
        );
        assert_eq!(
            spec.guest_config
                .env
                .get("GBM_BACKENDS_PATH")
                .map(String::as_str),
            Some("/opt/mesa-virtio/lib64/gbm")
        );
        assert_eq!(
            spec.guest_config
                .env
                .get("__EGL_VENDOR_LIBRARY_DIRS")
                .map(String::as_str),
            Some("/opt/mesa-virtio/share/glvnd/egl_vendor.d")
        );
        assert_eq!(
            spec.guest_config.env.get("VK_DRIVER_FILES").map(String::as_str),
            Some("/opt/mesa-virtio/share/vulkan/icd.d/radeon_icd.guest.json")
        );
        assert_eq!(
            exec_env.get("LD_LIBRARY_PATH").map(String::as_str),
            Some("/opt/mesa-virtio/lib64:/custom/lib")
        );
    }

    #[test]
    fn apply_guest_bundle_skips_flatpak_custom_rootfs_venus_and_existing_opt_mesa_mount() {
        let bundle = test_bundle();

        let mut flatpak_spec = test_vmm_spec(true, GpuBackend::Drm);
        flatpak_spec.guest_config.flatpak_app_id = Some("org.mozilla.firefox".to_string());
        let mut exec_env = BTreeMap::new();
        apply_guest_bundle(&mut flatpak_spec, &mut exec_env, &bundle);
        assert!(flatpak_spec.fs_shares.is_empty());
        assert!(flatpak_spec.guest_config.mounts.is_empty());
        assert!(flatpak_spec.guest_config.env.is_empty());

        let mut custom_spec = test_vmm_spec(true, GpuBackend::Drm);
        custom_spec.guest_config.rootfs_mode = RootfsMode::Custom(PathBuf::from("/rootfs"));
        apply_guest_bundle(&mut custom_spec, &mut exec_env, &bundle);
        assert!(custom_spec.fs_shares.is_empty());
        assert!(custom_spec.guest_config.mounts.is_empty());

        let mut venus_spec = test_vmm_spec(true, GpuBackend::Venus);
        apply_guest_bundle(&mut venus_spec, &mut exec_env, &bundle);
        assert!(venus_spec.fs_shares.is_empty());
        assert!(venus_spec.guest_config.mounts.is_empty());

        let mut existing_mount_spec = test_vmm_spec(true, GpuBackend::Drm);
        existing_mount_spec.guest_config.mounts.push(GuestMount {
            tag: "user-mesa".to_string(),
            target: PathBuf::from(GUEST_MESA_VIRTIO_DIR),
            read_only: true,
            nosuid: true,
        });
        apply_guest_bundle(&mut existing_mount_spec, &mut exec_env, &bundle);
        assert!(existing_mount_spec.fs_shares.is_empty());
        assert_eq!(existing_mount_spec.guest_config.mounts.len(), 1);
    }
}
