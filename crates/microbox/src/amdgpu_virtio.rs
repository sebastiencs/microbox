use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const AMDGPU_VIRTIO_DIR_ENV: &str = "MICROBOX_AMDGPU_VIRTIO_DIR";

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
}
