use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::amdgpu_virtio::{self, BundleHealth};
use crate::supervisor::{SupervisorError, io_err};
use crate::venus_icd::{self, VenusIcdBundle};
use crate::SetupTarget;

#[cfg(target_arch = "aarch64")]
const HOST_RPM_ARCH: &str = "aarch64";
#[cfg(not(target_arch = "aarch64"))]
const HOST_RPM_ARCH: &str = "x86_64";

#[cfg(target_arch = "aarch64")]
const HOST_VENUS_ICD_FILENAME: &str = "virtio_icd.aarch64.json";
#[cfg(not(target_arch = "aarch64"))]
const HOST_VENUS_ICD_FILENAME: &str = "virtio_icd.x86_64.json";

const AMDGPU_BUILD_REASON: &str =
    "AMD GPU detected; enables native radeonsi/radv + VA-API HW video decode";

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupAction {
    InstallVenusIcd { reason: String },
    BuildAmdgpuVirtio { reason: String },
    AlreadyReady { component: &'static str, detail: String },
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, SupervisorError> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).map_err(|e| {
            io_err(format!("create temporary directory `{}`", path.display()), e)
        })?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Plans setup actions for `target` based on host hardware, ICD presence, and existing bundle health.
pub fn plan_setup_actions(
    target: SetupTarget,
    host_is_amdgpu: bool,
    host_has_venus_icd: bool,
    venus_bundle_ready: bool,
    amdgpu_bundle_ready: bool,
    force: bool,
) -> Vec<SetupAction> {
    let mut actions = Vec::new();

    match target {
        SetupTarget::Gpu => {
            if !host_has_venus_icd {
                if venus_bundle_ready && !force {
                    actions.push(SetupAction::AlreadyReady {
                        component: "venus-icd",
                        detail: "fallback bundle already healthy".to_string(),
                    });
                } else {
                    actions.push(SetupAction::InstallVenusIcd {
                        reason: "host Venus Vulkan ICD not found".to_string(),
                    });
                }
            } else if force {
                actions.push(SetupAction::InstallVenusIcd {
                    reason: "--force requested".to_string(),
                });
            } else {
                actions.push(SetupAction::AlreadyReady {
                    component: "venus-icd",
                    detail: "host ICD present".to_string(),
                });
            }

            if host_is_amdgpu {
                if amdgpu_bundle_ready && !force {
                    actions.push(SetupAction::AlreadyReady {
                        component: "amdgpu-virtio",
                        detail: "bundle already healthy".to_string(),
                    });
                } else {
                    actions.push(SetupAction::BuildAmdgpuVirtio {
                        reason: AMDGPU_BUILD_REASON.to_string(),
                    });
                }
            }
        }
        SetupTarget::VenusIcd => {
            if (host_has_venus_icd || venus_bundle_ready) && !force {
                let detail = if host_has_venus_icd {
                    "host ICD present"
                } else {
                    "fallback bundle already healthy"
                };
                actions.push(SetupAction::AlreadyReady {
                    component: "venus-icd",
                    detail: detail.to_string(),
                });
            } else {
                let reason = if force {
                    "--force requested"
                } else {
                    "host Venus Vulkan ICD not found"
                };
                actions.push(SetupAction::InstallVenusIcd {
                    reason: reason.to_string(),
                });
            }
        }
        SetupTarget::AmdgpuVirtio => {
            if amdgpu_bundle_ready && !force {
                actions.push(SetupAction::AlreadyReady {
                    component: "amdgpu-virtio",
                    detail: "bundle already healthy".to_string(),
                });
            } else {
                let reason = if force {
                    "--force requested"
                } else if host_is_amdgpu {
                    AMDGPU_BUILD_REASON
                } else {
                    "explicitly requested amdgpu-virtio build"
                };
                actions.push(SetupAction::BuildAmdgpuVirtio {
                    reason: reason.to_string(),
                });
            }
        }
    }

    actions
}

/// Rewrites a host Venus Vulkan ICD JSON manifest so `ICD.library_path` points into `/opt/venus-icd`.
pub fn rewrite_venus_icd_json(raw_json: &str) -> Result<String, SupervisorError> {
    let mut val: serde_json::Value = serde_json::from_str(raw_json).map_err(|e| {
        SupervisorError::Protocol(format!("invalid Venus Vulkan ICD JSON: {e}"))
    })?;
    let icd_obj = val
        .get_mut("ICD")
        .and_then(|v| v.as_object_mut())
        .ok_or_else(|| {
            SupervisorError::Protocol(
                "unexpected Venus Vulkan ICD JSON structure: missing `ICD` object".to_string(),
            )
        })?;
    icd_obj.insert(
        "library_path".to_string(),
        serde_json::Value::String(format!(
            "{}/libvulkan_virtio.so",
            venus_icd::GUEST_VENUS_ICD_DIR
        )),
    );
    let mut pretty = serde_json::to_string_pretty(&val).map_err(|e| {
        SupervisorError::Protocol(format!("serialize rewritten Venus Vulkan ICD JSON: {e}"))
    })?;
    pretty.push('\n');
    Ok(pretty)
}

fn command_exists_in_path(name: &str, path_env: Option<&OsStr>) -> bool {
    let Some(paths) = path_env else {
        return false;
    };
    std::env::split_paths(paths).any(|dir| {
        if dir.as_os_str().is_empty() {
            return false;
        }
        let candidate = dir.join(name);
        fs::metadata(&candidate)
            .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
            .unwrap_or(false)
    })
}

fn remove_path_if_exists(path: &Path) -> Result<(), SupervisorError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let res = if meta.file_type().is_dir() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            };
            match res {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(io_err(format!("remove `{}`", path.display()), err)),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err(format!("stat `{}`", path.display()), err)),
    }
}

fn sibling_with_suffix(dir: &Path, suffix: &str) -> Result<PathBuf, SupervisorError> {
    let name = dir.file_name().ok_or_else(|| {
        SupervisorError::Protocol(format!(
            "invalid destination directory `{}`",
            dir.display()
        ))
    })?;
    let mut os = name.to_os_string();
    os.push(suffix);
    Ok(dir.with_file_name(os))
}

fn find_downloaded_rpm(dir: &Path) -> Result<PathBuf, SupervisorError> {
    let suffix = format!(".{HOST_RPM_ARCH}.rpm");
    let entries = fs::read_dir(dir)
        .map_err(|e| io_err(format!("read temporary dir `{}`", dir.display()), e))?;
    for entry in entries {
        let entry = entry
            .map_err(|e| io_err(format!("read entry in `{}`", dir.display()), e))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.starts_with("mesa-vulkan-drivers-")
            && name.ends_with(&suffix)
        {
            return Ok(path);
        }
    }
    Err(SupervisorError::Protocol(format!(
        "downloaded mesa-vulkan-drivers-*.{HOST_RPM_ARCH}.rpm not found in `{}`",
        dir.display()
    )))
}

fn extract_venus_files_from_rpm(rpm_path: &Path, work_dir: &Path) -> Result<(), SupervisorError> {
    let mut rpm2cpio = Command::new("rpm2cpio")
        .arg(rpm_path)
        .current_dir(work_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io_err("spawn `rpm2cpio`", e))?;

    let rpm2cpio_stdout = rpm2cpio.stdout.take().ok_or_else(|| {
        SupervisorError::Protocol("failed to capture `rpm2cpio` stdout pipe".to_string())
    })?;

    let icd_member = format!("./usr/share/vulkan/icd.d/{HOST_VENUS_ICD_FILENAME}");
    let cpio_spawn = Command::new("cpio")
        .args(["-idm", "--quiet", "./usr/lib64/libvulkan_virtio.so", &icd_member])
        .current_dir(work_dir)
        .stdin(Stdio::from(rpm2cpio_stdout))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    let cpio = match cpio_spawn {
        Ok(child) => child,
        Err(err) => {
            let _ = rpm2cpio.wait();
            return Err(io_err("spawn `cpio`", err));
        }
    };

    // Wait on `cpio` first so it drains the pipe before waiting on `rpm2cpio`.
    let cpio_out = cpio
        .wait_with_output()
        .map_err(|e| io_err("wait for `cpio`", e))?;
    let rpm2cpio_out = rpm2cpio
        .wait_with_output()
        .map_err(|e| io_err("wait for `rpm2cpio`", e))?;

    if !rpm2cpio_out.status.success() {
        let stderr = String::from_utf8_lossy(&rpm2cpio_out.stderr);
        return Err(SupervisorError::Protocol(format!(
            "`rpm2cpio` failed with status {}: {}",
            rpm2cpio_out.status,
            stderr.trim()
        )));
    }
    if !cpio_out.status.success() {
        let stderr = String::from_utf8_lossy(&cpio_out.stderr);
        return Err(SupervisorError::Protocol(format!(
            "`cpio` extraction failed with status {}: {}",
            cpio_out.status,
            stderr.trim()
        )));
    }

    Ok(())
}

fn install_venus_icd_from_rpm(dest_dir: &Path) -> Result<(), SupervisorError> {
    let path_env = std::env::var_os("PATH");
    let missing_tools: Vec<&str> = ["dnf", "rpm2cpio", "cpio"]
        .into_iter()
        .filter(|tool| !command_exists_in_path(tool, path_env.as_deref()))
        .collect();
    if !missing_tools.is_empty() {
        return Err(SupervisorError::Protocol(format!(
            "missing required tool(s) in $PATH: {}; run `scripts/install-venus-icd.sh --from-source` or install your distro's mesa-vulkan-drivers / vulkan-virtio package",
            missing_tools.join(", ")
        )));
    }

    let tmp_dir = TempDirGuard::new("microbox-setup-venus")?;
    let pkg = format!("mesa-vulkan-drivers.{HOST_RPM_ARCH}");
    println!("Downloading {pkg}...");
    let dnf_out = Command::new("dnf")
        .args(["download", "--setopt=skip_if_unavailable=True", &pkg])
        .current_dir(tmp_dir.path())
        .output()
        .map_err(|e| io_err("run `dnf download`", e))?;
    if !dnf_out.status.success() {
        let stderr = String::from_utf8_lossy(&dnf_out.stderr);
        return Err(SupervisorError::Protocol(format!(
            "`dnf download {pkg}` failed with status {}: {}",
            dnf_out.status,
            stderr.trim()
        )));
    }

    let rpm_path = find_downloaded_rpm(tmp_dir.path())?;
    extract_venus_files_from_rpm(&rpm_path, tmp_dir.path())?;

    let extracted_so = tmp_dir.path().join("usr/lib64/libvulkan_virtio.so");
    if !extracted_so.is_file() {
        return Err(SupervisorError::Protocol(format!(
            "extracted RPM did not contain `usr/lib64/libvulkan_virtio.so` in `{}`",
            rpm_path.display()
        )));
    }
    let extracted_icd = tmp_dir
        .path()
        .join(format!("usr/share/vulkan/icd.d/{HOST_VENUS_ICD_FILENAME}"));
    if !extracted_icd.is_file() {
        return Err(SupervisorError::Protocol(format!(
            "extracted RPM did not contain `usr/share/vulkan/icd.d/{HOST_VENUS_ICD_FILENAME}` in `{}`",
            rpm_path.display()
        )));
    }

    let parent = dest_dir.parent().ok_or_else(|| {
        SupervisorError::Protocol(format!(
            "destination `{}` has no parent directory",
            dest_dir.display()
        ))
    })?;
    fs::create_dir_all(parent)
        .map_err(|e| io_err(format!("create directory `{}`", parent.display()), e))?;

    let staging_dir = sibling_with_suffix(dest_dir, ".new")?;
    let old_dir = sibling_with_suffix(dest_dir, ".old")?;
    remove_path_if_exists(&staging_dir)?;
    remove_path_if_exists(&old_dir)?;

    fs::create_dir_all(&staging_dir).map_err(|e| {
        io_err(
            format!("create staging directory `{}`", staging_dir.display()),
            e,
        )
    })?;

    let staged_so = staging_dir.join("libvulkan_virtio.so");
    fs::copy(&extracted_so, &staged_so).map_err(|e| {
        io_err(
            format!(
                "copy `{}` to `{}`",
                extracted_so.display(),
                staged_so.display()
            ),
            e,
        )
    })?;
    fs::set_permissions(&staged_so, fs::Permissions::from_mode(0o755)).map_err(|e| {
        io_err(
            format!("chmod 0755 `{}`", staged_so.display()),
            e,
        )
    })?;

    let raw_icd = fs::read_to_string(&extracted_icd).map_err(|e| {
        io_err(
            format!("read extracted ICD `{}`", extracted_icd.display()),
            e,
        )
    })?;
    let guest_icd = rewrite_venus_icd_json(&raw_icd)?;
    let staged_icd = staging_dir.join("virtio_icd.guest.json");
    fs::write(&staged_icd, guest_icd)
        .map_err(|e| io_err(format!("write `{}`", staged_icd.display()), e))?;

    let had_old = match fs::symlink_metadata(dest_dir) {
        Ok(_) => {
            fs::rename(dest_dir, &old_dir).map_err(|e| {
                io_err(
                    format!(
                        "move existing `{}` to `{}`",
                        dest_dir.display(),
                        old_dir.display()
                    ),
                    e,
                )
            })?;
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => return Err(io_err(format!("stat `{}`", dest_dir.display()), err)),
    };

    if let Err(err) = fs::rename(&staging_dir, dest_dir) {
        if had_old {
            let _ = fs::rename(&old_dir, dest_dir);
        }
        return Err(io_err(
            format!(
                "activate staged bundle `{}` at `{}`",
                staging_dir.display(),
                dest_dir.display()
            ),
            err,
        ));
    }

    remove_path_if_exists(&old_dir)?;

    let bundle = VenusIcdBundle {
        root: dest_dir.to_path_buf(),
    };
    match venus_icd::check_bundle_health(&bundle) {
        BundleHealth::Healthy => {
            println!("Installed venus-icd bundle at {}", dest_dir.display());
            Ok(())
        }
        BundleHealth::Incomplete { missing_files } => Err(SupervisorError::Protocol(format!(
            "installed venus-icd bundle at `{}` is incomplete (missing {})",
            dest_dir.display(),
            missing_files
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
        BundleHealth::Stale { missing_libs } => Err(SupervisorError::Protocol(format!(
            "installed venus-icd bundle at `{}` has missing shared libraries ({})",
            dest_dir.display(),
            missing_libs.join(", ")
        ))),
    }
}

fn find_build_amdgpu_script_in(
    scripts_env: Option<&OsStr>,
    cwd: Option<&Path>,
    exe_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(env_dir) = scripts_env.filter(|v| !v.is_empty()) {
        let candidate = PathBuf::from(env_dir).join("build-amdgpu-virtio.sh");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(dir) = cwd {
        let candidate = dir.join("scripts/build-amdgpu-virtio.sh");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    if let Some(dir) = exe_dir
        && let Some(repo_root) = dir.parent().and_then(|p| p.parent())
    {
        let candidate = repo_root.join("scripts/build-amdgpu-virtio.sh");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    None
}

fn run_build_amdgpu_virtio() -> Result<(), SupervisorError> {
    let scripts_env = std::env::var_os("MICROBOX_SCRIPTS_DIR");
    let cwd = std::env::current_dir().ok();
    let exe = std::env::current_exe().ok();
    let exe_dir = exe.as_deref().and_then(|p| p.parent());

    let script = find_build_amdgpu_script_in(
        scripts_env.as_deref(),
        cwd.as_deref(),
        exe_dir,
    )
    .ok_or_else(|| {
        SupervisorError::Protocol(
            "could not find `scripts/build-amdgpu-virtio.sh`; run `./scripts/build-amdgpu-virtio.sh` from a microbox checkout (or set MICROBOX_SCRIPTS_DIR)"
                .to_string(),
        )
    })?;

    println!("Running {}...", script.display());
    let status = Command::new("bash")
        .arg(&script)
        .status()
        .map_err(|e| io_err(format!("execute `{}`", script.display()), e))?;
    if !status.success() {
        return Err(SupervisorError::Protocol(format!(
            "`{}` exited with status {status}",
            script.display()
        )));
    }
    Ok(())
}

/// Plans and executes GPU acceleration bundle setup for `target`.
pub fn run_setup(target: SetupTarget, dry_run: bool, force: bool) -> Result<i32, SupervisorError> {
    let host_is_amdgpu = amdgpu_virtio::host_has_amdgpu();
    let host_has_venus_icd = venus_icd::host_has_venus_icd();
    let venus_bundle_ready = venus_icd::discover_bundle()
        .is_some_and(|b| venus_icd::check_bundle_health(&b) == BundleHealth::Healthy);
    let amdgpu_bundle_ready = amdgpu_virtio::discover_bundle()
        .is_some_and(|b| amdgpu_virtio::check_bundle_health(&b) == BundleHealth::Healthy);

    let actions = plan_setup_actions(
        target,
        host_is_amdgpu,
        host_has_venus_icd,
        venus_bundle_ready,
        amdgpu_bundle_ready,
        force,
    );

    for action in &actions {
        match action {
            SetupAction::InstallVenusIcd { reason } => {
                println!("plan: install venus-icd ({reason})");
            }
            SetupAction::BuildAmdgpuVirtio { reason } => {
                println!("plan: build amdgpu-virtio ({reason})");
            }
            SetupAction::AlreadyReady { component, detail } => {
                println!("ok: {component} ({detail})");
            }
        }
    }

    if dry_run {
        println!("(dry-run: no changes made)");
        return Ok(0);
    }

    for action in &actions {
        match action {
            SetupAction::InstallVenusIcd { .. } => {
                let dest_dir = venus_icd::default_user_bundle_dir().ok_or_else(|| {
                    SupervisorError::Protocol(
                        "cannot determine install directory: neither XDG_DATA_HOME nor HOME is set"
                            .to_string(),
                    )
                })?;
                install_venus_icd_from_rpm(&dest_dir)?;
            }
            SetupAction::BuildAmdgpuVirtio { .. } => {
                run_build_amdgpu_virtio()?;
            }
            SetupAction::AlreadyReady { .. } => {}
        }
    }

    println!("Run `microbox doctor` to verify GPU setup.");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn plan_setup_actions_handles_aurora_amd_standard_and_force_cases() {
        // 1. Non-AMD host missing host Venus ICD (e.g. Fedora Aurora) -> InstallVenusIcd only.
        assert_eq!(
            plan_setup_actions(SetupTarget::Gpu, false, false, false, false, false),
            vec![SetupAction::InstallVenusIcd {
                reason: "host Venus Vulkan ICD not found".to_string(),
            }]
        );

        // 2. Non-AMD host with host ICD present -> AlreadyReady.
        assert_eq!(
            plan_setup_actions(SetupTarget::Gpu, false, true, false, false, false),
            vec![SetupAction::AlreadyReady {
                component: "venus-icd",
                detail: "host ICD present".to_string(),
            }]
        );

        // 3. AMD host with host ICD present and missing amdgpu-virtio bundle -> BuildAmdgpuVirtio.
        assert_eq!(
            plan_setup_actions(SetupTarget::Gpu, true, true, false, false, false),
            vec![
                SetupAction::AlreadyReady {
                    component: "venus-icd",
                    detail: "host ICD present".to_string(),
                },
                SetupAction::BuildAmdgpuVirtio {
                    reason: AMDGPU_BUILD_REASON.to_string(),
                },
            ]
        );

        // 4. AMD host with both fallback/amdgpu bundles healthy -> both AlreadyReady.
        assert_eq!(
            plan_setup_actions(SetupTarget::Gpu, true, false, true, true, false),
            vec![
                SetupAction::AlreadyReady {
                    component: "venus-icd",
                    detail: "fallback bundle already healthy".to_string(),
                },
                SetupAction::AlreadyReady {
                    component: "amdgpu-virtio",
                    detail: "bundle already healthy".to_string(),
                },
            ]
        );

        // 5. `--force` forces reinstall/rebuild even when everything is present/healthy.
        assert_eq!(
            plan_setup_actions(SetupTarget::Gpu, true, true, true, true, true),
            vec![
                SetupAction::InstallVenusIcd {
                    reason: "--force requested".to_string(),
                },
                SetupAction::BuildAmdgpuVirtio {
                    reason: AMDGPU_BUILD_REASON.to_string(),
                },
            ]
        );

        // 6. Explicit targets (`VenusIcd` and `AmdgpuVirtio`).
        assert_eq!(
            plan_setup_actions(SetupTarget::VenusIcd, true, true, false, false, false),
            vec![SetupAction::AlreadyReady {
                component: "venus-icd",
                detail: "host ICD present".to_string(),
            }]
        );
        assert_eq!(
            plan_setup_actions(SetupTarget::VenusIcd, false, true, false, false, true),
            vec![SetupAction::InstallVenusIcd {
                reason: "--force requested".to_string(),
            }]
        );
        assert_eq!(
            plan_setup_actions(SetupTarget::AmdgpuVirtio, false, true, false, false, false),
            vec![SetupAction::BuildAmdgpuVirtio {
                reason: "explicitly requested amdgpu-virtio build".to_string(),
            }]
        );
        assert_eq!(
            plan_setup_actions(SetupTarget::AmdgpuVirtio, true, true, false, true, false),
            vec![SetupAction::AlreadyReady {
                component: "amdgpu-virtio",
                detail: "bundle already healthy".to_string(),
            }]
        );
    }

    #[test]
    fn rewrite_venus_icd_json_rewrites_library_path_and_rejects_malformed_json() {
        let input = r#"{
    "ICD": {
        "api_version": "1.3.296",
        "library_path": "/usr/lib64/libvulkan_virtio.so"
    },
    "file_format_version": "1.0.0"
}"#;
        let rewritten = rewrite_venus_icd_json(input).expect("valid ICD JSON must rewrite");
        let parsed: serde_json::Value =
            serde_json::from_str(&rewritten).expect("rewritten output must parse as JSON");
        assert_eq!(
            parsed["ICD"]["library_path"].as_str(),
            Some("/opt/venus-icd/libvulkan_virtio.so")
        );
        assert_eq!(parsed["ICD"]["api_version"].as_str(), Some("1.3.296"));
        assert_eq!(parsed["file_format_version"].as_str(), Some("1.0.0"));

        assert!(
            rewrite_venus_icd_json("{not json").is_err(),
            "malformed JSON must error"
        );
        assert!(
            rewrite_venus_icd_json(r#"{"file_format_version":"1.0.0"}"#).is_err(),
            "missing ICD object must error"
        );
        assert!(
            rewrite_venus_icd_json(r#"{"ICD":"not-an-object"}"#).is_err(),
            "non-object ICD must error"
        );
    }

    #[test]
    fn remove_path_if_exists_handles_missing_files_symlinks_and_dirs() {
        let tmp = TempDirGuard::new("microbox-setup-rm-test").unwrap();

        let missing = tmp.path().join("missing");
        remove_path_if_exists(&missing).expect("missing path is ok");

        let file = tmp.path().join("file.txt");
        fs::write(&file, b"hello").unwrap();
        remove_path_if_exists(&file).expect("remove regular file");
        assert!(!file.exists());

        let target_dir = tmp.path().join("target-dir");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("keep.txt"), b"keep").unwrap();
        let link = tmp.path().join("dir-link");
        symlink(&target_dir, &link).unwrap();
        remove_path_if_exists(&link).expect("remove symlink without recursing into target");
        assert!(link.symlink_metadata().is_err());
        assert!(target_dir.join("keep.txt").is_file());

        remove_path_if_exists(&target_dir).expect("remove real dir recursively");
        assert!(!target_dir.exists());
    }
}
