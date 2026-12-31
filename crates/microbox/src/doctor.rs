use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
    pub required: bool,
}

fn check_kvm() -> CheckResult {
    match fs::OpenOptions::new().read(true).write(true).open("/dev/kvm") {
        Ok(_) => CheckResult {
            name: "/dev/kvm",
            status: CheckStatus::Ok,
            detail: "read/write access ok".to_string(),
            required: true,
        },
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => CheckResult {
            name: "/dev/kvm",
            status: CheckStatus::Fail,
            detail: "permission denied opening /dev/kvm (add your user to the `kvm` group)".to_string(),
            required: true,
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => CheckResult {
            name: "/dev/kvm",
            status: CheckStatus::Fail,
            detail: "/dev/kvm not found (enable virtualization in firmware and load the kvm kernel module)".to_string(),
            required: true,
        },
        Err(err) => CheckResult {
            name: "/dev/kvm",
            status: CheckStatus::Fail,
            detail: format!("cannot open /dev/kvm: {err}"),
            required: true,
        },
    }
}

fn check_libkrunfw() -> CheckResult {
    let handle = unsafe { libc::dlopen(c"libkrunfw.so.6".as_ptr(), libc::RTLD_LAZY) };
    if !handle.is_null() {
        unsafe { libc::dlclose(handle) };
        CheckResult {
            name: "libkrunfw.so.6",
            status: CheckStatus::Ok,
            detail: "libkrunfw.so.6 found".to_string(),
            required: true,
        }
    } else {
        CheckResult {
            name: "libkrunfw.so.6",
            status: CheckStatus::Fail,
            detail: "libkrunfw.so.6 not found (run scripts/build-libkrunfw6.sh or scripts/build-libkrunfw-tiny.sh)".to_string(),
            required: true,
        }
    }
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

fn check_command_in_dirs(
    name: &'static str,
    path_env: Option<&OsStr>,
    extra_dirs: &[&Path],
) -> CheckResult {
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return CheckResult {
                    name,
                    status: CheckStatus::Ok,
                    detail: candidate.display().to_string(),
                    required: false,
                };
            }
        }
    }

    for dir in extra_dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return CheckResult {
                name,
                status: CheckStatus::Ok,
                detail: candidate.display().to_string(),
                required: false,
            };
        }
    }

    let detail = if extra_dirs.is_empty() {
        format!("{name} not found in $PATH")
    } else {
        let extras: Vec<String> = extra_dirs.iter().map(|d| d.display().to_string()).collect();
        format!("{name} not found in $PATH or {}", extras.join(", "))
    };

    CheckResult {
        name,
        status: CheckStatus::Warn,
        detail,
        required: false,
    }
}

fn check_command_in_path(name: &'static str, extra_dirs: &[&Path]) -> CheckResult {
    let path_env = std::env::var_os("PATH");
    check_command_in_dirs(name, path_env.as_deref(), extra_dirs)
}

fn check_helper_binary(name: &'static str, env_var: &str, required: bool) -> CheckResult {
    match crate::resolve_binary(name, None, env_var) {
        Ok(path) => CheckResult {
            name,
            status: CheckStatus::Ok,
            detail: path.display().to_string(),
            required,
        },
        Err(err) => CheckResult {
            name,
            status: if required {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            detail: err.to_string(),
            required,
        },
    }
}

fn check_wayland_display_with(
    resolved: Result<PathBuf, crate::supervisor::SupervisorError>,
) -> CheckResult {
    match resolved {
        Ok(path) if path.exists() => CheckResult {
            name: "WAYLAND_DISPLAY",
            status: CheckStatus::Ok,
            detail: path.display().to_string(),
            required: false,
        },
        Ok(path) => CheckResult {
            name: "WAYLAND_DISPLAY",
            status: CheckStatus::Warn,
            detail: format!("socket `{}` does not exist (stale WAYLAND_DISPLAY?)", path.display()),
            required: false,
        },
        Err(err) => CheckResult {
            name: "WAYLAND_DISPLAY",
            status: CheckStatus::Warn,
            detail: err.to_string(),
            required: false,
        },
    }
}

fn check_wayland_display() -> CheckResult {
    check_wayland_display_with(crate::wayland_ctx::resolve_host_wayland_socket())
}

fn check_pipewire_socket_from(xdg_runtime_dir: Option<&OsStr>) -> CheckResult {
    let Some(runtime_dir) = xdg_runtime_dir.filter(|v| !v.is_empty()) else {
        return CheckResult {
            name: "pipewire",
            status: CheckStatus::Warn,
            detail: "XDG_RUNTIME_DIR is unset or empty".to_string(),
            required: false,
        };
    };

    let socket_path = PathBuf::from(runtime_dir).join("pipewire-0");
    if socket_path.exists() {
        CheckResult {
            name: "pipewire",
            status: CheckStatus::Ok,
            detail: socket_path.display().to_string(),
            required: false,
        }
    } else {
        CheckResult {
            name: "pipewire",
            status: CheckStatus::Warn,
            detail: format!(
                "{} not found (camera and screen-cast will be unavailable)",
                socket_path.display()
            ),
            required: false,
        }
    }
}

fn check_pipewire_socket() -> CheckResult {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
    check_pipewire_socket_from(runtime_dir.as_deref())
}

fn check_pulse_socket_with(
    resolved: Result<PathBuf, crate::supervisor::SupervisorError>,
) -> CheckResult {
    match resolved {
        Ok(path) if path.exists() => CheckResult {
            name: "pulseaudio",
            status: CheckStatus::Ok,
            detail: path.display().to_string(),
            required: false,
        },
        Ok(path) => CheckResult {
            name: "pulseaudio",
            status: CheckStatus::Warn,
            detail: format!(
                "{} not found (--audio / --microphone will be unavailable)",
                path.display()
            ),
            required: false,
        },
        Err(err) => CheckResult {
            name: "pulseaudio",
            status: CheckStatus::Warn,
            detail: format!("{err} (--audio / --microphone will be unavailable)"),
            required: false,
        },
    }
}

fn check_pulse_socket() -> CheckResult {
    check_pulse_socket_with(crate::audio_bridge::resolve_host_pulse_socket())
}

fn check_amdgpu_virtio_with(
    host_is_amdgpu: bool,
    bundle: Option<(&crate::amdgpu_virtio::AmdgpuVirtioBundle, crate::amdgpu_virtio::BundleHealth)>,
) -> CheckResult {
    use crate::amdgpu_virtio::BundleHealth;

    match bundle {
        Some((b, BundleHealth::Healthy)) => CheckResult {
            name: "amdgpu-virtio",
            status: CheckStatus::Ok,
            detail: format!("{} (ready for AMD --gpu-backend drm)", b.root.display()),
            required: false,
        },
        Some((b, BundleHealth::Incomplete { missing_files })) => {
            let first = missing_files
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            CheckResult {
                name: "amdgpu-virtio",
                status: CheckStatus::Warn,
                detail: format!(
                    "{} is incomplete (missing {} file(s), e.g. {}; re-run scripts/build-amdgpu-virtio.sh)",
                    b.root.display(),
                    missing_files.len(),
                    first
                ),
                required: false,
            }
        }
        Some((b, BundleHealth::Stale { missing_libs })) => CheckResult {
            name: "amdgpu-virtio",
            status: CheckStatus::Warn,
            detail: format!(
                "{} has missing shared libraries ({}; re-run scripts/build-amdgpu-virtio.sh)",
                b.root.display(),
                missing_libs.join(", ")
            ),
            required: false,
        },
        None if host_is_amdgpu => CheckResult {
            name: "amdgpu-virtio",
            status: CheckStatus::Warn,
            detail: "not installed (optional; run scripts/build-amdgpu-virtio.sh for AMD native context + VA-API HW video decode)".to_string(),
            required: false,
        },
        None => CheckResult {
            name: "amdgpu-virtio",
            status: CheckStatus::Ok,
            detail: "not needed (no amdgpu render node detected)".to_string(),
            required: false,
        },
    }
}

fn check_amdgpu_virtio() -> CheckResult {
    let host_is_amdgpu = crate::amdgpu_virtio::host_has_amdgpu();
    let discovered = crate::amdgpu_virtio::discover_bundle().map(|b| {
        let health = crate::amdgpu_virtio::check_bundle_health(&b);
        (b, health)
    });
    check_amdgpu_virtio_with(
        host_is_amdgpu,
        discovered.as_ref().map(|(b, h)| (b, h.clone())),
    )
}

fn check_venus_icd_with(
    host_icd_present: bool,
    bundle: Option<(&crate::venus_icd::VenusIcdBundle, crate::amdgpu_virtio::BundleHealth)>,
) -> CheckResult {
    use crate::amdgpu_virtio::BundleHealth;
    use crate::venus_icd::HOST_VENUS_ICD_PATH;

    if host_icd_present {
        return CheckResult {
            name: "venus-icd",
            status: CheckStatus::Ok,
            detail: format!("{HOST_VENUS_ICD_PATH} (host)"),
            required: false,
        };
    }

    match bundle {
        Some((b, BundleHealth::Healthy)) => CheckResult {
            name: "venus-icd",
            status: CheckStatus::Ok,
            detail: format!("{} (fallback bundle)", b.root.display()),
            required: false,
        },
        Some((b, BundleHealth::Incomplete { missing_files })) => {
            let first = missing_files
                .first()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            CheckResult {
                name: "venus-icd",
                status: CheckStatus::Warn,
                detail: format!(
                    "{} is incomplete (missing {} file(s), e.g. {}; run `microbox setup gpu`)",
                    b.root.display(),
                    missing_files.len(),
                    first
                ),
                required: false,
            }
        }
        Some((b, BundleHealth::Stale { missing_libs })) => CheckResult {
            name: "venus-icd",
            status: CheckStatus::Warn,
            detail: format!(
                "{} has missing shared libraries ({}; run `microbox setup gpu`)",
                b.root.display(),
                missing_libs.join(", ")
            ),
            required: false,
        },
        None => CheckResult {
            name: "venus-icd",
            status: CheckStatus::Warn,
            detail: format!(
                "{HOST_VENUS_ICD_PATH} not found (run `microbox setup gpu` or install mesa-vulkan-drivers for Venus GPU)"
            ),
            required: false,
        },
    }
}

fn check_venus_icd() -> CheckResult {
    if crate::venus_icd::host_has_venus_icd() {
        return check_venus_icd_with(true, None);
    }
    let discovered = crate::venus_icd::discover_bundle().map(|b| {
        let health = crate::venus_icd::check_bundle_health(&b);
        (b, health)
    });
    check_venus_icd_with(
        false,
        discovered.as_ref().map(|(b, h)| (b, h.clone())),
    )
}

pub fn doctor_exit_code(results: &[CheckResult]) -> i32 {
    if results
        .iter()
        .any(|r| r.required && r.status == CheckStatus::Fail)
    {
        1
    } else {
        0
    }
}

pub fn format_doctor_report(results: &[CheckResult]) -> String {
    let mut out = String::new();
    let mut ok_count = 0usize;
    let mut warn_count = 0usize;
    let mut fail_count = 0usize;

    for r in results {
        let tag = match r.status {
            CheckStatus::Ok => {
                ok_count += 1;
                "[ok]  "
            }
            CheckStatus::Warn => {
                warn_count += 1;
                "[warn]"
            }
            CheckStatus::Fail => {
                fail_count += 1;
                "[fail]"
            }
        };
        let _ = writeln!(out, "{tag} {}: {}", r.name, r.detail);
    }

    let status_summary = if doctor_exit_code(results) == 0 {
        "required checks passed"
    } else {
        "missing required prerequisites"
    };
    let _ = writeln!(
        out,
        "\nSummary: {status_summary} ({ok_count} ok, {warn_count} warn, {fail_count} fail)"
    );
    out
}

pub fn run_doctor() -> i32 {
    let sbin_dirs = [Path::new("/usr/sbin"), Path::new("/sbin")];
    let results = vec![
        check_kvm(),
        check_libkrunfw(),
        check_helper_binary("microbox-vmm", "MICROBOX_VMM", true),
        check_helper_binary("microbox-init", "MICROBOX_INIT", true),
        check_helper_binary("microbox-wl-proxy", "MICROBOX_WL_PROXY", false),
        check_helper_binary("microbox-portal", "MICROBOX_PORTAL", false),
        check_helper_binary("microbox-xwm", "MICROBOX_XWM", false),
        check_helper_binary("microbox-pw-proxy", "MICROBOX_PW_PROXY", false),
        check_command_in_path("pasta", &[]),
        check_command_in_path("passt", &[]),
        check_command_in_path("nft", &sbin_dirs),
        check_command_in_path("unshare", &[]),
        check_command_in_path("dbus-daemon", &[]),
        check_command_in_path("Xwayland", &[]),
        check_command_in_path("zenity", &[]),
        check_command_in_path("xdg-open", &[]),
        check_wayland_display(),
        check_pipewire_socket(),
        check_pulse_socket(),
        check_amdgpu_virtio(),
        check_venus_icd(),
    ];

    print!("{}", format_doctor_report(&results));
    doctor_exit_code(&results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_doctor_report_and_exit_code_distinguish_required_and_optional() {
        let ok_and_warn = vec![
            CheckResult {
                name: "/dev/kvm",
                status: CheckStatus::Ok,
                detail: "read/write access ok".to_string(),
                required: true,
            },
            CheckResult {
                name: "pasta",
                status: CheckStatus::Warn,
                detail: "pasta not found in $PATH".to_string(),
                required: false,
            },
        ];

        assert_eq!(doctor_exit_code(&ok_and_warn), 0);
        let report = format_doctor_report(&ok_and_warn);
        assert!(report.contains("[ok]   /dev/kvm: read/write access ok"));
        assert!(report.contains("[warn] pasta: pasta not found in $PATH"));
        assert!(report.contains("1 ok, 1 warn, 0 fail"));

        let with_required_fail = vec![
            CheckResult {
                name: "/dev/kvm",
                status: CheckStatus::Fail,
                detail: "/dev/kvm not found".to_string(),
                required: true,
            },
            CheckResult {
                name: "zenity",
                status: CheckStatus::Warn,
                detail: "zenity not found in $PATH".to_string(),
                required: false,
            },
        ];

        assert_eq!(doctor_exit_code(&with_required_fail), 1);
        let fail_report = format_doctor_report(&with_required_fail);
        assert!(fail_report.contains("[fail] /dev/kvm: /dev/kvm not found"));
        assert!(fail_report.contains("[warn] zenity: zenity not found in $PATH"));
        assert!(fail_report.contains("0 ok, 1 warn, 1 fail"));
    }

    #[test]
    fn check_command_in_dirs_finds_executable_in_extra_sbin() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-doctor-cmd-{}-{nanos}",
            std::process::id()
        ));
        let bin_dir = root.join("bin");
        let sbin_dir = root.join("sbin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&sbin_dir).unwrap();

        // Non-executable file in $PATH should be ignored.
        let non_exec = bin_dir.join("nft");
        fs::write(&non_exec, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

        // Executable file in extra sbin dir should be found.
        let sbin_nft = sbin_dir.join("nft");
        fs::write(&sbin_nft, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&sbin_nft, fs::Permissions::from_mode(0o755)).unwrap();

        let res = check_command_in_dirs("nft", Some(bin_dir.as_os_str()), &[&sbin_dir]);
        assert_eq!(res.status, CheckStatus::Ok);
        assert_eq!(res.detail, sbin_nft.display().to_string());
        assert!(!res.required);

        let missing = check_command_in_dirs("nft", Some(bin_dir.as_os_str()), &[]);
        assert_eq!(missing.status, CheckStatus::Warn);
        assert!(!missing.required);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn check_wayland_display_warns_when_socket_is_missing() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-doctor-wl-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();

        let missing_sock = root.join("wayland-99");
        let warn_res = check_wayland_display_with(Ok(missing_sock.clone()));
        assert_eq!(warn_res.status, CheckStatus::Warn);
        assert!(warn_res.detail.contains(&missing_sock.display().to_string()));

        let present_sock = root.join("wayland-0");
        fs::write(&present_sock, b"").unwrap();
        let ok_res = check_wayland_display_with(Ok(present_sock.clone()));
        assert_eq!(ok_res.status, CheckStatus::Ok);
        assert_eq!(ok_res.detail, present_sock.display().to_string());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn check_pulse_socket_and_libkrunfw_format_cleanly() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "microbox-doctor-pulse-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();

        let missing_pulse = root.join("pulse-native");
        let warn_missing = check_pulse_socket_with(Ok(missing_pulse.clone()));
        assert_eq!(warn_missing.name, "pulseaudio");
        assert_eq!(warn_missing.status, CheckStatus::Warn);
        assert!(!warn_missing.required);
        assert!(warn_missing.detail.contains("--audio"));
        assert!(warn_missing.detail.contains("--microphone"));

        let warn_err = check_pulse_socket_with(Err(crate::supervisor::SupervisorError::Protocol(
            "PULSE_SERVER and XDG_RUNTIME_DIR are unset or empty".to_string(),
        )));
        assert_eq!(warn_err.status, CheckStatus::Warn);
        assert!(warn_err.detail.contains("--audio"));

        let present_pulse = root.join("native");
        fs::write(&present_pulse, b"").unwrap();
        let ok_pulse = check_pulse_socket_with(Ok(present_pulse.clone()));
        assert_eq!(ok_pulse.status, CheckStatus::Ok);
        assert_eq!(ok_pulse.detail, present_pulse.display().to_string());

        let libkrunfw_res = check_libkrunfw();
        assert_eq!(libkrunfw_res.name, "libkrunfw.so.6");
        assert!(libkrunfw_res.required);
        assert!(matches!(
            libkrunfw_res.status,
            CheckStatus::Ok | CheckStatus::Fail
        ));

        let report = format_doctor_report(&[
            CheckResult {
                name: "libkrunfw.so.6",
                status: CheckStatus::Fail,
                detail: "libkrunfw.so.6 not found (run scripts/build-libkrunfw6.sh or scripts/build-libkrunfw-tiny.sh)".to_string(),
                required: true,
            },
            ok_pulse,
            warn_missing,
        ]);
        assert!(report.contains("[fail] libkrunfw.so.6:"));
        assert!(report.contains("[ok]   pulseaudio:"));
        assert!(report.contains("[warn] pulseaudio:"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn check_amdgpu_virtio_with_covers_healthy_incomplete_stale_missing_amd_and_non_amd() {
        use crate::amdgpu_virtio::{AmdgpuVirtioBundle, BundleHealth};

        let bundle = AmdgpuVirtioBundle {
            root: PathBuf::from("/opt/amdgpu-virtio"),
            virglrenderer_lib_dir: PathBuf::from("/opt/amdgpu-virtio/virglrenderer"),
            mesa_dir: PathBuf::from("/opt/amdgpu-virtio/mesa"),
        };

        let healthy = check_amdgpu_virtio_with(true, Some((&bundle, BundleHealth::Healthy)));
        assert_eq!(healthy.name, "amdgpu-virtio");
        assert!(!healthy.required);
        assert_eq!(healthy.status, CheckStatus::Ok);
        assert!(healthy.detail.contains("/opt/amdgpu-virtio"));
        assert!(healthy.detail.contains("--gpu-backend drm"));

        let incomplete = check_amdgpu_virtio_with(
            true,
            Some((
                &bundle,
                BundleHealth::Incomplete {
                    missing_files: vec![
                        PathBuf::from("mesa/lib64/libvulkan_radeon.so"),
                        PathBuf::from("mesa/lib64/gbm/dri_gbm.so"),
                    ],
                },
            )),
        );
        assert_eq!(incomplete.name, "amdgpu-virtio");
        assert!(!incomplete.required);
        assert_eq!(incomplete.status, CheckStatus::Warn);
        assert!(incomplete.detail.contains("/opt/amdgpu-virtio"));
        assert!(incomplete.detail.contains("2"));
        assert!(incomplete.detail.contains("mesa/lib64/libvulkan_radeon.so"));
        assert!(incomplete.detail.contains("scripts/build-amdgpu-virtio.sh"));

        let stale = check_amdgpu_virtio_with(
            true,
            Some((
                &bundle,
                BundleHealth::Stale {
                    missing_libs: vec![
                        "libLLVM.so.23.1".to_string(),
                        "libdrm_amdgpu.so.1".to_string(),
                    ],
                },
            )),
        );
        assert_eq!(stale.name, "amdgpu-virtio");
        assert!(!stale.required);
        assert_eq!(stale.status, CheckStatus::Warn);
        assert!(stale.detail.contains("/opt/amdgpu-virtio"));
        assert!(stale.detail.contains("libLLVM.so.23.1, libdrm_amdgpu.so.1"));
        assert!(stale.detail.contains("scripts/build-amdgpu-virtio.sh"));

        let missing_amd = check_amdgpu_virtio_with(true, None);
        assert_eq!(missing_amd.name, "amdgpu-virtio");
        assert!(!missing_amd.required);
        assert_eq!(missing_amd.status, CheckStatus::Warn);
        assert!(missing_amd.detail.contains("scripts/build-amdgpu-virtio.sh"));

        let missing_non_amd = check_amdgpu_virtio_with(false, None);
        assert_eq!(missing_non_amd.name, "amdgpu-virtio");
        assert!(!missing_non_amd.required);
        assert_eq!(missing_non_amd.status, CheckStatus::Ok);
        assert!(missing_non_amd.detail.contains("not needed"));
    }

    #[test]
    fn check_venus_icd_with_covers_host_healthy_incomplete_stale_and_missing() {
        use crate::amdgpu_virtio::BundleHealth;
        use crate::venus_icd::{HOST_VENUS_ICD_PATH, VenusIcdBundle};

        let bundle = VenusIcdBundle {
            root: PathBuf::from("/home/user/.local/share/microbox/venus-icd"),
        };

        let host = check_venus_icd_with(true, None);
        assert_eq!(host.name, "venus-icd");
        assert!(!host.required);
        assert_eq!(host.status, CheckStatus::Ok);
        assert!(host.detail.contains(HOST_VENUS_ICD_PATH));
        assert!(host.detail.contains("(host)"));

        let healthy = check_venus_icd_with(false, Some((&bundle, BundleHealth::Healthy)));
        assert_eq!(healthy.name, "venus-icd");
        assert!(!healthy.required);
        assert_eq!(healthy.status, CheckStatus::Ok);
        assert!(healthy.detail.contains(&bundle.root.display().to_string()));
        assert!(healthy.detail.contains("(fallback bundle)"));

        let incomplete = check_venus_icd_with(
            false,
            Some((
                &bundle,
                BundleHealth::Incomplete {
                    missing_files: vec![PathBuf::from("virtio_icd.guest.json")],
                },
            )),
        );
        assert_eq!(incomplete.name, "venus-icd");
        assert!(!incomplete.required);
        assert_eq!(incomplete.status, CheckStatus::Warn);
        assert!(incomplete.detail.contains("virtio_icd.guest.json"));
        assert!(incomplete.detail.contains("microbox setup gpu"));

        let stale = check_venus_icd_with(
            false,
            Some((
                &bundle,
                BundleHealth::Stale {
                    missing_libs: vec!["libvulkan.so.1".to_string()],
                },
            )),
        );
        assert_eq!(stale.name, "venus-icd");
        assert!(!stale.required);
        assert_eq!(stale.status, CheckStatus::Warn);
        assert!(stale.detail.contains("libvulkan.so.1"));
        assert!(stale.detail.contains("microbox setup gpu"));

        let missing = check_venus_icd_with(false, None);
        assert_eq!(missing.name, "venus-icd");
        assert!(!missing.required);
        assert_eq!(missing.status, CheckStatus::Warn);
        assert!(missing.detail.contains(HOST_VENUS_ICD_PATH));
        assert!(missing.detail.contains("microbox setup gpu"));
    }
}
