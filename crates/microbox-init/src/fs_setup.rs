use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{self as unix_fs, PermissionsExt};
use std::path::{Component, Path};

use microbox_core::{
    FlatpakExtensionMount, GUEST_DBUS_SOCKET, GUEST_FONTCONFIG_FILE, GUEST_PULSE_CLIENT_CONF,
    GUEST_PULSE_SOCKET, GUEST_SHIM_BIN_DIR, GUEST_THEME_JSON_PATH, GUEST_USER_SHARE_DIR,
    GUEST_WAYLAND_DISPLAY, GUEST_XDG_RUNTIME_DIR, GpuBackend, GuestLaunchConfig, GuestMount,
    GuestNetworkConfig, RootfsMode, SANDBOX_HOME, SANDBOX_USER, ThemeSnapshot,
};

use crate::net::render_resolv_conf_for_network;

pub const FEDORA_CA_BUNDLE: &str = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";

const FLATPAK_CA_BUNDLE: &str = "/usr/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";

pub const CA_BUNDLE_CANDIDATES: &[&str] = &[
    FLATPAK_CA_BUNDLE,                    // Flatpak runtime
    FEDORA_CA_BUNDLE,                     // Fedora / RHEL
    "/etc/ssl/certs/ca-certificates.crt", // Debian / Ubuntu / Alpine / Arch
    "/etc/ssl/ca-bundle.pem",             // openSUSE
    "/etc/pki/tls/certs/ca-bundle.crt",   // Legacy RHEL / Fedora
];

pub const CA_DIR_CANDIDATES: &[&str] = &["/etc/ssl/certs", "/etc/pki/tls/certs"];

/// Detects the first existing CA bundle path under `root`, falling back to `FEDORA_CA_BUNDLE`.
pub fn detect_ssl_cert_file_in(root: &Path) -> &'static str {
    CA_BUNDLE_CANDIDATES
        .iter()
        .copied()
        .find(|candidate| root.join(candidate.trim_start_matches('/')).is_file())
        .unwrap_or(FEDORA_CA_BUNDLE)
}

/// Detects the first existing CA certificate directory under `root`.
pub fn detect_ssl_cert_dir_in(root: &Path) -> Option<&'static str> {
    CA_DIR_CANDIDATES
        .iter()
        .copied()
        .find(|candidate| root.join(candidate.trim_start_matches('/')).is_dir())
}
#[cfg(target_arch = "aarch64")]
const FLATPAK_VENUS_VK_ICD: &str =
    "/usr/lib/aarch64-linux-gnu/GL/default/vulkan/icd.d/virtio_icd.aarch64.json";
#[cfg(not(target_arch = "aarch64"))]
const FLATPAK_VENUS_VK_ICD: &str =
    "/usr/lib/x86_64-linux-gnu/GL/default/vulkan/icd.d/virtio_icd.x86_64.json";
const FLATPAK_FONTS_DIR: &str = "/usr/etc/fonts";
#[cfg(target_arch = "aarch64")]
const FLATPAK_GL_PARENT: &str = "/usr/lib/aarch64-linux-gnu/GL";
#[cfg(not(target_arch = "aarch64"))]
const FLATPAK_GL_PARENT: &str = "/usr/lib/x86_64-linux-gnu/GL";

pub(crate) const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
#[cfg(target_arch = "aarch64")]
pub(crate) const VENUS_VK_ICD: &str = "/usr/share/vulkan/icd.d/virtio_icd.aarch64.json";
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const VENUS_VK_ICD: &str = "/usr/share/vulkan/icd.d/virtio_icd.x86_64.json";
const DEFAULT_TERM: &str = "xterm-256color";

/// Renders a minimal `/etc/passwd` containing `root` and the sandbox user.
pub fn render_passwd(user: &str, uid: u32, gid: u32, home: &str) -> String {
    format!("root:x:0:0:root:/root:/bin/sh\n{user}:x:{uid}:{gid}:{user}:{home}:/bin/sh\n")
}

/// Renders a minimal `/etc/group` containing `root` and the sandbox group.
pub fn render_group(user: &str, gid: u32) -> String {
    format!("root:x:0:\n{user}:x:{gid}:\n")
}

/// Renders `/etc/hosts` mapping localhost to the guest hostname.
pub fn render_hosts(hostname: &str) -> String {
    format!("127.0.0.1 localhost {hostname}\n::1 localhost {hostname}\n")
}

/// Renders `/etc/nsswitch.conf` for local file passwd/group and hosts resolution.
pub fn render_nsswitch() -> &'static str {
    "passwd: files\ngroup: files\nhosts: files dns\n"
}

fn sanitize_guest_theme_str(s: &str) -> Option<&str> {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c == '\0' || c == '\r' || c == '\n' || c.is_control())
    {
        return None;
    }
    Some(trimmed)
}

/// Renders a `[Settings]` INI file for `/etc/gtk-3.0/settings.ini` and `/etc/gtk-4.0/settings.ini`.
pub fn render_gtk_settings_ini(theme: &ThemeSnapshot) -> String {
    use std::fmt::Write;

    let mut out = String::from("[Settings]\n");
    let dark = u8::from(theme.prefer_dark);
    let _ = writeln!(out, "gtk-application-prefer-dark-theme={dark}");
    if let Some(gtk_theme) = theme.gtk_theme.as_deref().and_then(sanitize_guest_theme_str) {
        let _ = writeln!(out, "gtk-theme-name={gtk_theme}");
    }
    if let Some(icon_theme) = theme.icon_theme.as_deref().and_then(sanitize_guest_theme_str) {
        let _ = writeln!(out, "gtk-icon-theme-name={icon_theme}");
    }
    if let Some(cursor_theme) = theme
        .cursor_theme
        .as_deref()
        .and_then(sanitize_guest_theme_str)
    {
        let _ = writeln!(out, "gtk-cursor-theme-name={cursor_theme}");
    }
    if let Some(cursor_size) = theme.cursor_size.filter(|&n| (1..=256).contains(&n)) {
        let _ = writeln!(out, "gtk-cursor-theme-size={cursor_size}");
    }
    if let Some(font_name) = theme.font_name.as_deref().and_then(sanitize_guest_theme_str) {
        let _ = writeln!(out, "gtk-font-name={font_name}");
    }
    out
}

/// Builds the child process environment with sandbox defaults plus `cfg.env` overrides.
pub fn build_child_env(cfg: &GuestLaunchConfig) -> Vec<(String, String)> {
    let dbus_portal_enabled = cfg.wayland || cfg.open_uri || cfg.notifications || cfg.file_chooser;
    let default_path = if cfg.open_uri {
        format!("{GUEST_SHIM_BIN_DIR}:{DEFAULT_PATH}")
    } else {
        DEFAULT_PATH.to_string()
    };

    let mut env = BTreeMap::new();
    env.insert("HOME".to_string(), SANDBOX_HOME.to_string());
    env.insert(
        "XDG_CONFIG_HOME".to_string(),
        format!("{SANDBOX_HOME}/.config"),
    );
    env.insert(
        "XDG_DATA_HOME".to_string(),
        format!("{SANDBOX_HOME}/.local/share"),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        format!("{SANDBOX_HOME}/.cache"),
    );
    env.insert(
        "XDG_STATE_HOME".to_string(),
        format!("{SANDBOX_HOME}/.local/state"),
    );
    env.insert("USER".to_string(), SANDBOX_USER.to_string());
    env.insert("LOGNAME".to_string(), SANDBOX_USER.to_string());
    env.insert("PATH".to_string(), default_path);
    env.insert("TERM".to_string(), DEFAULT_TERM.to_string());
    let root = Path::new("/");
    env.insert(
        "SSL_CERT_FILE".to_string(),
        detect_ssl_cert_file_in(root).to_string(),
    );
    if let Some(ssl_cert_dir) = detect_ssl_cert_dir_in(root) {
        env.insert("SSL_CERT_DIR".to_string(), ssl_cert_dir.to_string());
    }
    env.insert("APPIMAGE_EXTRACT_AND_RUN".to_string(), "1".to_string());
    env.insert(
        "LANG".to_string(),
        cfg.host_lang
            .clone()
            .unwrap_or_else(|| "C.UTF-8".to_string()),
    );
    if let Some(ref desktop) = cfg.host_current_desktop {
        env.insert("XDG_CURRENT_DESKTOP".to_string(), desktop.clone());
    }

    if let GuestNetworkConfig::AllowlistProxy { listen_port, .. } = cfg.network {
        let proxy_url = format!("http://127.0.0.1:{listen_port}");
        env.insert("HTTP_PROXY".to_string(), proxy_url.clone());
        env.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
        env.insert("http_proxy".to_string(), proxy_url.clone());
        env.insert("https_proxy".to_string(), proxy_url);
        env.insert("NO_PROXY".to_string(), "localhost,127.0.0.1".to_string());
        env.insert("no_proxy".to_string(), "localhost,127.0.0.1".to_string());
    }

    if cfg.wayland || cfg.audio || dbus_portal_enabled {
        env.insert(
            "XDG_RUNTIME_DIR".to_string(),
            GUEST_XDG_RUNTIME_DIR.to_string(),
        );
    }

    if cfg.wayland {
        env.insert(
            "WAYLAND_DISPLAY".to_string(),
            GUEST_WAYLAND_DISPLAY.to_string(),
        );
        env.insert("XDG_SESSION_TYPE".to_string(), "wayland".to_string());
        env.insert("GDK_BACKEND".to_string(), "wayland,x11,*".to_string());
        env.insert("QT_QPA_PLATFORM".to_string(), "wayland;xcb".to_string());
        env.insert("SDL_VIDEODRIVER".to_string(), "wayland,x11".to_string());
        env.insert("MOZ_ENABLE_WAYLAND".to_string(), "1".to_string());
        env.insert(
            "ELECTRON_OZONE_PLATFORM_HINT".to_string(),
            "auto".to_string(),
        );
        env.insert("CLUTTER_BACKEND".to_string(), "wayland".to_string());
    }

    if cfg.audio {
        env.insert(
            "PULSE_SERVER".to_string(),
            format!("unix:{GUEST_PULSE_SOCKET}"),
        );
        env.insert(
            "PULSE_CLIENTCONFIG".to_string(),
            GUEST_PULSE_CLIENT_CONF.to_string(),
        );
    }

    if dbus_portal_enabled {
        env.insert(
            "DBUS_SESSION_BUS_ADDRESS".to_string(),
            format!("unix:path={GUEST_DBUS_SOCKET}"),
        );
        env.insert(
            "QT_QPA_PLATFORMTHEME".to_string(),
            "xdgdesktopportal".to_string(),
        );
    }

    if cfg.open_uri || cfg.file_chooser {
        env.insert("GTK_USE_PORTAL".to_string(), "1".to_string());
    }

    if cfg.gpu && cfg.gpu_backend == GpuBackend::Venus {
        env.insert(
            "MESA_LOADER_DRIVER_OVERRIDE".to_string(),
            "zink".to_string(),
        );
        if Path::new(VENUS_VK_ICD).is_file() {
            env.insert("VK_DRIVER_FILES".to_string(), VENUS_VK_ICD.to_string());
        } else if Path::new(FLATPAK_VENUS_VK_ICD).is_file() {
            env.insert(
                "VK_DRIVER_FILES".to_string(),
                FLATPAK_VENUS_VK_ICD.to_string(),
            );
        }
    }

    if let Some(ref theme) = cfg.theme {
        if let Some(gtk_theme) = theme.gtk_theme.as_deref().and_then(sanitize_guest_theme_str) {
            let value = if theme.prefer_dark
                && !gtk_theme.contains(':')
                && !gtk_theme.ends_with("-dark")
                && !gtk_theme.ends_with("-Dark")
            {
                format!("{gtk_theme}:dark")
            } else {
                gtk_theme.to_string()
            };
            env.insert("GTK_THEME".to_string(), value);
        }
        if let Some(cursor_theme) = theme
            .cursor_theme
            .as_deref()
            .and_then(sanitize_guest_theme_str)
        {
            env.insert("XCURSOR_THEME".to_string(), cursor_theme.to_string());
        }
        if let Some(cursor_size) = theme.cursor_size.filter(|&n| (1..=256).contains(&n)) {
            env.insert("XCURSOR_SIZE".to_string(), cursor_size.to_string());
        }
    }

    if cfg.user_themes || cfg.user_fonts {
        env.insert(
            "XDG_DATA_DIRS".to_string(),
            format!("{GUEST_USER_SHARE_DIR}:/usr/local/share:/usr/share"),
        );
    }

    if cfg.user_fonts {
        env.insert(
            "FONTCONFIG_FILE".to_string(),
            GUEST_FONTCONFIG_FILE.to_string(),
        );
    }

    if cfg.xwayland {
        env.insert("DISPLAY".to_string(), ":0".to_string());
    }

    for (key, value) in &cfg.env {
        env.insert(key.clone(), value.clone());
    }

    env.into_iter().collect()
}

/// Converts a UTF-8 string into a `CString` for syscalls.
pub(crate) fn to_cstring(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Converts an OS `Path` into a `CString` for syscalls.
pub(crate) fn path_to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn mount_fs(
    source: &str,
    target: &Path,
    fstype: &str,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let src_c = to_cstring(source)?;
    let tgt_c = path_to_cstring(target)?;
    let fs_c = to_cstring(fstype)?;
    let data_c = data.map(to_cstring).transpose()?;
    let data_ptr = data_c
        .as_ref()
        .map_or(std::ptr::null(), |c| c.as_ptr().cast());

    let rc = unsafe {
        libc::mount(
            src_c.as_ptr(),
            tgt_c.as_ptr(),
            fs_c.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("mount {source} ({fstype}) at {}: {err}", target.display()),
        ));
    }
    Ok(())
}

fn setup_flatpak_gl_parent(gl_parent: &Path) -> io::Result<()> {
    if !gl_parent.is_dir() {
        fs::create_dir_all(gl_parent)?;
    }
    mount_fs("tmpfs", gl_parent, "tmpfs", 0, Some("size=1M,mode=0755"))?;
    fs::create_dir_all(gl_parent.join("default"))?;
    for entry in ["lib", "glvnd", "share", "vulkan"] {
        let _ = unix_fs::symlink(format!("default/{entry}"), gl_parent.join(entry));
    }
    Ok(())
}

fn mount_flatpak_ext_virtiofs(tag: &str, target: &Path) {
    if let Err(err) = mount_fs(
        tag,
        target,
        "virtiofs",
        libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID,
        None,
    ) {
        eprintln!(
            "microbox-init: warning: failed to mount flatpak extension `{tag}` at `{}`: {err}",
            target.display()
        );
    }
}

fn mount_flatpak_extensions(extensions: &[FlatpakExtensionMount]) {
    const THEMES_DIR: &str = "/newroot/usr/share/runtime/share/themes";
    let mut themes_tmpfs_mounted = false;

    for ext in extensions {
        let mut comps = ext.guest_rel_dir.components();
        if comps.next().is_none()
            || !ext
                .guest_rel_dir
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            eprintln!(
                "microbox-init: warning: ignoring invalid flatpak extension directory `{}`",
                ext.guest_rel_dir.display()
            );
            continue;
        }
        let base = if ext.mount_under_app {
            "/newroot/app"
        } else {
            "/newroot/usr"
        };
        let target = Path::new(base).join(&ext.guest_rel_dir);

        if ext.is_gl_dir {
            if target.is_dir() {
                if let Err(err) = setup_flatpak_gl_parent(&target) {
                    eprintln!(
                        "microbox-init: warning: failed to setup flatpak GL dir `{}`: {err}",
                        target.display()
                    );
                    continue;
                }
                mount_flatpak_ext_virtiofs(&ext.tag, &target.join("default"));
            }
        } else if !ext.mount_under_app
            && ext.guest_rel_dir.starts_with("share/runtime/share/themes")
        {
            let themes_dir = Path::new(THEMES_DIR);
            if !themes_tmpfs_mounted && themes_dir.is_dir() {
                match mount_fs("tmpfs", themes_dir, "tmpfs", 0, Some("size=1M,mode=0755")) {
                    Ok(()) => themes_tmpfs_mounted = true,
                    Err(err) => {
                        eprintln!(
                            "microbox-init: warning: failed to mount tmpfs at `{}`: {err}",
                            themes_dir.display()
                        );
                    }
                }
            }
            if themes_tmpfs_mounted {
                if let Err(err) = fs::create_dir_all(&target) {
                    eprintln!(
                        "microbox-init: warning: failed to create flatpak theme dir `{}`: {err}",
                        target.display()
                    );
                } else {
                    mount_flatpak_ext_virtiofs(&ext.tag, &target);
                }
            }
        } else if target.is_dir() {
            mount_flatpak_ext_virtiofs(&ext.tag, &target);
        }
    }
}

fn mount_guest_shares_filtered(mounts: &[GuestMount], run_targets: bool) -> io::Result<()> {
    let newroot = Path::new("/newroot");
    let mut mounted_gl_tmpfs = false;
    for m in mounts {
        if m.target.starts_with("/run") != run_targets {
            continue;
        }
        let rel = m.target.strip_prefix("/").unwrap_or(&m.target);
        let target = newroot.join(rel);
        if m.target.starts_with(FLATPAK_GL_PARENT)
            && m.target != Path::new(FLATPAK_GL_PARENT)
            && !mounted_gl_tmpfs
        {
            let gl_parent = newroot.join(FLATPAK_GL_PARENT.trim_start_matches('/'));
            setup_flatpak_gl_parent(&gl_parent)?;
            mounted_gl_tmpfs = true;
        }
        if !target.is_dir() {
            fs::create_dir_all(&target)?;
        }
        let mut flags: libc::c_ulong = 0;
        if m.read_only {
            flags |= libc::MS_RDONLY;
        }
        if m.nosuid {
            flags |= libc::MS_NOSUID;
        }
        mount_fs(&m.tag, &target, "virtiofs", flags, None)?;
    }
    Ok(())
}

fn mount_guest_shares(mounts: &[GuestMount]) -> io::Result<()> {
    mount_guest_shares_filtered(mounts, false)
}

/// Mounts virtiofs shares targeting `/run/...` after `/newroot/run` tmpfs is mounted.
pub fn mount_run_guest_shares(mounts: &[GuestMount]) -> io::Result<()> {
    mount_guest_shares_filtered(mounts, true)
}

pub(crate) fn write_mode(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    fs::write(path, contents)?;
    fs::set_permissions(path, Permissions::from_mode(mode))
}

/// Stages the static `microbox-wl-proxy` binary into `/newroot/run/microbox-wl-proxy` (`0o755`).
pub fn stage_wl_proxy_binary(wl_proxy_bytes: &[u8]) -> io::Result<()> {
    write_mode(
        Path::new("/newroot/run/microbox-wl-proxy"),
        wl_proxy_bytes,
        0o755,
    )
}

/// Stages the static `microbox-portal` binary into `/newroot/run/microbox-portal` (`0o755`).
pub fn stage_portal_binary(portal_bytes: &[u8]) -> io::Result<()> {
    write_mode(Path::new("/newroot/run/microbox-portal"), portal_bytes, 0o755)
}

/// Stages the static `microbox-xwm` binary into `/newroot/run/microbox-xwm` (`0o755`).
pub fn stage_xwm_binary(xwm_bytes: &[u8]) -> io::Result<()> {
    write_mode(Path::new("/newroot/run/microbox-xwm"), xwm_bytes, 0o755)
}

/// Stages the static `microbox-pw-proxy` binary into `/newroot/run/microbox-pw-proxy` (`0o755`).
pub fn stage_pw_proxy_binary(pw_proxy_bytes: &[u8]) -> io::Result<()> {
    write_mode(
        Path::new("/newroot/run/microbox-pw-proxy"),
        pw_proxy_bytes,
        0o755,
    )
}

/// Writes serialized `ThemeSnapshot` JSON to `/run/microbox-theme.json` (`0o644`).
pub fn write_theme_json(theme: &ThemeSnapshot) -> io::Result<()> {
    let bytes = serde_json::to_vec(theme).map_err(io::Error::other)?;
    write_mode(Path::new(GUEST_THEME_JSON_PATH), &bytes, 0o644)
}

/// Stages the multi-call `xdg-open` shim into `/newroot/run/microbox-bin/xdg-open` (`0o755`).
pub fn stage_xdg_open_shim(init_bytes: &[u8]) -> io::Result<()> {
    let shim_dir = Path::new("/newroot/run/microbox-bin");
    fs::create_dir_all(shim_dir)?;
    fs::set_permissions(shim_dir, Permissions::from_mode(0o755))?;
    write_mode(&shim_dir.join("xdg-open"), init_bytes, 0o755)
}

/// Writes PulseAudio client config disabling shared memory (`enable-shm = no`).
pub fn write_pulse_client_conf() -> io::Result<()> {
    write_mode(
        Path::new(GUEST_PULSE_CLIENT_CONF),
        b"enable-shm = no\n",
        0o644,
    )
}

/// Renders `/run/microbox-fonts.conf` including system `/etc/fonts/fonts.conf` plus `/run/microbox-user-share/fonts`.
pub fn render_user_fonts_conf() -> String {
    format!(
        "<?xml version=\"1.0\"?>\n\
         <!DOCTYPE fontconfig SYSTEM \"urn:fontconfig:fonts.dtd\">\n\
         <fontconfig>\n  \
           <include ignore_missing=\"yes\">/etc/fonts/fonts.conf</include>\n  \
           <dir>{GUEST_USER_SHARE_DIR}/fonts</dir>\n\
         </fontconfig>\n"
    )
}

/// Writes `/run/microbox-fonts.conf` (`0o644`).
pub fn write_user_fonts_conf() -> io::Result<()> {
    write_mode(
        Path::new(GUEST_FONTCONFIG_FILE),
        render_user_fonts_conf().as_bytes(),
        0o644,
    )
}

/// Writes `/run/host/font-dirs.xml` (`0o644`) stub for Flatpak fontconfig compatibility.
pub fn write_flatpak_font_dirs_stub() -> io::Result<()> {
    let host_dir = Path::new("/run/host");
    fs::create_dir_all(host_dir)?;
    fs::set_permissions(host_dir, Permissions::from_mode(0o755))?;
    write_mode(
        &host_dir.join("font-dirs.xml"),
        b"<?xml version=\"1.0\"?>\n<fontconfig></fontconfig>\n",
        0o644,
    )
}

/// Renders a standalone D-Bus session daemon config listening on `bus_socket`.
pub fn render_dbus_session_conf(bus_socket: &str) -> String {
    format!(
        "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN\"\n \
         \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
<busconfig>\n  \
  <type>session</type>\n  \
  <listen>unix:path={bus_socket}</listen>\n  \
  <auth>EXTERNAL</auth>\n  \
  <policy context=\"default\">\n    \
    <allow send_destination=\"*\" eavesdrop=\"true\"/>\n    \
    <allow eavesdrop=\"true\"/>\n    \
    <allow own=\"*\"/>\n  \
  </policy>\n\
</busconfig>\n"
    )
}

fn create_char_node(path: &Path, major: u32, minor: u32, mode: libc::mode_t) -> io::Result<()> {
    let path_c = path_to_cstring(path)?;
    let dev = libc::makedev(major, minor);
    let rc = unsafe { libc::mknod(path_c.as_ptr(), libc::S_IFCHR | mode, dev) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    }
    Ok(())
}

/// Sets up `/newroot` according to `cfg.rootfs_mode`, mounts all configured `virtiofs` shares,
/// and populates synthetic `/etc` files in `HostFiltered` mode.
pub fn setup_newroot(cfg: &GuestLaunchConfig, ld_so_cache: Option<&[u8]>) -> io::Result<()> {
    let newroot = Path::new("/newroot");

    match &cfg.rootfs_mode {
        RootfsMode::HostFiltered => {
            mount_fs("tmpfs", newroot, "tmpfs", 0, Some("size=256M,mode=0755"))?;

            for dir in [
                "usr",
                "etc",
                "etc/pki",
                "etc/pki/ca-trust",
                "etc/pki/tls",
                "etc/pki/tls/certs",
                "etc/ssl",
                "etc/ssl/certs",
                "etc/ca-certificates",
                "home",
                "home/sandbox",
                "proc",
                "sys",
                "dev",
                "tmp",
                "run",
                "var",
                "var/lib/dbus",
                "var/tmp",
                "oldroot",
            ] {
                fs::create_dir_all(newroot.join(dir))?;
            }
            fs::set_permissions(newroot.join("var/tmp"), Permissions::from_mode(0o1777))?;

            let home_c = path_to_cstring(&newroot.join("home/sandbox"))?;
            unsafe {
                let _ = libc::chown(
                    home_c.as_ptr(),
                    cfg.uid as libc::uid_t,
                    cfg.gid as libc::gid_t,
                );
            }

            for (link, target) in [
                ("bin", "usr/bin"),
                ("sbin", "usr/sbin"),
                ("lib", "usr/lib"),
                ("lib64", "usr/lib64"),
            ] {
                unix_fs::symlink(target, newroot.join(link))?;
            }

            mount_guest_shares(&cfg.mounts)?;
            mount_flatpak_extensions(&cfg.flatpak_extensions);

            let etc = newroot.join("etc");
            write_mode(
                &etc.join("passwd"),
                render_passwd(SANDBOX_USER, cfg.uid, cfg.gid, SANDBOX_HOME).as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("group"),
                render_group(SANDBOX_USER, cfg.gid).as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("hosts"),
                render_hosts(&cfg.hostname).as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("nsswitch.conf"),
                render_nsswitch().as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("resolv.conf"),
                render_resolv_conf_for_network(&cfg.network).as_bytes(),
                0o644,
            )?;
            write_mode(
                &etc.join("machine-id"),
                format!("{}\n", cfg.machine_id).as_bytes(),
                0o444,
            )?;
            unix_fs::symlink("/etc/machine-id", newroot.join("var/lib/dbus/machine-id"))?;
            if let Some(cache) = ld_so_cache {
                write_mode(&etc.join("ld.so.cache"), cache, 0o644)?;
            }

            let ca_bundle_target = detect_ssl_cert_file_in(newroot);
            for link_path in ["etc/ssl/cert.pem", "etc/pki/tls/cert.pem"] {
                unix_fs::symlink(ca_bundle_target, newroot.join(link_path))?;
            }
            if !cfg
                .mounts
                .iter()
                .any(|m| m.target == Path::new("/etc/ssl/certs"))
            {
                for link_path in [
                    "etc/ssl/certs/ca-bundle.crt",
                    "etc/ssl/certs/ca-certificates.crt",
                ] {
                    unix_fs::symlink(ca_bundle_target, newroot.join(link_path))?;
                }
            }

            if newroot.join("usr/etc/fonts").is_dir() && !newroot.join("etc/fonts").exists() {
                unix_fs::symlink(FLATPAK_FONTS_DIR, newroot.join("etc/fonts"))?;
            }
            if newroot.join("usr/lib/os-release").symlink_metadata().is_ok()
                && newroot.join("etc/os-release").symlink_metadata().is_err()
            {
                unix_fs::symlink("/usr/lib/os-release", etc.join("os-release"))?;
            }
            if let Some(ref app_id) = cfg.flatpak_app_id {
                write_mode(
                    &newroot.join(".flatpak-info"),
                    format!("[Application]\nname={app_id}\n").as_bytes(),
                    0o644,
                )?;
            }

            if let Some(ref tz) = cfg.timezone_link {
                unix_fs::symlink(tz, etc.join("localtime"))?;
            }

            if let Some(ref theme) = cfg.theme {
                let settings_ini = render_gtk_settings_ini(theme);
                for gtk_dir in ["gtk-3.0", "gtk-4.0"] {
                    let dir_path = etc.join(gtk_dir);
                    fs::create_dir_all(&dir_path)?;
                    write_mode(&dir_path.join("settings.ini"), settings_ini.as_bytes(), 0o644)?;
                }
            }
        }
        RootfsMode::Custom(_) => {
            mount_fs("rootfs", newroot, "virtiofs", 0, None)?;
            for dir in ["oldroot", "proc", "sys", "dev", "tmp", "run"] {
                fs::create_dir_all(newroot.join(dir))?;
            }
            mount_guest_shares(&cfg.mounts)?;
            mount_flatpak_extensions(&cfg.flatpak_extensions);
            let machine_id_path = newroot.join("etc/machine-id");
            if newroot.join("etc").is_dir() {
                let _ = fs::write(machine_id_path, format!("{}\n", cfg.machine_id));
            }
            if matches!(cfg.network, GuestNetworkConfig::StaticIpv4 { .. }) {
                let etc = newroot.join("etc");
                fs::create_dir_all(&etc)?;
                let resolv_path = etc.join("resolv.conf");
                if let Ok(meta) = fs::symlink_metadata(&resolv_path)
                    && meta.file_type().is_symlink()
                {
                    fs::remove_file(&resolv_path)?;
                }
                write_mode(
                    &resolv_path,
                    render_resolv_conf_for_network(&cfg.network).as_bytes(),
                    0o644,
                )?;
            }
        }
    }

    Ok(())
}

/// Mounts `/proc`, `/sys`, `/sys/fs/cgroup` (best-effort `cgroup2`), `/dev` (with `tmpfs` fallback), `/dev/pts`, `/tmp`, and `/run` under `/newroot`.
pub fn mount_virtual_filesystems() -> io::Result<()> {
    mount_fs(
        "proc",
        Path::new("/newroot/proc"),
        "proc",
        libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
        None,
    )?;
    mount_fs(
        "sysfs",
        Path::new("/newroot/sys"),
        "sysfs",
        libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
        None,
    )?;
    let _ = mount_fs(
        "cgroup2",
        Path::new("/newroot/sys/fs/cgroup"),
        "cgroup2",
        libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC,
        None,
    );

    if mount_fs("devtmpfs", Path::new("/newroot/dev"), "devtmpfs", 0, None).is_err() {
        mount_fs(
            "tmpfs",
            Path::new("/newroot/dev"),
            "tmpfs",
            libc::MS_NOSUID,
            Some("mode=0755"),
        )?;
        create_char_node(Path::new("/newroot/dev/null"), 1, 3, 0o666)?;
        create_char_node(Path::new("/newroot/dev/zero"), 1, 5, 0o666)?;
        create_char_node(Path::new("/newroot/dev/urandom"), 1, 9, 0o666)?;
        create_char_node(Path::new("/newroot/dev/tty"), 5, 0, 0o666)?;
        create_char_node(Path::new("/newroot/dev/console"), 5, 1, 0o600)?;
        create_char_node(Path::new("/newroot/dev/ptmx"), 5, 2, 0o666)?;
    }

    fs::create_dir_all("/newroot/dev/pts")?;
    mount_fs(
        "devpts",
        Path::new("/newroot/dev/pts"),
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        None,
    )?;

    fs::create_dir_all("/newroot/dev/shm")?;
    mount_fs(
        "tmpfs",
        Path::new("/newroot/dev/shm"),
        "tmpfs",
        libc::MS_NODEV | libc::MS_NOSUID,
        Some("mode=1777"),
    )?;

    mount_fs(
        "tmpfs",
        Path::new("/newroot/tmp"),
        "tmpfs",
        libc::MS_NODEV | libc::MS_NOSUID,
        Some("mode=1777"),
    )?;
    mount_fs(
        "tmpfs",
        Path::new("/newroot/run"),
        "tmpfs",
        libc::MS_NODEV | libc::MS_NOSUID,
        Some("mode=0755"),
    )?;

    Ok(())
}

/// Pivots the root filesystem to `/newroot` and detaches/removes `/oldroot`.
pub fn pivot_to_newroot() -> io::Result<()> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            c"/newroot".as_ptr(),
            c"/newroot/oldroot".as_ptr(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    std::env::set_current_dir("/")?;

    let umount_rc = unsafe { libc::umount2(c"/oldroot".as_ptr(), libc::MNT_DETACH) };
    if umount_rc < 0 {
        let err = io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOENT | libc::EEXIST)) {
            return Err(err);
        }
    }

    if let Err(err) = fs::remove_dir("/oldroot") {
        if err.kind() != io::ErrorKind::NotFound
            && !matches!(
                err.raw_os_error(),
                Some(libc::EEXIST | libc::ENOENT | libc::EBUSY)
            )
        {
            return Err(err);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use microbox_core::{ClipboardPolicy, SANDBOX_GID, SANDBOX_UID};

    use super::*;

    #[test]
    fn render_etc_files_and_child_env() {
        assert_eq!(
            render_passwd("sandbox", 1000, 1000, "/home/sandbox"),
            "root:x:0:0:root:/root:/bin/sh\nsandbox:x:1000:1000:sandbox:/home/sandbox:/bin/sh\n"
        );
        assert_eq!(
            render_group("sandbox", 1000),
            "root:x:0:\nsandbox:x:1000:\n"
        );
        assert_eq!(
            render_hosts("devbox"),
            "127.0.0.1 localhost devbox\n::1 localhost devbox\n"
        );
        assert_eq!(
            render_nsswitch(),
            "passwd: files\ngroup: files\nhosts: files dns\n"
        );

        let mut env = BTreeMap::new();
        env.insert("TERM".to_string(), "alacritty".to_string());
        env.insert("RUST_LOG".to_string(), "debug".to_string());

        let cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env,
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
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
            host_lang: Some("fr_FR.UTF-8".to_string()),
            host_current_desktop: Some("GNOME".to_string()),
            flatpak_extensions: Vec::new(),
            flatpak_app_id: None,
        };

        let built: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(built.get("HOME").map(String::as_str), Some(SANDBOX_HOME));
        assert_eq!(built.get("USER").map(String::as_str), Some(SANDBOX_USER));
        assert_eq!(built.get("LOGNAME").map(String::as_str), Some(SANDBOX_USER));
        assert_eq!(
            built.get("PATH").map(String::as_str),
            Some("/usr/local/bin:/usr/bin:/bin")
        );
        assert_eq!(built.get("TERM").map(String::as_str), Some("alacritty"));
        assert_eq!(
            built.get("SSL_CERT_FILE").map(String::as_str),
            Some(detect_ssl_cert_file_in(Path::new("/")))
        );
        assert_eq!(
            built.get("SSL_CERT_DIR").map(String::as_str),
            detect_ssl_cert_dir_in(Path::new("/"))
        );
        assert_eq!(built.get("RUST_LOG").map(String::as_str), Some("debug"));
        assert_eq!(built.get("LANG").map(String::as_str), Some("fr_FR.UTF-8"));
        assert_eq!(
            built.get("XDG_CURRENT_DESKTOP").map(String::as_str),
            Some("GNOME")
        );

        let mut default_cfg = cfg;
        default_cfg.env.clear();
        default_cfg.host_lang = None;
        default_cfg.host_current_desktop = None;
        let default_built: BTreeMap<String, String> =
            build_child_env(&default_cfg).into_iter().collect();
        assert_eq!(
            default_built.get("TERM").map(String::as_str),
            Some("xterm-256color")
        );
        assert_eq!(
            default_built.get("LANG").map(String::as_str),
            Some("C.UTF-8")
        );
        assert!(!default_built.contains_key("XDG_CURRENT_DESKTOP"));
    }

    #[test]
    fn build_child_env_sets_proxy_vars_in_allowlist_mode() {
        let mut overrides = BTreeMap::new();
        overrides.insert("HTTP_PROXY".to_string(), "http://custom:8080".to_string());

        let cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: overrides,
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
            session_mode: true,
            network: GuestNetworkConfig::AllowlistProxy {
                listen_port: 3128,
                vsock_port: 5001,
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
        };

        let built: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            built.get("HTTP_PROXY").map(String::as_str),
            Some("http://custom:8080")
        );
        assert_eq!(
            built.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
        assert_eq!(
            built.get("http_proxy").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
        assert_eq!(
            built.get("https_proxy").map(String::as_str),
            Some("http://127.0.0.1:3128")
        );
        assert_eq!(
            built.get("NO_PROXY").map(String::as_str),
            Some("localhost,127.0.0.1")
        );
        assert_eq!(
            built.get("no_proxy").map(String::as_str),
            Some("localhost,127.0.0.1")
        );
    }

    #[test]
    fn build_child_env_sets_wayland_vars_when_enabled() {
        let mut overrides = BTreeMap::new();
        overrides.insert("WAYLAND_DISPLAY".to_string(), "wayland-custom".to_string());
        overrides.insert("GDK_BACKEND".to_string(), "x11".to_string());
        overrides.insert("LANG".to_string(), "ja_JP.UTF-8".to_string());
        overrides.insert("XDG_CURRENT_DESKTOP".to_string(), "sway".to_string());

        let mut cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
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
            host_lang: Some("en_GB.UTF-8".to_string()),
            host_current_desktop: Some("KDE".to_string()),
            flatpak_extensions: Vec::new(),
            flatpak_app_id: None,
        };

        let disabled: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert!(!disabled.contains_key("XDG_RUNTIME_DIR"));
        assert!(!disabled.contains_key("WAYLAND_DISPLAY"));
        assert!(!disabled.contains_key("DBUS_SESSION_BUS_ADDRESS"));
        assert!(!disabled.contains_key("QT_QPA_PLATFORMTHEME"));
        assert!(!disabled.contains_key("GTK_USE_PORTAL"));
        for var in [
            "XDG_SESSION_TYPE",
            "GDK_BACKEND",
            "QT_QPA_PLATFORM",
            "SDL_VIDEODRIVER",
            "MOZ_ENABLE_WAYLAND",
            "ELECTRON_OZONE_PLATFORM_HINT",
            "CLUTTER_BACKEND",
        ] {
            assert!(!disabled.contains_key(var), "expected {var} omitted");
        }
        assert_eq!(
            disabled.get("LANG").map(String::as_str),
            Some("en_GB.UTF-8")
        );
        assert_eq!(
            disabled.get("XDG_CURRENT_DESKTOP").map(String::as_str),
            Some("KDE")
        );

        cfg.wayland = true;
        let enabled: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            enabled.get("XDG_RUNTIME_DIR").map(String::as_str),
            Some(GUEST_XDG_RUNTIME_DIR)
        );
        assert_eq!(
            enabled.get("WAYLAND_DISPLAY").map(String::as_str),
            Some(GUEST_WAYLAND_DISPLAY)
        );
        assert_eq!(
            enabled.get("DBUS_SESSION_BUS_ADDRESS").map(String::as_str),
            Some("unix:path=/run/user/1000/bus")
        );
        assert_eq!(
            enabled.get("QT_QPA_PLATFORMTHEME").map(String::as_str),
            Some("xdgdesktopportal")
        );
        assert!(!enabled.contains_key("GTK_USE_PORTAL"));
        assert_eq!(
            enabled.get("XDG_SESSION_TYPE").map(String::as_str),
            Some("wayland")
        );
        assert_eq!(
            enabled.get("GDK_BACKEND").map(String::as_str),
            Some("wayland,x11,*")
        );
        assert_eq!(
            enabled.get("QT_QPA_PLATFORM").map(String::as_str),
            Some("wayland;xcb")
        );
        assert_eq!(
            enabled.get("SDL_VIDEODRIVER").map(String::as_str),
            Some("wayland,x11")
        );
        assert_eq!(
            enabled.get("MOZ_ENABLE_WAYLAND").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            enabled
                .get("ELECTRON_OZONE_PLATFORM_HINT")
                .map(String::as_str),
            Some("auto")
        );
        assert_eq!(
            enabled.get("CLUTTER_BACKEND").map(String::as_str),
            Some("wayland")
        );

        cfg.env = overrides;
        let overridden: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            overridden.get("XDG_RUNTIME_DIR").map(String::as_str),
            Some(GUEST_XDG_RUNTIME_DIR)
        );
        assert_eq!(
            overridden.get("WAYLAND_DISPLAY").map(String::as_str),
            Some("wayland-custom")
        );
        assert_eq!(
            overridden.get("GDK_BACKEND").map(String::as_str),
            Some("x11")
        );
        assert_eq!(
            overridden.get("LANG").map(String::as_str),
            Some("ja_JP.UTF-8")
        );
        assert_eq!(
            overridden.get("XDG_CURRENT_DESKTOP").map(String::as_str),
            Some("sway")
        );
        assert_eq!(
            overridden
                .get("DBUS_SESSION_BUS_ADDRESS")
                .map(String::as_str),
            Some("unix:path=/run/user/1000/bus")
        );
        assert!(!overridden.contains_key("GTK_USE_PORTAL"));
    }

    #[test]
    fn build_child_env_sets_audio_and_portal_vars() {
        let mut cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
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

        let base: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(base.get("PATH").map(String::as_str), Some(DEFAULT_PATH));
        assert!(!base.contains_key("PULSE_SERVER"));
        assert!(!base.contains_key("PULSE_CLIENTCONFIG"));
        assert!(!base.contains_key("DBUS_SESSION_BUS_ADDRESS"));
        assert!(!base.contains_key("QT_QPA_PLATFORMTHEME"));
        assert!(!base.contains_key("GTK_USE_PORTAL"));
        assert!(!base.contains_key("XDG_RUNTIME_DIR"));

        cfg.audio = true;
        let audio_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            audio_env.get("XDG_RUNTIME_DIR").map(String::as_str),
            Some(GUEST_XDG_RUNTIME_DIR)
        );
        assert_eq!(
            audio_env.get("PULSE_SERVER").map(String::as_str),
            Some("unix:/run/user/1000/pulse-native")
        );
        assert_eq!(
            audio_env.get("PULSE_CLIENTCONFIG").map(String::as_str),
            Some(GUEST_PULSE_CLIENT_CONF)
        );
        assert!(!audio_env.contains_key("DBUS_SESSION_BUS_ADDRESS"));
        assert!(!audio_env.contains_key("QT_QPA_PLATFORMTHEME"));
        assert!(!audio_env.contains_key("GTK_USE_PORTAL"));

        cfg.audio = false;
        cfg.notifications = true;
        let notify_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            notify_env.get("XDG_RUNTIME_DIR").map(String::as_str),
            Some(GUEST_XDG_RUNTIME_DIR)
        );
        assert_eq!(
            notify_env
                .get("DBUS_SESSION_BUS_ADDRESS")
                .map(String::as_str),
            Some("unix:path=/run/user/1000/bus")
        );
        assert_eq!(
            notify_env
                .get("QT_QPA_PLATFORMTHEME")
                .map(String::as_str),
            Some("xdgdesktopportal")
        );
        assert!(!notify_env.contains_key("GTK_USE_PORTAL"));
        assert_eq!(
            notify_env.get("PATH").map(String::as_str),
            Some(DEFAULT_PATH)
        );

        cfg.notifications = false;
        cfg.file_chooser = true;
        let chooser_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            chooser_env
                .get("DBUS_SESSION_BUS_ADDRESS")
                .map(String::as_str),
            Some("unix:path=/run/user/1000/bus")
        );
        assert_eq!(
            chooser_env
                .get("QT_QPA_PLATFORMTHEME")
                .map(String::as_str),
            Some("xdgdesktopportal")
        );
        assert_eq!(
            chooser_env.get("GTK_USE_PORTAL").map(String::as_str),
            Some("1")
        );

        cfg.file_chooser = false;
        cfg.open_uri = true;
        cfg.env
            .insert("PULSE_SERVER".to_string(), "unix:/custom/pulse".to_string());
        cfg.audio = true;
        let open_uri_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            open_uri_env.get("PATH").map(String::as_str),
            Some("/run/microbox-bin:/usr/local/bin:/usr/bin:/bin")
        );
        assert_eq!(
            open_uri_env
                .get("DBUS_SESSION_BUS_ADDRESS")
                .map(String::as_str),
            Some("unix:path=/run/user/1000/bus")
        );
        assert_eq!(
            open_uri_env
                .get("QT_QPA_PLATFORMTHEME")
                .map(String::as_str),
            Some("xdgdesktopportal")
        );
        assert_eq!(
            open_uri_env.get("GTK_USE_PORTAL").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            open_uri_env.get("PULSE_SERVER").map(String::as_str),
            Some("unix:/custom/pulse")
        );

        cfg.env
            .insert("GTK_USE_PORTAL".to_string(), "0".to_string());
        let portal_override_env: BTreeMap<String, String> =
            build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            portal_override_env.get("GTK_USE_PORTAL").map(String::as_str),
            Some("0")
        );

        let dbus_conf = render_dbus_session_conf(GUEST_DBUS_SOCKET);
        assert!(dbus_conf.contains("<type>session</type>"));
        assert!(dbus_conf.contains("<listen>unix:path=/run/user/1000/bus</listen>"));
        assert!(dbus_conf.contains("<auth>EXTERNAL</auth>"));
    }

    #[test]
    fn build_child_env_sets_zink_for_venus_gpu_and_omits_for_drm() {
        let mut cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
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
            host_lang: None,
            host_current_desktop: None,
            flatpak_extensions: Vec::new(),
            flatpak_app_id: None,
        };

        // 1. gpu: false + Venus -> omitted
        let no_gpu: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert!(!no_gpu.contains_key("MESA_LOADER_DRIVER_OVERRIDE"));

        // 2. gpu: true + Venus -> "zink"
        cfg.gpu = true;
        let venus_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            venus_env
                .get("MESA_LOADER_DRIVER_OVERRIDE")
                .map(String::as_str),
            Some("zink")
        );

        // 3. gpu: true + Drm -> omitted
        cfg.gpu_backend = GpuBackend::Drm;
        let drm_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert!(!drm_env.contains_key("MESA_LOADER_DRIVER_OVERRIDE"));

        // 4. cfg.env override takes precedence over Venus default
        cfg.gpu_backend = GpuBackend::Venus;
        cfg.env.insert(
            "MESA_LOADER_DRIVER_OVERRIDE".to_string(),
            "llvmpipe".to_string(),
        );
        let override_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            override_env
                .get("MESA_LOADER_DRIVER_OVERRIDE")
                .map(String::as_str),
            Some("llvmpipe")
        );
    }

    #[test]
    fn render_gtk_settings_ini_and_build_child_env_theme_overrides() {
        let theme = ThemeSnapshot {
            color_scheme: Some(1),
            accent_color_rgb: Some([1000, 2000, 3000]),
            contrast: Some(0),
            prefer_dark: true,
            gtk_theme: Some("  Adwaita  ".to_string()),
            icon_theme: Some("Papirus-Dark".to_string()),
            cursor_theme: Some("Bibata-Modern-Classic".to_string()),
            cursor_size: Some(24),
            font_name: Some("Inter 11".to_string()),
        };

        let ini = render_gtk_settings_ini(&theme);
        assert_eq!(
            ini,
            "[Settings]\n\
             gtk-application-prefer-dark-theme=1\n\
             gtk-theme-name=Adwaita\n\
             gtk-icon-theme-name=Papirus-Dark\n\
             gtk-cursor-theme-name=Bibata-Modern-Classic\n\
             gtk-cursor-theme-size=24\n\
             gtk-font-name=Inter 11\n"
        );

        let unsafe_theme = ThemeSnapshot {
            color_scheme: None,
            accent_color_rgb: None,
            contrast: None,
            prefer_dark: false,
            gtk_theme: Some("Adwaita\n[Other]".to_string()),
            icon_theme: Some("   ".to_string()),
            cursor_theme: Some("bad\0cursor".to_string()),
            cursor_size: Some(0),
            font_name: Some("Font\rName".to_string()),
        };
        assert_eq!(
            render_gtk_settings_ini(&unsafe_theme),
            "[Settings]\ngtk-application-prefer-dark-theme=0\n"
        );

        let mut cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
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
            theme: Some(theme.clone()),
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

        let built: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            built.get("GTK_THEME").map(String::as_str),
            Some("Adwaita:dark")
        );
        assert_eq!(
            built.get("XCURSOR_THEME").map(String::as_str),
            Some("Bibata-Modern-Classic")
        );
        assert_eq!(built.get("XCURSOR_SIZE").map(String::as_str), Some("24"));

        // Already suffixed or colonized GTK_THEME should not get double `:dark`
        cfg.theme.as_mut().unwrap().gtk_theme = Some("Breeze-Dark".to_string());
        let dark_suffix: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            dark_suffix.get("GTK_THEME").map(String::as_str),
            Some("Breeze-Dark")
        );

        cfg.theme.as_mut().unwrap().gtk_theme = Some("Adwaita:light".to_string());
        let colon_suffix: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            colon_suffix.get("GTK_THEME").map(String::as_str),
            Some("Adwaita:light")
        );

        // Unsafe theme values are omitted from env
        cfg.theme = Some(unsafe_theme);
        let sanitized_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert!(!sanitized_env.contains_key("GTK_THEME"));
        assert!(!sanitized_env.contains_key("XCURSOR_THEME"));
        assert!(!sanitized_env.contains_key("XCURSOR_SIZE"));

        // Profile env overrides take precedence over theme defaults
        cfg.theme = Some(theme);
        cfg.env
            .insert("GTK_THEME".to_string(), "CustomTheme".to_string());
        cfg.env
            .insert("XCURSOR_SIZE".to_string(), "48".to_string());
        let overridden: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            overridden.get("GTK_THEME").map(String::as_str),
            Some("CustomTheme")
        );
        assert_eq!(
            overridden.get("XCURSOR_THEME").map(String::as_str),
            Some("Bibata-Modern-Classic")
        );
        assert_eq!(
            overridden.get("XCURSOR_SIZE").map(String::as_str),
            Some("48")
        );
    }

    #[test]
    fn build_child_env_sets_user_share_and_xwayland_vars() {
        let mut cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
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
            host_lang: None,
            host_current_desktop: None,
            flatpak_extensions: Vec::new(),
            flatpak_app_id: None,
        };

        let base: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert!(!base.contains_key("XDG_DATA_DIRS"));
        assert!(!base.contains_key("FONTCONFIG_FILE"));
        assert!(!base.contains_key("DISPLAY"));

        cfg.user_themes = true;
        let themes_only: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            themes_only.get("XDG_DATA_DIRS").map(String::as_str),
            Some("/run/microbox-user-share:/usr/local/share:/usr/share")
        );
        assert!(!themes_only.contains_key("FONTCONFIG_FILE"));
        assert!(!themes_only.contains_key("DISPLAY"));

        cfg.user_themes = false;
        cfg.user_fonts = true;
        let fonts_only: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            fonts_only.get("XDG_DATA_DIRS").map(String::as_str),
            Some("/run/microbox-user-share:/usr/local/share:/usr/share")
        );
        assert_eq!(
            fonts_only.get("FONTCONFIG_FILE").map(String::as_str),
            Some(GUEST_FONTCONFIG_FILE)
        );
        assert!(!fonts_only.contains_key("DISPLAY"));

        cfg.xwayland = true;
        let xwayland_env: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(xwayland_env.get("DISPLAY").map(String::as_str), Some(":0"));

        cfg.env
            .insert("XDG_DATA_DIRS".to_string(), "/custom/share".to_string());
        cfg.env.insert(
            "FONTCONFIG_FILE".to_string(),
            "/custom/fonts.conf".to_string(),
        );
        cfg.env.insert("DISPLAY".to_string(), ":99".to_string());
        let overridden: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            overridden.get("XDG_DATA_DIRS").map(String::as_str),
            Some("/custom/share")
        );
        assert_eq!(
            overridden.get("FONTCONFIG_FILE").map(String::as_str),
            Some("/custom/fonts.conf")
        );
        assert_eq!(overridden.get("DISPLAY").map(String::as_str), Some(":99"));

        let fonts_conf = render_user_fonts_conf();
        assert!(fonts_conf.contains("<include ignore_missing=\"yes\">/etc/fonts/fonts.conf</include>"));
        assert!(fonts_conf.contains("<dir>/run/microbox-user-share/fonts</dir>"));
    }

    #[test]
    fn build_child_env_sets_appimage_extract_and_run_default() {
        let mut cfg = GuestLaunchConfig {
            rootfs_mode: RootfsMode::HostFiltered,
            hostname: "devbox".to_string(),
            machine_id: "0123456789abcdef0123456789abcdef".to_string(),
            command: vec!["/usr/bin/id".to_string()],
            workdir: PathBuf::from(SANDBOX_HOME),
            env: BTreeMap::new(),
            uid: SANDBOX_UID,
            gid: SANDBOX_GID,
            mounts: Vec::new(),
            timezone_link: None,
            has_ld_so_cache: false,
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
            host_lang: None,
            host_current_desktop: None,
            flatpak_extensions: Vec::new(),
            flatpak_app_id: None,
        };

        let built: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            built.get("APPIMAGE_EXTRACT_AND_RUN").map(String::as_str),
            Some("1")
        );

        cfg.env
            .insert("APPIMAGE_EXTRACT_AND_RUN".to_string(), "0".to_string());
        let overridden: BTreeMap<String, String> = build_child_env(&cfg).into_iter().collect();
        assert_eq!(
            overridden
                .get("APPIMAGE_EXTRACT_AND_RUN")
                .map(String::as_str),
            Some("0")
        );
    }

    #[test]
    fn detect_ssl_cert_file_and_dir_across_distros() {
        struct TempRoot(PathBuf);
        impl Drop for TempRoot {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let base = std::env::temp_dir().join(format!(
            "microbox-ca-detect-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();
        let _guard = TempRoot(base.clone());

        let write_dummy = |root: &Path, rel: &str| {
            let p = root.join(rel.trim_start_matches('/'));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, b"cert").unwrap();
        };

        // Empty root falls back to FEDORA_CA_BUNDLE and None for SSL_CERT_DIR.
        let empty = base.join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert_eq!(detect_ssl_cert_file_in(&empty), FEDORA_CA_BUNDLE);
        assert_eq!(detect_ssl_cert_dir_in(&empty), None);

        // openSUSE layout.
        let opensuse = base.join("opensuse");
        write_dummy(&opensuse, "/etc/ssl/ca-bundle.pem");
        assert_eq!(
            detect_ssl_cert_file_in(&opensuse),
            "/etc/ssl/ca-bundle.pem"
        );
        assert_eq!(detect_ssl_cert_dir_in(&opensuse), None);

        // Legacy RHEL/Fedora fallback dir and bundle.
        let legacy = base.join("legacy");
        write_dummy(&legacy, "/etc/pki/tls/certs/ca-bundle.crt");
        assert_eq!(
            detect_ssl_cert_file_in(&legacy),
            "/etc/pki/tls/certs/ca-bundle.crt"
        );
        assert_eq!(detect_ssl_cert_dir_in(&legacy), Some("/etc/pki/tls/certs"));

        // Debian / Ubuntu / Arch layout.
        let debian = base.join("debian");
        write_dummy(&debian, "/etc/ssl/certs/ca-certificates.crt");
        assert_eq!(
            detect_ssl_cert_file_in(&debian),
            "/etc/ssl/certs/ca-certificates.crt"
        );
        assert_eq!(detect_ssl_cert_dir_in(&debian), Some("/etc/ssl/certs"));

        // Fedora takes precedence over Debian and openSUSE when both exist.
        let fedora = base.join("fedora");
        write_dummy(&fedora, "/etc/ssl/certs/ca-certificates.crt");
        write_dummy(&fedora, "/etc/ssl/ca-bundle.pem");
        write_dummy(&fedora, FEDORA_CA_BUNDLE);
        assert_eq!(detect_ssl_cert_file_in(&fedora), FEDORA_CA_BUNDLE);
        assert_eq!(detect_ssl_cert_dir_in(&fedora), Some("/etc/ssl/certs"));

        // Flatpak runtime takes precedence over host Fedora bundle.
        let flatpak = base.join("flatpak");
        write_dummy(&flatpak, FEDORA_CA_BUNDLE);
        write_dummy(&flatpak, FLATPAK_CA_BUNDLE);
        assert_eq!(detect_ssl_cert_file_in(&flatpak), FLATPAK_CA_BUNDLE);
    }
}
