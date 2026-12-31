use std::fs::{self, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use microbox_core::validate_profile_name;

use crate::supervisor::{SupervisorError, io_err};

const MAX_SOURCE_DESKTOP_BYTES: u64 = 64 * 1024;
const SYSTEM_APPLICATIONS_DIR: &str = "/usr/share/applications";

#[derive(Debug, Clone)]
pub struct DesktopEntryOptions {
    pub profile: String,
    pub microbox_bin: PathBuf,
    pub from: Option<PathBuf>,
    pub name: Option<String>,
    pub icon: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct SourceDesktopMetadata {
    name: Option<String>,
    icon: Option<String>,
    comment: Option<String>,
    categories: Option<String>,
    startup_wm_class: Option<String>,
    mime_type: Option<String>,
}

fn sanitize_imported_value(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn validate_explicit_field(field: &str, raw: &str) -> Result<String, SupervisorError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(SupervisorError::Protocol(format!(
            "desktop {field} must not contain control characters"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SupervisorError::Protocol(format!(
            "desktop {field} must not be empty"
        )));
    }
    Ok(trimmed.to_string())
}

fn parse_source_desktop_entry(contents: &str) -> SourceDesktopMetadata {
    let mut meta = SourceDesktopMetadata::default();
    let mut in_desktop_entry = false;

    for raw_line in contents.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_desktop_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((raw_key, raw_val)) = raw_line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let Some(val) = sanitize_imported_value(raw_val) else {
            continue;
        };
        match key {
            "Name" => meta.name = Some(val),
            "Icon" => meta.icon = Some(val),
            "Comment" => meta.comment = Some(val),
            "Categories" => meta.categories = Some(val),
            "StartupWMClass" => meta.startup_wm_class = Some(val),
            "MimeType" => meta.mime_type = Some(val),
            _ => {}
        }
    }

    meta
}

fn push_unique_dir(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

fn xdg_data_home() -> Option<PathBuf> {
    std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|home| home.join(".local").join("share"))
        })
}

fn default_application_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(data_home) = xdg_data_home() {
        push_unique_dir(&mut dirs, data_home.join("applications"));
        push_unique_dir(
            &mut dirs,
            data_home
                .join("flatpak")
                .join("exports")
                .join("share")
                .join("applications"),
        );
    }
    push_unique_dir(
        &mut dirs,
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
    );
    if let Some(xdg_data_dirs) = std::env::var_os("XDG_DATA_DIRS").filter(|v| !v.is_empty()) {
        for base in std::env::split_paths(&xdg_data_dirs) {
            if base.is_absolute() {
                push_unique_dir(&mut dirs, base.join("applications"));
            }
        }
    }
    push_unique_dir(&mut dirs, PathBuf::from(SYSTEM_APPLICATIONS_DIR));
    dirs
}

fn resolve_from_path_in(from: &Path, search_dirs: &[PathBuf]) -> Result<PathBuf, SupervisorError> {
    if from.is_absolute() {
        return Ok(from.to_path_buf());
    }
    let mut components = from.components();
    if from.components().count() == 1 && matches!(components.next(), Some(Component::Normal(_))) {
        for dir in search_dirs {
            let candidate = dir.join(from);
            if candidate.exists() {
                return Ok(candidate);
            }
        }
        let searched = search_dirs
            .iter()
            .map(|dir| dir.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(SupervisorError::Protocol(format!(
            "source desktop file `{}` not found in [{searched}]",
            from.display()
        )));
    }
    Err(SupervisorError::Protocol(format!(
        "invalid --from desktop path `{}`: expected an absolute path or bare filename",
        from.display()
    )))
}

fn read_source_desktop_entry_in(
    from: &Path,
    search_dirs: &[PathBuf],
) -> Result<SourceDesktopMetadata, SupervisorError> {
    let resolved = resolve_from_path_in(from, search_dirs)?;
    let canonical = fs::canonicalize(&resolved)
        .map_err(|e| io_err(format!("resolve source desktop file `{}`", resolved.display()), e))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&canonical)
        .map_err(|e| io_err(format!("open source desktop file `{}`", canonical.display()), e))?;

    let meta = file
        .metadata()
        .map_err(|e| io_err(format!("stat source desktop file `{}`", canonical.display()), e))?;
    if !meta.file_type().is_file() {
        return Err(SupervisorError::Protocol(format!(
            "source desktop path `{}` is not a regular file",
            canonical.display()
        )));
    }

    let mut bytes = Vec::new();
    file.take(MAX_SOURCE_DESKTOP_BYTES)
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(format!("read source desktop file `{}`", canonical.display()), e))?;

    let contents = String::from_utf8_lossy(&bytes);
    Ok(parse_source_desktop_entry(&contents))
}

fn read_source_desktop_entry(from: &Path) -> Result<SourceDesktopMetadata, SupervisorError> {
    read_source_desktop_entry_in(from, &default_application_dirs())
}

fn is_exec_reserved_char(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t'
            | '"'
            | '\''
            | '\\'
            | '>'
            | '<'
            | '~'
            | '|'
            | '&'
            | ';'
            | '$'
            | '*'
            | '?'
            | '#'
            | '('
            | ')'
            | '`'
    )
}

fn escape_desktop_exec_arg(arg: &str) -> Result<String, SupervisorError> {
    if arg.is_empty() || arg.chars().any(|c| c.is_control()) {
        return Err(SupervisorError::Protocol(
            "desktop Exec argument must be non-empty and free of control characters".to_string(),
        ));
    }

    let pct_escaped = arg.replace('%', "%%");
    if !pct_escaped.chars().any(is_exec_reserved_char) {
        return Ok(pct_escaped);
    }

    let mut out = String::with_capacity(pct_escaped.len() + 4);
    out.push('"');
    for c in pct_escaped.chars() {
        match c {
            '\\' => out.push_str(r"\\\\"),
            '"' => out.push_str(r#"\\""#),
            '`' => out.push_str(r"\\`"),
            '$' => out.push_str(r"\\$"),
            other => out.push(other),
        }
    }
    out.push('"');
    Ok(out)
}

/// Renders a sanitized XDG `.desktop` file invoking `<microbox_bin> run <profile>`.
pub fn render_desktop_entry(opts: &DesktopEntryOptions) -> Result<String, SupervisorError> {
    validate_profile_name(&opts.profile)?;

    let explicit_name = opts
        .name
        .as_deref()
        .map(|v| validate_explicit_field("name", v))
        .transpose()?;
    let explicit_icon = opts
        .icon
        .as_deref()
        .map(|v| validate_explicit_field("icon", v))
        .transpose()?;

    let imported = match opts.from {
        Some(ref path) => read_source_desktop_entry(path)?,
        None => SourceDesktopMetadata::default(),
    };

    let microbox_bin_str = opts.microbox_bin.to_str().ok_or_else(|| {
        SupervisorError::Protocol(format!(
            "microbox binary path `{}` is not valid UTF-8",
            opts.microbox_bin.display()
        ))
    })?;
    let escaped_bin = escape_desktop_exec_arg(microbox_bin_str)?;

    let name = explicit_name
        .or(imported.name)
        .unwrap_or_else(|| format!("Microbox ({})", opts.profile));
    let icon = explicit_icon.or(imported.icon);

    let exec_line = if imported.mime_type.is_some() {
        format!("Exec={escaped_bin} run {} --stage-files -- %F", opts.profile)
    } else {
        format!("Exec={escaped_bin} run {}", opts.profile)
    };

    let mut lines = vec![
        "[Desktop Entry]".to_string(),
        "Type=Application".to_string(),
        "Version=1.0".to_string(),
        format!("Name={name}"),
        exec_line,
        "Terminal=false".to_string(),
    ];
    if let Some(icon) = icon {
        lines.push(format!("Icon={icon}"));
    }
    if let Some(comment) = imported.comment {
        lines.push(format!("Comment={comment}"));
    }
    if let Some(categories) = imported.categories {
        lines.push(format!("Categories={categories}"));
    }
    if let Some(startup_wm_class) = imported.startup_wm_class {
        lines.push(format!("StartupWMClass={startup_wm_class}"));
    }
    if let Some(mime_type) = imported.mime_type {
        lines.push(format!("MimeType={mime_type}"));
    }

    let mut rendered = lines.join("\n");
    rendered.push('\n');
    Ok(rendered)
}

fn default_desktop_entry_path(profile: &str) -> Result<PathBuf, SupervisorError> {
    let data_home = xdg_data_home().ok_or_else(|| {
        SupervisorError::Protocol(
            "cannot determine desktop output directory: neither XDG_DATA_HOME nor HOME is set"
                .to_string(),
        )
    })?;

    Ok(data_home
        .join("applications")
        .join(format!("microbox-{profile}.desktop")))
}

/// Writes `~/.local/share/applications/microbox-<profile>.desktop` (or `out_path` if specified).
pub fn write_desktop_entry(
    opts: &DesktopEntryOptions,
    out_path: Option<&Path>,
) -> Result<PathBuf, SupervisorError> {
    let rendered = render_desktop_entry(opts)?;
    let dest_path = match out_path {
        Some(path) => path.to_path_buf(),
        None => default_desktop_entry_path(&opts.profile)?,
    };

    if dest_path.file_name().is_none() {
        return Err(SupervisorError::Protocol(format!(
            "invalid desktop output path `{}`",
            dest_path.display()
        )));
    }

    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| {
        io_err(
            format!("create desktop directory `{}`", parent.display()),
            e,
        )
    })?;

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".microbox-{}.desktop.tmp.{}.{}",
        opts.profile,
        std::process::id(),
        seq
    ));

    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| {
            io_err(
                format!("create temp desktop file `{}`", tmp_path.display()),
                e,
            )
        })?;

    let write_res = (|| -> Result<(), SupervisorError> {
        tmp_file
            .set_permissions(Permissions::from_mode(0o644))
            .map_err(|e| io_err("set permissions on temp desktop file", e))?;
        tmp_file
            .write_all(rendered.as_bytes())
            .map_err(|e| io_err("write temp desktop file", e))?;
        tmp_file
            .sync_all()
            .map_err(|e| io_err("sync temp desktop file", e))?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, &dest_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        io_err(
            format!(
                "rename `{}` to `{}`",
                tmp_path.display(),
                dest_path.display()
            ),
            e,
        )
    })?;

    if let Ok(profile_path) = microbox_core::default_profile_path(&opts.profile)
        && !profile_path.exists()
    {
        eprintln!(
            "microbox: note: profile config `{}` does not exist yet; create it before launching from the desktop entry (or run `microbox run {} --desktop -- <cmd>` ad-hoc)",
            profile_path.display(),
            opts.profile
        );
    }

    Ok(dest_path)
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "microbox-desktop-{prefix}-{}-{nanos}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn render_and_write_desktop_entry_imports_and_sanitizes() {
        let tmp = TempDir::new("render-write");
        let source_desktop = tmp.path().join("firefox.desktop");
        fs::write(
            &source_desktop,
            concat!(
                "# leading comment\n",
                "[Desktop Entry]\n",
                "Type=Application\n",
                "Name=Firefox\x07\n",
                "Name[fr]=Navigateur Firefox\n",
                "Icon=firefox\r\n",
                "Comment=Browse the Web\x1b[31m\n",
                "Categories=Network;WebBrowser;\n",
                "StartupWMClass=firefox\n",
                "Exec=/usr/bin/firefox %u\n",
                "\n",
                "[Desktop Action new-window]\n",
                "Name=New Window\n",
                "Icon=window-new\n",
                "Comment=Should be ignored\n",
            ),
        )
        .unwrap();

        let opts = DesktopEntryOptions {
            profile: "browser".to_string(),
            microbox_bin: PathBuf::from("/opt/my tools/microbox$bin%1"),
            from: Some(source_desktop.clone()),
            name: None,
            icon: Some("custom-browser".to_string()),
        };

        let rendered = render_desktop_entry(&opts).expect("render desktop entry");
        assert_eq!(
            rendered,
            concat!(
                "[Desktop Entry]\n",
                "Type=Application\n",
                "Version=1.0\n",
                "Name=Firefox\n",
                "Exec=\"/opt/my tools/microbox\\\\$bin%%1\" run browser\n",
                "Terminal=false\n",
                "Icon=custom-browser\n",
                "Comment=Browse the Web[31m\n",
                "Categories=Network;WebBrowser;\n",
                "StartupWMClass=firefox\n",
            )
        );

        let out_path = tmp.path().join("apps/microbox-browser.desktop");
        let written = write_desktop_entry(&opts, Some(&out_path)).expect("write desktop entry");
        assert_eq!(written, out_path);
        assert_eq!(fs::read_to_string(&out_path).unwrap(), rendered);
        let mode = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        // Fallback Name when --from and --name are omitted.
        let minimal = render_desktop_entry(&DesktopEntryOptions {
            profile: "devbox".to_string(),
            microbox_bin: PathBuf::from("/usr/local/bin/microbox"),
            from: None,
            name: None,
            icon: None,
        })
        .expect("render minimal");
        assert!(minimal.contains("Name=Microbox (devbox)\n"));
        assert!(minimal.contains("Exec=/usr/local/bin/microbox run devbox\n"));

        // Reject invalid profile names, traversal in --from, broken symlinks, and control chars in explicit overrides.
        assert!(
            render_desktop_entry(&DesktopEntryOptions {
                profile: "../escape".to_string(),
                microbox_bin: PathBuf::from("/usr/bin/microbox"),
                from: None,
                name: None,
                icon: None,
            })
            .is_err()
        );
        assert!(
            render_desktop_entry(&DesktopEntryOptions {
                profile: "browser".to_string(),
                microbox_bin: PathBuf::from("/usr/bin/microbox"),
                from: Some(PathBuf::from("../../etc/passwd")),
                name: None,
                icon: None,
            })
            .is_err()
        );
        assert!(
            render_desktop_entry(&DesktopEntryOptions {
                profile: "browser".to_string(),
                microbox_bin: PathBuf::from("/usr/bin/microbox"),
                from: Some(PathBuf::from("./firefox.desktop")),
                name: None,
                icon: None,
            })
            .is_err()
        );
        assert!(
            render_desktop_entry(&DesktopEntryOptions {
                profile: "browser".to_string(),
                microbox_bin: PathBuf::from("/usr/bin/microbox"),
                from: None,
                name: Some("Bad\nExec=evil".to_string()),
                icon: None,
            })
            .is_err()
        );
        assert!(
            render_desktop_entry(&DesktopEntryOptions {
                profile: "browser".to_string(),
                microbox_bin: PathBuf::from("/usr/bin/microbox"),
                from: None,
                name: None,
                icon: Some("   ".to_string()),
            })
            .is_err()
        );

        let symlink_path = tmp.path().join("link.desktop");
        std::os::unix::fs::symlink(&source_desktop, &symlink_path).unwrap();
        let symlink_rendered = render_desktop_entry(&DesktopEntryOptions {
            profile: "browser".to_string(),
            microbox_bin: PathBuf::from("/usr/bin/microbox"),
            from: Some(symlink_path),
            name: None,
            icon: None,
        })
        .expect("valid symlink should follow to source desktop");
        assert!(symlink_rendered.contains("Name=Firefox\n"));
        assert!(symlink_rendered.contains("Icon=firefox\n"));

        let dangling_path = tmp.path().join("dangling.desktop");
        std::os::unix::fs::symlink(tmp.path().join("nonexistent"), &dangling_path).unwrap();
        assert!(
            render_desktop_entry(&DesktopEntryOptions {
                profile: "browser".to_string(),
                microbox_bin: PathBuf::from("/usr/bin/microbox"),
                from: Some(dangling_path),
                name: None,
                icon: None,
            })
            .is_err()
        );

        // Exec escaping with backslash, quote, and backtick.
        assert_eq!(
            escape_desktop_exec_arg(r#"/a\b"c`d"#).unwrap(),
            r#""/a\\\\b\\"c\\`d""#
        );
    }

    #[test]
    fn render_desktop_entry_imports_mime_type_and_emits_stage_files_exec() {
        let tmp = TempDir::new("mime-type");
        let source_desktop = tmp.path().join("editor.desktop");
        fs::write(
            &source_desktop,
            concat!(
                "[Desktop Entry]\n",
                "Type=Application\n",
                "Name=Text Editor\n",
                "Icon=accessories-text-editor\n",
                "MimeType=text/plain;text/markdown;\n",
                "Exec=/usr/bin/editor %F\n",
            ),
        )
        .unwrap();

        let opts = DesktopEntryOptions {
            profile: "editor".to_string(),
            microbox_bin: PathBuf::from("/usr/local/bin/microbox"),
            from: Some(source_desktop),
            name: None,
            icon: None,
        };

        let rendered = render_desktop_entry(&opts).expect("render desktop entry");
        assert_eq!(
            rendered,
            concat!(
                "[Desktop Entry]\n",
                "Type=Application\n",
                "Version=1.0\n",
                "Name=Text Editor\n",
                "Exec=/usr/local/bin/microbox run editor --stage-files -- %F\n",
                "Terminal=false\n",
                "Icon=accessories-text-editor\n",
                "MimeType=text/plain;text/markdown;\n",
            )
        );
    }

    #[test]
    fn resolve_from_path_searches_user_flatpak_and_system_dirs_and_follows_symlinks() {
        let tmp = TempDir::new("search-dirs");
        let user_dir = tmp.path().join("user/applications");
        let flatpak_dir = tmp.path().join("flatpak/exports/share/applications");
        let flatpak_real_dir = tmp
            .path()
            .join("flatpak/app/com.spotify.Client/current/active/export/share/applications");
        let system_dir = tmp.path().join("system/applications");
        fs::create_dir_all(&user_dir).unwrap();
        fs::create_dir_all(&flatpak_dir).unwrap();
        fs::create_dir_all(&flatpak_real_dir).unwrap();
        fs::create_dir_all(&system_dir).unwrap();

        let search_dirs = vec![user_dir.clone(), flatpak_dir.clone(), system_dir.clone()];

        // Priority order: user > flatpak > system.
        fs::write(
            user_dir.join("shared.desktop"),
            "[Desktop Entry]\nName=User App\n",
        )
        .unwrap();
        fs::write(
            flatpak_dir.join("shared.desktop"),
            "[Desktop Entry]\nName=Flatpak App\n",
        )
        .unwrap();
        fs::write(
            system_dir.join("shared.desktop"),
            "[Desktop Entry]\nName=System App\n",
        )
        .unwrap();
        assert_eq!(
            resolve_from_path_in(Path::new("shared.desktop"), &search_dirs).unwrap(),
            user_dir.join("shared.desktop")
        );
        assert_eq!(
            read_source_desktop_entry_in(Path::new("shared.desktop"), &search_dirs)
                .unwrap()
                .name
                .as_deref(),
            Some("User App")
        );

        fs::write(
            flatpak_dir.join("mid.desktop"),
            "[Desktop Entry]\nName=Flatpak Mid\n",
        )
        .unwrap();
        fs::write(
            system_dir.join("mid.desktop"),
            "[Desktop Entry]\nName=System Mid\n",
        )
        .unwrap();
        assert_eq!(
            resolve_from_path_in(Path::new("mid.desktop"), &search_dirs).unwrap(),
            flatpak_dir.join("mid.desktop")
        );

        fs::write(
            system_dir.join("sysonly.desktop"),
            "[Desktop Entry]\nName=System Only\n",
        )
        .unwrap();
        assert_eq!(
            resolve_from_path_in(Path::new("sysonly.desktop"), &search_dirs).unwrap(),
            system_dir.join("sysonly.desktop")
        );

        // Flatpak exported relative symlink resolves and imports metadata.
        let spotify_real = flatpak_real_dir.join("com.spotify.Client.desktop");
        fs::write(
            &spotify_real,
            "[Desktop Entry]\nName=Spotify\nIcon=com.spotify.Client\n",
        )
        .unwrap();
        let spotify_export = flatpak_dir.join("com.spotify.Client.desktop");
        std::os::unix::fs::symlink(
            "../../../app/com.spotify.Client/current/active/export/share/applications/com.spotify.Client.desktop",
            &spotify_export,
        )
        .unwrap();
        assert_eq!(
            resolve_from_path_in(Path::new("com.spotify.Client.desktop"), &search_dirs).unwrap(),
            spotify_export
        );
        let spotify_meta = read_source_desktop_entry_in(
            Path::new("com.spotify.Client.desktop"),
            &search_dirs,
        )
        .unwrap();
        assert_eq!(spotify_meta.name.as_deref(), Some("Spotify"));
        assert_eq!(spotify_meta.icon.as_deref(), Some("com.spotify.Client"));

        // Broken symlink in higher-priority dir falls through if present later, or fails cleanly.
        std::os::unix::fs::symlink(
            tmp.path().join("does-not-exist"),
            user_dir.join("shadowed.desktop"),
        )
        .unwrap();
        fs::write(
            system_dir.join("shadowed.desktop"),
            "[Desktop Entry]\nName=Fallback System\n",
        )
        .unwrap();
        assert_eq!(
            resolve_from_path_in(Path::new("shadowed.desktop"), &search_dirs).unwrap(),
            system_dir.join("shadowed.desktop")
        );

        std::os::unix::fs::symlink(
            tmp.path().join("does-not-exist"),
            user_dir.join("dangling.desktop"),
        )
        .unwrap();
        assert!(read_source_desktop_entry_in(Path::new("dangling.desktop"), &search_dirs).is_err());

        // Directory (and symlink to directory) rejected as non-regular file.
        let dir_entry = user_dir.join("dir.desktop");
        fs::create_dir(&dir_entry).unwrap();
        assert!(read_source_desktop_entry_in(Path::new("dir.desktop"), &search_dirs).is_err());
        let dir_link = user_dir.join("dirlink.desktop");
        std::os::unix::fs::symlink(&dir_entry, &dir_link).unwrap();
        assert!(read_source_desktop_entry_in(Path::new("dirlink.desktop"), &search_dirs).is_err());

        // Missing file lists all searched directories in the error message.
        let err = resolve_from_path_in(Path::new("missing.desktop"), &search_dirs).unwrap_err();
        let err_msg = err.to_string();
        for dir in &search_dirs {
            assert!(
                err_msg.contains(&dir.display().to_string()),
                "error `{err_msg}` should list `{}`",
                dir.display()
            );
        }
    }
}
