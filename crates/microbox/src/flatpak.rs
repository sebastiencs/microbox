use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use microbox_core::validate_flatpak_app_id;

use crate::supervisor::{SupervisorError, io_err};

const SYSTEM_FLATPAK_ROOT: &str = "/var/lib/flatpak";
const MAX_METADATA_BYTES: usize = 64 * 1024;
const GL_EXTENSION_SECTION: &str = "Extension org.freedesktop.Platform.GL";
const GL_DEFAULT_RUNTIME_NAME: &str = "org.freedesktop.Platform.GL.default";
const GL32_EXTENSION_NAME: &str = "org.freedesktop.Platform.GL32";
const GL32_DEFAULT_RUNTIME_NAME: &str = "org.freedesktop.Platform.GL32.default";
const GTK3THEME_EXTENSION_NAME: &str = "org.gtk.Gtk3theme";
const GTK3THEME_PREFIX: &str = "org.gtk.Gtk3theme.";
pub const MAX_FLATPAK_EXTENSIONS: usize = 16;
const ALLOWLISTED_EXTENSIONS: [&str; 4] = [
    "org.freedesktop.Platform.ffmpeg-full",
    "org.freedesktop.Platform.openh264",
    "org.freedesktop.Platform.VAAPI.Intel",
    "org.freedesktop.Platform.VAAPI.nvidia",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFlatpakExtension {
    pub host_files: PathBuf,
    pub guest_rel_dir: PathBuf,
    pub mount_under_app: bool,
    pub is_gl_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFlatpak {
    pub app_id: String,
    pub app_files: PathBuf,
    pub runtime_files: PathBuf,
    pub gl_default_files: Option<PathBuf>,
    pub extensions: Vec<ResolvedFlatpakExtension>,
    pub command: String,
    pub env: BTreeMap<String, String>,
}

fn default_flatpak_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let user_data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|home| home.join(".local").join("share"))
        });
    if let Some(dir) = user_data_home {
        roots.push(dir.join("flatpak"));
    }
    roots.push(PathBuf::from(SYSTEM_FLATPAK_ROOT));
    roots
}

fn validate_flatpak_segment(seg: &str, label: &str) -> Result<(), SupervisorError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\0')
        || seg.chars().any(char::is_control)
    {
        return Err(SupervisorError::Protocol(format!(
            "invalid flatpak {label} segment `{seg}`"
        )));
    }
    Ok(())
}

fn read_metadata_file(path: &Path) -> Result<String, SupervisorError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| io_err(format!("open flatpak metadata `{}`", path.display()), e))?;
    let meta = file
        .metadata()
        .map_err(|e| io_err(format!("stat flatpak metadata `{}`", path.display()), e))?;
    if !meta.file_type().is_file() {
        return Err(SupervisorError::Protocol(format!(
            "flatpak metadata `{}` is not a regular file",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take((MAX_METADATA_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(format!("read flatpak metadata `{}`", path.display()), e))?;
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(SupervisorError::Protocol(format!(
            "flatpak metadata `{}` exceeds {MAX_METADATA_BYTES} bytes",
            path.display()
        )));
    }
    String::from_utf8(bytes).map_err(|e| {
        SupervisorError::Protocol(format!(
            "flatpak metadata `{}` is not valid UTF-8: {e}",
            path.display()
        ))
    })
}

struct AppMetadata {
    runtime: String,
    command: String,
    env: BTreeMap<String, String>,
}

fn sanitize_env_value(val: &str) -> String {
    val.chars().filter(|c| !c.is_control()).collect()
}

fn parse_app_metadata(contents: &str, path: &Path) -> Result<AppMetadata, SupervisorError> {
    let mut section: Option<&str> = None;
    let mut runtime: Option<String> = None;
    let mut command: Option<String> = None;
    let mut env = BTreeMap::new();

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = Some(line[1..line.len() - 1].trim());
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        match section {
            Some("Application") => match key {
                "runtime" => runtime = Some(val.to_string()),
                "command" => command = Some(val.to_string()),
                _ => {}
            },
            Some("Environment") => {
                if !key.is_empty() && !key.contains('=') && !key.chars().any(char::is_control) {
                    env.insert(key.to_string(), sanitize_env_value(val));
                }
            }
            _ => {}
        }
    }

    let runtime = runtime
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            SupervisorError::Protocol(format!(
                "flatpak metadata `{}` missing [Application] runtime=",
                path.display()
            ))
        })?;
    let command = command
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .ok_or_else(|| {
            SupervisorError::Protocol(format!(
                "flatpak metadata `{}` missing or invalid [Application] command=",
                path.display()
            ))
        })?;

    Ok(AppMetadata {
        runtime,
        command,
        env,
    })
}

fn parse_gl_extension_candidates(
    contents: &str,
    rt_branch: &str,
) -> Result<Vec<String>, SupervisorError> {
    let mut section: Option<&str> = None;
    let mut versions_raw: Option<String> = None;
    let mut version_raw: Option<String> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = Some(line[1..line.len() - 1].trim());
            continue;
        }
        if section != Some(GL_EXTENSION_SECTION) {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        match key {
            "versions" => versions_raw = Some(val.to_string()),
            "version" => version_raw = Some(val.to_string()),
            _ => {}
        }
    }

    let raw_list = versions_raw
        .filter(|s| !s.is_empty())
        .or_else(|| version_raw.filter(|s| !s.is_empty()));

    if let Some(raw) = raw_list {
        let mut out = Vec::new();
        for entry in raw.trim_end_matches(';').split(';') {
            let candidate = entry.trim();
            validate_flatpak_segment(candidate, "GL extension version")?;
            out.push(candidate.to_string());
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    Ok(vec![
        rt_branch.to_string(),
        format!("{rt_branch}-extra"),
    ])
}

fn parse_extension_rel_dir(raw: &str) -> Option<PathBuf> {
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.chars().any(char::is_control)
        || raw.split('/').any(|seg| seg == "." || seg == "..")
    {
        return None;
    }
    let path = Path::new(raw);
    let mut comps = path.components().peekable();
    comps.peek()?;
    let mut out = PathBuf::new();
    for comp in comps {
        match comp {
            Component::Normal(part) => out.push(part),
            _ => return None,
        }
    }
    Some(out)
}

struct RawExtensionDecl {
    name: String,
    directory: Option<String>,
    versions_raw: Option<String>,
    version_raw: Option<String>,
}

struct ParsedExtensionDecl {
    name: String,
    guest_rel_dir: PathBuf,
    versions: Option<Vec<String>>,
}

fn is_allowlisted_runtime_extension(ext_name: &str, locale_ext_name: &str) -> bool {
    ext_name == locale_ext_name
        || ext_name == GTK3THEME_EXTENSION_NAME
        || ext_name == GL32_EXTENSION_NAME
        || ALLOWLISTED_EXTENSIONS.contains(&ext_name)
}

fn parse_extension_decls(
    contents: &str,
    mut include_ext: impl FnMut(&str) -> bool,
) -> Vec<ParsedExtensionDecl> {
    let mut decls: Vec<RawExtensionDecl> = Vec::new();
    let mut current_idx: Option<usize> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            if let Some(ext_name) = section.strip_prefix("Extension ").map(str::trim)
                && include_ext(ext_name)
                && validate_flatpak_segment(ext_name, "extension name").is_ok()
            {
                decls.push(RawExtensionDecl {
                    name: ext_name.to_string(),
                    directory: None,
                    versions_raw: None,
                    version_raw: None,
                });
                current_idx = Some(decls.len() - 1);
            } else {
                current_idx = None;
            }
            continue;
        }

        let Some(idx) = current_idx else {
            continue;
        };
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        let decl = &mut decls[idx];
        match key {
            "directory" => decl.directory = Some(val.to_string()),
            "versions" => decl.versions_raw = Some(val.to_string()),
            "version" => decl.version_raw = Some(val.to_string()),
            _ => {}
        }
    }

    let mut out = Vec::new();
    for decl in decls {
        let Some(guest_rel_dir) = decl.directory.as_deref().and_then(parse_extension_rel_dir)
        else {
            continue;
        };

        let raw_list = decl
            .versions_raw
            .filter(|s| !s.is_empty())
            .or_else(|| decl.version_raw.filter(|s| !s.is_empty()));

        let versions = if let Some(raw) = raw_list {
            let parsed: Vec<String> = raw
                .trim_end_matches(';')
                .split(';')
                .map(str::trim)
                .filter(|candidate| validate_flatpak_segment(candidate, "extension version").is_ok())
                .map(str::to_string)
                .collect();
            if parsed.is_empty() {
                continue;
            }
            Some(parsed)
        } else {
            None
        };

        out.push(ParsedExtensionDecl {
            name: decl.name,
            guest_rel_dir,
            versions,
        });
    }
    out
}

fn find_extension_files(
    roots: &[PathBuf],
    ext_runtime_name: &str,
    rt_arch: &str,
    candidates: &[String],
) -> Option<PathBuf> {
    for candidate in candidates {
        for root in roots {
            let ext_files = root
                .join("runtime")
                .join(ext_runtime_name)
                .join(rt_arch)
                .join(candidate)
                .join("active")
                .join("files");
            if ext_files.is_dir() {
                return Some(ext_files);
            }
        }
    }
    None
}

fn try_push_extension(
    roots: &[PathBuf],
    rt_arch: &str,
    rt_branch: &str,
    decl: ParsedExtensionDecl,
    mount_under_app: bool,
    seen_ext_dirs: &mut HashSet<(bool, PathBuf)>,
    extensions: &mut Vec<ResolvedFlatpakExtension>,
) {
    if seen_ext_dirs.contains(&(mount_under_app, decl.guest_rel_dir.clone())) {
        return;
    }
    let is_gl_dir = decl.name == GL32_EXTENSION_NAME;
    let lookup_name = if is_gl_dir {
        GL32_DEFAULT_RUNTIME_NAME
    } else {
        decl.name.as_str()
    };
    let candidates = decl.versions.unwrap_or_else(|| vec![rt_branch.to_string()]);
    if let Some(host_files) = find_extension_files(roots, lookup_name, rt_arch, &candidates) {
        seen_ext_dirs.insert((mount_under_app, decl.guest_rel_dir.clone()));
        extensions.push(ResolvedFlatpakExtension {
            host_files,
            guest_rel_dir: decl.guest_rel_dir,
            mount_under_app,
            is_gl_dir,
        });
    }
}

/// Returns `true` if `app_id` is a valid Flatpak application ID installed in one of `roots`.
pub(crate) fn is_installed_flatpak_in(roots: &[PathBuf], app_id: &str) -> bool {
    if validate_flatpak_app_id(app_id).is_err() {
        return false;
    }
    roots.iter().any(|root| {
        root.join("app")
            .join(app_id)
            .join("current")
            .join("active")
            .join("files")
            .is_dir()
    })
}

/// Returns `true` if `app_id` is a valid Flatpak application ID installed in the user or system Flatpak roots.
pub fn is_installed_flatpak(app_id: &str) -> bool {
    is_installed_flatpak_in(&default_flatpak_roots(), app_id)
}

/// Resolves an installed Flatpak application, its runtime, and its `GL.default` extension
/// from the user Flatpak installation (`$XDG_DATA_HOME/flatpak` / `$HOME/.local/share/flatpak`)
/// or the system installation (`/var/lib/flatpak`).
pub fn resolve_flatpak_app(app_id: &str) -> Result<ResolvedFlatpak, SupervisorError> {
    let roots = default_flatpak_roots();
    resolve_flatpak_app_in(&roots, app_id)
}

pub(crate) fn resolve_flatpak_app_in(
    roots: &[PathBuf],
    app_id: &str,
) -> Result<ResolvedFlatpak, SupervisorError> {
    validate_flatpak_app_id(app_id)?;

    let mut app_active = None;
    for root in roots {
        let candidate = root.join("app").join(app_id).join("current").join("active");
        if candidate.join("files").is_dir() {
            app_active = Some(candidate);
            break;
        }
    }
    let app_active = app_active.ok_or_else(|| {
        let searched = roots
            .iter()
            .map(|r| r.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        SupervisorError::Protocol(format!(
            "flatpak app `{app_id}` is not installed (searched: {searched})"
        ))
    })?;
    let app_files = app_active.join("files");

    let app_meta_path = app_active.join("metadata");
    let app_meta_raw = read_metadata_file(&app_meta_path)?;
    let app_meta = parse_app_metadata(&app_meta_raw, &app_meta_path)?;

    let runtime_parts: Vec<&str> = app_meta.runtime.split('/').collect();
    if runtime_parts.len() != 3 {
        return Err(SupervisorError::Protocol(format!(
            "invalid flatpak runtime `{}` in `{}` (expected `<name>/<arch>/<branch>`)",
            app_meta.runtime,
            app_meta_path.display()
        )));
    }
    let (rt_name, rt_arch, rt_branch) = (runtime_parts[0], runtime_parts[1], runtime_parts[2]);
    validate_flatpak_segment(rt_name, "runtime name")?;
    validate_flatpak_segment(rt_arch, "runtime arch")?;
    validate_flatpak_segment(rt_branch, "runtime branch")?;

    let mut runtime_active = None;
    for root in roots {
        let candidate = root
            .join("runtime")
            .join(rt_name)
            .join(rt_arch)
            .join(rt_branch)
            .join("active");
        if candidate.join("files").is_dir() {
            runtime_active = Some(candidate);
            break;
        }
    }
    let runtime_active = runtime_active.ok_or_else(|| {
        SupervisorError::Protocol(format!(
            "flatpak runtime `{}` required by `{app_id}` is not installed",
            app_meta.runtime
        ))
    })?;
    let runtime_files = runtime_active.join("files");

    let rt_meta_path = runtime_active.join("metadata");
    let rt_meta_contents = match read_metadata_file(&rt_meta_path) {
        Ok(contents) => Some(contents),
        Err(SupervisorError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            None
        }
        Err(err) => return Err(err),
    };
    let gl_candidates = match rt_meta_contents.as_deref() {
        Some(contents) => parse_gl_extension_candidates(contents, rt_branch)?,
        None => vec![rt_branch.to_string(), format!("{rt_branch}-extra")],
    };

    let gl_default_files = find_extension_files(roots, GL_DEFAULT_RUNTIME_NAME, rt_arch, &gl_candidates);

    let mut extensions = Vec::new();
    let mut seen_ext_dirs: HashSet<(bool, PathBuf)> = HashSet::new();
    let mut gtk3_theme_decls: Vec<(PathBuf, Vec<String>)> = Vec::new();

    if let Some(contents) = rt_meta_contents.as_deref() {
        let locale_ext_name = format!("{rt_name}.Locale");
        for decl in parse_extension_decls(contents, |ext_name| {
            is_allowlisted_runtime_extension(ext_name, &locale_ext_name)
        }) {
            if extensions.len() >= MAX_FLATPAK_EXTENSIONS {
                break;
            }
            if decl.name == GTK3THEME_EXTENSION_NAME {
                let candidates = decl.versions.unwrap_or_else(|| {
                    if rt_branch == "3.22" {
                        vec!["3.22".to_string()]
                    } else {
                        vec!["3.22".to_string(), rt_branch.to_string()]
                    }
                });
                gtk3_theme_decls.push((decl.guest_rel_dir, candidates));
                continue;
            }
            try_push_extension(
                roots,
                rt_arch,
                rt_branch,
                decl,
                false,
                &mut seen_ext_dirs,
                &mut extensions,
            );
        }
    }

    for decl in parse_extension_decls(&app_meta_raw, |_| true) {
        if extensions.len() >= MAX_FLATPAK_EXTENSIONS {
            break;
        }
        try_push_extension(
            roots,
            rt_arch,
            rt_branch,
            decl,
            true,
            &mut seen_ext_dirs,
            &mut extensions,
        );
    }

    if !gtk3_theme_decls.is_empty() && extensions.len() < MAX_FLATPAK_EXTENSIONS {
        let mut theme_exts = BTreeSet::new();
        for root in roots {
            let Ok(entries) = fs::read_dir(root.join("runtime")) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(ext_name) = name.to_str() else {
                    continue;
                };
                let Some(theme_name) = ext_name.strip_prefix(GTK3THEME_PREFIX) else {
                    continue;
                };
                if validate_flatpak_segment(ext_name, "Gtk3theme extension").is_err()
                    || validate_flatpak_segment(theme_name, "Gtk3theme name").is_err()
                {
                    continue;
                }
                theme_exts.insert(ext_name.to_string());
            }
        }
        'themes: for (base_dir, candidates) in gtk3_theme_decls {
            for ext_name in &theme_exts {
                if extensions.len() >= MAX_FLATPAK_EXTENSIONS {
                    break 'themes;
                }
                let Some(theme_name) = ext_name.strip_prefix(GTK3THEME_PREFIX) else {
                    continue;
                };
                let guest_rel_dir = base_dir.join(theme_name);
                if seen_ext_dirs.contains(&(false, guest_rel_dir.clone())) {
                    continue;
                }
                if let Some(host_files) =
                    find_extension_files(roots, ext_name, rt_arch, &candidates)
                {
                    seen_ext_dirs.insert((false, guest_rel_dir.clone()));
                    extensions.push(ResolvedFlatpakExtension {
                        host_files,
                        guest_rel_dir,
                        mount_under_app: false,
                        is_gl_dir: false,
                    });
                }
            }
        }
    }

    Ok(ResolvedFlatpak {
        app_id: app_id.to_string(),
        app_files,
        runtime_files,
        gl_default_files,
        extensions,
        command: app_meta.command,
        env: app_meta.env,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicI32 = AtomicI32::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "microbox-flatpak-{prefix}-{}-{nanos}-{n}",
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
    fn resolve_flatpak_app_in_parses_metadata_and_finds_runtime_and_gl() {
        let tmp = TempDir::new("resolve");
        let user_root = tmp.path().join("user-flatpak");
        let sys_root = tmp.path().join("sys-flatpak");

        // App installed in user root using commit + current/active symlinks.
        let app_commit = user_root
            .join("app")
            .join("com.example.App")
            .join("x86_64")
            .join("stable")
            .join("deadbeef");
        fs::create_dir_all(app_commit.join("files/bin")).unwrap();
        fs::write(
            app_commit.join("metadata"),
            "[Application]\nname=com.example.App\nruntime = org.gnome.Platform/x86_64/50\ncommand = example-app\n\n[Environment]\nFOO = bar\nCONTROL=val\x07\nPATH=/app/custom/bin\n",
        )
        .unwrap();
        let app_branch_dir = user_root
            .join("app")
            .join("com.example.App")
            .join("x86_64")
            .join("stable");
        symlink("deadbeef", app_branch_dir.join("active")).unwrap();
        symlink(
            "x86_64/stable",
            user_root.join("app").join("com.example.App").join("current"),
        )
        .unwrap();

        // GNOME runtime installed in system root with `versions = 25.08;25.08-extra;1.4`.
        let rt_commit = sys_root
            .join("runtime")
            .join("org.gnome.Platform")
            .join("x86_64")
            .join("50")
            .join("cafebabe");
        fs::create_dir_all(rt_commit.join("files/bin")).unwrap();
        fs::write(
            rt_commit.join("metadata"),
            "[Runtime]\nname=org.gnome.Platform\n\n[Extension org.freedesktop.Platform.GL]\nversions = 25.08;25.08-extra;1.4\n",
        )
        .unwrap();
        symlink(
            "cafebabe",
            sys_root
                .join("runtime")
                .join("org.gnome.Platform")
                .join("x86_64")
                .join("50")
                .join("active"),
        )
        .unwrap();

        // Only 25.08-extra GL.default installed in system root (tests multi-version list probing).
        let gl_commit = sys_root
            .join("runtime")
            .join("org.freedesktop.Platform.GL.default")
            .join("x86_64")
            .join("25.08-extra")
            .join("112233");
        fs::create_dir_all(gl_commit.join("files/lib")).unwrap();
        symlink(
            "112233",
            sys_root
                .join("runtime")
                .join("org.freedesktop.Platform.GL.default")
                .join("x86_64")
                .join("25.08-extra")
                .join("active"),
        )
        .unwrap();

        let resolved =
            resolve_flatpak_app_in(&[user_root.clone(), sys_root.clone()], "com.example.App")
                .expect("resolve flatpak app across user + system roots");
        assert_eq!(resolved.app_id, "com.example.App");
        assert_eq!(
            resolved.app_files,
            user_root.join("app/com.example.App/current/active/files")
        );
        assert_eq!(
            resolved.runtime_files,
            sys_root.join("runtime/org.gnome.Platform/x86_64/50/active/files")
        );
        assert_eq!(
            resolved.gl_default_files,
            Some(
                sys_root
                    .join("runtime/org.freedesktop.Platform.GL.default/x86_64/25.08-extra/active/files")
            )
        );
        assert_eq!(resolved.command, "example-app");
        assert_eq!(resolved.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(resolved.env.get("CONTROL").map(String::as_str), Some("val"));
        assert_eq!(
            resolved.env.get("PATH").map(String::as_str),
            Some("/app/custom/bin")
        );

        // Rejects symlinked metadata file via O_NOFOLLOW.
        let evil_target = tmp.path().join("evil-meta");
        fs::write(&evil_target, "[Application]\nruntime=a/b/c\ncommand=sh\n").unwrap();
        fs::remove_file(app_commit.join("metadata")).unwrap();
        symlink(&evil_target, app_commit.join("metadata")).unwrap();
        let sym_err = resolve_flatpak_app_in(&[user_root.clone(), sys_root.clone()], "com.example.App")
            .unwrap_err();
        assert!(matches!(sym_err, SupervisorError::Io { .. }));

        // Rejects bad runtime segments (`..`) and bad GL version segments (`..`).
        fs::remove_file(app_commit.join("metadata")).unwrap();
        fs::write(
            app_commit.join("metadata"),
            "[Application]\nruntime=org.gnome.Platform/../50\ncommand=example-app\n",
        )
        .unwrap();
        assert!(matches!(
            resolve_flatpak_app_in(&[user_root.clone(), sys_root.clone()], "com.example.App"),
            Err(SupervisorError::Protocol(_))
        ));

        fs::write(
            app_commit.join("metadata"),
            "[Application]\nruntime=org.gnome.Platform/x86_64/50\ncommand=example-app\n",
        )
        .unwrap();
        fs::write(
            rt_commit.join("metadata"),
            "[Extension org.freedesktop.Platform.GL]\nversions = 25.08;../escape\n",
        )
        .unwrap();
        assert!(matches!(
            resolve_flatpak_app_in(&[user_root, sys_root], "com.example.App"),
            Err(SupervisorError::Protocol(_))
        ));
    }

    #[test]
    fn resolve_flatpak_app_in_discovers_runtime_extensions_and_rejects_bad_dirs() {
        let tmp = TempDir::new("extensions");
        let root = tmp.path().join("flatpak");

        let app_commit = root
            .join("app")
            .join("com.example.Media")
            .join("x86_64")
            .join("stable")
            .join("app123");
        fs::create_dir_all(app_commit.join("files/bin")).unwrap();
        fs::write(
            app_commit.join("metadata"),
            "\
[Application]
name=com.example.Media
runtime=org.freedesktop.Platform/x86_64/25.08
command=media-app

[Extension com.example.Media.Plugin]
directory=plugins/media
version=1.0

[Extension org.freedesktop.Platform.GL32]
directory=lib/i386-linux-gnu/GL
versions=25.08;25.08-extra
",
        )
        .unwrap();
        let app_branch = root.join("app/com.example.Media/x86_64/stable");
        symlink("app123", app_branch.join("active")).unwrap();
        symlink(
            "x86_64/stable",
            root.join("app/com.example.Media/current"),
        )
        .unwrap();

        let rt_commit = root
            .join("runtime")
            .join("org.freedesktop.Platform")
            .join("x86_64")
            .join("25.08")
            .join("rt123");
        fs::create_dir_all(rt_commit.join("files/usr")).unwrap();
        fs::write(
            rt_commit.join("metadata"),
            "\
[Runtime]
name=org.freedesktop.Platform

[Extension org.freedesktop.Platform.ffmpeg-full]
directory=lib/x86_64-linux-gnu/ffmpeg
version=25.08

[Extension org.freedesktop.Platform.openh264]
directory=lib/x86_64-linux-gnu/openh264
versions=2.5.1;2.4.1

[Extension org.freedesktop.Platform.Locale]
directory=share/runtime/locale

[Extension org.gtk.Gtk3theme]
directory=share/runtime/share/themes
version=3.22

[Extension org.freedesktop.Platform.VAAPI.Intel]
directory=../etc
versions=25.08

[Extension org.freedesktop.Platform.VAAPI.nvidia]
directory=lib/x86_64-linux-gnu/nvidia
versions=../bad
",
        )
        .unwrap();
        symlink(
            "rt123",
            root.join("runtime/org.freedesktop.Platform/x86_64/25.08/active"),
        )
        .unwrap();

        // Install ffmpeg-full (25.08), openh264 (2.4.1), Locale (fallback 25.08),
        // app extension com.example.Media.Plugin (1.0), GL32.default (25.08-extra),
        // Gtk3theme.Adwaita-dark (3.22), plus VAAPI.nvidia (25.08 on disk, which must
        // NOT be matched because its explicit versions=../bad has only invalid tokens
        // and must not fall back).
        for (ext_name, ver) in [
            ("org.freedesktop.Platform.ffmpeg-full", "25.08"),
            ("org.freedesktop.Platform.openh264", "2.4.1"),
            ("org.freedesktop.Platform.Locale", "25.08"),
            ("org.freedesktop.Platform.VAAPI.nvidia", "25.08"),
            ("com.example.Media.Plugin", "1.0"),
            ("org.freedesktop.Platform.GL32.default", "25.08-extra"),
            ("org.gtk.Gtk3theme.Adwaita-dark", "3.22"),
        ] {
            let ext_commit = root
                .join("runtime")
                .join(ext_name)
                .join("x86_64")
                .join(ver)
                .join("ext123");
            fs::create_dir_all(ext_commit.join("files")).unwrap();
            symlink(
                "ext123",
                root.join("runtime")
                    .join(ext_name)
                    .join("x86_64")
                    .join(ver)
                    .join("active"),
            )
            .unwrap();
        }

        let resolved = resolve_flatpak_app_in(std::slice::from_ref(&root), "com.example.Media")
            .expect("resolve runtime extensions");
        assert_eq!(
            resolved.extensions,
            vec![
                ResolvedFlatpakExtension {
                    host_files: root.join(
                        "runtime/org.freedesktop.Platform.ffmpeg-full/x86_64/25.08/active/files"
                    ),
                    guest_rel_dir: PathBuf::from("lib/x86_64-linux-gnu/ffmpeg"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
                ResolvedFlatpakExtension {
                    host_files: root.join(
                        "runtime/org.freedesktop.Platform.openh264/x86_64/2.4.1/active/files"
                    ),
                    guest_rel_dir: PathBuf::from("lib/x86_64-linux-gnu/openh264"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
                ResolvedFlatpakExtension {
                    host_files: root
                        .join("runtime/org.freedesktop.Platform.Locale/x86_64/25.08/active/files"),
                    guest_rel_dir: PathBuf::from("share/runtime/locale"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
                ResolvedFlatpakExtension {
                    host_files: root
                        .join("runtime/com.example.Media.Plugin/x86_64/1.0/active/files"),
                    guest_rel_dir: PathBuf::from("plugins/media"),
                    mount_under_app: true,
                    is_gl_dir: false,
                },
                ResolvedFlatpakExtension {
                    host_files: root.join(
                        "runtime/org.freedesktop.Platform.GL32.default/x86_64/25.08-extra/active/files"
                    ),
                    guest_rel_dir: PathBuf::from("lib/i386-linux-gnu/GL"),
                    mount_under_app: true,
                    is_gl_dir: true,
                },
                ResolvedFlatpakExtension {
                    host_files: root
                        .join("runtime/org.gtk.Gtk3theme.Adwaita-dark/x86_64/3.22/active/files"),
                    guest_rel_dir: PathBuf::from("share/runtime/share/themes/Adwaita-dark"),
                    mount_under_app: false,
                    is_gl_dir: false,
                },
            ]
        );
    }

    #[test]
    fn is_installed_flatpak_in_detects_installed_and_rejects_non_app_id() {
        let tmp = TempDir::new("is-installed");
        let user_root = tmp.path().join("user-flatpak");
        let sys_root = tmp.path().join("sys-flatpak");
        let roots = vec![user_root.clone(), sys_root.clone()];

        assert!(!is_installed_flatpak_in(&roots, "com.spotify.Client"));
        assert!(!is_installed_flatpak_in(&roots, "firefox"));
        assert!(!is_installed_flatpak_in(&roots, "../evil"));

        let app_files = sys_root
            .join("app")
            .join("com.spotify.Client")
            .join("current")
            .join("active")
            .join("files");
        fs::create_dir_all(&app_files).unwrap();

        assert!(is_installed_flatpak_in(&roots, "com.spotify.Client"));
        assert!(!is_installed_flatpak_in(&roots, "org.mozilla.firefox"));
        assert!(!is_installed_flatpak_in(&roots, "firefox"));
    }
}
