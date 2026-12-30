use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use microbox_core::validate_flatpak_app_id;

use crate::supervisor::{SupervisorError, io_err};

const SYSTEM_FLATPAK_ROOT: &str = "/var/lib/flatpak";
const MAX_METADATA_BYTES: usize = 64 * 1024;
const GL_EXTENSION_SECTION: &str = "Extension org.freedesktop.Platform.GL";
const GL_DEFAULT_RUNTIME_NAME: &str = "org.freedesktop.Platform.GL.default";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFlatpak {
    pub app_id: String,
    pub app_files: PathBuf,
    pub runtime_files: PathBuf,
    pub gl_default_files: Option<PathBuf>,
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
    let gl_candidates = match read_metadata_file(&rt_meta_path) {
        Ok(contents) => parse_gl_extension_candidates(&contents, rt_branch)?,
        Err(SupervisorError::Io { ref source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            vec![rt_branch.to_string(), format!("{rt_branch}-extra")]
        }
        Err(err) => return Err(err),
    };

    let mut gl_default_files = None;
    'gl_search: for candidate in &gl_candidates {
        for root in roots {
            let gl_files = root
                .join("runtime")
                .join(GL_DEFAULT_RUNTIME_NAME)
                .join(rt_arch)
                .join(candidate)
                .join("active")
                .join("files");
            if gl_files.is_dir() {
                gl_default_files = Some(gl_files);
                break 'gl_search;
            }
        }
    }

    Ok(ResolvedFlatpak {
        app_id: app_id.to_string(),
        app_files,
        runtime_files,
        gl_default_files,
        command: app_meta.command,
        env: app_meta.env,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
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
}
