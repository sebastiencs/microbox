use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use microbox_core::ThemeSnapshot;

const MAX_INI_BYTES: u64 = 32 * 1024;
const MAX_GDBUS_BYTES: u64 = 32 * 1024;
const MAX_THEME_VALUE_LEN: usize = 128;
const PORTAL_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const PORTAL_PROBE_POLL: Duration = Duration::from_millis(10);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct GtkIniSettings {
    pub prefer_dark: Option<bool>,
    pub gtk_theme: Option<String>,
    pub icon_theme: Option<String>,
    pub cursor_theme: Option<String>,
    pub cursor_size: Option<u32>,
    pub font_name: Option<String>,
}

fn sanitize_theme_value(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
        || trimmed.chars().any(|c| c.is_control())
    {
        return None;
    }
    let cleaned = if trimmed.len() > max_len {
        let end = trimmed.floor_char_boundary(max_len);
        trimmed[..end].to_string()
    } else {
        trimmed.to_string()
    };
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Parses `[Settings]` key=value lines from a GTK `settings.ini` string.
pub fn parse_gtk_settings_ini(contents: &str) -> GtkIniSettings {
    let mut out = GtkIniSettings::default();
    let mut in_settings = false;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_settings = line[1..line.len() - 1].trim() == "Settings";
            continue;
        }
        if !in_settings {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        match key {
            "gtk-application-prefer-dark-theme" => {
                if val == "1" || val.eq_ignore_ascii_case("true") {
                    out.prefer_dark = Some(true);
                } else if val == "0" || val.eq_ignore_ascii_case("false") {
                    out.prefer_dark = Some(false);
                }
            }
            "gtk-theme-name" => {
                if let Some(v) = sanitize_theme_value(val, MAX_THEME_VALUE_LEN) {
                    out.gtk_theme = Some(v);
                }
            }
            "gtk-icon-theme-name" => {
                if let Some(v) = sanitize_theme_value(val, MAX_THEME_VALUE_LEN) {
                    out.icon_theme = Some(v);
                }
            }
            "gtk-cursor-theme-name" => {
                if let Some(v) = sanitize_theme_value(val, MAX_THEME_VALUE_LEN) {
                    out.cursor_theme = Some(v);
                }
            }
            "gtk-cursor-theme-size" => {
                if let Ok(n) = val.parse::<u32>()
                    && (1..=256).contains(&n)
                {
                    out.cursor_size = Some(n);
                }
            }
            "gtk-font-name" => {
                if let Some(v) = sanitize_theme_value(val, MAX_THEME_VALUE_LEN) {
                    out.font_name = Some(v);
                }
            }
            _ => {}
        }
    }

    out
}

fn read_bounded_ini(path: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_INI_BYTES).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn extract_gvariant_value<'a>(stdout: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("'{key}'");
    let mut search_from = 0;
    while let Some(rel_idx) = stdout[search_from..].find(&needle) {
        let after_key = &stdout[search_from + rel_idx + needle.len()..];
        let trimmed = after_key.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let after_ws = after_colon.trim_start();
            if let Some(inside) = after_ws.strip_prefix('<')
                && let Some((val, _)) = inside.split_once('>')
            {
                return Some(val.trim());
            }
        }
        search_from += rel_idx + needle.len();
    }
    None
}

fn parse_gvariant_uint32(val: &str) -> Option<u32> {
    let rest = val.strip_prefix("uint32")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    rest.trim().parse::<u32>().ok()
}

fn parse_unit_channel(raw: &str) -> Option<u16> {
    let v: f64 = raw.trim().parse().ok()?;
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return None;
    }
    Some((v * 65535.0).round() as u16)
}

/// Parses `gdbus call ... org.freedesktop.portal.Settings.ReadAll '["org.freedesktop.appearance"]'`
/// output into `(color_scheme, contrast, accent_color_rgb)`.
pub fn parse_portal_appearance(stdout: &str) -> (Option<u32>, Option<u32>, Option<[u16; 3]>) {
    let color_scheme = extract_gvariant_value(stdout, "color-scheme")
        .and_then(parse_gvariant_uint32)
        .filter(|&n| n <= 2);
    let contrast = extract_gvariant_value(stdout, "contrast")
        .and_then(parse_gvariant_uint32)
        .filter(|&n| n <= 1);
    let accent_color_rgb = extract_gvariant_value(stdout, "accent-color").and_then(|val| {
        let inner = val.strip_prefix('(')?.strip_suffix(')')?;
        let mut parts = inner.split(',');
        let r = parse_unit_channel(parts.next()?)?;
        let g = parse_unit_channel(parts.next()?)?;
        let b = parse_unit_channel(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some([r, g, b])
    });

    (color_scheme, contrast, accent_color_rgb)
}

fn probe_portal_appearance() -> (Option<u32>, Option<u32>, Option<[u16; 3]>) {
    let Ok(mut child) = Command::new("/usr/bin/gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.freedesktop.portal.Desktop",
            "--object-path",
            "/org/freedesktop/portal/desktop",
            "--method",
            "org.freedesktop.portal.Settings.ReadAll",
            r#"["org.freedesktop.appearance"]"#,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return (None, None, None);
    };

    let deadline = Instant::now() + PORTAL_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                    break None;
                };
                if remaining.is_zero() {
                    break None;
                }
                thread::sleep(remaining.min(PORTAL_PROBE_POLL));
            }
            Err(_) => break None,
        }
    };

    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        return (None, None, None);
    };

    if !status.success() {
        return (None, None, None);
    }

    let Some(stdout) = child.stdout.take() else {
        return (None, None, None);
    };
    let mut buf = Vec::new();
    if stdout.take(MAX_GDBUS_BYTES).read_to_end(&mut buf).is_err() {
        return (None, None, None);
    }
    let text = String::from_utf8_lossy(&buf);
    parse_portal_appearance(&text)
}

fn host_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(xdg);
        if path.is_absolute() {
            return Some(path);
        }
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    let home_path = PathBuf::from(home);
    home_path.is_absolute().then(|| home_path.join(".config"))
}

/// Probes safe host visual preferences (env, GTK3/4 settings.ini, and xdg-desktop-portal
/// `org.freedesktop.appearance`) with bounded reads and timeouts. Never fails VM boot.
pub fn probe_host_theme() -> ThemeSnapshot {
    let config_dir = host_config_dir();
    let gtk4 = config_dir
        .as_ref()
        .and_then(|dir| read_bounded_ini(&dir.join("gtk-4.0/settings.ini")))
        .map(|s| parse_gtk_settings_ini(&s))
        .unwrap_or_default();
    let gtk3 = config_dir
        .as_ref()
        .and_then(|dir| read_bounded_ini(&dir.join("gtk-3.0/settings.ini")))
        .map(|s| parse_gtk_settings_ini(&s))
        .unwrap_or_default();

    let (mut color_scheme, contrast, accent_color_rgb) = probe_portal_appearance();

    let env_gtk_theme = std::env::var("GTK_THEME")
        .ok()
        .and_then(|v| sanitize_theme_value(&v, MAX_THEME_VALUE_LEN));
    let env_cursor_theme = std::env::var("XCURSOR_THEME")
        .ok()
        .and_then(|v| sanitize_theme_value(&v, MAX_THEME_VALUE_LEN));
    let env_cursor_size = std::env::var("XCURSOR_SIZE")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&n| (1..=256).contains(&n));

    let gtk_theme = env_gtk_theme.or(gtk4.gtk_theme).or(gtk3.gtk_theme);
    let icon_theme = gtk4
        .icon_theme
        .clone()
        .filter(|t| t != "hicolor")
        .or_else(|| gtk3.icon_theme.clone().filter(|t| t != "hicolor"))
        .or(gtk4.icon_theme)
        .or(gtk3.icon_theme);
    let cursor_theme = env_cursor_theme.or(gtk4.cursor_theme).or(gtk3.cursor_theme);
    let cursor_size = env_cursor_size.or(gtk4.cursor_size).or(gtk3.cursor_size);
    let font_name = gtk4.font_name.or(gtk3.font_name);

    let prefer_dark = match color_scheme {
        Some(1) => true,
        Some(2) => false,
        _ => gtk4.prefer_dark.or(gtk3.prefer_dark).unwrap_or_else(|| {
            gtk_theme.as_deref().is_some_and(|t| {
                t.ends_with(":dark") || t.ends_with("-dark") || t.ends_with("-Dark")
            })
        }),
    };
    if color_scheme.is_none() && prefer_dark {
        color_scheme = Some(1);
    }

    ThemeSnapshot {
        color_scheme,
        accent_color_rgb,
        contrast,
        prefer_dark,
        gtk_theme,
        icon_theme,
        cursor_theme,
        cursor_size,
        font_name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_gtk_settings_ini_extracts_sanitized_fields() {
        let ini = r#"
# Top comment
[OtherSection]
gtk-theme-name=IgnoredTheme

[Settings]
; Semicolon comment
gtk-application-prefer-dark-theme = true
gtk-theme-name = Adwaita-dark
gtk-icon-theme-name = Papirus-Dark
gtk-cursor-theme-name = Bibata-Modern-Ice
gtk-cursor-theme-size = 24
gtk-font-name = Inter 11

[TailSection]
gtk-font-name=ShouldBeIgnored
"#;
        assert_eq!(
            parse_gtk_settings_ini(ini),
            GtkIniSettings {
                prefer_dark: Some(true),
                gtk_theme: Some("Adwaita-dark".to_string()),
                icon_theme: Some("Papirus-Dark".to_string()),
                cursor_theme: Some("Bibata-Modern-Ice".to_string()),
                cursor_size: Some(24),
                font_name: Some("Inter 11".to_string()),
            }
        );

        let sanitized_ini = format!(
            "[Settings]\n\
             gtk-application-prefer-dark-theme=0\n\
             gtk-theme-name=Bad\x07Theme\n\
             gtk-icon-theme-name=\n\
             gtk-cursor-theme-size=0\n\
             gtk-font-name={}\n",
            "é".repeat(80)
        );
        let parsed = parse_gtk_settings_ini(&sanitized_ini);
        assert_eq!(parsed.prefer_dark, Some(false));
        assert_eq!(parsed.gtk_theme, None);
        assert_eq!(parsed.icon_theme, None);
        assert_eq!(parsed.cursor_size, None);
        let font = parsed.font_name.expect("truncated utf-8 font name");
        assert!(font.len() <= MAX_THEME_VALUE_LEN);
        assert_eq!(font.chars().count(), 64);
    }

    #[test]
    fn parse_portal_appearance_handles_gvariant_and_malformed_inputs() {
        let sample = "({'org.freedesktop.appearance': {'contrast': <uint32 0>, 'color-scheme': <uint32 1>, 'accent-color': <(0.41960784313725491, 0.64313725490196083, 1.0)>}},)\n";
        let (scheme, contrast, accent) = parse_portal_appearance(sample);
        assert_eq!(scheme, Some(1));
        assert_eq!(contrast, Some(0));
        assert_eq!(accent, Some([27499, 42148, 65535]));

        assert_eq!(parse_portal_appearance("({},)"), (None, None, None));
        assert_eq!(parse_portal_appearance("not gvariant"), (None, None, None));
        assert_eq!(
            parse_portal_appearance(
                "({'org.freedesktop.appearance': {'contrast': <uint32 9>, 'color-scheme': <uint32 3>, 'accent-color': <(NaN, 0.5, 1.5)>}},)"
            ),
            (None, None, None)
        );
        assert_eq!(
            parse_portal_appearance(
                "({'org.freedesktop.appearance': {'color-scheme': <uint32 2>, 'accent-color': <(0.0, 0.5)>}},)"
            ),
            (Some(2), None, None)
        );
    }
}
