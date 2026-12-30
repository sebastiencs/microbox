use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use microbox_core::ThemeSnapshot;
use tema_dbus::blocking::BlockingClient;
use tema_dbus::wire::{Message, Value};

const MAX_INI_BYTES: u64 = 32 * 1024;
pub(crate) const MAX_THEME_VALUE_LEN: usize = 128;
const PORTAL_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Default, PartialEq, Eq)]
pub struct GtkIniSettings {
    pub prefer_dark: Option<bool>,
    pub gtk_theme: Option<String>,
    pub icon_theme: Option<String>,
    pub cursor_theme: Option<String>,
    pub cursor_size: Option<u32>,
    pub font_name: Option<String>,
}

pub(crate) fn sanitize_theme_value(raw: &str, max_len: usize) -> Option<String> {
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

fn scale_unit_channel(val: &Value) -> Option<u16> {
    let Value::Double(v) = val else {
        return None;
    };
    if !v.is_finite() || !(0.0..=1.0).contains(v) {
        return None;
    }
    Some((v * 65535.0).round() as u16)
}

pub(crate) fn extract_accent_color_rgb(val: &Value) -> Option<[u16; 3]> {
    let Value::Struct(fields) = val else {
        return None;
    };
    if fields.len() != 3 {
        return None;
    }
    let r = scale_unit_channel(&fields[0])?;
    let g = scale_unit_channel(&fields[1])?;
    let b = scale_unit_channel(&fields[2])?;
    Some([r, g, b])
}

/// Decodes a `org.freedesktop.portal.Settings.ReadAll` `a{sa{sv}}` D-Bus reply body into
/// `(color_scheme, contrast, accent_color_rgb)`.
pub fn extract_portal_appearance_from_value(
    body: &[Value],
) -> (Option<u32>, Option<u32>, Option<[u16; 3]>) {
    let Some(Value::Array {
        items: ns_entries, ..
    }) = body.first()
    else {
        return (None, None, None);
    };

    let mut color_scheme = None;
    let mut contrast = None;
    let mut accent_color_rgb = None;

    for ns_entry in ns_entries {
        let Value::DictEntry(ns_key, ns_val) = ns_entry else {
            continue;
        };
        let Value::String(ns) = ns_key.as_ref() else {
            continue;
        };
        if ns != "org.freedesktop.appearance" {
            continue;
        }
        let Value::Array {
            items: kv_entries, ..
        } = ns_val.as_ref()
        else {
            continue;
        };

        for kv_entry in kv_entries {
            let Value::DictEntry(k_val, v_val) = kv_entry else {
                continue;
            };
            let Value::String(key) = k_val.as_ref() else {
                continue;
            };
            let mut val = v_val.as_ref();
            while let Value::Variant(inner) = val {
                val = inner.as_ref();
            }
            match key.as_str() {
                "color-scheme" => {
                    if let Value::Uint32(n) = val
                        && *n <= 2
                    {
                        color_scheme = Some(*n);
                    }
                }
                "contrast" => {
                    if let Value::Uint32(n) = val
                        && *n <= 1
                    {
                        contrast = Some(*n);
                    }
                }
                "accent-color" => {
                    if let Some(rgb) = extract_accent_color_rgb(val) {
                        accent_color_rgb = Some(rgb);
                    }
                }
                _ => {}
            }
        }
    }

    (color_scheme, contrast, accent_color_rgb)
}

fn probe_portal_appearance() -> (Option<u32>, Option<u32>, Option<[u16; 3]>) {
    let Ok(mut client) = BlockingClient::connect_session(PORTAL_PROBE_TIMEOUT) else {
        return (None, None, None);
    };
    let msg = Message::method_call(
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.Settings",
        "ReadAll",
    )
    .arg(Value::string_array(vec![
        "org.freedesktop.appearance".into(),
    ]));
    let Ok(reply) = client.call(msg, &[], PORTAL_PROBE_TIMEOUT) else {
        return (None, None, None);
    };
    extract_portal_appearance_from_value(&reply.msg.body)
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
    fn extract_portal_appearance_handles_dbus_values_and_invalid_ranges() {
        let valid_reply = vec![Value::Array {
            elem_sig: "{sa{sv}}".to_string(),
            items: vec![
                Value::DictEntry(
                    Box::new(Value::String("org.other.ns".to_string())),
                    Box::new(Value::dict_sv(vec![(
                        "color-scheme".to_string(),
                        Value::Uint32(2),
                    )])),
                ),
                Value::DictEntry(
                    Box::new(Value::String("org.freedesktop.appearance".to_string())),
                    Box::new(Value::dict_sv(vec![
                        ("contrast".to_string(), Value::Uint32(0)),
                        ("color-scheme".to_string(), Value::Uint32(1)),
                        (
                            "accent-color".to_string(),
                            Value::Struct(vec![
                                Value::Double(0.41960784313725491),
                                Value::Double(0.64313725490196083),
                                Value::Double(1.0),
                            ]),
                        ),
                    ])),
                ),
            ],
        }];
        assert_eq!(
            extract_portal_appearance_from_value(&valid_reply),
            (Some(1), Some(0), Some([27499, 42148, 65535]))
        );

        assert_eq!(
            extract_portal_appearance_from_value(&[Value::Array {
                elem_sig: "{sa{sv}}".to_string(),
                items: vec![],
            }]),
            (None, None, None)
        );
        assert_eq!(extract_portal_appearance_from_value(&[]), (None, None, None));

        let invalid_ranges = vec![Value::Array {
            elem_sig: "{sa{sv}}".to_string(),
            items: vec![Value::DictEntry(
                Box::new(Value::String("org.freedesktop.appearance".to_string())),
                Box::new(Value::dict_sv(vec![
                    ("contrast".to_string(), Value::Uint32(9)),
                    ("color-scheme".to_string(), Value::Uint32(3)),
                    (
                        "accent-color".to_string(),
                        Value::Struct(vec![
                            Value::Double(f64::NAN),
                            Value::Double(0.5),
                            Value::Double(1.5),
                        ]),
                    ),
                ])),
            )],
        }];
        assert_eq!(
            extract_portal_appearance_from_value(&invalid_ranges),
            (None, None, None)
        );

        let partial = vec![Value::Array {
            elem_sig: "{sa{sv}}".to_string(),
            items: vec![Value::DictEntry(
                Box::new(Value::String("org.freedesktop.appearance".to_string())),
                Box::new(Value::dict_sv(vec![
                    ("color-scheme".to_string(), Value::Uint32(2)),
                    (
                        "accent-color".to_string(),
                        Value::Struct(vec![Value::Double(0.0), Value::Double(0.5)]),
                    ),
                ])),
            )],
        }];
        assert_eq!(
            extract_portal_appearance_from_value(&partial),
            (Some(2), None, None)
        );
    }
}
