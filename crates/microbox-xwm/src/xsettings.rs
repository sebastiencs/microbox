/// Encodes an XSETTINGS 0.5 binary property blob for `_XSETTINGS_SETTINGS`.
pub fn encode_xsettings(serial: u32, scale_120: u32) -> Vec<u8> {
    let scale = (scale_120.max(60) as f64) / 120.0;
    let xft_dpi = (scale * 96.0 * 1024.0).round() as i32;
    let gdk_scale = scale.ceil().max(1.0) as i32;
    let gdk_unscaled_dpi: i32 = 96 * 1024;

    let settings = [
        ("Gdk/UnscaledDPI", gdk_unscaled_dpi),
        ("Gdk/WindowScalingFactor", gdk_scale),
        ("Xft/DPI", xft_dpi),
    ];

    let mut buf = Vec::with_capacity(128);
    // Header (12 bytes): byte-order LSBFirst (0) + 3 pad bytes, serial, n_settings.
    buf.extend_from_slice(&[0u8, 0, 0, 0]);
    buf.extend_from_slice(&serial.to_le_bytes());
    buf.extend_from_slice(&(settings.len() as u32).to_le_bytes());

    for (name, value) in settings {
        let name_bytes = name.as_bytes();
        let pad = (4 - (name_bytes.len() % 4)) % 4;
        // SettingType::Integer (0), 1 pad byte, name_len (u16 LE).
        buf.push(0u8);
        buf.push(0u8);
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(name_bytes);
        buf.resize(buf.len() + pad, 0u8);
        buf.extend_from_slice(&serial.to_le_bytes());
        buf.extend_from_slice(&value.to_le_bytes());
    }

    buf
}

/// Merges an updated `Xft.dpi` entry into an existing `RESOURCE_MANAGER` string.
pub fn format_xft_dpi_resource(existing: &str, scale_120: u32) -> String {
    let dpi = ((scale_120.max(60) as f64 / 120.0) * 96.0).round() as u32;
    let mut out = String::new();
    for line in existing.lines() {
        if !line.is_empty() && !line.starts_with("Xft.dpi:") {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str(&format!("Xft.dpi:\t{dpi}\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_u16_le(bytes: &[u8], off: usize) -> u16 {
        u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap())
    }

    fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
    }

    fn read_i32_le(bytes: &[u8], off: usize) -> i32 {
        i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
    }

    fn decode_integer_settings(blob: &[u8]) -> (u8, u32, Vec<(String, u32, i32)>) {
        assert!(blob.len() >= 12);
        let byte_order = blob[0];
        assert_eq!(&blob[1..4], &[0, 0, 0]);
        let serial = read_u32_le(blob, 4);
        let count = read_u32_le(blob, 8) as usize;

        let mut off = 12;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            assert_eq!(blob[off], 0); // SettingType::Integer
            assert_eq!(blob[off + 1], 0);
            let name_len = read_u16_le(blob, off + 2) as usize;
            off += 4;
            let name = std::str::from_utf8(&blob[off..off + name_len])
                .unwrap()
                .to_string();
            off += name_len;
            let pad = (4 - (name_len % 4)) % 4;
            assert!(blob[off..off + pad].iter().all(|&b| b == 0));
            off += pad;
            let last_change_serial = read_u32_le(blob, off);
            let value = read_i32_le(blob, off + 4);
            off += 8;
            out.push((name, last_change_serial, value));
        }
        assert_eq!(off, blob.len());
        (byte_order, serial, out)
    }

    #[test]
    fn encodes_xsettings_header_padding_and_xft_dpi_resource() {
        let blob_1x = encode_xsettings(5, 120);
        let (order, serial, entries) = decode_integer_settings(&blob_1x);
        assert_eq!(order, 0);
        assert_eq!(serial, 5);
        assert_eq!(
            entries,
            vec![
                ("Gdk/UnscaledDPI".to_string(), 5, 98_304),
                ("Gdk/WindowScalingFactor".to_string(), 5, 1),
                ("Xft/DPI".to_string(), 5, 98_304),
            ]
        );

        let blob_15x = encode_xsettings(7, 180);
        let (_, serial_15x, entries_15x) = decode_integer_settings(&blob_15x);
        assert_eq!(serial_15x, 7);
        assert_eq!(
            entries_15x,
            vec![
                ("Gdk/UnscaledDPI".to_string(), 7, 98_304),
                ("Gdk/WindowScalingFactor".to_string(), 7, 2),
                ("Xft/DPI".to_string(), 7, 147_456),
            ]
        );

        let blob_clamped = encode_xsettings(1, 30);
        let (_, _, entries_clamped) = decode_integer_settings(&blob_clamped);
        assert_eq!(
            entries_clamped,
            vec![
                ("Gdk/UnscaledDPI".to_string(), 1, 98_304),
                ("Gdk/WindowScalingFactor".to_string(), 1, 1),
                ("Xft/DPI".to_string(), 1, 49_152),
            ]
        );

        assert_eq!(format_xft_dpi_resource("", 120), "Xft.dpi:\t96\n");
        assert_eq!(
            format_xft_dpi_resource("*antialias:\t1\n\nXft.dpi:\t96\n*hinting:\t1\n", 180),
            "*antialias:\t1\n*hinting:\t1\nXft.dpi:\t144\n"
        );
        assert_eq!(format_xft_dpi_resource("Xft.dpi: 120", 30), "Xft.dpi:\t48\n");
    }
}
