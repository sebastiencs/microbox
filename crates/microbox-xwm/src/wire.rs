use std::io;

/// A single decoded Wayland wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WlMsg {
    pub obj_id: u32,
    pub opcode: u16,
    pub payload: Vec<u8>,
}

/// Parses complete Wayland wire messages from `buf`, draining parsed bytes
/// and leaving any trailing partial message bytes in `buf`.
pub fn parse_wl_messages(buf: &mut Vec<u8>) -> io::Result<Vec<WlMsg>> {
    let mut msgs = Vec::new();
    let mut offset = 0usize;
    while buf.len() - offset >= 8 {
        let obj_id = u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap());
        let size_op = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().unwrap());
        let opcode = (size_op & 0xffff) as u16;
        let size = (size_op >> 16) as usize;
        if size < 8 || size % 4 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid wayland message size {size}"),
            ));
        }
        if buf.len() - offset < size {
            break;
        }
        let payload = buf[offset + 8..offset + size].to_vec();
        msgs.push(WlMsg {
            obj_id,
            opcode,
            payload,
        });
        offset += size;
    }
    if offset > 0 {
        buf.drain(..offset);
    }
    Ok(msgs)
}

/// Appends a single Wayland wire message to `out`.
pub fn encode_wl_message(out: &mut Vec<u8>, obj_id: u32, opcode: u16, payload: &[u8]) {
    let size = 8 + payload.len();
    debug_assert!(size <= u16::MAX as usize && payload.len() % 4 == 0);
    let size_op = ((size as u32) << 16) | (opcode as u32);
    out.extend_from_slice(&obj_id.to_ne_bytes());
    out.extend_from_slice(&size_op.to_ne_bytes());
    out.extend_from_slice(payload);
}

pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_ne_bytes());
}

pub fn put_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_ne_bytes());
}

pub fn put_string(out: &mut Vec<u8>, s: &str) {
    let len = (s.len() + 1) as u32;
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    let pad = (4 - ((s.len() + 1) % 4)) % 4;
    out.extend(std::iter::repeat_n(0u8, pad));
}

pub fn read_u32(payload: &[u8], offset: usize) -> io::Result<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland u32 overflow"))?;
    let slice = payload
        .get(offset..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated wayland u32"))?;
    Ok(u32::from_ne_bytes(slice.try_into().unwrap()))
}

pub fn read_i32(payload: &[u8], offset: usize) -> io::Result<i32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland i32 overflow"))?;
    let slice = payload
        .get(offset..end)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "truncated wayland i32"))?;
    Ok(i32::from_ne_bytes(slice.try_into().unwrap()))
}

pub fn read_string(payload: &[u8], offset: usize) -> io::Result<(&str, usize)> {
    let len = read_u32(payload, offset)? as usize;
    let str_start = offset + 4;
    if len == 0 {
        return Ok(("", str_start));
    }
    let padded = len
        .checked_add(3)
        .map(|n| n & !3)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland string overflow"))?;
    let next = str_start
        .checked_add(padded)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland string overflow"))?;
    if next > payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated wayland string",
        ));
    }
    let raw = &payload[str_start..str_start + len];
    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
    let s = std::str::from_utf8(trimmed)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 string"))?;
    Ok((s, next))
}

pub fn read_array(payload: &[u8], offset: usize) -> io::Result<(&[u8], usize)> {
    let len = read_u32(payload, offset)? as usize;
    let arr_start = offset + 4;
    if len == 0 {
        return Ok((&[], arr_start));
    }
    let padded = len
        .checked_add(3)
        .map(|n| n & !3)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland array overflow"))?;
    let next = arr_start
        .checked_add(padded)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wayland array overflow"))?;
    if next > payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated wayland array",
        ));
    }
    Ok((&payload[arr_start..arr_start + len], next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_encode_roundtrip_with_partial_trailing_bytes() {
        let mut payload1 = Vec::new();
        put_u32(&mut payload1, 42);
        put_string(&mut payload1, "xdg_wm_base");
        put_i32(&mut payload1, -7);

        let mut wire = Vec::new();
        encode_wl_message(&mut wire, 2, 0, &payload1);
        encode_wl_message(&mut wire, 1, 1, &[5, 0, 0, 0]);

        let split = wire.len() - 3;
        let mut buf = wire[..split].to_vec();
        let first = parse_wl_messages(&mut buf).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].obj_id, 2);
        assert_eq!(first[0].opcode, 0);
        assert_eq!(read_u32(&first[0].payload, 0).unwrap(), 42);
        let (s, next) = read_string(&first[0].payload, 4).unwrap();
        assert_eq!(s, "xdg_wm_base");
        assert_eq!(read_i32(&first[0].payload, next).unwrap(), -7);
        assert_eq!(buf.len(), 9);

        buf.extend_from_slice(&wire[split..]);
        let second = parse_wl_messages(&mut buf).unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].obj_id, 1);
        assert_eq!(second[0].opcode, 1);
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_invalid_message_sizes() {
        let mut too_small = Vec::new();
        too_small.extend_from_slice(&1u32.to_ne_bytes());
        too_small.extend_from_slice(&((4u32 << 16) | 0).to_ne_bytes());
        assert!(parse_wl_messages(&mut too_small).is_err());

        let mut unaligned = Vec::new();
        unaligned.extend_from_slice(&1u32.to_ne_bytes());
        unaligned.extend_from_slice(&((10u32 << 16) | 0).to_ne_bytes());
        unaligned.extend_from_slice(&[0u8; 2]);
        assert!(parse_wl_messages(&mut unaligned).is_err());
    }

    #[test]
    fn reads_empty_and_populated_arrays() {
        let mut payload = Vec::new();
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 5);
        payload.extend_from_slice(&[1, 2, 3, 4, 5, 0, 0, 0]);

        let (empty, next) = read_array(&payload, 0).unwrap();
        assert!(empty.is_empty());
        assert_eq!(next, 4);

        let (arr, end) = read_array(&payload, next).unwrap();
        assert_eq!(arr, &[1, 2, 3, 4, 5]);
        assert_eq!(end, payload.len());
    }
}
