use std::collections::HashSet;

pub const PW_HEADER_SIZE: usize = 16;
pub const PW_CORE_ID: u32 = 0;
pub const PW_CORE_METHOD_CREATE_OBJECT: u8 = 6;
pub const PW_CORE_METHOD_DESTROY: u8 = 7;
pub const PW_CLIENT_NODE_IFACE: &str = "PipeWire:Interface:ClientNode";
pub const PW_CLIENT_NODE_EVENT_TRANSPORT: u8 = 0;
pub const PW_CLIENT_NODE_EVENT_SET_ACTIVATION: u8 = 10;

pub const SPA_TYPE_INT: u32 = 4;
pub const SPA_TYPE_STRING: u32 = 8;
pub const SPA_TYPE_STRUCT: u32 = 14;
pub const SPA_TYPE_FD: u32 = 18;

const MAX_PARSE_BUF: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventDir {
    HostToGuest,
    GuestToHost,
}

#[derive(Debug, Clone, Copy)]
enum SpaField<'a> {
    Int(i32),
    String(&'a str),
    Struct,
    Fd(i64),
    Other,
}

const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_i32_le(bytes: &[u8], off: usize) -> Option<i32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(i32::from_le_bytes(slice.try_into().ok()?))
}

fn read_i64_le(bytes: &[u8], off: usize) -> Option<i64> {
    let slice = bytes.get(off..off.checked_add(8)?)?;
    Some(i64::from_le_bytes(slice.try_into().ok()?))
}

fn read_spa_struct_fields(payload: &[u8]) -> Option<Vec<SpaField<'_>>> {
    let pod_size = read_u32_le(payload, 0)? as usize;
    let pod_type = read_u32_le(payload, 4)?;
    if pod_type != SPA_TYPE_STRUCT {
        return None;
    }
    let body_end = 8usize.checked_add(pod_size)?;
    let body = payload.get(8..body_end)?;

    let mut fields = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= body.len() {
        let f_size = read_u32_le(body, pos)? as usize;
        let f_type = read_u32_le(body, pos + 4)?;
        let val_start = pos + 8;
        let val_end = val_start.checked_add(f_size)?;
        if val_end > body.len() {
            return None;
        }

        let field = match f_type {
            SPA_TYPE_INT => {
                if f_size == 4 {
                    SpaField::Int(read_i32_le(body, val_start)?)
                } else {
                    SpaField::Other
                }
            }
            SPA_TYPE_STRING => {
                let s = std::str::from_utf8(&body[val_start..val_end])
                    .ok()?
                    .trim_end_matches('\0');
                SpaField::String(s)
            }
            SPA_TYPE_STRUCT => SpaField::Struct,
            SPA_TYPE_FD => {
                if f_size == 8 {
                    SpaField::Fd(read_i64_le(body, val_start)?)
                } else {
                    SpaField::Other
                }
            }
            _ => SpaField::Other,
        };
        fields.push(field);
        pos = val_start.saturating_add(align8(f_size));
    }
    Some(fields)
}

fn append_bounded(buf: &mut Vec<u8>, data: &[u8]) -> bool {
    if buf.len().saturating_add(data.len()) > MAX_PARSE_BUF {
        buf.clear();
        if data.len() > MAX_PARSE_BUF {
            return false;
        }
    }
    buf.extend_from_slice(data);
    true
}

#[derive(Debug, Default)]
pub struct PwWireTracker {
    client_node_ids: HashSet<u32>,
    c2s_buf: Vec<u8>,
    s2c_buf: Vec<u8>,
}

impl PwWireTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses complete client->server PipeWire messages in `data` to track ClientNode object IDs.
    pub fn observe_c2s(&mut self, data: &[u8]) {
        if !append_bounded(&mut self.c2s_buf, data) {
            return;
        }

        let mut off = 0usize;
        while self.c2s_buf.len() - off >= PW_HEADER_SIZE {
            let id = u32::from_le_bytes(self.c2s_buf[off..off + 4].try_into().unwrap());
            let op_size = u32::from_le_bytes(self.c2s_buf[off + 4..off + 8].try_into().unwrap());
            let size = (op_size & 0x00ff_ffff) as usize;
            let opcode = (op_size >> 24) as u8;

            if size > MAX_PARSE_BUF {
                self.c2s_buf.clear();
                return;
            }
            let total = PW_HEADER_SIZE + size;
            if self.c2s_buf.len() - off < total {
                break;
            }

            let payload = &self.c2s_buf[off + PW_HEADER_SIZE..off + total];
            if id == PW_CORE_ID && opcode == PW_CORE_METHOD_CREATE_OBJECT {
                if let Some(fields) = read_spa_struct_fields(payload)
                    && let (
                        Some(SpaField::String(_factory)),
                        Some(SpaField::String(type_name)),
                        Some(SpaField::Int(_version)),
                        Some(SpaField::Struct),
                        Some(SpaField::Int(new_id)),
                    ) = (
                        fields.first(),
                        fields.get(1),
                        fields.get(2),
                        fields.get(3),
                        fields.get(4),
                    )
                    && *type_name == PW_CLIENT_NODE_IFACE
                    && *new_id >= 0
                {
                    self.client_node_ids.insert(*new_id as u32);
                }
            } else if id == PW_CORE_ID
                && opcode == PW_CORE_METHOD_DESTROY
                && let Some(fields) = read_spa_struct_fields(payload)
                && let Some(SpaField::Int(obj_id)) = fields.first()
                && *obj_id >= 0
            {
                self.client_node_ids.remove(&(*obj_id as u32));
            }

            off += total;
        }

        if off > 0 {
            self.c2s_buf.drain(..off);
        }
    }

    /// Parses complete server->client PipeWire messages in `data` and returns `EventDir` per FD
    /// slot in `0..num_fds` for the `SCM_RIGHTS` FDs delivered alongside `data`.
    pub fn classify_s2c_events(&mut self, data: &[u8], num_fds: usize) -> Vec<EventDir> {
        let mut dirs = vec![EventDir::GuestToHost; num_fds];
        if self.s2c_buf.len().saturating_add(data.len()) > MAX_PARSE_BUF {
            self.s2c_buf.clear();
            if data.len() > MAX_PARSE_BUF {
                return dirs;
            }
        }
        let mut had_buffered_prefix = !self.s2c_buf.is_empty();
        self.s2c_buf.extend_from_slice(data);

        let mut fd_base = 0usize;
        let mut off = 0usize;
        while self.s2c_buf.len() - off >= PW_HEADER_SIZE {
            let id = u32::from_le_bytes(self.s2c_buf[off..off + 4].try_into().unwrap());
            let op_size = u32::from_le_bytes(self.s2c_buf[off + 4..off + 8].try_into().unwrap());
            let size = (op_size & 0x00ff_ffff) as usize;
            let opcode = (op_size >> 24) as u8;
            let n_fds = u32::from_le_bytes(self.s2c_buf[off + 12..off + 16].try_into().unwrap());

            if size > MAX_PARSE_BUF {
                self.s2c_buf.clear();
                return dirs;
            }
            let total = PW_HEADER_SIZE + size;
            if self.s2c_buf.len() - off < total {
                break;
            }

            if had_buffered_prefix {
                had_buffered_prefix = false;
                off += total;
                continue;
            }

            let payload = &self.s2c_buf[off + PW_HEADER_SIZE..off + total];
            if self.client_node_ids.contains(&id) {
                if opcode == PW_CLIENT_NODE_EVENT_TRANSPORT {
                    if let Some(fields) = read_spa_struct_fields(payload) {
                        if let Some(SpaField::Fd(readfd)) = fields.first()
                            && *readfd >= 0
                        {
                            let idx = fd_base.saturating_add(*readfd as usize);
                            if idx < num_fds {
                                dirs[idx] = EventDir::HostToGuest;
                            }
                        }
                        if let Some(SpaField::Fd(writefd)) = fields.get(1)
                            && *writefd >= 0
                        {
                            let idx = fd_base.saturating_add(*writefd as usize);
                            if idx < num_fds {
                                dirs[idx] = EventDir::GuestToHost;
                            }
                        }
                    }
                } else if opcode == PW_CLIENT_NODE_EVENT_SET_ACTIVATION
                    && let Some(fields) = read_spa_struct_fields(payload)
                    && let Some(SpaField::Fd(signalfd)) = fields.get(1)
                    && *signalfd >= 0
                {
                    let idx = fd_base.saturating_add(*signalfd as usize);
                    if idx < num_fds {
                        dirs[idx] = EventDir::GuestToHost;
                    }
                }
            }

            fd_base = fd_base.saturating_add(n_fds as usize);
            off += total;
        }

        if off > 0 {
            self.s2c_buf.drain(..off);
        }
        dirs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_pod(out: &mut Vec<u8>, pod_type: u32, body: &[u8]) {
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&pod_type.to_le_bytes());
        out.extend_from_slice(body);
        let pad = align8(body.len()) - body.len();
        out.resize(out.len() + pad, 0);
    }

    fn pod_int(v: i32) -> Vec<u8> {
        let mut out = Vec::new();
        push_pod(&mut out, SPA_TYPE_INT, &v.to_le_bytes());
        out
    }

    fn pod_string(s: &str) -> Vec<u8> {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        let mut out = Vec::new();
        push_pod(&mut out, SPA_TYPE_STRING, &bytes);
        out
    }

    fn pod_fd(fd_idx: i64) -> Vec<u8> {
        let mut out = Vec::new();
        push_pod(&mut out, SPA_TYPE_FD, &fd_idx.to_le_bytes());
        out
    }

    fn pod_struct(items: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for item in items {
            body.extend_from_slice(item);
        }
        let mut out = Vec::new();
        push_pod(&mut out, SPA_TYPE_STRUCT, &body);
        out
    }

    fn build_pw_msg(id: u32, opcode: u8, seq: u32, n_fds: u32, payload: &[u8]) -> Vec<u8> {
        let op_size = ((opcode as u32) << 24) | ((payload.len() as u32) & 0x00ff_ffff);
        let mut msg = Vec::with_capacity(PW_HEADER_SIZE + payload.len());
        msg.extend_from_slice(&id.to_le_bytes());
        msg.extend_from_slice(&op_size.to_le_bytes());
        msg.extend_from_slice(&seq.to_le_bytes());
        msg.extend_from_slice(&n_fds.to_le_bytes());
        msg.extend_from_slice(payload);
        msg
    }

    #[test]
    fn pw_wire_tracker_classifies_transport_and_activation_eventfds() {
        let mut tracker = PwWireTracker::new();

        let create_payload = pod_struct(&[
            pod_string("client-node"),
            pod_string(PW_CLIENT_NODE_IFACE),
            pod_int(5),
            pod_struct(&[pod_string("node.name"), pod_string("test-cam")]),
            pod_int(42),
        ]);
        let create_msg = build_pw_msg(
            PW_CORE_ID,
            PW_CORE_METHOD_CREATE_OBJECT,
            1,
            0,
            &create_payload,
        );
        tracker.observe_c2s(&create_msg);

        let transport_payload = pod_struct(&[
            pod_fd(0),
            pod_fd(1),
            pod_int(1),
            pod_int(0),
            pod_int(4096),
        ]);
        let transport_msg =
            build_pw_msg(42, PW_CLIENT_NODE_EVENT_TRANSPORT, 2, 2, &transport_payload);
        assert_eq!(
            tracker.classify_s2c_events(&transport_msg, 2),
            vec![EventDir::HostToGuest, EventDir::GuestToHost]
        );

        let activation_payload = pod_struct(&[
            pod_int(42),
            pod_fd(0),
            pod_int(2),
            pod_int(0),
            pod_int(1024),
        ]);
        let activation_msg = build_pw_msg(
            42,
            PW_CLIENT_NODE_EVENT_SET_ACTIVATION,
            3,
            1,
            &activation_payload,
        );
        assert_eq!(
            tracker.classify_s2c_events(&activation_msg, 1),
            vec![EventDir::GuestToHost]
        );

        let destroy_payload = pod_struct(&[pod_int(42)]);
        let destroy_msg = build_pw_msg(PW_CORE_ID, PW_CORE_METHOD_DESTROY, 4, 0, &destroy_payload);
        tracker.observe_c2s(&destroy_msg);

        assert_eq!(
            tracker.classify_s2c_events(&transport_msg, 2),
            vec![EventDir::GuestToHost, EventDir::GuestToHost]
        );
    }

    #[test]
    fn pw_wire_tracker_handles_split_and_coalesced_frames() {
        let mut tracker = PwWireTracker::new();

        let create_payload = pod_struct(&[
            pod_string("client-node"),
            pod_string(PW_CLIENT_NODE_IFACE),
            pod_int(5),
            pod_struct(&[]),
            pod_int(9),
        ]);
        let create_msg = build_pw_msg(
            PW_CORE_ID,
            PW_CORE_METHOD_CREATE_OBJECT,
            1,
            0,
            &create_payload,
        );
        let split_at = 20;
        tracker.observe_c2s(&create_msg[..split_at]);
        tracker.observe_c2s(&create_msg[split_at..]);

        // Leading message split across two chunks (its FD arrived in chunk 1), followed in chunk 2
        // by two coalesced messages carrying FDs at fd_base=0 and fd_base=1.
        let leading_payload = pod_struct(&[pod_fd(0)]);
        let leading_msg = build_pw_msg(1, 0, 10, 1, &leading_payload);
        let leading_split = leading_msg.len() - 4;

        let activation_payload = pod_struct(&[pod_int(9), pod_fd(0)]);
        let activation_msg = build_pw_msg(
            9,
            PW_CLIENT_NODE_EVENT_SET_ACTIVATION,
            11,
            1,
            &activation_payload,
        );

        let transport_payload = pod_struct(&[pod_fd(0), pod_fd(1)]);
        let transport_msg =
            build_pw_msg(9, PW_CLIENT_NODE_EVENT_TRANSPORT, 12, 2, &transport_payload);

        // Chunk 1 delivers the leading message's 1 FD and a partial frame.
        assert_eq!(
            tracker.classify_s2c_events(&leading_msg[..leading_split], 1),
            vec![EventDir::GuestToHost]
        );

        // Chunk 2 finishes the leading message (0 new FDs for it) and delivers activation (1 FD) +
        // transport (2 FDs) -> total 3 FDs in chunk 2.
        let mut chunk2 = Vec::new();
        chunk2.extend_from_slice(&leading_msg[leading_split..]);
        chunk2.extend_from_slice(&activation_msg);
        chunk2.extend_from_slice(&transport_msg);

        assert_eq!(
            tracker.classify_s2c_events(&chunk2, 3),
            vec![
                EventDir::GuestToHost,
                EventDir::HostToGuest,
                EventDir::GuestToHost,
            ]
        );
    }
}
