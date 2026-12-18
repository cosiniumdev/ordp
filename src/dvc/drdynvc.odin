package dvc

import "core:mem"
import "../wire"

// MS-RDPBCGR Static Virtual Channel framing + MS-RDPEDYC (DRDYNVC) Dynamic Virtual Channels.

CHANNEL_FLAG_FIRST         :: u32(0x00000001)
CHANNEL_FLAG_LAST          :: u32(0x00000002)
CHANNEL_FLAG_SHOW_PROTOCOL :: u32(0x00000010)
CHANNEL_CHUNK_LEN          :: 1600
SVC_MAX_REASSEMBLY_BYTES   :: 16 * 1024 * 1024

DYNVC_CMD_CREATE      :: u8(0x01)
DYNVC_CMD_DATA_FIRST  :: u8(0x02)
DYNVC_CMD_DATA        :: u8(0x03)
DYNVC_CMD_CLOSE       :: u8(0x04)
DYNVC_CMD_CAPABILITY  :: u8(0x05)
DYNVC_CMD_DATA_FIRST_COMP :: u8(0x06)
DYNVC_CMD_DATA_COMP   :: u8(0x07)
DYNVC_CMD_SOFT_SYNC_REQ :: u8(0x08)

EGFX_CHANNEL_NAME :: "Microsoft::Windows::RDS::Graphics"

Error :: enum {
	None,
	Wire_Error,
	Unsupported_Cmd,
	Unknown_Channel,
}

// Reassembles fragmented Static Virtual Channel chunks into one complete SVC payload.
SVC_Reassembler :: struct {
	buf:          [dynamic]u8,
	expected_len: int,
	in_flight:    bool,
}

svc_reassembler_init :: proc(allocator := context.allocator) -> SVC_Reassembler {
	return SVC_Reassembler{buf = make([dynamic]u8, 0, 4096, allocator)}
}

svc_reassembler_destroy :: proc(r: ^SVC_Reassembler) {
	delete(r.buf)
}

// Feed one MCS SendDataIndication payload for a static channel.
// Returns (complete_slice, true) when CHANNEL_FLAG_LAST arrives.
svc_reassembler_feed :: proc(r: ^SVC_Reassembler, raw: []u8) -> (payload: []u8, ready: bool, err: Error) {
	c := wire.read_cursor_init(raw)
	total_len, e0 := wire.read_u32_le(&c)
	flags, e1 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None {
		return nil, false, .Wire_Error
	}
	chunk := wire.remaining_slice(&c)

	if (flags & CHANNEL_FLAG_FIRST) != 0 && (flags & CHANNEL_FLAG_LAST) != 0 {
		if int(total_len) > 0 && int(total_len) < len(chunk) {
			return chunk[:total_len], true, .None
		}
		return chunk, true, .None
	}
	if (flags & CHANNEL_FLAG_FIRST) != 0 {
		clear(&r.buf)
		if int(total_len) > SVC_MAX_REASSEMBLY_BYTES {
			r.in_flight = false
			return nil, false, .Wire_Error
		}
		reserve(&r.buf, int(total_len))
		r.expected_len = int(total_len)
		r.in_flight = true
	}
	if !r.in_flight {
		return nil, false, .None
	}
	if len(r.buf) + len(chunk) > SVC_MAX_REASSEMBLY_BYTES {
		clear(&r.buf)
		r.in_flight = false
		return nil, false, .Wire_Error
	}
	append(&r.buf, ..chunk)
	if (flags & CHANNEL_FLAG_LAST) != 0 {
		r.in_flight = false
		if r.expected_len > 0 && r.expected_len < len(r.buf) {
			return r.buf[:r.expected_len], true, .None
		}
		return r.buf[:], true, .None
	}
	return nil, false, .None
}

// Wrap a complete SVC payload into 8-byte CHANNEL_PDU_HEADER + payload (single chunk if <= 1600 bytes).
encode_svc_single_chunk :: proc(payload: []u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8 + len(payload), allocator)
	wire.write_u32_le(&b, u32(len(payload)))
	wire.write_u32_le(&b, CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST)
	wire.write_bytes(&b, payload)
	return b.data[:]
}

// Split an SVC payload of any size into <= CHANNEL_CHUNK_LEN (1600-byte) chunks with 8-byte CHANNEL_PDU_HEADER.
encode_svc_chunks :: proc(payload: []u8, extra_flags: u32 = 0, allocator := context.allocator) -> [][]u8 {
	total := len(payload)
	if total == 0 {
		chunks := make([][]u8, 1, allocator)
		b := wire.write_buf_init(8, allocator)
		wire.write_u32_le(&b, 0)
		wire.write_u32_le(&b, CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | extra_flags)
		chunks[0] = b.data[:]
		return chunks
	}
	num_chunks := (total + CHANNEL_CHUNK_LEN - 1) / CHANNEL_CHUNK_LEN
	chunks := make([][]u8, num_chunks, allocator)
	for i in 0 ..< num_chunks {
		start := i * CHANNEL_CHUNK_LEN
		end := min(start + CHANNEL_CHUNK_LEN, total)
		flags := extra_flags
		if i == 0 {
			flags |= CHANNEL_FLAG_FIRST
		}
		if i == num_chunks - 1 {
			flags |= CHANNEL_FLAG_LAST
		}
		b := wire.write_buf_init(8 + (end - start), allocator)
		wire.write_u32_le(&b, u32(total))
		wire.write_u32_le(&b, flags)
		wire.write_bytes(&b, payload[start:end])
		chunks[i] = b.data[:]
	}
	return chunks
}

// ============================================================================
// DRDYNVC Protocol (MS-RDPEDYC)
// ============================================================================

@(private)
read_var_uint :: proc(c: ^wire.Read_Cursor, code: u8) -> (val: u32, err: wire.Error) {
	switch code & 0x03 {
	case 0:
		v := wire.read_u8(c) or_return
		return u32(v), .None
	case 1:
		v := wire.read_u16_le(c) or_return
		return u32(v), .None
	case 2:
		return wire.read_u32_le(c)
	case:
		return 0, .Invalid_Data
	}
}

@(private)
write_var_uint :: proc(b: ^wire.Write_Buf, val: u32) -> u8 {
	if val <= 0xFF {
		wire.write_u8(b, u8(val))
		return 0
	} else if val <= 0xFFFF {
		wire.write_u16_le(b, u16(val))
		return 1
	} else {
		wire.write_u32_le(b, val)
		return 2
	}
}

@(private)
var_uint_code :: proc(val: u32) -> u8 {
	if val <= 0xFF {
		return 0
	} else if val <= 0xFFFF {
		return 1
	}
	return 2
}

Event_Kind :: enum {
	None,
	Caps_Request,
	Channel_Created,
	Channel_Data,
	Channel_Closed,
}

Event :: struct {
	kind:         Event_Kind,
	version:      u16,
	channel_id:   u32,
	channel_name: string, // Valid during callback / same frame for Channel_Created
	data:         []u8,   // Complete reassembled DVC message for Channel_Data
}

Channel_Buffer :: struct {
	expected_len: u32,
	data:         [dynamic]u8,
}

Manager :: struct {
	svc:       SVC_Reassembler,
	in_flight: map[u32]Channel_Buffer,
	allocator: mem.Allocator,
}

manager_init :: proc(allocator := context.allocator) -> Manager {
	return Manager {
		svc       = svc_reassembler_init(allocator),
		in_flight = make(map[u32]Channel_Buffer, 8, allocator),
		allocator = allocator,
	}
}

manager_destroy :: proc(m: ^Manager) {
	svc_reassembler_destroy(&m.svc)
	for _, buf in m.in_flight {
		delete(buf.data)
	}
	delete(m.in_flight)
}

// Feed raw MCS user_data from the `drdynvc` static channel.
manager_process_svc :: proc(m: ^Manager, raw_svc: []u8) -> (ev: Event, err: Error) {
	dvc_pdu, ready, svc_err := svc_reassembler_feed(&m.svc, raw_svc)
	if svc_err != .None {
		return ev, svc_err
	}
	if !ready || len(dvc_pdu) == 0 {
		return ev, .None
	}

	c := wire.read_cursor_init(dvc_pdu)
	hdr, e0 := wire.read_u8(&c)
	if e0 != .None {
		return ev, .Wire_Error
	}
	cb_id := hdr & 0x03
	sp := (hdr >> 2) & 0x03
	cmd := (hdr >> 4) & 0x0F

	switch cmd {
	case DYNVC_CMD_CAPABILITY:
		// pad(1), version(2)
		if wire.skip(&c, 1) != .None {
			return ev, .Wire_Error
		}
		ver, e_ver := wire.read_u16_le(&c)
		if e_ver != .None {
			return ev, .Wire_Error
		}
		ev.kind = .Caps_Request
		ev.version = ver
		return ev, .None

	case DYNVC_CMD_CREATE:
		cid, e_cid := read_var_uint(&c, cb_id)
		if e_cid != .None {
			return ev, .Wire_Error
		}
		name_bytes := wire.remaining_slice(&c)
		// Strip trailing null terminator(s)
		name_len := len(name_bytes)
		for name_len > 0 && name_bytes[name_len - 1] == 0 {
			name_len -= 1
		}
		ev.kind = .Channel_Created
		ev.channel_id = cid
		ev.channel_name = string(name_bytes[:name_len])
		return ev, .None

	case DYNVC_CMD_DATA_FIRST:
		cid, e_cid := read_var_uint(&c, cb_id)
		total_len, e_len := read_var_uint(&c, sp)
		if e_cid != .None || e_len != .None {
			return ev, .Wire_Error
		}
		chunk := wire.remaining_slice(&c)
		if u32(len(chunk)) >= total_len {
			ev.kind = .Channel_Data
			ev.channel_id = cid
			ev.data = chunk[:int(total_len)]
			return ev, .None
		}
		if existing, ok := &m.in_flight[cid]; ok {
			clear(&existing.data)
			existing.expected_len = total_len
			reserve(&existing.data, int(total_len))
			append(&existing.data, ..chunk)
		} else {
			cb := Channel_Buffer {
				expected_len = total_len,
				data         = make([dynamic]u8, 0, int(total_len), m.allocator),
			}
			append(&cb.data, ..chunk)
			m.in_flight[cid] = cb
		}
		return ev, .None

	case DYNVC_CMD_DATA:
		cid, e_cid := read_var_uint(&c, cb_id)
		if e_cid != .None {
			return ev, .Wire_Error
		}
		chunk := wire.remaining_slice(&c)
		if existing, ok := &m.in_flight[cid]; ok && existing.expected_len > 0 {
			append(&existing.data, ..chunk)
			if u32(len(existing.data)) >= existing.expected_len {
				ev.kind = .Channel_Data
				ev.channel_id = cid
				ev.data = existing.data[:int(existing.expected_len)]
				existing.expected_len = 0
				return ev, .None
			}
			return ev, .None
		}
		ev.kind = .Channel_Data
		ev.channel_id = cid
		ev.data = chunk
		return ev, .None

	case DYNVC_CMD_CLOSE:
		cid, e_cid := read_var_uint(&c, cb_id)
		if e_cid != .None {
			return ev, .Wire_Error
		}
		ev.kind = .Channel_Closed
		ev.channel_id = cid
		return ev, .None

	case:
		return ev, .Unsupported_Cmd
	}
}

// Encode DRDYNVC Capabilities Response (wrapped in SVC chunk header).
encode_caps_response :: proc(version: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(4, context.temp_allocator)
	wire.write_u8(&b, DYNVC_CMD_CAPABILITY << 4)
	wire.write_u8(&b, 0) // pad
	wire.write_u16_le(&b, min(version, u16(2)))
	return encode_svc_single_chunk(wire.write_buf_bytes(&b), allocator)
}

// Encode DRDYNVC Create Response (creation_status = 0 for OK, 0xC0000001 to reject).
encode_create_response :: proc(channel_id: u32, creation_status: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(12, context.temp_allocator)
	cb_id := var_uint_code(channel_id)
	wire.write_u8(&b, (DYNVC_CMD_CREATE << 4) | cb_id)
	_ = write_var_uint(&b, channel_id)
	wire.write_u32_le(&b, creation_status)
	return encode_svc_single_chunk(wire.write_buf_bytes(&b), allocator)
}

@(private)
var_uint_byte_len :: proc(val: u32) -> int {
	if val <= 0xFF {
		return 1
	} else if val <= 0xFFFF {
		return 2
	}
	return 4
}

// Encode DRDYNVC Data PDU(s) for client-to-server messages, automatically fragmenting with
// DYNVC_CMD_DATA_FIRST + DYNVC_CMD_DATA whenever the payload exceeds CHANNEL_CHUNK_LEN (1600B).
encode_data_messages :: proc(channel_id: u32, payload: []u8, allocator := context.allocator) -> [][]u8 {
	cb_id := var_uint_code(channel_id)
	cid_len := var_uint_byte_len(channel_id)
	if 1 + cid_len + len(payload) <= CHANNEL_CHUNK_LEN {
		out := make([][]u8, 1, allocator)
		out[0] = encode_data_message(channel_id, payload, allocator)
		return out
	}

	total_len := u32(len(payload))
	sp := var_uint_code(total_len)
	len_bytes := var_uint_byte_len(total_len)
	first_max := CHANNEL_CHUNK_LEN - (1 + cid_len + len_bytes)
	cont_max := CHANNEL_CHUNK_LEN - (1 + cid_len)

	chunks := make([dynamic][]u8, 0, (len(payload) / cont_max) + 2, allocator)

	// First fragment: DYNVC_CMD_DATA_FIRST
	n0 := min(len(payload), first_max)
	b0 := wire.write_buf_init(1 + cid_len + len_bytes + n0, context.temp_allocator)
	wire.write_u8(&b0, (DYNVC_CMD_DATA_FIRST << 4) | (sp << 2) | cb_id)
	_ = write_var_uint(&b0, channel_id)
	_ = write_var_uint(&b0, total_len)
	wire.write_bytes(&b0, payload[:n0])
	append(&chunks, encode_svc_single_chunk(wire.write_buf_bytes(&b0), allocator))

	// Continuation fragments: DYNVC_CMD_DATA
	off := n0
	for off < len(payload) {
		n := min(len(payload) - off, cont_max)
		b := wire.write_buf_init(1 + cid_len + n, context.temp_allocator)
		wire.write_u8(&b, (DYNVC_CMD_DATA << 4) | cb_id)
		_ = write_var_uint(&b, channel_id)
		wire.write_bytes(&b, payload[off : off + n])
		append(&chunks, encode_svc_single_chunk(wire.write_buf_bytes(&b), allocator))
		off += n
	}

	return chunks[:]
}

// Encode DRDYNVC Data PDU for small client-to-server messages (<= 1600B).
encode_data_message :: proc(channel_id: u32, payload: []u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8 + len(payload), context.temp_allocator)
	cb_id := var_uint_code(channel_id)
	wire.write_u8(&b, (DYNVC_CMD_DATA << 4) | cb_id)
	_ = write_var_uint(&b, channel_id)
	wire.write_bytes(&b, payload)
	return encode_svc_single_chunk(wire.write_buf_bytes(&b), allocator)
}
