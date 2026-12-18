package dvc

import "core:mem"
import "../wire"

// MS-RDPEDYC (DRDYNVC) server-side encoder & manager + MS-RDPEDISP server codecs.

// Encode DRDYNVC Capabilities Request (Version 2, wrapped in SVC chunk).
encode_caps_request :: proc(version := u16(2), allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(12, context.temp_allocator)
	wire.write_u8(&b, DYNVC_CMD_CAPABILITY << 4)
	wire.write_u8(&b, 0) // Pad
	wire.write_u16_le(&b, version)
	if version >= 2 {
		// PriorityCharge0..3 (8 bytes zeros for default priority)
		wire.write_zeros(&b, 8)
	}
	return encode_svc_single_chunk(wire.write_buf_bytes(&b), allocator)
}

// Encode DRDYNVC Create Request to open a dynamic virtual channel on the client.
encode_create_request :: proc(channel_id: u32, channel_name: string, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8 + len(channel_name) + 1, context.temp_allocator)
	cb_id := var_uint_code(channel_id)
	wire.write_u8(&b, (DYNVC_CMD_CREATE << 4) | cb_id)
	_ = write_var_uint(&b, channel_id)
	wire.write_bytes(&b, transmute([]u8)channel_name)
	wire.write_u8(&b, 0) // NUL-terminated ASCII channel name
	return encode_svc_single_chunk(wire.write_buf_bytes(&b), allocator)
}

// Encode DRDYNVC Close Request.
encode_close_request :: proc(channel_id: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, context.temp_allocator)
	cb_id := var_uint_code(channel_id)
	wire.write_u8(&b, (DYNVC_CMD_CLOSE << 4) | cb_id)
	_ = write_var_uint(&b, channel_id)
	return encode_svc_single_chunk(wire.write_buf_bytes(&b), allocator)
}

// Encode MS-RDPEDISP DISPLAYCONTROL_CAPS_PDU (server -> client).
encode_display_control_caps :: proc(
	max_num_monitors := u32(1),
	max_area_factor_a := u32(8192),
	max_area_factor_b := u32(8192),
	allocator := context.allocator,
) -> []u8 {
	b := wire.write_buf_init(20, allocator)
	wire.write_u32_le(&b, DISP_PDU_TYPE_CAPS)
	wire.write_u32_le(&b, 20)
	wire.write_u32_le(&b, max_num_monitors)
	wire.write_u32_le(&b, max_area_factor_a)
	wire.write_u32_le(&b, max_area_factor_b)
	return b.data[:]
}

Display_Monitor_Layout :: struct {
	width:         u32,
	height:        u32,
	desktop_scale: u32,
	device_scale:  u32,
}

// Decode primary monitor entry from client DISPLAYCONTROL_MONITOR_LAYOUT_PDU.
decode_display_monitor_layout :: proc(payload: []u8) -> (layout: Display_Monitor_Layout, ok: bool) {
	c := wire.read_cursor_init(payload)
	pdu_type, e0 := wire.read_u32_le(&c)
	pdu_len, e1 := wire.read_u32_le(&c)
	entry_sz, e2 := wire.read_u32_le(&c)
	num_mon, e3 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None {
		return layout, false
	}
	if pdu_type != DISP_PDU_TYPE_MONITOR_LAYOUT || pdu_len < 56 || entry_sz < 40 || num_mon == 0 {
		return layout, false
	}
	// Take the primary monitor (or first monitor if none marked primary)
	found := false
	for i in 0 ..< int(num_mon) {
		if wire.remaining(&c) < int(entry_sz) {
			break
		}
		entry, _ := wire.read_slice(&c, int(entry_sz))
		ec := wire.read_cursor_init(entry)
		flags, _ := wire.read_u32_le(&ec)
		_ = wire.skip(&ec, 8) // left, top
		w, _ := wire.read_u32_le(&ec)
		h, _ := wire.read_u32_le(&ec)
		_ = wire.skip(&ec, 12) // physicalWidth, physicalHeight, orientation
		dsf, _ := wire.read_u32_le(&ec)
		dev_sf, _ := wire.read_u32_le(&ec)
		if !found || (flags & DISP_MONITOR_PRIMARY) != 0 {
			layout = Display_Monitor_Layout{
				width         = clamp(w, 200, 8192) & ~u32(1),
				height        = clamp(h, 200, 8192),
				desktop_scale = dsf,
				device_scale  = dev_sf,
			}
			found = true
			if (flags & DISP_MONITOR_PRIMARY) != 0 {
				break
			}
		}
	}
	return layout, found
}

Server_Event_Kind :: enum {
	None,
	Caps_Response,
	Create_Response,
	Channel_Data,
	Channel_Closed,
}

Server_Event :: struct {
	kind:            Server_Event_Kind,
	version:         u16,
	channel_id:      u32,
	creation_status: u32,
	data:            []u8,
}

Server_Manager :: struct {
	svc:       SVC_Reassembler,
	in_flight: map[u32]Channel_Buffer,
	allocator: mem.Allocator,
}

server_manager_init :: proc(allocator := context.allocator) -> Server_Manager {
	return Server_Manager {
		svc       = svc_reassembler_init(allocator),
		in_flight = make(map[u32]Channel_Buffer, 8, allocator),
		allocator = allocator,
	}
}

server_manager_destroy :: proc(m: ^Server_Manager) {
	svc_reassembler_destroy(&m.svc)
	for _, buf in m.in_flight {
		delete(buf.data)
	}
	delete(m.in_flight)
}

// Feed raw MCS SendDataRequest payload from client on the `drdynvc` static channel.
server_manager_process_svc :: proc(m: ^Server_Manager, raw_svc: []u8) -> (ev: Server_Event, err: Error) {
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
		if wire.skip(&c, 1) != .None {
			return ev, .Wire_Error
		}
		ver, e_ver := wire.read_u16_le(&c)
		if e_ver != .None {
			return ev, .Wire_Error
		}
		ev.kind = .Caps_Response
		ev.version = ver
		return ev, .None

	case DYNVC_CMD_CREATE:
		cid, e_cid := read_var_uint(&c, cb_id)
		status, e_st := wire.read_u32_le(&c)
		if e_cid != .None || e_st != .None {
			return ev, .Wire_Error
		}
		ev.kind = .Create_Response
		ev.channel_id = cid
		ev.creation_status = status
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
