package pdu

import "../wire"

// MS-RDPBCGR Fast-Path Output (TS_FP_UPDATE_PDU) & Fast-Path Input (TS_FP_INPUT_PDU).

FASTPATH_UPDATETYPE_ORDERS        :: u8(0x0)
FASTPATH_UPDATETYPE_BITMAP        :: u8(0x1)
FASTPATH_UPDATETYPE_PALETTE       :: u8(0x2)
FASTPATH_UPDATETYPE_SYNCHRONIZE   :: u8(0x3)
FASTPATH_UPDATETYPE_SURFCMDS      :: u8(0x4)
FASTPATH_UPDATETYPE_PTR_NULL      :: u8(0x5)
FASTPATH_UPDATETYPE_PTR_DEFAULT   :: u8(0x6)
FASTPATH_UPDATETYPE_PTR_POSITION  :: u8(0x8)
FASTPATH_UPDATETYPE_COLOR         :: u8(0x9)
FASTPATH_UPDATETYPE_CACHED        :: u8(0xA)
FASTPATH_UPDATETYPE_POINTER       :: u8(0xB)
FASTPATH_UPDATETYPE_LARGE_POINTER :: u8(0xC)

FASTPATH_FRAGMENT_SINGLE :: u8(0x0)
FASTPATH_FRAGMENT_LAST   :: u8(0x1)
FASTPATH_FRAGMENT_FIRST  :: u8(0x2)
FASTPATH_FRAGMENT_NEXT   :: u8(0x3)

SURFCMD_SET_SURFACE_BITS    :: u16(0x0001)
SURFCMD_FRAME_MARKER        :: u16(0x0004)
SURFCMD_STREAM_SURFACE_BITS :: u16(0x0006)

Fast_Path_Update :: struct {
	update_code:   u8,
	fragmentation: u8,
	compressed:    bool,
	data:          []u8,
}

// Parse one TS_FP_UPDATE record from a Fast-Path output packet cursor.
decode_fast_path_update :: proc(c: ^wire.Read_Cursor) -> (upd: Fast_Path_Update, err: Error) {
	hdr, e0 := wire.read_u8(c)
	if e0 != .None {
		return upd, .Invalid_Fast_Path
	}
	upd.update_code = hdr & 0x0F
	upd.fragmentation = (hdr >> 4) & 0x03
	comp_bits := (hdr >> 6) & 0x03
	if (comp_bits & 0x02) != 0 {
		upd.compressed = true
		if _, e := wire.read_u8(c); e != .None {
			return upd, .Invalid_Fast_Path
		}
	}
	size, e1 := wire.read_u16_le(c)
	if e1 != .None {
		return upd, .Invalid_Fast_Path
	}
	data, e2 := wire.read_slice(c, int(size))
	if e2 != .None {
		return upd, .Invalid_Fast_Path
	}
	upd.data = data
	return upd, .None
}

// Legacy Fast-Path Bitmap Update rectangle (TS_BITMAP_DATA).
Bitmap_Rect :: struct {
	dest_left:   u16,
	dest_top:    u16,
	dest_right:  u16,
	dest_bottom: u16,
	width:       u16,
	height:      u16,
	bpp:         u16,
	flags:       u16,
	data:        []u8,
}

BITMAP_FLAG_COMPRESSED :: u16(0x0001)
BITMAP_FLAG_NO_HEADER  :: u16(0x0400)

// Decode TS_UPDATE_BITMAP_DATA (inside FASTPATH_UPDATETYPE_BITMAP).
decode_bitmap_update :: proc(payload: []u8, allocator := context.allocator) -> (rects: [dynamic]Bitmap_Rect, err: Error) {
	c := wire.read_cursor_init(payload)
	update_type, e0 := wire.read_u16_le(&c)
	if e0 != .None || update_type != 1 {
		return rects, .Invalid_Fast_Path
	}
	count, e1 := wire.read_u16_le(&c)
	if e1 != .None {
		return rects, .Invalid_Fast_Path
	}
	rects = make([dynamic]Bitmap_Rect, 0, int(count), allocator)
	for _ in 0 ..< int(count) {
		r: Bitmap_Rect
		r.dest_left, e0 = wire.read_u16_le(&c)
		r.dest_top, _ = wire.read_u16_le(&c)
		r.dest_right, _ = wire.read_u16_le(&c)
		r.dest_bottom, _ = wire.read_u16_le(&c)
		r.width, _ = wire.read_u16_le(&c)
		r.height, _ = wire.read_u16_le(&c)
		r.bpp, _ = wire.read_u16_le(&c)
		r.flags, _ = wire.read_u16_le(&c)
		buf_len, e2 := wire.read_u16_le(&c)
		if e0 != .None || e2 != .None {
			delete(rects)
			return nil, .Invalid_Fast_Path
		}
		// If compressed and BITMAP_FLAG_NO_HEADER is NOT set, skip 8-byte TS_CD_HEADER.
		if (r.flags & BITMAP_FLAG_COMPRESSED) != 0 && (r.flags & BITMAP_FLAG_NO_HEADER) == 0 {
			if buf_len < 8 || wire.skip(&c, 8) != .None {
				delete(rects)
				return nil, .Invalid_Fast_Path
			}
			buf_len -= 8
		}
		bmp_data, e3 := wire.read_slice(&c, int(buf_len))
		if e3 != .None {
			delete(rects)
			return nil, .Invalid_Fast_Path
		}
		r.data = bmp_data
		append(&rects, r)
	}
	return rects, .None
}

// Fast-Path Surface Bits Command (TS_SURFCMD_SET_SURF_BITS / TS_SURFCMD_STREAM_SURF_BITS).
Surface_Bits_Cmd :: struct {
	dest_left:   u16,
	dest_top:    u16,
	dest_right:  u16,
	dest_bottom: u16,
	bpp:         u8,
	codec_id:    u16,
	width:       u16,
	height:      u16,
	bitmap_data: []u8,
}

decode_surface_bits_cmd :: proc(c: ^wire.Read_Cursor) -> (cmd: Surface_Bits_Cmd, err: Error) {
	e0: wire.Error
	cmd.dest_left, e0 = wire.read_u16_le(c)
	cmd.dest_top, _ = wire.read_u16_le(c)
	cmd.dest_right, _ = wire.read_u16_le(c)
	cmd.dest_bottom, _ = wire.read_u16_le(c)
	if e0 != .None {
		return cmd, .Invalid_Fast_Path
	}
	// TS_BITMAP_DATA_EX
	cmd.bpp, e0 = wire.read_u8(c)
	flags, _ := wire.read_u8(c)
	_ = wire.skip(c, 1) // reserved
	cmd.codec_id, _ = wire.read_u16_le(c)
	cmd.width, _ = wire.read_u16_le(c)
	cmd.height, _ = wire.read_u16_le(c)
	data_len, e1 := wire.read_u32_le(c)
	if e0 != .None || e1 != .None {
		return cmd, .Invalid_Fast_Path
	}
	// Optional exBitmapDataHeader if EX_COMPRESSED_BITMAP_HEADER_PRESENT (0x01)
	if (flags & 0x01) != 0 {
		_ = wire.skip(c, 24)
	}
	data, e2 := wire.read_slice(c, int(data_len))
	if e2 != .None {
		return cmd, .Invalid_Fast_Path
	}
	cmd.bitmap_data = data
	return cmd, .None
}

// ============================================================================
// Fast-Path Input Encoding (Keyboard Scancodes + Mouse)
// ============================================================================

FP_INPUT_EVENT_SCANCODE :: u8(0)
FP_INPUT_EVENT_MOUSE    :: u8(1)

FASTPATH_INPUT_KBDFLAGS_RELEASE   :: u8(0x01)
FASTPATH_INPUT_KBDFLAGS_EXTENDED  :: u8(0x02)

PTRFLAGS_HWHEEL   :: u16(0x0400)
PTRFLAGS_WHEEL    :: u16(0x0200)
PTRFLAGS_WHEEL_NEGATIVE :: u16(0x0100)
PTRFLAGS_MOVE     :: u16(0x0800)
PTRFLAGS_DOWN     :: u16(0x8000)
PTRFLAGS_BUTTON1  :: u16(0x1000)
PTRFLAGS_BUTTON2  :: u16(0x2000)
PTRFLAGS_BUTTON3  :: u16(0x4000)

// Encode a single Fast-Path keyboard scancode event PDU.
encode_fast_path_key_event :: proc(scancode: u8, flags: u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(4, allocator)
	wire.write_u8(&b, 1 << 2) // action=0 (fastpath), numEvents=1, flags=0
	wire.write_u8(&b, 4) // total PDU length
	wire.write_u8(&b, (FP_INPUT_EVENT_SCANCODE << 5) | (flags & 0x1F))
	wire.write_u8(&b, scancode)
	return b.data[:]
}

// Encode a single Fast-Path mouse event PDU.
encode_fast_path_mouse_event :: proc(pointer_flags: u16, x, y: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(9, allocator)
	wire.write_u8(&b, 1 << 2) // action=0 (fastpath), numEvents=1, flags=0
	wire.write_u8(&b, 9) // total PDU length
	wire.write_u8(&b, FP_INPUT_EVENT_MOUSE << 5)
	wire.write_u16_le(&b, pointer_flags)
	wire.write_u16_le(&b, x)
	wire.write_u16_le(&b, y)
	return b.data[:]
}

// ============================================================================
// Fast-Path Pointer Shape Decoding (Color / New / Large / Cached)
// ============================================================================

Pointer_Shape :: struct {
	xor_bpp:     u16,
	cache_index: u16,
	hot_x:       u16,
	hot_y:       u16,
	width:       u16,
	height:      u16,
	xor_mask:    []u8,
	and_mask:    []u8,
}

decode_pointer_shape :: proc(update_code: u8, payload: []u8) -> (ps: Pointer_Shape, err: Error) {
	c := wire.read_cursor_init(payload)
	e0: wire.Error

	switch update_code {
	case FASTPATH_UPDATETYPE_COLOR:
		ps.xor_bpp = 24
		ps.cache_index, e0 = wire.read_u16_le(&c)
		ps.hot_x, _ = wire.read_u16_le(&c)
		ps.hot_y, _ = wire.read_u16_le(&c)
		ps.width, _ = wire.read_u16_le(&c)
		ps.height, _ = wire.read_u16_le(&c)
		and_len, _ := wire.read_u16_le(&c)
		xor_len, e1 := wire.read_u16_le(&c)
		if e0 != .None || e1 != .None {
			return ps, .Invalid_Fast_Path
		}
		ps.xor_mask, e0 = wire.read_slice(&c, int(xor_len))
		ps.and_mask, e1 = wire.read_slice(&c, int(and_len))
		if e0 != .None || e1 != .None {
			return ps, .Invalid_Fast_Path
		}
		return ps, .None

	case FASTPATH_UPDATETYPE_POINTER:
		ps.xor_bpp, e0 = wire.read_u16_le(&c)
		ps.cache_index, _ = wire.read_u16_le(&c)
		ps.hot_x, _ = wire.read_u16_le(&c)
		ps.hot_y, _ = wire.read_u16_le(&c)
		ps.width, _ = wire.read_u16_le(&c)
		ps.height, _ = wire.read_u16_le(&c)
		and_len, _ := wire.read_u16_le(&c)
		xor_len, e1 := wire.read_u16_le(&c)
		if e0 != .None || e1 != .None {
			return ps, .Invalid_Fast_Path
		}
		ps.xor_mask, e0 = wire.read_slice(&c, int(xor_len))
		ps.and_mask, e1 = wire.read_slice(&c, int(and_len))
		if e0 != .None || e1 != .None {
			return ps, .Invalid_Fast_Path
		}
		return ps, .None

	case FASTPATH_UPDATETYPE_LARGE_POINTER:
		ps.xor_bpp, e0 = wire.read_u16_le(&c)
		ps.cache_index, _ = wire.read_u16_le(&c)
		ps.hot_x, _ = wire.read_u16_le(&c)
		ps.hot_y, _ = wire.read_u16_le(&c)
		ps.width, _ = wire.read_u16_le(&c)
		ps.height, _ = wire.read_u16_le(&c)
		and_len, _ := wire.read_u32_le(&c)
		xor_len, e1 := wire.read_u32_le(&c)
		if e0 != .None || e1 != .None {
			return ps, .Invalid_Fast_Path
		}
		ps.xor_mask, e0 = wire.read_slice(&c, int(xor_len))
		ps.and_mask, e1 = wire.read_slice(&c, int(and_len))
		if e0 != .None || e1 != .None {
			return ps, .Invalid_Fast_Path
		}
		return ps, .None

	case:
		return ps, .Unsupported
	}
}
