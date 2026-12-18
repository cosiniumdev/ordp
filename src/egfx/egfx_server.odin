package egfx

import "../wire"

// MS-RDPEGFX Server-Side PDU Encoders, Decoders & Uncompressed ZGFX Framing.

ZGFX_MAX_SEG_SIZE :: 65535

Caps_Set :: struct {
	version: u32,
	flags:   u32,
}

decode_caps_advertise :: proc(payload: []u8, allocator := context.allocator) -> (caps: []Caps_Set, err: Error) {
	c := wire.read_cursor_init(payload)
	count, e0 := wire.read_u16_le(&c)
	if e0 != .None {
		return nil, .Wire_Error
	}
	res := make([dynamic]Caps_Set, 0, int(count), allocator)
	for _ in 0 ..< int(count) {
		ver, e_v := wire.read_u32_le(&c)
		dlen, e_l := wire.read_u32_le(&c)
		if e_v != .None || e_l != .None {
			delete(res)
			return nil, .Wire_Error
		}
		if wire.remaining(&c) < int(dlen) {
			delete(res)
			return nil, .Wire_Error
		}
		raw_data, _ := wire.read_slice(&c, int(dlen))
		flags: u32 = 0
		if len(raw_data) >= 4 {
			fc := wire.read_cursor_init(raw_data)
			flags, _ = wire.read_u32_le(&fc)
		}
		append(&res, Caps_Set{version = ver, flags = flags})
	}
	return res[:], .None
}

// Pick the highest capability set from client's CapsAdvertise (preferring V10.x / V8.1 / V8).
// Returns (version, flags, avc420_enabled).
select_caps_confirm_ex :: proc(advertised: []Caps_Set, allow_avc: bool) -> (version: u32, flags: u32, avc420_enabled: bool) {
	if len(advertised) == 0 {
		return CAPVERSION_8, CAPS_FLAG_SMALL_CACHE, false
	}
	best := advertised[0]
	for cs in advertised[1:] {
		if cs.version > best.version {
			best = cs
		}
	}
	out_flags := best.flags & (CAPS_FLAG_THINCLIENT | CAPS_FLAG_SMALL_CACHE)
	if allow_avc {
		if best.version >= CAPVERSION_10 {
			if (best.flags & CAPS_FLAG_AVC_DISABLED) == 0 {
				avc420_enabled = true
				if (best.flags & CAPS_FLAG_AVC_THINCLIENT) != 0 {
					out_flags |= CAPS_FLAG_AVC_THINCLIENT
				}
			} else {
				out_flags |= CAPS_FLAG_AVC_DISABLED
			}
		} else if best.version == CAPVERSION_8_1 && (best.flags & CAPS_FLAG_AVC420_ENABLED) != 0 {
			avc420_enabled = true
			out_flags |= CAPS_FLAG_AVC420_ENABLED
		}
	} else if best.version >= CAPVERSION_10 {
		out_flags |= CAPS_FLAG_AVC_DISABLED
	}
	return best.version, out_flags, avc420_enabled
}

select_caps_confirm :: proc(advertised: []Caps_Set) -> (version: u32, flags: u32) {
	v, f, _ := select_caps_confirm_ex(advertised, false)
	return v, f
}

// Encode RFX_AVC420_BITMAP_STREAM (MS-RDPEGFX 2.2.4.4):
// numRegionRects + Rect16[n] + QuantQuality[n] + raw H.264 Annex B NAL bitstream.
encode_avc420_stream :: proc(
	regions: []Rect16,
	h264_annexb: []u8,
	qp: u8 = 22,
	quality: u8 = 100,
	allocator := context.allocator,
) -> []u8 {
	n := len(regions)
	b := wire.write_buf_init(4 + n * 10 + len(h264_annexb), allocator)
	wire.write_u32_le(&b, u32(n))
	for r in regions {
		wire.write_u16_le(&b, r.left)
		wire.write_u16_le(&b, r.top)
		wire.write_u16_le(&b, r.right)
		wire.write_u16_le(&b, r.bottom)
	}
	qp_byte := qp & 0x3F
	for _ in 0 ..< n {
		wire.write_u8(&b, qp_byte)
		wire.write_u8(&b, quality)
	}
	wire.write_bytes(&b, h264_annexb)
	return b.data[:]
}

encode_caps_confirm :: proc(version: u32, flags: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(20, allocator)
	wire.write_u16_le(&b, CMD_CAPSCONFIRM)
	wire.write_u16_le(&b, 0)
	wire.write_u32_le(&b, 20)
	wire.write_u32_le(&b, version)
	wire.write_u32_le(&b, 4) // capsDataLength
	wire.write_u32_le(&b, flags)
	return b.data[:]
}

// MS-RDPEGFX 2.2.2.16: RDPGFX_RESET_GRAPHICS_PDU must always be padded to 340 bytes.
encode_reset_graphics :: proc(width, height: u32, allocator := context.allocator) -> []u8 {
	TOTAL_LEN :: 340
	b := wire.write_buf_init(TOTAL_LEN, allocator)
	wire.write_u16_le(&b, CMD_RESETGRAPHICS)
	wire.write_u16_le(&b, 0)
	wire.write_u32_le(&b, TOTAL_LEN)
	wire.write_u32_le(&b, width)
	wire.write_u32_le(&b, height)
	wire.write_u32_le(&b, 1) // monitorCount = 1
	// MONITOR_DEF (20 bytes): left, top, right, bottom, flags
	wire.write_u32_le(&b, 0)
	wire.write_u32_le(&b, 0)
	wire.write_u32_le(&b, width - 1 if width > 0 else 0)
	wire.write_u32_le(&b, height - 1 if height > 0 else 0)
	wire.write_u32_le(&b, 1) // MONITOR_PRIMARY
	// Pad to exact 340 bytes
	if len(b.data) < TOTAL_LEN {
		wire.write_zeros(&b, TOTAL_LEN - len(b.data))
	}
	return b.data[:]
}

encode_create_surface :: proc(
	surface_id, width, height: u16,
	pixel_format := PIXEL_FORMAT_XRGB_8888,
	allocator := context.allocator,
) -> []u8 {
	b := wire.write_buf_init(15, allocator)
	wire.write_u16_le(&b, CMD_CREATESURFACE)
	wire.write_u16_le(&b, 0)
	wire.write_u32_le(&b, 15)
	wire.write_u16_le(&b, surface_id)
	wire.write_u16_le(&b, width)
	wire.write_u16_le(&b, height)
	wire.write_u8(&b, pixel_format)
	return b.data[:]
}

encode_delete_surface :: proc(surface_id: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(10, allocator)
	wire.write_u16_le(&b, CMD_DELETESURFACE)
	wire.write_u16_le(&b, 0)
	wire.write_u32_le(&b, 10)
	wire.write_u16_le(&b, surface_id)
	return b.data[:]
}

encode_map_surface_to_output :: proc(
	surface_id: u16,
	origin_x := u32(0),
	origin_y := u32(0),
	allocator := context.allocator,
) -> []u8 {
	b := wire.write_buf_init(20, allocator)
	wire.write_u16_le(&b, CMD_MAPSURFACETOOUTPUT)
	wire.write_u16_le(&b, 0)
	wire.write_u32_le(&b, 20)
	wire.write_u16_le(&b, surface_id)
	wire.write_u16_le(&b, 0) // reserved
	wire.write_u32_le(&b, origin_x)
	wire.write_u32_le(&b, origin_y)
	return b.data[:]
}

encode_start_frame :: proc(frame_id: u32, timestamp: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(16, allocator)
	wire.write_u16_le(&b, CMD_STARTFRAME)
	wire.write_u16_le(&b, 0)
	wire.write_u32_le(&b, 16)
	wire.write_u32_le(&b, timestamp)
	wire.write_u32_le(&b, frame_id)
	return b.data[:]
}

encode_end_frame :: proc(frame_id: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(12, allocator)
	wire.write_u16_le(&b, CMD_ENDFRAME)
	wire.write_u16_le(&b, 0)
	wire.write_u32_le(&b, 12)
	wire.write_u32_le(&b, frame_id)
	return b.data[:]
}

encode_solid_fill :: proc(
	surface_id: u16,
	b_col, g_col, r_col, x_col: u8,
	rects: []Rect16,
	allocator := context.allocator,
) -> []u8 {
	total := 8 + 8 + len(rects) * 8
	buf := wire.write_buf_init(total, allocator)
	wire.write_u16_le(&buf, CMD_SOLIDFILL)
	wire.write_u16_le(&buf, 0)
	wire.write_u32_le(&buf, u32(total))
	wire.write_u16_le(&buf, surface_id)
	wire.write_u8(&buf, b_col)
	wire.write_u8(&buf, g_col)
	wire.write_u8(&buf, r_col)
	wire.write_u8(&buf, x_col)
	wire.write_u16_le(&buf, u16(len(rects)))
	for r in rects {
		wire.write_u16_le(&buf, r.left)
		wire.write_u16_le(&buf, r.top)
		wire.write_u16_le(&buf, r.right)
		wire.write_u16_le(&buf, r.bottom)
	}
	return buf.data[:]
}

encode_wire_to_surface_1 :: proc(
	surface_id: u16,
	codec_id: u16,
	pixel_format: u8,
	dest_rect: Rect16,
	bitmap_data: []u8,
	allocator := context.allocator,
) -> []u8 {
	total := 8 + 17 + len(bitmap_data)
	b := wire.write_buf_init(total, allocator)
	wire.write_u16_le(&b, CMD_WIRETOSURFACE_1)
	wire.write_u16_le(&b, 0)
	wire.write_u32_le(&b, u32(total))
	wire.write_u16_le(&b, surface_id)
	wire.write_u16_le(&b, codec_id)
	wire.write_u8(&b, pixel_format)
	wire.write_u16_le(&b, dest_rect.left)
	wire.write_u16_le(&b, dest_rect.top)
	wire.write_u16_le(&b, dest_rect.right)
	wire.write_u16_le(&b, dest_rect.bottom)
	wire.write_u32_le(&b, u32(len(bitmap_data)))
	wire.write_bytes(&b, bitmap_data)
	return b.data[:]
}

Frame_Acknowledge :: struct {
	queue_depth:          u32,
	frame_id:             u32,
	total_frames_decoded: u32,
}

decode_frame_acknowledge :: proc(payload: []u8) -> (ack: Frame_Acknowledge, err: Error) {
	c := wire.read_cursor_init(payload)
	qd, e0 := wire.read_u32_le(&c)
	fid, e1 := wire.read_u32_le(&c)
	tot, e2 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || e2 != .None {
		return ack, .Wire_Error
	}
	return Frame_Acknowledge{queue_depth = qd, frame_id = fid, total_frames_decoded = tot}, .None
}

// Wrap a raw EGFX PDU batch into a ZGFX uncompressed segmented PDU (0xE0 single or 0xE1 multipart).
// Uses flags = ZGFX_PACKET_TYPE_RDP8 (0x04, uncompressed) per MS-RDPEGFX 2.2.1.1.
zgfx_wrap_uncompressed :: proc(raw_egfx: []u8, allocator := context.allocator) -> []u8 {
	if len(raw_egfx) <= ZGFX_MAX_SEG_SIZE {
		b := wire.write_buf_init(2 + len(raw_egfx), allocator)
		wire.write_u8(&b, ZGFX_SEG_SINGLE)
		wire.write_u8(&b, ZGFX_PACKET_TYPE_RDP8)
		wire.write_bytes(&b, raw_egfx)
		return b.data[:]
	}

	seg_count := (len(raw_egfx) + ZGFX_MAX_SEG_SIZE - 1) / ZGFX_MAX_SEG_SIZE
	b := wire.write_buf_init(7 + seg_count * 5 + len(raw_egfx), allocator)
	wire.write_u8(&b, ZGFX_SEG_MULTIPART)
	wire.write_u16_le(&b, u16(seg_count))
	wire.write_u32_le(&b, u32(len(raw_egfx)))
	off := 0
	for off < len(raw_egfx) {
		n := min(len(raw_egfx) - off, ZGFX_MAX_SEG_SIZE)
		wire.write_u32_le(&b, u32(1 + n))
		wire.write_u8(&b, ZGFX_PACKET_TYPE_RDP8)
		wire.write_bytes(&b, raw_egfx[off:off + n])
		off += n
	}
	return b.data[:]
}
