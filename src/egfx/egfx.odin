package egfx

import "../wire"

// MS-RDPEGFX (Graphics Pipeline Extension) PDU Codecs & AVC420 Framing.

CMD_WIRETOSURFACE_1         :: u16(0x0001)
CMD_WIRETOSURFACE_2         :: u16(0x0002)
CMD_DELETEENCODINGCONTEXT   :: u16(0x0003)
CMD_SOLIDFILL               :: u16(0x0004)
CMD_SURFACETOSURFACE        :: u16(0x0005)
CMD_SURFACETOCACHE          :: u16(0x0006)
CMD_CACHETOSURFACE          :: u16(0x0007)
CMD_EVICTCACHEENTRY         :: u16(0x0008)
CMD_CREATESURFACE           :: u16(0x0009)
CMD_DELETESURFACE           :: u16(0x000A)
CMD_STARTFRAME              :: u16(0x000B)
CMD_ENDFRAME                :: u16(0x000C)
CMD_FRAMEACKNOWLEDGE        :: u16(0x000D)
CMD_RESETGRAPHICS           :: u16(0x000E)
CMD_MAPSURFACETOOUTPUT      :: u16(0x000F)
CMD_CACHEIMPORTOFFER        :: u16(0x0010)
CMD_CACHEIMPORTREPLY        :: u16(0x0011)
CMD_CAPSADVERTISE           :: u16(0x0012)
CMD_CAPSCONFIRM             :: u16(0x0013)
CMD_MAPSURFACETOWINDOW      :: u16(0x0015)
CMD_QOEFRAMEACKNOWLEDGE     :: u16(0x0016)
CMD_MAPSURFACETOSCALEDOUTPUT :: u16(0x0017)

// Capability versions & flags
CAPVERSION_8     :: u32(0x00080004)
CAPVERSION_8_1   :: u32(0x00080105)
CAPVERSION_10    :: u32(0x000A0002)
CAPVERSION_10_3  :: u32(0x000A0301)
CAPVERSION_10_4  :: u32(0x000A0400)
CAPVERSION_10_7  :: u32(0x000A0701)

CAPS_FLAG_THINCLIENT       :: u32(0x00000001)
CAPS_FLAG_SMALL_CACHE      :: u32(0x00000002)
CAPS_FLAG_AVC420_ENABLED   :: u32(0x00000010)
CAPS_FLAG_AVC_DISABLED     :: u32(0x00000020)
CAPS_FLAG_AVC_THINCLIENT   :: u32(0x00000040)

// WireToSurface1 Codec IDs
CODEC_UNCOMPRESSED     :: u16(0x0000)
CODEC_CAVIDEO          :: u16(0x0003)
CODEC_CLEARCODEC       :: u16(0x0008)
CODEC_CAPROGRESSIVE    :: u16(0x0009)
CODEC_PLANAR           :: u16(0x000A)
CODEC_AVC420           :: u16(0x000B)
CODEC_ALPHA            :: u16(0x000C)
CODEC_AVC444           :: u16(0x000E)
CODEC_AVC444V2         :: u16(0x000F)

// Pixel formats
PIXEL_FORMAT_XRGB_8888 :: u8(0x20)
PIXEL_FORMAT_ARGB_8888 :: u8(0x21)

Error :: enum {
	None,
	Wire_Error,
	Invalid_Length,
}

Rect16 :: struct {
	left:   u16,
	top:    u16,
	right:  u16, // Exclusive
	bottom: u16, // Exclusive
}

Point16 :: struct {
	x: u16,
	y: u16,
}

Header :: struct {
	cmd_id:  u16,
	flags:   u16,
	length:  u32,
	payload: []u8,
}

// Read the next RDPGFX_HEADER + payload from a decompressed EGFX buffer.
read_next_pdu :: proc(c: ^wire.Read_Cursor) -> (hdr: Header, err: Error) {
	cmd_id, e0 := wire.read_u16_le(c)
	flags, e1 := wire.read_u16_le(c)
	length, e2 := wire.read_u32_le(c)
	if e0 != .None || e1 != .None || e2 != .None {
		return hdr, .Wire_Error
	}
	if length < 8 {
		return hdr, .Invalid_Length
	}
	payload, e3 := wire.read_slice(c, int(length) - 8)
	if e3 != .None {
		return hdr, .Wire_Error
	}
	hdr.cmd_id = cmd_id
	hdr.flags = flags
	hdr.length = length
	hdr.payload = payload
	return hdr, .None
}

// Encode RDPGFX_CAPS_ADVERTISE_PDU.
// When `enable_avc420` is true, advertises V10.7/V10.4/V10.3 with AVC_THINCLIENT (0x40)
// plus V8.1 with AVC420_ENABLED (0x10) so Windows streams full-screen H.264 AVC420
// instead of RemoteFX Progressive.
encode_caps_advertise :: proc(enable_avc420: bool, allocator := context.allocator) -> []u8 {
	body := wire.write_buf_init(96, context.temp_allocator)

	write_capset :: proc(b: ^wire.Write_Buf, version: u32, flags: u32) {
		wire.write_u32_le(b, version)
		wire.write_u32_le(b, 4) // capsDataLength
		wire.write_u32_le(b, flags)
	}

	if enable_avc420 {
		wire.write_u16_le(&body, 5) // capsSetCount
		write_capset(&body, CAPVERSION_10_7, CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC_THINCLIENT)
		write_capset(&body, CAPVERSION_10_4, CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC_THINCLIENT)
		write_capset(&body, CAPVERSION_10_3, CAPS_FLAG_AVC_THINCLIENT)
		write_capset(&body, CAPVERSION_8_1, CAPS_FLAG_SMALL_CACHE | CAPS_FLAG_AVC420_ENABLED)
		write_capset(&body, CAPVERSION_8, CAPS_FLAG_SMALL_CACHE)
	} else {
		wire.write_u16_le(&body, 2) // capsSetCount
		write_capset(&body, CAPVERSION_8_1, CAPS_FLAG_SMALL_CACHE)
		write_capset(&body, CAPVERSION_8, CAPS_FLAG_SMALL_CACHE)
	}

	out := wire.write_buf_init(8 + len(body.data), allocator)
	wire.write_u16_le(&out, CMD_CAPSADVERTISE)
	wire.write_u16_le(&out, 0)
	wire.write_u32_le(&out, u32(8 + len(body.data)))
	wire.write_bytes(&out, wire.write_buf_bytes(&body))
	return out.data[:]
}

Caps_Confirm :: struct {
	version: u32,
	flags:   u32,
}

decode_caps_confirm :: proc(payload: []u8) -> (cc: Caps_Confirm, err: Error) {
	c := wire.read_cursor_init(payload)
	ver, e0 := wire.read_u32_le(&c)
	dlen, e1 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None {
		return cc, .Wire_Error
	}
	cc.version = ver
	if dlen >= 4 {
		if fl, e2 := wire.read_u32_le(&c); e2 == .None {
			cc.flags = fl
		}
	}
	return cc, .None
}

// Encode RDPGFX_FRAME_ACKNOWLEDGE_PDU (must be sent after every EndFrame or server stalls).
encode_frame_acknowledge :: proc(
	queue_depth: u32,
	frame_id: u32,
	total_frames_decoded: u32,
	allocator := context.allocator,
) -> []u8 {
	out := wire.write_buf_init(20, allocator)
	wire.write_u16_le(&out, CMD_FRAMEACKNOWLEDGE)
	wire.write_u16_le(&out, 0)
	wire.write_u32_le(&out, 20)
	wire.write_u32_le(&out, queue_depth)
	wire.write_u32_le(&out, frame_id)
	wire.write_u32_le(&out, total_frames_decoded)
	return out.data[:]
}

// ============================================================================
// Decoded Server-to-Client EGFX Commands
// ============================================================================

Reset_Graphics :: struct {
	width:  u32,
	height: u32,
}

decode_reset_graphics :: proc(payload: []u8) -> (rg: Reset_Graphics, err: Error) {
	c := wire.read_cursor_init(payload)
	w, e0 := wire.read_u32_le(&c)
	h, e1 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None {
		return rg, .Wire_Error
	}
	rg.width = w
	rg.height = h
	return rg, .None
}

Create_Surface :: struct {
	surface_id:   u16,
	width:        u16,
	height:       u16,
	pixel_format: u8,
}

decode_create_surface :: proc(payload: []u8) -> (cs: Create_Surface, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u16_le(&c)
	w, e1 := wire.read_u16_le(&c)
	h, e2 := wire.read_u16_le(&c)
	pf, e3 := wire.read_u8(&c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None {
		return cs, .Wire_Error
	}
	return Create_Surface{surface_id = sid, width = w, height = h, pixel_format = pf}, .None
}

decode_delete_surface :: proc(payload: []u8) -> (surface_id: u16, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u16_le(&c)
	if e0 != .None {
		return 0, .Wire_Error
	}
	return sid, .None
}

Map_Surface_To_Output :: struct {
	surface_id:    u16,
	origin_x:      u32,
	origin_y:      u32,
	target_width:  u32, // 0 = use surface native width
	target_height: u32, // 0 = use surface native height
}

decode_map_surface_to_output :: proc(payload: []u8) -> (m: Map_Surface_To_Output, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u16_le(&c)
	_ = wire.skip(&c, 2) // reserved
	ox, e1 := wire.read_u32_le(&c)
	oy, e2 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || e2 != .None {
		return m, .Wire_Error
	}
	return Map_Surface_To_Output{surface_id = sid, origin_x = ox, origin_y = oy}, .None
}

decode_map_surface_to_scaled_output :: proc(payload: []u8) -> (m: Map_Surface_To_Output, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u16_le(&c)
	_ = wire.skip(&c, 2) // reserved
	ox, e1 := wire.read_u32_le(&c)
	oy, e2 := wire.read_u32_le(&c)
	tw, e3 := wire.read_u32_le(&c)
	th, e4 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None || e4 != .None {
		return m, .Wire_Error
	}
	return Map_Surface_To_Output{surface_id = sid, origin_x = ox, origin_y = oy, target_width = tw, target_height = th}, .None
}

decode_end_frame :: proc(payload: []u8) -> (frame_id: u32, err: Error) {
	c := wire.read_cursor_init(payload)
	fid, e0 := wire.read_u32_le(&c)
	if e0 != .None {
		return 0, .Wire_Error
	}
	return fid, .None
}

Solid_Fill :: struct {
	surface_id: u16,
	b, g, r, x: u8,
	rects:      [dynamic]Rect16,
}

decode_solid_fill :: proc(payload: []u8, allocator := context.allocator) -> (sf: Solid_Fill, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u16_le(&c)
	b_col, e1 := wire.read_u8(&c)
	g_col, e2 := wire.read_u8(&c)
	r_col, e3 := wire.read_u8(&c)
	x_col, e4 := wire.read_u8(&c)
	cnt, e5 := wire.read_u16_le(&c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None || e4 != .None || e5 != .None {
		return sf, .Wire_Error
	}
	sf.surface_id = sid
	sf.b, sf.g, sf.r, sf.x = b_col, g_col, r_col, x_col
	sf.rects = make([dynamic]Rect16, 0, int(cnt), allocator)
	for _ in 0 ..< int(cnt) {
		rect: Rect16
		rect.left, e0 = wire.read_u16_le(&c)
		rect.top, e1 = wire.read_u16_le(&c)
		rect.right, e2 = wire.read_u16_le(&c)
		rect.bottom, e3 = wire.read_u16_le(&c)
		if e0 != .None || e1 != .None || e2 != .None || e3 != .None {
			delete(sf.rects)
			return {}, .Wire_Error
		}
		append(&sf.rects, rect)
	}
	return sf, .None
}

Surface_To_Surface :: struct {
	src_surface_id: u16,
	dst_surface_id: u16,
	src_rect:       Rect16,
	dst_points:     [dynamic]Point16,
}

decode_surface_to_surface :: proc(payload: []u8, allocator := context.allocator) -> (s2s: Surface_To_Surface, err: Error) {
	c := wire.read_cursor_init(payload)
	src_id, e0 := wire.read_u16_le(&c)
	dst_id, e1 := wire.read_u16_le(&c)
	r: Rect16
	r.left, _ = wire.read_u16_le(&c)
	r.top, _ = wire.read_u16_le(&c)
	r.right, _ = wire.read_u16_le(&c)
	r.bottom, _ = wire.read_u16_le(&c)
	cnt, e2 := wire.read_u16_le(&c)
	if e0 != .None || e1 != .None || e2 != .None {
		return s2s, .Wire_Error
	}
	s2s.src_surface_id = src_id
	s2s.dst_surface_id = dst_id
	s2s.src_rect = r
	s2s.dst_points = make([dynamic]Point16, 0, int(cnt), allocator)
	for _ in 0 ..< int(cnt) {
		pt: Point16
		pt.x, e0 = wire.read_u16_le(&c)
		pt.y, e1 = wire.read_u16_le(&c)
		if e0 != .None || e1 != .None {
			delete(s2s.dst_points)
			return {}, .Wire_Error
		}
		append(&s2s.dst_points, pt)
	}
	return s2s, .None
}

Wire_To_Surface_1 :: struct {
	surface_id:   u16,
	codec_id:     u16,
	pixel_format: u8,
	dest_rect:    Rect16,
	bitmap_data:  []u8,
}

decode_wire_to_surface_1 :: proc(payload: []u8) -> (w2s: Wire_To_Surface_1, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u16_le(&c)
	cid, e1 := wire.read_u16_le(&c)
	pf, e2 := wire.read_u8(&c)
	r: Rect16
	r.left, _ = wire.read_u16_le(&c)
	r.top, _ = wire.read_u16_le(&c)
	r.right, _ = wire.read_u16_le(&c)
	r.bottom, _ = wire.read_u16_le(&c)
	data_len, e3 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None {
		return w2s, .Wire_Error
	}
	data, e4 := wire.read_slice(&c, int(data_len))
	if e4 != .None {
		return w2s, .Wire_Error
	}
	return Wire_To_Surface_1 {
		surface_id   = sid,
		codec_id     = cid,
		pixel_format = pf,
		dest_rect    = r,
		bitmap_data  = data,
	}, .None
}

// RDPGFX_WIRE_TO_SURFACE_PDU_2 (MS-RDPEGFX 2.2.2.2) — used for CODEC_CAPROGRESSIVE (0x0009).
Wire_To_Surface_2 :: struct {
	surface_id:       u16,
	codec_id:         u16,
	codec_context_id: u32,
	pixel_format:     u8,
	bitmap_data:      []u8,
}

decode_wire_to_surface_2 :: proc(payload: []u8) -> (w2s: Wire_To_Surface_2, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u16_le(&c)
	cid, e1 := wire.read_u16_le(&c)
	ctx_id, e2 := wire.read_u32_le(&c)
	pf, e3 := wire.read_u8(&c)
	data_len, e4 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None || e4 != .None {
		return w2s, .Wire_Error
	}
	data, e5 := wire.read_slice(&c, int(data_len))
	if e5 != .None {
		return w2s, .Wire_Error
	}
	return Wire_To_Surface_2 {
		surface_id       = sid,
		codec_id         = cid,
		codec_context_id = ctx_id,
		pixel_format     = pf,
		bitmap_data      = data,
	}, .None
}

// RDPGFX_DELETE_ENCODING_CONTEXT_PDU (MS-RDPEGFX 2.2.2.3)
Delete_Encoding_Context :: struct {
	surface_id:       u16,
	codec_context_id: u32,
}

decode_delete_encoding_context :: proc(payload: []u8) -> (dec: Delete_Encoding_Context, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u16_le(&c)
	ctx_id, e1 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None {
		return dec, .Wire_Error
	}
	return Delete_Encoding_Context{surface_id = sid, codec_context_id = ctx_id}, .None
}

// RFX_AVC420_BITMAP_STREAM (MS-RDPEGFX 2.2.4.4)
// Extracts the dirty regions and the raw H.264 Annex B NAL bitstream for hardware decoding.
AVC420_Stream :: struct {
	regions:    [dynamic]Rect16,
	h264_annexb: []u8,
}

decode_avc420_stream :: proc(bitmap_data: []u8, allocator := context.allocator) -> (s: AVC420_Stream, err: Error) {
	c := wire.read_cursor_init(bitmap_data)
	num_regions, e0 := wire.read_u32_le(&c)
	if e0 != .None {
		return s, .Wire_Error
	}
	// Each region is 8 bytes (Rect16) + 2 bytes (QuantQuality)
	if wire.remaining(&c) < int(num_regions) * 10 {
		return s, .Wire_Error
	}
	s.regions = make([dynamic]Rect16, 0, int(num_regions), allocator)
	for _ in 0 ..< int(num_regions) {
		r: Rect16
		r.left, _ = wire.read_u16_le(&c)
		r.top, _ = wire.read_u16_le(&c)
		r.right, _ = wire.read_u16_le(&c)
		r.bottom, _ = wire.read_u16_le(&c)
		append(&s.regions, r)
	}
	// Skip QuantQuality array (2 bytes per region)
	if wire.skip(&c, int(num_regions) * 2) != .None {
		delete(s.regions)
		return {}, .Wire_Error
	}
	s.h264_annexb = wire.remaining_slice(&c)
	return s, .None
}

AVC444_ENCODING_LUMA_AND_CHROMA :: u8(0)
AVC444_ENCODING_LUMA            :: u8(1)
AVC444_ENCODING_CHROMA          :: u8(2)

// Full RFX_AVC444_BITMAP_STREAM / RFX_AVC444V2_BITMAP_STREAM (MS-RDPEGFX 2.2.4.5 / 2.2.4.6).
AVC444_Stream :: struct {
	encoding:    u8,
	has_main:    bool,
	main_stream: AVC420_Stream,
	has_aux:     bool,
	aux_stream:  AVC420_Stream,
}

decode_avc444_stream :: proc(bitmap_data: []u8, allocator := context.allocator) -> (out: AVC444_Stream, err: Error) {
	c := wire.read_cursor_init(bitmap_data)
	hdr, e0 := wire.read_u32_le(&c)
	if e0 != .None {
		return out, .Wire_Error
	}
	cb_stream1 := int(hdr & 0x3FFFFFFF)
	lc := u8((hdr >> 30) & 0x03)
	if lc > 2 {
		return out, .Wire_Error
	}
	out.encoding = lc
	rem := wire.remaining_slice(&c)

	switch lc {
	case AVC444_ENCODING_LUMA_AND_CHROMA:
		if cb_stream1 <= 0 || cb_stream1 > len(rem) {
			return out, .Invalid_Length
		}
		main_s, e1 := decode_avc420_stream(rem[:cb_stream1], allocator)
		if e1 != .None {
			return out, e1
		}
		aux_s, e2 := decode_avc420_stream(rem[cb_stream1:], allocator)
		if e2 != .None {
			delete(main_s.regions)
			return out, e2
		}
		out.has_main = true
		out.main_stream = main_s
		out.has_aux = true
		out.aux_stream = aux_s
		return out, .None

	case AVC444_ENCODING_LUMA:
		s_slice := rem[:cb_stream1] if (cb_stream1 > 0 && cb_stream1 <= len(rem)) else rem
		main_s, e1 := decode_avc420_stream(s_slice, allocator)
		if e1 != .None {
			return out, e1
		}
		out.has_main = true
		out.main_stream = main_s
		return out, .None

	case AVC444_ENCODING_CHROMA:
		s_slice := rem[:cb_stream1] if (cb_stream1 > 0 && cb_stream1 <= len(rem)) else rem
		aux_s, e1 := decode_avc420_stream(s_slice, allocator)
		if e1 != .None {
			return out, e1
		}
		out.has_aux = true
		out.aux_stream = aux_s
		return out, .None
	}
	return out, .Wire_Error
}
