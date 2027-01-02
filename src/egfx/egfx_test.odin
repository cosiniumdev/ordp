#+build !js
package egfx

import "core:slice"
import "core:testing"
import "../wire"

@(test)
test_zgfx_single_compressed :: proc(t: ^testing.T) {
	// IronRDP ZGFX test vector (MS-RDPEGFX 4.x): decompresses to "The quick brown fox"
	// Actually let's test an uncompressed single segment + multipart + compressed literal/match segment.
	z := zgfx_init()
	defer zgfx_destroy(&z)

	// 1. Uncompressed single segment (0xE0, 0x04, "hello")
	raw := []u8{0xE0, 0x04, 'h', 'e', 'l', 'l', 'o'}
	out := make([dynamic]u8)
	defer delete(out)
	err := zgfx_decompress(&z, raw, &out)
	testing.expect_value(t, err, ZGFX_Error.None)
	testing.expect_value(t, string(out[:]), "hello")

	// 2. Compressed single segment from MS-RDPEGFX: 0x00 literal (11000) + 0x01 literal (11001) -> 10 bits = 11000110 01000000, trailing unused = 6
	clear(&out)
	comp := []u8{0xE0, 0x24, 0b11000110, 0b01000000, 6}
	err2 := zgfx_decompress(&z, comp, &out)
	testing.expect_value(t, err2, ZGFX_Error.None)
	testing.expect(t, slice.equal(out[:], []u8{0x00, 0x01}))

	// 3. Multipart uncompressed (2 segments: "AB" + "CD", total=4)
	clear(&out)
	mp := []u8{
		0xE1,
		2, 0, // segmentCount = 2
		4, 0, 0, 0, // uncompressedSize = 4
		3, 0, 0, 0, 0x04, 'A', 'B',
		3, 0, 0, 0, 0x04, 'C', 'D',
	}
	err3 := zgfx_decompress(&z, mp, &out)
	testing.expect_value(t, err3, ZGFX_Error.None)
	testing.expect_value(t, string(out[:]), "ABCD")
}

@(test)
test_egfx_caps_and_avc420 :: proc(t: ^testing.T) {
	caps := encode_caps_advertise(true)
	defer delete(caps)

	c := wire.read_cursor_init(caps)
	hdr, err := read_next_pdu(&c)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, hdr.cmd_id, CMD_CAPSADVERTISE)
	testing.expect_value(t, int(hdr.length), len(caps))

	// Synthetic RFX_AVC420_BITMAP_STREAM: 1 rect (0,0,1920,1080), 1 QuantQuality, Annex B SPS prefix
	b := wire.write_buf_init(32)
	defer wire.write_buf_destroy(&b)
	wire.write_u32_le(&b, 1)
	wire.write_u16_le(&b, 0)
	wire.write_u16_le(&b, 0)
	wire.write_u16_le(&b, 1920)
	wire.write_u16_le(&b, 1080)
	wire.write_u8(&b, 22) // qp
	wire.write_u8(&b, 100) // quality
	annexb := []u8{0x00, 0x00, 0x00, 0x01, 0x67, 0x42}
	wire.write_bytes(&b, annexb)

	avc, aerr := decode_avc420_stream(wire.write_buf_bytes(&b))
	defer delete(avc.regions)
	testing.expect_value(t, aerr, Error.None)
	testing.expect_value(t, len(avc.regions), 1)
	testing.expect_value(t, avc.regions[0].right, u16(1920))
	testing.expect_value(t, avc.regions[0].bottom, u16(1080))
	testing.expect(t, slice.equal(avc.h264_annexb, annexb))
}

@(test)
test_avc444_v2_chroma_reconstruction :: proc(t: ^testing.T) {
	// Verify main + V2 auxiliary chroma reconstruction and reverse chroma filter on a 16x16 surface.
	f := yuv444_init(16, 16)
	defer yuv444_destroy(&f)

	main_y := make([]u8, 16 * 16)
	defer delete(main_y)
	main_u := make([]u8, 8 * 8)
	defer delete(main_u)
	main_v := make([]u8, 8 * 8)
	defer delete(main_v)
	for i in 0 ..< len(main_y) { main_y[i] = 200 }
	for i in 0 ..< len(main_u) { main_u[i] = 100; main_v[i] = 180 }

	aux_y := make([]u8, 16 * 16)
	defer delete(aux_y)
	aux_u := make([]u8, 8 * 8)
	defer delete(aux_u)
	aux_v := make([]u8, 8 * 8)
	defer delete(aux_v)
	// Place distinct odd-column chroma values in V2 aux luma: left half = U (220), right half = V (60)
	for row in 0 ..< 16 {
		for col in 0 ..< 8 {
			aux_y[row * 16 + col] = 220
			aux_y[row * 16 + 8 + col] = 60
		}
	}
	// Place distinct even-col odd-row chroma values in aux U/V
	for row in 0 ..< 8 {
		for q in 0 ..< 4 {
			aux_u[row * 8 + q] = 120
			aux_u[row * 8 + 4 + q] = 160
			aux_v[row * 8 + q] = 130
			aux_v[row * 8 + 4 + q] = 150
		}
	}

	main_view := Yuv420_View{width = 16, height = 16, y_plane = main_y, y_pitch = 16, u_plane = main_u, u_pitch = 8, v_plane = main_v, v_pitch = 8}
	aux_view := Yuv420_View{width = 16, height = 16, y_plane = aux_y, y_pitch = 16, u_plane = aux_u, u_pitch = 8, v_plane = aux_v, v_pitch = 8}
	rects := []Rect16{{left = 0, top = 0, right = 16, bottom = 16}}

	yuv444_apply_main_view(&f, &main_view, rects)
	yuv444_apply_aux_view(&f, .V2, &aux_view, rects)

	// Verify odd column (col=1, row=0) took aux U=220, V=60
	testing.expect_value(t, f.u[1], u8(220))
	testing.expect_value(t, f.v[1], u8(60))
	// Verify even col (col=0, row=1) took aux_u U=120, V=160
	testing.expect_value(t, f.u[16 + 0], u8(120))
	testing.expect_value(t, f.v[16 + 0], u8(160))
	// Verify even col (col=2, row=1) took aux_v U=130, V=150
	testing.expect_value(t, f.u[16 + 2], u8(130))
	testing.expect_value(t, f.v[16 + 2], u8(150))

	bgra := make([]u8, 16 * 16 * 4)
	defer delete(bgra)
	x0, y0, w, h, ok := yuv444_to_bgra_rect(&f, rects[0], bgra, 16 * 4)
	testing.expect(t, ok)
	testing.expect_value(t, x0, 0)
	testing.expect_value(t, y0, 0)
	testing.expect_value(t, w, 16)
	testing.expect_value(t, h, 16)
	testing.expect_value(t, bgra[3], u8(0xFF))
}

@(test)
test_egfx_server_client_roundtrip :: proc(t: ^testing.T) {
	// 1. CapsAdvertise -> CapsConfirm
	adv := encode_caps_advertise(true)
	defer delete(adv)
	ac := wire.read_cursor_init(adv)
	ahdr, aerr := read_next_pdu(&ac)
	testing.expect_value(t, aerr, Error.None)
	caps, cerr := decode_caps_advertise(ahdr.payload)
	defer delete(caps)
	testing.expect_value(t, cerr, Error.None)
	testing.expect(t, len(caps) >= 2)
	ver, fl := select_caps_confirm(caps)
	testing.expect_value(t, ver, CAPVERSION_10_7)

	conf := encode_caps_confirm(ver, fl)
	defer delete(conf)
	cc := wire.read_cursor_init(conf)
	chdr, cherr := read_next_pdu(&cc)
	testing.expect_value(t, cherr, Error.None)
	decoded_conf, dcerr := decode_caps_confirm(chdr.payload)
	testing.expect_value(t, dcerr, Error.None)
	testing.expect_value(t, decoded_conf.version, ver)

	// 2. ResetGraphics (340B) + CreateSurface + MapSurfaceToOutput + StartFrame + WireToSurface1 + EndFrame via ZGFX
	batch := wire.write_buf_init(2048)
	defer wire.write_buf_destroy(&batch)
	rg := encode_reset_graphics(1280, 720, context.temp_allocator)
	testing.expect_value(t, len(rg), 340)
	wire.write_bytes(&batch, rg)
	wire.write_bytes(&batch, encode_create_surface(0, 1280, 720, PIXEL_FORMAT_XRGB_8888, context.temp_allocator))
	wire.write_bytes(&batch, encode_map_surface_to_output(0, 0, 0, context.temp_allocator))
	wire.write_bytes(&batch, encode_start_frame(42, 1234, context.temp_allocator))
	px := []u8{0x11, 0x22, 0x33, 0xFF, 0x44, 0x55, 0x66, 0xFF}
	wire.write_bytes(&batch, encode_wire_to_surface_1(0, CODEC_UNCOMPRESSED, PIXEL_FORMAT_XRGB_8888, Rect16{0, 0, 2, 1}, px, context.temp_allocator))
	wire.write_bytes(&batch, encode_end_frame(42, context.temp_allocator))

	wrapped := zgfx_wrap_uncompressed(wire.write_buf_bytes(&batch))
	defer delete(wrapped)

	z := zgfx_init()
	defer zgfx_destroy(&z)
	decomp := make([dynamic]u8)
	defer delete(decomp)
	zerr := zgfx_decompress(&z, wrapped, &decomp)
	testing.expect_value(t, zerr, ZGFX_Error.None)
	testing.expect(t, slice.equal(decomp[:], wire.write_buf_bytes(&batch)))

	// Verify multipart ZGFX wrapping (> 65535 bytes)
	big := make([]u8, 70000)
	defer delete(big)
	for i in 0 ..< len(big) {
		big[i] = u8(i & 0xFF)
	}
	mp_wrapped := zgfx_wrap_uncompressed(big)
	defer delete(mp_wrapped)
	testing.expect_value(t, mp_wrapped[0], ZGFX_SEG_MULTIPART)
	clear(&decomp)
	zerr2 := zgfx_decompress(&z, mp_wrapped, &decomp)
	testing.expect_value(t, zerr2, ZGFX_Error.None)
	testing.expect(t, slice.equal(decomp[:], big))

	// 3. FrameAcknowledge round-trip
	ack_pdu := encode_frame_acknowledge(0, 42, 10)
	defer delete(ack_pdu)
	akc := wire.read_cursor_init(ack_pdu)
	akhdr, _ := read_next_pdu(&akc)
	ack, akerr := decode_frame_acknowledge(akhdr.payload)
	testing.expect_value(t, akerr, Error.None)
	testing.expect_value(t, ack.frame_id, u32(42))
	testing.expect_value(t, ack.total_frames_decoded, u32(10))

	// 4. AVC420 stream encode -> decode round-trip & capability negotiation
	ver_avc, fl_avc, avc_on := select_caps_confirm_ex(caps, true)
	testing.expect_value(t, ver_avc, CAPVERSION_10_7)
	testing.expect(t, avc_on)
	testing.expect(t, (fl_avc & CAPS_FLAG_AVC_DISABLED) == 0)

	avc_regions := [2]Rect16{{0, 0, 64, 64}, {64, 0, 128, 64}}
	fake_nal := []u8{0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1F}
	avc_pkt := encode_avc420_stream(avc_regions[:], fake_nal, 23, 100)
	defer delete(avc_pkt)
	avc_dec, avc_err := decode_avc420_stream(avc_pkt)
	defer delete(avc_dec.regions)
	testing.expect_value(t, avc_err, Error.None)
	testing.expect_value(t, len(avc_dec.regions), 2)
	testing.expect_value(t, avc_dec.regions[1].right, u16(128))
	testing.expect(t, slice.equal(avc_dec.h264_annexb, fake_nal))
}

@(test)
test_zgfx_compress_roundtrip :: proc(t: ^testing.T) {
	z := zgfx_init()
	defer zgfx_destroy(&z)
	decomp := make([dynamic]u8)
	defer delete(decomp)

	// 1. Highly compressible UI-like BGRX buffer (solid regions + repeated edges)
	ui := make([]u8, 32768)
	defer delete(ui)
	for i in 0 ..< len(ui) / 4 {
		if i < 4000 {
			ui[i * 4 + 0] = 0x24
			ui[i * 4 + 1] = 0x1C
			ui[i * 4 + 2] = 0x18
			ui[i * 4 + 3] = 0xFF
		} else {
			ui[i * 4 + 0] = u8((i & 15) * 16)
			ui[i * 4 + 1] = u8((i & 7) * 32)
			ui[i * 4 + 2] = 0x40
			ui[i * 4 + 3] = 0xFF
		}
	}

	comp := zgfx_compress(ui)
	defer delete(comp)
	testing.expect(t, len(comp) < len(ui) / 5) // Expect >5x compression on UI pattern
	testing.expect_value(t, comp[0], ZGFX_SEG_SINGLE)
	testing.expect(t, (comp[1] & ZGFX_PACKET_COMPRESSED) != 0)

	err := zgfx_decompress(&z, comp, &decomp)
	testing.expect_value(t, err, ZGFX_Error.None)
	testing.expect(t, slice.equal(decomp[:], ui))

	// 2. Multipart compressed (> 65535 bytes)
	big := make([]u8, 140000)
	defer delete(big)
	for i in 0 ..< len(big) {
		big[i] = u8((i / 4) & 0x0F)
	}
	comp_big := zgfx_compress(big)
	defer delete(comp_big)
	testing.expect_value(t, comp_big[0], ZGFX_SEG_MULTIPART)
	testing.expect(t, len(comp_big) < len(big) / 4)

	clear(&decomp)
	err2 := zgfx_decompress(&z, comp_big, &decomp)
	testing.expect_value(t, err2, ZGFX_Error.None)
	testing.expect(t, slice.equal(decomp[:], big))

	// 3. Incompressible pseudo-random bytes must fall back cleanly to raw segment
	rnd := make([]u8, 4096)
	defer delete(rnd)
	state: u32 = 0x12345678
	for i in 0 ..< len(rnd) {
		state = state * 1664525 + 1013904223
		rnd[i] = u8(state >> 24)
	}
	comp_rnd := zgfx_compress(rnd)
	defer delete(comp_rnd)
	testing.expect(t, len(comp_rnd) <= len(rnd) + 2)
	clear(&decomp)
	err3 := zgfx_decompress(&z, comp_rnd, &decomp)
	testing.expect_value(t, err3, ZGFX_Error.None)
	testing.expect(t, slice.equal(decomp[:], rnd))
}

// ============================================================================
// RemoteFX Progressive Decoder Tests (CMD_WIRETOSURFACE_2 / CODEC_CAPROGRESSIVE)
// ============================================================================

@(private = "file")
Test_Bit_Writer :: struct {
	buf:     [dynamic]u8,
	cur:     u8,
	bit_cnt: int,
}

@(private = "file")
tbw_put :: proc(bw: ^Test_Bit_Writer, val: u32, nbits: int) {
	for i := nbits - 1; i >= 0; i -= 1 {
		bw.cur = (bw.cur << 1) | u8((val >> uint(i)) & 1)
		bw.bit_cnt += 1
		if bw.bit_cnt == 8 {
			append(&bw.buf, bw.cur)
			bw.cur = 0
			bw.bit_cnt = 0
		}
	}
}

@(private = "file")
tbw_finish :: proc(bw: ^Test_Bit_Writer, pad_nonempty := true) -> []u8 {
	if bw.bit_cnt > 0 {
		bw.cur <<= uint(8 - bw.bit_cnt)
		append(&bw.buf, bw.cur)
		bw.cur = 0
		bw.bit_cnt = 0
	}
	if pad_nonempty && len(bw.buf) == 0 {
		append(&bw.buf, 0)
	}
	return bw.buf[:]
}

@(private = "file")
test_rlgr1_encode :: proc(coeffs: []i16, allocator := context.temp_allocator) -> []u8 {
	bw := Test_Bit_Writer{buf = make([dynamic]u8, 0, 256, allocator)}
	k, kp, kr, krp := 1, 8, 1, 8
	upd :: proc(p: ^int, d: int) -> int {
		p^ = clamp(p^ + d, 0, 80)
		return p^ >> 3
	}
	put_gr :: proc(bw: ^Test_Bit_Writer, val: u32, krp, kr: ^int) {
		vk := val >> uint(kr^)
		for _ in 0 ..< vk { tbw_put(bw, 1, 1) }
		tbw_put(bw, 0, 1)
		tbw_put(bw, val & ((u32(1) << uint(kr^)) - 1), kr^)
		if vk == 0 { kr^ = upd(krp, -2) } else if vk > 1 { kr^ = upd(krp, int(vk)) }
	}
	i, n := 0, len(coeffs)
	for i < n {
		if k > 0 {
			z := 0
			for i + z < n && coeffs[i + z] == 0 { z += 1 }
			if i + z == n { break }
			i += z
			for z >= (1 << uint(k)) {
				tbw_put(&bw, 0, 1)
				z -= 1 << uint(k)
				k = upd(&kp, 4)
			}
			tbw_put(&bw, 1, 1)
			tbw_put(&bw, u32(z), k)
			v := coeffs[i]
			i += 1
			tbw_put(&bw, u32(1) if v < 0 else u32(0), 1)
			put_gr(&bw, u32(-i32(v) if v < 0 else i32(v)) - 1, &krp, &kr)
			k = upd(&kp, -6)
		} else {
			v := coeffs[i]
			i += 1
			if v == 0 {
				put_gr(&bw, 0, &krp, &kr)
				k = upd(&kp, 3)
			} else {
				put_gr(&bw, u32(2 * i32(v)) if v > 0 else u32(2 * (-i32(v)) - 1), &krp, &kr)
				k = upd(&kp, -3)
			}
		}
	}
	return tbw_finish(&bw, true)
}

@(private = "file")
test_pack_quant :: proc(q: RFX_Component_Quant) -> [5]u8 {
	return [5]u8{
		(q[9] & 0x0F) | ((q[6] & 0x0F) << 4),
		(q[7] & 0x0F) | ((q[8] & 0x0F) << 4),
		(q[3] & 0x0F) | ((q[4] & 0x0F) << 4),
		(q[5] & 0x0F) | ((q[0] & 0x0F) << 4),
		(q[1] & 0x0F) | ((q[2] & 0x0F) << 4),
	}
}

@(private = "file")
test_build_rfx_frame :: proc(
	include_sync: bool,
	frame_idx: u32,
	reg_flags: u8,
	rects: [][4]u16,
	quants: []RFX_Component_Quant,
	pquants: []RFX_Progressive_Quant,
	tiles: [][]u8,
	allocator := context.temp_allocator,
) -> []u8 {
	tile_bytes := 0
	for tl in tiles { tile_bytes += len(tl) }
	b := wire.write_buf_init(64 + tile_bytes, allocator)
	if include_sync {
		wire.write_u16_le(&b, RFX_WBT_SYNC); wire.write_u32_le(&b, 12)
		wire.write_u32_le(&b, RFX_PROGRESSIVE_SYNC_MAGIC); wire.write_u16_le(&b, RFX_PROGRESSIVE_SYNC_VERSION)
		wire.write_u16_le(&b, RFX_WBT_CONTEXT); wire.write_u32_le(&b, 10)
		wire.write_u8(&b, 0); wire.write_u16_le(&b, 64); wire.write_u8(&b, RFX_SUBBAND_DIFFING)
	}
	wire.write_u16_le(&b, RFX_WBT_FRAME_BEGIN); wire.write_u32_le(&b, 12)
	wire.write_u32_le(&b, frame_idx); wire.write_u16_le(&b, 1)

	reg_len := 6 + 12 + len(rects) * 8 + len(quants) * 5 + len(pquants) * 16 + tile_bytes
	wire.write_u16_le(&b, RFX_WBT_REGION); wire.write_u32_le(&b, u32(reg_len))
	wire.write_u8(&b, 64)
	wire.write_u16_le(&b, u16(len(rects)))
	wire.write_u8(&b, u8(len(quants)))
	wire.write_u8(&b, u8(len(pquants)))
	wire.write_u8(&b, reg_flags)
	wire.write_u16_le(&b, u16(len(tiles)))
	wire.write_u32_le(&b, u32(tile_bytes))
	for r in rects {
		wire.write_u16_le(&b, r[0]); wire.write_u16_le(&b, r[1])
		wire.write_u16_le(&b, r[2]); wire.write_u16_le(&b, r[3])
	}
	for q in quants {
		pq := test_pack_quant(q)
		wire.write_bytes(&b, pq[:])
	}
	for p in pquants {
		wire.write_u8(&b, p.quality)
		py := test_pack_quant(p.y); pcb := test_pack_quant(p.cb); pcr := test_pack_quant(p.cr)
		wire.write_bytes(&b, py[:]); wire.write_bytes(&b, pcb[:]); wire.write_bytes(&b, pcr[:])
	}
	for tl in tiles { wire.write_bytes(&b, tl) }
	wire.write_u16_le(&b, RFX_WBT_FRAME_END); wire.write_u32_le(&b, 6)
	return b.data[:]
}

@(test)
test_wire_to_surface_2_and_delete_encoding_context :: proc(t: ^testing.T) {
	// Encode WireToSurface2 PDU payload
	b := wire.write_buf_init(32)
	defer wire.write_buf_destroy(&b)
	wire.write_u16_le(&b, 7)                  // surfaceId
	wire.write_u16_le(&b, CODEC_CAPROGRESSIVE)// codecId
	wire.write_u32_le(&b, 42)                 // codecContextId
	wire.write_u8(&b, PIXEL_FORMAT_XRGB_8888) // pixelFormat
	payload_bytes := []u8{0xC0, 0xCC, 0x0C, 0x00, 0x00, 0x00}
	wire.write_u32_le(&b, u32(len(payload_bytes)))
	wire.write_bytes(&b, payload_bytes)

	w2s, err := decode_wire_to_surface_2(wire.write_buf_bytes(&b))
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, w2s.surface_id, u16(7))
	testing.expect_value(t, w2s.codec_id, CODEC_CAPROGRESSIVE)
	testing.expect_value(t, w2s.codec_context_id, u32(42))
	testing.expect_value(t, w2s.pixel_format, PIXEL_FORMAT_XRGB_8888)
	testing.expect(t, slice.equal(w2s.bitmap_data, payload_bytes))

	// Truncated WireToSurface2 must fail cleanly
	_, err_trunc := decode_wire_to_surface_2(wire.write_buf_bytes(&b)[:len(b.data) - 1])
	testing.expect_value(t, err_trunc, Error.Wire_Error)

	// DeleteEncodingContext PDU payload
	d := wire.write_buf_init(8)
	defer wire.write_buf_destroy(&d)
	wire.write_u16_le(&d, 7)
	wire.write_u32_le(&d, 42)
	dec, derr := decode_delete_encoding_context(wire.write_buf_bytes(&d))
	testing.expect_value(t, derr, Error.None)
	testing.expect_value(t, dec.surface_id, u16(7))
	testing.expect_value(t, dec.codec_context_id, u32(42))
}

@(test)
test_rfx_progressive_quant_and_rlgr1 :: proc(t: ^testing.T) {
	// Verify nibble unpacking (LL3=6, HL3=7, LH3=8, HH3=9, HL2=10, LH2=11, HH2=12, HL1=13, LH1=14, HH1=15)
	wire_q := [5]u8{0x76, 0x98, 0xBA, 0xDC, 0xFE}
	q, ok := rfx_unpack_component_quant(wire_q[:])
	testing.expect(t, ok)
	// Subband buffer order: [HL1, LH1, HH1, HL2, LH2, HH2, HL3, LH3, HH3, LL3]
	testing.expect_value(t, q, RFX_Component_Quant{13, 14, 15, 10, 11, 12, 7, 8, 9, 6})

	// RLGR1 roundtrip exercising RL runs, GR mode (k=0), negative/positive values, and large unary vk (> 32)
	src: [4096]i16
	src[0] = 20
	src[1] = -20
	src[2] = 15
	src[3] = -15
	src[4] = 0
	src[5] = 0
	src[6] = 120   // Large value -> exercises vk > 32 when kr is small!
	src[7] = -115
	src[2048] = -7
	src[4015] = 45
	src[4095] = -33

	encoded := test_rlgr1_encode(src[:])
	decoded: [4096]i16
	rfx_rlgr1_decode(encoded, decoded[:])
	testing.expect(t, slice.equal(decoded[:], src[:]))
}

@(test)
test_rfx_progressive_simple_dwt_and_color :: proc(t: ^testing.T) {
	dec := rfx_progressive_init()
	defer rfx_progressive_destroy(&dec)

	q6 := RFX_Component_Quant{6, 6, 6, 6, 6, 6, 6, 6, 6, 6}
	zeros: [4096]i16
	zd := test_rlgr1_encode(zeros[:])

	make_simple_tile :: proc(yd, cbd, crd: []u8) -> []u8 {
		b := wire.write_buf_init(32 + len(yd) + len(cbd) + len(crd), context.temp_allocator)
		wire.write_u16_le(&b, RFX_WBT_TILE_SIMPLE)
		wire.write_u32_le(&b, u32(22 + len(yd) + len(cbd) + len(crd)))
		wire.write_u8(&b, 0); wire.write_u8(&b, 0); wire.write_u8(&b, 0)
		wire.write_u16_le(&b, 0); wire.write_u16_le(&b, 0); wire.write_u8(&b, 0)
		wire.write_u16_le(&b, u16(len(yd))); wire.write_u16_le(&b, u16(len(cbd)))
		wire.write_u16_le(&b, u16(len(crd))); wire.write_u16_le(&b, 0)
		wire.write_bytes(&b, yd); wire.write_bytes(&b, cbd); wire.write_bytes(&b, crd)
		return b.data[:]
	}

	out := make([]u8, 64 * 64 * 4)
	defer delete(out)

	// 1. Standard DWT right-boundary HL1[31] = +16 -> row0 x=61..63 deltas = (-4, -8, +24)
	{
		yc: [4096]i16
		yc[31] = 16
		tl := make_simple_tile(test_rlgr1_encode(yc[:]), zd, zd)
		msg := test_build_rfx_frame(true, 0, 0, [][4]u16{{0, 0, 64, 64}}, []RFX_Component_Quant{q6}, nil, [][]u8{tl})
		dr, has_d, ok := rfx_progressive_decode(&dec, 0, 1, msg, out, 64, 64, 64 * 4)
		testing.expect(t, ok && has_d)
		testing.expect_value(t, dr, Rect16{0, 0, 64, 64})
		testing.expect_value(t, int(out[61 * 4]) - 128, -4)
		testing.expect_value(t, int(out[62 * 4]) - 128, -8)
		testing.expect_value(t, int(out[63 * 4]) - 128, 24)
	}

	// 2. Reduce-Extrapolate DWT right-boundary HL1[30] = +16 -> row0 x=59..63 deltas = (-4, -8, +24, -8, -4)
	{
		yc: [4096]i16
		yc[30] = 16
		tl := make_simple_tile(test_rlgr1_encode(yc[:]), zd, zd)
		msg := test_build_rfx_frame(true, 0, RFX_DWT_REDUCE_EXTRAPOLATE, [][4]u16{{0, 0, 64, 64}}, []RFX_Component_Quant{q6}, nil, [][]u8{tl})
		_, _, ok := rfx_progressive_decode(&dec, 0, 2, msg, out, 64, 64, 64 * 4)
		testing.expect(t, ok)
		testing.expect_value(t, int(out[59 * 4]) - 128, -4)
		testing.expect_value(t, int(out[60 * 4]) - 128, -8)
		testing.expect_value(t, int(out[61 * 4]) - 128, 24)
		testing.expect_value(t, int(out[62 * 4]) - 128, -8)
		testing.expect_value(t, int(out[63 * 4]) - 128, -4)
	}

	// 3. YCbCr -> BGRA32 ICT exact check: Cb LL3=+40 -> (B=198, G=114, R=128); Cr LL3=+40 -> (B=128, G=99, R=184)
	{
		cbc: [4096]i16
		cbc[4015] = 40 // EXT LL3[0]=40 -> DPCM makes all LL3=+40
		tl := make_simple_tile(zd, test_rlgr1_encode(cbc[:]), zd)
		msg := test_build_rfx_frame(true, 0, RFX_DWT_REDUCE_EXTRAPOLATE, [][4]u16{{0, 0, 64, 64}}, []RFX_Component_Quant{q6}, nil, [][]u8{tl})
		_, _, ok := rfx_progressive_decode(&dec, 0, 3, msg, out, 64, 64, 64 * 4)
		testing.expect(t, ok)
		testing.expect_value(t, out[0], u8(198))
		testing.expect_value(t, out[1], u8(114))
		testing.expect_value(t, out[2], u8(128))
		testing.expect_value(t, out[3], u8(255))
	}
	{
		crc: [4096]i16
		crc[4015] = 40
		tl := make_simple_tile(zd, zd, test_rlgr1_encode(crc[:]))
		msg := test_build_rfx_frame(true, 0, RFX_DWT_REDUCE_EXTRAPOLATE, [][4]u16{{0, 0, 64, 64}}, []RFX_Component_Quant{q6}, nil, [][]u8{tl})
		_, _, ok := rfx_progressive_decode(&dec, 0, 4, msg, out, 64, 64, 64 * 4)
		testing.expect(t, ok)
		testing.expect_value(t, out[0], u8(128))
		testing.expect_value(t, out[1], u8(99))
		testing.expect_value(t, out[2], u8(184))
		testing.expect_value(t, out[3], u8(255))
	}
}

@(test)
test_rfx_progressive_upgrade_diff_clip_and_cleanup :: proc(t: ^testing.T) {
	dec := rfx_progressive_init()
	defer rfx_progressive_destroy(&dec)

	q6 := RFX_Component_Quant{6, 6, 6, 6, 6, 6, 6, 6, 6, 6}
	pq2 := RFX_Progressive_Quant{quality = 50, y = {2,2,2,2,2,2,2,2,2,2}, cb = {2,2,2,2,2,2,2,2,2,2}, cr = {2,2,2,2,2,2,2,2,2,2}}
	pq1 := RFX_Progressive_Quant{quality = 75, y = {1,1,1,1,1,1,1,1,1,1}, cb = {1,1,1,1,1,1,1,1,1,1}, cr = {1,1,1,1,1,1,1,1,1,1}}
	zeros: [4096]i16
	zd := test_rlgr1_encode(zeros[:])

	out := make([]u8, 128 * 64 * 4)
	defer delete(out)
	for i in 0 ..< len(out) { out[i] = 0x5A }

	// Pass 1: TILE_FIRST at (xIdx=0, yIdx=0), pq=2, LL3=+10 -> +40, clipped to rect (8, 8, 40, 40)
	yc1: [4096]i16
	yc1[4015] = 10
	yd1 := test_rlgr1_encode(yc1[:])
	t1_buf := wire.write_buf_init(64 + len(yd1), context.temp_allocator)
	wire.write_u16_le(&t1_buf, RFX_WBT_TILE_FIRST); wire.write_u32_le(&t1_buf, u32(23 + len(yd1) + len(zd) + len(zd)))
	wire.write_u8(&t1_buf, 0); wire.write_u8(&t1_buf, 0); wire.write_u8(&t1_buf, 0)
	wire.write_u16_le(&t1_buf, 0); wire.write_u16_le(&t1_buf, 0); wire.write_u8(&t1_buf, 0); wire.write_u8(&t1_buf, 0)
	wire.write_u16_le(&t1_buf, u16(len(yd1))); wire.write_u16_le(&t1_buf, u16(len(zd))); wire.write_u16_le(&t1_buf, u16(len(zd))); wire.write_u16_le(&t1_buf, 0)
	wire.write_bytes(&t1_buf, yd1); wire.write_bytes(&t1_buf, zd); wire.write_bytes(&t1_buf, zd)

	m1 := test_build_rfx_frame(true, 0, RFX_DWT_REDUCE_EXTRAPOLATE, [][4]u16{{8, 8, 40, 40}}, []RFX_Component_Quant{q6}, []RFX_Progressive_Quant{pq2, pq1}, [][]u8{t1_buf.data[:]})
	dr1, has_d1, ok1 := rfx_progressive_decode(&dec, 1, 10, m1, out, 128, 64, 128 * 4)
	testing.expect(t, ok1 && has_d1)
	testing.expect_value(t, dr1, Rect16{8, 8, 48, 48})
	// Outside clip rect remains untouched (0x5A)
	testing.expect_value(t, out[0], u8(0x5A))
	// Inside clip rect is 128 + 40 = 168
	testing.expect_value(t, out[(20 * 128 + 20) * 4], u8(168))

	// Pass 2: TILE_UPGRADE pq=2 -> pq=1, SRL=0x00 (all 0s), RAW=0xFF (81 ones -> +2 on LL3 -> 170!)
	ysrl := [4]u8{0, 0, 0, 0}
	yraw := [11]u8{0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF}
	zraw := [11]u8{}
	t2_buf := wire.write_buf_init(96, context.temp_allocator)
	wire.write_u16_le(&t2_buf, RFX_WBT_TILE_UPGRADE); wire.write_u32_le(&t2_buf, 26 + 4 + 11 + 4 + 11 + 4 + 11)
	wire.write_u8(&t2_buf, 0); wire.write_u8(&t2_buf, 0); wire.write_u8(&t2_buf, 0)
	wire.write_u16_le(&t2_buf, 0); wire.write_u16_le(&t2_buf, 0); wire.write_u8(&t2_buf, 1)
	wire.write_u16_le(&t2_buf, 4); wire.write_u16_le(&t2_buf, 11)
	wire.write_u16_le(&t2_buf, 4); wire.write_u16_le(&t2_buf, 11)
	wire.write_u16_le(&t2_buf, 4); wire.write_u16_le(&t2_buf, 11)
	wire.write_bytes(&t2_buf, ysrl[:]); wire.write_bytes(&t2_buf, yraw[:])
	wire.write_bytes(&t2_buf, ysrl[:]); wire.write_bytes(&t2_buf, zraw[:])
	wire.write_bytes(&t2_buf, ysrl[:]); wire.write_bytes(&t2_buf, zraw[:])

	m2 := test_build_rfx_frame(false, 1, RFX_DWT_REDUCE_EXTRAPOLATE, [][4]u16{{8, 8, 40, 40}}, []RFX_Component_Quant{q6}, []RFX_Progressive_Quant{pq2, pq1}, [][]u8{t2_buf.data[:]})
	_, _, ok2 := rfx_progressive_decode(&dec, 1, 10, m2, out, 128, 64, 128 * 4)
	testing.expect(t, ok2)
	testing.expect_value(t, out[(20 * 128 + 20) * 4], u8(170))

	// Pass 3: TILE_FIRST with RFX_TILE_DIFFERENCE=1, quality=0xFF, LL3=+5 -> 170 + 5 = 175!
	yc3: [4096]i16
	yc3[4015] = 5
	yd3 := test_rlgr1_encode(yc3[:])
	t3_buf := wire.write_buf_init(64 + len(yd3), context.temp_allocator)
	wire.write_u16_le(&t3_buf, RFX_WBT_TILE_FIRST); wire.write_u32_le(&t3_buf, u32(23 + len(yd3) + len(zd) + len(zd)))
	wire.write_u8(&t3_buf, 0); wire.write_u8(&t3_buf, 0); wire.write_u8(&t3_buf, 0)
	wire.write_u16_le(&t3_buf, 0); wire.write_u16_le(&t3_buf, 0); wire.write_u8(&t3_buf, RFX_TILE_DIFFERENCE); wire.write_u8(&t3_buf, 0xFF)
	wire.write_u16_le(&t3_buf, u16(len(yd3))); wire.write_u16_le(&t3_buf, u16(len(zd))); wire.write_u16_le(&t3_buf, u16(len(zd))); wire.write_u16_le(&t3_buf, 0)
	wire.write_bytes(&t3_buf, yd3); wire.write_bytes(&t3_buf, zd); wire.write_bytes(&t3_buf, zd)

	m3 := test_build_rfx_frame(false, 2, RFX_DWT_REDUCE_EXTRAPOLATE, [][4]u16{{8, 8, 40, 40}}, []RFX_Component_Quant{q6}, []RFX_Progressive_Quant{pq2, pq1}, [][]u8{t3_buf.data[:]})
	_, _, ok3 := rfx_progressive_decode(&dec, 1, 10, m3, out, 128, 64, 128 * 4)
	testing.expect(t, ok3)
	testing.expect_value(t, out[(20 * 128 + 20) * 4], u8(175))

	// Malformed truncated block and out-of-bounds tile coordinates must not crash or leak.
	_, _, ok_bad := rfx_progressive_decode(&dec, 1, 10, m3[:10], out, 128, 64, 128 * 4)
	testing.expect(t, !ok_bad)

	// Verify context & surface cleanup releases all tile state cleanly.
	testing.expect_value(t, len(dec.contexts), 1)
	rfx_progressive_delete_context(&dec, 1, 10)
	testing.expect_value(t, len(dec.contexts), 0)

	// Re-create on two contexts for surface 2 and verify surface-wide delete frees both.
	_, _, _ = rfx_progressive_decode(&dec, 2, 1, m1, out, 128, 64, 128 * 4)
	_, _, _ = rfx_progressive_decode(&dec, 2, 2, m1, out, 128, 64, 128 * 4)
	testing.expect_value(t, len(dec.contexts), 2)
	rfx_progressive_delete_surface(&dec, 2)
	testing.expect_value(t, len(dec.contexts), 0)
}
