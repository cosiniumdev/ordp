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
