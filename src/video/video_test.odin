package video

import "core:testing"

@(test)
test_h264_decoder_init :: proc(t: ^testing.T) {
	dec, ok := h264_decoder_create("auto", false)
	testing.expect(t, ok)
	testing.expect(t, dec.ctx != nil)
	testing.expect(t, dec.vtable != nil)
	dec.vtable.destroy(dec.ctx)

	sw_dec, sw_ok := ffmpeg_h264_decoder_create("none", false)
	testing.expect(t, sw_ok)
	sw_dec.vtable.destroy(sw_dec.ctx)
}

@(test)
test_annexb_to_avcc_parser :: proc(t: ^testing.T) {
	// Mix 4-byte and 3-byte start codes: SPS (0x67), PPS (0x68), SEI (0x06), IDR slice (0x65), non-IDR slice (0x41).
	stream := [?]u8 {
		0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1E, // SPS (4 bytes)
		0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80,       // PPS (4 bytes)
		0x00, 0x00, 0x01, 0x06, 0x05, 0xAA,             // SEI (skipped from AVCC slices)
		0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0x00, // IDR slice (4 bytes, trailing zero trimmed)
		0x00, 0x00, 0x01, 0x41, 0x9A, 0x01,             // Non-IDR slice (3 bytes)
	}
	avcc := make([dynamic]u8, 0, 64)
	defer delete(avcc)

	pkt := parse_annexb_to_avcc(stream[:], &avcc)
	testing.expect_value(t, len(pkt.sps), 4)
	testing.expect_value(t, pkt.sps[0], u8(0x67))
	testing.expect_value(t, len(pkt.pps), 4)
	testing.expect_value(t, pkt.pps[0], u8(0x68))
	testing.expect(t, pkt.has_slices)
	testing.expect(t, pkt.is_idr)

	// AVCC should contain [0,0,0,4, 0x65,0x88,0x84,0x21] + [0,0,0,3, 0x41,0x9A,0x01] = 15 bytes.
	testing.expect_value(t, len(pkt.avcc), 15)
	testing.expect_value(t, pkt.avcc[3], u8(4))
	testing.expect_value(t, pkt.avcc[4], u8(0x65))
	testing.expect_value(t, pkt.avcc[11], u8(3))
	testing.expect_value(t, pkt.avcc[12], u8(0x41))
}
