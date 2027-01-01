#+build darwin
package server

import "base:intrinsics"
import "core:encoding/endian"
import "core:testing"
import objc "core:sys/darwin/ObjectiveC"
import "../egfx"

@(test)
test_macos_frameworks_linked :: proc(t: ^testing.T) {
	// Ensure ScreenCaptureKit.framework and AppKit.framework are linked and loaded
	// before runtime startup so Odin's cached @(objc_class) lookups succeed.
	testing.expect(t, SCStreamErrorDomain != nil)
	testing.expect(t, SCStreamFrameInfoStatus != nil)
	testing.expect(t, SCStreamFrameInfoDirtyRects != nil)
	testing.expect(t, NSPasteboardTypeString != nil)
	testing.expect(t, objc.objc_lookUpClass("SCShareableContent") != nil)
	testing.expect(t, objc.objc_lookUpClass("SCContentFilter") != nil)
	testing.expect(t, objc.objc_lookUpClass("SCStreamConfiguration") != nil)
	testing.expect(t, objc.objc_lookUpClass("SCStream") != nil)
	testing.expect(t, objc.objc_lookUpClass("NSPasteboard") != nil)
	testing.expect(t, objc.objc_lookUpClass("NSPasteboardItem") != nil)
	testing.expect(t, objc.objc_lookUpClass("NSMutableArray") != nil)
	testing.expect(t, objc.objc_lookUpClass("NSURL") != nil)
	testing.expect(t, objc.objc_lookUpClass("NSData") != nil)
	testing.expect(t, objc.objc_lookUpClass("NSBitmapImageRep") != nil)
}

@(test)
test_macos_choose_capture_size :: proc(t: ^testing.T) {
	// 4K Retina Mac (1920x1080 logical, 3840x2160 backing) + HiDPI client -> full 4K Retina pixels
	w, h := macos_choose_capture_size(1920, 1080, 3840, 2160, 2560, 1440, 200)
	testing.expect_value(t, w, 3840)
	testing.expect_value(t, h, 2160)

	// 4K Retina Mac + 4K client at 100% scale -> full 4K pixels
	w, h = macos_choose_capture_size(1920, 1080, 3840, 2160, 3840, 2160, 100)
	testing.expect_value(t, w, 3840)
	testing.expect_value(t, h, 2160)

	// 4K Retina Mac + 1x 1080p client -> still preserves full 4K native backing pixels (no downgrade on reconnect)
	w, h = macos_choose_capture_size(1920, 1080, 3840, 2160, 1920, 1080, 100)
	testing.expect_value(t, w, 3840)
	testing.expect_value(t, h, 2160)

	// Non-Retina 1080p Mac (1920x1080 logical & backing) -> 1920x1080
	w, h = macos_choose_capture_size(1920, 1080, 1920, 1080, 1920, 1080, 100)
	testing.expect_value(t, w, 1920)
	testing.expect_value(t, h, 1080)

	// 5K Studio Display (2560x1440 logical, 5120x2880 backing) + HiDPI -> aspect-preserving 4K cap
	w, h = macos_choose_capture_size(2560, 1440, 5120, 2880, 2560, 1440, 200)
	testing.expect_value(t, w, 3840)
	testing.expect_value(t, h, 2160)

	// 16" MacBook Pro (1728x1117 logical, 3456x2234 backing) + HiDPI -> aspect-preserving <= 4K, even
	w, h = macos_choose_capture_size(1728, 1117, 3456, 2234, 2560, 1600, 200)
	testing.expect_value(t, w, 3342)
	testing.expect_value(t, h, 2160)
	testing.expect(t, (w & 1) == 0 && (h & 1) == 0)
}

@(test)
test_videotoolbox_4k_encode_smoke :: proc(t: ^testing.T) {
	enc: H264_Encoder
	ok := h264_encoder_init(&enc, 3840, 2160, .VideoToolbox, 24, false)
	testing.expect(t, ok)
	defer h264_encoder_destroy(&enc)

	fb := make([]u8, 3840 * 2160 * 4)
	defer delete(fb)
	// Draw a sharp checkerboard stripe in top-left to ensure non-empty H.264 output
	for y in 0 ..< 64 {
		for x in 0 ..< 64 {
			off := (y * 3840 + x) * 4
			v := u8(255) if ((x / 4 + y / 4) & 1) == 0 else u8(0)
			fb[off + 0] = v
			fb[off + 1] = v
			fb[off + 2] = v
			fb[off + 3] = 255
		}
	}
	annexb := make([dynamic]u8, 0, 65536)
	defer delete(annexb)
	dirty := [?]egfx.Rect16{{left = 0, top = 0, right = 64, bottom = 64}}
	testing.expect(t, h264_encoder_encode_dirty(&enc, fb, 3840, 2160, dirty[:], &annexb))
	testing.expect(t, len(annexb) > 32)
}

@(test)
test_videotoolbox_4k_zero_copy_nv12 :: proc(t: ^testing.T) {
	enc: H264_Encoder
	ok := h264_encoder_init(&enc, 3840, 2160, .VideoToolbox, 24, false)
	testing.expect(t, ok)
	defer h264_encoder_destroy(&enc)
	// Staging pixbuf must stay lazily unallocated on the zero-copy path.
	testing.expect(t, enc.pixbuf == nil)

	pb: CVPixelBufferRef = nil
	testing.expect_value(t, CVPixelBufferCreate(nil, 3840, 2160, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange, nil, &pb), CVReturn(0))
	testing.expect(t, pb != nil)
	defer CVPixelBufferRelease(pb)

	annexb := make([dynamic]u8, 0, 65536)
	defer delete(annexb)
	testing.expect(t, h264_encoder_encode_pixel_buffer(&enc, pb, &annexb, true))
	testing.expect(t, len(annexb) > 32)
	testing.expect(t, enc.pixbuf == nil)
}

@(test)
test_macos_sleep_assertion_roundtrip :: proc(t: ^testing.T) {
	id, ok := macos_sleep_assertion_acquire()
	testing.expect(t, ok)
	testing.expect(t, id != 0)
	macos_sleep_assertion_release(id)
}

@(test)
test_macos_sc_delegate_selectors :: proc(t: ^testing.T) {
	del := make_sc_delegate()
	testing.expect(t, del != nil)
	defer intrinsics.objc_send(nil, del, "release")

	out_sel := objc.sel_registerName("stream:didOutputSampleBuffer:ofType:")
	stop_sel := objc.sel_registerName("stream:didStopWithError:")
	testing.expect(t, intrinsics.objc_send(u8, del, "respondsToSelector:", out_sel) != 0)
	testing.expect(t, intrinsics.objc_send(u8, del, "respondsToSelector:", stop_sel) != 0)
}

@(test)
test_macos_modifier_tracking :: proc(t: ^testing.T) {
	held: bit_set[Mac_Mod_Key]
	mk, ok := macos_mod_key_for_vk(0x37) // Left Command
	testing.expect(t, ok)
	held += {mk}
	testing.expect_value(t, macos_compute_mod_flags(held), kCGEventFlagMaskCommand)

	// Press Right Command as well, then release Left Command -> Command must stay held until Right is released
	rmk, rok := macos_mod_key_for_vk(0x36)
	testing.expect(t, rok)
	held += {rmk}
	held -= {mk}
	testing.expect_value(t, macos_compute_mod_flags(held), kCGEventFlagMaskCommand)

	held -= {rmk}
	testing.expect_value(t, macos_compute_mod_flags(held), CGEventFlags(0))
}

@(test)
test_macos_virtual_display_4k_hidpi :: proc(t: ^testing.T) {
	// Skip live virtual display creation if another ordpd --virtual-display or Apple Screen Sharing
	// virtual display is already active so running tests never disrupts an active session.
	existing: [16]CGDirectDisplayID
	ecnt: u32 = 0
	if CGGetOnlineDisplayList(len(existing), &existing[0], &ecnt) == 0 {
		for i in 0 ..< int(ecnt) {
			if (CGDisplayVendorNumber(existing[i]) == ORDP_VDISP_VENDOR_ID &&
			    CGDisplayModelNumber(existing[i]) == ORDP_VDISP_PRODUCT_ID) ||
			   is_apple_screenshare_display(existing[i]) {
				return
			}
		}
	}

	vd: MacOS_Virtual_Display
	ok := macos_virtual_display_create(&vd, 3840, 2160)
	testing.expect(t, ok)
	defer macos_virtual_display_destroy(&vd)

	testing.expect(t, vd.active)
	testing.expect(t, vd.display_id != 0)
	testing.expect_value(t, macos_virtual_display_active_id(), vd.display_id)
	testing.expect_value(t, vd.backing_w, 3840)
	testing.expect_value(t, vd.backing_h, 2160)
	testing.expect_value(t, vd.logical_w, 1920)
	testing.expect_value(t, vd.logical_h, 1080)

	// Verify single unified desktop: virtual display is primary at (0,0) with only 1 active display.
	active_ids: [8]CGDirectDisplayID
	active_cnt: u32 = 0
	testing.expect_value(t, CGGetActiveDisplayList(len(active_ids), &active_ids[0], &active_cnt), CGError(0))
	testing.expect_value(t, active_cnt, u32(1))
	testing.expect_value(t, CGMainDisplayID(), vd.display_id)
}

@(test)
test_macos_audio_ingest_and_pop :: proc(t: ^testing.T) {
	b: MacOS_Backend
	b.active = true
	b.audio_active = true
	testing.expect(t, macos_audio_configure(&b, 48000, 2))
	defer delete(b.audio_ring)

	// 960 frames (20ms @ 48kHz) of non-interleaved (planar) Float32 stereo (ScreenCaptureKit default).
	left: [960]f32
	right: [960]f32
	for i in 0 ..< 960 {
		left[i] = 0.5
		right[i] = -0.25
	}
	asbd := AudioStreamBasicDescription{
		mSampleRate       = 48000.0,
		mFormatFlags      = kAudioFormatFlagIsFloat | kAudioFormatFlagIsNonInterleaved,
		mChannelsPerFrame = 2,
		mBitsPerChannel   = 32,
	}
	abl := AudioBufferList_8{
		mNumberBuffers = 2,
	}
	abl.mBuffers[0] = AudioBuffer{mNumberChannels = 1, mDataByteSize = 960 * 4, mData = &left[0]}
	abl.mBuffers[1] = AudioBuffer{mNumberChannels = 1, mDataByteSize = 960 * 4, mData = &right[0]}

	ready := macos_audio_ingest_abl(&b, &asbd, &abl, 960)
	testing.expect(t, ready)

	chunk := make([dynamic]u8, 0, 4096)
	defer delete(chunk)
	testing.expect(t, macos_audio_pop_chunk(&b, &chunk))
	testing.expect_value(t, len(chunk), 3840)

	s_l, _ := endian.get_i16(chunk[0:2], .Little)
	s_r, _ := endian.get_i16(chunk[2:4], .Little)
	testing.expect(t, s_l >= 16380 && s_l <= 16385)
	testing.expect(t, s_r <= -8190 && s_r >= -8195)

	// Sustained silence (>10 chunks) should be suppressed
	zero_l: [960]f32
	zero_r: [960]f32
	abl.mBuffers[0].mData = &zero_l[0]
	abl.mBuffers[1].mData = &zero_r[0]
	suppressed := false
	for _ in 0 ..< 15 {
		_ = macos_audio_ingest_abl(&b, &asbd, &abl, 960)
		if !macos_audio_pop_chunk(&b, &chunk) {
			suppressed = true
			break
		}
	}
	testing.expect(t, suppressed)
}

@(test)
test_macos_query_main_display_geometry_valid :: proc(t: ^testing.T) {
	did, bounds, pw, ph := macos_query_main_display_geometry()
	testing.expect(t, did != 0)
	testing.expect(t, bounds.size.width >= 200 && bounds.size.height >= 200)
	testing.expect(t, pw >= 200 && ph >= 200)
}
