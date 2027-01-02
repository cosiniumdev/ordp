package display

import "core:testing"

@(test)
test_dialog_font_mmap_and_glyph_cache :: proc(t: ^testing.T) {
	f := dialog_font_load()
	defer dialog_font_destroy(&f)
	if !f.has_ttf {
		return
	}
	when ODIN_OS != .Windows {
		testing.expect(t, f.ttf_mmap)
	}
	w1 := measure_text_px(&f, 12, "Diagnostics 0.0 fps")
	testing.expect(t, w1 > 0)
	testing.expect(t, len(f.glyph_cache) > 0)
	w2 := measure_text_px(&f, 12, "Diagnostics 0.0 fps")
	testing.expect_value(t, w1, w2)
}

@(test)
test_diag_snapshot_hash_stability :: proc(t: ^testing.T) {
	a := Diag_Snapshot {
		host_port     = "m4s:3389",
		tls_info      = "TLSv1.3",
		renderer_name = "metal",
		rdp_res       = "3840x2160 @ 200%",
		win_res       = "1695x958",
		gfx_codec     = "EGFX AVC420 (NV12)",
		decoder_name  = "Apple VideoToolbox (HW)",
		decoder_is_hw = true,
		perf_line     = "0.0 fps | 0.0 KB/s | 0.1 ms",
		frames_total  = 42,
		audio_state   = "Audio:DVC",
		audio_on      = true,
		clipboard_on  = true,
		hidpi_on      = true,
	}
	b := a
	testing.expect_value(t, diag_snapshot_hash(&a), diag_snapshot_hash(&b))
	b.frames_total = 43
	testing.expect(t, diag_snapshot_hash(&a) != diag_snapshot_hash(&b))
}
