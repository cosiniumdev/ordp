package display

import "core:c"
import "core:fmt"
import "core:math"
import "core:slice"
import sdl "vendor:sdl3"

// Semi-transparent HiDPI Diagnostics / Telemetry HUD rendered on top of the active RDP viewport.
// Non-interactive (all mouse/keyboard input passes straight through to the remote session).

DIAG_HUD_W :: 344
DIAG_HUD_H :: 236
DIAG_HUD_MARGIN :: 12

Diag_Snapshot :: struct {
	host_port:     string,
	tls_info:      string,
	renderer_name: string,
	rdp_res:       string,
	win_res:       string,
	gfx_codec:     string,
	decoder_name:  string,
	decoder_is_hw: bool,
	perf_line:     string,
	frames_total:  u32,
	audio_state:   string,
	audio_on:      bool,
	clipboard_on:  bool,
	hidpi_on:      bool,
	disp_ready:    bool,
	grab_on:       bool,
	fullscreen_on: bool,
}

// Compute a fast 64-bit FNV-1a fingerprint of all visible fields in Diag_Snapshot
// so idle ticks can skip HUD re-rasterization and full-window Metal presents when unchanged.
diag_snapshot_hash :: proc(snap: ^Diag_Snapshot) -> u64 {
	if snap == nil {
		return 0
	}
	FNV_OFFSET :: u64(14695981039346656037)
	FNV_PRIME  :: u64(1099511628211)
	h := FNV_OFFSET
	mix_bytes :: #force_inline proc(h: ^u64, data: []u8) {
		for b in data {
			h^ = (h^ ~ u64(b)) * FNV_PRIME
		}
		h^ = (h^ ~ 0xFF) * FNV_PRIME
	}
	mix_str :: #force_inline proc(h: ^u64, s: string) {
		mix_bytes(h, transmute([]u8)s)
	}
	mix_str(&h, snap.host_port)
	mix_str(&h, snap.tls_info)
	mix_str(&h, snap.renderer_name)
	mix_str(&h, snap.rdp_res)
	mix_str(&h, snap.win_res)
	mix_str(&h, snap.gfx_codec)
	mix_str(&h, snap.decoder_name)
	mix_str(&h, snap.perf_line)
	mix_str(&h, snap.audio_state)
	flags := u64(snap.frames_total) |
		(u64(1 if snap.decoder_is_hw else 0) << 32) |
		(u64(1 if snap.audio_on else 0) << 33) |
		(u64(1 if snap.clipboard_on else 0) << 34) |
		(u64(1 if snap.hidpi_on else 0) << 35) |
		(u64(1 if snap.disp_ready else 0) << 36) |
		(u64(1 if snap.grab_on else 0) << 37) |
		(u64(1 if snap.fullscreen_on else 0) << 38)
	h = (h ~ flags) * FNV_PRIME
	return h
}

@(private)
canvas_clear_rgba :: proc(cv: ^Canvas, r, g, b, a: u8) {
	when ODIN_ENDIAN == .Little {
		n := len(cv.pixels) / 4
		if n > 0 {
			word := u32(b) | (u32(g) << 8) | (u32(r) << 16) | (u32(a) << 24)
			dst := slice.from_ptr(cast(^u32)raw_data(cv.pixels), n)
			slice.fill(dst, word)
		}
	} else {
		for i := 0; i < len(cv.pixels); i += 4 {
			cv.pixels[i + 0] = b
			cv.pixels[i + 1] = g
			cv.pixels[i + 2] = r
			cv.pixels[i + 3] = a
		}
	}
}

@(private)
window_host_update_diag_hud :: proc(w: ^Window_Host, snap: ^Diag_Snapshot, ui_scale: f32) {
	if w == nil || w.renderer == nil || snap == nil {
		return
	}
	s := clamp(ui_scale, 1.0, 4.0)
	px_w := max(int(math.round(f32(DIAG_HUD_W) * s)), 1)
	px_h := max(int(math.round(f32(DIAG_HUD_H) * s)), 1)

	if w.diag_tex == nil || w.diag_tex_w != px_w || w.diag_tex_h != px_h {
		if w.diag_tex != nil {
			sdl.DestroyTexture(w.diag_tex)
		}
		if w.diag_pix != nil {
			delete(w.diag_pix, w.allocator)
		}
		w.diag_tex = sdl.CreateTexture(w.renderer, .ARGB8888, .STREAMING, c.int(px_w), c.int(px_h))
		if w.diag_tex != nil {
			_ = sdl.SetTextureScaleMode(w.diag_tex, .NEAREST)
			_ = sdl.SetTextureBlendMode(w.diag_tex, sdl.BLENDMODE_BLEND)
		}
		w.diag_pix = make([]u8, px_w * px_h * 4, w.allocator)
		w.diag_tex_w = px_w
		w.diag_tex_h = px_h
		w.diag_dirty = true
	}

	if !w.diag_dirty || w.diag_tex == nil {
		return
	}
	w.diag_dirty = false

	cv := Canvas{pixels = w.diag_pix, w = px_w, h = px_h, scale = s}
	// Translucent charcoal backdrop + header bar + thin 1px light border around all sides
	canvas_clear_rgba(&cv, 16, 18, 24, 226)
	canvas_fill_rect(&cv, 0, 0, DIAG_HUD_W, 27, 26, 30, 42)
	// Crisp 1-physical-pixel light border
	br, bg, bb, ba: u8 = 172, 182, 202, 220
	for px in 0 ..< px_w {
		top_i := px * 4
		cv.pixels[top_i + 0], cv.pixels[top_i + 1], cv.pixels[top_i + 2], cv.pixels[top_i + 3] = bb, bg, br, ba
		bot_i := ((px_h - 1) * px_w + px) * 4
		cv.pixels[bot_i + 0], cv.pixels[bot_i + 1], cv.pixels[bot_i + 2], cv.pixels[bot_i + 3] = bb, bg, br, ba
	}
	for py in 0 ..< px_h {
		left_i := (py * px_w) * 4
		cv.pixels[left_i + 0], cv.pixels[left_i + 1], cv.pixels[left_i + 2], cv.pixels[left_i + 3] = bb, bg, br, ba
		right_i := (py * px_w + px_w - 1) * 4
		cv.pixels[right_i + 0], cv.pixels[right_i + 1], cv.pixels[right_i + 2], cv.pixels[right_i + 3] = bb, bg, br, ba
	}

	if w.font != nil {
		when ODIN_OS == .Darwin {
			shortcut_lbl :: "Ctrl+Option+I"
		} else {
			shortcut_lbl :: "Ctrl+Alt+I"
		}
		sc_w := measure_text_px(w.font, 11, shortcut_lbl)
		sc_x := DIAG_HUD_W - sc_w - 10
		_ = draw_text_aa(&cv, w.font, 10, 7, 13, "Diagnostics & Telemetry", 240, 244, 252, sc_x - 8)
		_ = draw_text_aa(&cv, w.font, sc_x, 8, 11, shortcut_lbl, 136, 146, 168, DIAG_HUD_W - 6)

		draw_row :: proc(cv: ^Canvas, font: ^Dialog_Font, y: int, label, val: string, vr, vg, vb: u8) {
			_ = draw_text_aa(cv, font, 10, y, 12, label, 144, 154, 174, 92)
			_ = draw_text_aa(cv, font, 94, y, 12, val, vr, vg, vb, DIAG_HUD_W - 10)
		}

		y := 34
		step :: 20

		draw_row(&cv, w.font, y, "Session:", snap.host_port, 232, 236, 244)
		y += step

		draw_row(&cv, w.font, y, "Security:", snap.tls_info, 134, 218, 162)
		y += step

		draw_row(&cv, w.font, y, "Desktop:", snap.rdp_res, 148, 212, 255)
		y += step

		draw_row(&cv, w.font, y, "Window:", snap.win_res, 212, 218, 232)
		y += step

		draw_row(&cv, w.font, y, "Renderer:", snap.renderer_name, 212, 218, 232)
		y += step

		draw_row(&cv, w.font, y, "Graphics:", snap.gfx_codec, 232, 236, 244)
		y += step

		if snap.decoder_is_hw {
			draw_row(&cv, w.font, y, "H.264 Accel:", snap.decoder_name, 102, 224, 144)
		} else {
			draw_row(&cv, w.font, y, "H.264 Accel:", snap.decoder_name, 242, 192, 92)
		}
		y += step

		draw_row(&cv, w.font, y, "Throughput:", snap.perf_line, 236, 240, 248)
		y += step

		// Compact feature status strip at bottom
		canvas_fill_rect(&cv, 10, y + 2, DIAG_HUD_W - 20, 1, 48, 54, 70)
		y += 8

		clip_txt := "Clip:ON" if snap.clipboard_on else "Clip:OFF"
		cr: u8 = 102 if snap.clipboard_on else 240
		cg: u8 = 224 if snap.clipboard_on else 120
		cb: u8 = 144 if snap.clipboard_on else 120
		_ = draw_text_aa(&cv, w.font, 10, y, 12, clip_txt, cr, cg, cb, 86)

		ar: u8 = 102 if snap.audio_on else 156
		ag: u8 = 224 if snap.audio_on else 164
		ab: u8 = 144 if snap.audio_on else 180
		_ = draw_text_aa(&cv, w.font, 88, y, 12, snap.audio_state, ar, ag, ab, 198)

		hidpi_txt := "HiDPI:ON" if snap.hidpi_on else "HiDPI:OFF"
		hr: u8 = 102 if snap.hidpi_on else 156
		hg: u8 = 224 if snap.hidpi_on else 164
		hb: u8 = 144 if snap.hidpi_on else 180
		_ = draw_text_aa(&cv, w.font, 202, y, 12, hidpi_txt, hr, hg, hb, 276)

		grab_txt := "Grab:ON" if snap.grab_on else "Grab:OFF"
		gr: u8 = 148 if snap.grab_on else 156
		gg: u8 = 212 if snap.grab_on else 164
		gb: u8 = 255 if snap.grab_on else 180
		_ = draw_text_aa(&cv, w.font, 278, y, 12, grab_txt, gr, gg, gb, DIAG_HUD_W - 8)

		y += 18
		disp_txt := "DynResize:READY" if snap.disp_ready else "DynResize:N/A"
		dr: u8 = 102 if snap.disp_ready else 156
		dg: u8 = 224 if snap.disp_ready else 164
		db: u8 = 144 if snap.disp_ready else 180
		_ = draw_text_aa(&cv, w.font, 10, y, 11, disp_txt, dr, dg, db, 140)

		frames_txt := fmt.tprintf("Frames: %d", snap.frames_total)
		_ = draw_text_aa(&cv, w.font, 150, y, 11, frames_txt, 168, 176, 194, DIAG_HUD_W - 8)
	}

	upload_streaming_rgba(w.diag_tex, w.diag_pix, px_w, px_h)
}
