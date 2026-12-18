package display

import "core:c"
import "core:math"
import sdl "vendor:sdl3"
import stbi "vendor:stb/image"

// Embedded 256x256 RGBA PNG app icon (compiled directly into the ordp binary).
@(private, rodata)
APP_ICON_PNG := #load("../../assets/ordp_icon.png")

@(private)
g_app_icon_loaded: bool = false
@(private)
g_app_icon_rgba: [^]u8 = nil
@(private)
g_app_icon_w: int = 0
@(private)
g_app_icon_h: int = 0
@(private)
g_dock_icon_set: bool = false

@(private)
app_icon_ensure_loaded :: proc() -> bool {
	if g_app_icon_loaded {
		return g_app_icon_rgba != nil && g_app_icon_w > 0 && g_app_icon_h > 0
	}
	g_app_icon_loaded = true
	w, h, channels: c.int
	px := stbi.load_from_memory(raw_data(APP_ICON_PNG), c.int(len(APP_ICON_PNG)), &w, &h, &channels, 4)
	if px != nil && w > 0 && h > 0 {
		g_app_icon_rgba = px
		g_app_icon_w = int(w)
		g_app_icon_h = int(h)
		return true
	}
	return false
}

// Apply the embedded ordp icon to an SDL3 window (and macOS Dock / Cmd+Tab on Darwin).
app_icon_apply_to_window :: proc(win: ^sdl.Window) {
	if !g_dock_icon_set {
		g_dock_icon_set = true
		app_icon_set_dock(APP_ICON_PNG)
	}
	if win == nil || !app_icon_ensure_loaded() {
		return
	}
	surf := sdl.CreateSurfaceFrom(
		c.int(g_app_icon_w),
		c.int(g_app_icon_h),
		.RGBA32,
		rawptr(g_app_icon_rgba),
		c.int(g_app_icon_w * 4),
	)
	if surf == nil {
		return
	}
	defer sdl.DestroySurface(surf)
	_ = sdl.SetWindowIcon(win, surf)
}

// Area-averaged (box-filtered) alpha-blended draw of the embedded app icon onto a HiDPI software Canvas
// at logical coordinates (x, y) with logical width/height `size`.
// Integrates over the full source pixel footprint so downscaling (e.g. 256 -> 96 or 48) stays smooth without jaggies.
@(private)
canvas_draw_app_icon :: proc(cv: ^Canvas, x, y, size: int) {
	if cv == nil || size <= 0 || !app_icon_ensure_loaded() {
		return
	}
	s := canvas_scale(cv)
	dx0 := int(math.round(f32(x) * s))
	dy0 := int(math.round(f32(y) * s))
	dw := max(int(math.round(f32(size) * s)), 1)
	dh := dw

	src_w := g_app_icon_w
	src_h := g_app_icon_h
	src := g_app_icon_rgba
	scale_x := f32(src_w) / f32(dw)
	scale_y := f32(src_h) / f32(dh)

	for py in 0 ..< dh {
		ty := dy0 + py
		if ty < 0 || ty >= cv.h {
			continue
		}
		sy0 := f32(py) * scale_y
		sy1 := f32(py + 1) * scale_y
		iy0 := clamp(int(math.floor(sy0)), 0, src_h - 1)
		iy1 := clamp(int(math.ceil(sy1)) - 1, 0, src_h - 1)

		for px in 0 ..< dw {
			tx := dx0 + px
			if tx < 0 || tx >= cv.w {
				continue
			}
			sx0 := f32(px) * scale_x
			sx1 := f32(px + 1) * scale_x
			ix0 := clamp(int(math.floor(sx0)), 0, src_w - 1)
			ix1 := clamp(int(math.ceil(sx1)) - 1, 0, src_w - 1)

			sr, sg, sb, sa, area: f32
			for iy in iy0 ..= iy1 {
				wy := min(f32(iy + 1), sy1) - max(f32(iy), sy0)
				if wy <= 0 {
					continue
				}
				row_off := iy * src_w
				for ix in ix0 ..= ix1 {
					wx := min(f32(ix + 1), sx1) - max(f32(ix), sx0)
					if wx <= 0 {
						continue
					}
					wt := wx * wy
					area += wt
					idx := (row_off + ix) * 4
					pa := f32(src[idx + 3])
					if pa > 0 {
						wa := wt * pa
						sr += f32(src[idx + 0]) * wa
						sg += f32(src[idx + 1]) * wa
						sb += f32(src[idx + 2]) * wa
						sa += wa
					}
				}
			}

			if area <= 0 || sa < 1.0 {
				continue
			}
			a := sa / area
			if a < 1.0 {
				continue
			}
			inv_sa := 1.0 / sa
			canvas_blend_pixel(
				cv,
				tx,
				ty,
				u8(clamp(sr * inv_sa + 0.5, 0.0, 255.0)),
				u8(clamp(sg * inv_sa + 0.5, 0.0, 255.0)),
				u8(clamp(sb * inv_sa + 0.5, 0.0, 255.0)),
				u8(clamp(a + 0.5, 0.0, 255.0)),
			)
		}
	}
}
