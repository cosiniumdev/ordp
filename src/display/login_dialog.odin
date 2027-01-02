package display

import "base:runtime"
import "core:c"
import "core:fmt"
import "core:math"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import sdl "vendor:sdl3"
import stbtt "vendor:stb/truetype"
import "../config"

// Self-contained SDL3 credential & profile connection dialog (zero external runtime libraries).
// Renders anti-aliased TrueType text via Odin's built-in vendor:stb/truetype using a system
// sans-serif .ttf font (falling back to a minimal 8x8 bitmap font if none is found).

Connection_Prompt_Result :: struct {
	profile:         config.Profile, // Owned strings; caller destroys with config.profile_destroy.
	password:        []u8,           // Owned slice; caller MUST zero and delete right after Client Info PDU.
	display_density: f32,            // Backing scale of the monitor where the dialog appeared (e.g. 2.0 on Retina).
	open_in_new:     bool,           // True if user chose "New Win" to open in a separate OS window.
	accepted:        bool,
}

@(private)
SYSTEM_FONT_PATHS := [?]string {
	// macOS system sans-serif TrueType / TTC fonts
	"/System/Library/Fonts/SFNS.ttf",
	"/System/Library/Fonts/HelveticaNeue.ttc",
	"/System/Library/Fonts/Helvetica.ttc",
	"/System/Library/Fonts/Supplemental/Arial.ttf",
	"/System/Library/Fonts/Supplemental/Helvetica.ttf",
	"/Library/Fonts/Arial.ttf",
	// Linux sans-serif TrueType fonts
	"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
	"/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
	"/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
	"/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
	"/usr/share/fonts/truetype/freefont/FreeSans.ttf",
	"/usr/share/fonts/TTF/DejaVuSans.ttf",
	"/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
}

@(private)
Glyph_Cache_Key :: struct {
	ch:       rune,
	px_tenth: i32,
}

@(private)
Glyph_Cache_Entry :: struct {
	glyph_idx: c.int,
	gw:        int,
	gh:        int,
	ix0:       int,
	iy0:       int,
	adv:       f32,
	bitmap:    []u8,
}

@(private)
GLYPH_CACHE_MAX_ENTRIES :: 512

Dialog_Font :: struct {
	ttf_bytes:     []u8,
	ttf_mmap:      bool,
	info:          stbtt.fontinfo,
	has_ttf:       bool,
	has_kern:      bool,
	ascent_scale1: f32,
	glyph_cache:   map[Glyph_Cache_Key]Glyph_Cache_Entry,
	allocator:     mem.Allocator,
}

dialog_font_load :: proc(allocator := context.allocator) -> (f: Dialog_Font) {
	f.allocator = allocator
	for path in SYSTEM_FONT_PATHS {
		data, is_mmap, ok := font_file_map(path, allocator)
		if !ok || len(data) == 0 {
			continue
		}
		offset := stbtt.GetFontOffsetForIndex(raw_data(data), 0)
		info: stbtt.fontinfo
		if offset >= 0 && stbtt.InitFont(&info, raw_data(data), offset) {
			f.ttf_bytes = data
			f.ttf_mmap = is_mmap
			f.info = info
			f.has_ttf = true
			f.has_kern = info.kern != 0
			ascent, descent, line_gap: c.int
			stbtt.GetFontVMetrics(&f.info, &ascent, &descent, &line_gap)
			f.ascent_scale1 = f32(ascent) * stbtt.ScaleForPixelHeight(&f.info, 1.0)
			f.glyph_cache = make(map[Glyph_Cache_Key]Glyph_Cache_Entry, 128, allocator)
			return f
		}
		font_file_unmap(data, is_mmap, allocator)
	}
	return f
}

dialog_font_destroy :: proc(f: ^Dialog_Font, allocator := context.allocator) {
	cache_alloc := f.allocator if f.allocator.procedure != nil else allocator
	for _, entry in f.glyph_cache {
		if len(entry.bitmap) > 0 {
			delete(entry.bitmap, cache_alloc)
		}
	}
	delete(f.glyph_cache)
	f.glyph_cache = nil
	if f.ttf_bytes != nil {
		font_file_unmap(f.ttf_bytes, f.ttf_mmap, allocator)
		f.ttf_bytes = nil
		f.ttf_mmap = false
	}
	f.has_ttf = false
	f.has_kern = false
}

// ============================================================================
// Software ARGB8888 Canvas Primitives (shared with window_host.odin)
// ============================================================================

@(private)
Canvas :: struct {
	pixels: []u8, // BGRA32 (SDL_PIXELFORMAT_ARGB8888 on little-endian)
	w:      int,  // Physical pixel width
	h:      int,  // Physical pixel height
	scale:  f32,  // Backing pixel density (e.g. 2.0 on macOS Retina, 1.0 on LoDPI)
}

@(private)
canvas_scale :: #force_inline proc(cv: ^Canvas) -> f32 {
	return cv.scale if cv.scale > 0 else 1.0
}

@(private)
canvas_clear :: proc(cv: ^Canvas, r, g, b: u8) {
	when ODIN_ENDIAN == .Little {
		n := len(cv.pixels) / 4
		if n > 0 {
			word := u32(b) | (u32(g) << 8) | (u32(r) << 16) | (u32(0xFF) << 24)
			dst := slice.from_ptr(cast(^u32)raw_data(cv.pixels), n)
			slice.fill(dst, word)
		}
	} else {
		for i := 0; i < len(cv.pixels); i += 4 {
			cv.pixels[i + 0] = b
			cv.pixels[i + 1] = g
			cv.pixels[i + 2] = r
			cv.pixels[i + 3] = 0xFF
		}
	}
}

@(private)
canvas_blend_pixel :: #force_inline proc(cv: ^Canvas, x, y: int, r, g, b, a: u8) {
	if x < 0 || x >= cv.w || y < 0 || y >= cv.h || a == 0 {
		return
	}
	idx := (y * cv.w + x) * 4
	if a == 255 {
		cv.pixels[idx + 0] = b
		cv.pixels[idx + 1] = g
		cv.pixels[idx + 2] = r
		cv.pixels[idx + 3] = 0xFF
		return
	}
	ia := u32(a)
	inv := 255 - ia
	cv.pixels[idx + 0] = u8((u32(b) * ia + u32(cv.pixels[idx + 0]) * inv + 127) / 255)
	cv.pixels[idx + 1] = u8((u32(g) * ia + u32(cv.pixels[idx + 1]) * inv + 127) / 255)
	cv.pixels[idx + 2] = u8((u32(r) * ia + u32(cv.pixels[idx + 2]) * inv + 127) / 255)
	cv.pixels[idx + 3] = 0xFF
}

// Fill rectangle given in logical coordinates (automatically scaled to physical backing pixels).
@(private)
canvas_fill_rect :: proc(cv: ^Canvas, x, y, w, h: int, r, g, b: u8) {
	s := canvas_scale(cv)
	x0 := max(int(math.round(f32(x) * s)), 0)
	y0 := max(int(math.round(f32(y) * s)), 0)
	x1 := min(int(math.round(f32(x + w) * s)), cv.w)
	y1 := min(int(math.round(f32(y + h) * s)), cv.h)
	for py in y0 ..< y1 {
		off := (py * cv.w + x0) * 4
		for _ in x0 ..< x1 {
			cv.pixels[off + 0] = b
			cv.pixels[off + 1] = g
			cv.pixels[off + 2] = r
			cv.pixels[off + 3] = 0xFF
			off += 4
		}
	}
}

@(private)
canvas_stroke_rect :: proc(cv: ^Canvas, x, y, w, h: int, r, g, b: u8) {
	canvas_fill_rect(cv, x, y, w, 1, r, g, b)
	canvas_fill_rect(cv, x, y + h - 1, w, 1, r, g, b)
	canvas_fill_rect(cv, x, y, 1, h, r, g, b)
	canvas_fill_rect(cv, x + w - 1, y, 1, h, r, g, b)
}

// Fill anti-aliased rounded rectangle given in logical coordinates.
@(private)
canvas_fill_rounded_rect :: proc(cv: ^Canvas, x, y, w, h: int, radius: f32, r, g, b: u8, a: u8 = 255) {
	s := canvas_scale(cv)
	px0 := f32(x) * s
	py0 := f32(y) * s
	pw := f32(w) * s
	ph := f32(h) * s
	rad := min(radius * s, min(pw, ph) * 0.5)
	cx := px0 + pw * 0.5
	cy := py0 + ph * 0.5
	hx := pw * 0.5 - rad
	hy := ph * 0.5 - rad
	ix0 := max(int(math.floor(px0 - 1)), 0)
	iy0 := max(int(math.floor(py0 - 1)), 0)
	ix1 := min(int(math.ceil(px0 + pw + 1)), cv.w - 1)
	iy1 := min(int(math.ceil(py0 + ph + 1)), cv.h - 1)
	for py in iy0 ..= iy1 {
		for px in ix0 ..= ix1 {
			qx := math.abs(f32(px) + 0.5 - cx) - hx
			qy := math.abs(f32(py) + 0.5 - cy) - hy
			ox := max(qx, f32(0))
			oy := max(qy, f32(0))
			dist := math.sqrt(ox * ox + oy * oy) + min(max(qx, qy), f32(0)) - rad
			cov := clamp(0.5 - dist, 0.0, 1.0)
			if cov > 0 {
				canvas_blend_pixel(cv, px, py, r, g, b, u8(cov * f32(a)))
			}
		}
	}
}

// Stroke anti-aliased rounded rectangle outline given in logical coordinates.
@(private)
canvas_stroke_rounded_rect :: proc(cv: ^Canvas, x, y, w, h: int, radius, thickness: f32, r, g, b: u8) {
	s := canvas_scale(cv)
	px0 := f32(x) * s
	py0 := f32(y) * s
	pw := f32(w) * s
	ph := f32(h) * s
	rad := min(radius * s, min(pw, ph) * 0.5)
	half_t := max(thickness * s * 0.5, 0.5)
	cx := px0 + pw * 0.5
	cy := py0 + ph * 0.5
	hx := pw * 0.5 - rad
	hy := ph * 0.5 - rad
	pad := half_t + 1.5
	ix0 := max(int(math.floor(px0 - pad)), 0)
	iy0 := max(int(math.floor(py0 - pad)), 0)
	ix1 := min(int(math.ceil(px0 + pw + pad)), cv.w - 1)
	iy1 := min(int(math.ceil(py0 + ph + pad)), cv.h - 1)
	for py in iy0 ..= iy1 {
		for px in ix0 ..= ix1 {
			qx := math.abs(f32(px) + 0.5 - cx) - hx
			qy := math.abs(f32(py) + 0.5 - cy) - hy
			ox := max(qx, f32(0))
			oy := max(qy, f32(0))
			sdf := math.sqrt(ox * ox + oy * oy) + min(max(qx, qy), f32(0)) - rad
			dist := math.abs(sdf + half_t)
			cov := clamp(half_t + 0.5 - dist, 0.0, 1.0)
			if cov > 0 {
				canvas_blend_pixel(cv, px, py, r, g, b, u8(cov * 255.0))
			}
		}
	}
}

// Fill anti-aliased circle given in logical coordinates.
@(private)
canvas_fill_circle :: proc(cv: ^Canvas, cx, cy, radius: f32, r, g, b: u8) {
	s := canvas_scale(cv)
	pcx := cx * s
	pcy := cy * s
	prad := radius * s
	x0 := int(math.floor(pcx - prad - 1))
	y0 := int(math.floor(pcy - prad - 1))
	x1 := int(math.ceil(pcx + prad + 1))
	y1 := int(math.ceil(pcy + prad + 1))
	for py in y0 ..= y1 {
		for px in x0 ..= x1 {
			dx := f32(px) + 0.5 - pcx
			dy := f32(py) + 0.5 - pcy
			dist := math.sqrt(dx * dx + dy * dy)
			cov := clamp(prad + 0.5 - dist, 0.0, 1.0)
			if cov > 0 {
				canvas_blend_pixel(cv, px, py, r, g, b, u8(cov * 255.0))
			}
		}
	}
}

// Stroke anti-aliased circle outline given in logical coordinates.
@(private)
canvas_stroke_circle :: proc(cv: ^Canvas, cx, cy, radius, thickness: f32, r, g, b: u8) {
	s := canvas_scale(cv)
	pcx := cx * s
	pcy := cy * s
	prad := radius * s
	half_t := max(thickness * s * 0.5, 0.5)
	outer := prad + half_t + 1.0
	x0 := int(math.floor(pcx - outer))
	y0 := int(math.floor(pcy - outer))
	x1 := int(math.ceil(pcx + outer))
	y1 := int(math.ceil(pcy + outer))
	for py in y0 ..= y1 {
		for px in x0 ..= x1 {
			dx := f32(px) + 0.5 - pcx
			dy := f32(py) + 0.5 - pcy
			dist := math.abs(math.sqrt(dx * dx + dy * dy) - prad)
			cov := clamp(half_t + 0.5 - dist, 0.0, 1.0)
			if cov > 0 {
				canvas_blend_pixel(cv, px, py, r, g, b, u8(cov * 255.0))
			}
		}
	}
}

// Draw anti-aliased line segment with round caps given in logical coordinates.
@(private)
canvas_draw_line_aa :: proc(cv: ^Canvas, ax, ay, bx, by, thickness: f32, r, g, b: u8) {
	s := canvas_scale(cv)
	pax, pay := ax * s, ay * s
	pbx, pby := bx * s, by * s
	half_t := max(thickness * s * 0.5, 0.5)
	pad := half_t + 1.5
	x0 := int(math.floor(min(pax, pbx) - pad))
	y0 := int(math.floor(min(pay, pby) - pad))
	x1 := int(math.ceil(max(pax, pbx) + pad))
	y1 := int(math.ceil(max(pay, pby) + pad))
	vx := pbx - pax
	vy := pby - pay
	vlen2 := vx * vx + vy * vy
	for py in y0 ..= y1 {
		for px in x0 ..= x1 {
			wx := f32(px) + 0.5 - pax
			wy := f32(py) + 0.5 - pay
			t: f32 = clamp((wx * vx + wy * vy) / vlen2, 0.0, 1.0) if vlen2 > 1e-6 else 0.0
			dx := wx - vx * t
			dy := wy - vy * t
			dist := math.sqrt(dx * dx + dy * dy)
			cov := clamp(half_t + 0.5 - dist, 0.0, 1.0)
			if cov > 0 {
				canvas_blend_pixel(cv, px, py, r, g, b, u8(cov * 255.0))
			}
		}
	}
}

// ============================================================================
// TrueType Text Measurement & Rendering (with 8x8 fallback)
// ============================================================================

@(private)
font_get_glyph :: proc(
	f: ^Dialog_Font,
	ch: rune,
	px_height_phys: f32,
	scale: f32,
	need_bitmap: bool,
	glyph_scratch: ^[dynamic]u8,
) -> (entry: Glyph_Cache_Entry, is_missing_arrow: bool) {
	px_tenth := i32(math.round(px_height_phys * 10.0))
	key := Glyph_Cache_Key{ch = ch, px_tenth = px_tenth}
	if cached_entry, cached := f.glyph_cache[key]; cached {
		if !need_bitmap || cached_entry.gw <= 0 || cached_entry.gh <= 0 || len(cached_entry.bitmap) >= cached_entry.gw * cached_entry.gh {
			return cached_entry, false
		}
	}

	gidx := stbtt.FindGlyphIndex(&f.info, ch)
	if ch == '→' && gidx == 0 {
		return {}, true
	}

	adv, lsb: c.int
	stbtt.GetGlyphHMetrics(&f.info, gidx, &adv, &lsb)
	ix0, iy0, ix1, iy1: c.int
	stbtt.GetGlyphBitmapBox(&f.info, gidx, scale, scale, &ix0, &iy0, &ix1, &iy1)
	gw := int(ix1 - ix0)
	gh := int(iy1 - iy0)

	entry = Glyph_Cache_Entry {
		glyph_idx = gidx,
		gw        = gw,
		gh        = gh,
		ix0       = int(ix0),
		iy0       = int(iy0),
		adv       = f32(adv) * scale,
	}

	cache_alloc := f.allocator if f.allocator.procedure != nil else context.allocator
	if gw > 0 && gh > 0 {
		if len(f.glyph_cache) < GLYPH_CACHE_MAX_ENTRIES {
			bmp := make([]u8, gw * gh, cache_alloc)
			stbtt.MakeGlyphBitmap(&f.info, raw_data(bmp), c.int(gw), c.int(gh), c.int(gw), scale, scale, gidx)
			entry.bitmap = bmp
			f.glyph_cache[key] = entry
		} else if need_bitmap {
			if glyph_scratch^ == nil {
				glyph_scratch^ = make([dynamic]u8, 0, 4096, context.temp_allocator)
			}
			resize(glyph_scratch, gw * gh)
			stbtt.MakeGlyphBitmap(&f.info, raw_data(glyph_scratch^), c.int(gw), c.int(gh), c.int(gw), scale, scale, gidx)
			entry.bitmap = glyph_scratch[:]
		}
	} else if len(f.glyph_cache) < GLYPH_CACHE_MAX_ENTRIES {
		f.glyph_cache[key] = entry
	}
	return entry, false
}

@(private)
measure_text_px :: proc(f: ^Dialog_Font, px_height: f32, text: string) -> int {
	if !f.has_ttf {
		scale := max(int(px_height) / 8, 1)
		return len(text) * 8 * scale
	}
	scale := stbtt.ScaleForPixelHeight(&f.info, px_height)
	pen: f32 = 0
	prev_glyph: c.int = -1
	scratch: [dynamic]u8
	for r in text {
		entry, is_arrow := font_get_glyph(f, r, px_height, scale, false, &scratch)
		if is_arrow {
			pen += px_height * 0.85
			prev_glyph = -1
			continue
		}
		if f.has_kern && prev_glyph >= 0 && entry.glyph_idx > 0 {
			pen += f32(stbtt.GetGlyphKernAdvance(&f.info, prev_glyph, entry.glyph_idx)) * scale
		}
		pen += entry.adv
		prev_glyph = entry.glyph_idx
	}
	return int(math.ceil(pen))
}

// Draw anti-aliased TrueType text at logical coordinates (x, y, px_height, clip_x1),
// rasterizing directly at the Canvas's physical pixel density for razor-sharp Retina/HiDPI output.
// Returns the final pen X coordinate in logical pixels.
@(private)
draw_text_aa :: proc(
	cv: ^Canvas,
	f: ^Dialog_Font,
	x, y: int,
	px_height: f32,
	text: string,
	r, g, b: u8,
	clip_x1 := -1,
) -> int {
	dpi := canvas_scale(cv)
	if !f.has_ttf {
		logical_max := clip_x1 if clip_x1 >= 0 else int(math.round(f32(cv.w) / dpi))
		return draw_text_fallback(cv, x, y, max(int(px_height) / 8, 1), text, r, g, b, logical_max)
	}

	max_px_x := min(int(math.round(f32(clip_x1) * dpi)), cv.w) if clip_x1 >= 0 else cv.w
	px_height_phys := px_height * dpi
	scale := stbtt.ScaleForPixelHeight(&f.info, px_height_phys)
	baseline := int(math.round(f32(y) * dpi)) + int(math.round(f.ascent_scale1 * px_height_phys))

	pen := f32(x) * dpi
	prev_glyph: c.int = -1
	glyph_scratch: [dynamic]u8

	for ch in text {
		entry, is_arrow := font_get_glyph(f, ch, px_height_phys, scale, true, &glyph_scratch)
		if is_arrow {
			// Crisp vector right-arrow fallback when the system TTF lacks U+2192.
			aw := px_height * 0.85
			lx := pen / dpi
			cy := f32(y) + px_height * 0.56
			if clip_x1 < 0 || int(lx + aw) <= clip_x1 {
				canvas_draw_line_aa(cv, lx + 1.0, cy, lx + aw - 1.5, cy, 1.3, r, g, b)
				canvas_draw_line_aa(cv, lx + aw - 4.5, cy - 3.0, lx + aw - 1.5, cy, 1.3, r, g, b)
				canvas_draw_line_aa(cv, lx + aw - 4.5, cy + 3.0, lx + aw - 1.5, cy, 1.3, r, g, b)
			}
			pen += aw * dpi
			prev_glyph = -1
			continue
		}

		if f.has_kern && prev_glyph >= 0 && entry.glyph_idx > 0 {
			pen += f32(stbtt.GetGlyphKernAdvance(&f.info, prev_glyph, entry.glyph_idx)) * scale
		}

		if entry.gw > 0 && entry.gh > 0 && len(entry.bitmap) >= entry.gw * entry.gh {
			gx := int(math.round(pen)) + entry.ix0
			gy := baseline + entry.iy0
			for row in 0 ..< entry.gh {
				py := gy + row
				if py < 0 || py >= cv.h {
					continue
				}
				row_off := row * entry.gw
				for col in 0 ..< entry.gw {
					px := gx + col
					if px < 0 || px >= max_px_x {
						continue
					}
					cov := entry.bitmap[row_off + col]
					if cov != 0 {
						canvas_blend_pixel(cv, px, py, r, g, b, cov)
					}
				}
			}
		}

		pen += entry.adv
		prev_glyph = entry.glyph_idx
		if int(pen) >= max_px_x {
			break
		}
	}
	return int(math.round(pen / dpi))
}

@(private)
FALLBACK_FONT_START :: 32

@(private)
FALLBACK_FONT_8X8 := [95][8]u8 {
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // ' '
	{0x18, 0x3C, 0x3C, 0x18, 0x18, 0x00, 0x18, 0x00}, // '!'
	{0x36, 0x36, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00}, // '"'
	{0x36, 0x36, 0x7F, 0x36, 0x7F, 0x36, 0x36, 0x00}, // '#'
	{0x0C, 0x3E, 0x03, 0x1E, 0x30, 0x1F, 0x0C, 0x00}, // '$'
	{0x00, 0x63, 0x33, 0x18, 0x0C, 0x66, 0x63, 0x00}, // '%'
	{0x1C, 0x36, 0x1C, 0x6E, 0x3B, 0x33, 0x6E, 0x00}, // '&'
	{0x06, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}, // '''
	{0x18, 0x0C, 0x06, 0x06, 0x06, 0x0C, 0x18, 0x00}, // '('
	{0x06, 0x0C, 0x18, 0x18, 0x18, 0x0C, 0x06, 0x00}, // ')'
	{0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00}, // '*'
	{0x00, 0x0C, 0x0C, 0x3F, 0x0C, 0x0C, 0x00, 0x00}, // '+'
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C, 0x06}, // ','
	{0x00, 0x00, 0x00, 0x3F, 0x00, 0x00, 0x00, 0x00}, // '-'
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C, 0x00}, // '.'
	{0x60, 0x30, 0x18, 0x0C, 0x06, 0x03, 0x01, 0x00}, // '/'
	{0x3E, 0x63, 0x73, 0x7B, 0x6F, 0x67, 0x3E, 0x00}, // '0'
	{0x0C, 0x0E, 0x0C, 0x0C, 0x0C, 0x0C, 0x3F, 0x00}, // '1'
	{0x1E, 0x33, 0x30, 0x1C, 0x06, 0x33, 0x3F, 0x00}, // '2'
	{0x1E, 0x33, 0x30, 0x1C, 0x30, 0x33, 0x1E, 0x00}, // '3'
	{0x38, 0x3C, 0x36, 0x33, 0x7F, 0x30, 0x78, 0x00}, // '4'
	{0x3F, 0x03, 0x1F, 0x30, 0x30, 0x33, 0x1E, 0x00}, // '5'
	{0x1C, 0x06, 0x03, 0x1F, 0x33, 0x33, 0x1E, 0x00}, // '6'
	{0x3F, 0x33, 0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x00}, // '7'
	{0x1E, 0x33, 0x33, 0x1E, 0x33, 0x33, 0x1E, 0x00}, // '8'
	{0x1E, 0x33, 0x33, 0x3E, 0x30, 0x18, 0x0E, 0x00}, // '9'
	{0x00, 0x0C, 0x0C, 0x00, 0x00, 0x0C, 0x0C, 0x00}, // ':'
	{0x00, 0x0C, 0x0C, 0x00, 0x00, 0x0C, 0x0C, 0x06}, // ';'
	{0x18, 0x0C, 0x06, 0x03, 0x06, 0x0C, 0x18, 0x00}, // '<'
	{0x00, 0x00, 0x3F, 0x00, 0x00, 0x3F, 0x00, 0x00}, // '='
	{0x06, 0x0C, 0x18, 0x30, 0x18, 0x0C, 0x06, 0x00}, // '>'
	{0x1E, 0x33, 0x30, 0x18, 0x0C, 0x00, 0x0C, 0x00}, // '?'
	{0x3E, 0x63, 0x7B, 0x7B, 0x7B, 0x03, 0x1E, 0x00}, // '@'
	{0x0C, 0x1E, 0x33, 0x33, 0x3F, 0x33, 0x33, 0x00}, // 'A'
	{0x3F, 0x66, 0x66, 0x3E, 0x66, 0x66, 0x3F, 0x00}, // 'B'
	{0x3C, 0x66, 0x03, 0x03, 0x03, 0x66, 0x3C, 0x00}, // 'C'
	{0x1F, 0x36, 0x66, 0x66, 0x66, 0x36, 0x1F, 0x00}, // 'D'
	{0x7F, 0x46, 0x16, 0x1E, 0x16, 0x46, 0x7F, 0x00}, // 'E'
	{0x7F, 0x46, 0x16, 0x1E, 0x16, 0x06, 0x0F, 0x00}, // 'F'
	{0x3C, 0x66, 0x03, 0x03, 0x73, 0x66, 0x7C, 0x00}, // 'G'
	{0x33, 0x33, 0x33, 0x3F, 0x33, 0x33, 0x33, 0x00}, // 'H'
	{0x1E, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00}, // 'I'
	{0x78, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1E, 0x00}, // 'J'
	{0x67, 0x66, 0x36, 0x1E, 0x36, 0x66, 0x67, 0x00}, // 'K'
	{0x0F, 0x06, 0x06, 0x06, 0x46, 0x66, 0x7F, 0x00}, // 'L'
	{0x63, 0x77, 0x7F, 0x7F, 0x6B, 0x63, 0x63, 0x00}, // 'M'
	{0x63, 0x67, 0x6F, 0x7B, 0x73, 0x63, 0x63, 0x00}, // 'N'
	{0x1C, 0x36, 0x63, 0x63, 0x63, 0x36, 0x1C, 0x00}, // 'O'
	{0x3F, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x0F, 0x00}, // 'P'
	{0x1E, 0x33, 0x33, 0x33, 0x3B, 0x1E, 0x38, 0x00}, // 'Q'
	{0x3F, 0x66, 0x66, 0x3E, 0x36, 0x66, 0x67, 0x00}, // 'R'
	{0x1E, 0x33, 0x07, 0x0E, 0x38, 0x33, 0x1E, 0x00}, // 'S'
	{0x3F, 0x2D, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00}, // 'T'
	{0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x3F, 0x00}, // 'U'
	{0x33, 0x33, 0x33, 0x33, 0x33, 0x1E, 0x0C, 0x00}, // 'V'
	{0x63, 0x63, 0x63, 0x6B, 0x7F, 0x77, 0x63, 0x00}, // 'W'
	{0x63, 0x63, 0x36, 0x1C, 0x1C, 0x36, 0x63, 0x00}, // 'X'
	{0x33, 0x33, 0x33, 0x1E, 0x0C, 0x0C, 0x1E, 0x00}, // 'Y'
	{0x7F, 0x63, 0x31, 0x18, 0x4C, 0x66, 0x7F, 0x00}, // 'Z'
	{0x1E, 0x06, 0x06, 0x06, 0x06, 0x06, 0x1E, 0x00}, // '['
	{0x03, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x40, 0x00}, // '\'
	{0x1E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x1E, 0x00}, // ']'
	{0x08, 0x1C, 0x36, 0x63, 0x00, 0x00, 0x00, 0x00}, // '^'
	{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF}, // '_'
	{0x0C, 0x0C, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00}, // '`'
	{0x00, 0x00, 0x1E, 0x30, 0x3E, 0x33, 0x6E, 0x00}, // 'a'
	{0x07, 0x06, 0x06, 0x3E, 0x66, 0x66, 0x3B, 0x00}, // 'b'
	{0x00, 0x00, 0x1E, 0x33, 0x03, 0x33, 0x1E, 0x00}, // 'c'
	{0x38, 0x30, 0x30, 0x3E, 0x33, 0x33, 0x6E, 0x00}, // 'd'
	{0x00, 0x00, 0x1E, 0x33, 0x3F, 0x03, 0x1E, 0x00}, // 'e'
	{0x1C, 0x36, 0x06, 0x0F, 0x06, 0x06, 0x0F, 0x00}, // 'f'
	{0x00, 0x00, 0x6E, 0x33, 0x33, 0x3E, 0x30, 0x1F}, // 'g'
	{0x07, 0x06, 0x36, 0x6E, 0x66, 0x66, 0x67, 0x00}, // 'h'
	{0x0C, 0x00, 0x0E, 0x0C, 0x0C, 0x0C, 0x1E, 0x00}, // 'i'
	{0x30, 0x00, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1E}, // 'j'
	{0x07, 0x06, 0x66, 0x36, 0x1E, 0x36, 0x67, 0x00}, // 'k'
	{0x0E, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x1E, 0x00}, // 'l'
	{0x00, 0x00, 0x33, 0x7F, 0x7F, 0x6B, 0x63, 0x00}, // 'm'
	{0x00, 0x00, 0x1F, 0x33, 0x33, 0x33, 0x33, 0x00}, // 'n'
	{0x00, 0x00, 0x1E, 0x33, 0x33, 0x33, 0x1E, 0x00}, // 'o'
	{0x00, 0x00, 0x3B, 0x66, 0x66, 0x3E, 0x06, 0x0F}, // 'p'
	{0x00, 0x00, 0x6E, 0x33, 0x33, 0x3E, 0x30, 0x78}, // 'q'
	{0x00, 0x00, 0x3B, 0x6E, 0x66, 0x06, 0x0F, 0x00}, // 'r'
	{0x00, 0x00, 0x3E, 0x03, 0x1E, 0x30, 0x1F, 0x00}, // 's'
	{0x08, 0x0C, 0x3E, 0x0C, 0x0C, 0x2C, 0x18, 0x00}, // 't'
	{0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x6E, 0x00}, // 'u'
	{0x00, 0x00, 0x33, 0x33, 0x33, 0x1E, 0x0C, 0x00}, // 'v'
	{0x00, 0x00, 0x63, 0x6B, 0x7F, 0x7F, 0x36, 0x00}, // 'w'
	{0x00, 0x00, 0x63, 0x36, 0x1C, 0x36, 0x63, 0x00}, // 'x'
	{0x00, 0x00, 0x33, 0x33, 0x33, 0x3E, 0x30, 0x1F}, // 'y'
	{0x00, 0x00, 0x3F, 0x19, 0x0C, 0x26, 0x3F, 0x00}, // 'z'
	{0x38, 0x0C, 0x0C, 0x07, 0x0C, 0x0C, 0x38, 0x00}, // '{'
	{0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00}, // '|'
	{0x07, 0x0C, 0x0C, 0x38, 0x0C, 0x0C, 0x07, 0x00}, // '}'
	{0x6E, 0x3B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // '~'
}

@(private)
draw_text_fallback :: proc(cv: ^Canvas, x, y, scale: int, text: string, r, g, b: u8, max_x: int) -> int {
	cx := x
	for i in 0 ..< len(text) {
		if cx + 8 * scale > max_x {
			break
		}
		ch := int(text[i])
		if ch >= FALLBACK_FONT_START && ch < FALLBACK_FONT_START + len(FALLBACK_FONT_8X8) {
			glyph := FALLBACK_FONT_8X8[ch - FALLBACK_FONT_START]
			for row in 0 ..< 8 {
				bits := glyph[row]
				if bits == 0 {
					continue
				}
				for col in 0 ..< 8 {
					if ((bits >> uint(col)) & 1) != 0 {
						canvas_fill_rect(cv, cx + col * scale, y + row * scale, scale, scale, r, g, b)
					}
				}
			}
		}
		cx += 8 * scale
	}
	return cx
}

// ============================================================================
// Input Helpers & Connection/Profile Dialog
// ============================================================================

@(private)
point_in_rect :: proc(px, py: int, r: sdl.Rect) -> bool {
	return px >= int(r.x) && px < int(r.x + r.w) && py >= int(r.y) && py < int(r.y + r.h)
}

@(private)
pop_utf8_char :: proc(buf: ^[dynamic]u8) {
	if len(buf) == 0 {
		return
	}
	for len(buf) > 0 {
		b := pop(buf)
		if (b & 0xC0) != 0x80 {
			break
		}
	}
}

@(private)
append_clean_text :: proc(buf: ^[dynamic]u8, s: string, max_len: int) {
	for i in 0 ..< len(s) {
		if len(buf) >= max_len {
			break
		}
		ch := s[i]
		if ch == '\r' || ch == '\n' || ch == 0 {
			continue
		}
		append(buf, ch)
	}
}

@(private)
set_buf_text :: proc(buf: ^[dynamic]u8, s: string) {
	clear(buf)
	append_clean_text(buf, s, 256)
}

@(private)
fit_text_suffix :: proc(f: ^Dialog_Font, px_height: f32, text: string, max_width: int) -> string {
	if measure_text_px(f, px_height, text) <= max_width {
		return text
	}
	off := 0
	for off < len(text) {
		off += 1
		for off < len(text) && (text[off] & 0xC0) == 0x80 {
			off += 1
		}
		if measure_text_px(f, px_height, text[off:]) <= max_width {
			return text[off:]
		}
	}
	return ""
}

@(private)
parse_host_port :: proc(raw: string) -> (host: string, port: u16) {
	s := strings.trim_space(raw)
	host = s
	port = 3389
	// Support IPv6 bracket notation [::1]:3389 or host:port
	if strings.has_prefix(s, "[") {
		if rb := strings.index_byte(s, ']'); rb > 1 {
			host = s[1:rb]
			rest := s[rb + 1:]
			if strings.has_prefix(rest, ":") {
				if p, ok := strconv.parse_int(rest[1:]); ok && p > 0 && p <= 65535 {
					port = u16(p)
				}
			}
		}
		return host, port
	}
	if colon := strings.last_index_byte(s, ':'); colon > 0 && strings.index_byte(s, ':') == colon {
		if p, ok := strconv.parse_int(s[colon + 1:]); ok && p > 0 && p <= 65535 {
			host = s[:colon]
			port = u16(p)
		}
	}
	return host, port
}

@(private)
parse_size_str :: proc(raw: string, fallback_w, fallback_h: int) -> (w, h: int) {
	w = fallback_w
	h = fallback_h
	s := strings.trim_space(raw)
	if x_idx := strings.index_byte(s, 'x'); x_idx > 0 {
		pw, ok1 := strconv.parse_int(s[:x_idx])
		ph, ok2 := strconv.parse_int(s[x_idx + 1:])
		if ok1 && ok2 && pw >= 320 && ph >= 200 {
			return pw, ph
		}
	}
	return w, h
}

// Show the modal connection / profile dialog.
// Works both before SDL_Init (initial launch) and while existing RDP windows are open (via `on_tick`).
@(private)
Folder_Picker_State :: struct {
	mu:            sync.Mutex,
	pending_paths: [dynamic]string,
}

@(private)
folder_dialog_cb :: proc "c" (userdata: rawptr, filelist: [^]cstring, filter: c.int) {
	if userdata == nil || filelist == nil {
		return
	}
	context = runtime.default_context()
	st := cast(^Folder_Picker_State)userdata
	sync.mutex_lock(&st.mu)
	defer sync.mutex_unlock(&st.mu)
	for i := 0; filelist[i] != nil; i += 1 {
		p := string(filelist[i])
		if len(p) > 0 {
			append(&st.pending_paths, strings.clone(p))
		}
	}
}

@(private)
shorten_home_path :: proc(path, home: string, allocator := context.temp_allocator) -> string {
	if len(home) > 1 && strings.has_prefix(path, home) {
		rest := path[len(home):]
		if len(rest) == 0 {
			return "~"
		}
		if rest[0] == '/' {
			return fmt.tprintf("~%s", rest)
		}
	}
	return path
}

// Always zeroes all internal password memory before returning.
prompt_connection :: proc(
	store: ^config.Profile_Store,
	initial: config.Profile,
	show_profile_list := true,
	default_new_window := false,
	allow_new_window_btn := true,
	error_msg := "",
	shared_font: ^Dialog_Font = nil,
	on_tick: proc(userdata: rawptr) = nil,
	on_tick_data: rawptr = nil,
	on_other_event: proc(userdata: rawptr, ev: ^sdl.Event) = nil,
	verbose := false,
	allocator := context.allocator,
) -> (res: Connection_Prompt_Result) {
	was_init := sdl.WasInit({.VIDEO}) != {}
	if !was_init {
		when ODIN_OS == .Linux {
			// Use lightweight software renderer on Linux so the prompt never pulls in Mesa/LLVM.
			_ = sdl.SetHint(sdl.HINT_RENDER_DRIVER, "software")
			_ = sdl.SetHint(sdl.HINT_FRAMEBUFFER_ACCELERATION, "0")
		}
		if !sdl.Init({.VIDEO, .EVENTS}) {
			fmt.eprintf("[ordp] SDL_Init failed for connection dialog: %s\n", sdl.GetError())
			return res
		}
		ui_wake_register_event()
	}
	defer {
		if !was_init {
			ui_wake_reset_event()
			sdl.Quit()
			when ODIN_OS == .Linux {
				_ = sdl.SetHint(sdl.HINT_RENDER_DRIVER, "")
				_ = sdl.SetHint(sdl.HINT_FRAMEBUFFER_ACCELERATION, "")
			}
		}
	}

	local_font: Dialog_Font
	font := shared_font
	if font == nil {
		local_font = dialog_font_load()
		font = &local_font
	}
	defer {
		if shared_font == nil {
			dialog_font_destroy(&local_font)
		}
	}

	has_err := len(error_msg) > 0
	sidebar_w := 210 if show_profile_list else 0
	form_w :: 430
	share_panel_w :: 300
	base_win_w := sidebar_w + form_w
	share_panel_open := false
	cur_win_w := base_win_w
	win_w := base_win_w
	win_h := (422 if show_profile_list else 366) + (26 if has_err else 0)

	title_cstr: cstring = "ordp - New Connection" if show_profile_list else "ordp - Sign in"
	win_flags := sdl.WindowFlags{.HIGH_PIXEL_DENSITY}
	when ODIN_OS == .Darwin {
		win_flags += {.METAL}
	}
	win := sdl.CreateWindow(title_cstr, c.int(win_w), c.int(win_h), win_flags)
	if win == nil {
		fmt.eprintf("[ordp] SDL_CreateWindow failed for dialog: %s\n", sdl.GetError())
		return res
	}
	defer sdl.DestroyWindow(win)
	app_icon_apply_to_window(win)
	app_menu_install()
	dialog_win_id := sdl.GetWindowID(win)

	ren: ^sdl.Renderer
	when ODIN_OS == .Linux {
		ren = sdl.CreateRenderer(win, "software")
		if ren == nil {
			ren = sdl.CreateRenderer(win, nil)
		}
	} else {
		// On macOS, Metal (default renderer) provides a native 2x Retina backing buffer;
		// the software renderer falls back to a 1x LoDPI surface that blurs UI text.
		ren = sdl.CreateRenderer(win, "metal")
		if ren == nil {
			ren = sdl.CreateRenderer(win, nil)
		}
		if ren == nil {
			ren = sdl.CreateRenderer(win, "software")
		}
	}
	if ren == nil {
		fmt.eprintf("[ordp] SDL_CreateRenderer failed for dialog: %s\n", sdl.GetError())
		return res
	}
	defer sdl.DestroyRenderer(ren)

	query_dialog_pixels :: proc(win: ^sdl.Window, ren: ^sdl.Renderer, logical_w, logical_h: int) -> (int, int) {
		ow, oh: c.int
		if sdl.GetCurrentRenderOutputSize(ren, &ow, &oh) && ow > 0 && oh > 0 {
			return int(ow), int(oh)
		}
		if sdl.GetWindowSizeInPixels(win, &ow, &oh) && ow > 0 && oh > 0 {
			return int(ow), int(oh)
		}
		return logical_w, logical_h
	}

	pix_w, pix_h := query_dialog_pixels(win, ren, win_w, win_h)
	ui_scale := f32(pix_w) / f32(win_w)
	if verbose {
		rname := sdl.GetRendererName(ren)
		pw, ph: c.int
		_ = sdl.GetWindowSizeInPixels(win, &pw, &ph)
		fmt.printf("[display] dialog renderer=%s logical=%dx%d output=%dx%d win_px=%dx%d density=%.2f font_ttf=%v\n",
			rname if rname != nil else "<unknown>", win_w, win_h, pix_w, pix_h, pw, ph, sdl.GetWindowPixelDensity(win), font.has_ttf)
	}

	tex := sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
	if tex == nil {
		return res
	}
	_ = sdl.SetTextureScaleMode(tex, .NEAREST)
	defer if tex != nil { sdl.DestroyTexture(tex) }

	canvas_mem := make([]u8, pix_w * pix_h * 4)
	defer if canvas_mem != nil { delete(canvas_mem) }
	cv := Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}

	// Editable form buffers
	host_buf := make([dynamic]u8, 0, 64); defer delete(host_buf)
	user_buf := make([dynamic]u8, 0, 64); defer delete(user_buf)
	dom_buf := make([dynamic]u8, 0, 64); defer delete(dom_buf)
	size_buf := make([dynamic]u8, 0, 32); defer delete(size_buf)
	pw_buf := make([dynamic]u8, 0, 64)
	defer {
		if len(pw_buf) > 0 {
			mem.zero_slice(pw_buf[:])
		}
		delete(pw_buf)
	}

	profile_name := strings.clone(initial.name)
	defer delete(profile_name)
	hwaccel := strings.clone(initial.hwaccel if len(initial.hwaccel) > 0 else "auto")
	defer delete(hwaccel)
	sw_render := initial.sw_render
	audio_enabled := !initial.no_audio
	mic_enabled := initial.enable_mic
	clipboard_enabled := !initial.no_clipboard
	hidpi_enabled := !initial.no_hidpi
	selected_profile := -1
	drives := make([dynamic]config.Shared_Drive, 0, config.MAX_SHARED_DRIVES)
	defer {
		for d in drives {
			delete(d.name)
			delete(d.path)
		}
		delete(drives)
	}
	home_dir, _ := os.lookup_env("HOME", context.temp_allocator)
	folder_picker := Folder_Picker_State{
		pending_paths = make([dynamic]string, 0, 8),
	}
	defer {
		sync.mutex_lock(&folder_picker.mu)
		for p in folder_picker.pending_paths {
			delete(p)
		}
		delete(folder_picker.pending_paths)
		sync.mutex_unlock(&folder_picker.mu)
	}

	add_drive_path :: proc(drives: ^[dynamic]config.Shared_Drive, raw_path: string) -> bool {
		if len(drives^) >= config.MAX_SHARED_DRIVES || len(raw_path) == 0 {
			return false
		}
		clean_path := strings.trim_right(strings.trim_space(raw_path), "/")
		if len(clean_path) == 0 {
			clean_path = "/"
		}
		for existing in drives^ {
			if existing.path == clean_path {
				return false
			}
		}
		base_name := config.drive_name_from_path(clean_path, context.temp_allocator)
		final_name := base_name
		suffix := 2
		for {
			conflict := false
			for existing in drives^ {
				if strings.equal_fold(existing.name, final_name) {
					conflict = true
					break
				}
			}
			if !conflict {
				break
			}
			final_name = fmt.tprintf("%s_%d", base_name, suffix)
			suffix += 1
		}
		append(drives, config.Shared_Drive{
			name = strings.clone(final_name),
			path = strings.clone(clean_path),
		})
		return true
	}

	load_profile_into_form :: proc(
		p: config.Profile,
		host_buf, user_buf, dom_buf, size_buf: ^[dynamic]u8,
		profile_name, hwaccel: ^string,
		sw_render, audio_enabled, mic_enabled, clipboard_enabled, hidpi_enabled: ^bool,
		drives: ^[dynamic]config.Shared_Drive,
	) {
		if len(p.host) > 0 {
			if p.port != 0 && p.port != 3389 {
				set_buf_text(host_buf, fmt.tprintf("%s:%d", p.host, p.port))
			} else {
				set_buf_text(host_buf, p.host)
			}
		} else {
			clear(host_buf)
		}
		set_buf_text(user_buf, p.username)
		set_buf_text(dom_buf, p.domain)
		w := p.width if p.width >= 320 else 1280
		h := p.height if p.height >= 200 else 720
		set_buf_text(size_buf, fmt.tprintf("%dx%d", w, h))
		delete(profile_name^)
		profile_name^ = strings.clone(p.name)
		delete(hwaccel^)
		hwaccel^ = strings.clone(p.hwaccel if len(p.hwaccel) > 0 else "auto")
		sw_render^ = p.sw_render
		audio_enabled^ = !p.no_audio
		mic_enabled^ = p.enable_mic
		clipboard_enabled^ = !p.no_clipboard
		hidpi_enabled^ = !p.no_hidpi
		for d in drives^ {
			delete(d.name)
			delete(d.path)
		}
		clear(drives)
		for d in p.drives {
			if len(drives^) >= config.MAX_SHARED_DRIVES || len(d.path) == 0 {
				break
			}
			dname := strings.clone(d.name) if len(d.name) > 0 else config.drive_name_from_path(d.path)
			append(drives, config.Shared_Drive{
				name = dname,
				path = strings.clone(d.path),
			})
		}
	}

	load_profile_into_form(initial, &host_buf, &user_buf, &dom_buf, &size_buf, &profile_name, &hwaccel, &sw_render, &audio_enabled, &mic_enabled, &clipboard_enabled, &hidpi_enabled, &drives)

	Field :: enum {
		Host,
		Username,
		Password,
		Domain,
		Size,
	}

	// Determine smart initial focus
	active: Field
	if show_profile_list && len(host_buf) == 0 {
		active = .Host
	} else if len(user_buf) == 0 {
		active = .Username
	} else {
		active = .Password
	}

	active_buf :: proc(f: Field, h, u, p, d, sz: ^[dynamic]u8) -> ^[dynamic]u8 {
		switch f {
		case .Host:     return h
		case .Username: return u
		case .Password: return p
		case .Domain:   return d
		case .Size:     return sz
		}
		return u
	}

	next_field :: proc(cur: Field, reverse: bool, show_host_size: bool) -> Field {
		if show_host_size {
			order := [5]Field{.Host, .Username, .Password, .Domain, .Size}
			idx := 0
			for f, i in order {
				if f == cur {
					idx = i
					break
				}
			}
			return order[(idx + (4 if reverse else 1)) % 5]
		} else {
			order := [3]Field{.Username, .Password, .Domain}
			idx := 0
			for f, i in order {
				if f == cur {
					idx = i
					break
				}
			}
			return order[(idx + (2 if reverse else 1)) % 3]
		}
	}

	// Layout coordinates
	fx := sidebar_w + 22
	fw := form_w - 44
	box_h :: 32
	base_y := 68 + (24 if has_err else 0)

	host_rect: sdl.Rect
	user_rect: sdl.Rect
	pw_rect: sdl.Rect
	dom_rect: sdl.Rect
	size_rect: sdl.Rect
	audio_chk_rect: sdl.Rect
	mic_chk_rect: sdl.Rect
	clip_chk_rect: sdl.Rect
	hidpi_chk_rect: sdl.Rect
	render_dd_rect: sdl.Rect
	render_dd_open := false
	render_dd_hover := -1

	if show_profile_list {
		host_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 18), w = c.int(fw), h = box_h}
		user_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 78), w = c.int(fw), h = box_h}
		pw_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 138), w = c.int(fw), h = box_h}
		half_w := (fw - 12) / 2
		dom_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 198), w = c.int(half_w), h = box_h}
		size_rect = sdl.Rect{x = c.int(fx + half_w + 12), y = c.int(base_y + 198), w = c.int(fw - half_w - 12), h = box_h}
		audio_chk_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 244), w = 64, h = 24}
		mic_chk_rect = sdl.Rect{x = c.int(fx + 66), y = c.int(base_y + 244), w = 52, h = 24}
		clip_chk_rect = sdl.Rect{x = c.int(fx + 120), y = c.int(base_y + 244), w = 54, h = 24}
		hidpi_chk_rect = sdl.Rect{x = c.int(fx + 176), y = c.int(base_y + 244), w = 64, h = 24}
		render_dd_rect = sdl.Rect{x = c.int(fx + 246), y = c.int(base_y + 243), w = c.int(fw - 246), h = 26}
	} else {
		user_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 18), w = c.int(fw), h = box_h}
		pw_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 80), w = c.int(fw), h = box_h}
		dom_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 142), w = c.int(fw), h = box_h}
		audio_chk_rect = sdl.Rect{x = c.int(fx), y = c.int(base_y + 188), w = 64, h = 24}
		mic_chk_rect = sdl.Rect{x = c.int(fx + 66), y = c.int(base_y + 188), w = 52, h = 24}
		clip_chk_rect = sdl.Rect{x = c.int(fx + 120), y = c.int(base_y + 188), w = 54, h = 24}
		hidpi_chk_rect = sdl.Rect{x = c.int(fx + 176), y = c.int(base_y + 188), w = 64, h = 24}
		render_dd_rect = sdl.Rect{x = c.int(fx + 246), y = c.int(base_y + 187), w = c.int(fw - 246), h = 26}
	}
	dd_item_h :: 26
	dd_menu_rect := sdl.Rect{x = render_dd_rect.x, y = render_dd_rect.y + render_dd_rect.h + 2, w = render_dd_rect.w, h = dd_item_h * 2 + 4}

	btn_h :: 34
	btn_y := c.int(win_h - 48)
	ok_w := 90 if allow_new_window_btn else 104
	newwin_w :: 84
	cancel_w := 74 if allow_new_window_btn else 84
	cancel_rect := sdl.Rect{x = c.int(fx), y = btn_y, w = c.int(cancel_w), h = btn_h}
	newwin_rect := sdl.Rect{x = c.int(fx + cancel_w + 8), y = btn_y, w = newwin_w, h = btn_h}
	ok_x := (fx + cancel_w + 8 + newwin_w + 8) if allow_new_window_btn else (fx + cancel_w + 8)
	ok_rect := sdl.Rect{x = c.int(ok_x), y = btn_y, w = c.int(ok_w), h = btn_h}
	share_btn_w := 112 if allow_new_window_btn else 138
	share_btn_rect := sdl.Rect{x = c.int(base_win_w - 22 - share_btn_w), y = btn_y, w = c.int(share_btn_w), h = btn_h}
	add_folder_rect := sdl.Rect{x = c.int(base_win_w + share_panel_w - 14 - 64), y = 12, w = 64, h = 24}

	_ = sdl.StartTextInput(win)
	defer _ = sdl.StopTextInput(win)

	start_tick := time.tick_now()
	header_text: string
	if show_profile_list {
		header_text = strings.clone("New RDP Connection")
	} else {
		if initial.port != 0 && initial.port != 3389 {
			header_text = fmt.aprintf("Connect to %s:%d", initial.host, initial.port)
		} else {
			header_text = fmt.aprintf("Connect to %s", initial.host)
		}
	}
	defer delete(header_text)

	done := false
	accepted := false
	open_in_new := default_new_window
	dirty := true
	last_blink := true
	has_pending_ev := false
	pending_ev: sdl.Event

	can_submit :: proc(host_buf, user_buf: ^[dynamic]u8) -> bool {
		return len(strings.trim_space(string(host_buf[:]))) > 0 && len(strings.trim_space(string(user_buf[:]))) > 0
	}

	for !done {
		free_all(context.temp_allocator)
		clear_ui_wake_pending()
		if on_tick != nil {
			on_tick(on_tick_data)
		}
		for {
			menu_act, has_act := app_menu_poll_action()
			if !has_act {
				break
			}
			if menu_act == .About {
				show_about_dialog(font, on_tick, on_tick_data, on_other_event)
				dirty = true
			}
		}

		// Drain any folder paths chosen asynchronously via the native OS folder dialog.
		{
			sync.mutex_lock(&folder_picker.mu)
			if len(folder_picker.pending_paths) > 0 {
				for p in folder_picker.pending_paths {
					if add_drive_path(&drives, p) {
						dirty = true
					}
					delete(p)
				}
				clear(&folder_picker.pending_paths)
			}
			sync.mutex_unlock(&folder_picker.mu)
		}

		ev: sdl.Event
		had_other_ev := false
		for {
			if has_pending_ev {
				ev = pending_ev
				has_pending_ev = false
			} else if !sdl.PollEvent(&ev) {
				break
			}
			if is_ui_wake_event(&ev) {
				continue
			}
			ev_win := event_window_id(&ev)
			if (ev_win != 0 && ev_win != dialog_win_id) || ev.type == .CLIPBOARD_UPDATE {
				if on_other_event != nil {
					on_other_event(on_tick_data, &ev)
					had_other_ev = true
				}
				continue
			}

			#partial switch ev.type {
			case .QUIT, .WINDOW_CLOSE_REQUESTED:
				done = true

			case .WINDOW_EXPOSED, .WINDOW_RESIZED, .WINDOW_FOCUS_GAINED,
			     .WINDOW_PIXEL_SIZE_CHANGED, .WINDOW_DISPLAY_SCALE_CHANGED:
				nw_c, nh_c: c.int
				if sdl.GetCurrentRenderOutputSize(ren, &nw_c, &nh_c) && nw_c > 0 && nh_c > 0 {
					if int(nw_c) != pix_w || int(nh_c) != pix_h {
						pix_w = int(nw_c)
						pix_h = int(nh_c)
						ui_scale = f32(pix_w) / f32(cur_win_w)
						if tex != nil {
							sdl.DestroyTexture(tex)
						}
						delete(canvas_mem)
						tex = sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
						if tex != nil {
							_ = sdl.SetTextureScaleMode(tex, .NEAREST)
						}
						canvas_mem = make([]u8, pix_w * pix_h * 4)
						cv = Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}
					}
				}
				dirty = true

			case .TEXT_INPUT:
				if ev.text.text != nil {
					b := active_buf(active, &host_buf, &user_buf, &pw_buf, &dom_buf, &size_buf)
					append_clean_text(b, string(ev.text.text), 256)
					if active == .Host {
						// Clear saved profile name if user edits host manually.
						delete(profile_name)
						profile_name = ""
						selected_profile = -1
					}
					dirty = true
				}

			case .KEY_DOWN:
				mod := ev.key.mod
				ctrl := (mod & (sdl.KMOD_CTRL | sdl.KMOD_GUI)) != {}
				shift := (mod & sdl.KMOD_SHIFT) != {}
				switch ev.key.key {
				case sdl.K_ESCAPE:
					if render_dd_open {
						render_dd_open = false
						render_dd_hover = -1
						dirty = true
					} else {
						done = true
					}
				case sdl.K_TAB:
					active = next_field(active, shift, show_profile_list)
					dirty = true
				case sdl.K_DOWN:
					active = next_field(active, false, show_profile_list)
					dirty = true
				case sdl.K_UP:
					active = next_field(active, true, show_profile_list)
					dirty = true
				case sdl.K_BACKSPACE:
					b := active_buf(active, &host_buf, &user_buf, &pw_buf, &dom_buf, &size_buf)
					pop_utf8_char(b)
					if active == .Host {
						delete(profile_name)
						profile_name = ""
						selected_profile = -1
					}
					dirty = true
				case sdl.K_U:
					if ctrl {
						b := active_buf(active, &host_buf, &user_buf, &pw_buf, &dom_buf, &size_buf)
						if len(b^) > 0 {
							mem.zero_slice(b[:])
							clear(b)
						}
						dirty = true
					}
				case sdl.K_V:
					if ctrl {
						if clip, ok := display_get_clipboard_text(context.temp_allocator); ok {
							b := active_buf(active, &host_buf, &user_buf, &pw_buf, &dom_buf, &size_buf)
							append_clean_text(b, clip, 256)
							dirty = true
						}
					}
				case sdl.K_RETURN, sdl.K_KP_ENTER:
					if active == .Host && len(host_buf) > 0 && len(user_buf) == 0 {
						active = .Username
						dirty = true
					} else if active == .Host && len(host_buf) > 0 && len(pw_buf) == 0 {
						active = .Password
						dirty = true
					} else if active == .Username && len(user_buf) > 0 && len(pw_buf) == 0 {
						active = .Password
						dirty = true
					} else if can_submit(&host_buf, &user_buf) {
						accepted = true
						open_in_new = default_new_window
						done = true
					}
				}

			case .MOUSE_MOTION:
				if render_dd_open {
					mx := int(ev.motion.x)
					my := int(ev.motion.y)
					next_hover := -1
					if point_in_rect(mx, my, dd_menu_rect) {
						rel_y := my - (int(dd_menu_rect.y) + 2)
						if rel_y >= 0 && rel_y < dd_item_h {
							next_hover = 0
						} else if rel_y >= dd_item_h && rel_y < dd_item_h * 2 {
							next_hover = 1
						}
					}
					if next_hover != render_dd_hover {
						render_dd_hover = next_hover
						dirty = true
					}
				}

			case .MOUSE_BUTTON_DOWN:
				if ev.button.button == sdl.BUTTON_LEFT {
					mx := int(ev.button.x)
					my := int(ev.button.y)

					// Handle open Render Mode dropdown menu first so clicks don't fall through.
					if render_dd_open {
						if point_in_rect(mx, my, dd_menu_rect) {
							rel_y := my - (int(dd_menu_rect.y) + 2)
							if rel_y >= 0 && rel_y < dd_item_h {
								sw_render = false
								delete(hwaccel)
								hwaccel = strings.clone("auto")
							} else if rel_y >= dd_item_h && rel_y < dd_item_h * 2 {
								sw_render = true
								delete(hwaccel)
								hwaccel = strings.clone("none")
							}
						}
						render_dd_open = false
						render_dd_hover = -1
						dirty = true
						break
					}

					// Profile sidebar clicks
					if show_profile_list && store != nil && mx < sidebar_w {
						row_y := 46
						row_h :: 34
						for idx in 0 ..< len(store.profiles) {
							if row_y + row_h > win_h - 12 {
								break
							}
							if my >= row_y && my < row_y + row_h && mx >= 10 && mx < sidebar_w - 10 {
								if mx >= sidebar_w - 30 {
									// Delete saved profile
									_ = config.store_remove(store, idx)
									_ = config.store_save(store)
									if selected_profile == idx {
										selected_profile = -1
									}
									dirty = true
								} else {
									// Select profile and jump straight to password
									selected_profile = idx
									load_profile_into_form(
										store.profiles[idx],
										&host_buf, &user_buf, &dom_buf, &size_buf,
										&profile_name, &hwaccel, &sw_render, &audio_enabled, &mic_enabled, &clipboard_enabled, &hidpi_enabled,
										&drives,
									)
									if len(pw_buf) > 0 {
										mem.zero_slice(pw_buf[:])
										clear(&pw_buf)
									}
									active = .Password if len(user_buf) > 0 else .Username
									dirty = true
								}
								break
							}
							row_y += row_h + 4
						}
					} else if show_profile_list && point_in_rect(mx, my, host_rect) {
						active = .Host; dirty = true
					} else if point_in_rect(mx, my, user_rect) {
						active = .Username; dirty = true
					} else if point_in_rect(mx, my, pw_rect) {
						active = .Password; dirty = true
					} else if point_in_rect(mx, my, dom_rect) {
						active = .Domain; dirty = true
					} else if show_profile_list && point_in_rect(mx, my, size_rect) {
						active = .Size; dirty = true
					} else if point_in_rect(mx, my, audio_chk_rect) {
						audio_enabled = !audio_enabled; dirty = true
					} else if point_in_rect(mx, my, mic_chk_rect) {
						mic_enabled = !mic_enabled; dirty = true
					} else if point_in_rect(mx, my, clip_chk_rect) {
						clipboard_enabled = !clipboard_enabled; dirty = true
					} else if point_in_rect(mx, my, hidpi_chk_rect) {
						hidpi_enabled = !hidpi_enabled; dirty = true
					} else if point_in_rect(mx, my, render_dd_rect) {
						render_dd_open = !render_dd_open
						render_dd_hover = -1
						dirty = true
					} else if point_in_rect(mx, my, share_btn_rect) {
						share_panel_open = !share_panel_open
						cur_win_w = base_win_w + (share_panel_w if share_panel_open else 0)
						_ = sdl.SetWindowSize(win, c.int(cur_win_w), c.int(win_h))
						dirty = true
					} else if share_panel_open && mx >= base_win_w {
						if point_in_rect(mx, my, add_folder_rect) && len(drives) < config.MAX_SHARED_DRIVES {
							def_loc: cstring = strings.clone_to_cstring(home_dir, context.temp_allocator) if len(home_dir) > 0 else nil
							sdl.ShowOpenFolderDialog(folder_dialog_cb, &folder_picker, win, def_loc, true)
						} else {
							// Check remove ("x") clicks in the 8-row shared folders table
							row_y := 48
							row_h :: 38
							for di in 0 ..< len(drives) {
								if my >= row_y && my < row_y + row_h && mx >= base_win_w + share_panel_w - 36 && mx < base_win_w + share_panel_w - 10 {
									delete(drives[di].name)
									delete(drives[di].path)
									ordered_remove(&drives, di)
									dirty = true
									break
								}
								row_y += row_h + 4
							}
						}
					} else if point_in_rect(mx, my, ok_rect) && can_submit(&host_buf, &user_buf) {
						accepted = true
						open_in_new = false
						done = true
					} else if allow_new_window_btn && point_in_rect(mx, my, newwin_rect) && can_submit(&host_buf, &user_buf) {
						accepted = true
						open_in_new = true
						done = true
					} else if point_in_rect(mx, my, cancel_rect) {
						done = true
					}
				}
			}
		}

		blink_on := (int(time.duration_milliseconds(time.tick_since(start_tick))) / 520) % 2 == 0
		if blink_on != last_blink {
			last_blink = blink_on
			dirty = true
		}

		// Sync physical backing buffer size in case macOS Metal updated drawableSize lazily or window expanded.
		cur_pw, cur_ph := query_dialog_pixels(win, ren, cur_win_w, win_h)
		if cur_pw != pix_w || cur_ph != pix_h {
			pix_w = cur_pw
			pix_h = cur_ph
			ui_scale = f32(pix_w) / f32(cur_win_w)
			if tex != nil {
				sdl.DestroyTexture(tex)
			}
			delete(canvas_mem)
			tex = sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
			if tex != nil {
				_ = sdl.SetTextureScaleMode(tex, .NEAREST)
			}
			canvas_mem = make([]u8, pix_w * pix_h * 4)
			cv = Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}
			dirty = true
		}

		if dirty {
			dirty = false
			canvas_clear(&cv, 28, 29, 36)

			// Left sidebar: Saved Profiles
			if show_profile_list {
				canvas_fill_rect(&cv, 0, 0, sidebar_w, win_h, 22, 23, 29)
				canvas_fill_rect(&cv, sidebar_w - 1, 0, 1, win_h, 48, 51, 64)
				_ = draw_text_aa(&cv, font, 14, 16, 15, "Saved Profiles", 195, 202, 216, sidebar_w - 10)

				if store == nil || len(store.profiles) == 0 {
					_ = draw_text_aa(&cv, font, 14, 52, 13, "No saved profiles yet", 118, 124, 140, sidebar_w - 10)
				} else {
					row_y := 46
					row_h :: 34
					for p, idx in store.profiles {
						if row_y + row_h > win_h - 12 {
							break
						}
						is_sel := idx == selected_profile
						if is_sel {
							canvas_fill_rounded_rect(&cv, 10, row_y, sidebar_w - 20, row_h, 5.0, 34, 76, 138)
						} else {
							canvas_fill_rounded_rect(&cv, 10, row_y, sidebar_w - 20, row_h, 5.0, 31, 33, 42)
						}
						lbl := config.profile_display_label(p, context.temp_allocator)
						_ = draw_text_aa(&cv, font, 18, row_y + 4, 14, lbl, 236, 239, 246, sidebar_w - 32)
						sub := fmt.tprintf("%s@%s", p.username if len(p.username) > 0 else "?", p.host)
						_ = draw_text_aa(&cv, font, 18, row_y + 19, 11, sub, 138, 145, 162, sidebar_w - 32)
						pxcx := f32(sidebar_w - 21)
						pxcy := f32(row_y) + f32(row_h) * 0.5
						pxr: u8 = 204 if is_sel else 156
						pxg: u8 = 218 if is_sel else 164
						pxb: u8 = 240 if is_sel else 178
						canvas_draw_line_aa(&cv, pxcx - 4.0, pxcy - 4.0, pxcx + 4.0, pxcy + 4.0, 1.6, pxr, pxg, pxb)
						canvas_draw_line_aa(&cv, pxcx + 4.0, pxcy - 4.0, pxcx - 4.0, pxcy + 4.0, 1.6, pxr, pxg, pxb)
						row_y += row_h + 4
					}
				}
			}

			// Right form header with large app icon
			canvas_draw_app_icon(&cv, fx, 10, 48)
			_ = draw_text_aa(&cv, font, fx + 58, 24, 20, header_text, 238, 241, 248, win_w - 20)
			if has_err {
				_ = draw_text_aa(&cv, font, fx, 64, 13, error_msg, 245, 112, 112, win_w - 20)
			}

			draw_field :: proc(
				cv: ^Canvas,
				font: ^Dialog_Font,
				label: string,
				rect: sdl.Rect,
				text: string,
				masked: bool,
				focused: bool,
				blink: bool,
			) {
				rx, ry, rw, rh := int(rect.x), int(rect.y), int(rect.w), int(rect.h)
				_ = draw_text_aa(cv, font, rx, ry - 18, 13, label, 176, 183, 198, rx + rw)

				canvas_fill_rect(cv, rx, ry, rw, rh, 19, 20, 25)
				if focused {
					canvas_stroke_rect(cv, rx, ry, rw, rh, 74, 158, 255)
					canvas_stroke_rect(cv, rx + 1, ry + 1, rw - 2, rh - 2, 46, 102, 172)
				} else {
					canvas_stroke_rect(cv, rx, ry, rw, rh, 68, 72, 86)
				}

				inner_x := rx + 10
				inner_w := rw - 20
				caret_x := inner_x

				if masked {
					runes_cnt := 0
					for _ in text {
						runes_cnt += 1
					}
					step :: 11
					max_dots := inner_w / step
					n := min(runes_cnt, max_dots)
					cy := f32(ry) + f32(rh) * 0.5
					for i in 0 ..< n {
						canvas_fill_circle(cv, f32(inner_x + i * step + 4), cy, 3.1, 232, 236, 244)
					}
					caret_x = inner_x + n * step
				} else {
					shown := fit_text_suffix(font, 15, text, inner_w - 4)
					caret_x = draw_text_aa(cv, font, inner_x, ry + 8, 15, shown, 236, 239, 246, rx + rw - 10)
				}

				if focused && blink {
					cx := min(caret_x + 1, rx + rw - 8)
					canvas_fill_rect(cv, cx, ry + 6, 2, rh - 12, 74, 158, 255)
				}
			}

			if show_profile_list {
				draw_field(&cv, font, "Host (host[:port])", host_rect, string(host_buf[:]), false, active == .Host, blink_on)
			}
			draw_field(&cv, font, "Username", user_rect, string(user_buf[:]), false, active == .Username, blink_on)
			draw_field(&cv, font, "Password", pw_rect, string(pw_buf[:]), true, active == .Password, blink_on)
			draw_field(&cv, font, "Domain (optional)", dom_rect, string(dom_buf[:]), false, active == .Domain, blink_on)
			if show_profile_list {
				draw_field(&cv, font, "Size (WxH)", size_rect, string(size_buf[:]), false, active == .Size, blink_on)
			}

			draw_checkbox :: proc(cv: ^Canvas, font: ^Dialog_Font, rect: sdl.Rect, label: string, checked: bool) {
				rx, ry := int(rect.x), int(rect.y)
				cx := f32(rx) + 8.5
				cy := f32(ry) + 12.0
				rad :: f32(8.0)
				if checked {
					// Solid green circle with crisp white checkmark
					canvas_fill_circle(cv, cx, cy, rad, 46, 184, 92)
					canvas_draw_line_aa(cv, cx - 3.6, cy + 0.2, cx - 1.0, cy + 3.0, 2.0, 250, 252, 255)
					canvas_draw_line_aa(cv, cx - 1.0, cy + 3.0, cx + 4.0, cy - 2.6, 2.0, 250, 252, 255)
				} else {
					canvas_fill_circle(cv, cx, cy, rad - 0.5, 19, 20, 25)
					canvas_stroke_circle(cv, cx, cy, rad - 0.5, 1.3, 86, 92, 110)
				}
				_ = draw_text_aa(cv, font, rx + 22, ry + 5, 13, label, 206, 212, 224, rx + int(rect.w))
			}

			draw_checkbox(&cv, font, audio_chk_rect, "Audio", audio_enabled)
			draw_checkbox(&cv, font, mic_chk_rect, "Mic", mic_enabled)
			draw_checkbox(&cv, font, clip_chk_rect, "Clip", clipboard_enabled)
			draw_checkbox(&cv, font, hidpi_chk_rect, "HiDPI", hidpi_enabled)

			// Render / acceleration dropdown button ("HW Auto" / "SW Render")
			{
				rx, ry, rw, rh := int(render_dd_rect.x), int(render_dd_rect.y), int(render_dd_rect.w), int(render_dd_rect.h)
				canvas_fill_rounded_rect(&cv, rx, ry, rw, rh, 5.0, 19, 20, 25)
				if render_dd_open {
					canvas_stroke_rounded_rect(&cv, rx, ry, rw, rh, 5.0, 1.0, 74, 158, 255)
				} else {
					canvas_stroke_rounded_rect(&cv, rx, ry, rw, rh, 5.0, 1.0, 68, 74, 90)
				}
				mode_label := "SW Render" if sw_render else "HW Auto"
				_ = draw_text_aa(&cv, font, rx + 9, ry + 6, 13, mode_label, 224, 228, 238, rx + rw - 22)
				// Small anti-aliased chevron on the right
				ax := f32(rx + rw - 13)
				ay := f32(ry) + f32(rh) * 0.5
				if render_dd_open {
					canvas_draw_line_aa(&cv, ax - 3.5, ay + 1.5, ax, ay - 2.0, 1.5, 178, 186, 204)
					canvas_draw_line_aa(&cv, ax, ay - 2.0, ax + 3.5, ay + 1.5, 1.5, 178, 186, 204)
				} else {
					canvas_draw_line_aa(&cv, ax - 3.5, ay - 1.5, ax, ay + 2.0, 1.5, 178, 186, 204)
					canvas_draw_line_aa(&cv, ax, ay + 2.0, ax + 3.5, ay - 1.5, 1.5, 178, 186, 204)
				}
			}

			draw_button :: proc(cv: ^Canvas, font: ^Dialog_Font, rect: sdl.Rect, label: string, br, bg, bb, tr, tg, tb: u8) {
				rx, ry, rw, rh := int(rect.x), int(rect.y), int(rect.w), int(rect.h)
				canvas_fill_rounded_rect(cv, rx, ry, rw, rh, 5.0, br, bg, bb)
				tw := measure_text_px(font, 14, label)
				tx := rx + max((rw - tw) / 2, 4)
				_ = draw_text_aa(cv, font, tx, ry + 9, 14, label, tr, tg, tb, rx + rw - 4)
			}

			ready := can_submit(&host_buf, &user_buf)
			// Right-aligned Share Folders toggle button with a large anti-aliased > / < chevron icon
			{
				rx, ry, rw, rh := int(share_btn_rect.x), int(share_btn_rect.y), int(share_btn_rect.w), int(share_btn_rect.h)
				br, bg, bb, tr, tg, tb: u8
				if share_panel_open {
					br, bg, bb = 38, 72, 128
					tr, tg, tb = 244, 248, 255
				} else if len(drives) > 0 {
					br, bg, bb = 42, 68, 58
					tr, tg, tb = 224, 244, 232
				} else {
					br, bg, bb = 46, 49, 62
					tr, tg, tb = 206, 212, 226
				}
				canvas_fill_rounded_rect(&cv, rx, ry, rw, rh, 5.0, br, bg, bb)
				share_label: string
				if len(drives) > 0 {
					share_label = fmt.tprintf("Folders (%d)", len(drives))
				} else if allow_new_window_btn {
					share_label = "Folders"
				} else {
					share_label = "Share Folders"
				}
				_ = draw_text_aa(&cv, font, rx + 11, ry + 9, 14, share_label, tr, tg, tb, rx + rw - 24)
				// Large anti-aliased chevron icon on the right
				cx := f32(rx + rw - 14)
				cy := f32(ry) + f32(rh) * 0.5
				if share_panel_open {
					canvas_draw_line_aa(&cv, cx + 3.0, cy - 6.0, cx - 3.0, cy,       2.2, tr, tg, tb)
					canvas_draw_line_aa(&cv, cx - 3.0, cy,       cx + 3.0, cy + 6.0, 2.2, tr, tg, tb)
				} else {
					canvas_draw_line_aa(&cv, cx - 3.0, cy - 6.0, cx + 3.0, cy,       2.2, tr, tg, tb)
					canvas_draw_line_aa(&cv, cx + 3.0, cy,       cx - 3.0, cy + 6.0, 2.2, tr, tg, tb)
				}
			}
			draw_button(&cv, font, cancel_rect, "Cancel", 56, 59, 72, 224, 228, 238)
			if allow_new_window_btn {
				if ready {
					if default_new_window {
						draw_button(&cv, font, newwin_rect, "New Win", 45, 127, 249, 250, 252, 255)
					} else {
						draw_button(&cv, font, newwin_rect, "New Win", 52, 62, 82, 224, 230, 242)
					}
				} else {
					draw_button(&cv, font, newwin_rect, "New Win", 45, 50, 62, 135, 142, 158)
				}
			}
			ok_label := "Connect"
			if ready {
				if !default_new_window || !allow_new_window_btn {
					draw_button(&cv, font, ok_rect, ok_label, 45, 127, 249, 250, 252, 255)
				} else {
					draw_button(&cv, font, ok_rect, ok_label, 52, 62, 82, 224, 230, 242)
				}
			} else {
				draw_button(&cv, font, ok_rect, ok_label, 52, 66, 92, 160, 172, 192)
			}

			// Expandable right-hand Shared Folders panel (up to 8 folders)
			if share_panel_open {
				px0 := base_win_w
				canvas_fill_rect(&cv, px0, 0, share_panel_w, win_h, 22, 23, 29)
				canvas_fill_rect(&cv, px0, 0, 1, win_h, 48, 51, 64)
				hdr_txt := fmt.tprintf("Shared Folders (%d/%d)", len(drives), config.MAX_SHARED_DRIVES)
				_ = draw_text_aa(&cv, font, px0 + 14, 16, 14, hdr_txt, 204, 210, 224, int(add_folder_rect.x) - 8)

				// [+ Add] button
				can_add := len(drives) < config.MAX_SHARED_DRIVES
				arx, ary, arw, arh := int(add_folder_rect.x), int(add_folder_rect.y), int(add_folder_rect.w), int(add_folder_rect.h)
				if can_add {
					canvas_fill_rounded_rect(&cv, arx, ary, arw, arh, 5.0, 45, 127, 249)
					tw := measure_text_px(font, 12, "+ Add")
					_ = draw_text_aa(&cv, font, arx + max((arw - tw) / 2, 4), ary + 6, 12, "+ Add", 250, 252, 255, arx + arw - 4)
				} else {
					canvas_fill_rounded_rect(&cv, arx, ary, arw, arh, 5.0, 44, 48, 58)
					tw := measure_text_px(font, 12, "+ Add")
					_ = draw_text_aa(&cv, font, arx + max((arw - tw) / 2, 4), ary + 6, 12, "+ Add", 124, 130, 144, arx + arw - 4)
				}

				if len(drives) == 0 {
					_ = draw_text_aa(&cv, font, px0 + 16, 62, 13, "No folders shared.", 128, 134, 150, px0 + share_panel_w - 14)
					_ = draw_text_aa(&cv, font, px0 + 16, 82, 12, "Click + Add to share local folders", 104, 110, 126, px0 + share_panel_w - 14)
					_ = draw_text_aa(&cv, font, px0 + 16, 98, 12, "with Windows Explorer (max 8).", 104, 110, 126, px0 + share_panel_w - 14)
				} else {
					row_y := 48
					row_h :: 38
					for d in drives {
						rx := px0 + 12
						rw := share_panel_w - 24
						canvas_fill_rounded_rect(&cv, rx, row_y, rw, row_h, 5.0, 32, 34, 43)
						canvas_stroke_rounded_rect(&cv, rx, row_y, rw, row_h, 5.0, 1.0, 50, 54, 68)
						_ = draw_text_aa(&cv, font, rx + 10, row_y + 5, 13, d.name, 232, 236, 246, rx + rw - 28)
						short_p := shorten_home_path(d.path, home_dir, context.temp_allocator)
						_ = draw_text_aa(&cv, font, rx + 10, row_y + 21, 11, short_p, 142, 150, 168, rx + rw - 28)
						xcx := f32(rx + rw - 14)
						xcy := f32(row_y) + f32(row_h) * 0.5
						canvas_draw_line_aa(&cv, xcx - 4.8, xcy - 4.8, xcx + 4.8, xcy + 4.8, 1.8, 196, 136, 144)
						canvas_draw_line_aa(&cv, xcx + 4.8, xcy - 4.8, xcx - 4.8, xcy + 4.8, 1.8, 196, 136, 144)
						row_y += row_h + 4
					}
				}
			}

			// Floating dropdown popup menu drawn last so it overlays buttons beneath it.
			if render_dd_open {
				mx0, my0, mw, mh := int(dd_menu_rect.x), int(dd_menu_rect.y), int(dd_menu_rect.w), int(dd_menu_rect.h)
				canvas_fill_rect(&cv, mx0, my0, mw, mh, 28, 30, 38)
				canvas_stroke_rect(&cv, mx0, my0, mw, mh, 92, 100, 122)
				opts := [2]string{"HW Auto", "SW Render"}
				for opt, oi in opts {
					iy := my0 + 2 + oi * dd_item_h
					is_sel := (oi == 0 && !sw_render) || (oi == 1 && sw_render)
					if render_dd_hover == oi {
						canvas_fill_rect(&cv, mx0 + 2, iy, mw - 4, dd_item_h, 48, 56, 74)
					} else if is_sel {
						canvas_fill_rect(&cv, mx0 + 2, iy, mw - 4, dd_item_h, 36, 42, 54)
					}
					if is_sel {
						// Small green checkmark indicator
						ccx := f32(mx0 + 13)
						ccy := f32(iy) + f32(dd_item_h) * 0.5
						canvas_fill_circle(&cv, ccx, ccy, 5.5, 46, 184, 92)
						canvas_draw_line_aa(&cv, ccx - 2.4, ccy + 0.1, ccx - 0.6, ccy + 2.0, 1.5, 250, 252, 255)
						canvas_draw_line_aa(&cv, ccx - 0.6, ccy + 2.0, ccx + 2.7, ccy - 1.8, 1.5, 250, 252, 255)
					}
					tr: u8 = 244 if is_sel else 206
					tg: u8 = 246 if is_sel else 212
					tb: u8 = 252 if is_sel else 224
					_ = draw_text_aa(&cv, font, mx0 + 24, iy + 6, 13, opt, tr, tg, tb, mx0 + mw - 6)
				}
			}

			if tex != nil {
				_ = sdl.UpdateTexture(tex, nil, raw_data(cv.pixels), c.int(cv.w * 4))
				_ = sdl.RenderTexture(ren, tex, nil, nil)
				_ = sdl.RenderPresent(ren)
			}
		}

		if had_other_ev && on_tick != nil {
			on_tick(on_tick_data)
		}
		if !done && !has_pending_ev {
			wait_ev: sdl.Event
			if sdl.WaitEventTimeout(&wait_ev, 50) && !is_ui_wake_event(&wait_ev) {
				pending_ev = wait_ev
				has_pending_ev = true
			}
		}
	}

	if accepted {
		parsed_host, parsed_port := parse_host_port(string(host_buf[:]))
		pw, ph := parse_size_str(string(size_buf[:]), initial.width if initial.width >= 320 else 1280, initial.height if initial.height >= 200 else 720)
		final_name := profile_name if len(profile_name) > 0 else parsed_host
		res.profile = config.profile_clone(config.Profile {
			name      = final_name,
			host      = parsed_host,
			port      = parsed_port,
			username  = strings.trim_space(string(user_buf[:])),
			domain    = strings.trim_space(string(dom_buf[:])),
			width     = pw,
			height    = ph,
			hwaccel      = hwaccel,
			sw_render    = sw_render,
			no_audio     = !audio_enabled,
			enable_mic   = mic_enabled,
			no_clipboard = !clipboard_enabled,
			no_hidpi     = !hidpi_enabled,
			drives       = drives,
		}, allocator)
		res.password = slice.clone(pw_buf[:], allocator)
		res.display_density = ui_scale if ui_scale > 0.5 else 1.0
		res.open_in_new = open_in_new
		res.accepted = true
	}
	return res
}

// ============================================================================
// TLS Certificate Trust & Pinning Prompt (TOFU / Changed-Cert Warning)
// ============================================================================

Cert_Prompt_Info :: struct {
	host:          string,
	port:          u16,
	subject:       string,
	issuer:        string,
	verify_error:  string,
	sha256_colon:  string,
	pinned_sha256: string, // Non-empty when replacing an existing different pin!
}

@(private)
split_fingerprint_lines :: proc(fp: string) -> (line1, line2: string) {
	// 95-char "AA:BB:..." splits cleanly right after byte 16 (index 47 = ':').
	if len(fp) > 48 {
		split_at := 48
		if fp[47] == ':' {
			return fp[:47], fp[48:]
		}
		return fp[:split_at], fp[split_at:]
	}
	return fp, ""
}

// Prompt the user to accept and pin an untrusted or changed server TLS certificate.
// Returns true only if the user explicitly clicks "Trust & Pin" (or presses Enter).
prompt_certificate_trust :: proc(
	info: Cert_Prompt_Info,
	shared_font: ^Dialog_Font = nil,
	on_tick: proc(userdata: rawptr) = nil,
	on_tick_data: rawptr = nil,
	on_other_event: proc(userdata: rawptr, ev: ^sdl.Event) = nil,
	verbose := false,
) -> bool {
	was_init := sdl.WasInit({.VIDEO}) != {}
	if !was_init {
		when ODIN_OS == .Linux {
			_ = sdl.SetHint(sdl.HINT_RENDER_DRIVER, "software")
			_ = sdl.SetHint(sdl.HINT_FRAMEBUFFER_ACCELERATION, "0")
		}
		if !sdl.Init({.VIDEO, .EVENTS}) {
			fmt.eprintf("[ordp] SDL_Init failed for certificate dialog: %s\n", sdl.GetError())
			return false
		}
		ui_wake_register_event()
	}
	defer {
		if !was_init {
			ui_wake_reset_event()
			sdl.Quit()
			when ODIN_OS == .Linux {
				_ = sdl.SetHint(sdl.HINT_RENDER_DRIVER, "")
				_ = sdl.SetHint(sdl.HINT_FRAMEBUFFER_ACCELERATION, "")
			}
		}
	}

	local_font: Dialog_Font
	font := shared_font
	if font == nil {
		local_font = dialog_font_load()
		font = &local_font
	}
	defer {
		if shared_font == nil {
			dialog_font_destroy(&local_font)
		}
	}

	is_changed := len(info.pinned_sha256) > 0
	win_w :: 540
	win_h := 390 if is_changed else 326

	win_flags := sdl.WindowFlags{.HIGH_PIXEL_DENSITY}
	when ODIN_OS == .Darwin {
		win_flags += {.METAL}
	}
	title_cstr: cstring = "ordp - Certificate Changed!" if is_changed else "ordp - Verify TLS Certificate"
	win := sdl.CreateWindow(title_cstr, c.int(win_w), c.int(win_h), win_flags)
	if win == nil {
		fmt.eprintf("[ordp] SDL_CreateWindow failed for cert dialog: %s\n", sdl.GetError())
		return false
	}
	defer sdl.DestroyWindow(win)
	app_icon_apply_to_window(win)
	app_menu_install()
	dialog_win_id := sdl.GetWindowID(win)

	ren: ^sdl.Renderer
	when ODIN_OS == .Linux {
		ren = sdl.CreateRenderer(win, "software")
		if ren == nil {
			ren = sdl.CreateRenderer(win, nil)
		}
	} else {
		ren = sdl.CreateRenderer(win, "metal")
		if ren == nil {
			ren = sdl.CreateRenderer(win, nil)
		}
		if ren == nil {
			ren = sdl.CreateRenderer(win, "software")
		}
	}
	if ren == nil {
		return false
	}
	defer sdl.DestroyRenderer(ren)

	query_pix :: proc(win: ^sdl.Window, ren: ^sdl.Renderer, lw, lh: int) -> (int, int) {
		ow, oh: c.int
		if sdl.GetCurrentRenderOutputSize(ren, &ow, &oh) && ow > 0 && oh > 0 {
			return int(ow), int(oh)
		}
		if sdl.GetWindowSizeInPixels(win, &ow, &oh) && ow > 0 && oh > 0 {
			return int(ow), int(oh)
		}
		return lw, lh
	}

	pix_w, pix_h := query_pix(win, ren, win_w, win_h)
	ui_scale := f32(pix_w) / f32(win_w)
	if verbose {
		rname := sdl.GetRendererName(ren)
		fmt.printf("[display] cert-dialog renderer=%s logical=%dx%d output=%dx%d density=%.2f\n",
			rname if rname != nil else "<unknown>", win_w, win_h, pix_w, pix_h, sdl.GetWindowPixelDensity(win))
	}

	tex := sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
	if tex == nil {
		return false
	}
	_ = sdl.SetTextureScaleMode(tex, .NEAREST)
	defer if tex != nil { sdl.DestroyTexture(tex) }

	canvas_mem := make([]u8, pix_w * pix_h * 4)
	defer if canvas_mem != nil { delete(canvas_mem) }
	cv := Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}

	btn_h :: 34
	btn_y := c.int(win_h - 50)
	trust_w :: 120
	reject_w :: 96
	trust_rect := sdl.Rect{x = c.int(win_w - 22 - trust_w), y = btn_y, w = trust_w, h = btn_h}
	reject_rect := sdl.Rect{x = c.int(win_w - 22 - trust_w - 10 - reject_w), y = btn_y, w = reject_w, h = btn_h}

	host_display := fmt.aprintf("%s:%d", info.host, info.port if info.port != 0 else 3389)
	defer delete(host_display)
	reason_text := strings.clone(info.verify_error if len(info.verify_error) > 0 else "Untrusted certificate chain")
	defer delete(reason_text)
	subj_text := strings.clone(info.subject if len(info.subject) > 0 else "<none>")
	defer delete(subj_text)
	iss_text := strings.clone(info.issuer if len(info.issuer) > 0 else "<none>")
	defer delete(iss_text)
	fp1, fp2 := split_fingerprint_lines(info.sha256_colon)
	fp1_owned := strings.clone(fp1); defer delete(fp1_owned)
	fp2_owned := strings.clone(fp2); defer delete(fp2_owned)
	old1, old2 := split_fingerprint_lines(info.pinned_sha256)
	old1_owned := strings.clone(old1); defer delete(old1_owned)
	old2_owned := strings.clone(old2); defer delete(old2_owned)

	done := false
	accepted := false
	dirty := true
	has_pending_ev := false
	pending_ev: sdl.Event

	for !done {
		free_all(context.temp_allocator)
		clear_ui_wake_pending()
		if on_tick != nil {
			on_tick(on_tick_data)
		}
		for {
			menu_act, has_act := app_menu_poll_action()
			if !has_act {
				break
			}
			if menu_act == .About {
				show_about_dialog(font, on_tick, on_tick_data, on_other_event)
				dirty = true
			}
		}

		ev: sdl.Event
		had_other_ev := false
		for {
			if has_pending_ev {
				ev = pending_ev
				has_pending_ev = false
			} else if !sdl.PollEvent(&ev) {
				break
			}
			if is_ui_wake_event(&ev) {
				continue
			}
			ev_win := event_window_id(&ev)
			if (ev_win != 0 && ev_win != dialog_win_id) || ev.type == .CLIPBOARD_UPDATE {
				if on_other_event != nil {
					on_other_event(on_tick_data, &ev)
					had_other_ev = true
				}
				continue
			}
			#partial switch ev.type {
			case .QUIT, .WINDOW_CLOSE_REQUESTED:
				done = true
			case .WINDOW_EXPOSED, .WINDOW_RESIZED, .WINDOW_FOCUS_GAINED,
			     .WINDOW_PIXEL_SIZE_CHANGED, .WINDOW_DISPLAY_SCALE_CHANGED:
				dirty = true
			case .KEY_DOWN:
				switch ev.key.key {
				case sdl.K_ESCAPE:
					done = true
				case sdl.K_RETURN, sdl.K_KP_ENTER:
					accepted = true
					done = true
				}
			case .MOUSE_BUTTON_DOWN:
				if ev.button.button == sdl.BUTTON_LEFT {
					mx := int(ev.button.x)
					my := int(ev.button.y)
					if point_in_rect(mx, my, trust_rect) {
						accepted = true
						done = true
					} else if point_in_rect(mx, my, reject_rect) {
						done = true
					}
				}
			}
		}

		cur_pw, cur_ph := query_pix(win, ren, win_w, win_h)
		if cur_pw != pix_w || cur_ph != pix_h {
			pix_w = cur_pw
			pix_h = cur_ph
			ui_scale = f32(pix_w) / f32(win_w)
			if tex != nil {
				sdl.DestroyTexture(tex)
			}
			delete(canvas_mem)
			tex = sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
			if tex != nil {
				_ = sdl.SetTextureScaleMode(tex, .NEAREST)
			}
			canvas_mem = make([]u8, pix_w * pix_h * 4)
			cv = Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}
			dirty = true
		}

		if dirty {
			dirty = false
			canvas_clear(&cv, 28, 29, 36)

			// Top status accent strip
			if is_changed {
				canvas_fill_rect(&cv, 0, 0, win_w, 4, 232, 76, 76)
				_ = draw_text_aa(&cv, font, 22, 18, 19, "WARNING: Server Certificate Changed!", 250, 118, 118, win_w - 22)
				sub := fmt.tprintf("Certificate for %s does not match the pinned fingerprint.", host_display)
				_ = draw_text_aa(&cv, font, 22, 44, 13, sub, 214, 218, 228, win_w - 22)
			} else {
				canvas_fill_rect(&cv, 0, 0, win_w, 4, 236, 174, 62)
				_ = draw_text_aa(&cv, font, 22, 18, 19, "Untrusted TLS Certificate", 244, 246, 252, win_w - 22)
				sub := fmt.tprintf("Certificate for %s could not be verified with system CAs.", host_display)
				_ = draw_text_aa(&cv, font, 22, 44, 13, sub, 196, 202, 216, win_w - 22)
			}

			// Certificate details card
			card_x :: 22
			card_y :: 74
			card_w := win_w - 44
			card_h := (226 if is_changed else 166)
			canvas_fill_rect(&cv, card_x, card_y, card_w, card_h, 20, 21, 27)
			canvas_stroke_rect(&cv, card_x, card_y, card_w, card_h, 64, 68, 84)

			lx :: card_x + 12
			vx :: card_x + 86
			max_x := card_x + card_w - 12
			y := card_y + 14

			_ = draw_text_aa(&cv, font, lx, y, 13, "Reason:", 148, 156, 174, vx - 4)
			_ = draw_text_aa(&cv, font, vx, y, 13, reason_text, 245, 168, 92, max_x)
			y += 24

			_ = draw_text_aa(&cv, font, lx, y, 13, "Subject:", 148, 156, 174, vx - 4)
			_ = draw_text_aa(&cv, font, vx, y, 13, subj_text, 228, 232, 242, max_x)
			y += 24

			_ = draw_text_aa(&cv, font, lx, y, 13, "Issuer:", 148, 156, 174, vx - 4)
			_ = draw_text_aa(&cv, font, vx, y, 13, iss_text, 210, 216, 228, max_x)
			y += 28

			_ = draw_text_aa(&cv, font, lx, y, 13, "SHA-256:", 148, 156, 174, vx - 4)
			_ = draw_text_aa(&cv, font, vx, y, 12, fp1_owned, 148, 218, 255, max_x)
			if len(fp2_owned) > 0 {
				y += 18
				_ = draw_text_aa(&cv, font, vx, y, 12, fp2_owned, 148, 218, 255, max_x)
			}

			if is_changed {
				y += 26
				_ = draw_text_aa(&cv, font, lx, y, 13, "Pinned:", 236, 136, 136, vx - 4)
				_ = draw_text_aa(&cv, font, vx, y, 12, old1_owned, 216, 154, 154, max_x)
				if len(old2_owned) > 0 {
					y += 18
					_ = draw_text_aa(&cv, font, vx, y, 12, old2_owned, 216, 154, 154, max_x)
				}
			}

			note := "Accepting will pin this certificate in ~/.config/ordp/conns.conf."
			_ = draw_text_aa(&cv, font, 22, card_y + card_h + 14, 12, note, 146, 154, 170, win_w - 22)

			draw_btn :: proc(cv: ^Canvas, font: ^Dialog_Font, rect: sdl.Rect, label: string, br, bg, bb, tr, tg, tb: u8) {
				rx, ry, rw, rh := int(rect.x), int(rect.y), int(rect.w), int(rect.h)
				canvas_fill_rounded_rect(cv, rx, ry, rw, rh, 5.0, br, bg, bb)
				tw := measure_text_px(font, 14, label)
				tx := rx + max((rw - tw) / 2, 4)
				_ = draw_text_aa(cv, font, tx, ry + 9, 14, label, tr, tg, tb, rx + rw - 4)
			}

			draw_btn(&cv, font, reject_rect, "Reject", 56, 59, 72, 228, 232, 242)
			if is_changed {
				draw_btn(&cv, font, trust_rect, "Trust & Pin", 196, 62, 62, 252, 252, 255)
			} else {
				draw_btn(&cv, font, trust_rect, "Trust & Pin", 45, 127, 249, 250, 252, 255)
			}

			if tex != nil {
				_ = sdl.UpdateTexture(tex, nil, raw_data(cv.pixels), c.int(cv.w * 4))
				_ = sdl.RenderTexture(ren, tex, nil, nil)
				_ = sdl.RenderPresent(ren)
			}
		}

		if had_other_ev && on_tick != nil {
			on_tick(on_tick_data)
		}
		if !done && !has_pending_ev {
			wait_ev: sdl.Event
			if sdl.WaitEventTimeout(&wait_ev, 50) && !is_ui_wake_event(&wait_ev) {
				pending_ev = wait_ev
				has_pending_ev = true
			}
		}
	}

	return accepted
}

// Show a non-blocking "Connecting..." progress window while an outbound connection runs on a worker thread.
// Keeps all existing RDP windows fully interactive (routing frames, mouse, keyboard, and clipboard events)
// and wakes immediately when `is_done` reports completion or when the user cancels.
// Returns true if the user explicitly cancelled the connection attempt.
show_connecting_dialog :: proc(
	host: string,
	port: u16,
	shared_font: ^Dialog_Font = nil,
	is_done: proc(userdata: rawptr) -> bool = nil,
	on_tick: proc(userdata: rawptr) = nil,
	on_tick_data: rawptr = nil,
	on_other_event: proc(userdata: rawptr, ev: ^sdl.Event) = nil,
) -> (cancelled: bool) {
	was_init := sdl.WasInit({.VIDEO}) != {}
	if !was_init {
		when ODIN_OS == .Linux {
			_ = sdl.SetHint(sdl.HINT_RENDER_DRIVER, "software")
			_ = sdl.SetHint(sdl.HINT_FRAMEBUFFER_ACCELERATION, "0")
		}
		if !sdl.Init({.VIDEO, .EVENTS}) {
			return false
		}
		ui_wake_register_event()
	}
	defer {
		if !was_init {
			ui_wake_reset_event()
			sdl.Quit()
			when ODIN_OS == .Linux {
				_ = sdl.SetHint(sdl.HINT_RENDER_DRIVER, "")
				_ = sdl.SetHint(sdl.HINT_FRAMEBUFFER_ACCELERATION, "")
			}
		}
	}

	local_font: Dialog_Font
	font := shared_font
	if font == nil {
		local_font = dialog_font_load()
		font = &local_font
	}
	defer {
		if shared_font == nil {
			dialog_font_destroy(&local_font)
		}
	}

	win_w :: 380
	win_h :: 132
	win_flags := sdl.WindowFlags{.HIGH_PIXEL_DENSITY}
	when ODIN_OS == .Darwin {
		win_flags += {.METAL}
	}
	win := sdl.CreateWindow("ordp - Connecting", c.int(win_w), c.int(win_h), win_flags)
	if win == nil {
		return false
	}
	defer sdl.DestroyWindow(win)
	app_icon_apply_to_window(win)
	dialog_win_id := sdl.GetWindowID(win)

	ren: ^sdl.Renderer
	when ODIN_OS == .Linux {
		ren = sdl.CreateRenderer(win, "software")
		if ren == nil {
			ren = sdl.CreateRenderer(win, nil)
		}
	} else {
		ren = sdl.CreateRenderer(win, "metal")
		if ren == nil {
			ren = sdl.CreateRenderer(win, nil)
		}
		if ren == nil {
			ren = sdl.CreateRenderer(win, "software")
		}
	}
	if ren == nil {
		return false
	}
	defer sdl.DestroyRenderer(ren)

	query_pix :: proc(win: ^sdl.Window, ren: ^sdl.Renderer, lw, lh: int) -> (int, int) {
		ow, oh: c.int
		if sdl.GetCurrentRenderOutputSize(ren, &ow, &oh) && ow > 0 && oh > 0 {
			return int(ow), int(oh)
		}
		if sdl.GetWindowSizeInPixels(win, &ow, &oh) && ow > 0 && oh > 0 {
			return int(ow), int(oh)
		}
		return lw, lh
	}

	pix_w, pix_h := query_pix(win, ren, win_w, win_h)
	ui_scale := f32(pix_w) / f32(win_w)
	tex := sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
	if tex == nil {
		return false
	}
	_ = sdl.SetTextureScaleMode(tex, .NEAREST)
	defer if tex != nil { sdl.DestroyTexture(tex) }

	canvas_mem := make([]u8, pix_w * pix_h * 4)
	defer if canvas_mem != nil { delete(canvas_mem) }
	cv := Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}

	cancel_w :: 92
	cancel_h :: 32
	cancel_rect := sdl.Rect{x = c.int(win_w - 20 - cancel_w), y = c.int(win_h - 46), w = cancel_w, h = cancel_h}

	target_str := fmt.aprintf("%s:%d", host, port if port != 0 else 3389)
	defer delete(target_str)

	start_tick := time.tick_now()
	last_step := -1
	dirty := true
	hover_cancel := false
	has_pending_ev := false
	pending_ev: sdl.Event

	for {
		free_all(context.temp_allocator)
		clear_ui_wake_pending()
		if on_tick != nil {
			on_tick(on_tick_data)
		}
		if is_done != nil && is_done(on_tick_data) {
			return false
		}

		ev: sdl.Event
		had_other_ev := false
		for {
			if has_pending_ev {
				ev = pending_ev
				has_pending_ev = false
			} else if !sdl.PollEvent(&ev) {
				break
			}
			if is_ui_wake_event(&ev) {
				continue
			}
			ev_win := event_window_id(&ev)
			if (ev_win != 0 && ev_win != dialog_win_id) || ev.type == .CLIPBOARD_UPDATE {
				if on_other_event != nil {
					on_other_event(on_tick_data, &ev)
					had_other_ev = true
				}
				continue
			}
			#partial switch ev.type {
			case .QUIT, .WINDOW_CLOSE_REQUESTED:
				return true
			case .WINDOW_EXPOSED, .WINDOW_RESIZED, .WINDOW_FOCUS_GAINED,
			     .WINDOW_PIXEL_SIZE_CHANGED, .WINDOW_DISPLAY_SCALE_CHANGED:
				dirty = true
			case .KEY_DOWN:
				if ev.key.key == sdl.K_ESCAPE {
					return true
				}
			case .MOUSE_MOTION:
				next_h := point_in_rect(int(ev.motion.x), int(ev.motion.y), cancel_rect)
				if next_h != hover_cancel {
					hover_cancel = next_h
					dirty = true
				}
			case .WINDOW_MOUSE_LEAVE:
				if hover_cancel {
					hover_cancel = false
					dirty = true
				}
			case .MOUSE_BUTTON_DOWN:
				if ev.button.button == sdl.BUTTON_LEFT && point_in_rect(int(ev.button.x), int(ev.button.y), cancel_rect) {
					return true
				}
			}
		}

		if is_done != nil && is_done(on_tick_data) {
			return false
		}

		step := (int(time.duration_milliseconds(time.tick_since(start_tick))) / 300) % 4
		if step != last_step {
			last_step = step
			dirty = true
		}

		cur_pw, cur_ph := query_pix(win, ren, win_w, win_h)
		if cur_pw != pix_w || cur_ph != pix_h {
			pix_w = cur_pw
			pix_h = cur_ph
			ui_scale = f32(pix_w) / f32(win_w)
			if tex != nil {
				sdl.DestroyTexture(tex)
			}
			delete(canvas_mem)
			tex = sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
			if tex != nil {
				_ = sdl.SetTextureScaleMode(tex, .NEAREST)
			}
			canvas_mem = make([]u8, pix_w * pix_h * 4)
			cv = Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}
			dirty = true
		}

		if dirty {
			dirty = false
			canvas_clear(&cv, 28, 29, 36)
			canvas_draw_app_icon(&cv, 20, 20, 40)

			dots := [4]string{"", ".", "..", "..."}
			hdr := fmt.tprintf("Connecting%s", dots[step])
			_ = draw_text_aa(&cv, font, 72, 22, 17, hdr, 238, 241, 248, win_w - 20)
			_ = draw_text_aa(&cv, font, 72, 46, 13, target_str, 156, 166, 186, win_w - 20)

			rx, ry, rw, rh := int(cancel_rect.x), int(cancel_rect.y), int(cancel_rect.w), int(cancel_rect.h)
			if hover_cancel {
				canvas_fill_rounded_rect(&cv, rx, ry, rw, rh, 5.0, 74, 79, 98)
			} else {
				canvas_fill_rounded_rect(&cv, rx, ry, rw, rh, 5.0, 56, 59, 72)
			}
			tw := measure_text_px(font, 14, "Cancel")
			_ = draw_text_aa(&cv, font, rx + max((rw - tw) / 2, 4), ry + 8, 14, "Cancel", 232, 236, 246, rx + rw - 4)

			if tex != nil {
				_ = sdl.UpdateTexture(tex, nil, raw_data(cv.pixels), c.int(cv.w * 4))
				_ = sdl.RenderTexture(ren, tex, nil, nil)
				_ = sdl.RenderPresent(ren)
			}
		}

		if had_other_ev && on_tick != nil {
			on_tick(on_tick_data)
		}
		if !has_pending_ev {
			wait_ev: sdl.Event
			if sdl.WaitEventTimeout(&wait_ev, 50) && !is_ui_wake_event(&wait_ev) {
				pending_ev = wait_ev
				has_pending_ev = true
			}
		}
	}
}

// Show a clean, compact "About ordp" info dialog with logo, bold title, and clickable GitHub repo link.
show_about_dialog :: proc(
	font: ^Dialog_Font,
	on_tick: proc(user_data: rawptr) = nil,
	on_tick_data: rawptr = nil,
	on_other_event: proc(user_data: rawptr, ev: ^sdl.Event) = nil,
) {
	if !sdl_video_ensure_init(false) {
		return
	}

	win_w :: 320
	win_h :: 224
	win_flags := sdl.WindowFlags{.HIGH_PIXEL_DENSITY}
	win := sdl.CreateWindow("About ordp", c.int(win_w), c.int(win_h), win_flags)
	if win == nil {
		return
	}
	defer sdl.DestroyWindow(win)
	app_icon_apply_to_window(win)
	app_menu_install()
	dialog_win_id := sdl.GetWindowID(win)

	ren: ^sdl.Renderer
	when ODIN_OS == .Linux {
		ren = sdl.CreateRenderer(win, "software")
		if ren == nil {
			ren = sdl.CreateRenderer(win, nil)
		}
	} else {
		ren = sdl.CreateRenderer(win, "metal")
		if ren == nil {
			ren = sdl.CreateRenderer(win, nil)
		}
		if ren == nil {
			ren = sdl.CreateRenderer(win, "software")
		}
	}
	if ren == nil {
		return
	}
	defer sdl.DestroyRenderer(ren)

	query_pix :: proc(win: ^sdl.Window, ren: ^sdl.Renderer, lw, lh: int) -> (int, int) {
		ow, oh: c.int
		if sdl.GetCurrentRenderOutputSize(ren, &ow, &oh) && ow > 0 && oh > 0 {
			return int(ow), int(oh)
		}
		if sdl.GetWindowSizeInPixels(win, &ow, &oh) && ow > 0 && oh > 0 {
			return int(ow), int(oh)
		}
		return lw, lh
	}

	pix_w, pix_h := query_pix(win, ren, win_w, win_h)
	ui_scale := f32(pix_w) / f32(win_w)

	tex := sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
	if tex == nil {
		return
	}
	_ = sdl.SetTextureScaleMode(tex, .NEAREST)
	defer if tex != nil { sdl.DestroyTexture(tex) }

	canvas_mem := make([]u8, pix_w * pix_h * 4)
	defer if canvas_mem != nil { delete(canvas_mem) }
	cv := Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}

	repo_label :: "github.com/cosiniumdev/ordp"
	repo_url: cstring : "https://github.com/cosiniumdev/ordp"

	link_tw := measure_text_px(font, 13, repo_label) if font != nil else len(repo_label) * 7
	link_x := (win_w - link_tw) / 2
	link_y :: 128
	link_rect := sdl.Rect{x = c.int(link_x - 4), y = c.int(link_y - 3), w = c.int(link_tw + 8), h = 22}

	close_w :: 92
	close_h :: 32
	close_rect := sdl.Rect{x = c.int((win_w - close_w) / 2), y = c.int(win_h - 48), w = close_w, h = close_h}

	hand_cur := sdl.CreateSystemCursor(.POINTER)
	defer if hand_cur != nil { sdl.DestroyCursor(hand_cur) }
	default_cur := sdl.GetDefaultCursor()
	defer if default_cur != nil { _ = sdl.SetCursor(default_cur) }

	done := false
	dirty := true
	hover_link := false
	hover_close := false
	has_pending_ev := false
	pending_ev: sdl.Event

	for !done {
		free_all(context.temp_allocator)
		clear_ui_wake_pending()
		if on_tick != nil {
			on_tick(on_tick_data)
		}
		// Drain menu queue while About is already open so clicking About again doesn't stack dialogs.
		for {
			_, has_act := app_menu_poll_action()
			if !has_act {
				break
			}
		}

		ev: sdl.Event
		had_other_ev := false
		for {
			if has_pending_ev {
				ev = pending_ev
				has_pending_ev = false
			} else if !sdl.PollEvent(&ev) {
				break
			}
			if is_ui_wake_event(&ev) {
				continue
			}
			ev_win := event_window_id(&ev)
			if (ev_win != 0 && ev_win != dialog_win_id) || ev.type == .CLIPBOARD_UPDATE {
				if on_other_event != nil {
					on_other_event(on_tick_data, &ev)
					had_other_ev = true
				}
				continue
			}
			#partial switch ev.type {
			case .QUIT, .WINDOW_CLOSE_REQUESTED:
				done = true
			case .WINDOW_EXPOSED, .WINDOW_RESIZED, .WINDOW_FOCUS_GAINED,
			     .WINDOW_PIXEL_SIZE_CHANGED, .WINDOW_DISPLAY_SCALE_CHANGED:
				dirty = true
			case .KEY_DOWN:
				if ev.key.key == sdl.K_ESCAPE || ev.key.key == sdl.K_RETURN || ev.key.key == sdl.K_KP_ENTER {
					done = true
				}
			case .MOUSE_MOTION:
				mx := int(ev.motion.x)
				my := int(ev.motion.y)
				next_link := point_in_rect(mx, my, link_rect)
				next_close := point_in_rect(mx, my, close_rect)
				if next_link != hover_link {
					hover_link = next_link
					dirty = true
					if hover_link && hand_cur != nil {
						_ = sdl.SetCursor(hand_cur)
					} else if default_cur != nil {
						_ = sdl.SetCursor(default_cur)
					}
				}
				if next_close != hover_close {
					hover_close = next_close
					dirty = true
				}
			case .WINDOW_MOUSE_LEAVE:
				if hover_link || hover_close {
					hover_link = false
					hover_close = false
					dirty = true
					if default_cur != nil {
						_ = sdl.SetCursor(default_cur)
					}
				}
			case .MOUSE_BUTTON_DOWN:
				if ev.button.button == sdl.BUTTON_LEFT {
					mx := int(ev.button.x)
					my := int(ev.button.y)
					if point_in_rect(mx, my, link_rect) {
						_ = sdl.OpenURL(repo_url)
					} else if point_in_rect(mx, my, close_rect) {
						done = true
					}
				}
			}
		}

		cur_pw, cur_ph := query_pix(win, ren, win_w, win_h)
		if cur_pw != pix_w || cur_ph != pix_h {
			pix_w = cur_pw
			pix_h = cur_ph
			ui_scale = f32(pix_w) / f32(win_w)
			if tex != nil {
				sdl.DestroyTexture(tex)
			}
			delete(canvas_mem)
			tex = sdl.CreateTexture(ren, .ARGB8888, .STREAMING, c.int(pix_w), c.int(pix_h))
			if tex != nil {
				_ = sdl.SetTextureScaleMode(tex, .NEAREST)
			}
			canvas_mem = make([]u8, pix_w * pix_h * 4)
			cv = Canvas{pixels = canvas_mem, w = pix_w, h = pix_h, scale = ui_scale}
			dirty = true
		}

		if dirty {
			dirty = false
			canvas_clear(&cv, 28, 29, 36)

			// Small logo centered at the top
			logo_sz :: 56
			canvas_draw_app_icon(&cv, (win_w - logo_sz) / 2, 22, logo_sz)

			// Bold "ordp" title directly under the logo
			if font != nil {
				title :: "ordp"
				tw := measure_text_px(font, 24, title)
				tx := (win_w - tw) / 2
				ty :: 88
				// Crisp faux-bold pass for strong title weight
				_ = draw_text_aa(&cv, font, tx, ty, 24, title, 244, 247, 252, win_w - 12)
				_ = draw_text_aa(&cv, font, tx + 1, ty, 24, title, 244, 247, 252, win_w - 12)

				// Clickable repository link
				lr: u8 = 132 if hover_link else 94
				lg: u8 = 198 if hover_link else 172
				lb: u8 = 255
				_ = draw_text_aa(&cv, font, link_x, link_y, 13, repo_label, lr, lg, lb, win_w - 12)
				canvas_fill_rect(&cv, link_x, link_y + 16, link_tw, 1, lr, lg, lb)
			}

			// Rounded Close button
			rx, ry, rw, rh := int(close_rect.x), int(close_rect.y), int(close_rect.w), int(close_rect.h)
			if hover_close {
				canvas_fill_rounded_rect(&cv, rx, ry, rw, rh, 5.0, 74, 79, 98)
			} else {
				canvas_fill_rounded_rect(&cv, rx, ry, rw, rh, 5.0, 56, 59, 72)
			}
			if font != nil {
				ctw := measure_text_px(font, 14, "Close")
				ctx := rx + max((rw - ctw) / 2, 4)
				_ = draw_text_aa(&cv, font, ctx, ry + 8, 14, "Close", 232, 236, 246, rx + rw - 4)
			}

			if tex != nil {
				_ = sdl.UpdateTexture(tex, nil, raw_data(cv.pixels), c.int(cv.w * 4))
				_ = sdl.RenderTexture(ren, tex, nil, nil)
				_ = sdl.RenderPresent(ren)
			}
		}

		if had_other_ev && on_tick != nil {
			on_tick(on_tick_data)
		}
		if !done && !has_pending_ev {
			wait_ev: sdl.Event
			if sdl.WaitEventTimeout(&wait_ev, 50) && !is_ui_wake_event(&wait_ev) {
				pending_ev = wait_ev
				has_pending_ev = true
			}
		}
	}
}
