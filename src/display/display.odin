package display

import "base:intrinsics"
import "core:c"
import "core:fmt"
import "core:math"
import "core:mem"
import "core:strings"
import sdl "vendor:sdl3"
import "../egfx"
import "../pdu"

// Pluggable H.264 / video decoder abstraction.
// Plug in FFmpeg libavcodec (VA-API / NVDEC / D3D11VA / VideoToolbox) or native OS decoders
// without changing the EGFX pipeline or SDL3 renderer.

Decoded_Pixel_Format :: enum {
	BGRA32,
	NV12,
	YUV420P,
}

Decoded_Frame :: struct {
	format:        Decoded_Pixel_Format,
	width:         int,
	height:        int,
	// Optional OS hardware pixel buffer (e.g. macOS CVPixelBufferRef) for zero-copy GPU texture wrap.
	native_pixbuf: rawptr,
	// For BGRA32: data + stride.
	bgra:     []u8,
	stride:   int,
	// For NV12: Y and interleaved UV planes.
	y_plane:  []u8,
	y_pitch:  int,
	uv_plane: []u8,
	uv_pitch: int,
	// For YUV420P (IYUV): Y, U, and V planes (uses y_plane/y_pitch plus u/v below).
	u_plane:  []u8,
	u_pitch:  int,
	v_plane:  []u8,
	v_pitch:  int,
}

Video_Decoder_VTable :: struct {
	// stream_id encodes (u32(surface_id) << 1) | view (0 = main/luma, 1 = aux/chroma for AVC444).
	decode_h264:           proc(ctx: rawptr, stream_id: u32, annexb: []u8) -> (Decoded_Frame, bool),
	// Optional hook to immediately unlock/release the last decoded buffer (e.g. CVPixelBuffer/IOSurface)
	// once the Display has copied/wrapped it, preventing idle frames from pinning decoder pool surfaces.
	release_frame:         proc(ctx: rawptr, stream_id: u32),
	// Optional retain/release for zero-copy hardware pixel buffers held by Display textures.
	retain_native_pixbuf:  proc(pb: rawptr) -> rawptr,
	release_native_pixbuf: proc(pb: rawptr),
	destroy_stream:        proc(ctx: rawptr, stream_id: u32),
	destroy:               proc(ctx: rawptr),
}

Video_Decoder :: struct {
	ctx:          rawptr,
	vtable:       ^Video_Decoder_VTable,
	backend_name: string, // Human-readable decoder label for diagnostics overlay (e.g. "VideoToolbox (HW)")
}

PRIMARY_FALLBACK_SURFACE_ID :: u16(0xFFFF)

Surface_Pixel_Mode :: enum {
	BGRA32,
	NV12,
	YUV420P,
}

Surface :: struct {
	id:            u16,
	width:         int,
	height:        int,
	tex_width:     int,
	tex_height:    int,
	target_width:  int,
	target_height: int,
	mode:          Surface_Pixel_Mode,
	mapped:        bool,
	origin_x:      int,
	origin_y:      int,
	texture:            ^sdl.Texture,
	native_pixbuf:      rawptr, // Retained CVPixelBufferRef backing zero-copy Metal texture
	prev_native_pixbuf: rawptr, // Previous frame's CVPixelBufferRef held 1 frame for in-flight GPU read safety
	// CPU shadow buffer for SolidFill / partial rect updates / SurfaceToSurface / AVC444 compositing
	pixels:           []u8,
	dirty_x0:         int,
	dirty_y0:         int,
	dirty_x1:         int,
	dirty_y1:         int,
	has_dirty:        bool,
	consec_main_only: int, // Consecutive AVC444 main-only (4:2:0) frames -> triggers direct GPU NV12 fast-path
	yuv444:           egfx.Yuv444_Frame,
	has_yuv444:       bool,
}

@(private)
surface_mark_dirty :: proc(s: ^Surface, x0, y0, x1, y1: int) {
	cx0 := clamp(x0, 0, s.width)
	cy0 := clamp(y0, 0, s.height)
	cx1 := clamp(x1, 0, s.width)
	cy1 := clamp(y1, 0, s.height)
	if cx1 <= cx0 || cy1 <= cy0 {
		return
	}
	if !s.has_dirty {
		s.dirty_x0 = cx0
		s.dirty_y0 = cy0
		s.dirty_x1 = cx1
		s.dirty_y1 = cy1
		s.has_dirty = true
	} else {
		s.dirty_x0 = min(s.dirty_x0, cx0)
		s.dirty_y0 = min(s.dirty_y0, cy0)
		s.dirty_x1 = max(s.dirty_x1, cx1)
		s.dirty_y1 = max(s.dirty_y1, cy1)
	}
}

// Upload coalesced CPU pixel updates for a BGRA32 surface once per presented frame.
// Uses SDL_LockTexture (linear staging buffer + GPU blit) to avoid Metal's CPU AGX texture
// compression in SDL_UpdateTexture -> replaceRegion.
@(private)
surface_flush_texture :: proc(s: ^Surface) {
	if !s.has_dirty || s.mode != .BGRA32 || s.texture == nil || s.pixels == nil {
		s.has_dirty = false
		return
	}
	x0 := clamp(s.dirty_x0, 0, s.width)
	y0 := clamp(s.dirty_y0, 0, s.height)
	x1 := clamp(s.dirty_x1, 0, s.width)
	y1 := clamp(s.dirty_y1, 0, s.height)
	s.has_dirty = false
	if x1 <= x0 || y1 <= y0 {
		return
	}
	rw := x1 - x0
	rh := y1 - y0
	sdl_rect := sdl.Rect{x = c.int(x0), y = c.int(y0), w = c.int(rw), h = c.int(rh)}
	src_stride := s.width * 4
	row_bytes := rw * 4

	dst_ptr: rawptr
	dst_pitch_c: c.int
	if sdl.LockTexture(s.texture, &sdl_rect, &dst_ptr, &dst_pitch_c) && dst_ptr != nil && dst_pitch_c >= c.int(row_bytes) {
		dst_pitch := int(dst_pitch_c)
		dst_bytes := ([^]u8)(dst_ptr)
		if dst_pitch == src_stride && x0 == 0 && rw == s.width {
			mem.copy(dst_bytes, &s.pixels[y0 * src_stride], rh * src_stride)
		} else {
			for row in 0 ..< rh {
				src_off := ((y0 + row) * s.width + x0) * 4
				mem.copy(&dst_bytes[row * dst_pitch], &s.pixels[src_off], row_bytes)
			}
		}
		sdl.UnlockTexture(s.texture)
		return
	}
	_ = sdl.UpdateTexture(s.texture, &sdl_rect, &s.pixels[(y0 * s.width + x0) * 4], c.int(src_stride))
}

Display :: struct {
	renderer:       ^sdl.Renderer, // Non-owning pointer to parent Window_Host.renderer
	width:          int,
	height:         int,
	viewport_px_w:  int, // Client RDP viewport width in physical backing pixels (0 = unconstrained)
	viewport_px_h:  int, // Client RDP viewport height in physical backing pixels (0 = unconstrained)
	surfaces:       map[u16]Surface,
	cursors:        map[u16]^sdl.Cursor,
	default_cursor: ^sdl.Cursor,
	active_cursor:  ^sdl.Cursor,
	cursor_hidden:  bool,
	is_active:      bool, // Only active tab updates OS cursor
	last_mouse_x:   u16,
	last_mouse_y:   u16,
	pressed_keys:      map[u16]bool, // (ext << 8) | scancode for clean release on focus loss / tab switch
	video_decoder:     Video_Decoder,
	last_gfx_codec:    string, // Static label of most recent graphics update ("AVC444v2", "AVC444", "AVC420", "BGRA", etc.)
	last_frame_format: Decoded_Pixel_Format,
	has_video_frame:   bool,
	rfx_prog:          egfx.RFX_Progressive_Decoder,
	dirty:             bool,
	in_egfx_frame:     bool, // True between EGFX CMD_STARTFRAME and CMD_ENDFRAME to prevent tearing/partial-tile presents
	stale_texture:       ^sdl.Texture, // Previous mapped surface texture kept stretched during resize until first new frame arrives
	stale_native_pixbuf: rawptr,       // Retained CVPixelBufferRef if stale_texture is zero-copy Metal backed
	stale_w:             int,
	stale_h:             int,
	allocator:           mem.Allocator,
}

@(private)
release_native_pixbuf_ptr :: proc(d: ^Display, pb: ^rawptr) {
	if pb^ != nil {
		if d.video_decoder.vtable != nil && d.video_decoder.vtable.release_native_pixbuf != nil {
			d.video_decoder.vtable.release_native_pixbuf(pb^)
		}
		pb^ = nil
	}
}

@(private)
surface_release_native_pixbufs :: proc(d: ^Display, s: ^Surface) {
	release_native_pixbuf_ptr(d, &s.native_pixbuf)
	release_native_pixbuf_ptr(d, &s.prev_native_pixbuf)
}

display_release_stale_texture :: proc(d: ^Display) {
	if d == nil {
		return
	}
	if d.stale_texture != nil {
		sdl.DestroyTexture(d.stale_texture)
		d.stale_texture = nil
	}
	release_native_pixbuf_ptr(d, &d.stale_native_pixbuf)
	d.stale_w = 0
	d.stale_h = 0
}

@(private)
create_metal_pixelbuffer_texture :: proc(
	ren: ^sdl.Renderer,
	width, height: int,
	pb: rawptr,
) -> ^sdl.Texture {
	if ren == nil || pb == nil || width <= 0 || height <= 0 {
		return nil
	}
	props := sdl.CreateProperties()
	defer sdl.DestroyProperties(props)
	_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_FORMAT_NUMBER, i64(sdl.PixelFormat.NV12))
	_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_ACCESS_NUMBER, i64(sdl.TextureAccess.STATIC))
	_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_WIDTH_NUMBER, i64(width))
	_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_HEIGHT_NUMBER, i64(height))
	_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_COLORSPACE_NUMBER, i64(sdl.Colorspace.BT709_FULL))
	_ = sdl.SetPointerProperty(props, sdl.PROP_TEXTURE_CREATE_METAL_PIXELBUFFER_POINTER, pb)
	tex := sdl.CreateTextureWithProperties(ren, props)
	if tex != nil {
		_ = sdl.SetTextureScaleMode(tex, .LINEAR)
	}
	return tex
}

@(private)
create_streaming_texture :: proc(
	ren: ^sdl.Renderer,
	format: sdl.PixelFormat,
	width, height: int,
	full_range_yuv := false,
) -> ^sdl.Texture {
	tex: ^sdl.Texture
	if full_range_yuv {
		props := sdl.CreateProperties()
		defer sdl.DestroyProperties(props)
		_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_FORMAT_NUMBER, i64(format))
		_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_ACCESS_NUMBER, i64(sdl.TextureAccess.STREAMING))
		_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_WIDTH_NUMBER, i64(width))
		_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_HEIGHT_NUMBER, i64(height))
		// MS-RDPEGFX 3.3.8.3.1 uses BT.709 full-range YUV (matching avc444.odin CPU conversion).
		_ = sdl.SetNumberProperty(props, sdl.PROP_TEXTURE_CREATE_COLORSPACE_NUMBER, i64(sdl.Colorspace.BT709_FULL))
		tex = sdl.CreateTextureWithProperties(ren, props)
	} else {
		tex = sdl.CreateTexture(ren, format, .STREAMING, c.int(width), c.int(height))
	}
	if tex != nil {
		_ = sdl.SetTextureScaleMode(tex, .LINEAR)
	}
	return tex
}

display_create :: proc(renderer: ^sdl.Renderer, width, height: int, is_active := true, allocator := context.allocator) -> Display {
	d := Display {
		renderer       = renderer,
		width          = max(width, 200),
		height         = max(height, 200),
		surfaces       = make(map[u16]Surface, 8, allocator),
		cursors        = make(map[u16]^sdl.Cursor, 32, allocator),
		default_cursor = sdl.GetDefaultCursor(),
		is_active      = is_active,
		pressed_keys   = make(map[u16]bool, 16, allocator),
		rfx_prog       = egfx.rfx_progressive_init(allocator),
		dirty          = true,
		allocator      = allocator,
	}
	// Create primary fallback surface for legacy Fast-Path bitmaps & SurfaceBits
	display_create_surface(&d, PRIMARY_FALLBACK_SURFACE_ID, d.width, d.height)
	display_map_surface(&d, PRIMARY_FALLBACK_SURFACE_ID, 0, 0)
	return d
}

// Rebind all GPU/software textures of a Display to a new Window_Host renderer (e.g. when detaching a tab).
display_attach_renderer :: proc(d: ^Display, new_renderer: ^sdl.Renderer) {
	if d.renderer == new_renderer {
		return
	}
	d.renderer = new_renderer
	display_release_stale_texture(d)
	for id, _ in d.surfaces {
		s := &d.surfaces[id]
		if s.texture != nil {
			sdl.DestroyTexture(s.texture)
			s.texture = nil
		}
		surface_release_native_pixbufs(d, s)
		if d.renderer != nil && s.pixels != nil && s.width > 0 && s.height > 0 {
			s.texture = create_streaming_texture(d.renderer, .ARGB8888, s.width, s.height)
			s.tex_width = s.width
			s.tex_height = s.height
			s.mode = .BGRA32
			s.has_dirty = false
			surface_mark_dirty(s, 0, 0, s.width, s.height)
		}
	}
	d.dirty = true
}

display_destroy :: proc(d: ^Display) {
	display_release_stale_texture(d)
	for _, s_val in d.surfaces {
		s := s_val
		if s.texture != nil {
			sdl.DestroyTexture(s.texture)
		}
		surface_release_native_pixbufs(d, &s)
		if s.pixels != nil {
			delete(s.pixels, d.allocator)
		}
		if s.has_yuv444 {
			egfx.yuv444_destroy(&s.yuv444)
		}
	}
	delete(d.surfaces)
	egfx.rfx_progressive_destroy(&d.rfx_prog)
	if d.video_decoder.vtable != nil && d.video_decoder.vtable.destroy != nil {
		d.video_decoder.vtable.destroy(d.video_decoder.ctx)
	}
	for _, cur in d.cursors {
		if cur != nil {
			sdl.DestroyCursor(cur)
		}
	}
	delete(d.cursors)
	delete(d.pressed_keys)
}

display_set_viewport_pixels :: proc(d: ^Display, vp_w, vp_h: int) {
	if d == nil || vp_w <= 0 || vp_h <= 0 {
		return
	}
	d.viewport_px_w = vp_w
	d.viewport_px_h = vp_h
}

display_reset_graphics :: proc(d: ^Display, width, height: int) {
	d.width = max(width, 200)
	d.height = max(height, 200)
	d.in_egfx_frame = false
	egfx.rfx_progressive_reset(&d.rfx_prog)
	d.dirty = true
}

// Apply this tab's cached cursor state when it becomes active.
display_restore_cursor :: proc(d: ^Display) {
	if !d.is_active {
		return
	}
	if d.cursor_hidden {
		_ = sdl.HideCursor()
		return
	}
	if d.active_cursor != nil {
		_ = sdl.SetCursor(d.active_cursor)
	} else if d.default_cursor != nil {
		_ = sdl.SetCursor(d.default_cursor)
	}
	_ = sdl.ShowCursor()
}

// ============================================================================
// Remote Cursor Shapes (Fast-Path Pointer Updates -> SDL3 Color Cursors)
// ============================================================================

display_set_cursor_null :: proc(d: ^Display) {
	d.cursor_hidden = true
	if d.is_active {
		_ = sdl.HideCursor()
	}
}

display_set_cursor_default :: proc(d: ^Display) {
	d.cursor_hidden = false
	d.active_cursor = d.default_cursor
	if d.is_active {
		if d.default_cursor != nil {
			_ = sdl.SetCursor(d.default_cursor)
		}
		_ = sdl.ShowCursor()
	}
}

display_set_cursor_cached :: proc(d: ^Display, cache_index: u16) {
	if cur, ok := d.cursors[cache_index]; ok && cur != nil {
		d.cursor_hidden = false
		d.active_cursor = cur
		if d.is_active {
			_ = sdl.SetCursor(cur)
			_ = sdl.ShowCursor()
		}
	}
}

display_set_cursor_shape :: proc(d: ^Display, ps: pdu.Pointer_Shape, desktop_scale: u32 = 100) {
	w := int(ps.width)
	h := int(ps.height)
	if w <= 0 || h <= 0 || w > 384 || h > 384 {
		return
	}

	rgba := make([]u8, w * h * 4, context.temp_allocator)
	and_stride := ((w + 7) / 8 + 1) & ~int(1) // 16-bit aligned row stride per MS-RDPBCGR

	get_and_bit :: proc(mask: []u8, stride, x, src_y: int) -> bool {
		if len(mask) == 0 {
			return false
		}
		off := src_y * stride + (x >> 3)
		if off < 0 || off >= len(mask) {
			return false
		}
		return ((mask[off] >> uint(7 - (x & 7))) & 1) != 0
	}

	switch ps.xor_bpp {
	case 32:
		if len(ps.xor_mask) < w * h * 4 {
			return
		}
		// Check whether 32-bpp XOR mask carries real alpha or all-zero alpha (requiring andMask).
		has_alpha := false
		for i := 3; i < w * h * 4; i += 4 {
			if ps.xor_mask[i] != 0 {
				has_alpha = true
				break
			}
		}
		for y in 0 ..< h {
			src_y := h - 1 - y // Bottom-up in RDP
			for x in 0 ..< w {
				si := (src_y * w + x) * 4
				di := (y * w + x) * 4
				b := ps.xor_mask[si + 0]
				g := ps.xor_mask[si + 1]
				r := ps.xor_mask[si + 2]
				a := ps.xor_mask[si + 3]
				if !has_alpha {
					if get_and_bit(ps.and_mask, and_stride, x, src_y) {
						if r != 0 || g != 0 || b != 0 {
							// Inverted pixel (e.g. I-beam): render dark visible pixel
							r, g, b, a = 0x20, 0x20, 0x20, 0xFF
						} else {
							r, g, b, a = 0, 0, 0, 0
						}
					} else {
						a = 0xFF
					}
				}
				rgba[di + 0] = r
				rgba[di + 1] = g
				rgba[di + 2] = b
				rgba[di + 3] = a
			}
		}

	case 24:
		xor_stride := (w * 3 + 1) & ~int(1)
		if len(ps.xor_mask) < xor_stride * h {
			return
		}
		for y in 0 ..< h {
			src_y := h - 1 - y
			for x in 0 ..< w {
				si := src_y * xor_stride + x * 3
				di := (y * w + x) * 4
				b := ps.xor_mask[si + 0]
				g := ps.xor_mask[si + 1]
				r := ps.xor_mask[si + 2]
				if get_and_bit(ps.and_mask, and_stride, x, src_y) {
					if r != 0 || g != 0 || b != 0 {
						rgba[di + 0], rgba[di + 1], rgba[di + 2], rgba[di + 3] = 0x20, 0x20, 0x20, 0xFF
					} else {
						rgba[di + 0], rgba[di + 1], rgba[di + 2], rgba[di + 3] = 0, 0, 0, 0
					}
				} else {
					rgba[di + 0], rgba[di + 1], rgba[di + 2], rgba[di + 3] = r, g, b, 0xFF
				}
			}
		}

	case 1:
		xor_stride := ((w + 7) / 8 + 1) & ~int(1)
		for y in 0 ..< h {
			src_y := h - 1 - y
			for x in 0 ..< w {
				di := (y * w + x) * 4
				and_bit := get_and_bit(ps.and_mask, and_stride, x, src_y)
				xor_bit := get_and_bit(ps.xor_mask, xor_stride, x, src_y)
				if and_bit && !xor_bit {
					rgba[di + 0], rgba[di + 1], rgba[di + 2], rgba[di + 3] = 0, 0, 0, 0
				} else if and_bit && xor_bit {
					rgba[di + 0], rgba[di + 1], rgba[di + 2], rgba[di + 3] = 0x20, 0x20, 0x20, 0xFF
				} else if !and_bit && xor_bit {
					rgba[di + 0], rgba[di + 1], rgba[di + 2], rgba[di + 3] = 0xFF, 0xFF, 0xFF, 0xFF
				} else {
					rgba[di + 0], rgba[di + 1], rgba[di + 2], rgba[di + 3] = 0, 0, 0, 0xFF
				}
			}
		}

	case:
		return
	}

	surf := sdl.CreateSurfaceFrom(
		c.int(w),
		c.int(h),
		.RGBA32,
		raw_data(rgba),
		c.int(w * 4),
	)
	if surf == nil {
		return
	}
	defer sdl.DestroySurface(surf)

	hot_x := clamp(int(ps.hot_x), 0, w - 1)
	hot_y := clamp(int(ps.hot_y), 0, h - 1)
	cur: ^sdl.Cursor
	cursor_scale := f32(desktop_scale) / 100.0
	if cursor_scale > 1.05 && max(w, h) > 32 {
		// Windows sends HiDPI-scaled cursor bitmaps (e.g. 64x64 at 200%).
		// Provide a 1x logical base surface + the original HiDPI surface as an alternate image
		// so macOS Retina / HiDPI backends display it at normal logical size using the crisp 2x pixels.
		base_w := max(int(math.round(f32(w) / cursor_scale)), 1)
		base_h := max(int(math.round(f32(h) / cursor_scale)), 1)
		base_surf := sdl.ScaleSurface(surf, c.int(base_w), c.int(base_h), .LINEAR)
		if base_surf != nil {
			defer sdl.DestroySurface(base_surf)
			_ = sdl.AddSurfaceAlternateImage(base_surf, surf)
			base_hot_x := clamp(int(math.round(f32(hot_x) / cursor_scale)), 0, base_w - 1)
			base_hot_y := clamp(int(math.round(f32(hot_y) / cursor_scale)), 0, base_h - 1)
			cur = sdl.CreateColorCursor(base_surf, c.int(base_hot_x), c.int(base_hot_y))
		}
	}
	if cur == nil {
		cur = sdl.CreateColorCursor(surf, c.int(hot_x), c.int(hot_y))
	}
	if cur == nil {
		return
	}

	if old, exists := d.cursors[ps.cache_index]; exists && old != nil {
		if d.active_cursor == old {
			d.active_cursor = nil
		}
		sdl.DestroyCursor(old)
	}
	d.cursors[ps.cache_index] = cur
	d.cursor_hidden = false
	d.active_cursor = cur
	if d.is_active {
		_ = sdl.SetCursor(cur)
		_ = sdl.ShowCursor()
	}
}

@(private)
surface_ensure_bgra :: proc(d: ^Display, s: ^Surface) -> (recreated: bool) {
	if s.pixels == nil && s.width > 0 && s.height > 0 {
		s.pixels = make([]u8, s.width * s.height * 4, d.allocator)
		recreated = true
	}
	if s.mode != .BGRA32 || s.texture == nil || s.tex_width != s.width || s.tex_height != s.height {
		if s.texture != nil {
			sdl.DestroyTexture(s.texture)
		}
		surface_release_native_pixbufs(d, s)
		s.texture = create_streaming_texture(d.renderer, .ARGB8888, s.width, s.height)
		s.tex_width = s.width
		s.tex_height = s.height
		s.mode = .BGRA32
		s.has_dirty = false
		recreated = true
	}
	return recreated
}

@(private)
surface_release_cpu_buffers :: proc(d: ^Display, s: ^Surface) {
	if s.pixels != nil {
		delete(s.pixels, d.allocator)
		s.pixels = nil
	}
	if s.has_yuv444 {
		egfx.yuv444_destroy(&s.yuv444)
		s.has_yuv444 = false
	}
	s.has_dirty = false
}

display_create_surface :: proc(d: ^Display, surface_id: u16, width, height: int) {
	display_delete_surface(d, surface_id)
	if width <= 0 || height <= 0 {
		return
	}
	// Lazily allocate CPU shadow buffer and GPU texture on first draw so unused fallback
	// or direct-GPU NV12 surfaces don't waste ~32 MiB+ at 4K.
	d.surfaces[surface_id] = Surface {
		id     = surface_id,
		width  = width,
		height = height,
		mode   = .BGRA32,
	}
}

display_delete_surface :: proc(d: ^Display, surface_id: u16) {
	if s_val, ok := d.surfaces[surface_id]; ok {
		s := s_val
		if s.texture != nil {
			if surface_id != PRIMARY_FALLBACK_SURFACE_ID && s.mapped {
				// Keep the last visible surface texture stretched across the viewport during resize
				// until the newly created surface receives its first frame (prevents blackout flash).
				display_release_stale_texture(d)
				d.stale_texture = s.texture
				d.stale_native_pixbuf = s.native_pixbuf
				s.native_pixbuf = nil
				release_native_pixbuf_ptr(d, &s.prev_native_pixbuf)
				d.stale_w = min(s.width, s.tex_width)
				d.stale_h = min(s.height, s.tex_height)
			} else {
				sdl.DestroyTexture(s.texture)
				surface_release_native_pixbufs(d, &s)
			}
		} else {
			surface_release_native_pixbufs(d, &s)
		}
		if s.pixels != nil {
			delete(s.pixels, d.allocator)
		}
		if s.has_yuv444 {
			egfx.yuv444_destroy(&s.yuv444)
		}
		delete_key(&d.surfaces, surface_id)
	}
	// Release any per-surface RemoteFX Progressive encoding contexts and H.264 decoder sessions
	// (main + aux) so tile caches and VideoToolbox CVPixelBuffer IOSurface pools don't leak across resizes.
	egfx.rfx_progressive_delete_surface(&d.rfx_prog, surface_id)
	if d.video_decoder.vtable != nil && d.video_decoder.vtable.destroy_stream != nil {
		d.video_decoder.vtable.destroy_stream(d.video_decoder.ctx, (u32(surface_id) << 1) | 0)
		d.video_decoder.vtable.destroy_stream(d.video_decoder.ctx, (u32(surface_id) << 1) | 1)
	}
}

display_map_surface :: proc(d: ^Display, surface_id: u16, origin_x, origin_y: int, target_w := 0, target_h := 0) {
	if s, ok := &d.surfaces[surface_id]; ok {
		s.mapped = true
		s.origin_x = origin_x
		s.origin_y = origin_y
		s.target_width = target_w
		s.target_height = target_h
		d.dirty = true
		if surface_id != PRIMARY_FALLBACK_SURFACE_ID {
			display_delete_surface(d, PRIMARY_FALLBACK_SURFACE_ID)
		}
	}
}

display_solid_fill :: proc(d: ^Display, surface_id: u16, b, g, r: u8, rect: egfx.Rect16) {
	s, ok := &d.surfaces[surface_id]
	if !ok {
		return
	}
	s.consec_main_only = 0
	if surface_ensure_bgra(d, s) {
		surface_mark_dirty(s, 0, 0, s.width, s.height)
	}
	if s.pixels == nil {
		return
	}
	x0 := clamp(int(rect.left), 0, s.width)
	y0 := clamp(int(rect.top), 0, s.height)
	x1 := clamp(int(rect.right), 0, s.width)
	y1 := clamp(int(rect.bottom), 0, s.height)
	if x1 <= x0 || y1 <= y0 {
		return
	}

	for y in y0 ..< y1 {
		row := (y * s.width + x0) * 4
		for x in x0 ..< x1 {
			s.pixels[row + 0] = b
			s.pixels[row + 1] = g
			s.pixels[row + 2] = r
			s.pixels[row + 3] = 0xFF
			row += 4
		}
	}
	surface_mark_dirty(s, x0, y0, x1, y1)
	d.dirty = true
}

display_surface_to_surface :: proc(d: ^Display, s2s: egfx.Surface_To_Surface) {
	src, ok_src := &d.surfaces[s2s.src_surface_id]
	dst, ok_dst := &d.surfaces[s2s.dst_surface_id]
	if !ok_src || !ok_dst || src.pixels == nil || dst.pixels == nil || src.mode != .BGRA32 || dst.mode != .BGRA32 {
		return
	}
	sx0 := clamp(int(s2s.src_rect.left), 0, src.width)
	sy0 := clamp(int(s2s.src_rect.top), 0, src.height)
	sx1 := clamp(int(s2s.src_rect.right), 0, src.width)
	sy1 := clamp(int(s2s.src_rect.bottom), 0, src.height)
	sw := sx1 - sx0
	sh := sy1 - sy0
	if sw <= 0 || sh <= 0 {
		return
	}

	// Copy via temporary buffer so overlapping self-blits (src == dst) are safe.
	tmp := make([]u8, sw * sh * 4, context.temp_allocator)
	for row in 0 ..< sh {
		src_off := ((sy0 + row) * src.width + sx0) * 4
		copy(tmp[row * sw * 4:(row + 1) * sw * 4], src.pixels[src_off:src_off + sw * 4])
	}
	for pt in s2s.dst_points {
		display_update_rect_bgra(d, s2s.dst_surface_id, int(pt.x), int(pt.y), sw, sh, tmp, sw * 4, false)
	}
}

// Blit uncompressed 32-bpp BGRA/BGRX pixels into a surface rect.
display_update_rect_bgra :: proc(
	d: ^Display,
	surface_id: u16,
	x, y, w, h: int,
	src_pixels: []u8,
	src_stride: int,
	bottom_up := false,
) {
	s, ok := &d.surfaces[surface_id]
	if !ok || w <= 0 || h <= 0 {
		return
	}
	s.consec_main_only = 0
	if surface_ensure_bgra(d, s) {
		surface_mark_dirty(s, 0, 0, s.width, s.height)
	}
	if s.pixels == nil {
		return
	}

	copy_w := min(w, s.width - x)
	copy_h := min(h, s.height - y)
	if x < 0 || y < 0 || copy_w <= 0 || copy_h <= 0 {
		return
	}

	row_bytes := copy_w * 4
	for row in 0 ..< copy_h {
		src_y := (h - 1 - row) if bottom_up else row
		src_off := src_y * src_stride
		if src_off + row_bytes > len(src_pixels) {
			break
		}
		dst_off := ((y + row) * s.width + x) * 4
		copy(s.pixels[dst_off:dst_off + row_bytes], src_pixels[src_off:src_off + row_bytes])
	}

	surface_mark_dirty(s, x, y, x + copy_w, y + copy_h)
	d.dirty = true
}

// Wrap a hardware-decoded macOS CVPixelBuffer directly as a zero-copy Metal NV12 SDL_Texture.
// Eliminates both CPU NV12 pixel copies/scaling and SDL_LockTexture Metal staging buffers (0% CPU,
// 0 duplicate GPU texture allocation); GPU Metal sampler scales to any viewport size for free.
display_update_nv12_native :: proc(
	d: ^Display,
	surface_id: u16,
	width, height: int,
	pb: rawptr,
) -> bool {
	if d == nil || pb == nil || d.renderer == nil || d.video_decoder.vtable == nil ||
	   d.video_decoder.vtable.retain_native_pixbuf == nil || d.video_decoder.vtable.release_native_pixbuf == nil {
		return false
	}
	s, ok := &d.surfaces[surface_id]
	if !ok {
		return false
	}
	tex := create_metal_pixelbuffer_texture(d.renderer, width, height, pb)
	if tex == nil {
		return false
	}
	retained := d.video_decoder.vtable.retain_native_pixbuf(pb)
	if retained == nil {
		sdl.DestroyTexture(tex)
		return false
	}
	if s.texture != nil {
		sdl.DestroyTexture(s.texture)
	}
	// Keep previous frame's CVPixelBuffer alive one extra frame so any in-flight Metal draw completes safely.
	release_native_pixbuf_ptr(d, &s.prev_native_pixbuf)
	s.prev_native_pixbuf = s.native_pixbuf
	s.native_pixbuf = retained
	s.texture = tex
	s.tex_width = width
	s.tex_height = height
	s.mode = .NV12
	s.has_dirty = false
	d.dirty = true
	return true
}

// Blit a hardware-decoded NV12 frame into an SDL3 NV12 texture (zero CPU YUV->RGB conversion).
// Metal GPU bilinear sampling scales to the client viewport with 0% CPU overhead.
display_update_nv12 :: proc(
	d: ^Display,
	surface_id: u16,
	width, height: int,
	y_plane: []u8,
	y_pitch: int,
	uv_plane: []u8,
	uv_pitch: int,
) {
	s, ok := &d.surfaces[surface_id]
	if !ok {
		return
	}
	if s.mode != .NV12 || s.texture == nil || s.native_pixbuf != nil || s.tex_width != width || s.tex_height != height {
		if s.texture != nil {
			sdl.DestroyTexture(s.texture)
		}
		surface_release_native_pixbufs(d, s)
		s.texture = create_streaming_texture(d.renderer, .NV12, width, height, true)
		s.tex_width = width
		s.tex_height = height
		s.mode = .NV12
		s.has_dirty = false
	}
	if s.texture == nil {
		return
	}
	// Prefer LockTexture (linear staging buffer + GPU copy) to avoid Metal CPU texture compression.
	dst_ptr: rawptr
	dst_pitch_c: c.int
	if sdl.LockTexture(s.texture, nil, &dst_ptr, &dst_pitch_c) && dst_ptr != nil && int(dst_pitch_c) >= width {
		dst_pitch := int(dst_pitch_c)
		dst_bytes := ([^]u8)(dst_ptr)
		if y_pitch == dst_pitch {
			mem.copy(dst_bytes, raw_data(y_plane), height * dst_pitch)
		} else {
			for row in 0 ..< height {
				mem.copy(&dst_bytes[row * dst_pitch], &y_plane[row * y_pitch], width)
			}
		}
		uv_h := (height + 1) / 2
		uv_dst := dst_bytes[height * dst_pitch:]
		uv_row_bytes := ((width + 1) / 2) * 2
		if uv_pitch == dst_pitch {
			mem.copy(uv_dst, raw_data(uv_plane), uv_h * dst_pitch)
		} else {
			for row in 0 ..< uv_h {
				mem.copy(&uv_dst[row * dst_pitch], &uv_plane[row * uv_pitch], uv_row_bytes)
			}
		}
		sdl.UnlockTexture(s.texture)
		d.dirty = true
		return
	}
	_ = sdl.UpdateNVTexture(
		s.texture,
		nil,
		raw_data(y_plane),
		c.int(y_pitch),
		raw_data(uv_plane),
		c.int(uv_pitch),
	)
	d.dirty = true
}

// Blit a decoded YUV420P (IYUV) frame directly into an SDL2 IYUV texture (GPU YUV->RGB conversion).
display_update_yuv420p :: proc(
	d: ^Display,
	surface_id: u16,
	width, height: int,
	y_plane: []u8,
	y_pitch: int,
	u_plane: []u8,
	u_pitch: int,
	v_plane: []u8,
	v_pitch: int,
) {
	s, ok := &d.surfaces[surface_id]
	if !ok {
		return
	}
	if s.mode != .YUV420P || s.texture == nil || s.native_pixbuf != nil || s.tex_width != width || s.tex_height != height {
		if s.texture != nil {
			sdl.DestroyTexture(s.texture)
		}
		surface_release_native_pixbufs(d, s)
		s.texture = create_streaming_texture(d.renderer, .IYUV, width, height, true)
		s.tex_width = width
		s.tex_height = height
		s.mode = .YUV420P
	}
	_ = sdl.UpdateYUVTexture(
		s.texture,
		nil,
		raw_data(y_plane),
		c.int(y_pitch),
		raw_data(u_plane),
		c.int(u_pitch),
		raw_data(v_plane),
		c.int(v_pitch),
	)
	d.dirty = true
}

@(private)
decoded_frame_to_yuv420_view :: proc(f: Decoded_Frame) -> (v: egfx.Yuv420_View, ok: bool) {
	switch f.format {
	case .YUV420P:
		return egfx.Yuv420_View {
			width   = f.width,
			height  = f.height,
			is_nv12 = false,
			y_plane = f.y_plane,
			y_pitch = f.y_pitch,
			u_plane = f.u_plane,
			u_pitch = f.u_pitch,
			v_plane = f.v_plane,
			v_pitch = f.v_pitch,
		}, true
	case .NV12:
		return egfx.Yuv420_View {
			width    = f.width,
			height   = f.height,
			is_nv12  = true,
			y_plane  = f.y_plane,
			y_pitch  = f.y_pitch,
			uv_plane = f.uv_plane,
			uv_pitch = f.uv_pitch,
		}, true
	case .BGRA32:
		return v, false
	}
	return v, false
}

// Dispatch an EGFX WireToSurface1 command to uncompressed BGRA, AVC420, or full dual-stream AVC444/AVC444v2.
display_handle_wire_to_surface :: proc(d: ^Display, w2s: egfx.Wire_To_Surface_1) {
	w := int(w2s.dest_rect.right) - int(w2s.dest_rect.left)
	h := int(w2s.dest_rect.bottom) - int(w2s.dest_rect.top)
	switch w2s.codec_id {
	case egfx.CODEC_UNCOMPRESSED:
		d.last_gfx_codec = "EGFX Raw BGRA"
		display_update_rect_bgra(
			d,
			w2s.surface_id,
			int(w2s.dest_rect.left),
			int(w2s.dest_rect.top),
			w,
			h,
			w2s.bitmap_data,
			w * 4,
			false,
		)

	case egfx.CODEC_AVC420:
		d.last_gfx_codec = "EGFX AVC420"
		if d.video_decoder.vtable == nil || d.video_decoder.vtable.decode_h264 == nil {
			return
		}
		avc, err := egfx.decode_avc420_stream(w2s.bitmap_data, context.temp_allocator)
		if err != .None {
			return
		}
		stream_id := (u32(w2s.surface_id) << 1) | 0
		frame, ok := d.video_decoder.vtable.decode_h264(d.video_decoder.ctx, stream_id, avc.h264_annexb)
		if !ok {
			return
		}
		defer if d.video_decoder.vtable.release_frame != nil {
			d.video_decoder.vtable.release_frame(d.video_decoder.ctx, stream_id)
		}
		d.last_frame_format = frame.format
		d.has_video_frame = true
		switch frame.format {
		case .NV12:
			if !display_update_nv12_native(d, w2s.surface_id, frame.width, frame.height, frame.native_pixbuf) {
				display_update_nv12(d, w2s.surface_id, frame.width, frame.height, frame.y_plane, frame.y_pitch, frame.uv_plane, frame.uv_pitch)
			}
		case .YUV420P:
			display_update_yuv420p(d, w2s.surface_id, frame.width, frame.height, frame.y_plane, frame.y_pitch, frame.u_plane, frame.u_pitch, frame.v_plane, frame.v_pitch)
		case .BGRA32:
			display_update_rect_bgra(d, w2s.surface_id, 0, 0, frame.width, frame.height, frame.bgra, frame.stride, false)
		}

	case egfx.CODEC_AVC444, egfx.CODEC_AVC444V2:
		d.last_gfx_codec = "EGFX AVC444v2" if w2s.codec_id == egfx.CODEC_AVC444V2 else "EGFX AVC444"
		if d.video_decoder.vtable == nil || d.video_decoder.vtable.decode_h264 == nil {
			return
		}
		s, s_ok := &d.surfaces[w2s.surface_id]
		if !s_ok {
			return
		}

		avc444, err := egfx.decode_avc444_stream(w2s.bitmap_data, context.temp_allocator)
		if err != .None {
			return
		}

		// MS-RDPEGFX 2.2.4.5: Main (luma+4:2:0) and auxiliary (chroma residual) AVC444 views are
		// two independent H.264 bitstreams with separate reference picture buffers (DPBs).
		// Sharing one decoder context causes aux frames (left=U, right=V) to corrupt main's P-frames.
		main_stream_id := (u32(w2s.surface_id) << 1) | 0
		aux_stream_id  := (u32(w2s.surface_id) << 1) | 1

		// Fast path for continuous 4:2:0 video inside AVC444 (main-only frames, no aux chroma residual):
		// upload NV12/YUV420P directly to a GPU YUV texture so Metal converts YUV->RGB in hardware
		// with zero CPU YUV444 copying or BGRA conversion.
		if avc444.has_main && !avc444.has_aux {
			f_main, ok := d.video_decoder.vtable.decode_h264(d.video_decoder.ctx, main_stream_id, avc444.main_stream.h264_annexb)
			if !ok {
				return
			}
			defer if d.video_decoder.vtable.release_frame != nil {
				d.video_decoder.vtable.release_frame(d.video_decoder.ctx, main_stream_id)
			}
			d.last_frame_format = f_main.format
			d.has_video_frame = true
			s.consec_main_only += 1
			if (s.mode == .NV12 || s.mode == .YUV420P || s.consec_main_only >= 2) &&
			   f_main.width >= s.width && f_main.height >= s.height {
				// After sustained direct-GPU video (~0.5s), release unused ~55 MiB 4K CPU shadow buffers.
				if s.consec_main_only >= 15 {
					surface_release_cpu_buffers(d, s)
				}
				switch f_main.format {
				case .NV12:
					if !display_update_nv12_native(d, w2s.surface_id, f_main.width, f_main.height, f_main.native_pixbuf) {
						display_update_nv12(d, w2s.surface_id, f_main.width, f_main.height, f_main.y_plane, f_main.y_pitch, f_main.uv_plane, f_main.uv_pitch)
					}
					return
				case .YUV420P:
					display_update_yuv420p(d, w2s.surface_id, f_main.width, f_main.height, f_main.y_plane, f_main.y_pitch, f_main.u_plane, f_main.u_pitch, f_main.v_plane, f_main.v_pitch)
					return
				case .BGRA32:
				}
			}
			// Not yet in direct-GPU video mode: fall through to CPU AVC444 accumulator below.
			was_gpu_yuv := surface_ensure_bgra(d, s)
			if !s.has_yuv444 || s.yuv444.width != s.width || s.yuv444.height != s.height {
				if s.has_yuv444 {
					egfx.yuv444_destroy(&s.yuv444)
				}
				s.yuv444 = egfx.yuv444_init(s.width, s.height, d.allocator)
				s.has_yuv444 = true
				was_gpu_yuv = true
			}
			if view, v_ok := decoded_frame_to_yuv420_view(f_main); v_ok {
				full_rect := [1]egfx.Rect16{{left = 0, top = 0, right = u16(s.width), bottom = u16(s.height)}}
				regions := full_rect[:] if (was_gpu_yuv || len(avc444.main_stream.regions) == 0) else avc444.main_stream.regions[:]
				egfx.yuv444_apply_main_view(&s.yuv444, &view, regions)
				pitch := s.width * 4
				for r in regions {
					if x0, y0, rw, rh, r_ok := egfx.yuv444_to_bgra_rect(&s.yuv444, r, s.pixels, pitch, false); r_ok {
						surface_mark_dirty(s, x0, y0, x0 + rw, y0 + rh)
					}
				}
				d.dirty = true
			}
			return
		}

		// Aux chroma refinement present: exit direct-GPU video mode.
		s.consec_main_only = 0
		if s.mode != .BGRA32 && !avc444.has_main {
			// Standalone aux-only packet while displaying a direct GPU NV12 frame:
			// still decode aux to keep its H.264 DPB in sync (preventing -12909 on later aux P-frames),
			// while keeping the fresh GPU NV12 frame on screen until the next main frame refreshes s.yuv444.
			_, _ = d.video_decoder.vtable.decode_h264(d.video_decoder.ctx, aux_stream_id, avc444.aux_stream.h264_annexb)
			if d.video_decoder.vtable.release_frame != nil {
				d.video_decoder.vtable.release_frame(d.video_decoder.ctx, aux_stream_id)
			}
			return
		}

		// Ensure surface is in ARGB8888 mode and has a Yuv444_Frame accumulator matching surface size.
		was_gpu_yuv := surface_ensure_bgra(d, s)
		if !s.has_yuv444 || s.yuv444.width != s.width || s.yuv444.height != s.height {
			if s.has_yuv444 {
				egfx.yuv444_destroy(&s.yuv444)
			}
			s.yuv444 = egfx.yuv444_init(s.width, s.height, d.allocator)
			s.has_yuv444 = true
			was_gpu_yuv = true
		}

		layout := egfx.AVC444_Layout.V2 if w2s.codec_id == egfx.CODEC_AVC444V2 else egfx.AVC444_Layout.V1
		updated := false
		dirty_rects := make([dynamic]egfx.Rect16, 0, 16, context.temp_allocator)

		if avc444.has_main {
			if f_main, ok := d.video_decoder.vtable.decode_h264(d.video_decoder.ctx, main_stream_id, avc444.main_stream.h264_annexb); ok {
				defer if d.video_decoder.vtable.release_frame != nil {
					d.video_decoder.vtable.release_frame(d.video_decoder.ctx, main_stream_id)
				}
				d.last_frame_format = f_main.format
				d.has_video_frame = true
				if view, v_ok := decoded_frame_to_yuv420_view(f_main); v_ok {
					if was_gpu_yuv || len(avc444.main_stream.regions) == 0 {
						full := [1]egfx.Rect16{{left = 0, top = 0, right = u16(s.width), bottom = u16(s.height)}}
						egfx.yuv444_apply_main_view(&s.yuv444, &view, full[:])
						append(&dirty_rects, full[0])
					} else {
						regions := avc444.main_stream.regions[:]
						egfx.yuv444_apply_main_view(&s.yuv444, &view, regions)
						append(&dirty_rects, ..regions)
					}
					updated = true
				}
			}
		}

		if avc444.has_aux {
			if f_aux, ok := d.video_decoder.vtable.decode_h264(d.video_decoder.ctx, aux_stream_id, avc444.aux_stream.h264_annexb); ok {
				defer if d.video_decoder.vtable.release_frame != nil {
					d.video_decoder.vtable.release_frame(d.video_decoder.ctx, aux_stream_id)
				}
				if view, v_ok := decoded_frame_to_yuv420_view(f_aux); v_ok {
					regions := avc444.aux_stream.regions[:]
					if len(regions) == 0 {
						fallback := [1]egfx.Rect16{w2s.dest_rect}
						egfx.yuv444_apply_aux_view(&s.yuv444, layout, &view, fallback[:])
						append(&dirty_rects, w2s.dest_rect)
					} else {
						egfx.yuv444_apply_aux_view(&s.yuv444, layout, &view, regions)
						append(&dirty_rects, ..regions)
					}
					updated = true
				}
			}
		}

		if updated {
			pitch := s.width * 4
			// When only the main 4:2:0 view updated these rects (no aux chroma refinement),
			// each 2x2 block has uniform chroma so the reverse chroma filter is a mathematical no-op.
			apply_reverse_filter := avc444.has_aux
			for r, idx in dirty_rects {
				// Skip rects already covered by an earlier rect (main & aux streams often list identical regions).
				covered := false
				for j in 0 ..< idx {
					prev := dirty_rects[j]
					if prev.left <= r.left && prev.top <= r.top && prev.right >= r.right && prev.bottom >= r.bottom {
						covered = true
						break
					}
				}
				if covered {
					continue
				}
				if x0, y0, rw, rh, r_ok := egfx.yuv444_to_bgra_rect(&s.yuv444, r, s.pixels, pitch, apply_reverse_filter); r_ok {
					surface_mark_dirty(s, x0, y0, x0 + rw, y0 + rh)
				}
			}
			d.dirty = true
		}
	}
}

// Dispatch an EGFX WireToSurface2 command (MS-RDPEGFX 2.2.2.2 — RemoteFX Progressive).
display_handle_wire_to_surface_2 :: proc(d: ^Display, w2s: egfx.Wire_To_Surface_2) {
	if w2s.codec_id != egfx.CODEC_CAPROGRESSIVE {
		return
	}
	d.last_gfx_codec = "EGFX RFX Progressive"
	s, ok := &d.surfaces[w2s.surface_id]
	if !ok {
		return
	}
	s.consec_main_only = 0
	if surface_ensure_bgra(d, s) {
		surface_mark_dirty(s, 0, 0, s.width, s.height)
	}
	if s.pixels == nil {
		return
	}
	dirty_rect, has_dirty, dec_ok := egfx.rfx_progressive_decode(
		&d.rfx_prog,
		w2s.surface_id,
		w2s.codec_context_id,
		w2s.bitmap_data,
		s.pixels,
		s.width,
		s.height,
		s.width * 4,
	)
	if dec_ok && has_dirty {
		surface_mark_dirty(s, int(dirty_rect.left), int(dirty_rect.top), int(dirty_rect.right), int(dirty_rect.bottom))
		d.dirty = true
	}
}

// Free state for an EGFX encoding context (MS-RDPEGFX 2.2.2.3).
display_delete_encoding_context :: proc(d: ^Display, dec: egfx.Delete_Encoding_Context) {
	egfx.rfx_progressive_delete_context(&d.rfx_prog, dec.surface_id, dec.codec_context_id)
}

// Mark display dirty (actual presentation is performed per-window via window_host_present).
display_present :: proc(d: ^Display) {
	d.dirty = true
}

// ============================================================================
// SDL3 Input -> RDP Fast-Path Input & App Shortcuts
// ============================================================================

Shortcut_Kind :: enum {
	None,
	Toggle_Fullscreen,
	Toggle_Grab,
	New_Tab,
	New_Window,
	Detach_Tab,
	Close_Tab,
	Prev_Tab,
	Next_Tab,
	Select_Tab,
	Toggle_Clipboard,
	Toggle_Diag,
}

App_Event_Kind :: enum {
	None,
	Quit_All,
	Window_Close,
	Window_Resized,
	Window_Focus_Gained,
	Window_Focus_Lost,
	Clipboard_Update,
	Shortcut,
	Tab_Bar_Click,
	RDP_Packet,
}

App_Event :: struct {
	kind:       App_Event_Kind,
	window_id:  sdl.WindowID,
	shortcut:   Shortcut_Kind,
	tab_index:  int, // For Shortcut.Select_Tab
	new_w:      int,
	new_h:      int,
	mouse_x:    int,
	mouse_y:    int,
	packet:     []u8,
}

display_get_clipboard_text :: proc(allocator := context.temp_allocator) -> (text: string, ok: bool) {
	if !sdl.HasClipboardText() {
		return "", false
	}
	raw := sdl.GetClipboardText()
	if raw == nil {
		return "", false
	}
	defer sdl.free(rawptr(raw))
	s := string(cstring(raw))
	if len(s) == 0 {
		return "", false
	}
	return strings.clone(s, allocator), true
}

display_set_clipboard_text :: proc(text: string) {
	cstr := strings.clone_to_cstring(text, context.temp_allocator)
	_ = sdl.SetClipboardText(cstr)
}

// Map SDL3 scancodes to PS/2 Set 1 (XT) scancodes + extended flag.
sdl_scancode_to_rdp :: proc(sc: sdl.Scancode) -> (code: u8, extended: bool, ok: bool) {
	#partial switch sc {
	case .ESCAPE:         return 0x01, false, true
	case ._1:             return 0x02, false, true
	case ._2:             return 0x03, false, true
	case ._3:             return 0x04, false, true
	case ._4:             return 0x05, false, true
	case ._5:             return 0x06, false, true
	case ._6:             return 0x07, false, true
	case ._7:             return 0x08, false, true
	case ._8:             return 0x09, false, true
	case ._9:             return 0x0A, false, true
	case ._0:             return 0x0B, false, true
	case .MINUS:          return 0x0C, false, true
	case .EQUALS:         return 0x0D, false, true
	case .BACKSPACE:      return 0x0E, false, true
	case .TAB:            return 0x0F, false, true
	case .Q:              return 0x10, false, true
	case .W:              return 0x11, false, true
	case .E:              return 0x12, false, true
	case .R:              return 0x13, false, true
	case .T:              return 0x14, false, true
	case .Y:              return 0x15, false, true
	case .U:              return 0x16, false, true
	case .I:              return 0x17, false, true
	case .O:              return 0x18, false, true
	case .P:              return 0x19, false, true
	case .LEFTBRACKET:    return 0x1A, false, true
	case .RIGHTBRACKET:   return 0x1B, false, true
	case .RETURN:         return 0x1C, false, true
	case .LCTRL:          return 0x1D, false, true
	case .A:              return 0x1E, false, true
	case .S:              return 0x1F, false, true
	case .D:              return 0x20, false, true
	case .F:              return 0x21, false, true
	case .G:              return 0x22, false, true
	case .H:              return 0x23, false, true
	case .J:              return 0x24, false, true
	case .K:              return 0x25, false, true
	case .L:              return 0x26, false, true
	case .SEMICOLON:      return 0x27, false, true
	case .APOSTROPHE:     return 0x28, false, true
	case .GRAVE:          return 0x29, false, true
	case .LSHIFT:         return 0x2A, false, true
	case .BACKSLASH:      return 0x2B, false, true
	case .Z:              return 0x2C, false, true
	case .X:              return 0x2D, false, true
	case .C:              return 0x2E, false, true
	case .V:              return 0x2F, false, true
	case .B:              return 0x30, false, true
	case .N:              return 0x31, false, true
	case .M:              return 0x32, false, true
	case .COMMA:          return 0x33, false, true
	case .PERIOD:         return 0x34, false, true
	case .SLASH:          return 0x35, false, true
	case .RSHIFT:         return 0x36, false, true
	case .KP_MULTIPLY:    return 0x37, false, true
	case .LALT:           return 0x38, false, true
	case .SPACE:          return 0x39, false, true
	case .CAPSLOCK:       return 0x3A, false, true
	case .F1:             return 0x3B, false, true
	case .F2:             return 0x3C, false, true
	case .F3:             return 0x3D, false, true
	case .F4:             return 0x3E, false, true
	case .F5:             return 0x3F, false, true
	case .F6:             return 0x40, false, true
	case .F7:             return 0x41, false, true
	case .F8:             return 0x42, false, true
	case .F9:             return 0x43, false, true
	case .F10:            return 0x44, false, true
	case .NUMLOCKCLEAR:   return 0x45, false, true
	case .SCROLLLOCK:     return 0x46, false, true
	case .KP_7:           return 0x47, false, true
	case .KP_8:           return 0x48, false, true
	case .KP_9:           return 0x49, false, true
	case .KP_MINUS:       return 0x4A, false, true
	case .KP_4:           return 0x4B, false, true
	case .KP_5:           return 0x4C, false, true
	case .KP_6:           return 0x4D, false, true
	case .KP_PLUS:        return 0x4E, false, true
	case .KP_1:           return 0x4F, false, true
	case .KP_2:           return 0x50, false, true
	case .KP_3:           return 0x51, false, true
	case .KP_0:           return 0x52, false, true
	case .KP_PERIOD:      return 0x53, false, true
	case .NONUSBACKSLASH: return 0x56, false, true
	case .F11:            return 0x57, false, true
	case .F12:            return 0x58, false, true
	// Extended scancodes (E0 prefix)
	case .KP_ENTER:       return 0x1C, true, true
	case .RCTRL:          return 0x1D, true, true
	case .KP_DIVIDE:      return 0x35, true, true
	case .PRINTSCREEN:    return 0x37, true, true
	case .RALT:           return 0x38, true, true
	case .HOME:           return 0x47, true, true
	case .UP:             return 0x48, true, true
	case .PAGEUP:         return 0x49, true, true
	case .LEFT:           return 0x4B, true, true
	case .RIGHT:          return 0x4D, true, true
	case .END:            return 0x4F, true, true
	case .DOWN:           return 0x50, true, true
	case .PAGEDOWN:       return 0x51, true, true
	case .INSERT:         return 0x52, true, true
	case .DELETE:         return 0x53, true, true
	case .LGUI:           return 0x5B, true, true
	case .RGUI:           return 0x5C, true, true
	case .APPLICATION:    return 0x5D, true, true
	case .MUTE:           return 0x20, true, true
	case .VOLUMEDOWN:     return 0x2E, true, true
	case .VOLUMEUP:       return 0x30, true, true
	}
	return 0, false, false
}

// Generate Fast-Path key-release PDUs for all currently held keys (prevents stuck modifiers on tab switch/focus loss).
display_release_all_keys :: proc(d: ^Display, allocator := context.temp_allocator) -> [dynamic][]u8 {
	pkts := make([dynamic][]u8, 0, len(d.pressed_keys), allocator)
	for packed, held in d.pressed_keys {
		if !held {
			continue
		}
		sc := u8(packed & 0xFF)
		ext := (packed >> 8) != 0
		flags := pdu.FASTPATH_INPUT_KBDFLAGS_RELEASE
		if ext {
			flags |= pdu.FASTPATH_INPUT_KBDFLAGS_EXTENDED
		}
		append(&pkts, pdu.encode_fast_path_key_event(sc, flags, allocator))
	}
	clear(&d.pressed_keys)
	return pkts
}

Raw_Event :: sdl.Event

@(private)
g_ui_wake_event_type: u32 = 0
@(private)
g_ui_wake_pending: bool = false

@(private)
ui_wake_register_event :: proc() {
	if intrinsics.atomic_load(&g_ui_wake_event_type) != 0 {
		return
	}
	ev_type := sdl.RegisterEvents(1)
	if ev_type != 0 && ev_type != max(u32) {
		intrinsics.atomic_store(&g_ui_wake_event_type, ev_type)
		intrinsics.atomic_store(&g_ui_wake_pending, false)
	}
}

@(private)
ui_wake_reset_event :: proc() {
	intrinsics.atomic_store(&g_ui_wake_event_type, 0)
	intrinsics.atomic_store(&g_ui_wake_pending, false)
}

// Thread-safe coalesced wakeup for the main SDL event loop (safe from worker threads & C callbacks).
wake_ui_loop :: proc "c" () {
	ev_type := intrinsics.atomic_load(&g_ui_wake_event_type)
	if ev_type == 0 {
		return
	}
	if !intrinsics.atomic_exchange(&g_ui_wake_pending, true) {
		ev: sdl.Event
		ev.type = sdl.EventType(ev_type)
		_ = sdl.PushEvent(&ev)
	}
}

clear_ui_wake_pending :: proc() {
	intrinsics.atomic_store(&g_ui_wake_pending, false)
}

is_ui_wake_event :: proc(ev: ^sdl.Event) -> bool {
	if ev == nil {
		return false
	}
	ev_type := intrinsics.atomic_load(&g_ui_wake_event_type)
	return ev_type != 0 && u32(ev.type) == ev_type
}

poll_raw_event :: proc() -> (ev: sdl.Event, ok: bool) {
	// Assign ok first: in `return ev, f(&ev)` the compiler copies ev before the call.
	ok = sdl.PollEvent(&ev)
	return
}

wait_raw_event :: proc(timeout_ms: i32) -> (ev: sdl.Event, ok: bool) {
	ok = sdl.WaitEventTimeout(&ev, timeout_ms)
	return
}

event_window_id :: proc(ev: ^sdl.Event) -> sdl.WindowID {
	#partial switch ev.type {
	case .WINDOW_CLOSE_REQUESTED, .WINDOW_RESIZED, .WINDOW_PIXEL_SIZE_CHANGED,
	     .WINDOW_DISPLAY_SCALE_CHANGED, .WINDOW_FOCUS_GAINED, .WINDOW_FOCUS_LOST,
	     .WINDOW_EXPOSED, .WINDOW_MOUSE_ENTER, .WINDOW_MOUSE_LEAVE:
		return ev.window.windowID
	case .KEY_DOWN, .KEY_UP:
		return ev.key.windowID
	case .MOUSE_MOTION:
		return ev.motion.windowID
	case .MOUSE_BUTTON_DOWN, .MOUSE_BUTTON_UP:
		return ev.button.windowID
	case .MOUSE_WHEEL:
		return ev.wheel.windowID
	}
	return 0
}

// Translate an SDL3 event targeted at a specific Window_Host + active Display into an App_Event.
translate_window_event :: proc(ev: ^sdl.Event, w: ^Window_Host, d: ^Display) -> App_Event {
	out := App_Event{window_id = event_window_id(ev)}

	#partial switch ev.type {
	case .QUIT:
		out.kind = .Quit_All
		return out

	case .WINDOW_CLOSE_REQUESTED:
		out.kind = .Window_Close
		return out

	case .CLIPBOARD_UPDATE:
		out.kind = .Clipboard_Update
		return out

	case .WINDOW_FOCUS_GAINED:
		out.kind = .Window_Focus_Gained
		return out

	case .WINDOW_FOCUS_LOST:
		out.kind = .Window_Focus_Lost
		return out

	case .WINDOW_EXPOSED:
		if d != nil {
			d.dirty = true
		}
		if w != nil {
			w.tab_bar_dirty = true
		}
		return out

	case .WINDOW_RESIZED:
		nw := int(ev.window.data1)
		nh := int(ev.window.data2)
		if nw >= 200 && nh >= 200 {
			out.kind = .Window_Resized
			out.new_w = nw
			out.new_h = nh
		}
		return out

	case .WINDOW_PIXEL_SIZE_CHANGED, .WINDOW_DISPLAY_SCALE_CHANGED:
		// data1/data2 are physical pixels on HiDPI/Retina displays; refresh logical size & HiDPI textures,
		// and notify the app loop so active HiDPI RDP sessions can adapt scale/resolution when moving monitors.
		window_host_refresh_metrics(w, d)
		if w != nil && w.win_w >= 200 && w.win_h >= 200 {
			out.kind = .Window_Resized
			out.new_w = w.win_w
			out.new_h = w.win_h
		}
		return out

	case .KEY_DOWN:
		if w != nil && w.menu_open && ev.key.scancode == .ESCAPE {
			window_host_close_menu(w, d)
			return out
		}
		mod := ev.key.mod
		ctrl := (mod & sdl.KMOD_CTRL) != {}
		alt := (mod & sdl.KMOD_ALT) != {}
		gui := (mod & sdl.KMOD_GUI) != {}

		// Local client shortcuts: Ctrl+Alt+<key> (and Cmd+Ctrl+F on macOS for fullscreen).
		if ctrl && gui && ev.key.scancode == .F {
			out.kind = .Shortcut
			out.shortcut = .Toggle_Fullscreen
			return out
		}
		if ctrl && alt {
			#partial switch ev.key.scancode {
			case .RETURN, .KP_ENTER:
				out.kind = .Shortcut; out.shortcut = .Toggle_Fullscreen; return out
			case .G:
				out.kind = .Shortcut; out.shortcut = .Toggle_Grab; return out
			case .C:
				out.kind = .Shortcut; out.shortcut = .Toggle_Clipboard; return out
			case .I:
				out.kind = .Shortcut; out.shortcut = .Toggle_Diag; return out
			case .T:
				out.kind = .Shortcut; out.shortcut = .New_Tab; return out
			case .N:
				out.kind = .Shortcut; out.shortcut = .New_Window; return out
			case .D:
				out.kind = .Shortcut; out.shortcut = .Detach_Tab; return out
			case .W:
				out.kind = .Shortcut; out.shortcut = .Close_Tab; return out
			case .LEFT:
				out.kind = .Shortcut; out.shortcut = .Prev_Tab; return out
			case .RIGHT:
				out.kind = .Shortcut; out.shortcut = .Next_Tab; return out
			case ._1: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 0; return out
			case ._2: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 1; return out
			case ._3: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 2; return out
			case ._4: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 3; return out
			case ._5: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 4; return out
			case ._6: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 5; return out
			case ._7: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 6; return out
			case ._8: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 7; return out
			case ._9: out.kind = .Shortcut; out.shortcut = .Select_Tab; out.tab_index = 8; return out
			}
		}

		if d != nil {
			sc, ext, ok := sdl_scancode_to_rdp(ev.key.scancode)
			if ok {
				packed := (u16(1 if ext else 0) << 8) | u16(sc)
				d.pressed_keys[packed] = true
				flags: u8 = pdu.FASTPATH_INPUT_KBDFLAGS_EXTENDED if ext else 0
				out.kind = .RDP_Packet
				out.packet = pdu.encode_fast_path_key_event(sc, flags, context.temp_allocator)
			}
		}
		return out

	case .KEY_UP:
		if d != nil {
			sc, ext, ok := sdl_scancode_to_rdp(ev.key.scancode)
			if ok {
				packed := (u16(1 if ext else 0) << 8) | u16(sc)
				delete_key(&d.pressed_keys, packed)
				flags := pdu.FASTPATH_INPUT_KBDFLAGS_RELEASE
				if ext {
					flags |= pdu.FASTPATH_INPUT_KBDFLAGS_EXTENDED
				}
				out.kind = .RDP_Packet
				out.packet = pdu.encode_fast_path_key_event(sc, flags, context.temp_allocator)
			}
		}
		return out

	case .MOUSE_MOTION:
		if w != nil && d != nil {
			window_host_update_fullscreen_hover(w, d, int(ev.motion.y))
			if w.menu_open {
				w.hover_in_bar = true
				if d.default_cursor != nil {
					_ = sdl.SetCursor(d.default_cursor)
					_ = sdl.ShowCursor()
				}
				return out
			}
			if rx, ry, in_rdp := window_host_map_mouse(w, d, ev.motion.x, ev.motion.y); in_rdp {
				if w.hover_in_bar {
					w.hover_in_bar = false
					display_restore_cursor(d)
				}
				d.last_mouse_x = rx
				d.last_mouse_y = ry
				out.kind = .RDP_Packet
				out.packet = pdu.encode_fast_path_mouse_event(pdu.PTRFLAGS_MOVE, rx, ry, context.temp_allocator)
			} else {
				w.hover_in_bar = true
				if d.default_cursor != nil {
					// Restore default pointer while hovering over the tab bar or fullscreen hover bar.
					_ = sdl.SetCursor(d.default_cursor)
					_ = sdl.ShowCursor()
				}
			}
		}
		return out

	case .MOUSE_BUTTON_DOWN, .MOUSE_BUTTON_UP:
		bar_limit := window_host_bar_visible_h(w) + (RECONNECT_BANNER_HEIGHT if (w != nil && w.banner_visible) else 0)
		if w != nil && (w.menu_open || int(ev.button.y) < bar_limit) {
			if ev.type == .MOUSE_BUTTON_DOWN && ev.button.button == sdl.BUTTON_LEFT {
				out.kind = .Tab_Bar_Click
				out.mouse_x = int(ev.button.x)
				out.mouse_y = int(ev.button.y)
			}
			return out
		}
		if w != nil && d != nil {
			flags: u16 = pdu.PTRFLAGS_DOWN if ev.type == .MOUSE_BUTTON_DOWN else 0
			switch ev.button.button {
			case sdl.BUTTON_LEFT:   flags |= pdu.PTRFLAGS_BUTTON1
			case sdl.BUTTON_RIGHT:  flags |= pdu.PTRFLAGS_BUTTON2
			case sdl.BUTTON_MIDDLE: flags |= pdu.PTRFLAGS_BUTTON3
			}
			if (flags & 0x7000) != 0 {
				if rx, ry, in_rdp := window_host_map_mouse(w, d, ev.button.x, ev.button.y); in_rdp {
					d.last_mouse_x = rx
					d.last_mouse_y = ry
					out.kind = .RDP_Packet
					out.packet = pdu.encode_fast_path_mouse_event(flags, rx, ry, context.temp_allocator)
				}
			}
		}
		return out

	case .MOUSE_WHEEL:
		if w != nil && w.hover_in_bar {
			return out
		}
		if d != nil {
			if ev.wheel.y != 0 {
				delta := clamp(int(ev.wheel.y * 120.0), -255, 255)
				if delta != 0 {
					flags := pdu.PTRFLAGS_WHEEL
					if delta < 0 {
						flags |= pdu.PTRFLAGS_WHEEL_NEGATIVE | u16(512 + delta)
					} else {
						flags |= u16(delta)
					}
					out.kind = .RDP_Packet
					out.packet = pdu.encode_fast_path_mouse_event(flags, d.last_mouse_x, d.last_mouse_y, context.temp_allocator)
				}
			} else if ev.wheel.x != 0 {
				delta := clamp(int(ev.wheel.x * 120.0), -255, 255)
				if delta != 0 {
					flags := pdu.PTRFLAGS_HWHEEL
					if delta < 0 {
						flags |= pdu.PTRFLAGS_WHEEL_NEGATIVE | u16(512 + delta)
					} else {
						flags |= u16(delta)
					}
					out.kind = .RDP_Packet
					out.packet = pdu.encode_fast_path_mouse_event(flags, d.last_mouse_x, d.last_mouse_y, context.temp_allocator)
				}
			}
		}
		return out
	}

	return out
}
