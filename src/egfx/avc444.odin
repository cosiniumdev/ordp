package egfx

import "base:intrinsics"
import "core:mem"
import "core:simd"

// MS-RDPEGFX 3.3.8.3 AVC444 & AVC444v2 YUV 4:4:4 chroma reconstruction and color conversion.
// Ported from IronRDP's crates/ironrdp-egfx/src/avc444.rs.

AVC444_MACROBLOCK               :: 16
AVC444_REVERSE_FILTER_THRESHOLD :: 30

AVC444_Layout :: enum {
	V1, // CODEC_AVC444 (0x000E)
	V2, // CODEC_AVC444V2 (0x000F)
}

// Lightweight view into a decoded 4:2:0 frame (either YUV420P 3-plane or NV12 2-plane).
Yuv420_View :: struct {
	width:    int,
	height:   int,
	is_nv12:  bool,
	y_plane:  []u8,
	y_pitch:  int,
	u_plane:  []u8,
	u_pitch:  int,
	v_plane:  []u8,
	v_pitch:  int,
	uv_plane: []u8,
	uv_pitch: int,
}

Yuv444_Frame :: struct {
	width:     int,
	height:    int,
	stride:    int, // width rounded up to multiple of 16
	rows:      int, // height rounded up to multiple of 16
	y:         []u8,
	u:         []u8,
	v:         []u8,
	allocator: mem.Allocator,
}

@(private)
align_up_16 :: #force_inline proc(v: int) -> int {
	return (v + 15) & ~int(15)
}

yuv444_init :: proc(width, height: int, allocator := context.allocator) -> Yuv444_Frame {
	stride := align_up_16(width)
	rows := align_up_16(height)
	sz := stride * rows
	f := Yuv444_Frame {
		width     = width,
		height    = height,
		stride    = stride,
		rows      = rows,
		y         = make([]u8, sz, allocator),
		u         = make([]u8, sz, allocator),
		v         = make([]u8, sz, allocator),
		allocator = allocator,
	}
	for i in 0 ..< sz {
		f.u[i] = 128
		f.v[i] = 128
	}
	return f
}

yuv444_destroy :: proc(f: ^Yuv444_Frame) {
	if f.y != nil {
		delete(f.y, f.allocator)
		f.y = nil
	}
	if f.u != nil {
		delete(f.u, f.allocator)
		f.u = nil
	}
	if f.v != nil {
		delete(f.v, f.allocator)
		f.v = nil
	}
	f.width = 0
	f.height = 0
	f.stride = 0
	f.rows = 0
}

@(private)
yuv420_get_uv :: #force_inline proc(v: ^Yuv420_View, half_row, half_col: int) -> (u_val, v_val: u8, ok: bool) {
	if v.is_nv12 {
		off := half_row * v.uv_pitch + half_col * 2
		if off < 0 || off + 1 >= len(v.uv_plane) {
			return 128, 128, false
		}
		return v.uv_plane[off], v.uv_plane[off + 1], true
	}
	u_off := half_row * v.u_pitch + half_col
	v_off := half_row * v.v_pitch + half_col
	if u_off < 0 || u_off >= len(v.u_plane) || v_off < 0 || v_off >= len(v.v_plane) {
		return 128, 128, false
	}
	return v.u_plane[u_off], v.v_plane[v_off], true
}

@(private)
yuv420_luma_row :: #force_inline proc(v: ^Yuv420_View, row: int) -> ([]u8, bool) {
	if row < 0 || row >= v.height {
		return nil, false
	}
	off := row * v.y_pitch
	if off + v.width > len(v.y_plane) {
		return nil, false
	}
	return v.y_plane[off:off + v.width], true
}

@(private)
chroma_block_area :: proc(f: ^Yuv444_Frame, rect: Rect16) -> (left, top, right, bottom: int, ok: bool) {
	left = int(rect.left) & ~int(1)
	top = int(rect.top) & ~int(1)
	right = (min(int(rect.right), f.width) + 1) & ~int(1)
	bottom = (min(int(rect.bottom), f.height) + 1) & ~int(1)
	if left < right && top < bottom && right <= f.stride && bottom <= f.rows {
		return left, top, right, bottom, true
	}
	return 0, 0, 0, 0, false
}

// Apply the main (luma + 4:2:0 subsampled chroma) H.264 view to `rects`.
yuv444_apply_main_view :: proc(f: ^Yuv444_Frame, view: ^Yuv420_View, rects: []Rect16) {
	for rect in rects {
		left, top, right, bottom, ok := chroma_block_area(f, rect)
		if !ok {
			continue
		}
		luma_top := int(rect.top)
		luma_bottom := min(int(rect.bottom), f.height)
		luma_left := int(rect.left)

		for row in top ..< bottom {
			luma_row, l_ok := yuv420_luma_row(view, row)
			if !l_ok {
				break
			}
			line := row * f.stride
			r_end := min(right, len(luma_row))
			if r_end <= left {
				break
			}
			luma_right := min(r_end, int(rect.right))
			if row >= luma_top && row < luma_bottom && luma_left < luma_right {
				copy(f.y[line + luma_left:line + luma_right], luma_row[luma_left:luma_right])
			}

			half_row := row >> 1
			// Process 2 horizontal pixels per chroma sample with hoisted bounds checks.
			if view.is_nv12 {
				uv_base := half_row * view.uv_pitch
				if uv_base < 0 || uv_base >= len(view.uv_plane) {
					continue
				}
				max_pairs := (len(view.uv_plane) - uv_base) >> 1
				col_limit := min(r_end, max_pairs << 1)
				pair_end := col_limit & ~int(1)
				#no_bounds_check for col := left; col < pair_end; col += 2 {
					off := uv_base + col
					u_val := view.uv_plane[off]
					v_val := view.uv_plane[off + 1]
					f.u[line + col] = u_val
					f.u[line + col + 1] = u_val
					f.v[line + col] = v_val
					f.v[line + col + 1] = v_val
				}
				if pair_end < col_limit {
					off := uv_base + (pair_end >> 1) * 2
					if off + 1 < len(view.uv_plane) {
						f.u[line + pair_end] = view.uv_plane[off]
						f.v[line + pair_end] = view.uv_plane[off + 1]
					}
				}
			} else {
				u_base := half_row * view.u_pitch
				v_base := half_row * view.v_pitch
				if u_base < 0 || v_base < 0 || u_base >= len(view.u_plane) || v_base >= len(view.v_plane) {
					continue
				}
				max_pairs := min(len(view.u_plane) - u_base, len(view.v_plane) - v_base)
				col_limit := min(r_end, max_pairs << 1)
				pair_end := col_limit & ~int(1)
				#no_bounds_check for col := left; col < pair_end; col += 2 {
					hc := col >> 1
					u_val := view.u_plane[u_base + hc]
					v_val := view.v_plane[v_base + hc]
					f.u[line + col] = u_val
					f.u[line + col + 1] = u_val
					f.v[line + col] = v_val
					f.v[line + col + 1] = v_val
				}
				if pair_end < col_limit {
					hc := pair_end >> 1
					if u_base + hc < len(view.u_plane) && v_base + hc < len(view.v_plane) {
						f.u[line + pair_end] = view.u_plane[u_base + hc]
						f.v[line + pair_end] = view.v_plane[v_base + hc]
					}
				}
			}
		}
	}
}

// Apply the auxiliary (chroma 4:4:4 residual) H.264 view to `rects`.
yuv444_apply_aux_view :: proc(f: ^Yuv444_Frame, layout: AVC444_Layout, view: ^Yuv420_View, rects: []Rect16) {
	for rect in rects {
		left, top, right, bottom, ok := chroma_block_area(f, rect)
		if !ok {
			continue
		}
		switch layout {
		case .V1:
			apply_aux_v1(f, view, left, top, right, bottom)
		case .V2:
			apply_aux_v2(f, view, left, top, right, bottom)
		}
	}
}

@(private)
apply_aux_v1 :: proc(f: ^Yuv444_Frame, view: ^Yuv420_View, left, top, right, bottom: int) {
	for row in top ..< bottom {
		line := row * f.stride
		if (row & 1) == 1 {
			// B4 & B5: odd rows come from auxiliary luma (first 8 rows of MB = U, next 8 = V)
			u_row := row - (row % AVC444_MACROBLOCK) + (row % AVC444_MACROBLOCK) / 2
			u_src, u_ok := yuv420_luma_row(view, u_row)
			v_src, v_ok := yuv420_luma_row(view, u_row + AVC444_MACROBLOCK / 2)
			if !u_ok || !v_ok {
				continue
			}
			r_end := min(right, len(u_src))
			if r_end <= left {
				continue
			}
			copy(f.u[line + left:line + r_end], u_src[left:r_end])
			copy(f.v[line + left:line + r_end], v_src[left:r_end])
		} else {
			// B6 & B7: odd columns of even rows from auxiliary U/V planes
			half_row := row >> 1
			for col := left + 1; col < right; col += 2 {
				u_val, v_val, uv_ok := yuv420_get_uv(view, half_row, col >> 1)
				if !uv_ok {
					break
				}
				f.u[line + col] = u_val
				f.v[line + col] = v_val
			}
		}
	}
}

@(private)
apply_aux_v2 :: proc(f: ^Yuv444_Frame, view: ^Yuv420_View, left, top, right, bottom: int) {
	view_w := align_up_16(view.width)
	half_w := view_w / 2
	quarter_w := half_w / 2

	for row in top ..< bottom {
		line := row * f.stride
		// B4 & B5: odd columns from auxiliary luma (left half = U, right half = V)
		if luma, l_ok := yuv420_luma_row(view, row); l_ok {
			for col := left + 1; col < right; col += 2 {
				u_idx := col >> 1
				v_idx := half_w + u_idx
				if v_idx >= len(luma) {
					break
				}
				f.u[line + col] = luma[u_idx]
				f.v[line + col] = luma[v_idx]
			}
		}
		if (row & 1) == 0 {
			continue
		}
		// B6..B9: even columns of odd rows; col%4==0 from aux U plane, col%4==2 from aux V plane
		half_row := row >> 1
		if view.is_nv12 {
			// In NV12, U is at even bytes (idx*2) and V is at odd bytes (idx*2 + 1) of uv_plane.
			row_off := half_row * view.uv_pitch
			for col := left; col < right; col += 2 {
				q := col >> 2
				if (col & 3) == 0 {
					u_off := row_off + q * 2
					v_off := row_off + (quarter_w + q) * 2
					if v_off >= len(view.uv_plane) {
						break
					}
					f.u[line + col] = view.uv_plane[u_off]
					f.v[line + col] = view.uv_plane[v_off]
				} else {
					u_off := row_off + q * 2 + 1
					v_off := row_off + (quarter_w + q) * 2 + 1
					if v_off >= len(view.uv_plane) {
						break
					}
					f.u[line + col] = view.uv_plane[u_off]
					f.v[line + col] = view.uv_plane[v_off]
				}
			}
		} else {
			u_base := half_row * view.u_pitch
			v_base := half_row * view.v_pitch
			for col := left; col < right; col += 2 {
				q := col >> 2
				if (col & 3) == 0 {
					if u_base + quarter_w + q >= len(view.u_plane) {
						break
					}
					f.u[line + col] = view.u_plane[u_base + q]
					f.v[line + col] = view.u_plane[u_base + quarter_w + q]
				} else {
					if v_base + quarter_w + q >= len(view.v_plane) {
						break
					}
					f.u[line + col] = view.v_plane[v_base + q]
					f.v[line + col] = view.v_plane[v_base + quarter_w + q]
				}
			}
		}
	}
}

@(private)
clamp_u8 :: #force_inline proc(v: i32) -> u8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return u8(v)
}

@(private)
reverse_filter :: #force_inline proc(avg, right, below, diag: u8) -> u8 {
	rev := clamp_u8(4 * i32(avg) - i32(right) - i32(below) - i32(diag))
	diff := i32(rev) - i32(avg)
	if diff < 0 {
		diff = -diff
	}
	if diff < AVC444_REVERSE_FILTER_THRESHOLD {
		return avg
	}
	return rev
}

// MS-RDPEGFX 3.3.8.3.1 BT.709 full-range YUV -> BGRA32 (B, G, R, 0xFF).
@(private)
write_yuv_to_bgra :: #force_inline proc(dst: []u8, off: int, y, u, v: u8) {
	luma := 256 * i32(y)
	uu := i32(u) - 128
	vv := i32(v) - 128
	#no_bounds_check {
		dst[off + 0] = clamp_u8((luma + 475 * uu) >> 8) // B
		dst[off + 1] = clamp_u8((luma - 48 * uu - 120 * vv) >> 8) // G
		dst[off + 2] = clamp_u8((luma + 403 * vv) >> 8) // R
		dst[off + 3] = 0xFF // A
	}
}

// Vectorized 4-pixel BT.709 full-range YUV -> BGRA32 conversion (little-endian).
@(private)
write_yuv4_to_bgra :: #force_inline proc(dst: []u8, off: int, y4, u4, v4: #simd[4]i32) {
	ZERO  :: #simd[4]i32{0, 0, 0, 0}
	MAX_C :: #simd[4]i32{255, 255, 255, 255}
	BIAS  :: #simd[4]i32{128, 128, 128, 128}
	ALPHA :: #simd[4]u32{0xFF000000, 0xFF000000, 0xFF000000, 0xFF000000}

	luma := simd.shl(y4, #simd[4]u32{8, 8, 8, 8})
	uu := u4 - BIAS
	vv := v4 - BIAS
	b := simd.clamp(simd.shr(luma + uu * 475, #simd[4]u32{8, 8, 8, 8}), ZERO, MAX_C)
	g := simd.clamp(simd.shr(luma - uu * 48 - vv * 120, #simd[4]u32{8, 8, 8, 8}), ZERO, MAX_C)
	r := simd.clamp(simd.shr(luma + vv * 403, #simd[4]u32{8, 8, 8, 8}), ZERO, MAX_C)

	when ODIN_ENDIAN == .Little {
		bu := transmute(#simd[4]u32)b
		gu := transmute(#simd[4]u32)g
		ru := transmute(#simd[4]u32)r
		packed := bu | simd.shl(gu, #simd[4]u32{8, 8, 8, 8}) | simd.shl(ru, #simd[4]u32{16, 16, 16, 16}) | ALPHA
		#no_bounds_check {
			intrinsics.unaligned_store(cast(^#simd[4]u32)&dst[off], packed)
		}
	} else {
		ba := simd.to_array(b)
		ga := simd.to_array(g)
		ra := simd.to_array(r)
		#no_bounds_check for i in 0 ..< 4 {
			dst[off + i * 4 + 0] = u8(ba[i])
			dst[off + i * 4 + 1] = u8(ga[i])
			dst[off + i * 4 + 2] = u8(ra[i])
			dst[off + i * 4 + 3] = 0xFF
		}
	}
}

// Convert `rect` from `Yuv444_Frame` into a surface's BGRA32 buffer (with stride `dst_stride` bytes).
// Applies the MS-RDPEGFX 3.3.8.3.2 reverse chroma filter on even-row, even-column pixels when `apply_reverse_filter` is true.
yuv444_to_bgra_rect :: proc(
	f: ^Yuv444_Frame,
	rect: Rect16,
	dst_bgra: []u8,
	dst_stride: int,
	apply_reverse_filter := true,
) -> (x0, y0, w, h: int, ok: bool) {
	x0 = int(rect.left)
	y0 = int(rect.top)
	x1 := min(int(rect.right), f.width)
	y1 := min(int(rect.bottom), f.height)
	if x0 < 0 || y0 < 0 || x1 <= x0 || y1 <= y0 {
		return 0, 0, 0, 0, false
	}
	// Upfront bounds validation so the inner per-pixel loops run without per-pixel bounds checks.
	max_src_row := y1 if (y1 & 1) == 1 else (y1 - 1)
	max_src_col := x1 if (x1 & 1) == 1 else (x1 - 1)
	if max_src_row >= f.rows || max_src_col >= f.stride {
		return 0, 0, 0, 0, false
	}
	if (y1 - 1) * dst_stride + x1 * 4 > len(dst_bgra) {
		return 0, 0, 0, 0, false
	}

	fy := f.y
	fu_buf := f.u
	fv_buf := f.v
	stride := f.stride

	#no_bounds_check for row in y0 ..< y1 {
		line := row * stride
		dst_row := row * dst_stride
		if apply_reverse_filter && (row & 1) == 0 {
			below := line + stride
			col := x0
			if (col & 1) == 1 {
				write_yuv_to_bgra(dst_bgra, dst_row + col * 4, fy[line + col], fu_buf[line + col], fv_buf[line + col])
				col += 1
			}
			for col + 3 < x1 {
				fu0 := reverse_filter(fu_buf[line + col + 0], fu_buf[line + col + 1], fu_buf[below + col + 0], fu_buf[below + col + 1])
				fv0 := reverse_filter(fv_buf[line + col + 0], fv_buf[line + col + 1], fv_buf[below + col + 0], fv_buf[below + col + 1])
				fu2 := reverse_filter(fu_buf[line + col + 2], fu_buf[line + col + 3], fu_buf[below + col + 2], fu_buf[below + col + 3])
				fv2 := reverse_filter(fv_buf[line + col + 2], fv_buf[line + col + 3], fv_buf[below + col + 2], fv_buf[below + col + 3])
				y4 := #simd[4]i32{i32(fy[line + col + 0]), i32(fy[line + col + 1]), i32(fy[line + col + 2]), i32(fy[line + col + 3])}
				u4 := #simd[4]i32{i32(fu0), i32(fu_buf[line + col + 1]), i32(fu2), i32(fu_buf[line + col + 3])}
				v4 := #simd[4]i32{i32(fv0), i32(fv_buf[line + col + 1]), i32(fv2), i32(fv_buf[line + col + 3])}
				write_yuv4_to_bgra(dst_bgra, dst_row + col * 4, y4, u4, v4)
				col += 4
			}
			for col < x1 {
				fu := reverse_filter(fu_buf[line + col], fu_buf[line + col + 1], fu_buf[below + col], fu_buf[below + col + 1])
				fv := reverse_filter(fv_buf[line + col], fv_buf[line + col + 1], fv_buf[below + col], fv_buf[below + col + 1])
				write_yuv_to_bgra(dst_bgra, dst_row + col * 4, fy[line + col], fu, fv)
				if col + 1 < x1 {
					write_yuv_to_bgra(dst_bgra, dst_row + (col + 1) * 4, fy[line + col + 1], fu_buf[line + col + 1], fv_buf[line + col + 1])
				}
				col += 2
			}
		} else {
			col := x0
			for col + 3 < x1 {
				y4 := #simd[4]i32{i32(fy[line + col + 0]), i32(fy[line + col + 1]), i32(fy[line + col + 2]), i32(fy[line + col + 3])}
				u4 := #simd[4]i32{i32(fu_buf[line + col + 0]), i32(fu_buf[line + col + 1]), i32(fu_buf[line + col + 2]), i32(fu_buf[line + col + 3])}
				v4 := #simd[4]i32{i32(fv_buf[line + col + 0]), i32(fv_buf[line + col + 1]), i32(fv_buf[line + col + 2]), i32(fv_buf[line + col + 3])}
				write_yuv4_to_bgra(dst_bgra, dst_row + col * 4, y4, u4, v4)
				col += 4
			}
			for col < x1 {
				write_yuv_to_bgra(dst_bgra, dst_row + col * 4, fy[line + col], fu_buf[line + col], fv_buf[line + col])
				col += 1
			}
		}
	}

	return x0, y0, x1 - x0, y1 - y0, true
}
