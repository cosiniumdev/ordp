package server

import "base:intrinsics"
import "core:simd"
import "../egfx"

// Shared server backend/encoder configuration enums and portable Odin #simd BGRX -> NV12 / YUV420P
// color conversion kernels (SSE2/AVX2 on x86-64, NEON on Apple Silicon / ARM64).

Backend_Kind :: enum {
	Auto,
	Xorg,
	Xvfb,
	Wayland,
	MacOS,
	Test,
}

Encoder_Mode :: enum {
	Auto,
	VAAPI,
	NVENC,
	VideoToolbox,
	X264,
	None,
}

// Extract 8 packed little-endian BGRX pixels from raw bytes into separate #simd[8]u16 R, G, B vectors.
@(private)
load_bgrx8_u16 :: #force_inline proc(ptr: rawptr) -> (r, g, b: #simd[8]u16) {
	px := intrinsics.unaligned_load(cast(^#simd[8]u32)ptr)
	mask: #simd[8]u32 = 0xFF
	sh8:  #simd[8]u32 = 8
	sh16: #simd[8]u32 = 16
	b = cast(#simd[8]u16)(px & mask)
	g = cast(#simd[8]u16)(simd.shr(px, sh8) & mask)
	r = cast(#simd[8]u16)(simd.shr(px, sh16) & mask)
	return
}

// Compute 8 BT.601 studio-range Y samples from #simd[8]u16 R, G, B:
// Y = ((66*R + 129*G + 25*B + 128) >> 8) + 16.
// Max numerator = 220*255 + 128 = 56,228 <= 65,535 (fits u16 with zero overflow).
@(private)
rgb8_to_y8 :: #force_inline proc(r, g, b: #simd[8]u16) -> #simd[8]u8 {
	sh8: #simd[8]u16 = 8
	y16 := simd.shr(r * 66 + g * 129 + b * 25 + 128, sh8) + 16
	return cast(#simd[8]u8)y16
}

// Average 2x2 blocks across 8 columns x 2 rows into 4 averaged R/G/B values and compute 4 U & 4 V bytes.
// Shifts +128 into the numerator (+32768 + 128 = 32896) so all intermediates stay strictly within
// unsigned u16 [4336, 61456], remaining bit-exact with signed i32 BT.601 studio-range math.
@(private)
rgb8x2_to_uv4 :: #force_inline proc(
	r0, g0, b0, r1, g1, b1: #simd[8]u16,
) -> (u4, v4: #simd[4]u8) {
	rs := r0 + r1
	gs := g0 + g1
	bs := b0 + b1

	r_even := simd.swizzle(rs, 0, 2, 4, 6)
	r_odd  := simd.swizzle(rs, 1, 3, 5, 7)
	g_even := simd.swizzle(gs, 0, 2, 4, 6)
	g_odd  := simd.swizzle(gs, 1, 3, 5, 7)
	b_even := simd.swizzle(bs, 0, 2, 4, 6)
	b_odd  := simd.swizzle(bs, 1, 3, 5, 7)

	sh2: #simd[4]u16 = 2
	sh8: #simd[4]u16 = 8
	ra := simd.shr(r_even + r_odd + 2, sh2)
	ga := simd.shr(g_even + g_odd + 2, sh2)
	ba := simd.shr(b_even + b_odd + 2, sh2)

	u16v := simd.shr((ba * 112 + 32896) - (ra * 38 + ga * 74), sh8)
	v16v := simd.shr((ra * 112 + 32896) - (ga * 94 + ba * 18), sh8)
	return cast(#simd[4]u8)u16v, cast(#simd[4]u8)v16v
}

// Convert a single dirty rectangle of BGRX32 pixels into NV12 planes (used by VA-API and Apple VideoToolbox).
// Uses portable Odin #simd 8x2 pixels per iteration, bit-exact with scalar BT.601 studio-range arithmetic.
bgrx_rect_to_nv12_planes :: proc(
	bgrx: []u8,
	src_w, src_h: int,
	y_plane, uv_plane: [^]u8,
	y_stride, uv_stride: int,
	enc_w, enc_h: int,
	r: egfx.Rect16,
) {
	x0 := int(r.left) & ~int(1)
	y0 := int(r.top) & ~int(1)
	x1 := min((int(r.right) + 1) & ~int(1), enc_w)
	y1 := min((int(r.bottom) + 1) & ~int(1), enc_h)
	if x0 >= x1 || y0 >= y1 {
		return
	}

	max_sx := src_w - 1
	max_sy := src_h - 1
	simd_x1 := min(x1, src_w) & ~int(7)

	for y := y0; y < y1; y += 2 {
		sy0 := min(y, max_sy)
		sy1 := min(y + 1, max_sy)
		row0 := sy0 * src_w * 4
		row1 := sy1 * src_w * 4
		y_dst0 := y * y_stride
		y_dst1 := (y + 1) * y_stride
		uv_dst := (y >> 1) * uv_stride

		x := x0
		for ; x + 8 <= simd_x1; x += 8 {
			r0, g0, b0 := load_bgrx8_u16(&bgrx[row0 + x * 4])
			r1, g1, b1 := load_bgrx8_u16(&bgrx[row1 + x * 4])

			intrinsics.unaligned_store(cast(^#simd[8]u8)&y_plane[y_dst0 + x], rgb8_to_y8(r0, g0, b0))
			intrinsics.unaligned_store(cast(^#simd[8]u8)&y_plane[y_dst1 + x], rgb8_to_y8(r1, g1, b1))

			u4, v4 := rgb8x2_to_uv4(r0, g0, b0, r1, g1, b1)
			uv8 := simd.shuffle(u4, v4, 0, 4, 1, 5, 2, 6, 3, 7)
			intrinsics.unaligned_store(cast(^#simd[8]u8)&uv_plane[uv_dst + x], uv8)
		}

		for ; x < x1; x += 2 {
			sx0 := min(x, max_sx)
			sx1 := min(x + 1, max_sx)

			p00 := row0 + sx0 * 4
			p01 := row0 + sx1 * 4
			p10 := row1 + sx0 * 4
			p11 := row1 + sx1 * 4

			b00, g00, r00 := i32(bgrx[p00]), i32(bgrx[p00 + 1]), i32(bgrx[p00 + 2])
			b01, g01, r01 := i32(bgrx[p01]), i32(bgrx[p01 + 1]), i32(bgrx[p01 + 2])
			b10, g10, r10 := i32(bgrx[p10]), i32(bgrx[p10 + 1]), i32(bgrx[p10 + 2])
			b11, g11, r11 := i32(bgrx[p11]), i32(bgrx[p11 + 1]), i32(bgrx[p11 + 2])

			y_plane[y_dst0 + x]     = u8(((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16)
			y_plane[y_dst0 + x + 1] = u8(((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16)
			y_plane[y_dst1 + x]     = u8(((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16)
			y_plane[y_dst1 + x + 1] = u8(((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16)

			r_avg := (r00 + r01 + r10 + r11 + 2) >> 2
			g_avg := (g00 + g01 + g10 + g11 + 2) >> 2
			b_avg := (b00 + b01 + b10 + b11 + 2) >> 2

			uv_plane[uv_dst + x]     = u8(((-38 * r_avg - 74 * g_avg + 112 * b_avg + 128) >> 8) + 128)
			uv_plane[uv_dst + x + 1] = u8(((112 * r_avg - 94 * g_avg - 18 * b_avg + 128) >> 8) + 128)
		}
	}
}

// Convert a single dirty rectangle of BGRX32 pixels into YUV420P planes (used by NVENC/libx264).
bgrx_rect_to_yuv420p_planes :: proc(
	bgrx: []u8,
	src_w, src_h: int,
	y_plane, u_plane, v_plane: [^]u8,
	y_stride, u_stride, v_stride: int,
	enc_w, enc_h: int,
	r: egfx.Rect16,
) {
	x0 := int(r.left) & ~int(1)
	y0 := int(r.top) & ~int(1)
	x1 := min((int(r.right) + 1) & ~int(1), enc_w)
	y1 := min((int(r.bottom) + 1) & ~int(1), enc_h)
	if x0 >= x1 || y0 >= y1 {
		return
	}

	max_sx := src_w - 1
	max_sy := src_h - 1
	simd_x1 := min(x1, src_w) & ~int(7)

	for y := y0; y < y1; y += 2 {
		sy0 := min(y, max_sy)
		sy1 := min(y + 1, max_sy)
		row0 := sy0 * src_w * 4
		row1 := sy1 * src_w * 4
		y_dst0 := y * y_stride
		y_dst1 := (y + 1) * y_stride
		uv_row := y >> 1
		u_dst := uv_row * u_stride
		v_dst := uv_row * v_stride

		x := x0
		for ; x + 8 <= simd_x1; x += 8 {
			r0, g0, b0 := load_bgrx8_u16(&bgrx[row0 + x * 4])
			r1, g1, b1 := load_bgrx8_u16(&bgrx[row1 + x * 4])

			intrinsics.unaligned_store(cast(^#simd[8]u8)&y_plane[y_dst0 + x], rgb8_to_y8(r0, g0, b0))
			intrinsics.unaligned_store(cast(^#simd[8]u8)&y_plane[y_dst1 + x], rgb8_to_y8(r1, g1, b1))

			u4, v4 := rgb8x2_to_uv4(r0, g0, b0, r1, g1, b1)
			uv_x := x >> 1
			intrinsics.unaligned_store(cast(^#simd[4]u8)&u_plane[u_dst + uv_x], u4)
			intrinsics.unaligned_store(cast(^#simd[4]u8)&v_plane[v_dst + uv_x], v4)
		}

		for ; x < x1; x += 2 {
			sx0 := min(x, max_sx)
			sx1 := min(x + 1, max_sx)

			p00 := row0 + sx0 * 4
			p01 := row0 + sx1 * 4
			p10 := row1 + sx0 * 4
			p11 := row1 + sx1 * 4

			b00, g00, r00 := i32(bgrx[p00]), i32(bgrx[p00 + 1]), i32(bgrx[p00 + 2])
			b01, g01, r01 := i32(bgrx[p01]), i32(bgrx[p01 + 1]), i32(bgrx[p01 + 2])
			b10, g10, r10 := i32(bgrx[p10]), i32(bgrx[p10 + 1]), i32(bgrx[p10 + 2])
			b11, g11, r11 := i32(bgrx[p11]), i32(bgrx[p11 + 1]), i32(bgrx[p11 + 2])

			y_plane[y_dst0 + x]     = u8(((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16)
			y_plane[y_dst0 + x + 1] = u8(((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16)
			y_plane[y_dst1 + x]     = u8(((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16)
			y_plane[y_dst1 + x + 1] = u8(((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16)

			r_avg := (r00 + r01 + r10 + r11 + 2) >> 2
			g_avg := (g00 + g01 + g10 + g11 + 2) >> 2
			b_avg := (b00 + b01 + b10 + b11 + 2) >> 2

			uv_x := x >> 1
			u_plane[u_dst + uv_x] = u8(((-38 * r_avg - 74 * g_avg + 112 * b_avg + 128) >> 8) + 128)
			v_plane[v_dst + uv_x] = u8(((112 * r_avg - 94 * g_avg - 18 * b_avg + 128) >> 8) + 128)
		}
	}
}
