package egfx

import "core:mem"
import "../wire"

// Pure-Odin RemoteFX Progressive Codec decoder (MS-RDPEGFX 2.2.4.2 / 3.3.8.2).
// Decodes RDPGFX_WIRE_TO_SURFACE_PDU_2 (CODEC_CAPROGRESSIVE = 0x0009) bitstreams
// produced by gnome-remote-desktop, KRDP, FreeRDP, and Windows RDP servers.
//
// Supports:
//   - RFX_PROGRESSIVE_SYNC, CONTEXT, FRAME_BEGIN, FRAME_END, REGION
//   - TILE_SIMPLE (0xCCC5), TILE_FIRST (0xCCC6), TILE_UPGRADE (0xCCC7)
//   - RLGR1 entropy decoding + LL3 DPCM differential decoding
//   - SRL + RAW multi-bitplane progressive refinement (both AC and LL3)
//   - Subband diffing (RFX_SUBBAND_DIFFING / RFX_TILE_DIFFERENCE)
//   - Both standard and RFX_DWT_REDUCE_EXTRAPOLATE 3-level 2D inverse 5/3 DWT
//   - Fixed-point 11.5 ICT YCbCr -> BGRA32 color conversion + region rect clipping

RFX_WBT_SYNC         :: u16(0xCCC0)
RFX_WBT_FRAME_BEGIN  :: u16(0xCCC1)
RFX_WBT_FRAME_END    :: u16(0xCCC2)
RFX_WBT_CONTEXT      :: u16(0xCCC3)
RFX_WBT_REGION       :: u16(0xCCC4)
RFX_WBT_TILE_SIMPLE  :: u16(0xCCC5)
RFX_WBT_TILE_FIRST   :: u16(0xCCC6)
RFX_WBT_TILE_UPGRADE :: u16(0xCCC7)

RFX_PROGRESSIVE_SYNC_MAGIC   :: u32(0xCACCACCA)
RFX_PROGRESSIVE_SYNC_VERSION :: u16(0x0100)

RFX_SUBBAND_DIFFING        :: u8(0x01) // RFX_PROGRESSIVE_CONTEXT.flags
RFX_DWT_REDUCE_EXTRAPOLATE :: u8(0x01) // RFX_PROGRESSIVE_REGION.flags
RFX_TILE_DIFFERENCE        :: u8(0x01) // RFX_PROGRESSIVE_TILE_{SIMPLE,FIRST}.flags

RFX_TILE_SIZE   :: 64
RFX_TILE_PIXELS :: RFX_TILE_SIZE * RFX_TILE_SIZE // 4096

// Subband indices in linear 4096-coefficient tile buffer order:
//   0=HL1, 1=LH1, 2=HH1, 3=HL2, 4=LH2, 5=HH2, 6=HL3, 7=LH3, 8=HH3, 9=LL3
RFX_Component_Quant :: [10]u8

RFX_Progressive_Quant :: struct {
	quality: u8,
	y:       RFX_Component_Quant,
	cb:      RFX_Component_Quant,
	cr:      RFX_Component_Quant,
}

@(private = "file")
RFX_Subband_Span :: struct {
	offset: int,
	length: int,
}

@(private = "file")
STD_SUBBANDS := [10]RFX_Subband_Span{
	{offset = 0,    length = 1024}, // HL1 (32x32)
	{offset = 1024, length = 1024}, // LH1 (32x32)
	{offset = 2048, length = 1024}, // HH1 (32x32)
	{offset = 3072, length = 256},  // HL2 (16x16)
	{offset = 3328, length = 256},  // LH2 (16x16)
	{offset = 3584, length = 256},  // HH2 (16x16)
	{offset = 3840, length = 64},   // HL3 (8x8)
	{offset = 3904, length = 64},   // LH3 (8x8)
	{offset = 3968, length = 64},   // HH3 (8x8)
	{offset = 4032, length = 64},   // LL3 (8x8)
}

@(private = "file")
EXT_SUBBANDS := [10]RFX_Subband_Span{
	{offset = 0,    length = 1023}, // HL1 (31x33)
	{offset = 1023, length = 1023}, // LH1 (33x31)
	{offset = 2046, length = 961},  // HH1 (31x31)
	{offset = 3007, length = 272},  // HL2 (16x17)
	{offset = 3279, length = 272},  // LH2 (17x16)
	{offset = 3551, length = 256},  // HH2 (16x16)
	{offset = 3807, length = 72},   // HL3 (8x9)
	{offset = 3879, length = 72},   // LH3 (9x8)
	{offset = 3951, length = 64},   // HH3 (8x8)
	{offset = 4015, length = 81},   // LL3 (9x9)
}

RFX_Tile_Key :: struct {
	x_idx: u16,
	y_idx: u16,
}

RFX_Tile_State :: struct {
	y_curr:      [RFX_TILE_PIXELS]i16, // 11.5 fixed-point accumulated DWT coefficients
	cb_curr:     [RFX_TILE_PIXELS]i16,
	cr_curr:     [RFX_TILE_PIXELS]i16,
	y_sign:      [RFX_TILE_PIXELS]i8,  // Tri-state sign (-1, 0, +1) of latest pass for TILE_UPGRADE
	cb_sign:     [RFX_TILE_PIXELS]i8,
	cr_sign:     [RFX_TILE_PIXELS]i8,
	quant_y:     RFX_Component_Quant,
	quant_cb:    RFX_Component_Quant,
	quant_cr:    RFX_Component_Quant,
	prog_y:      RFX_Component_Quant,
	prog_cb:     RFX_Component_Quant,
	prog_cr:     RFX_Component_Quant,
	extrapolate: bool,
	has_state:   bool,
}

RFX_Context_Key :: struct {
	surface_id:       u16,
	codec_context_id: u32,
}

RFX_Encoding_Context :: struct {
	flags: u8,
	tiles: map[RFX_Tile_Key]^RFX_Tile_State,
}

RFX_Progressive_Decoder :: struct {
	contexts:  map[RFX_Context_Key]^RFX_Encoding_Context,
	// Reusable per-tile scratch storage to avoid heap allocations per tile.
	tmp_y:     [RFX_TILE_PIXELS]i16,
	tmp_cb:    [RFX_TILE_PIXELS]i16,
	tmp_cr:    [RFX_TILE_PIXELS]i16,
	dwt_tmp:   [RFX_TILE_PIXELS]i16,
	tile_bgra: [RFX_TILE_PIXELS * 4]u8,
	allocator: mem.Allocator,
}

rfx_progressive_init :: proc(allocator := context.allocator) -> RFX_Progressive_Decoder {
	return RFX_Progressive_Decoder {
		contexts  = make(map[RFX_Context_Key]^RFX_Encoding_Context, 4, allocator),
		allocator = allocator,
	}
}

@(private = "file")
rfx_free_encoding_context :: proc(ctx: ^RFX_Encoding_Context, allocator: mem.Allocator) {
	if ctx == nil {
		return
	}
	for _, tile in ctx.tiles {
		if tile != nil {
			free(tile, allocator)
		}
	}
	delete(ctx.tiles)
	free(ctx, allocator)
}

rfx_progressive_destroy :: proc(dec: ^RFX_Progressive_Decoder) {
	if dec == nil {
		return
	}
	rfx_progressive_reset(dec)
	delete(dec.contexts)
	dec.contexts = nil
}

rfx_progressive_reset :: proc(dec: ^RFX_Progressive_Decoder) {
	if dec == nil || dec.contexts == nil {
		return
	}
	for _, ctx in dec.contexts {
		rfx_free_encoding_context(ctx, dec.allocator)
	}
	clear(&dec.contexts)
}

rfx_progressive_delete_context :: proc(dec: ^RFX_Progressive_Decoder, surface_id: u16, codec_context_id: u32) {
	if dec == nil || dec.contexts == nil {
		return
	}
	key := RFX_Context_Key{surface_id = surface_id, codec_context_id = codec_context_id}
	if ctx, ok := dec.contexts[key]; ok {
		rfx_free_encoding_context(ctx, dec.allocator)
		delete_key(&dec.contexts, key)
	}
}

rfx_progressive_delete_surface :: proc(dec: ^RFX_Progressive_Decoder, surface_id: u16) {
	if dec == nil || dec.contexts == nil {
		return
	}
	to_remove := make([dynamic]RFX_Context_Key, 0, 4, context.temp_allocator)
	for key, _ in dec.contexts {
		if key.surface_id == surface_id {
			append(&to_remove, key)
		}
	}
	for key in to_remove {
		if ctx, ok := dec.contexts[key]; ok {
			rfx_free_encoding_context(ctx, dec.allocator)
			delete_key(&dec.contexts, key)
		}
	}
}

@(private = "file")
rfx_get_or_create_context :: proc(dec: ^RFX_Progressive_Decoder, surface_id: u16, codec_context_id: u32) -> ^RFX_Encoding_Context {
	if dec.contexts == nil {
		if dec.allocator.procedure == nil {
			dec.allocator = context.allocator
		}
		dec.contexts = make(map[RFX_Context_Key]^RFX_Encoding_Context, 4, dec.allocator)
	}
	key := RFX_Context_Key{surface_id = surface_id, codec_context_id = codec_context_id}
	if ctx, ok := dec.contexts[key]; ok {
		return ctx
	}
	ctx := new(RFX_Encoding_Context, dec.allocator)
	ctx.flags = RFX_SUBBAND_DIFFING
	ctx.tiles = make(map[RFX_Tile_Key]^RFX_Tile_State, 64, dec.allocator)
	dec.contexts[key] = ctx
	return ctx
}

@(private = "file")
rfx_get_or_create_tile :: proc(dec: ^RFX_Progressive_Decoder, ctx: ^RFX_Encoding_Context, x_idx, y_idx: u16) -> ^RFX_Tile_State {
	key := RFX_Tile_Key{x_idx = x_idx, y_idx = y_idx}
	if t, ok := ctx.tiles[key]; ok {
		return t
	}
	t := new(RFX_Tile_State, dec.allocator)
	ctx.tiles[key] = t
	return t
}

// ============================================================================
// MSB-first Bitstream Reader
// ============================================================================

@(private = "file")
RFX_Bit_Reader :: struct {
	data:      []u8,
	byte_pos:  int,
	bit_buf:   u64,
	bits_in:   int,
	bits_left: int,
}

@(private = "file")
rfx_br_init :: proc(data: []u8) -> RFX_Bit_Reader {
	br := RFX_Bit_Reader {
		data      = data,
		bits_left = len(data) * 8,
	}
	rfx_br_refill(&br)
	return br
}

@(private = "file")
rfx_br_refill :: proc(br: ^RFX_Bit_Reader) {
	for br.bits_in <= 56 && br.byte_pos < len(br.data) {
		br.bit_buf = (br.bit_buf << 8) | u64(br.data[br.byte_pos])
		br.byte_pos += 1
		br.bits_in += 8
	}
}

@(private = "file")
rfx_br_read :: proc(br: ^RFX_Bit_Reader, n: int) -> u32 {
	if n <= 0 {
		return 0
	}
	if br.bits_in < n {
		rfx_br_refill(br)
	}
	if br.bits_left <= 0 {
		return 0
	}
	if br.bits_in < n {
		// Pad missing trailing bits with zeros cleanly.
		avail := br.bits_in
		val := u32(0)
		if avail > 0 {
			val = u32((br.bit_buf & ((u64(1) << uint(avail)) - 1)) << uint(n - avail))
		}
		br.bits_in = 0
		br.bits_left = 0
		return val
	}
	br.bits_in -= n
	br.bits_left -= n
	mask := (u64(1) << uint(n)) - 1
	return u32((br.bit_buf >> uint(br.bits_in)) & mask)
}

@(private = "file")
rfx_br_read_1 :: proc(br: ^RFX_Bit_Reader) -> u32 {
	if br.bits_in == 0 {
		rfx_br_refill(br)
	}
	if br.bits_left <= 0 || br.bits_in == 0 {
		br.bits_left = 0
		return 0
	}
	br.bits_in -= 1
	br.bits_left -= 1
	return u32((br.bit_buf >> uint(br.bits_in)) & 1)
}

// ============================================================================
// Quantization Table Unpacking (MS-RDPEGFX 2.2.4.2.1.5.1)
// ============================================================================

// Unpacks a 5-byte RFX_COMPONENT_CODEC_QUANT into linear subband order:
//   [0]=HL1, [1]=LH1, [2]=HH1, [3]=HL2, [4]=LH2, [5]=HH2, [6]=HL3, [7]=LH3, [8]=HH3, [9]=LL3.
// Wire nibble order:
//   b0: LL3 (low) | HL3 (high)
//   b1: LH3 (low) | HH3 (high)
//   b2: HL2 (low) | LH2 (high)
//   b3: HH2 (low) | HL1 (high)
//   b4: LH1 (low) | HH1 (high)
rfx_unpack_component_quant :: proc(b: []u8) -> (q: RFX_Component_Quant, ok: bool) {
	if len(b) < 5 {
		return q, false
	}
	q[9] = b[0] & 0x0F         // LL3
	q[6] = (b[0] >> 4) & 0x0F  // HL3
	q[7] = b[1] & 0x0F         // LH3
	q[8] = (b[1] >> 4) & 0x0F  // HH3
	q[3] = b[2] & 0x0F         // HL2
	q[4] = (b[2] >> 4) & 0x0F  // LH2
	q[5] = b[3] & 0x0F         // HH2
	q[0] = (b[3] >> 4) & 0x0F  // HL1
	q[1] = b[4] & 0x0F         // LH1
	q[2] = (b[4] >> 4) & 0x0F  // HH1
	return q, true
}

// ============================================================================
// RLGR1 Entropy Decoder (MS-RDPRFX 3.1.8.1.7.1 / MS-RDPEGFX 3.3.8.2)
// ============================================================================

@(private = "file")
RLGR_LSGR  :: 3
@(private = "file")
RLGR_KPMAX :: 80
@(private = "file")
RLGR_UP_GR :: 4
@(private = "file")
RLGR_DN_GR :: 6
@(private = "file")
RLGR_UQ_GR :: 3
@(private = "file")
RLGR_DQ_GR :: 3

rfx_rlgr1_decode :: proc(src: []u8, dst: []i16) {
	mem.zero_slice(dst)
	if len(src) == 0 || len(dst) == 0 {
		return
	}

	br := rfx_br_init(src)
	k := 1
	kp := k << RLGR_LSGR
	kr := 1
	krp := kr << RLGR_LSGR

	out_idx := 0
	out_len := len(dst)

	for out_idx < out_len && br.bits_left > 0 {
		if k > 0 {
			// Run-Length (RL) mode: 0-bits emit (1 << k) zeros; 1-bit terminates run.
			run := 0
			hit_one := false
			for br.bits_left > 0 {
				if rfx_br_read_1(&br) == 0 {
					run += 1 << uint(k)
					kp = min(kp + RLGR_UP_GR, RLGR_KPMAX)
					k = kp >> RLGR_LSGR
					if out_idx + run >= out_len {
						return
					}
				} else {
					hit_one = true
					break
				}
			}
			if !hit_one {
				return
			}

			run += int(rfx_br_read(&br, k))
			out_idx += run
			if out_idx >= out_len {
				return
			}

			// Decode one non-zero signed magnitude: 1 sign bit + GR(mag - 1).
			sign := rfx_br_read_1(&br)
			vk := 0
			for br.bits_left > 0 && rfx_br_read_1(&br) == 1 {
				vk += 1
				if vk > 65536 {
					return
				}
			}
			rem := int(rfx_br_read(&br, kr))
			code := (vk << uint(kr)) | rem

			if vk == 0 {
				krp = max(krp - 2, 0)
			} else if vk > 1 {
				krp = min(krp + vk, RLGR_KPMAX)
			}
			kr = krp >> RLGR_LSGR

			mag := min(code + 1, 32767)
			dst[out_idx] = -i16(mag) if sign != 0 else i16(mag)
			out_idx += 1

			kp = max(kp - RLGR_DN_GR, 0)
			k = kp >> RLGR_LSGR
		} else {
			// Golomb-Rice (GR) mode: decode signed 2nMag code.
			vk := 0
			for br.bits_left > 0 && rfx_br_read_1(&br) == 1 {
				vk += 1
				if vk > 65536 {
					return
				}
			}
			rem := int(rfx_br_read(&br, kr))
			code := (vk << uint(kr)) | rem

			if vk == 0 {
				krp = max(krp - 2, 0)
			} else if vk > 1 {
				krp = min(krp + vk, RLGR_KPMAX)
			}
			kr = krp >> RLGR_LSGR

			if code == 0 {
				dst[out_idx] = 0
				out_idx += 1
				kp = min(kp + RLGR_UQ_GR, RLGR_KPMAX)
				k = kp >> RLGR_LSGR
			} else {
				if (code & 1) != 0 {
					mag := min((code + 1) >> 1, 32767)
					dst[out_idx] = -i16(mag)
				} else {
					mag := min(code >> 1, 32767)
					dst[out_idx] = i16(mag)
				}
				out_idx += 1
				kp = max(kp - RLGR_DQ_GR, 0)
				k = kp >> RLGR_LSGR
			}
		}
	}
}

// ============================================================================
// SRL (Simplified Run-Length) Decoder for Progressive Upgrades (MS-RDPEGFX 3.3.8.2.1.2)
// ============================================================================

@(private = "file")
RFX_SRL_State :: struct {
	br:              RFX_Bit_Reader,
	kp:              int,
	nz:              int,
	pending_nonzero: bool,
}

@(private = "file")
rfx_srl_init :: proc(data: []u8) -> RFX_SRL_State {
	return RFX_SRL_State {
		br = rfx_br_init(data),
		kp = 8,
	}
}

// Reads the next coefficient refinement value from an SRL stream for a previously-zero
// coefficient. Returns 0, or a signed magnitude in [-(2^num_bits - 1) .. +(2^num_bits - 1)].
@(private = "file")
rfx_srl_read :: proc(s: ^RFX_SRL_State, num_bits: int) -> i32 {
	if s.nz > 0 {
		s.nz -= 1
		return 0
	}
	if !s.pending_nonzero {
		if s.br.bits_left <= 0 {
			return 0
		}
		k := s.kp >> RLGR_LSGR
		if rfx_br_read_1(&s.br) == 0 {
			s.nz = (1 << uint(k)) - 1
			s.kp = min(s.kp + RLGR_UP_GR, RLGR_KPMAX)
			return 0
		}
		s.nz = int(rfx_br_read(&s.br, k))
		s.kp = max(s.kp - RLGR_DN_GR, 0)
		s.pending_nonzero = true
		if s.nz > 0 {
			s.nz -= 1
			return 0
		}
	}

	s.pending_nonzero = false
	sign := rfx_br_read_1(&s.br)
	max_mag := (1 << uint(num_bits)) - 1
	mag := 1
	for mag < max_mag {
		if rfx_br_read_1(&s.br) == 1 {
			break
		}
		mag += 1
	}
	return -i32(mag) if sign != 0 else i32(mag)
}

// ============================================================================
// First-Pass / Simple Component Decode & Upgrade Component Decode
// ============================================================================

@(private = "file")
rfx_decode_first_component :: proc(
	src: []u8,
	tmp: []i16,
	curr: []i16,
	sign: []i8,
	quant: RFX_Component_Quant,
	prog_quant: RFX_Component_Quant,
	extrapolate: bool,
	diff_mode: bool,
) {
	rfx_rlgr1_decode(src, tmp)

	spans := EXT_SUBBANDS if extrapolate else STD_SUBBANDS

	// LL3 DPCM differential decode (band 9).
	ll3_off := spans[9].offset
	ll3_len := spans[9].length
	for i in 1 ..< ll3_len {
		tmp[ll3_off + i] = i16(clamp(i32(tmp[ll3_off + i]) + i32(tmp[ll3_off + i - 1]), -32768, 32767))
	}

	// Record sign of this pass (for any subsequent TILE_UPGRADE) and dequantize to 11.5 fixed-point.
	for b in 0 ..< 10 {
		q := max(int(quant[b]), 6)
		pq := int(prog_quant[b])
		shift := clamp((q - 6) + pq + 5, 0, 15)
		off := spans[b].offset
		n := spans[b].length

		if diff_mode {
			for i in 0 ..< n {
				c := tmp[off + i]
				sign[off + i] = 1 if c > 0 else (-1 if c < 0 else 0)
				scaled := i32(c) << uint(shift)
				curr[off + i] = i16(clamp(i32(curr[off + i]) + scaled, -32768, 32767))
			}
		} else {
			for i in 0 ..< n {
				c := tmp[off + i]
				sign[off + i] = 1 if c > 0 else (-1 if c < 0 else 0)
				scaled := i32(c) << uint(shift)
				curr[off + i] = i16(clamp(scaled, -32768, 32767))
			}
		}
	}
}

@(private = "file")
rfx_upgrade_component :: proc(
	srl_data: []u8,
	raw_data: []u8,
	curr: []i16,
	sign: []i8,
	prev_quant: RFX_Component_Quant,
	prev_prog: RFX_Component_Quant,
	curr_quant: RFX_Component_Quant,
	curr_prog: RFX_Component_Quant,
	extrapolate: bool,
) {
	srl := rfx_srl_init(srl_data)
	raw := rfx_br_init(raw_data)
	spans := EXT_SUBBANDS if extrapolate else STD_SUBBANDS

	// Upgrade AC subbands (HL1..HH3): sign==0 reads from SRL; sign!=0 reads from RAW.
	for b in 0 ..< 9 {
		prev_bp := max(int(prev_quant[b]), 6) + int(prev_prog[b])
		curr_bp := max(int(curr_quant[b]), 6) + int(curr_prog[b])
		num_bits := prev_bp - curr_bp
		if num_bits <= 0 {
			continue
		}
		if num_bits > 15 {
			num_bits = 15
		}
		shift := clamp((max(int(curr_quant[b]), 6) - 6) + int(curr_prog[b]) + 5, 0, 15)
		off := spans[b].offset
		n := spans[b].length

		for i in 0 ..< n {
			idx := off + i
			if sign[idx] == 0 {
				v := rfx_srl_read(&srl, num_bits)
				if v != 0 {
					sign[idx] = 1 if v > 0 else -1
					delta := v << uint(shift)
					curr[idx] = i16(clamp(i32(curr[idx]) + delta, -32768, 32767))
				}
			} else {
				bits := i32(rfx_br_read(&raw, num_bits))
				if bits != 0 {
					delta := bits << uint(shift)
					if sign[idx] > 0 {
						curr[idx] = i16(clamp(i32(curr[idx]) + delta, -32768, 32767))
					} else {
						curr[idx] = i16(clamp(i32(curr[idx]) - delta, -32768, 32767))
					}
				}
			}
		}
	}

	// Upgrade LL3 (band 9): always reads num_bits from RAW and adds unconditionally.
	prev_bp := max(int(prev_quant[9]), 6) + int(prev_prog[9])
	curr_bp := max(int(curr_quant[9]), 6) + int(curr_prog[9])
	num_bits := prev_bp - curr_bp
	if num_bits > 0 {
		if num_bits > 15 {
			num_bits = 15
		}
		shift := clamp((max(int(curr_quant[9]), 6) - 6) + int(curr_prog[9]) + 5, 0, 15)
		off := spans[9].offset
		n := spans[9].length
		for i in 0 ..< n {
			idx := off + i
			bits := i32(rfx_br_read(&raw, num_bits))
			if bits != 0 {
				delta := bits << uint(shift)
				curr[idx] = i16(clamp(i32(curr[idx]) + delta, -32768, 32767))
			}
		}
	}
}

// ============================================================================
// 2D Inverse 5/3 Discrete Wavelet Transform (Standard + Reduce-Extrapolate)
// ============================================================================

// Standard 1D inverse 5/3 lifting step: n_low == n_high == w -> 2*w outputs.
@(private = "file")
rfx_idwt_1d_std :: proc(
	l_src: []i16, l_stride: int,
	h_src: []i16, h_stride: int,
	dst: []i16, dst_stride: int,
	w: int,
) {
	// Even samples: even[n] = L[n] - ((H[n-1] + H[n] + 1) >> 1), H[-1] = H[0]
	h0 := i32(h_src[0])
	e_prev := i32(l_src[0]) - h0
	dst[0] = i16(clamp(e_prev, -32768, 32767))

	for n in 1 ..< w {
		h_prev := i32(h_src[(n - 1) * h_stride])
		h_curr := i32(h_src[n * h_stride])
		e_curr := i32(l_src[n * l_stride]) - ((h_prev + h_curr + 1) >> 1)
		dst[(2 * n) * dst_stride] = i16(clamp(e_curr, -32768, 32767))

		// Odd sample n-1: odd[n-1] = (H[n-1] << 1) + ((even[n-1] + even[n]) >> 1)
		o_prev := (h_prev << 1) + ((e_prev + e_curr) >> 1)
		dst[(2 * n - 1) * dst_stride] = i16(clamp(o_prev, -32768, 32767))
		e_prev = e_curr
	}

	// Last odd sample (n = w - 1): even[w] mirrors even[w - 1].
	h_last := i32(h_src[(w - 1) * h_stride])
	o_last := (h_last << 1) + e_prev
	dst[(2 * w - 1) * dst_stride] = i16(clamp(o_last, -32768, 32767))
}

// Standard 3-level 2D inverse 5/3 DWT (64x64 tile: 8->16->32->64).
// Reads coefficients from `src`, writes spatial 11.5 fixed-point samples into `dst`.
rfx_dwt_2d_decode_std :: proc(src: []i16, tmp: []i16, dst: []i16) {
	copy(dst, src)

	// Level 3: w=8 -> 16x16 into dst[4096 - 256:] (starts at offset 3840)
	// Level 2: w=16 -> 32x32 into dst[4096 - 1024:] (starts at offset 3072)
	// Level 1: w=32 -> 64x64 into dst[0:]
	widths := [3]int{8, 16, 32}
	for w in widths {
		total := 2 * w
		block_off := RFX_TILE_PIXELS - total * total
		hl_off := block_off
		lh_off := block_off + w * w
		hh_off := block_off + 2 * w * w
		ll_off := block_off + 3 * w * w

		// Vertical 1D IDWT: (LL, LH) -> tmp_L (w wide x total high), (HL, HH) -> tmp_H (w wide x total high)
		tmp_l_off := 0
		tmp_h_off := w * total
		for col in 0 ..< w {
			rfx_idwt_1d_std(
				dst[ll_off + col:], w,
				dst[lh_off + col:], w,
				tmp[tmp_l_off + col:], w,
				w,
			)
			rfx_idwt_1d_std(
				dst[hl_off + col:], w,
				dst[hh_off + col:], w,
				tmp[tmp_h_off + col:], w,
				w,
			)
		}

		// Horizontal 1D IDWT: (tmp_L, tmp_H) -> dst[block_off] (total wide x total high)
		for row in 0 ..< total {
			rfx_idwt_1d_std(
				tmp[tmp_l_off + row * w:], 1,
				tmp[tmp_h_off + row * w:], 1,
				dst[block_off + row * total:], 1,
				w,
			)
		}
	}
}

// Reduce-Extrapolate 1D inverse 5/3 lifting step (MS-RDPEGFX 3.3.8.2.2).
// Handles both:
//   - Intermediate levels: n_low = 9, n_high = 8 -> out_len = 17; n_low = 17, n_high = 16 -> out_len = 33
//   - Final level:         n_low = 33, n_high = 31 -> out_len = 64 (virtual H[31] = 0, drops 65th sample)
@(private = "file")
rfx_idwt_1d_ext :: proc(
	l_src: []i16, l_stride: int, n_low: int,
	h_src: []i16, h_stride: int, n_high: int,
	dst: []i16, dst_stride: int,
) {
	if n_high == n_low - 1 {
		// Odd output length = 2*n_low - 1 (17 or 33) with symmetric boundary mirroring.
		h0 := i32(h_src[0])
		e_prev := i32(l_src[0]) - h0
		dst[0] = i16(clamp(e_prev, -32768, 32767))

		for n in 1 ..< n_high {
			h_prev := i32(h_src[(n - 1) * h_stride])
			h_curr := i32(h_src[n * h_stride])
			e_curr := i32(l_src[n * l_stride]) - ((h_prev + h_curr + 1) >> 1)
			dst[(2 * n) * dst_stride] = i16(clamp(e_curr, -32768, 32767))

			o_prev := (h_prev << 1) + ((e_prev + e_curr) >> 1)
			dst[(2 * n - 1) * dst_stride] = i16(clamp(o_prev, -32768, 32767))
			e_prev = e_curr
		}

		// Last even sample n = n_high (= n_low - 1): H[n_high] mirrors H[n_high - 1].
		h_last := i32(h_src[(n_high - 1) * h_stride])
		e_last := i32(l_src[n_high * l_stride]) - h_last
		dst[(2 * n_high) * dst_stride] = i16(clamp(e_last, -32768, 32767))

		o_last := (h_last << 1) + ((e_prev + e_last) >> 1)
		dst[(2 * n_high - 1) * dst_stride] = i16(clamp(o_last, -32768, 32767))
	} else {
		// Final level: n_low = 33, n_high = 31 -> 64 outputs (pad H[31] = 0, discard even[32]).
		h0 := i32(h_src[0])
		e_prev := i32(l_src[0]) - h0
		dst[0] = i16(clamp(e_prev, -32768, 32767))

		for n in 1 ..< n_high {
			h_prev := i32(h_src[(n - 1) * h_stride])
			h_curr := i32(h_src[n * h_stride])
			e_curr := i32(l_src[n * l_stride]) - ((h_prev + h_curr + 1) >> 1)
			dst[(2 * n) * dst_stride] = i16(clamp(e_curr, -32768, 32767))

			o_prev := (h_prev << 1) + ((e_prev + e_curr) >> 1)
			dst[(2 * n - 1) * dst_stride] = i16(clamp(o_prev, -32768, 32767))
			e_prev = e_curr
		}

		// n = 31 (n_high): H[30] and virtual H[31] = 0.
		h_last := i32(h_src[(n_high - 1) * h_stride])
		e_31 := i32(l_src[n_high * l_stride]) - ((h_last + 1) >> 1)
		dst[(2 * n_high) * dst_stride] = i16(clamp(e_31, -32768, 32767))

		o_30 := (h_last << 1) + ((e_prev + e_31) >> 1)
		dst[(2 * n_high - 1) * dst_stride] = i16(clamp(o_30, -32768, 32767))

		// Extrapolated even[32] uses virtual H[31] = 0, H[32] = 0 -> even[32] = L[32].
		// Used to compute odd[31] (pixel 63), then discarded.
		e_32 := i32(l_src[(n_high + 1) * l_stride])
		o_31 := (e_31 + e_32) >> 1
		dst[(2 * n_high + 1) * dst_stride] = i16(clamp(o_31, -32768, 32767))
	}
}

// Reduce-Extrapolate 3-level 2D inverse 5/3 DWT (64x64 tile: 9+8=17 -> 17+16=33 -> 33+31=64).
rfx_dwt_2d_decode_ext :: proc(src: []i16, tmp: []i16, dst: []i16) {
	copy(dst, src)

	Level :: struct {
		n_low:  int,
		n_high: int,
		out_w:  int,
		hl_off: int,
		lh_off: int,
		hh_off: int,
		ll_off: int,
	}
	levels := [3]Level{
		// Level 3: HL3(8x9)=3807, LH3(9x8)=3879, HH3(8x8)=3951, LL3(9x9)=4015 -> LL2(17x17)=3807
		{n_low = 9,  n_high = 8,  out_w = 17, hl_off = 3807, lh_off = 3879, hh_off = 3951, ll_off = 4015},
		// Level 2: HL2(16x17)=3007, LH2(17x16)=3279, HH2(16x16)=3551, LL2(17x17)=3807 -> LL1(33x33)=3007
		{n_low = 17, n_high = 16, out_w = 33, hl_off = 3007, lh_off = 3279, hh_off = 3551, ll_off = 3807},
		// Level 1: HL1(31x33)=0, LH1(33x31)=1023, HH1(31x31)=2046, LL1(33x33)=3007 -> out(64x64)=0
		{n_low = 33, n_high = 31, out_w = 64, hl_off = 0,    lh_off = 1023, hh_off = 2046, ll_off = 3007},
	}

	for lv in levels {
		// Vertical 1D IDWT:
		//   (LL: n_low x n_low, LH: n_low x n_high) -> tmp_L (n_low wide x out_w high)
		//   (HL: n_high x n_low, HH: n_high x n_high) -> tmp_H (n_high wide x out_w high)
		tmp_l_off := 0
		tmp_h_off := lv.n_low * lv.out_w

		for col in 0 ..< lv.n_low {
			rfx_idwt_1d_ext(
				dst[lv.ll_off + col:], lv.n_low, lv.n_low,
				dst[lv.lh_off + col:], lv.n_low, lv.n_high,
				tmp[tmp_l_off + col:], lv.n_low,
			)
		}
		for col in 0 ..< lv.n_high {
			rfx_idwt_1d_ext(
				dst[lv.hl_off + col:], lv.n_high, lv.n_low,
				dst[lv.hh_off + col:], lv.n_high, lv.n_high,
				tmp[tmp_h_off + col:], lv.n_high,
			)
		}

		// Horizontal 1D IDWT: (tmp_L, tmp_H) -> dst[lv.hl_off] (out_w wide x out_w high)
		for row in 0 ..< lv.out_w {
			rfx_idwt_1d_ext(
				tmp[tmp_l_off + row * lv.n_low:],  1, lv.n_low,
				tmp[tmp_h_off + row * lv.n_high:], 1, lv.n_high,
				dst[lv.hl_off + row * lv.out_w:],  1,
			)
		}
	}
}

// ============================================================================
// Inverse Color Conversion: 11.5 Fixed-Point YCbCr -> BGRA32 (MS-RDPRFX 3.1.8.2.5)
// ============================================================================

rfx_ycbcr_to_bgra32 :: proc(y_in, cb_in, cr_in: []i16, out_bgra: []u8) {
	// R = Y + 128 + 1.402525 * Cr
	// G = Y + 128 - 0.343730 * Cb - 0.714401 * Cr
	// B = Y + 128 + 1.769905 * Cb
	// Inputs are 11.5 fixed-point (unit 1.0 == 32). Fixed-point multipliers use Q16 scaling.
	for i in 0 ..< RFX_TILE_PIXELS {
		y  := i32(y_in[i]) + (128 << 5)
		cb := i32(cb_in[i])
		cr := i32(cr_in[i])

		r_fp := y + ((cr * 91916) >> 16)
		g_fp := y - ((cb * 22527) >> 16) - ((cr * 46819) >> 16)
		b_fp := y + ((cb * 115992) >> 16)

		o := i * 4
		out_bgra[o + 0] = u8(clamp(b_fp >> 5, 0, 255))
		out_bgra[o + 1] = u8(clamp(g_fp >> 5, 0, 255))
		out_bgra[o + 2] = u8(clamp(r_fp >> 5, 0, 255))
		out_bgra[o + 3] = 0xFF
	}
}

// Reconstructs a tile's BGRA32 pixels from its accumulated 11.5 coefficients and blits
// the pixels clipped to `clip_rects` into `dst_bgra`.
@(private = "file")
rfx_render_and_blit_tile :: proc(
	dec: ^RFX_Progressive_Decoder,
	tile: ^RFX_Tile_State,
	x_idx, y_idx: u16,
	clip_rects: []Rect16,
	dst_bgra: []u8,
	dst_w, dst_h, dst_stride: int,
	dirty_x0, dirty_y0, dirty_x1, dirty_y1: ^int,
	has_dirty: ^bool,
) {
	tx0 := int(x_idx) * RFX_TILE_SIZE
	ty0 := int(y_idx) * RFX_TILE_SIZE
	tx1 := tx0 + RFX_TILE_SIZE
	ty1 := ty0 + RFX_TILE_SIZE

	if tx0 >= dst_w || ty0 >= dst_h {
		return
	}

	// Quick rejection if tile doesn't intersect any clip rect.
	intersects_any := false
	for r in clip_rects {
		ix0 := max(tx0, int(r.left))
		iy0 := max(ty0, int(r.top))
		ix1 := min(min(tx1, int(r.right)), dst_w)
		iy1 := min(min(ty1, int(r.bottom)), dst_h)
		if ix1 > ix0 && iy1 > iy0 {
			intersects_any = true
			break
		}
	}
	if !intersects_any {
		return
	}

	if tile.extrapolate {
		rfx_dwt_2d_decode_ext(tile.y_curr[:], dec.dwt_tmp[:], dec.tmp_y[:])
		rfx_dwt_2d_decode_ext(tile.cb_curr[:], dec.dwt_tmp[:], dec.tmp_cb[:])
		rfx_dwt_2d_decode_ext(tile.cr_curr[:], dec.dwt_tmp[:], dec.tmp_cr[:])
	} else {
		rfx_dwt_2d_decode_std(tile.y_curr[:], dec.dwt_tmp[:], dec.tmp_y[:])
		rfx_dwt_2d_decode_std(tile.cb_curr[:], dec.dwt_tmp[:], dec.tmp_cb[:])
		rfx_dwt_2d_decode_std(tile.cr_curr[:], dec.dwt_tmp[:], dec.tmp_cr[:])
	}

	rfx_ycbcr_to_bgra32(dec.tmp_y[:], dec.tmp_cb[:], dec.tmp_cr[:], dec.tile_bgra[:])

	for r in clip_rects {
		ix0 := max(tx0, int(r.left))
		iy0 := max(ty0, int(r.top))
		ix1 := min(min(tx1, int(r.right)), dst_w)
		iy1 := min(min(ty1, int(r.bottom)), dst_h)
		if ix1 <= ix0 || iy1 <= iy0 {
			continue
		}
		copy_w := ix1 - ix0
		row_bytes := copy_w * 4
		sx := ix0 - tx0
		for py in iy0 ..< iy1 {
			sy := py - ty0
			src_off := (sy * RFX_TILE_SIZE + sx) * 4
			dst_off := py * dst_stride + ix0 * 4
			if dst_off >= 0 && dst_off + row_bytes <= len(dst_bgra) {
				copy(dst_bgra[dst_off:dst_off + row_bytes], dec.tile_bgra[src_off:src_off + row_bytes])
			}
		}
		if !has_dirty^ {
			dirty_x0^ = ix0
			dirty_y0^ = iy0
			dirty_x1^ = ix1
			dirty_y1^ = iy1
			has_dirty^ = true
		} else {
			dirty_x0^ = min(dirty_x0^, ix0)
			dirty_y0^ = min(dirty_y0^, iy0)
			dirty_x1^ = max(dirty_x1^, ix1)
			dirty_y1^ = max(dirty_y1^, iy1)
		}
	}
}

// ============================================================================
// Top-Level RFX Progressive Stream Parser & Decoder
// ============================================================================

// Decodes a complete RFX Progressive payload (from CMD_WIRETOSURFACE_2 with CODEC_CAPROGRESSIVE)
// directly into the destination BGRA32 surface buffer.
rfx_progressive_decode :: proc(
	dec: ^RFX_Progressive_Decoder,
	surface_id: u16,
	codec_context_id: u32,
	src: []u8,
	dst_bgra: []u8,
	dst_w, dst_h, dst_stride: int,
) -> (dirty_rect: Rect16, has_dirty: bool, ok: bool) {
	if dec == nil || len(src) < 6 || dst_w <= 0 || dst_h <= 0 || dst_stride < dst_w * 4 || len(dst_bgra) < dst_h * dst_stride {
		return {}, false, false
	}

	ctx := rfx_get_or_create_context(dec, surface_id, codec_context_id)
	c := wire.read_cursor_init(src)

	dx0, dy0, dx1, dy1 := 0, 0, 0, 0

	for wire.remaining(&c) >= 6 {
		block_type, e0 := wire.read_u16_le(&c)
		block_len, e1 := wire.read_u32_le(&c)
		if e0 != .None || e1 != .None || block_len < 6 {
			return {}, has_dirty, false
		}
		body_len := int(block_len) - 6
		body, e2 := wire.read_slice(&c, body_len)
		if e2 != .None {
			return {}, has_dirty, false
		}

		switch block_type {
		case RFX_WBT_SYNC:
			if len(body) < 6 {
				return {}, has_dirty, false
			}
			bc := wire.read_cursor_init(body)
			magic, _ := wire.read_u32_le(&bc)
			ver, _ := wire.read_u16_le(&bc)
			if magic != RFX_PROGRESSIVE_SYNC_MAGIC || ver != RFX_PROGRESSIVE_SYNC_VERSION {
				return {}, has_dirty, false
			}

		case RFX_WBT_CONTEXT:
			if len(body) < 4 {
				return {}, has_dirty, false
			}
			bc := wire.read_cursor_init(body)
			_ = wire.skip(&bc, 1) // ctxId
			tile_size, _ := wire.read_u16_le(&bc)
			flags, _ := wire.read_u8(&bc)
			if tile_size != RFX_TILE_SIZE {
				return {}, has_dirty, false
			}
			ctx.flags = flags

		case RFX_WBT_FRAME_BEGIN:
			if len(body) < 6 {
				return {}, has_dirty, false
			}
			// frameIndex (u32) + regionCount (u16); regions follow as subsequent blocks.

		case RFX_WBT_FRAME_END:
			// End of frame marker.

		case RFX_WBT_REGION:
			if !rfx_decode_region(dec, ctx, body, dst_bgra, dst_w, dst_h, dst_stride, &dx0, &dy0, &dx1, &dy1, &has_dirty) {
				return {}, has_dirty, false
			}

		case:
			// Unknown optional block type: already skipped via blockLen.
		}
	}

	if has_dirty {
		dirty_rect = Rect16 {
			left   = u16(clamp(dx0, 0, 65535)),
			top    = u16(clamp(dy0, 0, 65535)),
			right  = u16(clamp(dx1, 0, 65535)),
			bottom = u16(clamp(dy1, 0, 65535)),
		}
	}
	return dirty_rect, has_dirty, true
}

@(private = "file")
rfx_decode_region :: proc(
	dec: ^RFX_Progressive_Decoder,
	ctx: ^RFX_Encoding_Context,
	body: []u8,
	dst_bgra: []u8,
	dst_w, dst_h, dst_stride: int,
	dx0, dy0, dx1, dy1: ^int,
	has_dirty: ^bool,
) -> bool {
	c := wire.read_cursor_init(body)
	tile_size, e0 := wire.read_u8(&c)
	num_rects, e1 := wire.read_u16_le(&c)
	num_quant, e2 := wire.read_u8(&c)
	num_prog_quant, e3 := wire.read_u8(&c)
	flags, e4 := wire.read_u8(&c)
	num_tiles, e5 := wire.read_u16_le(&c)
	tile_data_size, e6 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || e2 != .None || e3 != .None || e4 != .None || e5 != .None || e6 != .None {
		return false
	}
	if tile_size != RFX_TILE_SIZE {
		return false
	}

	extrapolate := (flags & RFX_DWT_REDUCE_EXTRAPOLATE) != 0

	// 1. Read clipping rects (TS_RFX_RECT: x, y, width, height -> exclusive Rect16).
	if wire.remaining(&c) < int(num_rects) * 8 {
		return false
	}
	clip_rects := make([]Rect16, int(num_rects), context.temp_allocator)
	for i in 0 ..< int(num_rects) {
		rx, _ := wire.read_u16_le(&c)
		ry, _ := wire.read_u16_le(&c)
		rw, _ := wire.read_u16_le(&c)
		rh, _ := wire.read_u16_le(&c)
		clip_rects[i] = Rect16 {
			left   = rx,
			top    = ry,
			right  = u16(min(int(rx) + int(rw), 65535)),
			bottom = u16(min(int(ry) + int(rh), 65535)),
		}
	}

	// 2. Read base quantization tables (5 bytes each).
	if wire.remaining(&c) < int(num_quant) * 5 {
		return false
	}
	quants := make([]RFX_Component_Quant, int(num_quant), context.temp_allocator)
	for i in 0 ..< int(num_quant) {
		qb, qe := wire.read_slice(&c, 5)
		if qe != .None {
			return false
		}
		q, qok := rfx_unpack_component_quant(qb)
		if !qok {
			return false
		}
		quants[i] = q
	}

	// 3. Read progressive quantization tables (16 bytes each: quality + y + cb + cr).
	if wire.remaining(&c) < int(num_prog_quant) * 16 {
		return false
	}
	prog_quants := make([]RFX_Progressive_Quant, int(num_prog_quant), context.temp_allocator)
	for i in 0 ..< int(num_prog_quant) {
		qual, _ := wire.read_u8(&c)
		yb, _ := wire.read_slice(&c, 5)
		cbb, _ := wire.read_slice(&c, 5)
		crb, _ := wire.read_slice(&c, 5)
		qy, _ := rfx_unpack_component_quant(yb)
		qcb, _ := rfx_unpack_component_quant(cbb)
		qcr, _ := rfx_unpack_component_quant(crb)
		prog_quants[i] = RFX_Progressive_Quant{quality = qual, y = qy, cb = qcb, cr = qcr}
	}

	// 4. Read and decode `num_tiles` tile blocks inside `tile_data_size` bytes.
	tile_bytes, te := wire.read_slice(&c, int(tile_data_size))
	if te != .None {
		return false
	}
	tc := wire.read_cursor_init(tile_bytes)
	max_tiles_x := (dst_w + RFX_TILE_SIZE - 1) / RFX_TILE_SIZE
	max_tiles_y := (dst_h + RFX_TILE_SIZE - 1) / RFX_TILE_SIZE

	for _ in 0 ..< int(num_tiles) {
		if wire.remaining(&tc) < 6 {
			return false
		}
		t_type, te0 := wire.read_u16_le(&tc)
		t_len, te1 := wire.read_u32_le(&tc)
		if te0 != .None || te1 != .None || t_len < 6 {
			return false
		}
		t_body, te2 := wire.read_slice(&tc, int(t_len) - 6)
		if te2 != .None {
			return false
		}

		switch t_type {
		case RFX_WBT_TILE_SIMPLE, RFX_WBT_TILE_FIRST:
			is_first := t_type == RFX_WBT_TILE_FIRST
			bc := wire.read_cursor_init(t_body)
			qy_idx, e_qy := wire.read_u8(&bc)
			qcb_idx, e_qcb := wire.read_u8(&bc)
			qcr_idx, e_qcr := wire.read_u8(&bc)
			x_idx, e_xi := wire.read_u16_le(&bc)
			y_idx, e_yi := wire.read_u16_le(&bc)
			t_flags, e_fl := wire.read_u8(&bc)
			if e_qy != .None || e_qcb != .None || e_qcr != .None || e_xi != .None || e_yi != .None || e_fl != .None {
				return false
			}
			quality := u8(0xFF)
			if is_first {
				q_byte, e_q := wire.read_u8(&bc)
				if e_q != .None {
					return false
				}
				quality = q_byte
			}
			y_len, e_yl := wire.read_u16_le(&bc)
			cb_len, e_cbl := wire.read_u16_le(&bc)
			cr_len, e_crl := wire.read_u16_le(&bc)
			tail_len, e_tl := wire.read_u16_le(&bc)
			if e_yl != .None || e_cbl != .None || e_crl != .None || e_tl != .None {
				return false
			}
			y_data, e_yd := wire.read_slice(&bc, int(y_len))
			cb_data, e_cbd := wire.read_slice(&bc, int(cb_len))
			cr_data, e_crd := wire.read_slice(&bc, int(cr_len))
			if e_yd != .None || e_cbd != .None || e_crd != .None || wire.skip(&bc, int(tail_len)) != .None {
				return false
			}
			if int(qy_idx) >= len(quants) || int(qcb_idx) >= len(quants) || int(qcr_idx) >= len(quants) {
				return false
			}

			var_pq := RFX_Progressive_Quant{} // All zeros when quality == 0xFF or TILE_SIMPLE
			if quality != 0xFF {
				if int(quality) >= len(prog_quants) {
					return false
				}
				var_pq = prog_quants[quality]
			}

			if int(x_idx) >= max_tiles_x || int(y_idx) >= max_tiles_y {
				continue
			}
			tile := rfx_get_or_create_tile(dec, ctx, x_idx, y_idx)
			diff_mode := (t_flags & RFX_TILE_DIFFERENCE) != 0 && tile.has_state && tile.extrapolate == extrapolate

			tile.quant_y = quants[qy_idx]
			tile.quant_cb = quants[qcb_idx]
			tile.quant_cr = quants[qcr_idx]
			tile.prog_y = var_pq.y
			tile.prog_cb = var_pq.cb
			tile.prog_cr = var_pq.cr
			tile.extrapolate = extrapolate
			tile.has_state = true

			rfx_decode_first_component(y_data, dec.tmp_y[:], tile.y_curr[:], tile.y_sign[:], tile.quant_y, tile.prog_y, extrapolate, diff_mode)
			rfx_decode_first_component(cb_data, dec.tmp_cb[:], tile.cb_curr[:], tile.cb_sign[:], tile.quant_cb, tile.prog_cb, extrapolate, diff_mode)
			rfx_decode_first_component(cr_data, dec.tmp_cr[:], tile.cr_curr[:], tile.cr_sign[:], tile.quant_cr, tile.prog_cr, extrapolate, diff_mode)

			rfx_render_and_blit_tile(dec, tile, x_idx, y_idx, clip_rects, dst_bgra, dst_w, dst_h, dst_stride, dx0, dy0, dx1, dy1, has_dirty)

		case RFX_WBT_TILE_UPGRADE:
			bc := wire.read_cursor_init(t_body)
			qy_idx, e_qy := wire.read_u8(&bc)
			qcb_idx, e_qcb := wire.read_u8(&bc)
			qcr_idx, e_qcr := wire.read_u8(&bc)
			x_idx, e_xi := wire.read_u16_le(&bc)
			y_idx, e_yi := wire.read_u16_le(&bc)
			quality, e_q := wire.read_u8(&bc)
			y_srl_len, e_ys := wire.read_u16_le(&bc)
			y_raw_len, e_yr := wire.read_u16_le(&bc)
			cb_srl_len, e_cbs := wire.read_u16_le(&bc)
			cb_raw_len, e_cbr := wire.read_u16_le(&bc)
			cr_srl_len, e_crs := wire.read_u16_le(&bc)
			cr_raw_len, e_crr := wire.read_u16_le(&bc)
			if e_qy != .None || e_qcb != .None || e_qcr != .None || e_xi != .None || e_yi != .None || e_q != .None ||
			   e_ys != .None || e_yr != .None || e_cbs != .None || e_cbr != .None || e_crs != .None || e_crr != .None {
				return false
			}
			y_srl, e0 := wire.read_slice(&bc, int(y_srl_len))
			y_raw, e1 := wire.read_slice(&bc, int(y_raw_len))
			cb_srl, e2 := wire.read_slice(&bc, int(cb_srl_len))
			cb_raw, e3 := wire.read_slice(&bc, int(cb_raw_len))
			cr_srl, e4 := wire.read_slice(&bc, int(cr_srl_len))
			cr_raw, e5 := wire.read_slice(&bc, int(cr_raw_len))
			if e0 != .None || e1 != .None || e2 != .None || e3 != .None || e4 != .None || e5 != .None {
				return false
			}
			if int(qy_idx) >= len(quants) || int(qcb_idx) >= len(quants) || int(qcr_idx) >= len(quants) {
				return false
			}

			var_pq := RFX_Progressive_Quant{}
			if quality != 0xFF {
				if int(quality) >= len(prog_quants) {
					return false
				}
				var_pq = prog_quants[quality]
			}

			if int(x_idx) >= max_tiles_x || int(y_idx) >= max_tiles_y {
				continue
			}
			// Upgrade requires an existing initialized tile state; reject malformed orphan upgrades safely.
			key := RFX_Tile_Key{x_idx = x_idx, y_idx = y_idx}
			tile, exists := ctx.tiles[key]
			if !exists || tile == nil || !tile.has_state {
				continue
			}

			curr_qy := quants[qy_idx]
			curr_qcb := quants[qcb_idx]
			curr_qcr := quants[qcr_idx]

			rfx_upgrade_component(y_srl, y_raw, tile.y_curr[:], tile.y_sign[:], tile.quant_y, tile.prog_y, curr_qy, var_pq.y, tile.extrapolate)
			rfx_upgrade_component(cb_srl, cb_raw, tile.cb_curr[:], tile.cb_sign[:], tile.quant_cb, tile.prog_cb, curr_qcb, var_pq.cb, tile.extrapolate)
			rfx_upgrade_component(cr_srl, cr_raw, tile.cr_curr[:], tile.cr_sign[:], tile.quant_cr, tile.prog_cr, curr_qcr, var_pq.cr, tile.extrapolate)

			tile.quant_y = curr_qy
			tile.quant_cb = curr_qcb
			tile.quant_cr = curr_qcr
			tile.prog_y = var_pq.y
			tile.prog_cb = var_pq.cb
			tile.prog_cr = var_pq.cr

			rfx_render_and_blit_tile(dec, tile, x_idx, y_idx, clip_rects, dst_bgra, dst_w, dst_h, dst_stride, dx0, dy0, dx1, dy1, has_dirty)

		case:
			// Unknown tile block type: already skipped via t_len.
		}
	}

	return true
}
