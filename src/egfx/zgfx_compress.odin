package egfx

import "base:intrinsics"
import "../wire"

// Pure-Odin MS-RDPEGFX ZGFX (RDP 8.0) LZ77 Bulk Compressor.
// Uses the exact 40-entry prefix table from MS-RDPEGFX 3.1.9.1.2.1.
// Matches stay within the current <=65535-byte segment so no persistent history buffer is needed
// on the server while remaining 100% compatible with persistent-history decoders (ordp & mstsc.exe).
// Segments that do not shrink are emitted uncompressed (flags = ZGFX_PACKET_TYPE_RDP8) automatically.

@(private)
ZGFX_Bit_Writer :: struct {
	data:   [dynamic]u8,
	cur:    u8,
	n_bits: uint,
}

@(private)
bw_init :: proc(cap: int, allocator := context.temp_allocator) -> ZGFX_Bit_Writer {
	return ZGFX_Bit_Writer{data = make([dynamic]u8, 0, cap, allocator)}
}

@(private)
bw_write_bits :: #force_inline proc(bw: ^ZGFX_Bit_Writer, val: u32, count: uint) {
	for i := int(count) - 1; i >= 0; i -= 1 {
		bit := u8((val >> uint(i)) & 1)
		bw.cur = (bw.cur << 1) | bit
		bw.n_bits += 1
		if bw.n_bits == 8 {
			append(&bw.data, bw.cur)
			bw.cur = 0
			bw.n_bits = 0
		}
	}
}

@(private)
bw_finish :: proc(bw: ^ZGFX_Bit_Writer) -> []u8 {
	trailing_unused: u8 = 0
	if bw.n_bits > 0 {
		trailing_unused = u8(8 - bw.n_bits)
		bw.cur <<= trailing_unused
		append(&bw.data, bw.cur)
		bw.cur = 0
		bw.n_bits = 0
	}
	append(&bw.data, trailing_unused)
	return bw.data[:]
}

// Lookup table mapping literal byte -> ZGFX_TOKENS index (0 = Null_Literal / 1..25 = short literal).
@(private)
zgfx_literal_tok_idx :: proc(b: u8) -> int {
	switch b {
	case 0x00: return 1
	case 0x01: return 2
	case 0x02: return 3
	case 0x03: return 4
	case 0xFF: return 5
	case 0x04: return 6
	case 0x05: return 7
	case 0x06: return 8
	case 0x07: return 9
	case 0x08: return 10
	case 0x09: return 11
	case 0x0A: return 12
	case 0x0B: return 13
	case 0x3A: return 14
	case 0x3B: return 15
	case 0x3C: return 16
	case 0x3D: return 17
	case 0x3E: return 18
	case 0x3F: return 19
	case 0x40: return 20
	case 0x80: return 21
	case 0x0C: return 22
	case 0x38: return 23
	case 0x39: return 24
	case 0x66: return 25
	}
	return 0
}

@(private)
zgfx_emit_literal :: #force_inline proc(bw: ^ZGFX_Bit_Writer, b: u8) {
	idx := zgfx_literal_tok_idx(b)
	if idx > 0 {
		tok := ZGFX_TOKENS[idx]
		bw_write_bits(bw, u32(tok.prefix), uint(tok.prefix_len))
	} else {
		// Null_Literal: '0' + 8-bit literal
		bw_write_bits(bw, u32(b), 9)
	}
}

@(private)
zgfx_emit_match :: proc(bw: ^ZGFX_Bit_Writer, distance: int, match_len: int) {
	// Distance tokens live at ZGFX_TOKENS[26..39] (within <=65535-byte segment, always fits in [26..33]).
	tok_idx := 26
	for idx := 26; idx < len(ZGFX_TOKENS); idx += 1 {
		tok := ZGFX_TOKENS[idx]
		max_d := int(tok.dist_base) + (1 << uint(tok.dist_bits)) - 1
		if distance <= max_d {
			tok_idx = idx
			break
		}
	}
	tok := ZGFX_TOKENS[tok_idx]
	bw_write_bits(bw, u32(tok.prefix), uint(tok.prefix_len))
	bw_write_bits(bw, u32(distance - int(tok.dist_base)), uint(tok.dist_bits))

	// Match length encoding (MS-RDPEGFX 3.1.9.1.2.1):
	// len == 3 -> single '0' bit
	// len >= 4 -> `ones` 1-bits + '0' + `(ones+1)` extra bits where extra_bits = floor(log2(len)), ones = extra_bits - 1.
	if match_len == 3 {
		bw_write_bits(bw, 0, 1)
		return
	}
	extra_bits: uint = 2
	for (1 << (extra_bits + 1)) <= match_len {
		extra_bits += 1
	}
	ones := extra_bits - 1
	// Write `ones` 1-bits followed by a single 0-bit
	bw_write_bits(bw, (u32(1) << ones) - 1, ones)
	bw_write_bits(bw, 0, 1)
	extra := u32(match_len - (1 << extra_bits))
	bw_write_bits(bw, extra, extra_bits)
}

// Compress a single <= 65535-byte segment. Returns (flags_byte, payload_bytes).
@(private)
zgfx_compress_segment :: proc(raw: []u8, allocator := context.temp_allocator) -> (flags: u8, payload: []u8) {
	n := len(raw)
	if n < 16 {
		return ZGFX_PACKET_TYPE_RDP8, raw
	}

	HASH_BITS :: 14
	HASH_SIZE :: 1 << HASH_BITS
	head := make([]i32, HASH_SIZE, context.temp_allocator)
	for i in 0 ..< HASH_SIZE {
		head[i] = -1
	}

	bw := bw_init(n + 16, allocator)
	max_out := n - 2 // Only keep compressed output if strictly smaller than raw

	pos := 0
	for pos < n {
		if len(bw.data) >= max_out {
			// Incompressible data: bail out early and send raw.
			return ZGFX_PACKET_TYPE_RDP8, raw
		}

		best_len := 0
		best_dist := 0
		if pos + 3 <= n {
			h := ((u32(raw[pos]) << 10) ~ (u32(raw[pos + 1]) << 5) ~ u32(raw[pos + 2])) & (HASH_SIZE - 1)
			prev := int(head[h])
			head[h] = i32(pos)

			if prev >= 0 && prev < pos {
				dist := pos - prev
				if dist >= 1 && dist <= 65535 && raw[prev] == raw[pos] && raw[prev + 1] == raw[pos + 1] && raw[prev + 2] == raw[pos + 2] {
					ml := 3
					limit := min(n - pos, 65535)
					// SWAR 8-byte match scan on little-endian CPUs
					when ODIN_ENDIAN == .Little {
						for ml + 8 <= limit {
							a := intrinsics.unaligned_load(cast(^u64)&raw[prev + ml])
							b := intrinsics.unaligned_load(cast(^u64)&raw[pos + ml])
							diff := a ~ b
							if diff != 0 {
								ml += int(intrinsics.count_trailing_zeros(diff) >> 3)
								break
							}
							ml += 8
						}
					}
					for ml < limit && raw[prev + ml] == raw[pos + ml] {
						ml += 1
					}
					best_len = ml
					best_dist = dist
				}
			}
		}

		if best_len >= 3 {
			zgfx_emit_match(&bw, best_dist, best_len)
			// Update hash for next byte inside short matches for better hit ratio on UI edges
			if best_len <= 16 {
				end_h := min(pos + best_len, n - 2)
				for k := pos + 1; k < end_h; k += 1 {
					hk := ((u32(raw[k]) << 10) ~ (u32(raw[k + 1]) << 5) ~ u32(raw[k + 2])) & (HASH_SIZE - 1)
					head[hk] = i32(k)
				}
			}
			pos += best_len
		} else {
			zgfx_emit_literal(&bw, raw[pos])
			pos += 1
		}
	}

	comp := bw_finish(&bw)
	if len(comp) >= n {
		return ZGFX_PACKET_TYPE_RDP8, raw
	}
	return ZGFX_PACKET_COMPRESSED | ZGFX_PACKET_TYPE_RDP8, comp
}

// Wrap a raw EGFX PDU batch into a ZGFX segmented PDU (0xE0 single or 0xE1 multipart),
// automatically compressing compressible segments and leaving incompressible data raw.
zgfx_compress :: proc(raw_egfx: []u8, allocator := context.allocator) -> []u8 {
	if len(raw_egfx) <= ZGFX_MAX_SEG_SIZE {
		flags, seg := zgfx_compress_segment(raw_egfx, context.temp_allocator)
		b := wire.write_buf_init(2 + len(seg), allocator)
		wire.write_u8(&b, ZGFX_SEG_SINGLE)
		wire.write_u8(&b, flags)
		wire.write_bytes(&b, seg)
		return b.data[:]
	}

	seg_count := (len(raw_egfx) + ZGFX_MAX_SEG_SIZE - 1) / ZGFX_MAX_SEG_SIZE
	b := wire.write_buf_init(7 + seg_count * 5 + len(raw_egfx) / 2, allocator)
	wire.write_u8(&b, ZGFX_SEG_MULTIPART)
	wire.write_u16_le(&b, u16(seg_count))
	wire.write_u32_le(&b, u32(len(raw_egfx)))
	off := 0
	for off < len(raw_egfx) {
		n := min(len(raw_egfx) - off, ZGFX_MAX_SEG_SIZE)
		flags, seg := zgfx_compress_segment(raw_egfx[off:off + n], context.temp_allocator)
		wire.write_u32_le(&b, u32(1 + len(seg)))
		wire.write_u8(&b, flags)
		wire.write_bytes(&b, seg)
		off += n
	}
	return b.data[:]
}
