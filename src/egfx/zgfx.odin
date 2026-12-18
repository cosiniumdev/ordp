package egfx

import "core:mem"
import "../wire"

// MS-RDPEGFX ZGFX (RDP 8.0) Bulk Data Decompressor.
// Uses a 512-entry (9-bit) O(1) prefix lookup table and 2.5 MB circular history window.

ZGFX_HISTORY_SIZE         :: 2_500_000
ZGFX_MAX_DECOMPRESSED_SEG :: 64 * 1024 * 1024

ZGFX_SEG_SINGLE    :: u8(0xE0)
ZGFX_SEG_MULTIPART :: u8(0xE1)

ZGFX_PACKET_COMPRESSED :: u8(0x20)
ZGFX_PACKET_TYPE_RDP8  :: u8(0x04)

ZGFX_Error :: enum {
	None,
	Invalid_Descriptor,
	Invalid_Compression_Type,
	Truncated,
	Invalid_Token,
	Invalid_Distance,
	Size_Mismatch,
	Limit_Exceeded,
}

ZGFX_Token_Kind :: enum u8 {
	Null_Literal,
	Literal,
	Match,
}

ZGFX_Token :: struct {
	prefix:     u16,
	prefix_len: u8,
	kind:       ZGFX_Token_Kind,
	literal:    u8,
	dist_bits:  u8,
	dist_base:  u32,
}

// 40-entry static prefix table from MS-RDPEGFX 3.1.9.1.2.1 (max prefix length = 9 bits).
@(rodata)
ZGFX_TOKENS := [40]ZGFX_Token {
	{0b0, 1, .Null_Literal, 0, 0, 0},
	{0b11000, 5, .Literal, 0x00, 0, 0},
	{0b11001, 5, .Literal, 0x01, 0, 0},
	{0b110100, 6, .Literal, 0x02, 0, 0},
	{0b110101, 6, .Literal, 0x03, 0, 0},
	{0b110110, 6, .Literal, 0xFF, 0, 0},
	{0b1101110, 7, .Literal, 0x04, 0, 0},
	{0b1101111, 7, .Literal, 0x05, 0, 0},
	{0b1110000, 7, .Literal, 0x06, 0, 0},
	{0b1110001, 7, .Literal, 0x07, 0, 0},
	{0b1110010, 7, .Literal, 0x08, 0, 0},
	{0b1110011, 7, .Literal, 0x09, 0, 0},
	{0b1110100, 7, .Literal, 0x0A, 0, 0},
	{0b1110101, 7, .Literal, 0x0B, 0, 0},
	{0b1110110, 7, .Literal, 0x3A, 0, 0},
	{0b1110111, 7, .Literal, 0x3B, 0, 0},
	{0b1111000, 7, .Literal, 0x3C, 0, 0},
	{0b1111001, 7, .Literal, 0x3D, 0, 0},
	{0b1111010, 7, .Literal, 0x3E, 0, 0},
	{0b1111011, 7, .Literal, 0x3F, 0, 0},
	{0b1111100, 7, .Literal, 0x40, 0, 0},
	{0b1111101, 7, .Literal, 0x80, 0, 0},
	{0b11111100, 8, .Literal, 0x0C, 0, 0},
	{0b11111101, 8, .Literal, 0x38, 0, 0},
	{0b11111110, 8, .Literal, 0x39, 0, 0},
	{0b11111111, 8, .Literal, 0x66, 0, 0},
	{0b10001, 5, .Match, 0, 5, 0},
	{0b10010, 5, .Match, 0, 7, 32},
	{0b10011, 5, .Match, 0, 9, 160},
	{0b10100, 5, .Match, 0, 10, 672},
	{0b10101, 5, .Match, 0, 12, 1_696},
	{0b101100, 6, .Match, 0, 14, 5_792},
	{0b101101, 6, .Match, 0, 15, 22_176},
	{0b1011100, 7, .Match, 0, 18, 54_944},
	{0b1011101, 7, .Match, 0, 20, 317_088},
	{0b10111100, 8, .Match, 0, 20, 1_365_664},
	{0b10111101, 8, .Match, 0, 21, 2_414_240},
	{0b101111100, 9, .Match, 0, 22, 4_511_392},
	{0b101111101, 9, .Match, 0, 23, 8_705_696},
	{0b101111110, 9, .Match, 0, 24, 17_094_304},
}

ZGFX_Decompressor :: struct {
	history:   []u8,
	hist_pos:  int,
	lut:       [512]u8, // Maps 9-bit prefix -> token index (0xFF = invalid)
	allocator: mem.Allocator,
}

zgfx_init :: proc(allocator := context.allocator) -> ZGFX_Decompressor {
	z := ZGFX_Decompressor {
		history   = make([]u8, ZGFX_HISTORY_SIZE, allocator),
		hist_pos  = 0,
		allocator = allocator,
	}
	for i in 0 ..< 512 {
		z.lut[i] = 0xFF
	}
	for idx in 0 ..< len(ZGFX_TOKENS) {
		tok := ZGFX_TOKENS[idx]
		shift := uint(9 - tok.prefix_len)
		base := int(tok.prefix) << shift
		count := 1 << shift
		for k in 0 ..< count {
			z.lut[base + k] = u8(idx)
		}
	}
	return z
}

zgfx_destroy :: proc(z: ^ZGFX_Decompressor) {
	delete(z.history, z.allocator)
	z.history = nil
}

@(private)
zgfx_push_byte :: #force_inline proc(z: ^ZGFX_Decompressor, b: u8, out: ^[dynamic]u8) {
	z.history[z.hist_pos] = b
	z.hist_pos += 1
	if z.hist_pos >= ZGFX_HISTORY_SIZE {
		z.hist_pos = 0
	}
	append(out, b)
}

@(private)
zgfx_push_slice :: proc(z: ^ZGFX_Decompressor, data: []u8, out: ^[dynamic]u8) {
	append(out, ..data)
	rem := data
	for len(rem) > 0 {
		space := ZGFX_HISTORY_SIZE - z.hist_pos
		n := min(len(rem), space)
		copy(z.history[z.hist_pos:z.hist_pos + n], rem[:n])
		z.hist_pos += n
		if z.hist_pos >= ZGFX_HISTORY_SIZE {
			z.hist_pos = 0
		}
		rem = rem[n:]
	}
}

@(private)
Bit_Reader :: struct {
	data:       []u8,
	bit_pos:    int,
	total_bits: int,
}

@(private)
br_remaining :: #force_inline proc(br: ^Bit_Reader) -> int {
	return br.total_bits - br.bit_pos
}

// Fast MSB-first peek of up to 24 bits (zero-padded past total_bits for O(1) 9-bit LUT lookup).
@(private)
br_peek9_padded :: #force_inline proc(br: ^Bit_Reader) -> u32 {
	byte_idx := br.bit_pos >> 3
	bit_off := uint(br.bit_pos & 7)
	b0 := u32(br.data[byte_idx]) if byte_idx < len(br.data) else 0
	b1 := u32(br.data[byte_idx + 1]) if byte_idx + 1 < len(br.data) else 0
	b2 := u32(br.data[byte_idx + 2]) if byte_idx + 2 < len(br.data) else 0
	word := (b0 << 16) | (b1 << 8) | b2
	return (word >> (15 - bit_off)) & 0x1FF
}

// Fast MSB-first read of 1..24 bits.
@(private)
br_read_bits :: #force_inline proc(br: ^Bit_Reader, n: int) -> (u32, bool) {
	if n > br_remaining(br) {
		return 0, false
	}
	byte_idx := br.bit_pos >> 3
	bit_off := uint(br.bit_pos & 7)
	b0 := u32(br.data[byte_idx]) if byte_idx < len(br.data) else 0
	b1 := u32(br.data[byte_idx + 1]) if byte_idx + 1 < len(br.data) else 0
	b2 := u32(br.data[byte_idx + 2]) if byte_idx + 2 < len(br.data) else 0
	b3 := u32(br.data[byte_idx + 3]) if byte_idx + 3 < len(br.data) else 0
	word := (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
	br.bit_pos += n
	return (word << bit_off) >> uint(32 - n), true
}

@(private)
zgfx_decompress_segment :: proc(z: ^ZGFX_Decompressor, flags_byte: u8, seg: []u8, out: ^[dynamic]u8) -> (written: int, err: ZGFX_Error) {
	if (flags_byte & 0x0F) != ZGFX_PACKET_TYPE_RDP8 {
		return 0, .Invalid_Compression_Type
	}
	if len(seg) == 0 {
		return 0, .None
	}
	if (flags_byte & ZGFX_PACKET_COMPRESSED) == 0 {
		zgfx_push_slice(z, seg, out)
		return len(seg), .None
	}

	trailing_unused := int(seg[len(seg) - 1] & 0x07)
	total_bits := (len(seg) - 1) * 8 - trailing_unused
	if total_bits < 0 {
		return 0, .Truncated
	}
	br := Bit_Reader{data = seg, bit_pos = 0, total_bits = total_bits}

	for br_remaining(&br) > 0 {
		idx := z.lut[br_peek9_padded(&br)]
		if idx == 0xFF {
			return written, .Invalid_Token
		}
		tok := ZGFX_TOKENS[idx]
		if br_remaining(&br) < int(tok.prefix_len) {
			return written, .Invalid_Token
		}
		br.bit_pos += int(tok.prefix_len)

		switch tok.kind {
		case .Null_Literal:
			v, ok_v := br_read_bits(&br, 8)
			if !ok_v {
				return written, .Truncated
			}
			zgfx_push_byte(z, u8(v), out)
			written += 1

		case .Literal:
			zgfx_push_byte(z, tok.literal, out)
			written += 1

		case .Match:
			dist_val, ok_d := br_read_bits(&br, int(tok.dist_bits))
			if !ok_d {
				return written, .Truncated
			}
			distance := int(tok.dist_base + dist_val)
			if distance == 0 {
				// Unencoded byte run: 15-bit length, align to byte boundary, copy raw bytes.
				run_len_u32, ok_r := br_read_bits(&br, 15)
				if !ok_r {
					return written, .Truncated
				}
				run_len := int(run_len_u32)
				if written + run_len > ZGFX_MAX_DECOMPRESSED_SEG {
					return written, .Limit_Exceeded
				}
				rem_mod := br.bit_pos & 7
				if rem_mod != 0 {
					pad := 8 - rem_mod
					if br_remaining(&br) < pad {
						return written, .Truncated
					}
					br.bit_pos += pad
				}
				byte_off := br.bit_pos >> 3
				if br_remaining(&br) < run_len * 8 || byte_off + run_len > len(seg) {
					return written, .Truncated
				}
				zgfx_push_slice(z, seg[byte_off:byte_off + run_len], out)
				br.bit_pos += run_len * 8
				written += run_len
			} else {
				if distance > ZGFX_HISTORY_SIZE {
					return written, .Invalid_Distance
				}
				// Read unary count of leading 1-bits followed by a 0-bit
				ones := 0
				for {
					bit, ok_b := br_read_bits(&br, 1)
					if !ok_b {
						return written, .Truncated
					}
					if bit == 0 {
						break
					}
					ones += 1
					if ones > 24 {
						return written, .Invalid_Token
					}
				}
				match_len := 3
				if ones > 0 {
					extra_bits := ones + 1
					extra, ok_e := br_read_bits(&br, extra_bits)
					if !ok_e {
						return written, .Truncated
					}
					match_len = (1 << uint(extra_bits)) + int(extra)
				}
				if written + match_len > ZGFX_MAX_DECOMPRESSED_SEG {
					return written, .Limit_Exceeded
				}
				src_pos := z.hist_pos - distance
				if src_pos < 0 {
					src_pos += ZGFX_HISTORY_SIZE
				}
				for _ in 0 ..< match_len {
					b := z.history[src_pos]
					src_pos += 1
					if src_pos >= ZGFX_HISTORY_SIZE {
						src_pos = 0
					}
					zgfx_push_byte(z, b, out)
				}
				written += match_len
			}
		}

		if written > ZGFX_MAX_DECOMPRESSED_SEG {
			return written, .Limit_Exceeded
		}
	}
	return written, .None
}

// Decompress one complete ZGFX segmented PDU (0xE0 single or 0xE1 multipart) into `out`.
zgfx_decompress :: proc(z: ^ZGFX_Decompressor, input: []u8, out: ^[dynamic]u8) -> ZGFX_Error {
	c := wire.read_cursor_init(input)
	desc, e0 := wire.read_u8(&c)
	if e0 != .None {
		return .Truncated
	}
	switch desc {
	case ZGFX_SEG_SINGLE:
		flags_byte, e1 := wire.read_u8(&c)
		if e1 != .None {
			return .Truncated
		}
		_, err := zgfx_decompress_segment(z, flags_byte, wire.remaining_slice(&c), out)
		return err

	case ZGFX_SEG_MULTIPART:
		seg_count, e1 := wire.read_u16_le(&c)
		uncomp_size, e2 := wire.read_u32_le(&c)
		if e1 != .None || e2 != .None {
			return .Truncated
		}
		total_written := 0
		for _ in 0 ..< int(seg_count) {
			seg_len, e_sl := wire.read_u32_le(&c)
			if e_sl != .None || seg_len < 1 {
				return .Truncated
			}
			seg_bytes, e_sb := wire.read_slice(&c, int(seg_len))
			if e_sb != .None {
				return .Truncated
			}
			w, seg_err := zgfx_decompress_segment(z, seg_bytes[0], seg_bytes[1:], out)
			if seg_err != .None {
				return seg_err
			}
			total_written += w
		}
		if u32(total_written) != uncomp_size {
			return .Size_Mismatch
		}
		return .None

	case:
		return .Invalid_Descriptor
	}
}
