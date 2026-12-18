package wire

import "core:encoding/endian"
import "core:strings"
import "core:unicode/utf16"
import "core:unicode/utf8"

Error :: enum {
	None,
	Unexpected_EOF,
	Invalid_Data,
	Invalid_Tag,
	Invalid_Length,
	Overflow,
}

Read_Cursor :: struct {
	data: []u8,
	pos:  int,
}

read_cursor_init :: proc(data: []u8) -> Read_Cursor {
	return Read_Cursor{data = data, pos = 0}
}

remaining :: proc(c: ^Read_Cursor) -> int {
	return len(c.data) - c.pos
}

remaining_slice :: proc(c: ^Read_Cursor) -> []u8 {
	return c.data[c.pos:]
}

skip :: proc(c: ^Read_Cursor, n: int) -> Error {
	if n < 0 || remaining(c) < n {
		return .Unexpected_EOF
	}
	c.pos += n
	return .None
}

peek_u8 :: proc(c: ^Read_Cursor) -> (u8, Error) {
	if remaining(c) < 1 {
		return 0, .Unexpected_EOF
	}
	return c.data[c.pos], .None
}

read_u8 :: proc(c: ^Read_Cursor) -> (u8, Error) {
	if remaining(c) < 1 {
		return 0, .Unexpected_EOF
	}
	v := c.data[c.pos]
	c.pos += 1
	return v, .None
}

read_u16_le :: proc(c: ^Read_Cursor) -> (u16, Error) {
	if remaining(c) < 2 {
		return 0, .Unexpected_EOF
	}
	v, ok := endian.get_u16(c.data[c.pos:c.pos + 2], .Little)
	if !ok {
		return 0, .Unexpected_EOF
	}
	c.pos += 2
	return v, .None
}

read_u16_be :: proc(c: ^Read_Cursor) -> (u16, Error) {
	if remaining(c) < 2 {
		return 0, .Unexpected_EOF
	}
	v, ok := endian.get_u16(c.data[c.pos:c.pos + 2], .Big)
	if !ok {
		return 0, .Unexpected_EOF
	}
	c.pos += 2
	return v, .None
}

read_u32_le :: proc(c: ^Read_Cursor) -> (u32, Error) {
	if remaining(c) < 4 {
		return 0, .Unexpected_EOF
	}
	v, ok := endian.get_u32(c.data[c.pos:c.pos + 4], .Little)
	if !ok {
		return 0, .Unexpected_EOF
	}
	c.pos += 4
	return v, .None
}

read_u32_be :: proc(c: ^Read_Cursor) -> (u32, Error) {
	if remaining(c) < 4 {
		return 0, .Unexpected_EOF
	}
	v, ok := endian.get_u32(c.data[c.pos:c.pos + 4], .Big)
	if !ok {
		return 0, .Unexpected_EOF
	}
	c.pos += 4
	return v, .None
}

read_u64_le :: proc(c: ^Read_Cursor) -> (u64, Error) {
	if remaining(c) < 8 {
		return 0, .Unexpected_EOF
	}
	v, ok := endian.get_u64(c.data[c.pos:c.pos + 8], .Little)
	if !ok {
		return 0, .Unexpected_EOF
	}
	c.pos += 8
	return v, .None
}

read_u64_be :: proc(c: ^Read_Cursor) -> (u64, Error) {
	if remaining(c) < 8 {
		return 0, .Unexpected_EOF
	}
	v, ok := endian.get_u64(c.data[c.pos:c.pos + 8], .Big)
	if !ok {
		return 0, .Unexpected_EOF
	}
	c.pos += 8
	return v, .None
}

read_slice :: proc(c: ^Read_Cursor, n: int) -> ([]u8, Error) {
	if n < 0 || remaining(c) < n {
		return nil, .Unexpected_EOF
	}
	s := c.data[c.pos:c.pos + n]
	c.pos += n
	return s, .None
}

Write_Buf :: struct {
	data: [dynamic]u8,
}

write_buf_init :: proc(cap := 256, allocator := context.allocator) -> Write_Buf {
	return Write_Buf{data = make([dynamic]u8, 0, cap, allocator)}
}

write_buf_destroy :: proc(b: ^Write_Buf) {
	delete(b.data)
}

write_buf_clear :: proc(b: ^Write_Buf) {
	clear(&b.data)
}

write_buf_bytes :: proc(b: ^Write_Buf) -> []u8 {
	return b.data[:]
}

write_u8 :: proc(b: ^Write_Buf, v: u8) {
	append(&b.data, v)
}

write_u16_le :: proc(b: ^Write_Buf, v: u16) {
	buf: [2]u8
	endian.put_u16(buf[:], .Little, v)
	append(&b.data, ..buf[:])
}

write_u16_be :: proc(b: ^Write_Buf, v: u16) {
	buf: [2]u8
	endian.put_u16(buf[:], .Big, v)
	append(&b.data, ..buf[:])
}

write_u32_le :: proc(b: ^Write_Buf, v: u32) {
	buf: [4]u8
	endian.put_u32(buf[:], .Little, v)
	append(&b.data, ..buf[:])
}

write_u32_be :: proc(b: ^Write_Buf, v: u32) {
	buf: [4]u8
	endian.put_u32(buf[:], .Big, v)
	append(&b.data, ..buf[:])
}

write_u64_le :: proc(b: ^Write_Buf, v: u64) {
	buf: [8]u8
	endian.put_u64(buf[:], .Little, v)
	append(&b.data, ..buf[:])
}

write_u64_be :: proc(b: ^Write_Buf, v: u64) {
	buf: [8]u8
	endian.put_u64(buf[:], .Big, v)
	append(&b.data, ..buf[:])
}

write_bytes :: proc(b: ^Write_Buf, data: []u8) {
	append(&b.data, ..data)
}

write_zeros :: proc(b: ^Write_Buf, count: int) {
	if count <= 0 {
		return
	}
	old_len := len(b.data)
	resize(&b.data, old_len + count)
}

// Write a UTF-8 string encoded as UTF-16LE into the buffer (optionally null-terminated).
write_utf16_le :: proc(b: ^Write_Buf, s: string, null_terminate := false) {
	units := make([]u16, len(s) * 2 + 1, context.temp_allocator)
	n := utf16.encode_string(units, s)
	for i in 0 ..< n {
		write_u16_le(b, units[i])
	}
	if null_terminate {
		write_u16_le(b, 0)
	}
}

// Encode a UTF-8 string into newly allocated UTF-16LE bytes.
encode_utf16_le :: proc(s: string, null_terminate := false, allocator := context.allocator) -> []u8 {
	b := write_buf_init(len(s) * 2 + 2, allocator)
	write_utf16_le(&b, s, null_terminate)
	return b.data[:]
}

// Decode UTF-16LE bytes into a newly allocated UTF-8 string (stripping any trailing NULs).
decode_utf16_le :: proc(raw: []u8, allocator := context.allocator) -> string {
	n := len(raw) / 2
	if n == 0 {
		return ""
	}
	units := make([]u16, n, context.temp_allocator)
	for i in 0 ..< n {
		v, _ := endian.get_u16(raw[i * 2:i * 2 + 2], .Little)
		units[i] = v
	}
	for n > 0 && units[n - 1] == 0 {
		n -= 1
	}
	if n == 0 {
		return ""
	}
	runes := make([]rune, n, context.temp_allocator)
	b := strings.builder_make(0, n, allocator)
	n_runes := utf16.decode(runes, units[:n])
	for r in runes[:n_runes] {
		buf, sz := utf8.encode_rune(r)
		strings.write_bytes(&b, buf[:sz])
	}
	return strings.to_string(b)
}

// Patch a u16 little-endian value at an earlier offset in Write_Buf.
patch_u16_le :: proc(b: ^Write_Buf, offset: int, v: u16) {
	endian.put_u16(b.data[offset:offset + 2], .Little, v)
}

// Patch a u16 big-endian value at an earlier offset in Write_Buf.
patch_u16_be :: proc(b: ^Write_Buf, offset: int, v: u16) {
	endian.put_u16(b.data[offset:offset + 2], .Big, v)
}

// Patch a u32 little-endian value at an earlier offset in Write_Buf.
patch_u32_le :: proc(b: ^Write_Buf, offset: int, v: u32) {
	endian.put_u32(b.data[offset:offset + 4], .Little, v)
}
