package wire

// ASN.1 PER (Aligned Packed Encoding Rules) primitives used by MCS (T.125) and GCC (T.124).

per_write_length :: proc(b: ^Write_Buf, length: u16) {
	if length > 0x7F {
		write_u16_be(b, length | 0x8000)
	} else {
		write_u8(b, u8(length))
	}
}

per_read_length :: proc(c: ^Read_Cursor) -> (length: u16, err: Error) {
	a := read_u8(c) or_return
	if (a & 0x80) != 0 {
		b := read_u8(c) or_return
		return (u16(a & 0x7F) << 8) | u16(b), .None
	}
	return u16(a), .None
}

per_write_u32 :: proc(b: ^Write_Buf, v: u32) {
	if v <= 0xFF {
		write_u8(b, 1)
		write_u8(b, u8(v))
	} else if v <= 0xFFFF {
		write_u8(b, 2)
		write_u16_be(b, u16(v))
	} else {
		write_u8(b, 4)
		write_u32_be(b, v)
	}
}

per_read_u32 :: proc(c: ^Read_Cursor) -> (val: u32, err: Error) {
	n := read_u8(c) or_return
	switch n {
	case 1:
		v := read_u8(c) or_return
		return u32(v), .None
	case 2:
		v := read_u16_be(c) or_return
		return u32(v), .None
	case 4:
		return read_u32_be(c)
	case:
		return 0, .Invalid_Length
	}
}

per_write_u16 :: proc(b: ^Write_Buf, v: u16, min: u16) {
	write_u16_be(b, v - min)
}

per_read_u16 :: proc(c: ^Read_Cursor, min: u16) -> (val: u16, err: Error) {
	raw := read_u16_be(c) or_return
	v := u32(raw) + u32(min)
	if v > 0xFFFF {
		return 0, .Overflow
	}
	return u16(v), .None
}

per_write_oid :: proc(b: ^Write_Buf, oid: [6]u8) {
	write_u8(b, 5)
	write_u8(b, oid[0] * 40 + oid[1])
	write_u8(b, oid[2])
	write_u8(b, oid[3])
	write_u8(b, oid[4])
	write_u8(b, oid[5])
}

per_read_oid :: proc(c: ^Read_Cursor) -> (oid: [6]u8, err: Error) {
	length := per_read_length(c) or_return
	if length != 5 {
		return oid, .Invalid_Length
	}
	a := read_u8(c) or_return
	oid[0] = a / 40
	oid[1] = a % 40
	oid[2] = read_u8(c) or_return
	oid[3] = read_u8(c) or_return
	oid[4] = read_u8(c) or_return
	oid[5] = read_u8(c) or_return
	return oid, .None
}

per_write_numeric_string :: proc(b: ^Write_Buf, s: []u8, min: int) {
	length := len(s)
	mlength := max(length - min, 0)
	per_write_length(b, u16(mlength))

	i := 0
	for i < length {
		c1 := s[i]
		c2 := s[i + 1] if (i + 1) < length else u8(0x30)
		d1 := (c1 - 0x30) & 0x0F
		d2 := (c2 - 0x30) & 0x0F
		write_u8(b, (d1 << 4) | d2)
		i += 2
	}
}

per_read_numeric_string :: proc(c: ^Read_Cursor, min: int) -> Error {
	raw_len := per_read_length(c) or_return
	total := int(raw_len) + min
	num_bytes := (total + 1) / 2
	return skip(c, num_bytes)
}

per_write_octet_string :: proc(b: ^Write_Buf, data: []u8, min: int) {
	mlength := max(len(data) - min, 0)
	per_write_length(b, u16(mlength))
	write_bytes(b, data)
}

per_read_octet_string :: proc(c: ^Read_Cursor, min: int) -> (data: []u8, err: Error) {
	raw_len := per_read_length(c) or_return
	return read_slice(c, int(raw_len) + min)
}
