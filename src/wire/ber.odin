package wire

// ASN.1 BER / DER primitives used by MCS (T.125) and CredSSP (MS-CSSP).

BER_PC_PRIMITIVE :: u8(0x00)
BER_PC_CONSTRUCT :: u8(0x20)

BER_CLASS_UNIVERSAL   :: u8(0x00)
BER_CLASS_APPLICATION :: u8(0x40)
BER_CLASS_CONTEXT     :: u8(0x80)

BER_TAG_MASK         :: u8(0x1F)
BER_TAG_BOOLEAN      :: u8(0x01)
BER_TAG_INTEGER      :: u8(0x02)
BER_TAG_OCTET_STRING :: u8(0x04)
BER_TAG_ENUMERATED   :: u8(0x0A)
BER_TAG_SEQUENCE     :: u8(0x10)

ber_sizeof_length :: proc(length: int) -> int {
	if length < 0x80 {
		return 1
	} else if length <= 0xFF {
		return 2
	} else if length <= 0xFFFF {
		return 3
	}
	return 4
}

ber_write_length :: proc(b: ^Write_Buf, length: int) {
	if length < 0x80 {
		write_u8(b, u8(length))
	} else if length <= 0xFF {
		write_u8(b, 0x81)
		write_u8(b, u8(length))
	} else if length <= 0xFFFF {
		write_u8(b, 0x82)
		write_u16_be(b, u16(length))
	} else {
		write_u8(b, 0x83)
		write_u8(b, u8((length >> 16) & 0xFF))
		write_u16_be(b, u16(length & 0xFFFF))
	}
}

ber_read_length :: proc(c: ^Read_Cursor) -> (length: int, err: Error) {
	first := read_u8(c) or_return
	if (first & 0x80) == 0 {
		return int(first), .None
	}
	num_bytes := int(first & 0x7F)
	if num_bytes == 0 || num_bytes > 4 {
		return 0, .Invalid_Length
	}
	length = 0
	for _ in 0 ..< num_bytes {
		octet := read_u8(c) or_return
		length = (length << 8) | int(octet)
	}
	return length, .None
}

ber_write_application_tag :: proc(b: ^Write_Buf, tagnum: u8, length: int) {
	if tagnum > 0x1E {
		write_u8(b, BER_CLASS_APPLICATION | BER_PC_CONSTRUCT | BER_TAG_MASK)
		write_u8(b, tagnum)
	} else {
		write_u8(b, BER_CLASS_APPLICATION | BER_PC_CONSTRUCT | (tagnum & BER_TAG_MASK))
	}
	ber_write_length(b, length)
}

ber_read_application_tag :: proc(c: ^Read_Cursor, tagnum: u8) -> (length: int, err: Error) {
	ident := read_u8(c) or_return
	if tagnum > 0x1E {
		if ident != (BER_CLASS_APPLICATION | BER_PC_CONSTRUCT | BER_TAG_MASK) {
			return 0, .Invalid_Tag
		}
		actual := read_u8(c) or_return
		if actual != tagnum {
			return 0, .Invalid_Tag
		}
	} else {
		if ident != (BER_CLASS_APPLICATION | BER_PC_CONSTRUCT | (tagnum & BER_TAG_MASK)) {
			return 0, .Invalid_Tag
		}
	}
	return ber_read_length(c)
}

ber_write_sequence_tag :: proc(b: ^Write_Buf, length: int) {
	write_u8(b, BER_CLASS_UNIVERSAL | BER_PC_CONSTRUCT | BER_TAG_SEQUENCE)
	ber_write_length(b, length)
}

ber_read_sequence_tag :: proc(c: ^Read_Cursor) -> (length: int, err: Error) {
	ident := read_u8(c) or_return
	if ident != (BER_CLASS_UNIVERSAL | BER_PC_CONSTRUCT | BER_TAG_SEQUENCE) {
		return 0, .Invalid_Tag
	}
	return ber_read_length(c)
}

ber_write_context_tag :: proc(b: ^Write_Buf, tagnum: u8, length: int) {
	write_u8(b, BER_CLASS_CONTEXT | BER_PC_CONSTRUCT | (tagnum & BER_TAG_MASK))
	ber_write_length(b, length)
}

ber_read_context_tag :: proc(c: ^Read_Cursor, tagnum: u8) -> (length: int, err: Error) {
	ident := read_u8(c) or_return
	if ident != (BER_CLASS_CONTEXT | BER_PC_CONSTRUCT | (tagnum & BER_TAG_MASK)) {
		return 0, .Invalid_Tag
	}
	return ber_read_length(c)
}

ber_peek_context_tag :: proc(c: ^Read_Cursor, tagnum: u8) -> bool {
	ident, err := peek_u8(c)
	if err != .None {
		return false
	}
	return ident == (BER_CLASS_CONTEXT | BER_PC_CONSTRUCT | (tagnum & BER_TAG_MASK))
}

ber_write_bool :: proc(b: ^Write_Buf, v: bool) {
	write_u8(b, BER_CLASS_UNIVERSAL | BER_PC_PRIMITIVE | BER_TAG_BOOLEAN)
	ber_write_length(b, 1)
	write_u8(b, 0xFF if v else 0x00)
}

ber_read_bool :: proc(c: ^Read_Cursor) -> (val: bool, err: Error) {
	ident := read_u8(c) or_return
	if ident != (BER_CLASS_UNIVERSAL | BER_PC_PRIMITIVE | BER_TAG_BOOLEAN) {
		return false, .Invalid_Tag
	}
	length := ber_read_length(c) or_return
	if length != 1 {
		return false, .Invalid_Length
	}
	v := read_u8(c) or_return
	return v != 0, .None
}

ber_write_enumerated :: proc(b: ^Write_Buf, v: u8) {
	write_u8(b, BER_CLASS_UNIVERSAL | BER_PC_PRIMITIVE | BER_TAG_ENUMERATED)
	ber_write_length(b, 1)
	write_u8(b, v)
}

ber_read_enumerated :: proc(c: ^Read_Cursor) -> (val: u8, err: Error) {
	ident := read_u8(c) or_return
	if ident != (BER_CLASS_UNIVERSAL | BER_PC_PRIMITIVE | BER_TAG_ENUMERATED) {
		return 0, .Invalid_Tag
	}
	length := ber_read_length(c) or_return
	if length != 1 {
		return 0, .Invalid_Length
	}
	return read_u8(c)
}

ber_write_integer :: proc(b: ^Write_Buf, v: u32) {
	write_u8(b, BER_CLASS_UNIVERSAL | BER_PC_PRIMITIVE | BER_TAG_INTEGER)
	if v < 0x80 {
		ber_write_length(b, 1)
		write_u8(b, u8(v))
	} else if v < 0x8000 {
		ber_write_length(b, 2)
		write_u16_be(b, u16(v))
	} else if v < 0x0080_0000 {
		ber_write_length(b, 3)
		write_u8(b, u8(v >> 16))
		write_u16_be(b, u16(v & 0xFFFF))
	} else if v < 0x8000_0000 {
		ber_write_length(b, 4)
		write_u32_be(b, v)
	} else {
		// DER requires a leading 0x00 byte when high bit is set for positive integers.
		ber_write_length(b, 5)
		write_u8(b, 0x00)
		write_u32_be(b, v)
	}
}

ber_read_integer :: proc(c: ^Read_Cursor) -> (val: u64, err: Error) {
	ident := read_u8(c) or_return
	if ident != (BER_CLASS_UNIVERSAL | BER_PC_PRIMITIVE | BER_TAG_INTEGER) {
		return 0, .Invalid_Tag
	}
	length := ber_read_length(c) or_return
	if length < 1 || length > 9 {
		return 0, .Invalid_Length
	}
	bytes := read_slice(c, length) or_return
	val = 0
	for b in bytes {
		val = (val << 8) | u64(b)
	}
	return val, .None
}

ber_write_octet_string :: proc(b: ^Write_Buf, data: []u8) {
	write_u8(b, BER_CLASS_UNIVERSAL | BER_PC_PRIMITIVE | BER_TAG_OCTET_STRING)
	ber_write_length(b, len(data))
	write_bytes(b, data)
}

ber_read_octet_string :: proc(c: ^Read_Cursor) -> (data: []u8, err: Error) {
	ident := read_u8(c) or_return
	if ident != (BER_CLASS_UNIVERSAL | BER_PC_PRIMITIVE | BER_TAG_OCTET_STRING) {
		return nil, .Invalid_Tag
	}
	length := ber_read_length(c) or_return
	return read_slice(c, length)
}

// Wrap already-encoded inner bytes in a DER SEQUENCE.
der_wrap_sequence :: proc(b: ^Write_Buf, inner: []u8) {
	ber_write_sequence_tag(b, len(inner))
	write_bytes(b, inner)
}

// Wrap already-encoded inner bytes in a DER explicit context-specific [tagnum] tag.
der_wrap_context :: proc(b: ^Write_Buf, tagnum: u8, inner: []u8) {
	ber_write_context_tag(b, tagnum, len(inner))
	write_bytes(b, inner)
}
