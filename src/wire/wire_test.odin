#+build !js
package wire

import "core:testing"

@(test)
test_cursor_le_be_roundtrip :: proc(t: ^testing.T) {
	b := write_buf_init()
	defer write_buf_destroy(&b)

	write_u8(&b, 0xAB)
	write_u16_le(&b, 0x1234)
	write_u16_be(&b, 0x5678)
	write_u32_le(&b, 0xDEADBEEF)
	write_u32_be(&b, 0xCAFEBABE)

	c := read_cursor_init(write_buf_bytes(&b))
	v8, e0 := read_u8(&c)
	testing.expect_value(t, e0, Error.None)
	testing.expect_value(t, v8, u8(0xAB))

	v16le, e1 := read_u16_le(&c)
	testing.expect_value(t, e1, Error.None)
	testing.expect_value(t, v16le, u16(0x1234))

	v16be, e2 := read_u16_be(&c)
	testing.expect_value(t, e2, Error.None)
	testing.expect_value(t, v16be, u16(0x5678))

	v32le, e3 := read_u32_le(&c)
	testing.expect_value(t, e3, Error.None)
	testing.expect_value(t, v32le, u32(0xDEADBEEF))

	v32be, e4 := read_u32_be(&c)
	testing.expect_value(t, e4, Error.None)
	testing.expect_value(t, v32be, u32(0xCAFEBABE))
	testing.expect_value(t, remaining(&c), 0)
}

@(test)
test_ber_roundtrip :: proc(t: ^testing.T) {
	b := write_buf_init()
	defer write_buf_destroy(&b)

	ber_write_application_tag(&b, 101, 42)
	ber_write_integer(&b, 0)
	ber_write_integer(&b, 0x1234)
	ber_write_integer(&b, 0x0012_3456)
	ber_write_bool(&b, true)
	ber_write_enumerated(&b, 3)
	ber_write_octet_string(&b, transmute([]u8)string("hello"))

	c := read_cursor_init(write_buf_bytes(&b))
	app_len, e0 := ber_read_application_tag(&c, 101)
	testing.expect_value(t, e0, Error.None)
	testing.expect_value(t, app_len, 42)

	i0, e1 := ber_read_integer(&c)
	testing.expect_value(t, e1, Error.None)
	testing.expect_value(t, i0, u64(0))

	i1, e2 := ber_read_integer(&c)
	testing.expect_value(t, e2, Error.None)
	testing.expect_value(t, i1, u64(0x1234))

	i2, e3 := ber_read_integer(&c)
	testing.expect_value(t, e3, Error.None)
	testing.expect_value(t, i2, u64(0x0012_3456))

	bv, e4 := ber_read_bool(&c)
	testing.expect_value(t, e4, Error.None)
	testing.expect_value(t, bv, true)

	ev, e5 := ber_read_enumerated(&c)
	testing.expect_value(t, e5, Error.None)
	testing.expect_value(t, ev, u8(3))

	os, e6 := ber_read_octet_string(&c)
	testing.expect_value(t, e6, Error.None)
	testing.expect_value(t, string(os), "hello")
}

@(test)
test_per_roundtrip :: proc(t: ^testing.T) {
	b := write_buf_init()
	defer write_buf_destroy(&b)

	per_write_length(&b, 42)
	per_write_length(&b, 300)
	per_write_u16(&b, 1005, 1001)
	per_write_oid(&b, [6]u8{0, 0, 20, 124, 0, 1})

	c := read_cursor_init(write_buf_bytes(&b))
	l1, e0 := per_read_length(&c)
	testing.expect_value(t, e0, Error.None)
	testing.expect_value(t, l1, u16(42))

	l2, e1 := per_read_length(&c)
	testing.expect_value(t, e1, Error.None)
	testing.expect_value(t, l2, u16(300))

	ch, e2 := per_read_u16(&c, 1001)
	testing.expect_value(t, e2, Error.None)
	testing.expect_value(t, ch, u16(1005))

	oid, e3 := per_read_oid(&c)
	testing.expect_value(t, e3, Error.None)
	testing.expect_value(t, oid, [6]u8{0, 0, 20, 124, 0, 1})
}
