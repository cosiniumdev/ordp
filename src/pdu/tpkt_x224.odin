package pdu

import "../wire"

// TPKT (RFC 1006) + X.224 (ISO 8073) + MS-RDPBCGR Connection Initiation.

TPKT_VERSION     :: u8(3)
TPKT_HEADER_SIZE :: 4

X224_TPDU_CR   :: u8(0xE0) // Connection Request
X224_TPDU_CC   :: u8(0xD0) // Connection Confirm
X224_TPDU_DATA :: u8(0xF0) // Data

// RDP Negotiation Protocol flags (MS-RDPBCGR 2.2.1.1.1)
SEC_PROTOCOL_RDP       :: u32(0x00000000)
SEC_PROTOCOL_SSL       :: u32(0x00000001)
SEC_PROTOCOL_HYBRID    :: u32(0x00000002)
SEC_PROTOCOL_HYBRID_EX :: u32(0x00000008)

NEG_TYPE_REQ     :: u8(0x01)
NEG_TYPE_RSP     :: u8(0x02)
NEG_TYPE_FAILURE :: u8(0x03)

Error :: enum {
	None,
	Wire_Error,
	Invalid_TPKT,
	Invalid_X224,
	Negotiation_Failed,
	Invalid_MCS,
	Invalid_GCC,
	Invalid_Share_Header,
	Invalid_Fast_Path,
	Unsupported,
}

Neg_Confirm :: struct {
	selected_protocol: u32,
	flags:             u8,
	failure_code:      u32,
	failed:            bool,
}

// Wrap a payload in a 4-byte TPKT header.
tpkt_wrap :: proc(payload: []u8, allocator := context.allocator) -> []u8 {
	total := TPKT_HEADER_SIZE + len(payload)
	b := wire.write_buf_init(total, allocator)
	wire.write_u8(&b, TPKT_VERSION)
	wire.write_u8(&b, 0)
	wire.write_u16_be(&b, u16(total))
	wire.write_bytes(&b, payload)
	return b.data[:]
}

// Wrap a payload in TPKT + X.224 Data TPDU (7 bytes overhead).
x224_wrap_data :: proc(payload: []u8, allocator := context.allocator) -> []u8 {
	total := TPKT_HEADER_SIZE + 3 + len(payload)
	b := wire.write_buf_init(total, allocator)
	wire.write_u8(&b, TPKT_VERSION)
	wire.write_u8(&b, 0)
	wire.write_u16_be(&b, u16(total))
	wire.write_u8(&b, 2) // X.224 LI
	wire.write_u8(&b, X224_TPDU_DATA)
	wire.write_u8(&b, 0x80) // EOT
	wire.write_bytes(&b, payload)
	return b.data[:]
}

// Unwrap an X.224 Data TPDU from the body of a TPKT packet (bytes after the 4-byte TPKT header).
x224_unwrap_data :: proc(tpkt_body: []u8) -> (payload: []u8, err: Error) {
	c := wire.read_cursor_init(tpkt_body)
	li, e0 := wire.read_u8(&c)
	if e0 != .None || li < 2 {
		return nil, .Invalid_X224
	}
	code, e1 := wire.read_u8(&c)
	if e1 != .None || (code & 0xF0) != X224_TPDU_DATA {
		return nil, .Invalid_X224
	}
	if wire.skip(&c, int(li) - 1) != .None {
		return nil, .Invalid_X224
	}
	return wire.remaining_slice(&c), .None
}

// Encode TPKT + X.224 Connection Request with RDP_NEG_REQ.
encode_x224_connection_request :: proc(
	requested_protocols: u32,
	cookie_user := "",
	allocator := context.allocator,
) -> []u8 {
	body := wire.write_buf_init(64, context.temp_allocator)
	// Fixed CR header (6 bytes after LI): dst-ref(2), src-ref(2), class(1)
	li_pos := len(body.data)
	wire.write_u8(&body, 0) // LI placeholder
	wire.write_u8(&body, X224_TPDU_CR)
	wire.write_u16_be(&body, 0) // dst-ref
	wire.write_u16_be(&body, 0) // src-ref
	wire.write_u8(&body, 0) // class 0

	if len(cookie_user) > 0 {
		wire.write_bytes(&body, transmute([]u8)string("Cookie: mstshash="))
		n := min(len(cookie_user), 9)
		wire.write_bytes(&body, transmute([]u8)cookie_user[:n])
		wire.write_bytes(&body, transmute([]u8)string("\r\n"))
	}

	// RDP_NEG_REQ (8 bytes)
	wire.write_u8(&body, NEG_TYPE_REQ)
	wire.write_u8(&body, 0) // flags
	wire.write_u16_le(&body, 8) // length
	wire.write_u32_le(&body, requested_protocols)

	body.data[li_pos] = u8(len(body.data) - 1)
	return tpkt_wrap(wire.write_buf_bytes(&body), allocator)
}

// Decode X.224 Connection Confirm from the body of a TPKT packet (bytes after 4-byte TPKT header).
decode_x224_connection_confirm :: proc(tpkt_body: []u8) -> (res: Neg_Confirm, err: Error) {
	c := wire.read_cursor_init(tpkt_body)
	li, e0 := wire.read_u8(&c)
	if e0 != .None || int(li) + 1 > len(tpkt_body) || li < 6 {
		return res, .Invalid_X224
	}
	code, e1 := wire.read_u8(&c)
	if e1 != .None || (code & 0xF0) != X224_TPDU_CC {
		return res, .Invalid_X224
	}
	// Skip dst-ref(2), src-ref(2), class(1)
	if wire.skip(&c, 5) != .None {
		return res, .Invalid_X224
	}

	// Optional RDP_NEG_RSP / RDP_NEG_FAILURE (8 bytes)
	if wire.remaining(&c) >= 8 {
		neg_type, _ := wire.read_u8(&c)
		flags, _ := wire.read_u8(&c)
		neg_len, _ := wire.read_u16_le(&c)
		val, _ := wire.read_u32_le(&c)
		if neg_len != 8 {
			return res, .Invalid_X224
		}
		if neg_type == NEG_TYPE_RSP {
			res.flags = flags
			res.selected_protocol = val
		} else if neg_type == NEG_TYPE_FAILURE {
			res.failed = true
			res.failure_code = val
			return res, .Negotiation_Failed
		}
	}
	return res, .None
}
