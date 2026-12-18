package pdu

import "../wire"

// MS-RDPBCGR Network Auto-Reconnect (ARC) packets & Save Session Info decoding
// (Sections 2.2.4.2, 2.2.4.3, 2.2.10.1.1.5, 2.2.5.1.1).

AUTO_RECONNECT_VERSION_1     :: u32(0x00000001)
ARC_PACKET_LEN               :: u32(0x0000001C) // 28 bytes
INFOTYPE_LOGON_EXTENDED_INF  :: u32(0x00000003)
LOGON_EX_AUTORECONNECTCOOKIE :: u32(0x00000001)

// MS-RDPBCGR 2.2.5.1.1 SetErrorInfo codes
ERRINFO_RPC_INITIATED_DISCONNECT        :: u32(0x00000001)
ERRINFO_RPC_INITIATED_LOGOFF            :: u32(0x00000002)
ERRINFO_IDLE_TIMEOUT                    :: u32(0x00000003)
ERRINFO_LOGON_TIMEOUT                   :: u32(0x00000004)
ERRINFO_DISCONNECTED_BY_OTHERCONNECTION :: u32(0x00000005)
ERRINFO_OUT_OF_MEMORY                   :: u32(0x00000006)
ERRINFO_SERVER_DENIED_CONNECTION        :: u32(0x00000007)
ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES  :: u32(0x00000009)
ERRINFO_SERVER_FRESH_CRED_REQUIRED      :: u32(0x0000000A)
ERRINFO_RPC_INITIATED_DISCONNECT_BYUSER :: u32(0x0000000B)
ERRINFO_LOGOFF_BY_USER                  :: u32(0x0000000C)

Arc_Cookie :: struct {
	valid:       bool,
	version:     u32,
	logon_id:    u32,
	random_bits: [16]u8,
}

// Returns true for intentional user disconnect / logoff codes where closing the tab immediately is expected.
is_graceful_disconnect_error :: proc(err_code: u32) -> bool {
	switch err_code {
	case ERRINFO_RPC_INITIATED_DISCONNECT,
	     ERRINFO_RPC_INITIATED_LOGOFF,
	     ERRINFO_RPC_INITIATED_DISCONNECT_BYUSER,
	     ERRINFO_LOGOFF_BY_USER:
		return true
	}
	return false
}

// Human-readable reason for SetErrorInfo codes when keeping the tab open with a reconnect banner.
error_info_description :: proc(err_code: u32) -> string {
	switch err_code {
	case ERRINFO_IDLE_TIMEOUT:
		return "Disconnected due to idle timeout"
	case ERRINFO_LOGON_TIMEOUT:
		return "Disconnected due to logon timeout"
	case ERRINFO_DISCONNECTED_BY_OTHERCONNECTION:
		return "Disconnected by another session"
	case ERRINFO_OUT_OF_MEMORY:
		return "Server out of memory"
	case ERRINFO_SERVER_DENIED_CONNECTION:
		return "Server denied connection"
	case ERRINFO_SERVER_FRESH_CRED_REQUIRED:
		return "Fresh credentials required"
	case:
		return "Session disconnected by server"
	}
}

// Decode ARC_SC_PRIVATE_PACKET from a PDUTYPE2_SAVE_SESSION_INFO Share Data payload.
decode_save_session_info_arc :: proc(payload: []u8) -> (cookie: Arc_Cookie, ok: bool) {
	c := wire.read_cursor_init(payload)
	info_type, e0 := wire.read_u32_le(&c)
	if e0 != .None || info_type != INFOTYPE_LOGON_EXTENDED_INF {
		return cookie, false
	}

	// TS_LOGON_INFO_EXTENDED: Length (u16) + FieldsPresent (u32) + LogonFields[]
	_, e1 := wire.read_u16_le(&c) // Length
	fields_present, e2 := wire.read_u32_le(&c)
	if e1 != .None || e2 != .None || (fields_present & LOGON_EX_AUTORECONNECTCOOKIE) == 0 {
		return cookie, false
	}

	// LOGON_EX_AUTORECONNECTCOOKIE is bit 0, so it is always the first TS_LOGON_INFO_FIELD.
	cb_field, e3 := wire.read_u32_le(&c)
	if e3 != .None || cb_field < ARC_PACKET_LEN {
		return cookie, false
	}
	field_data, e4 := wire.read_slice(&c, int(cb_field))
	if e4 != .None {
		return cookie, false
	}

	fc := wire.read_cursor_init(field_data)
	cb_len, f0 := wire.read_u32_le(&fc)
	ver, f1 := wire.read_u32_le(&fc)
	logon_id, f2 := wire.read_u32_le(&fc)
	rand_slice, f3 := wire.read_slice(&fc, 16)
	if f0 != .None || f1 != .None || f2 != .None || f3 != .None {
		return cookie, false
	}
	if cb_len != ARC_PACKET_LEN || ver != AUTO_RECONNECT_VERSION_1 {
		return cookie, false
	}

	cookie.valid = true
	cookie.version = ver
	cookie.logon_id = logon_id
	copy(cookie.random_bits[:], rand_slice)
	return cookie, true
}

// Encode 28-byte ARC_CS_PRIVATE_PACKET using a precomputed 16-byte HMAC-MD5 security verifier.
encode_arc_cs_packet :: proc(cookie: Arc_Cookie, security_verifier: [16]u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(int(ARC_PACKET_LEN), allocator)
	wire.write_u32_le(&b, ARC_PACKET_LEN)
	wire.write_u32_le(&b, AUTO_RECONNECT_VERSION_1)
	wire.write_u32_le(&b, cookie.logon_id)
	v := security_verifier
	wire.write_bytes(&b, v[:])
	return b.data[:]
}
