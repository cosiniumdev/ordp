#+build !js
package pdu

import "core:testing"
import "../wire"

@(test)
test_x224_nego_request_and_confirm :: proc(t: ^testing.T) {
	req := encode_x224_connection_request(SEC_PROTOCOL_HYBRID | SEC_PROTOCOL_SSL, "alice")
	defer delete(req)

	// Check TPKT header
	testing.expect_value(t, req[0], TPKT_VERSION)
	testing.expect_value(t, int(req[2]) << 8 | int(req[3]), len(req))
	testing.expect_value(t, req[5], X224_TPDU_CR)

	// Synthetic X.224 Connection Confirm selecting PROTOCOL_HYBRID
	cc_body := []u8{
		14, X224_TPDU_CC, 0, 0, 0, 0, 0,
		NEG_TYPE_RSP, 0x03, 8, 0, 0x02, 0x00, 0x00, 0x00,
	}
	confirm, err := decode_x224_connection_confirm(cc_body)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, confirm.selected_protocol, SEC_PROTOCOL_HYBRID)
	testing.expect_value(t, confirm.flags, u8(0x03))
}

@(test)
test_mcs_connect_initial_and_send_data :: proc(t: ^testing.T) {
	ci := encode_mcs_connect_initial(
		Client_GCC_Config{
			desktop_width     = 1920,
			desktop_height    = 1080,
			client_name       = "ordp",
			selected_protocol = SEC_PROTOCOL_HYBRID,
			channels          = {"drdynvc"},
		},
	)
	defer delete(ci)
	testing.expect_value(t, ci[0], TPKT_VERSION)
	testing.expect_value(t, ci[5], X224_TPDU_DATA)
	// MCS Connect-Initial BER tag = 0x7F 0x65 (APPLICATION 101)
	testing.expect_value(t, ci[7], u8(0x7F))
	testing.expect_value(t, ci[8], u8(101))

	// Confirm Active encodes without error and starts with TPKT+X.224 Data
	ca := encode_confirm_active_pdu(1004, 1003, 0x000103EA, 1920, 1080)
	defer delete(ca)
	testing.expect_value(t, ca[0], TPKT_VERSION)
	testing.expect_value(t, ca[5], X224_TPDU_DATA)
}

@(test)
test_fast_path_input_and_output :: proc(t: ^testing.T) {
	key_pkt := encode_fast_path_key_event(0x1E, 0)
	defer delete(key_pkt)
	testing.expect_value(t, len(key_pkt), 4)
	testing.expect_value(t, key_pkt[0], u8(0x04))
	testing.expect_value(t, key_pkt[3], u8(0x1E))

	mouse_pkt := encode_fast_path_mouse_event(PTRFLAGS_MOVE, 640, 480)
	defer delete(mouse_pkt)
	testing.expect_value(t, len(mouse_pkt), 9)
	testing.expect_value(t, mouse_pkt[2], u8(0x20))

	// Decode a Fast-Path Update with single fragment uncompressed payload
	fp_raw := []u8{FASTPATH_UPDATETYPE_SURFCMDS, 4, 0, 0xDE, 0xAD, 0xBE, 0xEF}
	c := wire.read_cursor_init(fp_raw)
	upd, err := decode_fast_path_update(&c)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, upd.update_code, FASTPATH_UPDATETYPE_SURFCMDS)
	testing.expect_value(t, len(upd.data), 4)
}

@(test)
test_demand_active_not_confused_with_license :: proc(t: ^testing.T) {
	// A 0x0190-byte Demand Active has bit 0x0080 set in totalLength, but pduType=0x0011 at bytes [2..4].
	da := []u8{0x90, 0x01, 0x11, 0x00, 0xEA, 0x03, 0x01, 0x02, 0x03, 0x04}
	testing.expect(t, !is_license_pdu(da))
	sc, err := decode_share_control(da)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, sc.pdu_type, PDUTYPE_DEMANDACTIVEPDU)

	// A real Server License PDU has flags=0x0080 and flagsHi=0x0000.
	lic := []u8{0x80, 0x00, 0x00, 0x00, 0xFF, 0x03, 0x10, 0x00}
	testing.expect(t, is_license_pdu(lic))
	_, sc_err := decode_share_control(lic)
	testing.expect_value(t, sc_err, Error.Invalid_Share_Header)
}

@(test)
test_arc_save_session_info_and_client_cookie :: proc(t: ^testing.T) {
	// Build a PDUTYPE2_SAVE_SESSION_INFO payload with INFOTYPE_LOGON_EXTENDED_INF + ARC_SC_PRIVATE_PACKET
	b := wire.write_buf_init(64, context.temp_allocator)
	wire.write_u32_le(&b, INFOTYPE_LOGON_EXTENDED_INF)
	wire.write_u16_le(&b, 42) // Length
	wire.write_u32_le(&b, LOGON_EX_AUTORECONNECTCOOKIE)
	wire.write_u32_le(&b, ARC_PACKET_LEN) // cbFieldData = 28
	wire.write_u32_le(&b, ARC_PACKET_LEN) // cbLen = 28
	wire.write_u32_le(&b, AUTO_RECONNECT_VERSION_1)
	wire.write_u32_le(&b, 42) // LogonId
	rand_bits := [16]u8{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	wire.write_bytes(&b, rand_bits[:])

	cookie, ok := decode_save_session_info_arc(wire.write_buf_bytes(&b))
	testing.expect(t, ok)
	testing.expect(t, cookie.valid)
	testing.expect_value(t, cookie.logon_id, u32(42))
	testing.expect_value(t, cookie.random_bits[0], u8(1))
	testing.expect_value(t, cookie.random_bits[15], u8(16))

	verifier := [16]u8{0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	cs := encode_arc_cs_packet(cookie, verifier, context.temp_allocator)
	testing.expect_value(t, len(cs), int(ARC_PACKET_LEN))
	testing.expect_value(t, cs[0], u8(28))
	testing.expect_value(t, cs[8], u8(42))
	testing.expect_value(t, cs[12], u8(0xAA))

	// Ensure Client Info PDU with ARC packet is exactly 30 bytes longer (2B cbAutoReconnectCookie + 28B packet)
	info_no_arc := encode_client_info_pdu(1004, 1003, "", "user", "pass", true, false, false, nil, context.temp_allocator)
	info_arc := encode_client_info_pdu(1004, 1003, "", "user", "pass", true, false, false, cs, context.temp_allocator)
	testing.expect_value(t, len(info_arc) - len(info_no_arc), 30)
}

@(test)
test_server_pdu_roundtrips :: proc(t: ^testing.T) {
	// 1. X.224 Request -> Server Decode -> Server Confirm -> Client Decode
	req_pkt := encode_x224_connection_request(SEC_PROTOCOL_HYBRID | SEC_PROTOCOL_SSL, "alice", context.temp_allocator)
	req, err0 := decode_x224_connection_request(req_pkt[4:], context.temp_allocator)
	testing.expect_value(t, err0, Error.None)
	testing.expect(t, req.has_neg_req)
	testing.expect_value(t, req.requested_protocols, SEC_PROTOCOL_HYBRID | SEC_PROTOCOL_SSL)
	testing.expect_value(t, req.cookie, "Cookie: mstshash=alice")

	cc_pkt := encode_x224_connection_confirm(SEC_PROTOCOL_HYBRID, 0x01, context.temp_allocator)
	cc, err1 := decode_x224_connection_confirm(cc_pkt[4:])
	testing.expect_value(t, err1, Error.None)
	testing.expect_value(t, cc.selected_protocol, SEC_PROTOCOL_HYBRID)

	// 2. MCS Connect-Initial -> Server Decode -> Connect-Response -> Client Decode
	ci_pkt := encode_mcs_connect_initial(
		Client_GCC_Config {
			desktop_width        = 2560,
			desktop_height       = 1440,
			desktop_scale_factor = 200,
			client_name          = "ordp",
			selected_protocol    = SEC_PROTOCOL_HYBRID,
			channels             = {"drdynvc", "cliprdr"},
		},
		context.temp_allocator,
	)
	ci_x224, _ := x224_unwrap_data(ci_pkt[4:])
	gcc_in, err2 := decode_mcs_connect_initial(ci_x224)
	defer client_gcc_parsed_destroy(&gcc_in)
	testing.expect_value(t, err2, Error.None)
	testing.expect_value(t, gcc_in.desktop_width, u16(2560))
	testing.expect_value(t, gcc_in.desktop_height, u16(1440))
	testing.expect_value(t, gcc_in.desktop_scale_factor, u32(200))
	testing.expect_value(t, len(gcc_in.channels), 2)
	testing.expect_value(t, gcc_in.channels[0], "drdynvc")
	testing.expect_value(t, gcc_in.channels[1], "cliprdr")

	ch_ids := [2]u16{1004, 1005}
	cr_pkt := encode_mcs_connect_response(1003, ch_ids[:], SEC_PROTOCOL_HYBRID, context.temp_allocator)
	cr_x224, _ := x224_unwrap_data(cr_pkt[4:])
	srv_gcc, err3 := decode_mcs_connect_response(cr_x224)
	defer server_gcc_info_destroy(&srv_gcc)
	testing.expect_value(t, err3, Error.None)
	testing.expect_value(t, srv_gcc.io_channel_id, u16(1003))
	testing.expect_value(t, len(srv_gcc.channel_ids), 2)
	testing.expect_value(t, srv_gcc.channel_ids[0], u16(1004))

	// 3. Client Info PDU -> Server Decode
	info_pkt := encode_client_info_pdu(1006, 1003, "WORK", "bob", "s3cr3t!", true, true, false, nil, context.temp_allocator)
	info_x224, _ := x224_unwrap_data(info_pkt[4:])
	mcs_in, err4 := decode_mcs_client_pdu(info_x224)
	testing.expect_value(t, err4, Error.None)
	testing.expect_value(t, mcs_in.kind, MCS_Client_PDU_Kind.Send_Data_Request)
	ci_parsed, err5 := decode_client_info_pdu(mcs_in.user_data, context.temp_allocator)
	testing.expect_value(t, err5, Error.None)
	testing.expect_value(t, ci_parsed.domain, "WORK")
	testing.expect_value(t, ci_parsed.username, "bob")
	testing.expect_value(t, ci_parsed.password, "s3cr3t!")
	testing.expect(t, ci_parsed.no_audio)

	// 4. Server Demand Active -> Client Decode
	da_pkt := encode_demand_active_pdu(1002, 1003, 0x000103EA, 1920, 1080, context.temp_allocator)
	da_x224, _ := x224_unwrap_data(da_pkt[4:])
	da_ind, err6 := decode_mcs_send_data_indication(da_x224)
	testing.expect_value(t, err6, Error.None)
	da_sc, err7 := decode_share_control(da_ind.user_data)
	testing.expect_value(t, err7, Error.None)
	testing.expect_value(t, da_sc.pdu_type, PDUTYPE_DEMANDACTIVEPDU)
	da_info, err8 := decode_demand_active(da_sc.payload)
	testing.expect_value(t, err8, Error.None)
	testing.expect_value(t, da_info.share_id, u32(0x000103EA))

	// 5. Fast-Path Key & Mouse -> Server Decode
	kp := encode_fast_path_key_event(0x1E, FASTPATH_INPUT_KBDFLAGS_RELEASE | FASTPATH_INPUT_KBDFLAGS_EXTENDED, context.temp_allocator)
	kevs, err9 := decode_fast_path_input_pdu(kp, context.temp_allocator)
	testing.expect_value(t, err9, Error.None)
	testing.expect_value(t, len(kevs), 1)
	testing.expect_value(t, kevs[0].kind, Input_Event_Kind.Scancode)
	testing.expect_value(t, kevs[0].scancode, u8(0x1E))
	testing.expect(t, kevs[0].release && kevs[0].extended)

	mp := encode_fast_path_mouse_event(PTRFLAGS_DOWN | PTRFLAGS_BUTTON1, 512, 384, context.temp_allocator)
	mevs, err10 := decode_fast_path_input_pdu(mp, context.temp_allocator)
	testing.expect_value(t, err10, Error.None)
	testing.expect_value(t, len(mevs), 1)
	testing.expect_value(t, mevs[0].kind, Input_Event_Kind.Mouse)
	testing.expect_value(t, mevs[0].x, u16(512))
	testing.expect_value(t, mevs[0].y, u16(384))
}
