package pdu

import "core:mem"
import "core:strings"
import "core:unicode/utf16"
import "core:unicode/utf8"
import "../wire"

// Server-side MS-RDPBCGR PDU codecs:
// - X.224 Connection Request decode / Connection Confirm encode
// - MCS Connect-Initial decode / Connect-Response encode
// - MCS Domain PDU decode (ErectDomain, AttachUser, ChannelJoin, SendDataRequest, Disconnect)
// - Client Info PDU decode (credentials + flags)
// - Server License Valid Client, Demand Active, Synchronize, Control, FontMap, SetErrorInfo
// - Fast-Path Input decode (Scancode, Unicode, Mouse, MouseX, Sync)

// ============================================================================
// X.224 Server Negotiation
// ============================================================================

Neg_Request :: struct {
	cookie:              string,
	requested_protocols: u32,
	flags:               u8,
	has_neg_req:         bool,
}

decode_x224_connection_request :: proc(tpkt_body: []u8, allocator := context.temp_allocator) -> (req: Neg_Request, err: Error) {
	c := wire.read_cursor_init(tpkt_body)
	li, e0 := wire.read_u8(&c)
	if e0 != .None || int(li) + 1 > len(tpkt_body) || li < 6 {
		return req, .Invalid_X224
	}
	code, e1 := wire.read_u8(&c)
	if e1 != .None || (code & 0xF0) != X224_TPDU_CR {
		return req, .Invalid_X224
	}
	// Skip dst-ref(2), src-ref(2), class(1)
	if wire.skip(&c, 5) != .None {
		return req, .Invalid_X224
	}

	// Parse optional routingToken / Cookie ("Cookie: mstshash=...\r\n") and optional 8-byte RDP_NEG_REQ.
	rem := wire.remaining_slice(&c)
	if len(rem) >= 7 && strings.has_prefix(string(rem), "Cookie:") {
		if idx := strings.index(string(rem), "\r\n"); idx >= 0 {
			req.cookie = strings.clone(string(rem[:idx]), allocator)
			_ = wire.skip(&c, idx + 2)
		}
	}

	if wire.remaining(&c) >= 8 {
		neg_type, _ := wire.read_u8(&c)
		flags, _ := wire.read_u8(&c)
		neg_len, _ := wire.read_u16_le(&c)
		protos, _ := wire.read_u32_le(&c)
		if neg_type == NEG_TYPE_REQ && neg_len == 8 {
			req.has_neg_req = true
			req.flags = flags
			req.requested_protocols = protos
		}
	}
	return req, .None
}

encode_x224_connection_confirm :: proc(selected_protocol: u32, flags: u8 = 0x01, allocator := context.allocator) -> []u8 {
	body := wire.write_buf_init(16, context.temp_allocator)
	wire.write_u8(&body, 14) // LI = 6 + 8
	wire.write_u8(&body, X224_TPDU_CC)
	wire.write_u16_be(&body, 0) // dst-ref
	wire.write_u16_be(&body, 0x1234) // src-ref
	wire.write_u8(&body, 0) // class 0
	// RDP_NEG_RSP (8 bytes)
	wire.write_u8(&body, NEG_TYPE_RSP)
	wire.write_u8(&body, flags) // EXTENDED_CLIENT_DATA_SUPPORTED (0x01)
	wire.write_u16_le(&body, 8)
	wire.write_u32_le(&body, selected_protocol)
	return tpkt_wrap(wire.write_buf_bytes(&body), allocator)
}

encode_x224_negotiation_failure :: proc(failure_code: u32, allocator := context.allocator) -> []u8 {
	body := wire.write_buf_init(16, context.temp_allocator)
	wire.write_u8(&body, 14)
	wire.write_u8(&body, X224_TPDU_CC)
	wire.write_u16_be(&body, 0)
	wire.write_u16_be(&body, 0x1234)
	wire.write_u8(&body, 0)
	wire.write_u8(&body, NEG_TYPE_FAILURE)
	wire.write_u8(&body, 0)
	wire.write_u16_le(&body, 8)
	wire.write_u32_le(&body, failure_code)
	return tpkt_wrap(wire.write_buf_bytes(&body), allocator)
}

// ============================================================================
// MCS Connect-Initial Decode & Connect-Response Encode
// ============================================================================

Client_GCC_Parsed :: struct {
	desktop_width:        u16,
	desktop_height:       u16,
	desktop_scale_factor: u32,
	device_scale_factor:  u32,
	early_caps:           u16,
	selected_protocol:    u32,
	channels:             [dynamic]string,
}

client_gcc_parsed_destroy :: proc(g: ^Client_GCC_Parsed) {
	for ch in g.channels {
		delete(ch)
	}
	delete(g.channels)
}

// Decode T.125 MCS Connect-Initial (X.224 Data payload) -> client geometry, HiDPI scale, and static channel list.
decode_mcs_connect_initial :: proc(x224_payload: []u8, allocator := context.allocator) -> (out: Client_GCC_Parsed, err: Error) {
	out.desktop_width = 1280
	out.desktop_height = 720
	out.desktop_scale_factor = 100
	out.device_scale_factor = 100

	c := wire.read_cursor_init(x224_payload)
	if _, e := wire.ber_read_application_tag(&c, MCS_TAG_CONNECT_INITIAL); e != .None {
		return out, .Invalid_MCS
	}
	// callingDomainSelector, calledDomainSelector, upwardFlag
	if _, e := wire.ber_read_octet_string(&c); e != .None {
		return out, .Invalid_MCS
	}
	if _, e := wire.ber_read_octet_string(&c); e != .None {
		return out, .Invalid_MCS
	}
	if _, e := wire.ber_read_bool(&c); e != .None {
		return out, .Invalid_MCS
	}
	// targetParameters, minimumParameters, maximumParameters (3 SEQUENCEs)
	for _ in 0 ..< 3 {
		dp_len, e_dp := wire.ber_read_sequence_tag(&c)
		if e_dp != .None || wire.skip(&c, dp_len) != .None {
			return out, .Invalid_MCS
		}
	}
	user_data, e_ud := wire.ber_read_octet_string(&c)
	if e_ud != .None {
		return out, .Invalid_MCS
	}

	// Parse T.124 PER ConnectData -> ConferenceCreateRequest -> userData("Duca") -> GCC blocks
	gc := wire.read_cursor_init(user_data)
	key_choice, e0 := wire.read_u8(&gc)
	if e0 != .None || key_choice != 0 {
		return out, .Invalid_GCC
	}
	if _, e := wire.per_read_oid(&gc); e != .None {
		return out, .Invalid_GCC
	}
	if _, e := wire.per_read_length(&gc); e != .None {
		return out, .Invalid_GCC
	}
	// ConferenceCreateRequest: 0x00, 0x08, 0x00, 0x10 (or similar PER flags) + numericString + pad + h221 "Duca"
	// Locate the 4-byte H.221 non-standard key "Duca" cleanly across mstsc/FreeRDP/ordp variations.
	rem_gcc := wire.remaining_slice(&gc)
	duca_idx := strings.index(string(rem_gcc), "Duca")
	if duca_idx < 0 || duca_idx + 4 >= len(rem_gcc) {
		return out, .Invalid_GCC
	}
	_ = wire.skip(&gc, duca_idx + 4)
	blocks_len, e_bl := wire.per_read_length(&gc)
	if e_bl != .None || wire.remaining(&gc) < int(blocks_len) {
		return out, .Invalid_GCC
	}
	blocks_slice, _ := wire.read_slice(&gc, int(blocks_len))

	out.channels = make([dynamic]string, 0, 8, allocator)
	bc := wire.read_cursor_init(blocks_slice)
	for wire.remaining(&bc) >= 4 {
		btype, _ := wire.read_u16_le(&bc)
		blen, _ := wire.read_u16_le(&bc)
		if blen < 4 || wire.remaining(&bc) < int(blen) - 4 {
			break
		}
		bdata, _ := wire.read_slice(&bc, int(blen) - 4)
		sc := wire.read_cursor_init(bdata)
		switch btype {
		case CS_CORE:
			if len(bdata) >= 8 {
				_ = wire.skip(&sc, 4) // version
				if w, ew := wire.read_u16_le(&sc); ew == .None && w >= 200 {
					out.desktop_width = w
				}
				if h, eh := wire.read_u16_le(&sc); eh == .None && h >= 200 {
					out.desktop_height = h
				}
			}
			// Optional fields start at byte 128: postBeta2(2)+prodId(2)+serial(4)+highColor(2)+suppColor(2)+earlyCaps(2)
			if len(bdata) >= 142 {
				ec_cur := wire.read_cursor_init(bdata[140:])
				if ec, e := wire.read_u16_le(&ec_cur); e == .None {
					out.early_caps = ec
				}
			}
			// serverSelectedProtocol is at offset 208 (after clientDigProductId[64] + connType[1] + pad[1])
			if len(bdata) >= 212 {
				sp_cur := wire.read_cursor_init(bdata[208:])
				if sp, e := wire.read_u32_le(&sp_cur); e == .None {
					out.selected_protocol = sp
				}
			}
			// desktopPhysicalWidth(4) @212, desktopPhysicalHeight(4) @216, orientation(2) @220, desktopScaleFactor(4) @222, deviceScaleFactor(4) @226
			if len(bdata) >= 230 {
				sf_cur := wire.read_cursor_init(bdata[222:])
				if dsf, e1 := wire.read_u32_le(&sf_cur); e1 == .None && dsf >= 100 && dsf <= 500 {
					out.desktop_scale_factor = dsf
				}
				if dev, e2 := wire.read_u32_le(&sf_cur); e2 == .None && (dev == 100 || dev == 140 || dev == 180) {
					out.device_scale_factor = dev
				}
			}

		case CS_NET:
			if cnt, ec := wire.read_u32_le(&sc); ec == .None {
				n := min(int(cnt), 31)
				for _ in 0 ..< n {
					name_raw, en := wire.read_slice(&sc, 8)
					if en != .None || wire.skip(&sc, 4) != .None {
						break
					}
					// Strip NUL bytes from 8-byte channel name
					end := len(name_raw)
					for i in 0 ..< len(name_raw) {
						if name_raw[i] == 0 {
							end = i
							break
						}
					}
					if end > 0 {
						append(&out.channels, strings.clone(string(name_raw[:end]), allocator))
					}
				}
			}
		}
	}

	return out, .None
}

// Encode T.125 MCS Connect-Response + T.124 GCC ConferenceCreateResponse (SC_CORE, SC_SECURITY, SC_NET).
encode_mcs_connect_response :: proc(
	io_channel_id: u16,
	channel_ids: []u16,
	requested_protocols: u32,
	allocator := context.allocator,
) -> []u8 {
	// Build GCC Server User Data blocks
	gcc_blocks := wire.write_buf_init(128, context.temp_allocator)

	// 1. SC_CORE (TS_UD_SC_CORE)
	{
		wire.write_u16_le(&gcc_blocks, SC_CORE)
		wire.write_u16_le(&gcc_blocks, 16) // header(4) + version(4) + clientRequestedProtocols(4) + earlyCapFlags(4)
		wire.write_u32_le(&gcc_blocks, 0x00080004) // RDP 5.0+
		wire.write_u32_le(&gcc_blocks, requested_protocols)
		wire.write_u32_le(&gcc_blocks, 0x00000001) // RNS_UD_SC_EDGE_ACTIONS_SUPPORTED_V1
	}

	// 2. SC_SECURITY (encryptionMethod=0, encryptionLevel=0 under TLS/CredSSP)
	{
		wire.write_u16_le(&gcc_blocks, SC_SECURITY)
		wire.write_u16_le(&gcc_blocks, 12)
		wire.write_u32_le(&gcc_blocks, 0) // encryptionMethod = NONE
		wire.write_u32_le(&gcc_blocks, 0) // encryptionLevel = NONE
	}

	// 3. SC_NET (TS_UD_SC_NET) — must be 4-byte aligned (pad with trailing u16(0) if channelCount is odd).
	{
		pad_u16 := (len(channel_ids) & 1) != 0
		net_len := 4 + 4 + len(channel_ids) * 2 + (2 if pad_u16 else 0)
		wire.write_u16_le(&gcc_blocks, SC_NET)
		wire.write_u16_le(&gcc_blocks, u16(net_len))
		wire.write_u16_le(&gcc_blocks, io_channel_id)
		wire.write_u16_le(&gcc_blocks, u16(len(channel_ids)))
		for cid in channel_ids {
			wire.write_u16_le(&gcc_blocks, cid)
		}
		if pad_u16 {
			wire.write_u16_le(&gcc_blocks, 0)
		}
	}

	// Wrap GCC blocks in T.124 PER ConferenceCreateResponse
	gcc_body := wire.write_buf_init(len(gcc_blocks.data) + 32, context.temp_allocator)
	wire.write_u8(&gcc_body, 0x14) // ConferenceCreateResponse choice
	wire.per_write_u16(&gcc_body, 0x79F3, MCS_BASE_CHANNEL_ID) // nodeID
	wire.per_write_u32(&gcc_body, 1) // tag
	wire.write_u8(&gcc_body, 0) // result = success
	wire.write_u8(&gcc_body, 1) // numberOfSets = 1
	wire.write_u8(&gcc_body, 0xC0) // h221NonStandard choice
	wire.per_write_octet_string(&gcc_body, transmute([]u8)string("McDn"), 4)
	wire.per_write_length(&gcc_body, u16(len(gcc_blocks.data)))
	wire.write_bytes(&gcc_body, wire.write_buf_bytes(&gcc_blocks))

	connect_data := wire.write_buf_init(len(gcc_body.data) + 16, context.temp_allocator)
	wire.write_u8(&connect_data, 0x00) // object key choice
	wire.per_write_oid(&connect_data, [6]u8{0, 0, 20, 124, 0, 1})
	wire.per_write_length(&connect_data, u16(len(gcc_body.data)))
	wire.write_bytes(&connect_data, wire.write_buf_bytes(&gcc_body))

	// Build MCS Connect-Response (BER APPLICATION 102)
	mcs_body := wire.write_buf_init(len(connect_data.data) + 64, context.temp_allocator)
	wire.ber_write_enumerated(&mcs_body, 0) // rt-successful
	wire.ber_write_integer(&mcs_body, 0)    // calledConnectId
	write_domain_params(&mcs_body, 34, 3, 0, 1, 0, 1, 65535, 2)
	wire.ber_write_octet_string(&mcs_body, wire.write_buf_bytes(&connect_data))

	mcs := wire.write_buf_init(len(mcs_body.data) + 8, context.temp_allocator)
	wire.ber_write_application_tag(&mcs, MCS_TAG_CONNECT_RESPONSE, len(mcs_body.data))
	wire.write_bytes(&mcs, wire.write_buf_bytes(&mcs_body))
	return x224_wrap_data(wire.write_buf_bytes(&mcs), allocator)
}

// ============================================================================
// MCS Domain PDUs (Server Decode + Server Encode)
// ============================================================================

MCS_Client_PDU_Kind :: enum {
	Erect_Domain,
	Attach_User_Request,
	Channel_Join_Request,
	Send_Data_Request,
	Disconnect_Provider,
}

MCS_Client_PDU :: struct {
	kind:         MCS_Client_PDU_Kind,
	initiator_id: u16,
	channel_id:   u16,
	user_data:    []u8,
}

decode_mcs_client_pdu :: proc(x224_payload: []u8) -> (out: MCS_Client_PDU, err: Error) {
	c := wire.read_cursor_init(x224_payload)
	header, e0 := wire.read_u8(&c)
	if e0 != .None {
		return out, .Invalid_MCS
	}
	choice := header & 0xFC
	switch choice {
	case MCS_PDU_ERECT_DOMAIN_REQUEST:
		out.kind = .Erect_Domain
		return out, .None
	case MCS_PDU_ATTACH_USER_REQUEST:
		out.kind = .Attach_User_Request
		return out, .None
	case MCS_PDU_DISCONNECT_PROVIDER:
		out.kind = .Disconnect_Provider
		return out, .None
	case MCS_PDU_CHANNEL_JOIN_REQUEST:
		uid, e1 := wire.per_read_u16(&c, MCS_BASE_CHANNEL_ID)
		cid, e2 := wire.read_u16_be(&c)
		if e1 != .None || e2 != .None {
			return out, .Invalid_MCS
		}
		out.kind = .Channel_Join_Request
		out.initiator_id = uid
		out.channel_id = cid
		return out, .None
	case MCS_PDU_SEND_DATA_REQUEST:
		uid, e1 := wire.per_read_u16(&c, MCS_BASE_CHANNEL_ID)
		cid, e2 := wire.read_u16_be(&c)
		if e1 != .None || e2 != .None {
			return out, .Invalid_MCS
		}
		if _, e := wire.read_u8(&c); e != .None { // dataPriority + segmentation
			return out, .Invalid_MCS
		}
		dlen, e3 := wire.per_read_length(&c)
		if e3 != .None {
			return out, .Invalid_MCS
		}
		payload, e4 := wire.read_slice(&c, int(dlen))
		if e4 != .None {
			return out, .Invalid_MCS
		}
		out.kind = .Send_Data_Request
		out.initiator_id = uid
		out.channel_id = cid
		out.user_data = payload
		return out, .None
	}
	return out, .Invalid_MCS
}

encode_mcs_attach_user_confirm :: proc(user_id: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u8(&b, MCS_PDU_ATTACH_USER_CONFIRM | 0x02) // initiator-present bit
	wire.write_u8(&b, 0) // rt-successful
	wire.per_write_u16(&b, user_id, MCS_BASE_CHANNEL_ID)
	return x224_wrap_data(wire.write_buf_bytes(&b), allocator)
}

encode_mcs_channel_join_confirm :: proc(user_id, channel_id: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(12, context.temp_allocator)
	wire.write_u8(&b, MCS_PDU_CHANNEL_JOIN_CONFIRM | 0x02) // channelId-present bit
	wire.write_u8(&b, 0) // rt-successful
	wire.per_write_u16(&b, user_id, MCS_BASE_CHANNEL_ID)
	wire.write_u16_be(&b, channel_id) // requested
	wire.write_u16_be(&b, channel_id) // channelId
	return x224_wrap_data(wire.write_buf_bytes(&b), allocator)
}

encode_mcs_send_data_indication :: proc(initiator_id, channel_id: u16, payload: []u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(16 + len(payload), context.temp_allocator)
	wire.write_u8(&b, MCS_PDU_SEND_DATA_INDICATION)
	wire.per_write_u16(&b, initiator_id, MCS_BASE_CHANNEL_ID)
	wire.write_u16_be(&b, channel_id)
	wire.write_u8(&b, 0x70) // high priority, begin|end
	wire.per_write_length(&b, u16(len(payload)))
	wire.write_bytes(&b, payload)
	return x224_wrap_data(wire.write_buf_bytes(&b), allocator)
}

encode_mcs_disconnect_provider :: proc(allocator := context.allocator) -> []u8 {
	b := [2]u8{MCS_PDU_DISCONNECT_PROVIDER | 0x01, 0x80} // rn-user-requested
	return x224_wrap_data(b[:], allocator)
}

// ============================================================================
// Client Info PDU Decode (TLS-only auth + preferences)
// ============================================================================

Client_Info_Parsed :: struct {
	flags:    u32,
	domain:   string,
	username: string,
	password: string,
	no_audio: bool,
}

@(private)
decode_utf16le_bytes :: proc(raw: []u8, allocator := context.allocator) -> string {
	n_units := len(raw) / 2
	if n_units == 0 {
		return strings.clone("", allocator)
	}
	units := make([]u16, n_units, context.temp_allocator)
	c := wire.read_cursor_init(raw)
	actual := 0
	for i in 0 ..< n_units {
		w, _ := wire.read_u16_le(&c)
		if w == 0 {
			break
		}
		units[actual] = w
		actual += 1
	}
	if actual == 0 {
		return strings.clone("", allocator)
	}
	runes := make([]rune, actual, context.temp_allocator)
	nr := utf16.decode(runes, units[:actual])
	sb := strings.builder_make_len_cap(0, nr, allocator)
	for i in 0 ..< nr {
		buf, sz := utf8.encode_rune(runes[i])
		strings.write_bytes(&sb, buf[:sz])
	}
	return strings.to_string(sb)
}

// Decode Client Info PDU (under TLS/Enhanced Security: BasicSecurityHeader(SEC_INFO_PKT) + TS_INFO_PACKET).
decode_client_info_pdu :: proc(mcs_user_data: []u8, allocator := context.temp_allocator) -> (info: Client_Info_Parsed, err: Error) {
	c := wire.read_cursor_init(mcs_user_data)
	sec_flags, e0 := wire.read_u16_le(&c)
	_, e1 := wire.read_u16_le(&c) // flagsHi
	if e0 != .None || e1 != .None || (sec_flags & SEC_INFO_PKT) == 0 {
		return info, .Invalid_Share_Header
	}
	if _, e := wire.read_u32_le(&c); e != .None { // codePage
		return info, .Wire_Error
	}
	flags, e2 := wire.read_u32_le(&c)
	cb_dom, e3 := wire.read_u16_le(&c)
	cb_usr, e4 := wire.read_u16_le(&c)
	cb_pwd, e5 := wire.read_u16_le(&c)
	_, e6 := wire.read_u16_le(&c) // cbAlternateShell
	_, e7 := wire.read_u16_le(&c) // cbWorkingDir
	if e2 != .None || e3 != .None || e4 != .None || e5 != .None || e6 != .None || e7 != .None {
		return info, .Wire_Error
	}

	is_unicode := (flags & INFO_UNICODE) != 0
	nul_sz := 2 if is_unicode else 1

	read_info_str :: proc(c: ^wire.Read_Cursor, byte_len: int, nul_sz: int, is_unicode: bool, allocator: mem.Allocator) -> (res: string, err: wire.Error) {
		raw := wire.read_slice(c, byte_len) or_return
		wire.skip(c, nul_sz) or_return
		if is_unicode {
			return decode_utf16le_bytes(raw, allocator), .None
		}
		return strings.clone(string(raw), allocator), .None
	}

	dom, ed := read_info_str(&c, int(cb_dom), nul_sz, is_unicode, allocator)
	usr, eu := read_info_str(&c, int(cb_usr), nul_sz, is_unicode, allocator)
	pwd, ep := read_info_str(&c, int(cb_pwd), nul_sz, is_unicode, allocator)
	if ed != .None || eu != .None || ep != .None {
		return info, .Wire_Error
	}

	info.flags = flags
	info.domain = dom
	info.username = usr
	info.password = pwd
	info.no_audio = (flags & INFO_NOAUDIOPLAYBACK) != 0
	return info, .None
}

// ============================================================================
// Server Licensing, Demand Active & Session Finalization Encoders
// ============================================================================

// Encode Server License Error Alert (STATUS_VALID_CLIENT) — required by Windows mstsc.exe after Client Info PDU.
encode_license_valid_client_pdu :: proc(server_channel_id, io_channel_id: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(24, context.temp_allocator)
	// BasicSecurityHeader (SEC_LICENSE_PKT)
	wire.write_u16_le(&b, SEC_LICENSE_PKT)
	wire.write_u16_le(&b, 0)
	// LICENSE_PREAMBLE (4 bytes)
	wire.write_u8(&b, 0xFF) // ERROR_ALERT
	wire.write_u8(&b, 0x03) // PREAMBLE_VERSION_3_0
	wire.write_u16_le(&b, 16) // wMsgSize
	// LICENSE_ERROR_MESSAGE (12 bytes)
	wire.write_u32_le(&b, 0x00000007) // STATUS_VALID_CLIENT
	wire.write_u32_le(&b, 0x00000002) // ST_NO_TRANSITION
	wire.write_u16_le(&b, 0x0004)     // BB_ERROR_BLOB
	wire.write_u16_le(&b, 0)          // wBlobLen = 0
	return encode_mcs_send_data_indication(server_channel_id, io_channel_id, wire.write_buf_bytes(&b), allocator)
}

// Encode Server Demand Active PDU (MS-RDPBCGR 2.2.1.13.1) advertising modern Fast-Path + SurfaceCommands + LargePointer + Multifragment.
encode_demand_active_pdu :: proc(
	server_channel_id, io_channel_id: u16,
	share_id: u32,
	desktop_width, desktop_height: u16,
	allocator := context.allocator,
) -> []u8 {
	caps := wire.write_buf_init(512, context.temp_allocator)
	num_caps: u16 = 0

	write_cap :: proc(dst: ^wire.Write_Buf, cap_type: u16, body: []u8, count: ^u16) {
		wire.write_u16_le(dst, cap_type)
		wire.write_u16_le(dst, u16(4 + len(body)))
		wire.write_bytes(dst, body)
		count^ += 1
	}

	// 1. General Capability Set
	{
		b := wire.write_buf_init(20, context.temp_allocator)
		wire.write_u16_le(&b, 1) // OSMAJORTYPE_WINDOWS
		wire.write_u16_le(&b, 3) // OSMINORTYPE_WINDOWS_NT
		wire.write_u16_le(&b, 0x0200)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0x0001 | 0x0004 | 0x0400) // FASTPATH_OUTPUT | LONG_CREDS | NO_BITMAP_COMPRESSION_HDR
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0)
		wire.write_u8(&b, 1) // refreshRectSupport
		wire.write_u8(&b, 1) // suppressOutputSupport
		write_cap(&caps, CAPSTYPE_GENERAL, wire.write_buf_bytes(&b), &num_caps)
	}

	// 2. Bitmap Capability Set
	{
		b := wire.write_buf_init(24, context.temp_allocator)
		wire.write_u16_le(&b, 32)
		wire.write_u16_le(&b, 1)
		wire.write_u16_le(&b, 1)
		wire.write_u16_le(&b, 1)
		wire.write_u16_le(&b, desktop_width)
		wire.write_u16_le(&b, desktop_height)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 1) // desktopResizeFlag
		wire.write_u16_le(&b, 1) // bitmapCompressionFlag
		wire.write_u8(&b, 0)
		wire.write_u8(&b, 0x0E)
		wire.write_u16_le(&b, 1)
		wire.write_u16_le(&b, 0)
		write_cap(&caps, CAPSTYPE_BITMAP, wire.write_buf_bytes(&b), &num_caps)
	}

	// 3. Order Capability Set (minimal)
	{
		b := wire.write_buf_init(84, context.temp_allocator)
		wire.write_zeros(&b, 16)
		wire.write_u32_le(&b, 0)
		wire.write_u16_le(&b, 1)
		wire.write_u16_le(&b, 20)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 1)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0x000A)
		wire.write_zeros(&b, 32)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0)
		wire.write_u32_le(&b, 0)
		wire.write_u32_le(&b, 0)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0)
		write_cap(&caps, CAPSTYPE_ORDER, wire.write_buf_bytes(&b), &num_caps)
	}

	// 4. Input Capability Set (Fast-Path + Scancode + MouseX + Unicode + FastPath2)
	{
		b := wire.write_buf_init(84, context.temp_allocator)
		wire.write_u16_le(&b, 0x0001 | 0x0004 | 0x0008 | 0x0010 | 0x0020)
		wire.write_u16_le(&b, 0)
		wire.write_u32_le(&b, 0)
		wire.write_u32_le(&b, 0)
		wire.write_u32_le(&b, 0)
		wire.write_u32_le(&b, 0)
		wire.write_zeros(&b, 64)
		write_cap(&caps, CAPSTYPE_INPUT, wire.write_buf_bytes(&b), &num_caps)
	}

	// 5. Pointer Capability Set
	{
		b := wire.write_buf_init(6, context.temp_allocator)
		wire.write_u16_le(&b, 1)
		wire.write_u16_le(&b, 20)
		wire.write_u16_le(&b, 20)
		write_cap(&caps, CAPSTYPE_POINTER, wire.write_buf_bytes(&b), &num_caps)
	}

	// 6. Share Capability Set
	{
		b := wire.write_buf_init(4, context.temp_allocator)
		wire.write_u16_le(&b, server_channel_id)
		wire.write_u16_le(&b, 0)
		write_cap(&caps, CAPSTYPE_SHARE, wire.write_buf_bytes(&b), &num_caps)
	}

	// 7. Virtual Channel Capability Set
	{
		b := wire.write_buf_init(8, context.temp_allocator)
		wire.write_u32_le(&b, 0) // no legacy virtual channel compression
		wire.write_u32_le(&b, 1600) // VCChunkSize
		write_cap(&caps, CAPSTYPE_VIRTUALCHANNEL, wire.write_buf_bytes(&b), &num_caps)
	}

	// 8. Multifragment Update Capability Set
	{
		b := wire.write_buf_init(4, context.temp_allocator)
		wire.write_u32_le(&b, 16 * 1024 * 1024)
		write_cap(&caps, CAPSTYPE_MULTIFRAGMENTUPDATE, wire.write_buf_bytes(&b), &num_caps)
	}

	// 9. Surface Commands Capability Set
	{
		b := wire.write_buf_init(8, context.temp_allocator)
		wire.write_u32_le(&b, 0x00000052) // SET_SURFACE_BITS | FRAME_MARKER | STREAM_SURFACE_BITS
		wire.write_u32_le(&b, 0)
		write_cap(&caps, CAPSTYPE_SURFACE_COMMANDS, wire.write_buf_bytes(&b), &num_caps)
	}

	// 10. Large Pointer Capability Set
	{
		b := wire.write_buf_init(2, context.temp_allocator)
		wire.write_u16_le(&b, 0x0001)
		write_cap(&caps, CAPSTYPE_LARGE_POINTER, wire.write_buf_bytes(&b), &num_caps)
	}

	// 11. Bitmap Codecs Capability Set (empty list -> EGFX carries modern codecs)
	{
		b := wire.write_buf_init(1, context.temp_allocator)
		wire.write_u8(&b, 0)
		write_cap(&caps, CAPSTYPE_BITMAP_CODECS, wire.write_buf_bytes(&b), &num_caps)
	}

	src_desc := "RDP\x00"
	da := wire.write_buf_init(64 + len(caps.data), context.temp_allocator)
	wire.write_u32_le(&da, share_id)
	wire.write_u16_le(&da, u16(len(src_desc)))
	wire.write_u16_le(&da, u16(4 + len(caps.data)))
	wire.write_bytes(&da, transmute([]u8)src_desc)
	wire.write_u16_le(&da, num_caps)
	wire.write_u16_le(&da, 0) // pad2Octets
	wire.write_bytes(&da, wire.write_buf_bytes(&caps))
	wire.write_u32_le(&da, 0) // sessionId

	total := 6 + len(da.data)
	sc := wire.write_buf_init(total, context.temp_allocator)
	wire.write_u16_le(&sc, u16(total))
	wire.write_u16_le(&sc, 0x0010 | PDUTYPE_DEMANDACTIVEPDU)
	wire.write_u16_le(&sc, server_channel_id)
	wire.write_bytes(&sc, wire.write_buf_bytes(&da))
	return encode_mcs_send_data_indication(server_channel_id, io_channel_id, wire.write_buf_bytes(&sc), allocator)
}

@(private)
encode_server_share_data_pdu :: proc(
	server_channel_id, io_channel_id: u16,
	share_id: u32,
	pdu_type2: u8,
	payload: []u8,
	allocator := context.allocator,
) -> []u8 {
	total := 18 + len(payload)
	b := wire.write_buf_init(total, context.temp_allocator)
	wire.write_u16_le(&b, u16(total))
	wire.write_u16_le(&b, 0x0010 | PDUTYPE_DATAPDU)
	wire.write_u16_le(&b, server_channel_id)
	wire.write_u32_le(&b, share_id)
	wire.write_u8(&b, 0) // pad1
	wire.write_u8(&b, 1) // STREAM_LOW
	wire.write_u16_le(&b, u16(len(payload)))
	wire.write_u8(&b, pdu_type2)
	wire.write_u8(&b, 0) // compressedType
	wire.write_u16_le(&b, 0) // compressedLength
	wire.write_bytes(&b, payload)
	return encode_mcs_send_data_indication(server_channel_id, io_channel_id, wire.write_buf_bytes(&b), allocator)
}

encode_server_synchronize_pdu :: proc(server_channel_id, io_channel_id: u16, share_id: u32, target_user: u16, allocator := context.allocator) -> []u8 {
	p := wire.write_buf_init(4, context.temp_allocator)
	wire.write_u16_le(&p, 1) // SYNCMSGTYPE_SYNC
	wire.write_u16_le(&p, target_user)
	return encode_server_share_data_pdu(server_channel_id, io_channel_id, share_id, PDUTYPE2_SYNCHRONIZE, wire.write_buf_bytes(&p), allocator)
}

encode_server_control_pdu :: proc(server_channel_id, io_channel_id: u16, share_id: u32, action: u16, grant_id: u16 = 0, control_id: u32 = 0, allocator := context.allocator) -> []u8 {
	p := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u16_le(&p, action)
	wire.write_u16_le(&p, grant_id)
	wire.write_u32_le(&p, control_id)
	return encode_server_share_data_pdu(server_channel_id, io_channel_id, share_id, PDUTYPE2_CONTROL, wire.write_buf_bytes(&p), allocator)
}

encode_server_font_map_pdu :: proc(server_channel_id, io_channel_id: u16, share_id: u32, allocator := context.allocator) -> []u8 {
	p := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u16_le(&p, 0) // numberEntries
	wire.write_u16_le(&p, 0) // totalNumEntries
	wire.write_u16_le(&p, 0x0003) // mapFlags (FONTMAP_FIRST | FONTMAP_LAST)
	wire.write_u16_le(&p, 4) // entrySize
	return encode_server_share_data_pdu(server_channel_id, io_channel_id, share_id, PDUTYPE2_FONTMAP, wire.write_buf_bytes(&p), allocator)
}

encode_server_set_error_info_pdu :: proc(server_channel_id, io_channel_id: u16, share_id: u32, error_code: u32, allocator := context.allocator) -> []u8 {
	p := wire.write_buf_init(4, context.temp_allocator)
	wire.write_u32_le(&p, error_code)
	return encode_server_share_data_pdu(server_channel_id, io_channel_id, share_id, PDUTYPE2_SET_ERROR_INFO_PDU, wire.write_buf_bytes(&p), allocator)
}

// ============================================================================
// Fast-Path Input Decoding (Client -> Server)
// ============================================================================

FP_INPUT_EVENT_MOUSEX  :: u8(2)
FP_INPUT_EVENT_SYNC    :: u8(3)
FP_INPUT_EVENT_UNICODE :: u8(4)

PTRXFLAGS_DOWN    :: u16(0x8000)
PTRXFLAGS_BUTTON1 :: u16(0x0001)
PTRXFLAGS_BUTTON2 :: u16(0x0002)

Input_Event_Kind :: enum {
	Scancode,
	Unicode,
	Mouse,
	Mouse_Ex,
	Sync,
}

Input_Event :: struct {
	kind:       Input_Event_Kind,
	scancode:   u8,
	unicode:    u16,
	release:    bool,
	extended:   bool,
	ptr_flags:  u16,
	x:          u16,
	y:          u16,
	sync_flags: u8,
}

// Decode a client TS_FP_INPUT_PDU payload (the full Fast-Path packet bytes starting at fpInputHeader).
decode_fast_path_input_pdu :: proc(pkt: []u8, allocator := context.temp_allocator) -> (events: [dynamic]Input_Event, err: Error) {
	c := wire.read_cursor_init(pkt)
	hdr, e0 := wire.read_u8(&c)
	if e0 != .None || (hdr & 0x03) != 0 {
		return nil, .Invalid_Fast_Path
	}
	num_events := int((hdr >> 2) & 0x0F)
	len1, e1 := wire.read_u8(&c)
	if e1 != .None {
		return nil, .Invalid_Fast_Path
	}
	if (len1 & 0x80) != 0 {
		if _, e2 := wire.read_u8(&c); e2 != .None {
			return nil, .Invalid_Fast_Path
		}
	}
	if num_events == 0 {
		ne, e3 := wire.read_u8(&c)
		if e3 != .None {
			return nil, .Invalid_Fast_Path
		}
		num_events = int(ne)
	}

	events = make([dynamic]Input_Event, 0, num_events, allocator)
	for _ in 0 ..< num_events {
		if wire.remaining(&c) < 1 {
			break
		}
		ehdr, _ := wire.read_u8(&c)
		ecode := (ehdr >> 5) & 0x07
		eflags := ehdr & 0x1F
		switch ecode {
		case FP_INPUT_EVENT_SCANCODE:
			sc, e := wire.read_u8(&c)
			if e != .None {
				return events, .Invalid_Fast_Path
			}
			append(&events, Input_Event {
				kind     = .Scancode,
				scancode = sc,
				release  = (eflags & FASTPATH_INPUT_KBDFLAGS_RELEASE) != 0,
				extended = (eflags & FASTPATH_INPUT_KBDFLAGS_EXTENDED) != 0,
			})
		case FP_INPUT_EVENT_MOUSE:
			pf, e_pf := wire.read_u16_le(&c)
			mx, e_x := wire.read_u16_le(&c)
			my, e_y := wire.read_u16_le(&c)
			if e_pf != .None || e_x != .None || e_y != .None {
				return events, .Invalid_Fast_Path
			}
			append(&events, Input_Event{kind = .Mouse, ptr_flags = pf, x = mx, y = my})
		case FP_INPUT_EVENT_MOUSEX:
			pf, e_pf := wire.read_u16_le(&c)
			mx, e_x := wire.read_u16_le(&c)
			my, e_y := wire.read_u16_le(&c)
			if e_pf != .None || e_x != .None || e_y != .None {
				return events, .Invalid_Fast_Path
			}
			append(&events, Input_Event{kind = .Mouse_Ex, ptr_flags = pf, x = mx, y = my})
		case FP_INPUT_EVENT_SYNC:
			append(&events, Input_Event{kind = .Sync, sync_flags = eflags})
		case FP_INPUT_EVENT_UNICODE:
			uc, e := wire.read_u16_le(&c)
			if e != .None {
				return events, .Invalid_Fast_Path
			}
			append(&events, Input_Event {
				kind    = .Unicode,
				unicode = uc,
				release = (eflags & FASTPATH_INPUT_KBDFLAGS_RELEASE) != 0,
			})
		case:
			// Unknown event code; stop parsing this PDU safely.
			return events, .None
		}
	}
	return events, .None
}
