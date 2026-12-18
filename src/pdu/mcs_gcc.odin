package pdu

import "core:strings"
import "../wire"

// T.125 MCS + T.124 GCC Connection Setup (MS-RDPBCGR 2.2.1.3 - 2.2.1.8).

MCS_TAG_CONNECT_INITIAL  :: u8(101)
MCS_TAG_CONNECT_RESPONSE :: u8(102)

// PER DomainMCSPDU choices (top 6 bits shifted << 2)
MCS_PDU_ERECT_DOMAIN_REQUEST        :: u8(1 << 2)
MCS_PDU_DISCONNECT_PROVIDER         :: u8(8 << 2)
MCS_PDU_ATTACH_USER_REQUEST         :: u8(10 << 2)
MCS_PDU_ATTACH_USER_CONFIRM         :: u8(11 << 2)
MCS_PDU_CHANNEL_JOIN_REQUEST        :: u8(14 << 2)
MCS_PDU_CHANNEL_JOIN_CONFIRM        :: u8(15 << 2)
MCS_PDU_SEND_DATA_REQUEST           :: u8(25 << 2)
MCS_PDU_SEND_DATA_INDICATION        :: u8(26 << 2)

MCS_BASE_CHANNEL_ID :: u16(1001)

// GCC User Data Block Header Types
CS_CORE     :: u16(0xC001)
CS_SECURITY :: u16(0xC002)
CS_NET      :: u16(0xC003)
CS_CLUSTER  :: u16(0xC004)

SC_CORE     :: u16(0x0C01)
SC_SECURITY :: u16(0x0C02)
SC_NET      :: u16(0x0C03)

// Client Early Capability Flags (TS_UD_CS_CORE)
RNS_UD_CS_SUPPORT_ERRINFO_PDU         :: u16(0x0001)
RNS_UD_CS_WANT_32BPP_SESSION          :: u16(0x0002)
RNS_UD_CS_SUPPORT_STATUSINFO_PDU      :: u16(0x0004)
RNS_UD_CS_STRONG_ASYMMETRIC_KEYS      :: u16(0x0008)
RNS_UD_CS_VALID_CONNECTION_TYPE       :: u16(0x0020)
RNS_UD_CS_SUPPORT_MONITOR_LAYOUT_PDU  :: u16(0x0040)
RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT  :: u16(0x0080)
RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL  :: u16(0x0100)
RNS_UD_CS_SUPPORT_HEARTBEAT_PDU       :: u16(0x0400)

// Static channel options
CHANNEL_OPTION_INITIALIZED   :: u32(0x80000000)
CHANNEL_OPTION_ENCRYPT_RDP   :: u32(0x40000000)
CHANNEL_OPTION_COMPRESS_RDP  :: u32(0x00800000)
CHANNEL_OPTION_SHOW_PROTOCOL :: u32(0x00200000)

Client_GCC_Config :: struct {
	desktop_width:        u16,
	desktop_height:       u16,
	desktop_scale_factor: u32, // 0 or 100..500 (e.g. 200 for 2x Retina)
	device_scale_factor:  u32, // 0 (auto) or 100|140|180 per MS-RDPBCGR 2.2.1.3.2
	client_name:          string,
	selected_protocol:    u32,
	channels:             []string, // e.g. {"drdynvc"}
}

// Map an arbitrary desktop scale percentage (100..500) to the closest MS-RDPBCGR/MS-RDPEDISP deviceScaleFactor (100, 140, or 180).
rdp_device_scale_factor :: proc(desktop_scale: u32) -> u32 {
	if desktop_scale >= 176 {
		return 180
	}
	if desktop_scale >= 126 {
		return 140
	}
	return 100
}

// Quantize a floating-point backing scale (e.g. 1.0, 1.5, 2.0) to a valid Windows RDP desktopScaleFactor (100..500 in 25% steps).
rdp_desktop_scale_from_density :: proc(density: f32) -> u32 {
	if density <= 1.05 {
		return 100
	}
	pct := u32(int(density * 100.0 + 12.5) / 25 * 25)
	return clamp(pct, 100, 500)
}

Server_GCC_Info :: struct {
	rdp_version:    u32,
	io_channel_id:  u16,
	channel_ids:    [dynamic]u16,
}

server_gcc_info_destroy :: proc(info: ^Server_GCC_Info) {
	delete(info.channel_ids)
}

@(private)
write_domain_params :: proc(
	b: ^wire.Write_Buf,
	max_channels, max_users, max_tokens, num_prios, min_tp, max_height, max_pdu, proto_ver: u32,
) {
	inner := wire.write_buf_init(48, context.temp_allocator)
	wire.ber_write_integer(&inner, max_channels)
	wire.ber_write_integer(&inner, max_users)
	wire.ber_write_integer(&inner, max_tokens)
	wire.ber_write_integer(&inner, num_prios)
	wire.ber_write_integer(&inner, min_tp)
	wire.ber_write_integer(&inner, max_height)
	wire.ber_write_integer(&inner, max_pdu)
	wire.ber_write_integer(&inner, proto_ver)
	wire.der_wrap_sequence(b, wire.write_buf_bytes(&inner))
}

@(private)
write_client_gcc_blocks :: proc(b: ^wire.Write_Buf, cfg: Client_GCC_Config) {
	// 1. CS_CORE (TS_UD_CS_CORE)
	{
		blk := wire.write_buf_init(256, context.temp_allocator)
		wire.write_u32_le(&blk, 0x00080004) // RDP 5.0+ version
		wire.write_u16_le(&blk, cfg.desktop_width)
		wire.write_u16_le(&blk, cfg.desktop_height)
		wire.write_u16_le(&blk, 0xCA01) // RNS_UD_COLOR_8BPP (overridden by postBeta2ColorDepth)
		wire.write_u16_le(&blk, 0xAA03) // SASSequence
		wire.write_u32_le(&blk, 0x00000409) // US English keyboard layout
		wire.write_u32_le(&blk, 19041) // clientBuild

		// clientName: 32 bytes UTF-16LE fixed field
		name_utf16 := wire.encode_utf16_le(cfg.client_name, false, context.temp_allocator)
		name_field: [32]u8
		copy(name_field[:30], name_utf16[:min(len(name_utf16), 30)])
		wire.write_bytes(&blk, name_field[:])

		wire.write_u32_le(&blk, 4) // IBM enhanced 101/102 keyboard
		wire.write_u32_le(&blk, 0) // keyboardSubType
		wire.write_u32_le(&blk, 12) // keyboardFunctionKey
		wire.write_zeros(&blk, 64) // imeFileName

		// Optional fields (present in all modern clients)
		wire.write_u16_le(&blk, 0xCA01) // postBeta2ColorDepth
		wire.write_u16_le(&blk, 1) // clientProductId
		wire.write_u32_le(&blk, 0) // serialNumber
		wire.write_u16_le(&blk, 24) // highColorDepth (24bpp; WANT_32BPP promotes to 32)
		wire.write_u16_le(&blk, 0x000F) // supportedColorDepths (24|16|15|32)
		early_caps :=
			RNS_UD_CS_SUPPORT_ERRINFO_PDU |
			RNS_UD_CS_WANT_32BPP_SESSION |
			RNS_UD_CS_SUPPORT_STATUSINFO_PDU |
			RNS_UD_CS_VALID_CONNECTION_TYPE |
			RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL |
			RNS_UD_CS_SUPPORT_HEARTBEAT_PDU
		wire.write_u16_le(&blk, early_caps)
		wire.write_zeros(&blk, 64) // clientDigProductId
		wire.write_u8(&blk, 0x06) // CONNECTION_TYPE_LAN
		wire.write_u8(&blk, 0) // pad1octet
		wire.write_u32_le(&blk, cfg.selected_protocol)

		// MS-RDPBCGR 2.2.1.3.2 optional HiDPI scaling fields (must be emitted in exact order).
		if cfg.desktop_scale_factor > 100 {
			dsf := clamp(cfg.desktop_scale_factor, 100, 500)
			dev_sf := cfg.device_scale_factor if (cfg.device_scale_factor == 100 || cfg.device_scale_factor == 140 || cfg.device_scale_factor == 180) else rdp_device_scale_factor(dsf)
			// Approximate physical dimensions in mm (clamped to MS-RDPBCGR [10, 10000]).
			phys_w := clamp(u32(u64(cfg.desktop_width) * 2540 / (96 * u64(dsf))), 10, 10000)
			phys_h := clamp(u32(u64(cfg.desktop_height) * 2540 / (96 * u64(dsf))), 10, 10000)
			wire.write_u32_le(&blk, phys_w) // desktopPhysicalWidth
			wire.write_u32_le(&blk, phys_h) // desktopPhysicalHeight
			wire.write_u16_le(&blk, 0)      // desktopOrientation (ORIENTATION_LANDSCAPE)
			wire.write_u32_le(&blk, dsf)    // desktopScaleFactor (100..500)
			wire.write_u32_le(&blk, dev_sf) // deviceScaleFactor (100|140|180)
		}

		wire.write_u16_le(b, CS_CORE)
		wire.write_u16_le(b, u16(4 + len(blk.data)))
		wire.write_bytes(b, wire.write_buf_bytes(&blk))
	}

	// 2. CS_CLUSTER (TS_UD_CS_CLUSTER)
	{
		wire.write_u16_le(b, CS_CLUSTER)
		wire.write_u16_le(b, 12)
		wire.write_u32_le(b, 0x0000000D) // REDIRECTION_SUPPORTED | REDIRECTION_VERSION4
		wire.write_u32_le(b, 0) // RedirectedSessionID
	}

	// 3. CS_SECURITY (TS_UD_CS_SEC) — encryptionMethods = 0 under TLS/CredSSP
	{
		wire.write_u16_le(b, CS_SECURITY)
		wire.write_u16_le(b, 12)
		wire.write_u32_le(b, 0) // encryptionMethods
		wire.write_u32_le(b, 0) // extEncryptionMethods
	}

	// 4. CS_NET (TS_UD_CS_NET) — static virtual channels (e.g. "drdynvc", "cliprdr")
	if len(cfg.channels) > 0 {
		blk := wire.write_buf_init(4 + len(cfg.channels) * 12, context.temp_allocator)
		wire.write_u32_le(&blk, u32(len(cfg.channels)))
		for ch in cfg.channels {
			name8: [8]u8
			copy(name8[:7], transmute([]u8)ch[:min(len(ch), 7)])
			wire.write_bytes(&blk, name8[:])
			opts := CHANNEL_OPTION_INITIALIZED | CHANNEL_OPTION_ENCRYPT_RDP
			if ch == "cliprdr" {
				opts |= CHANNEL_OPTION_SHOW_PROTOCOL | CHANNEL_OPTION_COMPRESS_RDP
			}
			wire.write_u32_le(&blk, opts)
		}
		wire.write_u16_le(b, CS_NET)
		wire.write_u16_le(b, u16(4 + len(blk.data)))
		wire.write_bytes(b, wire.write_buf_bytes(&blk))
	}
}

// Encode TPKT + X.224 Data + MCS Connect-Initial + GCC ConferenceCreateRequest.
encode_mcs_connect_initial :: proc(cfg: Client_GCC_Config, allocator := context.allocator) -> []u8 {
	gcc_blocks := wire.write_buf_init(384, context.temp_allocator)
	write_client_gcc_blocks(&gcc_blocks, cfg)
	blocks_bytes := wire.write_buf_bytes(&gcc_blocks)

	// Build ConferenceCreateRequest (PER)
	gcc_pdu := wire.write_buf_init(len(blocks_bytes) + 32, context.temp_allocator)
	wire.write_u8(&gcc_pdu, 0) // ConnectData::Key choice = object (0)
	wire.per_write_oid(&gcc_pdu, [6]u8{0, 0, 20, 124, 0, 1})

	// Build inner ConnectGCCPDU first so length is exact
	connect_inner := wire.write_buf_init(len(blocks_bytes) + 20, context.temp_allocator)
	wire.write_u8(&connect_inner, 0) // ConnectGCCPDU choice = conferenceCreateRequest
	wire.write_u8(&connect_inner, 0x08) // Selection: userData present
	wire.per_write_numeric_string(&connect_inner, transmute([]u8)string("1"), 1)
	wire.write_u8(&connect_inner, 0) // padding
	wire.write_u8(&connect_inner, 1) // 1 UserData set
	wire.write_u8(&connect_inner, 0xC0) // h221NonStandard
	wire.per_write_octet_string(&connect_inner, transmute([]u8)string("Duca"), 4)
	wire.per_write_length(&connect_inner, u16(len(blocks_bytes)))
	wire.write_bytes(&connect_inner, blocks_bytes)

	wire.per_write_length(&gcc_pdu, u16(len(connect_inner.data)))
	wire.write_bytes(&gcc_pdu, wire.write_buf_bytes(&connect_inner))

	// Build MCS Connect-Initial (BER [APPLICATION 101])
	mcs_inner := wire.write_buf_init(len(gcc_pdu.data) + 160, context.temp_allocator)
	wire.ber_write_octet_string(&mcs_inner, []u8{1}) // callingDomainSelector
	wire.ber_write_octet_string(&mcs_inner, []u8{1}) // calledDomainSelector
	wire.ber_write_bool(&mcs_inner, true) // upwardFlag
	write_domain_params(&mcs_inner, 34, 2, 0, 1, 0, 1, 0xFFFF, 2) // target
	write_domain_params(&mcs_inner, 1, 1, 1, 1, 0, 1, 0x0420, 2) // min
	write_domain_params(&mcs_inner, 0xFFFF, 0xFC17, 0xFFFF, 1, 0, 1, 0xFFFF, 2) // max
	wire.ber_write_octet_string(&mcs_inner, wire.write_buf_bytes(&gcc_pdu))

	mcs := wire.write_buf_init(len(mcs_inner.data) + 8, context.temp_allocator)
	wire.ber_write_application_tag(&mcs, MCS_TAG_CONNECT_INITIAL, len(mcs_inner.data))
	wire.write_bytes(&mcs, wire.write_buf_bytes(&mcs_inner))

	return x224_wrap_data(wire.write_buf_bytes(&mcs), allocator)
}

// Decode MCS Connect-Response + GCC ConferenceCreateResponse from X.224 Data payload.
decode_mcs_connect_response :: proc(x224_payload: []u8, allocator := context.allocator) -> (info: Server_GCC_Info, err: Error) {
	c := wire.read_cursor_init(x224_payload)
	if _, e := wire.ber_read_application_tag(&c, MCS_TAG_CONNECT_RESPONSE); e != .None {
		return info, .Invalid_MCS
	}
	result, e_res := wire.ber_read_enumerated(&c)
	if e_res != .None || result != 0 {
		return info, .Invalid_MCS
	}
	if _, e := wire.ber_read_integer(&c); e != .None {
		return info, .Invalid_MCS
	}
	// Skip DomainParameters sequence
	dp_len, e_dp := wire.ber_read_sequence_tag(&c)
	if e_dp != .None || wire.skip(&c, dp_len) != .None {
		return info, .Invalid_MCS
	}
	user_data, e_ud := wire.ber_read_octet_string(&c)
	if e_ud != .None {
		return info, .Invalid_MCS
	}

	// Parse PER ConferenceCreateResponse
	gc := wire.read_cursor_init(user_data)
	key_choice, e0 := wire.read_u8(&gc)
	if e0 != .None || key_choice != 0 {
		return info, .Invalid_GCC
	}
	if _, e := wire.per_read_oid(&gc); e != .None {
		return info, .Invalid_GCC
	}
	if _, e := wire.per_read_length(&gc); e != .None {
		return info, .Invalid_GCC
	}
	pdu_choice, e1 := wire.read_u8(&gc)
	if e1 != .None || pdu_choice != 0x14 {
		return info, .Invalid_GCC
	}
	// nodeID, tag, result, numberOfSets, h221 choice
	if _, e := wire.per_read_u16(&gc, MCS_BASE_CHANNEL_ID); e != .None {
		return info, .Invalid_GCC
	}
	if _, e := wire.per_read_u32(&gc); e != .None {
		return info, .Invalid_GCC
	}
	res_enum, e2 := wire.read_u8(&gc)
	if e2 != .None || res_enum != 0 {
		return info, .Invalid_GCC
	}
	num_sets, e3 := wire.read_u8(&gc)
	if e3 != .None || num_sets != 1 {
		return info, .Invalid_GCC
	}
	h221_choice, e4 := wire.read_u8(&gc)
	if e4 != .None || h221_choice != 0xC0 {
		return info, .Invalid_GCC
	}
	h221_key, e5 := wire.per_read_octet_string(&gc, 4)
	if e5 != .None || string(h221_key) != "McDn" {
		return info, .Invalid_GCC
	}
	blocks_len, e6 := wire.per_read_length(&gc)
	if e6 != .None {
		return info, .Invalid_GCC
	}
	blocks_slice, e7 := wire.read_slice(&gc, int(blocks_len))
	if e7 != .None {
		return info, .Invalid_GCC
	}

	info.channel_ids = make([dynamic]u16, 0, 8, allocator)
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
		case SC_CORE:
			if v, e := wire.read_u32_le(&sc); e == .None {
				info.rdp_version = v
			}
		case SC_NET:
			io_ch, e_io := wire.read_u16_le(&sc)
			ch_cnt, e_cnt := wire.read_u16_le(&sc)
			if e_io == .None && e_cnt == .None {
				info.io_channel_id = io_ch
				for _ in 0 ..< int(ch_cnt) {
					cid, e_cid := wire.read_u16_le(&sc)
					if e_cid != .None {
						break
					}
					append(&info.channel_ids, cid)
				}
			}
		}
	}

	return info, .None
}

// Encode MCS ErectDomainRequest wrapped in TPKT+X.224.
encode_mcs_erect_domain :: proc(allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u8(&b, MCS_PDU_ERECT_DOMAIN_REQUEST)
	wire.per_write_u32(&b, 0) // subHeight
	wire.per_write_u32(&b, 0) // subInterval
	return x224_wrap_data(wire.write_buf_bytes(&b), allocator)
}

// Encode MCS AttachUserRequest wrapped in TPKT+X.224.
encode_mcs_attach_user_request :: proc(allocator := context.allocator) -> []u8 {
	b := [1]u8{MCS_PDU_ATTACH_USER_REQUEST}
	return x224_wrap_data(b[:], allocator)
}

// Decode MCS AttachUserConfirm from X.224 Data payload. Returns initiator user_id.
decode_mcs_attach_user_confirm :: proc(x224_payload: []u8) -> (user_id: u16, err: Error) {
	c := wire.read_cursor_init(x224_payload)
	header, e0 := wire.read_u8(&c)
	if e0 != .None || (header & 0xFC) != MCS_PDU_ATTACH_USER_CONFIRM {
		return 0, .Invalid_MCS
	}
	res, e1 := wire.read_u8(&c)
	if e1 != .None || res != 0 {
		return 0, .Invalid_MCS
	}
	if (header & 0x02) != 0 {
		uid, e2 := wire.per_read_u16(&c, MCS_BASE_CHANNEL_ID)
		if e2 != .None {
			return 0, .Invalid_MCS
		}
		return uid, .None
	}
	return 0, .Invalid_MCS
}

// Encode MCS ChannelJoinRequest wrapped in TPKT+X.224.
encode_mcs_channel_join_request :: proc(user_id, channel_id: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u8(&b, MCS_PDU_CHANNEL_JOIN_REQUEST)
	wire.per_write_u16(&b, user_id, MCS_BASE_CHANNEL_ID)
	wire.write_u16_be(&b, channel_id)
	return x224_wrap_data(wire.write_buf_bytes(&b), allocator)
}

// Decode MCS ChannelJoinConfirm from X.224 Data payload.
decode_mcs_channel_join_confirm :: proc(x224_payload: []u8) -> (channel_id: u16, err: Error) {
	c := wire.read_cursor_init(x224_payload)
	header, e0 := wire.read_u8(&c)
	if e0 != .None || (header & 0xFC) != MCS_PDU_CHANNEL_JOIN_CONFIRM {
		return 0, .Invalid_MCS
	}
	res, e1 := wire.read_u8(&c)
	if e1 != .None || res != 0 {
		return 0, .Invalid_MCS
	}
	if _, e := wire.per_read_u16(&c, MCS_BASE_CHANNEL_ID); e != .None {
		return 0, .Invalid_MCS
	}
	requested, e2 := wire.read_u16_be(&c)
	if e2 != .None {
		return 0, .Invalid_MCS
	}
	if (header & 0x02) != 0 {
		joined, e3 := wire.read_u16_be(&c)
		if e3 != .None {
			return 0, .Invalid_MCS
		}
		return joined, .None
	}
	return requested, .None
}

// Encode MCS SendDataRequest wrapped in TPKT+X.224.
encode_mcs_send_data_request :: proc(initiator_id, channel_id: u16, user_data: []u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(16 + len(user_data), context.temp_allocator)
	wire.write_u8(&b, MCS_PDU_SEND_DATA_REQUEST)
	wire.per_write_u16(&b, initiator_id, MCS_BASE_CHANNEL_ID)
	wire.write_u16_be(&b, channel_id)
	wire.write_u8(&b, 0x70) // dataPriority = high, segmentation = begin|end
	wire.per_write_length(&b, u16(len(user_data)))
	wire.write_bytes(&b, user_data)
	return x224_wrap_data(wire.write_buf_bytes(&b), allocator)
}

MCS_Send_Data_Indication :: struct {
	initiator_id: u16,
	channel_id:   u16,
	user_data:    []u8,
	is_disconnect: bool,
}

// Decode MCS SendDataIndication (or DisconnectProviderUltimatum) from X.224 Data payload.
decode_mcs_send_data_indication :: proc(x224_payload: []u8) -> (ind: MCS_Send_Data_Indication, err: Error) {
	c := wire.read_cursor_init(x224_payload)
	header, e0 := wire.read_u8(&c)
	if e0 != .None {
		return ind, .Invalid_MCS
	}
	choice := header & 0xFC
	if choice == MCS_PDU_DISCONNECT_PROVIDER {
		ind.is_disconnect = true
		return ind, .None
	}
	if choice != MCS_PDU_SEND_DATA_INDICATION {
		return ind, .Invalid_MCS
	}
	init_id, e1 := wire.per_read_u16(&c, MCS_BASE_CHANNEL_ID)
	if e1 != .None {
		return ind, .Invalid_MCS
	}
	ch_id, e2 := wire.read_u16_be(&c)
	if e2 != .None {
		return ind, .Invalid_MCS
	}
	// dataPriority + segmentation byte
	if _, e := wire.read_u8(&c); e != .None {
		return ind, .Invalid_MCS
	}
	data_len, e3 := wire.per_read_length(&c)
	if e3 != .None {
		return ind, .Invalid_MCS
	}
	payload, e4 := wire.read_slice(&c, int(data_len))
	if e4 != .None {
		return ind, .Invalid_MCS
	}
	ind.initiator_id = init_id
	ind.channel_id = ch_id
	ind.user_data = payload
	return ind, .None
}

@(private)
_keep_strings :: proc() {
	_ = strings.clone
}
