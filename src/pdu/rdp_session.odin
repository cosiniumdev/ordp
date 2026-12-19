package pdu

import "../wire"

// MS-RDPBCGR Security Exchange, Client Info, Licensing, Capability Exchange & Session Finalization.

// Basic Security Header Flags
SEC_INFO_PKT    :: u16(0x0040)
SEC_LICENSE_PKT :: u16(0x0080)

// Share Control Header PDU Types (low 4 bits of pduType; bits 4..7 = version 1 -> 0x10)
PDUTYPE_DEMANDACTIVEPDU   :: u16(0x0001)
PDUTYPE_CONFIRMACTIVEPDU  :: u16(0x0003)
PDUTYPE_DEACTIVATEALLPDU  :: u16(0x0006)
PDUTYPE_DATAPDU           :: u16(0x0007)

// Share Data Header PDU Types2
PDUTYPE2_UPDATE                 :: u8(0x02)
PDUTYPE2_CONTROL                :: u8(0x14)
PDUTYPE2_POINTER                :: u8(0x1B)
PDUTYPE2_INPUT                  :: u8(0x1C)
PDUTYPE2_SYNCHRONIZE            :: u8(0x1F)
PDUTYPE2_REFRESH_RECT           :: u8(0x21)
PDUTYPE2_SUPPRESS_OUTPUT        :: u8(0x23)
PDUTYPE2_SHUTDOWN_REQUEST       :: u8(0x24)
PDUTYPE2_SHUTDOWN_DENIED        :: u8(0x25)
PDUTYPE2_SAVE_SESSION_INFO      :: u8(0x26)
PDUTYPE2_FONTLIST               :: u8(0x27)
PDUTYPE2_FONTMAP                :: u8(0x28)
PDUTYPE2_SET_ERROR_INFO_PDU     :: u8(0x2F)

// Control PDU actions
CTRLACTION_REQUEST_CONTROL :: u16(0x0001)
CTRLACTION_GRANTED_CONTROL :: u16(0x0002)
CTRLACTION_COOPERATE       :: u16(0x0004)

// Performance Flags (TS_EXTENDED_INFO_PACKET, MS-RDPBCGR 2.2.1.11.1.1.1)
PERF_ENABLE_FONT_SMOOTHING      :: u32(0x00000080)
PERF_ENABLE_DESKTOP_COMPOSITION :: u32(0x00000100)

// Client Info Flags
INFO_MOUSE                  :: u32(0x00000001)
INFO_DISABLECTRLALTDEL      :: u32(0x00000002)
INFO_AUTOLOGON              :: u32(0x00000008)
INFO_UNICODE                :: u32(0x00000010)
INFO_MAXIMIZESHELL          :: u32(0x00000020)
INFO_LOGONNOTIFY            :: u32(0x00000040)
INFO_ENABLEWINDOWSKEY       :: u32(0x00000100)
INFO_FORCE_ENCRYPTED_CS_PDU :: u32(0x00004000)
INFO_LOGONERRORS            :: u32(0x00010000)
INFO_MOUSE_HAS_WHEEL        :: u32(0x00020000)
INFO_NOAUDIOPLAYBACK        :: u32(0x00080000)
INFO_AUDIOCAPTURE           :: u32(0x00200000)

// Capability Set Types
CAPSTYPE_GENERAL              :: u16(0x0001)
CAPSTYPE_BITMAP               :: u16(0x0002)
CAPSTYPE_ORDER                :: u16(0x0003)
CAPSTYPE_BITMAPCACHE          :: u16(0x0004)
CAPSTYPE_POINTER              :: u16(0x0008)
CAPSTYPE_SHARE                :: u16(0x0009)
CAPSTYPE_SOUND                :: u16(0x000C)
CAPSTYPE_INPUT                :: u16(0x000D)
CAPSTYPE_BRUSH                :: u16(0x000F)
CAPSTYPE_GLYPHCACHE           :: u16(0x0010)
CAPSTYPE_OFFSCREENCACHE       :: u16(0x0011)
CAPSTYPE_VIRTUALCHANNEL       :: u16(0x0014)
CAPSTYPE_MULTIFRAGMENTUPDATE  :: u16(0x001A)
CAPSTYPE_LARGE_POINTER        :: u16(0x001B)
CAPSTYPE_SURFACE_COMMANDS     :: u16(0x001C)
CAPSTYPE_BITMAP_CODECS        :: u16(0x001D)

// Encode Client Info PDU (under Enhanced Security: 4-byte BasicSecurityHeader + TS_INFO_PACKET).
encode_client_info_pdu :: proc(
	initiator_id, io_channel_id: u16,
	domain, username, password: string,
	autologon: bool,
	no_audio := false,
	enable_mic := false,
	arc_packet: []u8 = nil,
	allocator := context.allocator,
) -> []u8 {
	b := wire.write_buf_init(512, context.temp_allocator)

	// BasicSecurityHeader (SEC_INFO_PKT)
	wire.write_u16_le(&b, SEC_INFO_PKT)
	wire.write_u16_le(&b, 0)

	// TS_INFO_PACKET
	wire.write_u32_le(&b, 0) // codePage
	flags :=
		INFO_MOUSE |
		INFO_DISABLECTRLALTDEL |
		INFO_UNICODE |
		INFO_MAXIMIZESHELL |
		INFO_LOGONNOTIFY |
		INFO_ENABLEWINDOWSKEY |
		INFO_LOGONERRORS |
		INFO_MOUSE_HAS_WHEEL
	if autologon {
		flags |= INFO_AUTOLOGON
	}
	if no_audio {
		flags |= INFO_NOAUDIOPLAYBACK
	}
	if enable_mic {
		flags |= INFO_AUDIOCAPTURE
	}
	wire.write_u32_le(&b, flags)

	dom_u16 := wire.encode_utf16_le(domain, false, context.temp_allocator)
	usr_u16 := wire.encode_utf16_le(username, false, context.temp_allocator)
	pwd_u16 := wire.encode_utf16_le(password, false, context.temp_allocator)

	wire.write_u16_le(&b, u16(len(dom_u16)))
	wire.write_u16_le(&b, u16(len(usr_u16)))
	wire.write_u16_le(&b, u16(len(pwd_u16)))
	wire.write_u16_le(&b, 0) // cbAlternateShell
	wire.write_u16_le(&b, 0) // cbWorkingDir

	// Strings with UTF-16LE null terminators
	wire.write_bytes(&b, dom_u16); wire.write_u16_le(&b, 0)
	wire.write_bytes(&b, usr_u16); wire.write_u16_le(&b, 0)
	wire.write_bytes(&b, pwd_u16); wire.write_u16_le(&b, 0)
	wire.write_u16_le(&b, 0) // alternateShell null
	wire.write_u16_le(&b, 0) // workingDir null

	// TS_EXTENDED_INFO_PACKET
	wire.write_u16_le(&b, 0x0002) // AF_INET
	addr_u16 := wire.encode_utf16_le("127.0.0.1", true, context.temp_allocator)
	wire.write_u16_le(&b, u16(len(addr_u16)))
	wire.write_bytes(&b, addr_u16)

	dir_u16 := wire.encode_utf16_le("C:\\ordp", true, context.temp_allocator)
	wire.write_u16_le(&b, u16(len(dir_u16)))
	wire.write_bytes(&b, dir_u16)

	// clientTimeZone (172 bytes zeros)
	wire.write_zeros(&b, 172)
	wire.write_u32_le(&b, 0) // clientSessionId
	wire.write_u32_le(&b, PERF_ENABLE_FONT_SMOOTHING | PERF_ENABLE_DESKTOP_COMPOSITION) // performanceFlags
	if len(arc_packet) == int(ARC_PACKET_LEN) {
		wire.write_u16_le(&b, u16(len(arc_packet))) // cbAutoReconnectCookie
		wire.write_bytes(&b, arc_packet)            // autoReconnectCookie (ARC_CS_PRIVATE_PACKET)
	}

	return encode_mcs_send_data_request(initiator_id, io_channel_id, wire.write_buf_bytes(&b), allocator)
}

Share_Control_Header :: struct {
	total_length: u16,
	pdu_type:     u16,
	pdu_source:   u16,
	payload:      []u8,
}

decode_share_control :: proc(data: []u8) -> (hdr: Share_Control_Header, err: Error) {
	c := wire.read_cursor_init(data)
	tl, e0 := wire.read_u16_le(&c)
	pt, e1 := wire.read_u16_le(&c)
	ps, e2 := wire.read_u16_le(&c)
	if e0 != .None || e1 != .None || e2 != .None {
		return hdr, .Invalid_Share_Header
	}
	// MS-RDPBCGR 2.2.8.1.1.1.1: bits 4..15 of pduType must carry version 1 (0x0010).
	if (pt & 0xFFF0) != 0x0010 {
		return hdr, .Invalid_Share_Header
	}
	hdr.total_length = tl
	hdr.pdu_type = pt & 0x000F
	hdr.pdu_source = ps
	hdr.payload = wire.remaining_slice(&c)
	return hdr, .None
}

// Check if an MCS user_data buffer is a Licensing PDU (BasicSecurityHeader: SEC_LICENSE_PKT with flagsHi == 0).
is_license_pdu :: proc(data: []u8) -> bool {
	if len(data) < 4 {
		return false
	}
	c := wire.read_cursor_init(data)
	flags, e0 := wire.read_u16_le(&c)
	flags_hi, e1 := wire.read_u16_le(&c)
	if e0 != .None || e1 != .None {
		return false
	}
	// BasicSecurityHeader has flagsHi == 0, whereas ShareControlHeader has pduType = 0x001x at bytes [2..4].
	return flags_hi == 0 && (flags & SEC_LICENSE_PKT) != 0
}

Demand_Active_Info :: struct {
	share_id:       u32,
	desktop_width:  u16,
	desktop_height: u16,
}

decode_demand_active :: proc(payload: []u8) -> (info: Demand_Active_Info, err: Error) {
	c := wire.read_cursor_init(payload)
	sid, e0 := wire.read_u32_le(&c)
	if e0 != .None {
		return info, .Invalid_Share_Header
	}
	info.share_id = sid

	// Optionally parse CAPSTYPE_BITMAP desktopWidth/desktopHeight (used by xrdp/legacy reactivation resizes).
	src_len, e1 := wire.read_u16_le(&c)
	caps_len, e2 := wire.read_u16_le(&c)
	if e1 == .None && e2 == .None && wire.skip(&c, int(src_len)) == .None && caps_len >= 4 {
		num_caps, e3 := wire.read_u16_le(&c)
		if e3 == .None && wire.skip(&c, 2) == .None { // pad2octets
			for _ in 0 ..< int(num_caps) {
				if wire.remaining(&c) < 4 {
					break
				}
				cap_type, _ := wire.read_u16_le(&c)
				cap_len, _ := wire.read_u16_le(&c)
				if cap_len < 4 || wire.remaining(&c) < int(cap_len) - 4 {
					break
				}
				body, _ := wire.read_slice(&c, int(cap_len) - 4)
				if cap_type == CAPSTYPE_BITMAP && len(body) >= 12 {
					bc := wire.read_cursor_init(body)
					_ = wire.skip(&bc, 8) // preferredBitsPerPixel + receive1/4/8BitPerPixel
					info.desktop_width, _ = wire.read_u16_le(&bc)
					info.desktop_height, _ = wire.read_u16_le(&bc)
					break
				}
			}
		}
	}
	return info, .None
}

// Encode Client Confirm Active PDU advertising Fast-Path, Surface Commands, Large Pointers, and Multifragment.
encode_confirm_active_pdu :: proc(
	initiator_id, io_channel_id: u16,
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
		wire.write_u16_le(&b, 0x0200) // protocolVersion
		wire.write_u16_le(&b, 0) // pad2octetsA
		wire.write_u16_le(&b, 0) // generalCompressionTypes
		// FASTPATH_OUTPUT_SUPPORTED (0x0001) | LONG_CREDENTIALS_SUPPORTED (0x0004) | AUTORECONNECT_SUPPORTED (0x0008) | NO_BITMAP_COMPRESSION_HDR (0x0400)
		wire.write_u16_le(&b, 0x0001 | 0x0004 | 0x0008 | 0x0400)
		wire.write_u16_le(&b, 0) // updateCapabilityFlag
		wire.write_u16_le(&b, 0) // remoteUnshareFlag
		wire.write_u16_le(&b, 0) // generalCompressionLevel
		wire.write_u8(&b, 1) // refreshRectSupport
		wire.write_u8(&b, 1) // suppressOutputSupport
		write_cap(&caps, CAPSTYPE_GENERAL, wire.write_buf_bytes(&b), &num_caps)
	}

	// 2. Bitmap Capability Set
	{
		b := wire.write_buf_init(24, context.temp_allocator)
		wire.write_u16_le(&b, 32) // preferredBitsPerPixel
		wire.write_u16_le(&b, 1) // receive1BitPerPixel
		wire.write_u16_le(&b, 1) // receive4BitsPerPixel
		wire.write_u16_le(&b, 1) // receive8BitsPerPixel
		wire.write_u16_le(&b, desktop_width)
		wire.write_u16_le(&b, desktop_height)
		wire.write_u16_le(&b, 0) // pad2octets
		wire.write_u16_le(&b, 1) // desktopResizeFlag
		wire.write_u16_le(&b, 1) // bitmapCompressionFlag
		wire.write_u8(&b, 0) // highColorFlags
		wire.write_u8(&b, 0x0E) // drawingFlags (ALLOW_DYNAMIC_COLOR_FIDELITY | ALLOW_COLOR_SUBSAMPLING | ALLOW_SKIP_ALPHA)
		wire.write_u16_le(&b, 1) // multipleRectangleSupport
		wire.write_u16_le(&b, 0) // pad2octetsB
		write_cap(&caps, CAPSTYPE_BITMAP, wire.write_buf_bytes(&b), &num_caps)
	}

	// 3. Order Capability Set (minimal - no legacy GDI orders)
	{
		b := wire.write_buf_init(84, context.temp_allocator)
		wire.write_zeros(&b, 16) // terminalDescriptor
		wire.write_u32_le(&b, 0) // pad4octetsA
		wire.write_u16_le(&b, 1) // desktopSaveXGranularity
		wire.write_u16_le(&b, 20) // desktopSaveYGranularity
		wire.write_u16_le(&b, 0) // pad2octetsA
		wire.write_u16_le(&b, 1) // maximumOrderLevel
		wire.write_u16_le(&b, 0) // numberFonts
		wire.write_u16_le(&b, 0x000A) // NEGOTIATEORDERSUPPORT (0x02) | ZEROBOUNDSDELTASSUPPORT (0x08)
		wire.write_zeros(&b, 32) // orderSupport (all zero -> server uses bitmaps / EGFX)
		wire.write_u16_le(&b, 0) // textFlags
		wire.write_u16_le(&b, 0) // orderSupportExFlags
		wire.write_u32_le(&b, 0) // pad4octetsB
		wire.write_u32_le(&b, 0) // desktopSaveSize
		wire.write_u16_le(&b, 0) // pad2octetsC
		wire.write_u16_le(&b, 0) // pad2octetsD
		wire.write_u16_le(&b, 0) // textANSICodePage
		wire.write_u16_le(&b, 0) // pad2octetsE
		write_cap(&caps, CAPSTYPE_ORDER, wire.write_buf_bytes(&b), &num_caps)
	}

	// 4. Bitmap Cache Capability Set (mandatory per MS-RDPBCGR 2.2.1.13.2.1)
	{
		b := wire.write_buf_init(36, context.temp_allocator)
		wire.write_zeros(&b, 36)
		write_cap(&caps, CAPSTYPE_BITMAPCACHE, wire.write_buf_bytes(&b), &num_caps)
	}

	// 5. Input Capability Set (Fast-Path input + Scancodes + MouseX + Unicode)
	{
		b := wire.write_buf_init(84, context.temp_allocator)
		wire.write_u16_le(&b, 0x0001 | 0x0004 | 0x0008 | 0x0010 | 0x0020)
		wire.write_u16_le(&b, 0) // pad2octetsA
		wire.write_u32_le(&b, 0x00000409) // keyboardLayout
		wire.write_u32_le(&b, 4) // keyboardType
		wire.write_u32_le(&b, 0) // keyboardSubType
		wire.write_u32_le(&b, 12) // keyboardFunctionKey
		wire.write_zeros(&b, 64) // imeFileName
		write_cap(&caps, CAPSTYPE_INPUT, wire.write_buf_bytes(&b), &num_caps)
	}

	// 6. Pointer Capability Set
	{
		b := wire.write_buf_init(6, context.temp_allocator)
		wire.write_u16_le(&b, 1) // colorPointerFlag
		wire.write_u16_le(&b, 20) // colorPointerCacheSize
		wire.write_u16_le(&b, 20) // pointerCacheSize
		write_cap(&caps, CAPSTYPE_POINTER, wire.write_buf_bytes(&b), &num_caps)
	}

	// 7. Brush Capability Set (mandatory per MS-RDPBCGR)
	{
		b := wire.write_buf_init(4, context.temp_allocator)
		wire.write_u32_le(&b, 0) // BRUSH_DEFAULT
		write_cap(&caps, CAPSTYPE_BRUSH, wire.write_buf_bytes(&b), &num_caps)
	}

	// 8. Glyph Cache Capability Set (mandatory per MS-RDPBCGR)
	{
		b := wire.write_buf_init(48, context.temp_allocator)
		wire.write_zeros(&b, 48) // GlyphSupportLevel = NONE
		write_cap(&caps, CAPSTYPE_GLYPHCACHE, wire.write_buf_bytes(&b), &num_caps)
	}

	// 9. Offscreen Bitmap Cache Capability Set (mandatory per MS-RDPBCGR)
	{
		b := wire.write_buf_init(8, context.temp_allocator)
		wire.write_zeros(&b, 8) // unsupported
		write_cap(&caps, CAPSTYPE_OFFSCREENCACHE, wire.write_buf_bytes(&b), &num_caps)
	}

	// 10. Virtual Channel Capability Set
	{
		b := wire.write_buf_init(8, context.temp_allocator)
		wire.write_u32_le(&b, 0) // flags (no VC compression)
		wire.write_u32_le(&b, 0) // VCChunkSize (ignored client->server)
		write_cap(&caps, CAPSTYPE_VIRTUALCHANNEL, wire.write_buf_bytes(&b), &num_caps)
	}

	// 11. Sound Capability Set
	{
		b := wire.write_buf_init(4, context.temp_allocator)
		wire.write_u16_le(&b, 0)
		wire.write_u16_le(&b, 0)
		write_cap(&caps, CAPSTYPE_SOUND, wire.write_buf_bytes(&b), &num_caps)
	}

	// 12. Large Pointer Capability Set
	{
		b := wire.write_buf_init(2, context.temp_allocator)
		wire.write_u16_le(&b, 0x0001 | 0x0002) // LARGE_POINTER_FLAG_96x96 | 384x384
		write_cap(&caps, CAPSTYPE_LARGE_POINTER, wire.write_buf_bytes(&b), &num_caps)
	}

	// 13. Multifragment Update Capability Set (8 MB max reassembly buffer)
	{
		b := wire.write_buf_init(4, context.temp_allocator)
		wire.write_u32_le(&b, 0x00800000) // MaxRequestSize = 8 MiB
		write_cap(&caps, CAPSTYPE_MULTIFRAGMENTUPDATE, wire.write_buf_bytes(&b), &num_caps)
	}

	// Assemble Confirm Active PDU inside Share Control Header
	src_desc := "MSTSC\x00"
	body := wire.write_buf_init(64 + len(caps.data), context.temp_allocator)
	wire.write_u32_le(&body, share_id)
	wire.write_u16_le(&body, 0x03EA) // originatorId
	wire.write_u16_le(&body, u16(len(src_desc)))
	wire.write_u16_le(&body, u16(4 + len(caps.data))) // lengthCombinedCapabilities
	wire.write_bytes(&body, transmute([]u8)src_desc)
	wire.write_u16_le(&body, num_caps)
	wire.write_u16_le(&body, 0) // pad2octets
	wire.write_bytes(&body, wire.write_buf_bytes(&caps))

	sc := wire.write_buf_init(6 + len(body.data), context.temp_allocator)
	wire.write_u16_le(&sc, u16(6 + len(body.data)))
	wire.write_u16_le(&sc, PDUTYPE_CONFIRMACTIVEPDU | 0x0010)
	wire.write_u16_le(&sc, initiator_id)
	wire.write_bytes(&sc, wire.write_buf_bytes(&body))

	return encode_mcs_send_data_request(initiator_id, io_channel_id, wire.write_buf_bytes(&sc), allocator)
}

// Wrap a Share Data PDU body in ShareControlHeader + ShareDataHeader + MCS SendDataRequest.
encode_share_data_pdu :: proc(
	initiator_id, io_channel_id: u16,
	share_id: u32,
	pdu_type2: u8,
	body: []u8,
	allocator := context.allocator,
) -> []u8 {
	// ShareControlHeader (6) + ShareDataHeader (12) + body
	total := 6 + 12 + len(body)
	sc := wire.write_buf_init(total, context.temp_allocator)
	wire.write_u16_le(&sc, u16(total))
	wire.write_u16_le(&sc, PDUTYPE_DATAPDU | 0x0010)
	wire.write_u16_le(&sc, initiator_id)

	// TS_SHAREDATAHEADER
	wire.write_u32_le(&sc, share_id)
	wire.write_u8(&sc, 0) // pad1
	wire.write_u8(&sc, 2) // streamId = STREAM_MED
	wire.write_u16_le(&sc, u16(len(body))) // uncompressedLength
	wire.write_u8(&sc, pdu_type2)
	wire.write_u8(&sc, 0) // compressedType
	wire.write_u16_le(&sc, 0) // compressedLength
	wire.write_bytes(&sc, body)

	return encode_mcs_send_data_request(initiator_id, io_channel_id, wire.write_buf_bytes(&sc), allocator)
}

encode_synchronize_pdu :: proc(initiator_id, io_channel_id: u16, share_id: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(4, context.temp_allocator)
	wire.write_u16_le(&b, 1) // SYNCMSGTYPE_SYNC
	wire.write_u16_le(&b, initiator_id) // targetUser
	return encode_share_data_pdu(initiator_id, io_channel_id, share_id, PDUTYPE2_SYNCHRONIZE, wire.write_buf_bytes(&b), allocator)
}

encode_control_pdu :: proc(initiator_id, io_channel_id: u16, share_id: u32, action: u16, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u16_le(&b, action)
	wire.write_u16_le(&b, 0) // grantId
	wire.write_u32_le(&b, 0) // controlId
	return encode_share_data_pdu(initiator_id, io_channel_id, share_id, PDUTYPE2_CONTROL, wire.write_buf_bytes(&b), allocator)
}

encode_font_list_pdu :: proc(initiator_id, io_channel_id: u16, share_id: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u16_le(&b, 0) // numberFonts
	wire.write_u16_le(&b, 0) // totalNumFonts
	wire.write_u16_le(&b, 0x0003) // listFlags = FONTLIST_FIRST | FONTLIST_LAST
	wire.write_u16_le(&b, 4) // entrySize
	return encode_share_data_pdu(initiator_id, io_channel_id, share_id, PDUTYPE2_FONTLIST, wire.write_buf_bytes(&b), allocator)
}

Share_Data_Header :: struct {
	share_id:  u32,
	pdu_type2: u8,
	payload:   []u8,
}

decode_share_data :: proc(share_control_payload: []u8) -> (hdr: Share_Data_Header, err: Error) {
	c := wire.read_cursor_init(share_control_payload)
	sid, e0 := wire.read_u32_le(&c)
	if e0 != .None || wire.skip(&c, 4) != .None {
		return hdr, .Invalid_Share_Header
	}
	pt2, e1 := wire.read_u8(&c)
	if e1 != .None || wire.skip(&c, 3) != .None {
		return hdr, .Invalid_Share_Header
	}
	hdr.share_id = sid
	hdr.pdu_type2 = pt2
	hdr.payload = wire.remaining_slice(&c)
	return hdr, .None
}
