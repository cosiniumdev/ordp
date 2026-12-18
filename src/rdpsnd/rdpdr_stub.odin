package rdpsnd

import "core:strings"
import "../wire"

// Minimal MS-RDPEFS ("rdpdr") zero-device handshake stub.
// Windows servers require the client to join "rdpdr" and complete its core handshake
// (including an empty Device List Announce) before starting RDPSND / AUDIO_PLAYBACK_DVC audio playback.

RDPDR_CHANNEL_NAME :: "rdpdr"

RDPDR_CTYP_CORE :: u16(0x4472)

PAKID_CORE_SERVER_ANNOUNCE     :: u16(0x496E)
PAKID_CORE_CLIENTID_CONFIRM    :: u16(0x4343)
PAKID_CORE_CLIENT_NAME         :: u16(0x434E)
PAKID_CORE_DEVICELIST_ANNOUNCE :: u16(0x4441)
PAKID_CORE_SERVER_CAPABILITY   :: u16(0x5350)
PAKID_CORE_CLIENT_CAPABILITY   :: u16(0x4350)
PAKID_CORE_USER_LOGGEDON       :: u16(0x554C)

RDPDR_VERSION_MAJOR    :: u16(1)
RDPDR_VERSION_MINOR_13 :: u16(0x000D)

RDPDR_CAP_GENERAL_TYPE :: u16(0x0001)
RDPDR_CAP_GENERAL_VER2 :: u32(0x00000002)

Rdpdr_Stub :: struct {
	client_name:  string,
	client_id:    u32,
	ready:        bool,
	verbose:      bool,
	drives:       [dynamic]Rdpdr_Drive,
	open_files:   map[u32]Rdpdr_Open_File,
	next_file_id: u32,
}

rdpdr_stub_init :: proc(client_name := "ordp", verbose := false) -> Rdpdr_Stub {
	return Rdpdr_Stub {
		client_name = client_name,
		verbose     = verbose,
		drives      = make([dynamic]Rdpdr_Drive, 0, 8),
		open_files  = make(map[u32]Rdpdr_Open_File, 16),
	}
}

rdpdr_stub_add_drive :: proc(st: ^Rdpdr_Stub, name, root_path: string) {
	if len(st.drives) >= 8 || len(root_path) == 0 {
		return
	}
	dev_id := u32(len(st.drives) + 1)
	share_name := name if len(name) > 0 else "Share"
	append(&st.drives, Rdpdr_Drive{
		device_id = dev_id,
		name      = strings.clone(share_name),
		root_path = strings.clone(root_path),
	})
}

rdpdr_stub_destroy :: proc(st: ^Rdpdr_Stub) {
	for _, &of in st.open_files {
		rdpdr_open_file_destroy(&of)
	}
	delete(st.open_files)
	for d in st.drives {
		delete(d.name)
		delete(d.root_path)
	}
	delete(st.drives)
	st^ = {}
}

@(private)
rdpdr_write_header :: proc(b: ^wire.Write_Buf, packet_id: u16) {
	wire.write_u16_le(b, RDPDR_CTYP_CORE)
	wire.write_u16_le(b, packet_id)
}

@(private)
rdpdr_encode_client_announce_reply :: proc(client_id: u32, allocator := context.temp_allocator) -> []u8 {
	b := wire.write_buf_init(12, allocator)
	rdpdr_write_header(&b, PAKID_CORE_CLIENTID_CONFIRM)
	wire.write_u16_le(&b, RDPDR_VERSION_MAJOR)
	wire.write_u16_le(&b, RDPDR_VERSION_MINOR_13)
	wire.write_u32_le(&b, client_id)
	return b.data[:]
}

@(private)
rdpdr_encode_client_name :: proc(name: string, allocator := context.temp_allocator) -> []u8 {
	name_u16 := wire.encode_utf16_le(name, true, context.temp_allocator)
	b := wire.write_buf_init(16 + len(name_u16), allocator)
	rdpdr_write_header(&b, PAKID_CORE_CLIENT_NAME)
	wire.write_u32_le(&b, 1) // UnicodeFlag = Unicode
	wire.write_u32_le(&b, 0) // CodePage = 0
	wire.write_u32_le(&b, u32(len(name_u16)))
	wire.write_bytes(&b, name_u16)
	return b.data[:]
}

@(private)
rdpdr_encode_core_caps_response :: proc(has_drives: bool, allocator := context.temp_allocator) -> []u8 {
	num_caps: u16 = 2 if has_drives else 1
	// Header(4) + numCaps(2) + pad(2) + GeneralCap(44) + optional DriveCap(8)
	b := wire.write_buf_init(60 if has_drives else 52, allocator)
	rdpdr_write_header(&b, PAKID_CORE_CLIENT_CAPABILITY)
	wire.write_u16_le(&b, num_caps)
	wire.write_u16_le(&b, 0) // padding

	// CAPABILITY_HEADER (8 bytes)
	wire.write_u16_le(&b, RDPDR_CAP_GENERAL_TYPE)
	wire.write_u16_le(&b, 44) // 8 + 36
	wire.write_u32_le(&b, RDPDR_CAP_GENERAL_VER2)

	// GENERAL_CAPS_SET (36 bytes)
	wire.write_u32_le(&b, 0) // osType
	wire.write_u32_le(&b, 0) // osVersion
	wire.write_u16_le(&b, RDPDR_VERSION_MAJOR)
	wire.write_u16_le(&b, RDPDR_VERSION_MINOR_13)
	wire.write_u32_le(&b, 0x00003FFF) // ioCode1: required IRP major functions
	wire.write_u32_le(&b, 0)          // ioCode2
	wire.write_u32_le(&b, 0x00000007) // extendedPDU: DEVICE_REMOVE | CLIENT_DISPLAY_NAME | USER_LOGGEDON
	wire.write_u32_le(&b, 0)          // extraFlags1
	wire.write_u32_le(&b, 0)          // extraFlags2
	wire.write_u32_le(&b, 0)          // specialTypeDeviceCap

	if has_drives {
		// DRIVE_CAPABILITY_SET (8 bytes header, version 2 supports full Unicode share names)
		wire.write_u16_le(&b, RDPDR_CAP_DRIVE_TYPE)
		wire.write_u16_le(&b, 8)
		wire.write_u32_le(&b, RDPDR_CAP_DRIVE_VER2)
	}
	return b.data[:]
}

@(private)
rdpdr_encode_device_list :: proc(drives: []Rdpdr_Drive, allocator := context.temp_allocator) -> []u8 {
	b := wire.write_buf_init(8 + len(drives) * 48, allocator)
	rdpdr_write_header(&b, PAKID_CORE_DEVICELIST_ANNOUNCE)
	wire.write_u32_le(&b, u32(len(drives)))
	for d in drives {
		wire.write_u32_le(&b, RDPDR_DTYP_FILESYSTEM)
		wire.write_u32_le(&b, d.device_id)
		// PreferredDosName (8-byte null-padded ASCII)
		dos: [8]u8
		for i in 0 ..< min(len(d.name), 7) {
			ch := d.name[i]
			dos[i] = ch if (ch >= 0x20 && ch < 0x7F) else '_'
		}
		wire.write_bytes(&b, dos[:])
		// DeviceData: UTF-8 null-terminated full share name (MS-RDPEFS 2.2.3.1, DRIVE_CAPABILITY_VERSION_02)
		wire.write_u32_le(&b, u32(len(d.name) + 1))
		wire.write_bytes(&b, transmute([]u8)d.name)
		wire.write_u8(&b, 0)
	}
	return b.data[:]
}

// Process one reassembled RDPDR SVC PDU and return response PDUs to send back on "rdpdr".
rdpdr_stub_process :: proc(
	st: ^Rdpdr_Stub,
	payload: []u8,
	allocator := context.temp_allocator,
) -> (out: [dynamic][]u8, became_ready: bool) {
	out = make([dynamic][]u8, 0, 2, allocator)
	if len(payload) < 4 {
		return out, false
	}
	c := wire.read_cursor_init(payload)
	comp, _ := wire.read_u16_le(&c)
	pkt_id, _ := wire.read_u16_le(&c)
	if comp != RDPDR_CTYP_CORE {
		return out, false
	}

	switch pkt_id {
	case PAKID_CORE_SERVER_ANNOUNCE:
		if wire.remaining(&c) < 8 {
			return out, false
		}
		_ = wire.skip(&c, 4) // versionMajor, versionMinor
		cid, _ := wire.read_u32_le(&c)
		st.client_id = cid
		st.ready = false
		append(&out, rdpdr_encode_client_announce_reply(cid, allocator))
		append(&out, rdpdr_encode_client_name(st.client_name, allocator))

	case PAKID_CORE_SERVER_CAPABILITY:
		append(&out, rdpdr_encode_core_caps_response(len(st.drives) > 0, allocator))

	case PAKID_CORE_CLIENTID_CONFIRM:
		append(&out, rdpdr_encode_device_list(st.drives[:], allocator))
		if !st.ready {
			st.ready = true
			became_ready = true
		}

	case PAKID_CORE_USER_LOGGEDON:
		// Drives are already announced on PAKID_CORE_CLIENTID_CONFIRM.

	case PAKID_CORE_DEVICE_IOREQUEST:
		if resp := rdpdr_handle_io_request(st, &c, allocator); len(resp) > 0 {
			append(&out, resp)
		}
	}
	return out, became_ready
}
