package cliprdr

import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:time"
import "core:unicode/utf16"
import "core:unicode/utf8"
import "../dvc"
import "../wire"

// MS-RDPECLIP: Remote Desktop Protocol Clipboard Virtual Channel Extension (static channel "cliprdr").

CHANNEL_NAME :: "cliprdr"
DEFAULT_CLIPBOARD_TTL :: 10 * time.Minute

// Parse a clipboard TTL string such as "10m", "600s", "600", "1h", "0", or "off".
// Bare integers are interpreted as seconds. Returns (0, true) to disable expiry.
parse_ttl_duration :: proc(raw: string) -> (d: time.Duration, ok: bool) {
	s := strings.trim_space(raw)
	if len(s) == 0 {
		return 0, false
	}
	if strings.equal_fold(s, "0") || strings.equal_fold(s, "off") || strings.equal_fold(s, "none") || strings.equal_fold(s, "disabled") {
		return 0, true
	}
	mult := time.Second
	num_str := s
	last := s[len(s) - 1]
	if last == 's' || last == 'S' {
		mult = time.Second
		num_str = s[:len(s) - 1]
	} else if last == 'm' || last == 'M' {
		mult = time.Minute
		num_str = s[:len(s) - 1]
	} else if last == 'h' || last == 'H' {
		mult = time.Hour
		num_str = s[:len(s) - 1]
	}
	val, v_ok := strconv.parse_int(num_str)
	if !v_ok || val < 0 {
		return 0, false
	}
	return time.Duration(val) * mult, true
}

@(private)
wipe_and_delete_string :: proc(dst: ^string, allocator: mem.Allocator) {
	if len(dst^) > 0 {
		mem.zero_slice(transmute([]u8)dst^)
		delete(dst^, allocator)
		dst^ = ""
	}
}

@(private)
wipe_and_delete_bytes :: proc(dst: ^[]u8, allocator: mem.Allocator) {
	if len(dst^) > 0 {
		mem.zero_slice(dst^)
	}
	if dst^ != nil {
		delete(dst^, allocator)
		dst^ = nil
	}
}

// CLIPRDR_HEADER.msgType
CB_MONITOR_READY         :: u16(0x0001)
CB_FORMAT_LIST           :: u16(0x0002)
CB_FORMAT_LIST_RESPONSE  :: u16(0x0003)
CB_FORMAT_DATA_REQUEST   :: u16(0x0004)
CB_FORMAT_DATA_RESPONSE  :: u16(0x0005)
CB_TEMP_DIRECTORY        :: u16(0x0006)
CB_CLIP_CAPS             :: u16(0x0007)
CB_FILECONTENTS_REQUEST  :: u16(0x0008)
CB_FILECONTENTS_RESPONSE :: u16(0x0009)
CB_LOCK_CLIPDATA         :: u16(0x000A)
CB_UNLOCK_CLIPDATA       :: u16(0x000B)

// CLIPRDR_HEADER.msgFlags
CB_RESPONSE_OK  :: u16(0x0001)
CB_RESPONSE_FAIL :: u16(0x0002)
CB_ASCII_NAMES  :: u16(0x0004)

// CLIPRDR_CAPS_SET.capabilitySetType
CB_CAPSTYPE_GENERAL :: u16(0x0001)

// CLIPRDR_GENERAL_CAPABILITY.version & generalFlags
CB_CAPS_VERSION_1        :: u32(0x00000001)
CB_CAPS_VERSION_2        :: u32(0x00000002)
CB_USE_LONG_FORMAT_NAMES :: u32(0x00000002)

// Standard Windows clipboard formats
CF_TEXT        :: u32(1)
CF_OEMTEXT     :: u32(7)
CF_UNICODETEXT :: u32(13)

Error :: enum {
	None,
	Wire_Error,
}

Pdu :: struct {
	msg_type:  u16,
	msg_flags: u16,
	payload:   []u8,
}

// ============================================================================
// PDU Encoders / Decoders
// ============================================================================

@(private)
write_header :: proc(b: ^wire.Write_Buf, msg_type, msg_flags: u16, data_len: u32) {
	wire.write_u16_le(b, msg_type)
	wire.write_u16_le(b, msg_flags)
	wire.write_u32_le(b, data_len)
}

decode_pdu :: proc(raw: []u8) -> (p: Pdu, err: Error) {
	c := wire.read_cursor_init(raw)
	msg_type, e0 := wire.read_u16_le(&c)
	msg_flags, e1 := wire.read_u16_le(&c)
	data_len, e2 := wire.read_u32_le(&c)
	if e0 != .None || e1 != .None || e2 != .None {
		return p, .Wire_Error
	}
	payload, e3 := wire.read_slice(&c, int(data_len))
	if e3 != .None {
		return p, .Wire_Error
	}
	return Pdu{msg_type = msg_type, msg_flags = msg_flags, payload = payload}, .None
}

encode_capabilities :: proc(use_long_names: bool, allocator := context.allocator) -> []u8 {
	flags: u32 = CB_STREAM_FILECLIP_ENABLED | CB_FILECLIP_NO_FILE_PATHS | CB_HUGE_FILE_SUPPORT_ENABLED
	if use_long_names {
		flags |= CB_USE_LONG_FORMAT_NAMES
	}
	// dataLen = 2 (cCapabilitiesSets) + 2 (pad1) + 12 (general cap set) = 16
	b := wire.write_buf_init(24, allocator)
	write_header(&b, CB_CLIP_CAPS, 0, 16)
	wire.write_u16_le(&b, 1) // cCapabilitiesSets
	wire.write_u16_le(&b, 0) // pad1
	wire.write_u16_le(&b, CB_CAPSTYPE_GENERAL)
	wire.write_u16_le(&b, 12) // lengthCapability
	wire.write_u32_le(&b, CB_CAPS_VERSION_2)
	wire.write_u32_le(&b, flags)
	return b.data[:]
}

decode_capabilities_flags :: proc(payload: []u8) -> (general_flags: u32, ok: bool) {
	c := wire.read_cursor_init(payload)
	count, e0 := wire.read_u16_le(&c)
	e1 := wire.skip(&c, 2) // pad1
	if e0 != .None || e1 != .None {
		return 0, false
	}
	for _ in 0 ..< int(count) {
		cap_type, e2 := wire.read_u16_le(&c)
		cap_len, e3 := wire.read_u16_le(&c)
		if e2 != .None || e3 != .None || cap_len < 4 {
			return 0, false
		}
		body, e4 := wire.read_slice(&c, int(cap_len) - 4)
		if e4 != .None {
			return 0, false
		}
		if cap_type == CB_CAPSTYPE_GENERAL && len(body) >= 8 {
			gc := wire.read_cursor_init(body)
			_ = wire.skip(&gc, 4) // version (informational per MS-RDPECLIP 2.2.2.1.1.1)
			flags, e5 := wire.read_u32_le(&gc)
			if e5 == .None {
				return flags, true
			}
		}
	}
	return 0, false
}

Format_Entry :: struct {
	id:   u32,
	name: string,
}

encode_format_list_named :: proc(entries: []Format_Entry, use_long_names: bool, allocator := context.allocator) -> []u8 {
	body := wire.write_buf_init(len(entries) * 48, context.temp_allocator)
	if use_long_names {
		for e in entries {
			wire.write_u32_le(&body, e.id)
			if len(e.name) > 0 {
				name_u16 := wire.encode_utf16_le(e.name, true, context.temp_allocator)
				wire.write_bytes(&body, name_u16)
			} else {
				wire.write_u16_le(&body, 0)
			}
		}
	} else {
		for e in entries {
			wire.write_u32_le(&body, e.id)
			short_buf: [32]u8
			if len(e.name) > 0 {
				name_u16 := wire.encode_utf16_le(e.name, true, context.temp_allocator)
				copy(short_buf[:30], name_u16[:min(len(name_u16), 30)])
			}
			wire.write_bytes(&body, short_buf[:])
		}
	}
	b := wire.write_buf_init(8 + len(body.data), allocator)
	write_header(&b, CB_FORMAT_LIST, 0, u32(len(body.data)))
	wire.write_bytes(&b, wire.write_buf_bytes(&body))
	return b.data[:]
}

encode_format_list :: proc(format_ids: []u32, use_long_names: bool, allocator := context.allocator) -> []u8 {
	entries := make([]Format_Entry, len(format_ids), context.temp_allocator)
	for id, i in format_ids {
		entries[i] = Format_Entry{id = id}
	}
	return encode_format_list_named(entries, use_long_names, allocator)
}

Format_List_Scan :: struct {
	has_unicode_text: bool,
	has_ansi_text:    bool,
	has_dib:          bool,
	has_png:          bool,
	png_format_id:    u32,
	has_files:        bool,
	files_format_id:  u32,
	format_count:     int,
}

@(private)
classify_format_entry :: proc(res: ^Format_List_Scan, id: u32, name: string) {
	if id == CF_UNICODETEXT {
		res.has_unicode_text = true
	} else if id == CF_TEXT {
		res.has_ansi_text = true
	} else if id == CF_DIB {
		res.has_dib = true
	}
	if len(name) > 0 {
		if strings.equal_fold(name, "PNG") || strings.equal_fold(name, "image/png") {
			res.has_png = true
			res.png_format_id = id
		} else if strings.equal_fold(name, "FileGroupDescriptorW") {
			res.has_files = true
			res.files_format_id = id
		}
	}
}

// Scan an incoming CB_FORMAT_LIST payload for text, image (PNG / CF_DIB), and file (FileGroupDescriptorW) formats.
scan_format_list :: proc(payload: []u8, use_long_names: bool, ascii_names: bool) -> Format_List_Scan {
	res: Format_List_Scan
	c := wire.read_cursor_init(payload)
	if use_long_names {
		for wire.remaining(&c) >= 4 && res.format_count < 1024 {
			id, err := wire.read_u32_le(&c)
			if err != .None {
				break
			}
			res.format_count += 1
			name_start := c.pos
			if ascii_names {
				for wire.remaining(&c) >= 1 {
					ch, _ := wire.read_u8(&c)
					if ch == 0 {
						break
					}
				}
				name_raw := payload[name_start:c.pos]
				name := windows_ansi_to_utf8(name_raw, context.temp_allocator)
				classify_format_entry(&res, id, name)
			} else {
				for wire.remaining(&c) >= 2 {
					w, _ := wire.read_u16_le(&c)
					if w == 0 {
						break
					}
				}
				name_raw := payload[name_start:c.pos]
				name := windows_unicode_to_utf8(name_raw, context.temp_allocator)
				classify_format_entry(&res, id, name)
			}
		}
	} else {
		for wire.remaining(&c) >= 36 && res.format_count < 1024 {
			id, err := wire.read_u32_le(&c)
			if err != .None {
				break
			}
			name_raw, ne := wire.read_slice(&c, 32)
			if ne != .None {
				break
			}
			res.format_count += 1
			name := windows_ansi_to_utf8(name_raw, context.temp_allocator) if ascii_names else windows_unicode_to_utf8(name_raw, context.temp_allocator)
			classify_format_entry(&res, id, name)
		}
	}
	return res
}

encode_format_list_response :: proc(ok: bool, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, allocator)
	flags := CB_RESPONSE_OK if ok else CB_RESPONSE_FAIL
	write_header(&b, CB_FORMAT_LIST_RESPONSE, flags, 0)
	return b.data[:]
}

encode_format_data_request :: proc(format_id: u32, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(12, allocator)
	write_header(&b, CB_FORMAT_DATA_REQUEST, 0, 4)
	wire.write_u32_le(&b, format_id)
	return b.data[:]
}

encode_format_data_response_ok :: proc(data: []u8, allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8 + len(data), allocator)
	write_header(&b, CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_OK, u32(len(data)))
	wire.write_bytes(&b, data)
	return b.data[:]
}

encode_format_data_response_fail :: proc(allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, allocator)
	write_header(&b, CB_FORMAT_DATA_RESPONSE, CB_RESPONSE_FAIL, 0)
	return b.data[:]
}

// ============================================================================
// Text Encoding & Newline Normalization (Linux UTF-8 LF <-> Windows CRLF)
// ============================================================================

// Convert Linux UTF-8 text (LF or CRLF) to Windows CF_UNICODETEXT (UTF-16LE, CRLF, NUL-terminated).
utf8_to_windows_unicode :: proc(text: string, allocator := context.allocator) -> []u8 {
	// First normalize bare '\n' to "\r\n".
	norm := strings.builder_make_len_cap(0, len(text) + 16, context.temp_allocator)
	prev: u8 = 0
	for i in 0 ..< len(text) {
		ch := text[i]
		if ch == '\n' && prev != '\r' {
			strings.write_byte(&norm, '\r')
		}
		strings.write_byte(&norm, ch)
		prev = ch
	}
	s := strings.to_string(norm)

	// Encode UTF-8 string to UTF-16LE + NUL.
	units := make([]u16, len(s) + 1, context.temp_allocator)
	n := utf16.encode_string(units, s)
	out := wire.write_buf_init((n + 1) * 2, allocator)
	for i in 0 ..< n {
		wire.write_u16_le(&out, units[i])
	}
	wire.write_u16_le(&out, 0)
	return out.data[:]
}

// Convert Linux UTF-8 text to Windows CF_TEXT (single-byte, CRLF, NUL-terminated).
utf8_to_windows_ansi :: proc(text: string, allocator := context.allocator) -> []u8 {
	out := wire.write_buf_init(len(text) + 16, allocator)
	prev: u8 = 0
	for i in 0 ..< len(text) {
		ch := text[i]
		if ch == '\n' && prev != '\r' {
			wire.write_u8(&out, '\r')
		}
		wire.write_u8(&out, ch)
		prev = ch
	}
	wire.write_u8(&out, 0)
	return out.data[:]
}

// Convert Windows CF_UNICODETEXT (UTF-16LE, NUL-terminated, CRLF) to Linux UTF-8 (LF).
windows_unicode_to_utf8 :: proc(raw: []u8, allocator := context.allocator) -> string {
	num_units := len(raw) / 2
	units := make([dynamic]u16, 0, num_units, context.temp_allocator)
	c := wire.read_cursor_init(raw)
	for _ in 0 ..< num_units {
		w, err := wire.read_u16_le(&c)
		if err != .None || w == 0 {
			break
		}
		append(&units, w)
	}
	if len(units) == 0 {
		return strings.clone("", allocator)
	}
	runes := make([]rune, len(units), context.temp_allocator)
	n_runes := utf16.decode(runes, units[:])

	sb := strings.builder_make_len_cap(0, n_runes, allocator)
	for i := 0; i < n_runes; i += 1 {
		r := runes[i]
		if r == '\r' && i + 1 < n_runes && runes[i + 1] == '\n' {
			continue
		}
		buf, sz := utf8.encode_rune(r)
		strings.write_bytes(&sb, buf[:sz])
	}
	return strings.to_string(sb)
}

// Convert Windows CF_TEXT (NUL-terminated, CRLF) to Linux UTF-8 (LF).
windows_ansi_to_utf8 :: proc(raw: []u8, allocator := context.allocator) -> string {
	end := len(raw)
	for i in 0 ..< len(raw) {
		if raw[i] == 0 {
			end = i
			break
		}
	}
	sb := strings.builder_make_len_cap(0, end, allocator)
	for i := 0; i < end; i += 1 {
		ch := raw[i]
		if ch == '\r' && i + 1 < end && raw[i + 1] == '\n' {
			continue
		}
		strings.write_byte(&sb, ch)
	}
	return strings.to_string(sb)
}

// ============================================================================
// CLIPRDR Client State Machine
// ============================================================================

Pending_Request_Kind :: enum {
	None,
	Text_Unicode,
	Text_Ansi,
	Image_PNG,
	Image_DIB,
	Files_FGDW,
}

Local_Clip_Kind :: enum {
	None,
	Text,
	Image_PNG,
	Files,
}

Process_Result :: struct {
	outgoing_pdus:    [dynamic][]u8, // Raw CLIPRDR PDUs (allocated with caller's allocator) to send chunked on SVC
	remote_text:      string,        // Set when has_remote_text is true (allocated with caller's allocator)
	has_remote_text:  bool,
	remote_png:       []u8,          // Set when has_remote_png is true (allocated with caller's allocator)
	has_remote_png:   bool,
	remote_files:     []string,      // Top-level staged local paths when has_remote_files is true (caller's allocator)
	has_remote_files: bool,
	became_ready:     bool,
}

Client :: struct {
	svc:                    dvc.SVC_Reassembler,
	ready:                  bool,
	enabled:                bool, // Client-side gate: when false, blocks both local->remote and remote->local transfers
	use_long_names:         bool,
	server_supports_files:  bool,
	has_pending_request:    bool,
	pending_request_format: u32,
	pending_kind:           Pending_Request_Kind,
	// Cached copy of local clipboard announced to the remote server (served on FormatDataRequest / FileContentsRequest).
	local_kind:             Local_Clip_Kind,
	local_text:             string,
	local_png:              []u8,
	local_files:            [dynamic]Clip_File_Entry,
	local_set_at:           time.Tick,
	// Remote file download staging state (Windows/macOS -> local)
	remote_staging_dir:     string,
	remote_staging_seq:     u32,
	remote_files:           [dynamic]Clip_File_Entry,
	remote_dl_active:       bool,
	remote_dl_idx:          int,
	remote_dl_offset:       u64,
	remote_dl_file:         Clip_FS_File,
	remote_dl_expect_size:  bool,
	remote_dl_stream_id:    u32,
	remote_dl_total_bytes:  u64,
	remote_has_copy:        bool,
	remote_set_at:          time.Tick,
	// Echo suppression: ignore SDL CLIPBOARDUPDATE matching what we just pulled from the server
	// or what we already announced to the server.
	last_remote_text:       string,
	last_announced_text:    string,
	allocator:              mem.Allocator,
}

client_init :: proc(allocator := context.allocator) -> Client {
	return Client {
		svc          = dvc.svc_reassembler_init(allocator),
		enabled      = true,
		local_files  = make([dynamic]Clip_File_Entry, 0, 0, allocator),
		remote_files = make([dynamic]Clip_File_Entry, 0, 0, allocator),
		allocator    = allocator,
	}
}

@(private)
client_clear_local_files :: proc(cl: ^Client) {
	for f in cl.local_files {
		delete(f.rel_win_path, cl.allocator)
		delete(f.host_path, cl.allocator)
	}
	clear(&cl.local_files)
}

@(private)
client_clear_remote_dl :: proc(cl: ^Client) {
	clip_fs_close(&cl.remote_dl_file)
	for f in cl.remote_files {
		delete(f.rel_win_path, cl.allocator)
		delete(f.host_path, cl.allocator)
	}
	clear(&cl.remote_files)
	cl.remote_dl_active = false
	cl.remote_dl_idx = 0
	cl.remote_dl_offset = 0
	cl.remote_dl_expect_size = false
	cl.remote_dl_total_bytes = 0
}

@(private)
client_remove_staging_dir :: proc(cl: ^Client) {
	if len(cl.remote_staging_dir) > 0 {
		clip_fs_remove_all(cl.remote_staging_dir)
		delete(cl.remote_staging_dir, cl.allocator)
		cl.remote_staging_dir = ""
	}
}

@(private)
client_wipe_local :: proc(cl: ^Client) {
	cl.local_kind = .None
	cl.local_set_at = {}
	wipe_and_delete_string(&cl.local_text, cl.allocator)
	wipe_and_delete_string(&cl.last_announced_text, cl.allocator)
	wipe_and_delete_bytes(&cl.local_png, cl.allocator)
	client_clear_local_files(cl)
}

// Expire transferred clipboard memory & temp staging files once `ttl` has elapsed.
// Returns (cleared_local, cleared_remote); callers should clear the OS pasteboard ONLY
// when `cleared_remote` is true AND the OS pasteboard still holds the transferred copy.
client_expire_if_needed :: proc(cl: ^Client, ttl: time.Duration, now := time.Tick{}) -> (cleared_local, cleared_remote: bool) {
	if cl == nil || ttl <= 0 {
		return false, false
	}
	cur := now if now._nsec != 0 else time.tick_now()
	if cl.local_kind != .None && cl.local_set_at._nsec != 0 && time.tick_diff(cl.local_set_at, cur) >= ttl {
		client_wipe_local(cl)
		cleared_local = true
	}
	if cl.remote_has_copy && !cl.remote_dl_active && cl.remote_set_at._nsec != 0 && time.tick_diff(cl.remote_set_at, cur) >= ttl {
		client_clear_remote_dl(cl)
		client_remove_staging_dir(cl)
		wipe_and_delete_string(&cl.last_remote_text, cl.allocator)
		cl.remote_has_copy = false
		cl.remote_set_at = {}
		cleared_remote = true
	}
	return cleared_local, cleared_remote
}

// Toggle client-side shared clipboard blocking without stopping or re-negotiating the RDP channel.
client_set_enabled :: proc(cl: ^Client, enabled: bool) {
	cl.enabled = enabled
	if !enabled {
		cl.has_pending_request = false
		cl.pending_kind = .None
		client_wipe_local(cl)
		wipe_and_delete_string(&cl.last_remote_text, cl.allocator)
		client_clear_remote_dl(cl)
		client_remove_staging_dir(cl)
		cl.remote_has_copy = false
		cl.remote_set_at = {}
	}
}

client_destroy :: proc(cl: ^Client) {
	client_wipe_local(cl)
	client_clear_remote_dl(cl)
	client_remove_staging_dir(cl)
	delete(cl.local_files)
	delete(cl.remote_files)
	dvc.svc_reassembler_destroy(&cl.svc)
	wipe_and_delete_string(&cl.last_remote_text, cl.allocator)
}

@(private)
replace_string :: proc(dst: ^string, src: string, allocator: mem.Allocator) {
	wipe_and_delete_string(dst, allocator)
	if len(src) > 0 {
		dst^ = strings.clone(src, allocator)
	}
}

// Feed one raw MCS SendDataIndication payload from the `cliprdr` static virtual channel.
// `current_local_text` is the current local OS clipboard text (if any), used on MonitorReady initial sync.
client_process_svc :: proc(
	cl: ^Client,
	raw_svc: []u8,
	current_local_text: string,
	allocator := context.temp_allocator,
) -> (res: Process_Result, err: Error) {
	res.outgoing_pdus = make([dynamic][]u8, 0, 2, allocator)

	payload, ready, svc_err := dvc.svc_reassembler_feed(&cl.svc, raw_svc)
	if svc_err != .None {
		return res, .Wire_Error
	}
	if !ready || len(payload) == 0 {
		return res, .None
	}

	p, perr := decode_pdu(payload)
	if perr != .None {
		return res, perr
	}

	switch p.msg_type {
	case CB_CLIP_CAPS:
		if flags, ok := decode_capabilities_flags(p.payload); ok {
			cl.use_long_names = (flags & CB_USE_LONG_FORMAT_NAMES) != 0
			cl.server_supports_files = (flags & CB_STREAM_FILECLIP_ENABLED) != 0
		}

	case CB_MONITOR_READY:
		// MS-RDPECLIP 1.3.2.1: Always complete channel handshake so live re-enabling works without reconnecting.
		// When blocked, announce an empty Format List so no local clipboard contents are exposed.
		append(&res.outgoing_pdus, encode_capabilities(cl.use_long_names, allocator))
		if cl.enabled && len(current_local_text) > 0 {
			cl.local_kind = .Text
			cl.local_set_at = time.tick_now()
			replace_string(&cl.local_text, current_local_text, cl.allocator)
			replace_string(&cl.last_announced_text, current_local_text, cl.allocator)
			fmts := [2]u32{CF_UNICODETEXT, CF_TEXT}
			append(&res.outgoing_pdus, encode_format_list(fmts[:], cl.use_long_names, allocator))
		} else {
			append(&res.outgoing_pdus, encode_format_list(nil, cl.use_long_names, allocator))
		}

	case CB_FORMAT_LIST_RESPONSE:
		if (p.msg_flags & CB_RESPONSE_OK) != 0 {
			if !cl.ready {
				cl.ready = true
				res.became_ready = true
			}
		}

	case CB_FORMAT_LIST:
		// Server took clipboard ownership; drop our stale cached outbound copy & any in-progress download.
		client_wipe_local(cl)
		client_clear_remote_dl(cl)
		append(&res.outgoing_pdus, encode_format_list_response(true, allocator))
		if !cl.enabled {
			// Protocol hygiene: acknowledge the format list without fetching or applying remote clipboard data.
			return res, .None
		}

		ascii := (p.msg_flags & CB_ASCII_NAMES) != 0
		scan := scan_format_list(p.payload, cl.use_long_names, ascii)
		if scan.has_files && cl.server_supports_files {
			cl.has_pending_request = true
			cl.pending_request_format = scan.files_format_id
			cl.pending_kind = .Files_FGDW
			append(&res.outgoing_pdus, encode_format_data_request(scan.files_format_id, allocator))
		} else if scan.has_png {
			cl.has_pending_request = true
			cl.pending_request_format = scan.png_format_id
			cl.pending_kind = .Image_PNG
			append(&res.outgoing_pdus, encode_format_data_request(scan.png_format_id, allocator))
		} else if scan.has_dib {
			cl.has_pending_request = true
			cl.pending_request_format = CF_DIB
			cl.pending_kind = .Image_DIB
			append(&res.outgoing_pdus, encode_format_data_request(CF_DIB, allocator))
		} else if scan.has_unicode_text {
			cl.has_pending_request = true
			cl.pending_request_format = CF_UNICODETEXT
			cl.pending_kind = .Text_Unicode
			append(&res.outgoing_pdus, encode_format_data_request(CF_UNICODETEXT, allocator))
		} else if scan.has_ansi_text {
			cl.has_pending_request = true
			cl.pending_request_format = CF_TEXT
			cl.pending_kind = .Text_Ansi
			append(&res.outgoing_pdus, encode_format_data_request(CF_TEXT, allocator))
		}

	case CB_FORMAT_DATA_REQUEST:
		if !cl.enabled || len(p.payload) < 4 {
			// Fail immediately so remote paste does not hang and zero local clipboard data is ever sent.
			append(&res.outgoing_pdus, encode_format_data_response_fail(allocator))
			return res, .None
		}
		rc := wire.read_cursor_init(p.payload)
		req_fmt, _ := wire.read_u32_le(&rc)

		if req_fmt == CF_LOCAL_FGDW && cl.local_kind == .Files && len(cl.local_files) > 0 {
			fgd := encode_file_group_descriptor_w(cl.local_files[:], context.temp_allocator)
			append(&res.outgoing_pdus, encode_format_data_response_ok(fgd, allocator))
		} else if req_fmt == CF_LOCAL_PNG && cl.local_kind == .Image_PNG && len(cl.local_png) > 0 {
			append(&res.outgoing_pdus, encode_format_data_response_ok(cl.local_png, allocator))
		} else if req_fmt == CF_DIB && cl.local_kind == .Image_PNG && len(cl.local_png) > 0 {
			if dib, ok := png_to_dib(cl.local_png, context.temp_allocator); ok {
				append(&res.outgoing_pdus, encode_format_data_response_ok(dib, allocator))
			} else {
				append(&res.outgoing_pdus, encode_format_data_response_fail(allocator))
			}
		} else if req_fmt == CF_UNICODETEXT || req_fmt == CF_TEXT || req_fmt == CF_OEMTEXT {
			text_to_send := cl.local_text
			if len(text_to_send) == 0 && len(current_local_text) > 0 {
				text_to_send = current_local_text
			}
			if len(text_to_send) == 0 {
				append(&res.outgoing_pdus, encode_format_data_response_fail(allocator))
			} else if req_fmt == CF_UNICODETEXT {
				encoded := utf8_to_windows_unicode(text_to_send, context.temp_allocator)
				append(&res.outgoing_pdus, encode_format_data_response_ok(encoded, allocator))
			} else {
				encoded := utf8_to_windows_ansi(text_to_send, context.temp_allocator)
				append(&res.outgoing_pdus, encode_format_data_response_ok(encoded, allocator))
			}
		} else {
			append(&res.outgoing_pdus, encode_format_data_response_fail(allocator))
		}

	case CB_FORMAT_DATA_RESPONSE:
		req_kind := cl.pending_kind
		had_req := cl.has_pending_request
		cl.has_pending_request = false
		cl.pending_kind = .None
		if cl.enabled && had_req && (p.msg_flags & CB_RESPONSE_OK) != 0 {
			switch req_kind {
			case .Text_Unicode:
				decoded := windows_unicode_to_utf8(p.payload, allocator)
				replace_string(&cl.last_remote_text, decoded, cl.allocator)
				cl.remote_has_copy = true
				cl.remote_set_at = time.tick_now()
				res.remote_text = decoded
				res.has_remote_text = true

			case .Text_Ansi:
				decoded := windows_ansi_to_utf8(p.payload, allocator)
				replace_string(&cl.last_remote_text, decoded, cl.allocator)
				cl.remote_has_copy = true
				cl.remote_set_at = time.tick_now()
				res.remote_text = decoded
				res.has_remote_text = true

			case .Image_PNG:
				if len(p.payload) > 8 {
					cl.remote_has_copy = true
					cl.remote_set_at = time.tick_now()
					res.remote_png = slice.clone(p.payload, allocator)
					res.has_remote_png = true
				}

			case .Image_DIB:
				if png, ok := dib_to_png(p.payload, allocator); ok {
					cl.remote_has_copy = true
					cl.remote_set_at = time.tick_now()
					res.remote_png = png
					res.has_remote_png = true
				}

			case .Files_FGDW:
				client_start_remote_file_download(cl, p.payload, &res, allocator)

			case .None:
			}
		}

	case CB_FILECONTENTS_REQUEST:
		if !cl.enabled || len(p.payload) < 24 {
			if len(p.payload) >= 4 {
				fc := wire.read_cursor_init(p.payload)
				sid, _ := wire.read_u32_le(&fc)
				append(&res.outgoing_pdus, encode_filecontents_response_fail(sid, allocator))
			}
			return res, .None
		}
		fc := wire.read_cursor_init(p.payload)
		stream_id, _ := wire.read_u32_le(&fc)
		lindex, _ := wire.read_u32_le(&fc)
		dw_flags, _ := wire.read_u32_le(&fc)
		pos_lo, _ := wire.read_u32_le(&fc)
		pos_hi, _ := wire.read_u32_le(&fc)
		cb_req, _ := wire.read_u32_le(&fc)
		if cl.local_kind != .Files || int(lindex) >= len(cl.local_files) {
			append(&res.outgoing_pdus, encode_filecontents_response_fail(stream_id, allocator))
			return res, .None
		}
		ent := cl.local_files[int(lindex)]
		if (dw_flags & FILECONTENTS_SIZE) != 0 {
			append(&res.outgoing_pdus, encode_filecontents_response_size(stream_id, ent.size, allocator))
		} else if (dw_flags & FILECONTENTS_RANGE) != 0 {
			offset := (u64(pos_hi) << 32) | u64(pos_lo)
			read_len := min(int(cb_req), 256 * 1024)
			buf := make([]u8, read_len, context.temp_allocator)
			n, ok_read := clip_fs_read_file_range(ent.host_path, i64(offset), buf)
			if !ok_read {
				append(&res.outgoing_pdus, encode_filecontents_response_fail(stream_id, allocator))
				return res, .None
			}
			append(&res.outgoing_pdus, encode_filecontents_response_data(stream_id, buf[:n], allocator))
		} else {
			append(&res.outgoing_pdus, encode_filecontents_response_fail(stream_id, allocator))
		}

	case CB_FILECONTENTS_RESPONSE:
		if cl.enabled && cl.remote_dl_active && len(p.payload) >= 4 {
			client_step_remote_file_download(cl, p.msg_flags, p.payload, &res, allocator)
		}
	}

	return res, .None
}

@(private)
client_finish_remote_file_download :: proc(cl: ^Client, res: ^Process_Result, allocator: mem.Allocator) {
	clip_fs_close(&cl.remote_dl_file)
	cl.remote_dl_active = false

	// Collect top-level staged paths (entries without '\' or '/' in rel_win_path).
	top := make([dynamic]string, 0, len(cl.remote_files), allocator)
	for f in cl.remote_files {
		if len(f.host_path) == 0 {
			continue
		}
		if !strings.contains_any(f.rel_win_path, "\\/") {
			append(&top, strings.clone(f.host_path, allocator))
		}
	}
	if len(top) > 0 {
		cl.remote_has_copy = true
		cl.remote_set_at = time.tick_now()
		res.remote_files = top[:]
		res.has_remote_files = true
	} else {
		delete(top)
	}
}

@(private)
client_advance_remote_file_download :: proc(cl: ^Client, res: ^Process_Result, allocator: mem.Allocator) {
	for cl.remote_dl_idx < len(cl.remote_files) {
		f := &cl.remote_files[cl.remote_dl_idx]
		if f.is_dir {
			clip_fs_mkdir_all(f.host_path)
			cl.remote_dl_idx += 1
			continue
		}
		if cl.remote_dl_total_bytes >= CLIP_MAX_REMOTE_BYTES {
			break
		}
		// Ensure parent directory exists
		if slash := strings.last_index_byte(f.host_path, '/'); slash > 0 {
			clip_fs_mkdir_all(f.host_path[:slash])
		}
		cl.remote_dl_stream_id += 1
		cl.remote_dl_offset = 0
		cl.remote_dl_expect_size = true
		append(&res.outgoing_pdus, encode_filecontents_request(
			cl.remote_dl_stream_id, u32(cl.remote_dl_idx), FILECONTENTS_SIZE, 0, 8, allocator,
		))
		return
	}
	client_finish_remote_file_download(cl, res, allocator)
}

@(private)
client_start_remote_file_download :: proc(cl: ^Client, fgdw_raw: []u8, res: ^Process_Result, allocator: mem.Allocator) {
	client_clear_remote_dl(cl)
	entries, ok := decode_file_group_descriptor_w(fgdw_raw, cl.allocator)
	if !ok {
		delete(entries)
		return
	}
	client_remove_staging_dir(cl)
	cl.remote_staging_seq += 1
	stage_dir := fmt.aprintf("/tmp/ordp-clip-%d-%d", clip_fs_pid(), cl.remote_staging_seq, allocator = cl.allocator)
	cl.remote_staging_dir = stage_dir
	clip_fs_mkdir_all(stage_dir)

	for &e in entries {
		e.host_path = clip_join_staged_path(stage_dir, e.rel_win_path, cl.allocator)
		append(&cl.remote_files, e)
	}
	delete(entries)

	cl.remote_dl_active = true
	cl.remote_dl_idx = 0
	cl.remote_dl_offset = 0
	cl.remote_dl_total_bytes = 0
	client_advance_remote_file_download(cl, res, allocator)
}

@(private)
client_step_remote_file_download :: proc(
	cl: ^Client,
	msg_flags: u16,
	payload: []u8,
	res: ^Process_Result,
	allocator: mem.Allocator,
) {
	if (msg_flags & CB_RESPONSE_OK) == 0 || cl.remote_dl_idx >= len(cl.remote_files) {
		client_finish_remote_file_download(cl, res, allocator)
		return
	}
	fc := wire.read_cursor_init(payload)
	_, _ = wire.read_u32_le(&fc) // streamId
	body := wire.remaining_slice(&fc)
	f := &cl.remote_files[cl.remote_dl_idx]

	if cl.remote_dl_expect_size {
		cl.remote_dl_expect_size = false
		if len(body) >= 8 {
			sc := wire.read_cursor_init(body)
			sz, _ := wire.read_u64_le(&sc)
			f.size = sz
		}
		if f.size == 0 || cl.remote_dl_total_bytes + f.size > CLIP_MAX_REMOTE_BYTES {
			// Create empty file if size == 0, or skip if over safety cap.
			if f.size == 0 {
				if ef, ok_cr := clip_fs_create(f.host_path); ok_cr {
					ef_tmp := ef
					clip_fs_close(&ef_tmp)
				}
			}
			cl.remote_dl_idx += 1
			client_advance_remote_file_download(cl, res, allocator)
			return
		}
		of, ok_cr := clip_fs_create(f.host_path)
		if !ok_cr {
			cl.remote_dl_idx += 1
			client_advance_remote_file_download(cl, res, allocator)
			return
		}
		cl.remote_dl_file = of
		cl.remote_dl_offset = 0
		req_sz := u32(min(u64(CLIP_FILE_CHUNK_SIZE), f.size))
		cl.remote_dl_stream_id += 1
		append(&res.outgoing_pdus, encode_filecontents_request(
			cl.remote_dl_stream_id, u32(cl.remote_dl_idx), FILECONTENTS_RANGE, 0, req_sz, allocator,
		))
		return
	}

	// Range chunk arrived
	if cl.remote_dl_file != nil && len(body) > 0 {
		clip_fs_write_at(cl.remote_dl_file, body, i64(cl.remote_dl_offset))
		cl.remote_dl_offset += u64(len(body))
		cl.remote_dl_total_bytes += u64(len(body))
	}
	if len(body) == 0 || cl.remote_dl_offset >= f.size {
		clip_fs_close(&cl.remote_dl_file)
		cl.remote_dl_idx += 1
		client_advance_remote_file_download(cl, res, allocator)
		return
	}
	rem := f.size - cl.remote_dl_offset
	req_sz := u32(min(u64(CLIP_FILE_CHUNK_SIZE), rem))
	cl.remote_dl_stream_id += 1
	append(&res.outgoing_pdus, encode_filecontents_request(
		cl.remote_dl_stream_id, u32(cl.remote_dl_idx), FILECONTENTS_RANGE, cl.remote_dl_offset, req_sz, allocator,
	))
}

// Call when the local OS clipboard updates with text.
client_notify_local_text :: proc(
	cl: ^Client,
	text: string,
	allocator := context.temp_allocator,
) -> (pdu_bytes: []u8, should_send: bool) {
	if !cl.enabled || !cl.ready || len(text) == 0 {
		return nil, false
	}
	if text == cl.last_remote_text || text == cl.last_announced_text {
		return nil, false
	}
	replace_string(&cl.last_remote_text, "", cl.allocator)
	client_wipe_local(cl)
	cl.local_kind = .Text
	cl.local_set_at = time.tick_now()
	replace_string(&cl.local_text, text, cl.allocator)
	replace_string(&cl.last_announced_text, text, cl.allocator)
	fmts := [2]u32{CF_UNICODETEXT, CF_TEXT}
	return encode_format_list(fmts[:], cl.use_long_names, allocator), true
}

// Call when the local OS clipboard updates with a PNG image.
client_notify_local_png :: proc(
	cl: ^Client,
	png_bytes: []u8,
	allocator := context.temp_allocator,
) -> (pdu_bytes: []u8, should_send: bool) {
	if !cl.enabled || !cl.ready || len(png_bytes) == 0 {
		return nil, false
	}
	replace_string(&cl.last_remote_text, "", cl.allocator)
	client_wipe_local(cl)
	cl.local_png = slice.clone(png_bytes, cl.allocator)
	cl.local_kind = .Image_PNG
	cl.local_set_at = time.tick_now()
	entries := [2]Format_Entry{
		{id = CF_LOCAL_PNG, name = "PNG"},
		{id = CF_DIB, name = ""},
	}
	return encode_format_list_named(entries[:], cl.use_long_names, allocator), true
}

// Call when the local OS clipboard updates with Finder/file-manager file paths.
client_notify_local_files :: proc(
	cl: ^Client,
	paths: []string,
	allocator := context.temp_allocator,
) -> (pdu_bytes: []u8, should_send: bool) {
	if !cl.enabled || !cl.ready || !cl.server_supports_files || len(paths) == 0 {
		return nil, false
	}
	replace_string(&cl.last_remote_text, "", cl.allocator)
	expanded := clip_expand_local_paths(paths, cl.allocator)
	if len(expanded) == 0 {
		delete(expanded)
		return nil, false
	}
	client_wipe_local(cl)
	for e in expanded {
		append(&cl.local_files, e)
	}
	delete(expanded)
	cl.local_kind = .Files
	cl.local_set_at = time.tick_now()
	entries := [1]Format_Entry{
		{id = CF_LOCAL_FGDW, name = "FileGroupDescriptorW"},
	}
	return encode_format_list_named(entries[:], cl.use_long_names, allocator), true
}
