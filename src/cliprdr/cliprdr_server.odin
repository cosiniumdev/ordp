package cliprdr

import "core:mem"
import "core:slice"
import "core:strings"
import "../wire"

// MS-RDPECLIP Server-Side PDU Encoders & State Machine.

encode_monitor_ready :: proc(allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, allocator)
	write_header(&b, CB_MONITOR_READY, 0, 0)
	return b.data[:]
}

encode_server_capabilities :: proc(use_long_names := true, allocator := context.allocator) -> []u8 {
	flags: u32 = CB_USE_LONG_FORMAT_NAMES if use_long_names else 0
	b := wire.write_buf_init(24, allocator)
	write_header(&b, CB_CLIP_CAPS, 0, 16)
	wire.write_u16_le(&b, 1) // cCapabilitiesSets
	wire.write_u16_le(&b, 0) // pad1
	wire.write_u16_le(&b, CB_CAPSTYPE_GENERAL)
	wire.write_u16_le(&b, 12)
	wire.write_u32_le(&b, CB_CAPS_VERSION_2)
	wire.write_u32_le(&b, flags)
	return b.data[:]
}

Server_Result :: struct {
	outgoing_pdus:   [dynamic][]u8,
	has_remote_text: bool,
	remote_text:     string, // UTF-8 (LF) text received from RDP client (owned by allocator)
}

Server :: struct {
	use_long_names: bool,
	ready:          bool,
	pending_req:    u32, // CF_UNICODETEXT or CF_TEXT when awaiting CB_FORMAT_DATA_RESPONSE from client
	local_text:     string, // Latest UTF-8 text copied inside the remote X11 session
	allocator:      mem.Allocator,
}

server_init :: proc(allocator := context.allocator) -> Server {
	return Server {
		use_long_names = true,
		allocator      = allocator,
	}
}

server_destroy :: proc(s: ^Server) {
	if s == nil {
		return
	}
	delete(s.local_text, s.allocator)
	s.local_text = ""
}

// Initial handshake PDUs sent by server once the `cliprdr` static channel is active:
// Server Clipboard Capabilities + Monitor Ready.
server_start_pdus :: proc(s: ^Server, allocator := context.temp_allocator) -> [dynamic][]u8 {
	out := make([dynamic][]u8, 0, 2, allocator)
	append(&out, encode_server_capabilities(true, allocator))
	append(&out, encode_monitor_ready(allocator))
	s.ready = true
	return out
}

// Update local X11 clipboard text and return CB_FORMAT_LIST PDU to announce to the RDP client.
server_announce_local_text :: proc(s: ^Server, text: string, allocator := context.temp_allocator) -> []u8 {
	delete(s.local_text, s.allocator)
	s.local_text = strings.clone(text, s.allocator)
	fmts := [2]u32{CF_UNICODETEXT, CF_TEXT}
	return encode_format_list(fmts[:], s.use_long_names, allocator)
}

// Process one complete reassembled CLIPRDR PDU received from the RDP client.
server_process_pdu :: proc(
	s: ^Server,
	raw_pdu: []u8,
	allocator := context.temp_allocator,
) -> (res: Server_Result, err: Error) {
	res.outgoing_pdus = make([dynamic][]u8, 0, 2, allocator)
	p, dec_err := decode_pdu(raw_pdu)
	if dec_err != .None {
		return res, dec_err
	}

	switch p.msg_type {
	case CB_CLIP_CAPS:
		if flags, ok := decode_capabilities_flags(p.payload); ok {
			s.use_long_names = (flags & CB_USE_LONG_FORMAT_NAMES) != 0
		}

	case CB_FORMAT_LIST:
		ascii := (p.msg_flags & CB_ASCII_NAMES) != 0
		scan := scan_format_list(p.payload, s.use_long_names, ascii)
		append(&res.outgoing_pdus, encode_format_list_response(true, allocator))
		if scan.has_unicode_text {
			s.pending_req = CF_UNICODETEXT
			append(&res.outgoing_pdus, encode_format_data_request(CF_UNICODETEXT, allocator))
		} else if scan.has_ansi_text {
			s.pending_req = CF_TEXT
			append(&res.outgoing_pdus, encode_format_data_request(CF_TEXT, allocator))
		}

	case CB_FORMAT_LIST_RESPONSE:
		// Client acknowledged our FormatList; nothing to reply.

	case CB_FORMAT_DATA_REQUEST:
		if len(p.payload) < 4 {
			append(&res.outgoing_pdus, encode_format_data_response_fail(allocator))
			return res, .None
		}
		c := wire.read_cursor_init(p.payload)
		req_fmt, _ := wire.read_u32_le(&c)
		if req_fmt == CF_UNICODETEXT {
			data := utf8_to_windows_unicode(s.local_text, context.temp_allocator)
			append(&res.outgoing_pdus, encode_format_data_response_ok(data, allocator))
		} else if req_fmt == CF_TEXT || req_fmt == CF_OEMTEXT {
			data := utf8_to_windows_ansi(s.local_text, context.temp_allocator)
			append(&res.outgoing_pdus, encode_format_data_response_ok(data, allocator))
		} else {
			append(&res.outgoing_pdus, encode_format_data_response_fail(allocator))
		}

	case CB_FORMAT_DATA_RESPONSE:
		req_fmt := s.pending_req
		s.pending_req = 0
		if (p.msg_flags & CB_RESPONSE_OK) != 0 && len(p.payload) > 0 && len(p.payload) <= 4 * 1024 * 1024 {
			if req_fmt == CF_UNICODETEXT {
				res.remote_text = windows_unicode_to_utf8(p.payload, allocator)
				res.has_remote_text = true
			} else if req_fmt == CF_TEXT || req_fmt == CF_OEMTEXT {
				res.remote_text = windows_ansi_to_utf8(p.payload, allocator)
				res.has_remote_text = true
			}
		}

	case CB_TEMP_DIRECTORY, CB_LOCK_CLIPDATA, CB_UNLOCK_CLIPDATA:
		// Informational / optional; ignore safely.
	}

	return res, .None
}
