package cliprdr

import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:time"
import "../wire"

// MS-RDPECLIP Server-Side PDU Encoders & State Machine.
// Supports bidirectional UTF-8 text, PNG/CF_DIB images, and streamed file transfers
// (FileGroupDescriptorW + CB_FILECONTENTS_REQUEST / CB_FILECONTENTS_RESPONSE).

@(private)
g_server_staging_seq: u32

encode_monitor_ready :: proc(allocator := context.allocator) -> []u8 {
	b := wire.write_buf_init(8, allocator)
	write_header(&b, CB_MONITOR_READY, 0, 0)
	return b.data[:]
}

encode_server_capabilities :: proc(use_long_names := true, allocator := context.allocator) -> []u8 {
	flags: u32 = CB_STREAM_FILECLIP_ENABLED | CB_FILECLIP_NO_FILE_PATHS | CB_HUGE_FILE_SUPPORT_ENABLED
	if use_long_names {
		flags |= CB_USE_LONG_FORMAT_NAMES
	}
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
	outgoing_pdus:    [dynamic][]u8,
	has_remote_text:  bool,
	remote_text:      string,   // UTF-8 (LF) text received from RDP client (owned by allocator)
	has_remote_png:   bool,
	remote_png:       []u8,     // PNG bytes received from RDP client (owned by allocator)
	has_remote_files: bool,
	remote_files:     []string, // Top-level staged local POSIX paths received from client (owned by allocator)
}

Server :: struct {
	use_long_names:        bool,
	client_supports_files: bool,
	ready:                 bool,
	pending_req:           u32,
	pending_kind:          Pending_Request_Kind,
	// Cached copy of server-local desktop clipboard (served on CB_FORMAT_DATA_REQUEST / CB_FILECONTENTS_REQUEST).
	local_kind:            Local_Clip_Kind,
	local_text:            string,
	local_png:             []u8,
	local_files:           [dynamic]Clip_File_Entry,
	local_set_at:          time.Tick,
	// Incoming client -> server file transfer staging state.
	remote_staging_dir:    string,
	remote_files:          [dynamic]Clip_File_Entry,
	remote_dl_active:      bool,
	remote_dl_idx:         int,
	remote_dl_offset:      u64,
	remote_dl_file:        Clip_FS_File,
	remote_dl_expect_size: bool,
	remote_dl_stream_id:   u32,
	remote_dl_total_bytes: u64,
	remote_has_copy:       bool,
	remote_set_at:         time.Tick,
	allocator:             mem.Allocator,
}

server_init :: proc(allocator := context.allocator) -> Server {
	return Server {
		use_long_names = true,
		local_files    = make([dynamic]Clip_File_Entry, 0, 0, allocator),
		remote_files   = make([dynamic]Clip_File_Entry, 0, 0, allocator),
		allocator      = allocator,
	}
}

@(private)
server_clear_local_files :: proc(s: ^Server) {
	for f in s.local_files {
		delete(f.rel_win_path, s.allocator)
		delete(f.host_path, s.allocator)
	}
	clear(&s.local_files)
}

@(private)
server_clear_remote_dl :: proc(s: ^Server) {
	clip_fs_close(&s.remote_dl_file)
	for f in s.remote_files {
		delete(f.rel_win_path, s.allocator)
		delete(f.host_path, s.allocator)
	}
	clear(&s.remote_files)
	s.remote_dl_active = false
	s.remote_dl_idx = 0
	s.remote_dl_offset = 0
	s.remote_dl_expect_size = false
	s.remote_dl_total_bytes = 0
}

@(private)
server_remove_staging_dir :: proc(s: ^Server) {
	if len(s.remote_staging_dir) > 0 {
		clip_fs_remove_all(s.remote_staging_dir)
		delete(s.remote_staging_dir, s.allocator)
		s.remote_staging_dir = ""
	}
}

@(private)
server_wipe_local :: proc(s: ^Server) {
	s.local_kind = .None
	s.local_set_at = {}
	wipe_and_delete_string(&s.local_text, s.allocator)
	wipe_and_delete_bytes(&s.local_png, s.allocator)
	server_clear_local_files(s)
}

// Expire transferred clipboard memory & staged files after `ttl`.
// Returns (cleared_local, cleared_remote); callers should clear the OS pasteboard ONLY
// when `cleared_remote` is true AND the OS pasteboard still holds the copy we injected.
server_expire_if_needed :: proc(s: ^Server, ttl: time.Duration, now := time.Tick{}) -> (cleared_local, cleared_remote: bool) {
	if s == nil || ttl <= 0 {
		return false, false
	}
	cur := now if now._nsec != 0 else time.tick_now()
	if s.local_kind != .None && s.local_set_at._nsec != 0 && time.tick_diff(s.local_set_at, cur) >= ttl {
		server_wipe_local(s)
		cleared_local = true
	}
	if s.remote_has_copy && !s.remote_dl_active && s.remote_set_at._nsec != 0 && time.tick_diff(s.remote_set_at, cur) >= ttl {
		server_clear_remote_dl(s)
		server_remove_staging_dir(s)
		s.remote_has_copy = false
		s.remote_set_at = {}
		cleared_remote = true
	}
	return cleared_local, cleared_remote
}

server_destroy :: proc(s: ^Server) {
	if s == nil {
		return
	}
	server_wipe_local(s)
	server_clear_remote_dl(s)
	server_remove_staging_dir(s)
	delete(s.local_files)
	delete(s.remote_files)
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

// Update local clipboard text and return CB_FORMAT_LIST PDU to announce to the RDP client.
server_announce_local_text :: proc(s: ^Server, text: string, allocator := context.temp_allocator) -> []u8 {
	server_wipe_local(s)
	s.local_text = strings.clone(text, s.allocator)
	s.local_kind = .Text
	s.local_set_at = time.tick_now()
	fmts := [2]u32{CF_UNICODETEXT, CF_TEXT}
	return encode_format_list(fmts[:], s.use_long_names, allocator)
}

// Update local clipboard PNG image and return CB_FORMAT_LIST PDU to announce to the RDP client.
server_announce_local_png :: proc(
	s: ^Server,
	png_bytes: []u8,
	allocator := context.temp_allocator,
) -> (pdu_bytes: []u8, ok: bool) {
	if len(png_bytes) == 0 {
		return nil, false
	}
	server_wipe_local(s)
	s.local_png = slice.clone(png_bytes, s.allocator)
	s.local_kind = .Image_PNG
	s.local_set_at = time.tick_now()
	entries := [2]Format_Entry{
		{id = CF_LOCAL_PNG, name = "PNG"},
		{id = CF_DIB, name = ""},
	}
	return encode_format_list_named(entries[:], s.use_long_names, allocator), true
}

// Update local clipboard file/folder paths and return CB_FORMAT_LIST PDU to announce to the RDP client.
server_announce_local_files :: proc(
	s: ^Server,
	paths: []string,
	allocator := context.temp_allocator,
) -> (pdu_bytes: []u8, ok: bool) {
	if !s.client_supports_files || len(paths) == 0 {
		return nil, false
	}
	expanded := clip_expand_local_paths(paths, s.allocator)
	if len(expanded) == 0 {
		delete(expanded)
		return nil, false
	}
	server_wipe_local(s)
	for e in expanded {
		append(&s.local_files, e)
	}
	delete(expanded)
	s.local_kind = .Files
	s.local_set_at = time.tick_now()
	entries := [1]Format_Entry{
		{id = CF_LOCAL_FGDW, name = "FileGroupDescriptorW"},
	}
	return encode_format_list_named(entries[:], s.use_long_names, allocator), true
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
			s.client_supports_files = (flags & CB_STREAM_FILECLIP_ENABLED) != 0
		}

	case CB_FORMAT_LIST:
		// Client took clipboard ownership; drop any stale server-local cached copy.
		server_wipe_local(s)
		server_clear_remote_dl(s)
		ascii := (p.msg_flags & CB_ASCII_NAMES) != 0
		scan := scan_format_list(p.payload, s.use_long_names, ascii)
		append(&res.outgoing_pdus, encode_format_list_response(true, allocator))
		if scan.has_files {
			s.pending_req = scan.files_format_id
			s.pending_kind = .Files_FGDW
			append(&res.outgoing_pdus, encode_format_data_request(scan.files_format_id, allocator))
		} else if scan.has_png {
			s.pending_req = scan.png_format_id
			s.pending_kind = .Image_PNG
			append(&res.outgoing_pdus, encode_format_data_request(scan.png_format_id, allocator))
		} else if scan.has_dib {
			s.pending_req = CF_DIB
			s.pending_kind = .Image_DIB
			append(&res.outgoing_pdus, encode_format_data_request(CF_DIB, allocator))
		} else if scan.has_unicode_text {
			s.pending_req = CF_UNICODETEXT
			s.pending_kind = .Text_Unicode
			append(&res.outgoing_pdus, encode_format_data_request(CF_UNICODETEXT, allocator))
		} else if scan.has_ansi_text {
			s.pending_req = CF_TEXT
			s.pending_kind = .Text_Ansi
			append(&res.outgoing_pdus, encode_format_data_request(CF_TEXT, allocator))
		} else {
			s.pending_req = 0
			s.pending_kind = .None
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
		if req_fmt == CF_LOCAL_FGDW && s.local_kind == .Files && len(s.local_files) > 0 {
			fgd := encode_file_group_descriptor_w(s.local_files[:], context.temp_allocator)
			append(&res.outgoing_pdus, encode_format_data_response_ok(fgd, allocator))
		} else if req_fmt == CF_LOCAL_PNG && s.local_kind == .Image_PNG && len(s.local_png) > 0 {
			append(&res.outgoing_pdus, encode_format_data_response_ok(s.local_png, allocator))
		} else if req_fmt == CF_DIB && s.local_kind == .Image_PNG && len(s.local_png) > 0 {
			if dib, ok := png_to_dib(s.local_png, context.temp_allocator); ok {
				append(&res.outgoing_pdus, encode_format_data_response_ok(dib, allocator))
			} else {
				append(&res.outgoing_pdus, encode_format_data_response_fail(allocator))
			}
		} else if req_fmt == CF_UNICODETEXT && s.local_kind == .Text {
			data := utf8_to_windows_unicode(s.local_text, context.temp_allocator)
			append(&res.outgoing_pdus, encode_format_data_response_ok(data, allocator))
		} else if (req_fmt == CF_TEXT || req_fmt == CF_OEMTEXT) && s.local_kind == .Text {
			data := utf8_to_windows_ansi(s.local_text, context.temp_allocator)
			append(&res.outgoing_pdus, encode_format_data_response_ok(data, allocator))
		} else {
			append(&res.outgoing_pdus, encode_format_data_response_fail(allocator))
		}

	case CB_FORMAT_DATA_RESPONSE:
		req_kind := s.pending_kind
		s.pending_req = 0
		s.pending_kind = .None
		if (p.msg_flags & CB_RESPONSE_OK) != 0 && len(p.payload) > 0 {
			switch req_kind {
			case .Text_Unicode:
				if len(p.payload) <= 4 * 1024 * 1024 {
					s.remote_has_copy = true
					s.remote_set_at = time.tick_now()
					res.remote_text = windows_unicode_to_utf8(p.payload, allocator)
					res.has_remote_text = true
				}
			case .Text_Ansi:
				if len(p.payload) <= 4 * 1024 * 1024 {
					s.remote_has_copy = true
					s.remote_set_at = time.tick_now()
					res.remote_text = windows_ansi_to_utf8(p.payload, allocator)
					res.has_remote_text = true
				}
			case .Image_PNG:
				if len(p.payload) > 8 && len(p.payload) <= 16 * 1024 * 1024 {
					s.remote_has_copy = true
					s.remote_set_at = time.tick_now()
					res.remote_png = slice.clone(p.payload, allocator)
					res.has_remote_png = true
				}
			case .Image_DIB:
				if len(p.payload) <= 16 * 1024 * 1024 {
					if png, ok := dib_to_png(p.payload, allocator); ok {
						s.remote_has_copy = true
						s.remote_set_at = time.tick_now()
						res.remote_png = png
						res.has_remote_png = true
					}
				}
			case .Files_FGDW:
				server_start_remote_file_download(s, p.payload, &res, allocator)
			case .None:
			}
		}

	case CB_FILECONTENTS_REQUEST:
		if len(p.payload) < 24 {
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
		if s.local_kind != .Files || int(lindex) >= len(s.local_files) {
			append(&res.outgoing_pdus, encode_filecontents_response_fail(stream_id, allocator))
			return res, .None
		}
		ent := s.local_files[int(lindex)]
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
		if s.remote_dl_active && len(p.payload) >= 4 {
			server_step_remote_file_download(s, p.msg_flags, p.payload, &res, allocator)
		}

	case CB_TEMP_DIRECTORY, CB_LOCK_CLIPDATA, CB_UNLOCK_CLIPDATA:
		// Informational / optional; ignore safely.
	}

	return res, .None
}

@(private)
server_finish_remote_file_download :: proc(s: ^Server, res: ^Server_Result, allocator: mem.Allocator) {
	clip_fs_close(&s.remote_dl_file)
	s.remote_dl_active = false

	top := make([dynamic]string, 0, len(s.remote_files), allocator)
	for f in s.remote_files {
		if len(f.host_path) == 0 {
			continue
		}
		if !strings.contains_any(f.rel_win_path, "\\/") {
			append(&top, strings.clone(f.host_path, allocator))
		}
	}
	if len(top) > 0 {
		s.remote_has_copy = true
		s.remote_set_at = time.tick_now()
		res.remote_files = top[:]
		res.has_remote_files = true
	} else {
		delete(top)
	}
}

@(private)
server_advance_remote_file_download :: proc(s: ^Server, res: ^Server_Result, allocator: mem.Allocator) {
	for s.remote_dl_idx < len(s.remote_files) {
		f := &s.remote_files[s.remote_dl_idx]
		if f.is_dir {
			clip_fs_mkdir_all(f.host_path)
			s.remote_dl_idx += 1
			continue
		}
		if s.remote_dl_total_bytes >= CLIP_MAX_REMOTE_BYTES {
			break
		}
		if slash := strings.last_index_byte(f.host_path, '/'); slash > 0 {
			clip_fs_mkdir_all(f.host_path[:slash])
		}
		s.remote_dl_stream_id += 1
		s.remote_dl_offset = 0
		s.remote_dl_expect_size = true
		append(&res.outgoing_pdus, encode_filecontents_request(
			s.remote_dl_stream_id, u32(s.remote_dl_idx), FILECONTENTS_SIZE, 0, 8, allocator,
		))
		return
	}
	server_finish_remote_file_download(s, res, allocator)
}

@(private)
server_start_remote_file_download :: proc(s: ^Server, fgdw_raw: []u8, res: ^Server_Result, allocator: mem.Allocator) {
	server_clear_remote_dl(s)
	entries, ok := decode_file_group_descriptor_w(fgdw_raw, s.allocator)
	if !ok {
		delete(entries)
		return
	}
	// Clean up previous staging dir before starting a new transfer so /tmp stays bounded.
	server_remove_staging_dir(s)
	seq := sync.atomic_add(&g_server_staging_seq, 1) + 1
	stage_dir := fmt.aprintf("/tmp/ordpd-clip-%d-%d", clip_fs_pid(), seq, allocator = s.allocator)
	s.remote_staging_dir = stage_dir
	clip_fs_mkdir_all(stage_dir)

	for &e in entries {
		e.host_path = clip_join_staged_path(stage_dir, e.rel_win_path, s.allocator)
		append(&s.remote_files, e)
	}
	delete(entries)

	s.remote_dl_active = true
	s.remote_dl_idx = 0
	s.remote_dl_offset = 0
	s.remote_dl_total_bytes = 0
	server_advance_remote_file_download(s, res, allocator)
}

@(private)
server_step_remote_file_download :: proc(
	s: ^Server,
	msg_flags: u16,
	payload: []u8,
	res: ^Server_Result,
	allocator: mem.Allocator,
) {
	if (msg_flags & CB_RESPONSE_OK) == 0 || s.remote_dl_idx >= len(s.remote_files) {
		server_finish_remote_file_download(s, res, allocator)
		return
	}
	fc := wire.read_cursor_init(payload)
	_, _ = wire.read_u32_le(&fc) // streamId
	body := wire.remaining_slice(&fc)
	f := &s.remote_files[s.remote_dl_idx]

	if s.remote_dl_expect_size {
		s.remote_dl_expect_size = false
		if len(body) >= 8 {
			sc := wire.read_cursor_init(body)
			sz, _ := wire.read_u64_le(&sc)
			f.size = sz
		}
		if f.size == 0 || s.remote_dl_total_bytes + f.size > CLIP_MAX_REMOTE_BYTES {
			if f.size == 0 {
				if ef, ok_cr := clip_fs_create(f.host_path); ok_cr {
					ef_tmp := ef
					clip_fs_close(&ef_tmp)
				}
			}
			s.remote_dl_idx += 1
			server_advance_remote_file_download(s, res, allocator)
			return
		}
		of, ok_cr := clip_fs_create(f.host_path)
		if !ok_cr {
			s.remote_dl_idx += 1
			server_advance_remote_file_download(s, res, allocator)
			return
		}
		s.remote_dl_file = of
		s.remote_dl_offset = 0
		req_sz := u32(min(u64(CLIP_FILE_CHUNK_SIZE), f.size))
		s.remote_dl_stream_id += 1
		append(&res.outgoing_pdus, encode_filecontents_request(
			s.remote_dl_stream_id, u32(s.remote_dl_idx), FILECONTENTS_RANGE, 0, req_sz, allocator,
		))
		return
	}

	if s.remote_dl_file != nil && len(body) > 0 {
		clip_fs_write_at(s.remote_dl_file, body, i64(s.remote_dl_offset))
		s.remote_dl_offset += u64(len(body))
		s.remote_dl_total_bytes += u64(len(body))
	}
	if len(body) == 0 || s.remote_dl_offset >= f.size {
		clip_fs_close(&s.remote_dl_file)
		s.remote_dl_idx += 1
		server_advance_remote_file_download(s, res, allocator)
		return
	}
	rem := f.size - s.remote_dl_offset
	req_sz := u32(min(u64(CLIP_FILE_CHUNK_SIZE), rem))
	s.remote_dl_stream_id += 1
	append(&res.outgoing_pdus, encode_filecontents_request(
		s.remote_dl_stream_id, u32(s.remote_dl_idx), FILECONTENTS_RANGE, s.remote_dl_offset, req_sz, allocator,
	))
}
