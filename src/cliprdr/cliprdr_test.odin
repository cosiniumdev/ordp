#+build !js
package cliprdr

import "core:strings"
import "core:testing"
import "../dvc"
import "../wire"

@(test)
test_text_conversion_roundtrip :: proc(t: ^testing.T) {
	src := "Hello\nWorld\r\nCafé 🚀"
	win_u16 := utf8_to_windows_unicode(src, context.temp_allocator)
	// Must end with UTF-16LE NUL terminator (0x00, 0x00).
	testing.expect(t, len(win_u16) >= 2)
	testing.expect_value(t, win_u16[len(win_u16) - 2], u8(0))
	testing.expect_value(t, win_u16[len(win_u16) - 1], u8(0))

	back := windows_unicode_to_utf8(win_u16, context.temp_allocator)
	testing.expect_value(t, back, "Hello\nWorld\nCafé 🚀")

	ansi := utf8_to_windows_ansi("line1\nline2", context.temp_allocator)
	testing.expect_value(t, string(ansi[:len(ansi) - 1]), "line1\r\nline2")
	ansi_back := windows_ansi_to_utf8(ansi, context.temp_allocator)
	testing.expect_value(t, ansi_back, "line1\nline2")
}

@(test)
test_handshake_and_bidirectional_copy :: proc(t: ^testing.T) {
	cl := client_init()
	defer client_destroy(&cl)

	// 1. Server sends CB_CLIP_CAPS with CB_USE_LONG_FORMAT_NAMES
	srv_caps := encode_capabilities(true, context.temp_allocator)
	srv_caps_svc := dvc.encode_svc_single_chunk(srv_caps, context.temp_allocator)
	r0, e0 := client_process_svc(&cl, srv_caps_svc, "", context.temp_allocator)
	testing.expect_value(t, e0, Error.None)
	testing.expect(t, cl.use_long_names)
	testing.expect_value(t, len(r0.outgoing_pdus), 0)

	// 2. Server sends CB_MONITOR_READY
	mon_pdu := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u16_le(&mon_pdu, CB_MONITOR_READY)
	wire.write_u16_le(&mon_pdu, 0)
	wire.write_u32_le(&mon_pdu, 0)
	mon_svc := dvc.encode_svc_single_chunk(wire.write_buf_bytes(&mon_pdu), context.temp_allocator)
	r1, e1 := client_process_svc(&cl, mon_svc, "initial", context.temp_allocator)
	testing.expect_value(t, e1, Error.None)
	testing.expect_value(t, len(r1.outgoing_pdus), 2)

	p_caps, _ := decode_pdu(r1.outgoing_pdus[0])
	testing.expect_value(t, p_caps.msg_type, CB_CLIP_CAPS)
	p_fl, _ := decode_pdu(r1.outgoing_pdus[1])
	testing.expect_value(t, p_fl.msg_type, CB_FORMAT_LIST)

	// 3. Server sends CB_FORMAT_LIST_RESPONSE (OK) -> ready
	flr := encode_format_list_response(true, context.temp_allocator)
	r2, e2 := client_process_svc(&cl, dvc.encode_svc_single_chunk(flr, context.temp_allocator), "", context.temp_allocator)
	testing.expect_value(t, e2, Error.None)
	testing.expect(t, r2.became_ready)
	testing.expect(t, cl.ready)

	// 4. Remote -> Local copy: Server sends CB_FORMAT_LIST with custom format + CF_UNICODETEXT
	srv_fl_body := wire.write_buf_init(64, context.temp_allocator)
	wire.write_u32_le(&srv_fl_body, 0xC001)
	wire.write_utf16_le(&srv_fl_body, "HTML Format", true)
	wire.write_u32_le(&srv_fl_body, CF_UNICODETEXT)
	wire.write_u16_le(&srv_fl_body, 0)
	srv_fl := wire.write_buf_init(8 + len(srv_fl_body.data), context.temp_allocator)
	wire.write_u16_le(&srv_fl, CB_FORMAT_LIST)
	wire.write_u16_le(&srv_fl, 0)
	wire.write_u32_le(&srv_fl, u32(len(srv_fl_body.data)))
	wire.write_bytes(&srv_fl, wire.write_buf_bytes(&srv_fl_body))

	r3, e3 := client_process_svc(&cl, dvc.encode_svc_single_chunk(wire.write_buf_bytes(&srv_fl), context.temp_allocator), "", context.temp_allocator)
	testing.expect_value(t, e3, Error.None)
	testing.expect_value(t, len(r3.outgoing_pdus), 2)
	p_ack, _ := decode_pdu(r3.outgoing_pdus[0])
	testing.expect_value(t, p_ack.msg_type, CB_FORMAT_LIST_RESPONSE)
	p_req, _ := decode_pdu(r3.outgoing_pdus[1])
	testing.expect_value(t, p_req.msg_type, CB_FORMAT_DATA_REQUEST)

	// Server replies with CB_FORMAT_DATA_RESPONSE (multi-chunked > 1600 bytes to test SVC reassembly!)
	big_text := strings.repeat("WindowsClipboardLine\r\n", 100, context.temp_allocator)
	big_u16 := utf8_to_windows_unicode(big_text, context.temp_allocator)
	fdr := encode_format_data_response_ok(big_u16, context.temp_allocator)
	chunks := dvc.encode_svc_chunks(fdr, dvc.CHANNEL_FLAG_SHOW_PROTOCOL, context.temp_allocator)
	testing.expect(t, len(chunks) > 1)

	got_remote := false
	remote_str := ""
	for ch in chunks {
		rc, ec := client_process_svc(&cl, ch, "", context.temp_allocator)
		testing.expect_value(t, ec, Error.None)
		if rc.has_remote_text {
			got_remote = true
			remote_str = rc.remote_text
		}
	}
	testing.expect(t, got_remote)
	expected_lf := strings.repeat("WindowsClipboardLine\n", 100, context.temp_allocator)
	testing.expect_value(t, remote_str, expected_lf)

	// 5. Echo suppression: SDL firing CLIPBOARDUPDATE with the exact remote text must NOT emit FormatList
	_, should_echo := client_notify_local_text(&cl, expected_lf, context.temp_allocator)
	testing.expect(t, !should_echo)

	// 6. Local -> Remote copy: user copies new text on Linux -> emits FormatList -> serves FormatDataRequest
	fl_out, should_send := client_notify_local_text(&cl, "from linux\nline2", context.temp_allocator)
	testing.expect(t, should_send)
	p_local_fl, _ := decode_pdu(fl_out)
	testing.expect_value(t, p_local_fl.msg_type, CB_FORMAT_LIST)

	// Server requests CF_UNICODETEXT
	srv_req := encode_format_data_request(CF_UNICODETEXT, context.temp_allocator)
	r4, e4 := client_process_svc(&cl, dvc.encode_svc_single_chunk(srv_req, context.temp_allocator), "", context.temp_allocator)
	testing.expect_value(t, e4, Error.None)
	testing.expect_value(t, len(r4.outgoing_pdus), 1)
	p_resp, _ := decode_pdu(r4.outgoing_pdus[0])
	testing.expect_value(t, p_resp.msg_type, CB_FORMAT_DATA_RESPONSE)
	testing.expect_value(t, p_resp.msg_flags, CB_RESPONSE_OK)
	testing.expect_value(t, windows_unicode_to_utf8(p_resp.payload, context.temp_allocator), "from linux\nline2")
}

@(test)
test_live_toggle_blocks_both_directions :: proc(t: ^testing.T) {
	cl := client_init()
	defer client_destroy(&cl)

	// Start with clipboard blocked before handshake: MonitorReady must complete handshake with empty FormatList.
	client_set_enabled(&cl, false)

	mon_pdu := wire.write_buf_init(8, context.temp_allocator)
	wire.write_u16_le(&mon_pdu, CB_MONITOR_READY)
	wire.write_u16_le(&mon_pdu, 0)
	wire.write_u32_le(&mon_pdu, 0)
	r0, e0 := client_process_svc(&cl, dvc.encode_svc_single_chunk(wire.write_buf_bytes(&mon_pdu), context.temp_allocator), "secret_local", context.temp_allocator)
	testing.expect_value(t, e0, Error.None)
	testing.expect_value(t, len(r0.outgoing_pdus), 2)
	p_fl, _ := decode_pdu(r0.outgoing_pdus[1])
	testing.expect_value(t, p_fl.msg_type, CB_FORMAT_LIST)
	testing.expect_value(t, len(p_fl.payload), 0)

	// Server confirms format list -> channel ready (even though client-side gate is blocked).
	flr := encode_format_list_response(true, context.temp_allocator)
	_, e1 := client_process_svc(&cl, dvc.encode_svc_single_chunk(flr, context.temp_allocator), "", context.temp_allocator)
	testing.expect_value(t, e1, Error.None)
	testing.expect(t, cl.ready)

	// Local -> Remote must be blocked while disabled.
	_, should_send := client_notify_local_text(&cl, "local secret", context.temp_allocator)
	testing.expect(t, !should_send)

	// Remote -> Local FormatList while disabled: ack FormatListResponse(OK) only, do NOT send FormatDataRequest.
	fmts := [1]u32{CF_UNICODETEXT}
	srv_fl := encode_format_list(fmts[:], false, context.temp_allocator)
	r2, e2 := client_process_svc(&cl, dvc.encode_svc_single_chunk(srv_fl, context.temp_allocator), "", context.temp_allocator)
	testing.expect_value(t, e2, Error.None)
	testing.expect_value(t, len(r2.outgoing_pdus), 1)
	p_ack, _ := decode_pdu(r2.outgoing_pdus[0])
	testing.expect_value(t, p_ack.msg_type, CB_FORMAT_LIST_RESPONSE)
	testing.expect(t, !r2.has_remote_text)

	// Remote FormatDataRequest while disabled: must reply FAIL with empty payload (never leak local text).
	srv_req := encode_format_data_request(CF_UNICODETEXT, context.temp_allocator)
	r3, e3 := client_process_svc(&cl, dvc.encode_svc_single_chunk(srv_req, context.temp_allocator), "local secret", context.temp_allocator)
	testing.expect_value(t, e3, Error.None)
	testing.expect_value(t, len(r3.outgoing_pdus), 1)
	p_fail, _ := decode_pdu(r3.outgoing_pdus[0])
	testing.expect_value(t, p_fail.msg_type, CB_FORMAT_DATA_RESPONSE)
	testing.expect_value(t, p_fail.msg_flags, CB_RESPONSE_FAIL)
	testing.expect_value(t, len(p_fail.payload), 0)

	// Re-enable live -> both directions immediately work without reconnecting.
	client_set_enabled(&cl, true)
	_, ok_after_enable := client_notify_local_text(&cl, "now allowed", context.temp_allocator)
	testing.expect(t, ok_after_enable)

	// Start a remote request, then disable mid-flight -> late FormatDataResponse must NOT apply to local clipboard.
	r4, e4 := client_process_svc(&cl, dvc.encode_svc_single_chunk(srv_fl, context.temp_allocator), "", context.temp_allocator)
	testing.expect_value(t, e4, Error.None)
	testing.expect_value(t, len(r4.outgoing_pdus), 2) // ack + FormatDataRequest
	client_set_enabled(&cl, false)

	late_u16 := utf8_to_windows_unicode("from remote", context.temp_allocator)
	late_fdr := encode_format_data_response_ok(late_u16, context.temp_allocator)
	r5, e5 := client_process_svc(&cl, dvc.encode_svc_single_chunk(late_fdr, context.temp_allocator), "", context.temp_allocator)
	testing.expect_value(t, e5, Error.None)
	testing.expect(t, !r5.has_remote_text)
}

@(test)
test_dib_png_roundtrip_and_fgdw :: proc(t: ^testing.T) {
	// 1. Build a 2x2 32-bit bottom-up CF_DIB (all alpha=0 like GDI XRGB) -> PNG -> CF_DIB roundtrip
	dib := wire.write_buf_init(40 + 16, context.temp_allocator)
	wire.write_u32_le(&dib, 40) // biSize
	wire.write_u32_le(&dib, 2)  // biWidth
	wire.write_u32_le(&dib, 2)  // biHeight (bottom-up)
	wire.write_u16_le(&dib, 1)  // biPlanes
	wire.write_u16_le(&dib, 32) // biBitCount
	wire.write_u32_le(&dib, 0)  // BI_RGB
	wire.write_u32_le(&dib, 16) // biSizeImage
	wire.write_zeros(&dib, 16)  // pels + clr
	// Bottom row (y=1): Blue, Green; Top row (y=0): Red, White (BGRA with A=0)
	pix := [16]u8{
		255, 0, 0, 0,   0, 255, 0, 0,
		0, 0, 255, 0,   255, 255, 255, 0,
	}
	wire.write_bytes(&dib, pix[:])

	png, png_ok := dib_to_png(wire.write_buf_bytes(&dib), context.temp_allocator)
	testing.expect(t, png_ok)
	testing.expect(t, len(png) > 20)
	testing.expect_value(t, png[0], u8(0x89))
	testing.expect_value(t, png[1], u8('P'))

	dib2, dib2_ok := png_to_dib(png, context.temp_allocator)
	testing.expect(t, dib2_ok)
	testing.expect_value(t, len(dib2), 40 + 16)

	// 2. FileGroupDescriptorW encode/decode roundtrip + path traversal rejection
	files := [2]Clip_File_Entry{
		{rel_win_path = "report.pdf", is_dir = false, size = 12345},
		{rel_win_path = "..\\evil.exe", is_dir = false, size = 99},
	}
	fgd := encode_file_group_descriptor_w(files[:], context.temp_allocator)
	testing.expect_value(t, len(fgd), 4 + 2 * FILEDESCRIPTORW_SIZE)

	dec, dec_ok := decode_file_group_descriptor_w(fgd, context.temp_allocator)
	testing.expect(t, dec_ok)
	testing.expect_value(t, len(dec), 1)
	testing.expect_value(t, dec[0].rel_win_path, "report.pdf")
	testing.expect_value(t, dec[0].size, u64(12345))
}

@(test)
test_cliprdr_server_client_roundtrip :: proc(t: ^testing.T) {
	srv := server_init()
	defer server_destroy(&srv)
	cl := client_init()
	defer client_destroy(&cl)

	// 1. Server sends ServerCaps + MonitorReady -> client sends ClientCaps + FormatList
	init_pdus := server_start_pdus(&srv, context.temp_allocator)
	testing.expect_value(t, len(init_pdus), 2)
	for p in init_pdus {
		r, err := client_process_svc(&cl, dvc.encode_svc_single_chunk(p, context.temp_allocator), "hello from client", context.temp_allocator)
		testing.expect_value(t, err, Error.None)
		for cp in r.outgoing_pdus {
			sr, serr := server_process_pdu(&srv, cp, context.temp_allocator)
			testing.expect_value(t, serr, Error.None)
			for sp in sr.outgoing_pdus {
				cr2, cerr2 := client_process_svc(&cl, dvc.encode_svc_single_chunk(sp, context.temp_allocator), "hello from client", context.temp_allocator)
				testing.expect_value(t, cerr2, Error.None)
				for cp2 in cr2.outgoing_pdus {
					sr2, serr2 := server_process_pdu(&srv, cp2, context.temp_allocator)
					testing.expect_value(t, serr2, Error.None)
					if sr2.has_remote_text {
						testing.expect_value(t, sr2.remote_text, "hello from client")
					}
				}
			}
		}
	}
	testing.expect(t, cl.ready)

	// 2. Server announces X11 text -> client fetches and decodes it
	fl := server_announce_local_text(&srv, "from x11\nline2", context.temp_allocator)
	cr3, cerr3 := client_process_svc(&cl, dvc.encode_svc_single_chunk(fl, context.temp_allocator), "", context.temp_allocator)
	testing.expect_value(t, cerr3, Error.None)
	got_text := false
	for cp in cr3.outgoing_pdus {
		sr, serr := server_process_pdu(&srv, cp, context.temp_allocator)
		testing.expect_value(t, serr, Error.None)
		for sp in sr.outgoing_pdus {
			cr4, cerr4 := client_process_svc(&cl, dvc.encode_svc_single_chunk(sp, context.temp_allocator), "", context.temp_allocator)
			testing.expect_value(t, cerr4, Error.None)
			if cr4.has_remote_text {
				got_text = true
				testing.expect_value(t, cr4.remote_text, "from x11\nline2")
			}
		}
	}
	testing.expect(t, got_text)
}
