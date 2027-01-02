#+build linux, freebsd
package server

import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "../auth"
import "../dvc"
import "../egfx"
import "../pdu"
import "../tls"
import "../wire"

@(private)
Loopback_Server_Args :: struct {
	ln:         ^tls.Listener,
	cfg:        ^Server_Config,
	srv_tls:    ^tls.Server_TLS,
	ntlm_store: ^auth.NTLM_User_Store,
}

@(private)
loopback_server_proc :: proc(th: ^thread.Thread) {
	a := cast(^Loopback_Server_Args)th.data
	tr, peer_ip, err := tls.listener_accept(a.ln, false)
	if err != .None {
		return
	}
	handle_client_connection(tr, peer_ip, a.cfg, a.srv_tls, a.ntlm_store)
}

@(test)
test_ordpd_full_loopback_handshake_and_egfx_frame :: proc(t: ^testing.T) {
	// 1. Start ephemeral in-memory server TLS + NTLM store + loopback listener
	srv_tls, tls_err := tls.server_tls_init("", "", "ordpd-test", false)
	testing.expect_value(t, tls_err, tls.Error.None)
	defer tls.server_tls_destroy(&srv_tls)

	store := auth.ntlm_store_init()
	defer auth.ntlm_store_destroy(&store)
	auth.ntlm_store_set_password(&store, "alice", "TESTDOM", "p@ssw0rd!")

	ln, bind_err := tls.listener_bind("127.0.0.1", 0)
	testing.expect_value(t, bind_err, tls.Error.None)
	defer tls.listener_close(&ln)

	cfg := Server_Config {
		listen_addr = "127.0.0.1",
		listen_port = ln.port,
		use_pam     = false,
		auth_mode   = .CredSSP,
		backend     = .Test,
		once        = true,
		verbose     = false,
	}

	sargs := Loopback_Server_Args {
		ln         = &ln,
		cfg        = &cfg,
		srv_tls    = &srv_tls,
		ntlm_store = &store,
	}
	sth := thread.create(loopback_server_proc)
	testing.expect(t, sth != nil)
	sth.data = &sargs
	sth.init_context = context
	thread.start(sth)
	defer {
		thread.join(sth)
		thread.destroy(sth)
	}

	// 2. Connect as a real RDP client
	tr, conn_err := tls.transport_connect("127.0.0.1", ln.port, false)
	testing.expect_value(t, conn_err, tls.Error.None)
	defer tls.transport_close(&tr)

	pkt := make([dynamic]u8, 0, 4096)
	defer delete(pkt)

	// X.224 Connection Request / Confirm
	xreq := pdu.encode_x224_connection_request(pdu.SEC_PROTOCOL_HYBRID | pdu.SEC_PROTOCOL_SSL, "alice", context.temp_allocator)
	testing.expect_value(t, tls.transport_write_all(&tr, xreq), tls.Error.None)
	testing.expect_value(t, read_tpkt_blocking(&tr, &pkt), tls.Error.None)
	cc, cc_err := pdu.decode_x224_connection_confirm(pkt[:])
	testing.expect_value(t, cc_err, pdu.Error.None)
	testing.expect_value(t, cc.selected_protocol, pdu.SEC_PROTOCOL_HYBRID)

	// TLS upgrade
	testing.expect_value(t, tls.transport_upgrade_tls(&tr), tls.Error.None)
	testing.expect(t, len(tr.peer_pubkey) > 0)
	testing.expect(t, slice.equal(tr.peer_pubkey, srv_tls.pubkey))

	// CredSSP v6 + NTLMv2 + Channel Bindings
	creds := auth.Credentials{username = "alice", domain = "TESTDOM", password = "p@ssw0rd!"}
	prov := auth.ntlm_provider_create(creds, tr.peer_cert_sha256, has_channel_bind = true)
	defer auth.provider_destroy(&prov)
	cs := auth.credssp_init(prov, creds, tr.peer_pubkey)

	in_der: []u8 = nil
	for {
		out_der, done, cerr := auth.credssp_step(&cs, in_der, context.temp_allocator)
		testing.expect_value(t, cerr, auth.Error.None)
		if len(out_der) > 0 {
			testing.expect_value(t, tls.transport_write_all(&tr, out_der), tls.Error.None)
		}
		if done {
			break
		}
		testing.expect_value(t, read_der_pdu_blocking(&tr, &pkt), tls.Error.None)
		in_der = pkt[:]
	}

	// MCS Connect-Initial / Connect-Response
	ci := pdu.encode_mcs_connect_initial(
		pdu.Client_GCC_Config{
			desktop_width     = 320,
			desktop_height    = 240,
			client_name       = "ordp-test",
			selected_protocol = pdu.SEC_PROTOCOL_HYBRID,
			channels          = {"drdynvc"},
		},
		context.temp_allocator,
	)
	testing.expect_value(t, tls.transport_write_all(&tr, ci), tls.Error.None)
	testing.expect_value(t, read_tpkt_blocking(&tr, &pkt), tls.Error.None)
	cr_x224, _ := pdu.x224_unwrap_data(pkt[:])
	srv_gcc, gerr := pdu.decode_mcs_connect_response(cr_x224)
	defer pdu.server_gcc_info_destroy(&srv_gcc)
	testing.expect_value(t, gerr, pdu.Error.None)
	testing.expect_value(t, len(srv_gcc.channel_ids), 1)
	io_cid := srv_gcc.io_channel_id
	dvc_cid := srv_gcc.channel_ids[0]

	// ErectDomain + AttachUser
	testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_mcs_erect_domain(context.temp_allocator)), tls.Error.None)
	testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_mcs_attach_user_request(context.temp_allocator)), tls.Error.None)
	testing.expect_value(t, read_tpkt_blocking(&tr, &pkt), tls.Error.None)
	auc_x224, _ := pdu.x224_unwrap_data(pkt[:])
	user_id, aerr := pdu.decode_mcs_attach_user_confirm(auc_x224)
	testing.expect_value(t, aerr, pdu.Error.None)

	// ChannelJoin (user_id, io_cid, dvc_cid)
	join_cids := [3]u16{user_id, io_cid, dvc_cid}
	for cid in join_cids {
		testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_mcs_channel_join_request(user_id, cid, context.temp_allocator)), tls.Error.None)
		testing.expect_value(t, read_tpkt_blocking(&tr, &pkt), tls.Error.None)
	}

	// Client Info PDU
	info_pkt := pdu.encode_client_info_pdu(user_id, io_cid, "TESTDOM", "alice", "p@ssw0rd!", true, true, false, nil, context.temp_allocator)
	testing.expect_value(t, tls.transport_write_all(&tr, info_pkt), tls.Error.None)

	// Read License Valid Client + Demand Active
	share_id: u32 = 0
	for share_id == 0 {
		testing.expect_value(t, read_tpkt_blocking(&tr, &pkt), tls.Error.None)
		xdata, _ := pdu.x224_unwrap_data(pkt[:])
		ind, ierr := pdu.decode_mcs_send_data_indication(xdata)
		testing.expect_value(t, ierr, pdu.Error.None)
		if pdu.is_license_pdu(ind.user_data) {
			continue
		}
		sc, scerr := pdu.decode_share_control(ind.user_data)
		testing.expect_value(t, scerr, pdu.Error.None)
		if sc.pdu_type == pdu.PDUTYPE_DEMANDACTIVEPDU {
			da, daerr := pdu.decode_demand_active(sc.payload)
			testing.expect_value(t, daerr, pdu.Error.None)
			share_id = da.share_id
		}
	}
	testing.expect(t, share_id != 0)

	// Client Finalization: ConfirmActive + Synchronize + Control + FontList
	testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_confirm_active_pdu(user_id, io_cid, share_id, 320, 240, context.temp_allocator)), tls.Error.None)
	testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_synchronize_pdu(user_id, io_cid, share_id, context.temp_allocator)), tls.Error.None)
	testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_control_pdu(user_id, io_cid, share_id, pdu.CTRLACTION_COOPERATE, context.temp_allocator)), tls.Error.None)
	testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_control_pdu(user_id, io_cid, share_id, pdu.CTRLACTION_REQUEST_CONTROL, context.temp_allocator)), tls.Error.None)
	testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_font_list_pdu(user_id, io_cid, share_id, context.temp_allocator)), tls.Error.None)

	// Run DRDYNVC + EGFX until we decode a complete EGFX frame (ResetGraphics + CreateSurface + WireToSurface1 + EndFrame)
	cli_dvc := dvc.manager_init()
	defer dvc.manager_destroy(&cli_dvc)
	z := egfx.zgfx_init()
	defer egfx.zgfx_destroy(&z)
	decomp := make([dynamic]u8)
	defer delete(decomp)

	egfx_cid: u32 = 0
	got_reset := false
	got_surface := false
	got_w2s := false
	got_end_frame := false

	for !got_end_frame {
		testing.expect_value(t, read_tpkt_blocking(&tr, &pkt), tls.Error.None)
		xdata, xerr := pdu.x224_unwrap_data(pkt[:])
		if xerr != .None {
			continue
		}
		ind, ierr := pdu.decode_mcs_send_data_indication(xdata)
		if ierr != .None || ind.channel_id != dvc_cid {
			continue
		}
		ev, derr := dvc.manager_process_svc(&cli_dvc, ind.user_data)
		testing.expect_value(t, derr, dvc.Error.None)

		switch ev.kind {
		case .None, .Channel_Closed:
		case .Caps_Request:
			resp := dvc.encode_caps_response(ev.version, context.temp_allocator)
			testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_mcs_send_data_request(user_id, dvc_cid, resp, context.temp_allocator)), tls.Error.None)
		case .Channel_Created:
			resp := dvc.encode_create_response(ev.channel_id, 0, context.temp_allocator)
			testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_mcs_send_data_request(user_id, dvc_cid, resp, context.temp_allocator)), tls.Error.None)
			if ev.channel_name == dvc.EGFX_CHANNEL_NAME {
				egfx_cid = ev.channel_id
				adv := egfx.encode_caps_advertise(true, context.temp_allocator)
				chunks := dvc.encode_data_messages(egfx_cid, adv, context.temp_allocator)
				for ch in chunks {
					testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_mcs_send_data_request(user_id, dvc_cid, ch, context.temp_allocator)), tls.Error.None)
				}
			}
		case .Channel_Data:
			if ev.channel_id == egfx_cid {
				clear(&decomp)
				zerr := egfx.zgfx_decompress(&z, ev.data, &decomp)
				testing.expect_value(t, zerr, egfx.ZGFX_Error.None)
				ec := wire.read_cursor_init(decomp[:])
				for wire.remaining(&ec) >= 8 {
					hdr, herr := egfx.read_next_pdu(&ec)
					testing.expect_value(t, herr, egfx.Error.None)
					switch hdr.cmd_id {
					case egfx.CMD_RESETGRAPHICS:
						rg, _ := egfx.decode_reset_graphics(hdr.payload)
						testing.expect_value(t, rg.width, u32(320))
						testing.expect_value(t, rg.height, u32(240))
						got_reset = true
					case egfx.CMD_CREATESURFACE:
						cs_pdu, _ := egfx.decode_create_surface(hdr.payload)
						testing.expect_value(t, cs_pdu.width, u16(320))
						testing.expect_value(t, cs_pdu.height, u16(240))
						got_surface = true
					case egfx.CMD_WIRETOSURFACE_1:
						w2s, werr := egfx.decode_wire_to_surface_1(hdr.payload)
						testing.expect_value(t, werr, egfx.Error.None)
						testing.expect(t, len(w2s.bitmap_data) > 0)
						if h264_encoder_available(.Auto) {
							testing.expect_value(t, w2s.codec_id, egfx.CODEC_AVC420)
							avc, aerr := egfx.decode_avc420_stream(w2s.bitmap_data, context.temp_allocator)
							testing.expect_value(t, aerr, egfx.Error.None)
							testing.expect(t, len(avc.h264_annexb) >= 8)
							testing.expect(t, avc.h264_annexb[0] == 0 && avc.h264_annexb[1] == 0 && avc.h264_annexb[2] == 0 && avc.h264_annexb[3] == 1)
						} else {
							testing.expect_value(t, w2s.codec_id, egfx.CODEC_UNCOMPRESSED)
						}
						got_w2s = true
					case egfx.CMD_ENDFRAME:
						fid, _ := egfx.decode_end_frame(hdr.payload)
						ack := egfx.encode_frame_acknowledge(0, fid, 1, context.temp_allocator)
						achunks := dvc.encode_data_messages(egfx_cid, ack, context.temp_allocator)
						for ch in achunks {
							testing.expect_value(t, tls.transport_write_all(&tr, pdu.encode_mcs_send_data_request(user_id, dvc_cid, ch, context.temp_allocator)), tls.Error.None)
						}
						got_end_frame = true
					}
				}
			}
		}
	}

	testing.expect(t, got_reset)
	testing.expect(t, got_surface)
	testing.expect(t, got_w2s)
	testing.expect(t, got_end_frame)

	// Send Fast-Path mouse move + clean DisconnectProvider
	mp := pdu.encode_fast_path_mouse_event(pdu.PTRFLAGS_MOVE, 160, 120, context.temp_allocator)
	testing.expect_value(t, tls.transport_write_all(&tr, mp), tls.Error.None)
	disc := pdu.encode_mcs_disconnect_provider(context.temp_allocator)
	testing.expect_value(t, tls.transport_write_all(&tr, disc), tls.Error.None)
}

@(test)
test_x11_keymap_and_xauthority_encoding :: proc(t: ^testing.T) {
	testing.expect_value(t, rdp_scancode_to_x11_keycode(0x01, false), u32(9))   // Escape
	testing.expect_value(t, rdp_scancode_to_x11_keycode(0x1E, false), u32(38))  // A
	testing.expect_value(t, rdp_scancode_to_x11_keycode(0x58, false), u32(96))  // F12
	testing.expect_value(t, rdp_scancode_to_x11_keycode(0x48, true), u32(111))  // Up
	testing.expect_value(t, rdp_scancode_to_x11_keycode(0x1D, true), u32(105))  // Control_R
	testing.expect_value(t, rdp_scancode_to_x11_keycode(0x5B, true), u32(133))  // Super_L

	cookie := [16]u8{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	raw := encode_xauthority_bytes(cookie, "testbox", 42)
	defer delete(raw)
	// Must contain 3 records: FamilyWild(""), FamilyWild("42"), FamilyLocal("testbox", "42")
	testing.expect(t, len(raw) > 100)
	testing.expect_value(t, raw[0], u8(0xFF))
	testing.expect_value(t, raw[1], u8(0xFF))
}

@(test)
test_headless_xvfb_session_capture_and_control :: proc(t: ^testing.T) {
	if _, has_xvfb := find_executable("Xvfb"); !has_xvfb {
		return
	}

	rt_dir := fmt.aprintf("/tmp/ordpd-test-%d", int(posix.getpid()))
	defer {
		_ = os.remove_all(rt_dir)
		delete(rt_dir)
	}

	mgr := session_mgr_init(rt_dir, .Xvfb, "none", false)
	defer session_mgr_destroy(&mgr)

	ctrl: Control_Server
	ctrl.fd = -1
	testing.expect(t, control_server_start(&ctrl, &mgr))
	defer control_server_stop(&ctrl)

	// Acquire headless Xvfb session
	ms, gen1, ok := session_mgr_acquire(&mgr, "alice", 640, 480)
	testing.expect(t, ok)
	testing.expect(t, ms != nil)
	if !ok || ms == nil {
		return
	}
	testing.expect_value(t, gen1, u64(1))
	testing.expect_value(t, ms.backend_name, "xvfb")
	orig_disp := ms.display_num

	// Control socket LIST must show the active session
	list1, lok1 := control_send_command(rt_dir, "LIST")
	defer delete(list1)
	testing.expect(t, lok1)
	testing.expect(t, strings.contains(list1, "alice"))
	testing.expect(t, strings.contains(list1, "xvfb"))
	testing.expect(t, strings.contains(list1, "640x480"))

	// Open X11 backend, verify MIT-SHM capture & XTest input
	xb, xok := x11_backend_open(ms.display_str, ms.xauth_path, false)
	testing.expect(t, xok)
	testing.expect_value(t, xb.width, 640)
	testing.expect_value(t, xb.height, 480)
	testing.expect(t, xb.use_xtest)

	fb := make([]u8, 640 * 480 * 4)
	defer delete(fb)
	testing.expect(t, x11_capture_bgrx(&xb, fb, 640, 480))
	x11_inject_mouse(&xb, pdu.PTRFLAGS_MOVE, 100, 120, false)
	x11_inject_key(&xb, 0x1E, false, false)
	x11_inject_key(&xb, 0x1E, false, true)

	// Verify X11 clipboard bridge initializes, claims ownership, and polls cleanly
	xclip: X11_Clipboard
	testing.expect(t, x11_clipboard_init(&xclip, &xb, false))
	x11_clipboard_set_text(&xclip, "hello from ordpd")
	_, _, _ = x11_poll_events(&xb, &xclip, context.temp_allocator)
	x11_clipboard_destroy(&xclip)

	x11_backend_close(&xb)

	// Detach -> session stays alive, reattach reuses exact same display
	session_mgr_detach(&mgr, ms, gen1)
	ms2, gen2, ok2 := session_mgr_acquire(&mgr, "alice", 640, 480)
	testing.expect(t, ok2)
	testing.expect(t, ms2 == ms)
	testing.expect_value(t, ms2.display_num, orig_disp)
	testing.expect_value(t, gen2, u64(2))
	session_mgr_detach(&mgr, ms2, gen2)

	// Destroy via control socket -> session torn down cleanly
	drep, dok := control_send_command(rt_dir, "DESTROY alice")
	defer delete(drep)
	testing.expect(t, dok)
	testing.expect(t, strings.contains(drep, "Destroyed 1 session"))

	list2, lok2 := control_send_command(rt_dir, "LIST")
	defer delete(list2)
	testing.expect(t, lok2)
	testing.expect(t, strings.contains(list2, "No active sessions"))
}

@(test)
test_h264_encoder_dirty_tiles :: proc(t: ^testing.T) {
	if !h264_encoder_available(.Auto) {
		return
	}
	enc: H264_Encoder
	ok := h264_encoder_init(&enc, 320, 240, .Auto, 24, true)
	testing.expect(t, ok)
	if !ok {
		return
	}
	defer h264_encoder_destroy(&enc)
	if os.exists("/dev/dri/renderD128") {
		testing.expect_value(t, enc.backend_name, "h264_vaapi")
	}

	fb := make([]u8, 320 * 240 * 4)
	defer delete(fb)
	for y in 0 ..< 240 {
		for x in 0 ..< 320 {
			off := (y * 320 + x) * 4
			fb[off + 0] = u8((x * 255) / 320)
			fb[off + 1] = u8((y * 255) / 240)
			fb[off + 2] = 64
			fb[off + 3] = 0xFF
		}
	}

	out := make([dynamic]u8)
	defer delete(out)

	// Frame 1: full screen IDR keyframe
	r_full := [1]egfx.Rect16{{0, 0, 320, 240}}
	testing.expect(t, h264_encoder_encode_dirty(&enc, fb, 320, 240, r_full[:], &out))
	idr_len := len(out)
	testing.expect(t, idr_len >= 32)
	testing.expect(t, out[0] == 0 && out[1] == 0 && out[2] == 0 && out[3] == 1)

	// Frame 2: small 64x64 dirty tile update -> tiny P-frame
	for y in 64 ..< 128 {
		for x in 64 ..< 128 {
			off := (y * 320 + x) * 4
			fb[off + 0] = 200
			fb[off + 1] = 80
			fb[off + 2] = 40
		}
	}
	r_tile := [1]egfx.Rect16{{64, 64, 128, 128}}
	testing.expect(t, h264_encoder_encode_dirty(&enc, fb, 320, 240, r_tile[:], &out))
	testing.expect(t, len(out) >= 8)
	testing.expect(t, out[0] == 0 && out[1] == 0 && out[2] == 0 && out[3] == 1)
}

@(test)
test_audio_fail_soft_and_silence :: proc(t: ^testing.T) {
	// Silence detection
	quiet := [16]u8{0, 0, 1, 0, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	loud  := [16]u8{0, 0, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	testing.expect(t, pcm16_is_silent(quiet[:]))
	testing.expect(t, !pcm16_is_silent(loud[:]))

	// Fail-soft probe/start with an invalid device must return false cleanly without hanging or leaking
	ac := Audio_Capture{fd = -1}
	defer audio_capture_stop(&ac)
	started := audio_capture_start(&ac, 48000, 2, "nonexistent_ordpd_sink_99999.monitor", false)
	testing.expect(t, !started)
	testing.expect(t, !ac.active)
}

@(test)
test_simd_bgrx_to_nv12_and_yuv420p_bitexact :: proc(t: ^testing.T) {
	// Non-multiple-of-8 width (134) exercises both the 8-wide SIMD fast path and the 2-wide scalar tail.
	W :: 134
	H :: 66
	bgrx := make([]u8, W * H * 4)
	defer delete(bgrx)

	// Fill with diverse RGB values including extremes (0, 255) and pseudo-random patterns
	st: u32 = 0xCAFEBABE
	for i in 0 ..< W * H {
		if i < 64 {
			bgrx[i * 4 + 0] = 255 if (i & 1) != 0 else 0
			bgrx[i * 4 + 1] = 255 if (i & 2) != 0 else 0
			bgrx[i * 4 + 2] = 255 if (i & 4) != 0 else 0
			bgrx[i * 4 + 3] = 0xFF
		} else {
			st = st * 1664525 + 1013904223
			bgrx[i * 4 + 0] = u8(st >> 24)
			bgrx[i * 4 + 1] = u8(st >> 16)
			bgrx[i * 4 + 2] = u8(st >> 8)
			bgrx[i * 4 + 3] = 0xFF
		}
	}

	// Reference scalar BT.601 outputs
	ref_y := make([]u8, W * H)
	defer delete(ref_y)
	ref_u := make([]u8, (W / 2) * (H / 2))
	defer delete(ref_u)
	ref_v := make([]u8, (W / 2) * (H / 2))
	defer delete(ref_v)
	ref_uv := make([]u8, W * (H / 2))
	defer delete(ref_uv)

	for y := 0; y < H; y += 2 {
		for x := 0; x < W; x += 2 {
			p00 := (y * W + x) * 4
			p01 := (y * W + x + 1) * 4
			p10 := ((y + 1) * W + x) * 4
			p11 := ((y + 1) * W + x + 1) * 4
			b00, g00, r00 := i32(bgrx[p00]), i32(bgrx[p00 + 1]), i32(bgrx[p00 + 2])
			b01, g01, r01 := i32(bgrx[p01]), i32(bgrx[p01 + 1]), i32(bgrx[p01 + 2])
			b10, g10, r10 := i32(bgrx[p10]), i32(bgrx[p10 + 1]), i32(bgrx[p10 + 2])
			b11, g11, r11 := i32(bgrx[p11]), i32(bgrx[p11 + 1]), i32(bgrx[p11 + 2])

			ref_y[y * W + x]         = u8(((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16)
			ref_y[y * W + x + 1]     = u8(((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16)
			ref_y[(y + 1) * W + x]   = u8(((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16)
			ref_y[(y + 1) * W + x + 1] = u8(((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16)

			ra := (r00 + r01 + r10 + r11 + 2) >> 2
			ga := (g00 + g01 + g10 + g11 + 2) >> 2
			ba := (b00 + b01 + b10 + b11 + 2) >> 2
			u_val := u8(((-38 * ra - 74 * ga + 112 * ba + 128) >> 8) + 128)
			v_val := u8(((112 * ra - 94 * ga - 18 * ba + 128) >> 8) + 128)
			ref_u[(y / 2) * (W / 2) + (x / 2)] = u_val
			ref_v[(y / 2) * (W / 2) + (x / 2)] = v_val
			ref_uv[(y / 2) * W + x]     = u_val
			ref_uv[(y / 2) * W + x + 1] = v_val
		}
	}

	// 1. Verify SIMD NV12
	nv_y := make([]u8, W * H)
	defer delete(nv_y)
	nv_uv := make([]u8, W * (H / 2))
	defer delete(nv_uv)
	fr_nv := AVFrame{}
	fr_nv.data[0] = raw_data(nv_y)
	fr_nv.data[1] = raw_data(nv_uv)
	fr_nv.linesize[0] = W
	fr_nv.linesize[1] = W
	bgrx_rect_to_nv12(bgrx, W, H, &fr_nv, W, H, egfx.Rect16{0, 0, W, H})
	testing.expect(t, slice.equal(nv_y, ref_y))
	testing.expect(t, slice.equal(nv_uv, ref_uv))

	// 2. Verify SIMD YUV420P
	p_y := make([]u8, W * H)
	defer delete(p_y)
	p_u := make([]u8, (W / 2) * (H / 2))
	defer delete(p_u)
	p_v := make([]u8, (W / 2) * (H / 2))
	defer delete(p_v)
	fr_p := AVFrame{}
	fr_p.data[0] = raw_data(p_y)
	fr_p.data[1] = raw_data(p_u)
	fr_p.data[2] = raw_data(p_v)
	fr_p.linesize[0] = W
	fr_p.linesize[1] = W / 2
	fr_p.linesize[2] = W / 2
	bgrx_rect_to_yuv420p(bgrx, W, H, &fr_p, W, H, egfx.Rect16{0, 0, W, H})
	testing.expect(t, slice.equal(p_y, ref_y))
	testing.expect(t, slice.equal(p_u, ref_u))
	testing.expect(t, slice.equal(p_v, ref_v))

	// 3. Verify SIMD tile_changed
	prev := slice.clone(bgrx)
	defer delete(prev)
	testing.expect(t, !tile_changed(bgrx, prev, W, 0, 0, 64, 64))
	testing.expect(t, !tile_changed(bgrx, prev, W, 128, 0, 6, 64))
	bgrx[(17 * W + 35) * 4 + 2] ~= 0x01
	testing.expect(t, tile_changed(bgrx, prev, W, 0, 0, 64, 64))
	bgrx[(17 * W + 35) * 4 + 2] ~= 0x01
	bgrx[(5 * W + 133) * 4 + 1] ~= 0x01
	testing.expect(t, tile_changed(bgrx, prev, W, 128, 0, 6, 64))
}

@(test)
test_multiuser_identity_peercred_and_uid_isolation :: proc(t: ^testing.T) {
	// 1. Current user + getpwnam lookup
	cur := current_user_identity("fallback")
	defer user_identity_destroy(&cur)
	testing.expect_value(t, cur.uid, posix.getuid())
	testing.expect(t, len(cur.username) > 0)
	testing.expect(t, len(cur.home) > 0)

	looked, ok_l := lookup_user_identity(cur.username)
	defer user_identity_destroy(&looked)
	testing.expect(t, ok_l)
	testing.expect_value(t, looked.uid, cur.uid)
	testing.expect_value(t, looked.gid, cur.gid)

	// 2. Kernel peer UID via AF_UNIX socketpair (Linux SO_PEERCRED / FreeBSD getpeereid)
	sv: [2]posix.FD
	testing.expect_value(t, posix.socketpair(.UNIX, .STREAM, .IP, &sv), posix.result.OK)
	defer {
		posix.close(sv[0])
		posix.close(sv[1])
	}
	puid, pok := get_unix_peer_uid(sv[0])
	testing.expect(t, pok)
	testing.expect_value(t, puid, posix.getuid())

	// 3. Control-socket UID isolation: alice (2001) cannot view or destroy bob (2002); root (0) can manage all.
	rt_dir := fmt.aprintf("/tmp/ordpd-uid-test-%d", int(posix.getpid()))
	defer {
		_ = os.remove_all(rt_dir)
		delete(rt_dir)
	}
	mgr := session_mgr_init(rt_dir, .Test, "none", false)
	defer session_mgr_destroy(&mgr)

	spawn_dummy_proc :: proc() -> posix.pid_t {
		p := posix.fork()
		if p == 0 {
			_ = posix.setsid()
			argv := [3]cstring{"sleep", "30", nil}
			_ = posix.execvp(argv[0], raw_data(argv[:]))
			posix._exit(127)
		}
		return p
	}

	// Insert two synthetic sessions owned by different UIDs backed by live dummy processes
	ms_a := new(Managed_Session)
	ms_a.id = 1
	ms_a.username = strings.clone("alice")
	ms_a.owner_uid = posix.uid_t(2001)
	ms_a.owner_gid = posix.gid_t(2001)
	ms_a.display_str = strings.clone(":10")
	ms_a.backend_name = strings.clone("xvfb")
	ms_a.x_pid = spawn_dummy_proc()
	ms_a.width = 1280
	ms_a.height = 720

	ms_b := new(Managed_Session)
	ms_b.id = 2
	ms_b.username = strings.clone("bob")
	ms_b.owner_uid = posix.uid_t(2002)
	ms_b.owner_gid = posix.gid_t(2002)
	ms_b.display_str = strings.clone(":11")
	ms_b.backend_name = strings.clone("xvfb")
	ms_b.x_pid = spawn_dummy_proc()
	ms_b.width = 1920
	ms_b.height = 1080

	append(&mgr.sessions, ms_a, ms_b)

	// Alice (2001) sees only alice, not bob
	list_a := session_mgr_format_list_for_uid(&mgr, posix.uid_t(2001))
	defer delete(list_a)
	testing.expect(t, strings.contains(list_a, "alice"))
	testing.expect(t, !strings.contains(list_a, "bob"))

	// Root (0) sees both alice and bob
	list_root := session_mgr_format_list_for_uid(&mgr, posix.uid_t(0))
	defer delete(list_root)
	testing.expect(t, strings.contains(list_root, "alice"))
	testing.expect(t, strings.contains(list_root, "bob"))

	// Alice (2001) trying to destroy bob (by name or ID 2) must destroy 0 sessions
	testing.expect_value(t, session_mgr_destroy_target_for_uid(&mgr, "bob", posix.uid_t(2001)), 0)
	testing.expect_value(t, session_mgr_destroy_target_for_uid(&mgr, "2", posix.uid_t(2001)), 0)
	testing.expect_value(t, len(mgr.sessions), 2)

	// Alice can destroy her own session; bob's remains untouched
	testing.expect_value(t, session_mgr_destroy_target_for_uid(&mgr, "all", posix.uid_t(2001)), 1)
	testing.expect_value(t, len(mgr.sessions), 1)
	if len(mgr.sessions) == 1 {
		testing.expect_value(t, mgr.sessions[0].username, "bob")
	}

	// Root can destroy bob's remaining session
	testing.expect_value(t, session_mgr_destroy_target_for_uid(&mgr, "bob", posix.uid_t(0)), 1)
	testing.expect_value(t, len(mgr.sessions), 0)
}

@(test)
test_tls13_pq_mldsa65_and_group_visibility :: proc(t: ^testing.T) {
	// Generate an ephemeral ML-DSA-65 post-quantum certificate (skips cleanly on OpenSSL < 3.5).
	srv_tls, tls_err := tls.server_tls_init("", "", "ordpd-pq", false, "mldsa65")
	if tls_err != .None {
		return
	}
	defer tls.server_tls_destroy(&srv_tls)
	testing.expect_value(t, srv_tls.cert_key_type, "ML-DSA-65")
	testing.expect(t, len(srv_tls.pubkey) > 1000) // ML-DSA-65 SPKI public key is 1952 bytes

	ln, berr := tls.listener_bind("127.0.0.1", 0)
	testing.expect_value(t, berr, tls.Error.None)
	defer tls.listener_close(&ln)

	Srv_Result :: struct {
		ln:      ^tls.Listener,
		srv_tls: ^tls.Server_TLS,
		group:   string,
		err:     tls.Error,
	}
	sr := Srv_Result{ln = &ln, srv_tls = &srv_tls}
	th := thread.create(proc(th: ^thread.Thread) {
		r := cast(^Srv_Result)th.data
		str, _, aerr := tls.listener_accept(r.ln, false)
		if aerr != .None {
			r.err = aerr
			return
		}
		defer tls.transport_close(&str)
		r.err = tls.transport_accept_tls(&str, r.srv_tls)
		if r.err == .None {
			r.group = strings.clone(str.tls_group)
			// Keep socket open briefly until client closes cleanly
			b: [1]u8
			_, _ = tls.transport_read(&str, b[:])
		}
	})
	th.data = &sr
	th.init_context = context
	thread.start(th)
	defer {
		thread.join(th)
		thread.destroy(th)
		delete(sr.group)
	}

	ctr, cerr := tls.transport_connect("127.0.0.1", ln.port, false)
	testing.expect_value(t, cerr, tls.Error.None)
	defer tls.transport_close(&ctr)

	uerr := tls.transport_upgrade_tls(&ctr)
	testing.expect_value(t, uerr, tls.Error.None)
	testing.expect_value(t, ctr.tls_version, "TLSv1.3")
	testing.expect_value(t, ctr.cert_key_type, "ML-DSA-65")
	testing.expect(t, strings.contains(ctr.tls_group, "MLKEM"))
	testing.expect(t, slice.equal(ctr.peer_pubkey, srv_tls.pubkey))
	fmt.printf("[pq-test] negotiated %s / %s / group=%s / cert=%s\n", ctr.tls_version, ctr.tls_cipher, ctr.tls_group, ctr.cert_key_type)
}

@(test)
test_wayland_wire_framing_fd_passing_and_xkb :: proc(t: ^testing.T) {
	// 1. Verify evdev scancode mapping & XKB modifier tracking
	testing.expect_value(t, rdp_scancode_to_evdev(0x01, false), u32(1))    // KEY_ESC
	testing.expect_value(t, rdp_scancode_to_evdev(0x1E, false), u32(30))   // KEY_A
	testing.expect_value(t, rdp_scancode_to_evdev(0x54, false), u32(99))   // KEY_SYSRQ
	testing.expect_value(t, rdp_scancode_to_evdev(0x48, true), u32(103))   // KEY_UP
	testing.expect_value(t, rdp_scancode_to_evdev(0x5B, true), u32(125))   // KEY_LEFTMETA

	xkb: Wayland_XKB
	wayland_xkb_init(&xkb)
	defer wayland_xkb_destroy(&xkb)
	testing.expect(t, len(xkb.keymap_text) > 100)
	testing.expect(t, wayland_xkb_update_key(&xkb, 42, true)) // LeftShift down
	testing.expect(t, (xkb.mods_depressed & 1) != 0)
	testing.expect(t, wayland_xkb_update_key(&xkb, 42, false)) // LeftShift up
	testing.expect_value(t, xkb.mods_depressed & 1, u32(0))
	testing.expect(t, wayland_xkb_sync_locks(&xkb, 0x04)) // CapsLock on
	testing.expect(t, (xkb.mods_locked & xkb.mask_caps) != 0)
	ev_a, sh_a, ok_a := wayland_xkb_lookup_unicode(&xkb, 'A')
	testing.expect(t, ok_a && ev_a == 30 && sh_a)

	// 2. Verify Wayland wire framing, SCM_RIGHTS FD passing, and delete_id recycling over socketpair
	sv: [2]posix.FD
	testing.expect_value(t, posix.socketpair(.UNIX, .STREAM, .IP, &sv), posix.result.OK)
	c1 := wl_conn_from_fd(sv[0], false)
	defer wl_conn_close(&c1)
	c2 := wl_conn_from_fd(sv[1], false)
	defer wl_conn_close(&c2)

	// Send a message with string, fixed, u32, and a memfd over SCM_RIGHTS
	payload := "ordpd-wayland-shm"
	mfd, mok := wl_create_memfd_with_bytes(transmute([]u8)payload)
	testing.expect(t, mok && mfd >= 0)
	defer if mfd >= 0 { posix.close(mfd) }

	id0 := wl_conn_alloc_id(&c1)
	testing.expect_value(t, id0, u32(2))

	mb := wl_msg_begin(&c1, 42, 7)
	wl_msg_u32(&mb, id0)
	wl_msg_string(&mb, "hello-wl")
	wl_msg_fixed(&mb, 1.5)
	wl_msg_fd(&mb, mfd)
	wl_msg_end(&mb)
	testing.expect(t, wl_conn_flush(&c1))

	testing.expect(t, wl_conn_read_nonblock(&c2))
	ev, got := wl_conn_next_event(&c2)
	testing.expect(t, got)
	testing.expect_value(t, ev.obj_id, u32(42))
	testing.expect_value(t, ev.opcode, u16(7))

	r := wl_reader_init(ev.payload)
	got_id, ok0 := wl_read_u32(&r)
	got_str, ok1 := wl_read_string(&r)
	got_fix, ok2 := wl_read_fixed(&r)
	testing.expect(t, ok0 && ok1 && ok2)
	testing.expect_value(t, got_id, id0)
	testing.expect_value(t, got_str, "hello-wl")
	testing.expect(t, got_fix > 1.49 && got_fix < 1.51)

	rx_fd, fd_ok := wl_conn_pop_fd(&c2)
	testing.expect(t, fd_ok && rx_fd >= 0)
	defer if rx_fd >= 0 { posix.close(rx_fd) }
	rbuf: [64]u8
	rn := posix.read(rx_fd, raw_data(rbuf[:]), len(rbuf))
	testing.expect_value(t, int(rn), len(payload))
	testing.expect_value(t, string(rbuf[:int(rn)]), payload)

	// Send wl_display.delete_id(2) back to c1 and verify ID recycling
	mdel := wl_msg_begin(&c2, WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID)
	wl_msg_u32(&mdel, id0)
	wl_msg_end(&mdel)
	testing.expect(t, wl_conn_flush(&c2))
	testing.expect(t, wl_conn_read_nonblock(&c1))
	_, any_ev := wl_conn_next_event(&c1)
	testing.expect(t, !any_ev) // delete_id is handled internally
	testing.expect_value(t, wl_conn_alloc_id(&c1), id0)

	// 3. Verify text/uri-list roundtrip for clipboard files
	sb := strings.builder_make(0, 64, context.temp_allocator)
	encode_file_uri(&sb, "/tmp/my file 1.txt")
	encode_file_uri(&sb, "/home/alice/report%20a.pdf")
	parsed := parse_file_uri_list(strings.to_string(sb), context.temp_allocator)
	testing.expect_value(t, len(parsed), 2)
	if len(parsed) == 2 {
		testing.expect_value(t, parsed[0], "/tmp/my file 1.txt")
		testing.expect_value(t, parsed[1], "/home/alice/report%20a.pdf")
	}
}

@(test)
test_headless_wayland_session_capture_and_control :: proc(t: ^testing.T) {
	if _, _, has_comp := resolve_wayland_compositor(""); !has_comp {
		return
	}

	rt_dir := fmt.aprintf("/tmp/ordpd-wl-test-%d", int(posix.getpid()))
	defer {
		_ = os.remove_all(rt_dir)
		delete(rt_dir)
	}

	mgr := session_mgr_init(rt_dir, .Wayland, "none", false)
	defer session_mgr_destroy(&mgr)

	ctrl: Control_Server
	ctrl.fd = -1
	testing.expect(t, control_server_start(&ctrl, &mgr))
	defer control_server_stop(&ctrl)

	ms, gen1, ok := session_mgr_acquire(&mgr, "alice", 800, 600)
	testing.expect(t, ok)
	testing.expect(t, ms != nil)
	if !ok || ms == nil {
		return
	}
	testing.expect_value(t, gen1, u64(1))
	testing.expect(t, ms.is_wayland)
	testing.expect(t, strings.has_prefix(ms.backend_name, "wayland-"))

	list1, lok1 := control_send_command(rt_dir, "LIST")
	defer delete(list1)
	testing.expect(t, lok1)
	testing.expect(t, strings.contains(list1, "alice"))
	testing.expect(t, strings.contains(list1, "wayland-"))

	wb: Wayland_Backend
	wok := wayland_backend_open(&wb, ms.wayland_runtime_dir, ms.wayland_display, 800, 600, 100, true, false)
	testing.expect(t, wok)
	if !wok {
		return
	}
	defer wayland_backend_close(&wb)

	testing.expect(t, wayland_wait_for_frame(&wb, 3000))
	fb: []u8
	defer delete(fb)
	view, vok := wayland_capture_view(&wb, &fb, wb.width, wb.height)
	testing.expect(t, vok && len(view) == wb.width * wb.height * 4)
	wayland_frame_consumed(&wb)

	// Keymap text (~64KB) must be freed immediately after startup upload
	testing.expect_value(t, len(wb.xkb.keymap_text), 0)

	// Input injection & clipboard ownership
	wayland_inject_mouse(&wb, pdu.PTRFLAGS_MOVE, 120, 140, false)
	wayland_inject_key(&wb, 0x1E, false, false)
	wayland_inject_key(&wb, 0x1E, false, true)
	if wb.clip.active {
		wayland_clipboard_set_text(&wb.clip, &wb.conn, "hello from wayland ordpd")
		_, _, _ = wayland_poll_events(&wb)
		testing.expect(t, wayland_clipboard_clear_if_owned(&wb.clip, &wb.conn))
	}

	// Dynamic resize via zwlr_output_manager_v1 (when supported by compositor)
	if wb.om_id != 0 {
		testing.expect(t, wayland_resize(&wb, 1024, 768, 100))
		testing.expect_value(t, wb.width, 1024)
		testing.expect_value(t, wb.height, 768)
		testing.expect(t, wayland_wait_for_frame(&wb, 3000))
	}

	// Also verify zwlr-screencopy-v1 fallback capture path when advertised by compositor
	if wb.wlr_sc_mgr_id != 0 && wb.capture_proto != .Wlr_Screencopy {
		wb_sc: Wayland_Backend
		testing.expect(t, wayland_backend_open(&wb_sc, ms.wayland_runtime_dir, ms.wayland_display, 1024, 768, 100, false, false, force_wlr_fallback = true))
		defer wayland_backend_close(&wb_sc)
		testing.expect_value(t, wb_sc.capture_proto, WL_Capture_Proto.Wlr_Screencopy)
		testing.expect(t, wayland_wait_for_frame(&wb_sc, 3000))
		fb_sc: []u8
		defer delete(fb_sc)
		view_sc, vok_sc := wayland_capture_view(&wb_sc, &fb_sc, wb_sc.width, wb_sc.height)
		testing.expect(t, vok_sc && len(view_sc) == wb_sc.width * wb_sc.height * 4)
		wayland_frame_consumed(&wb_sc)
	}

	// Detach & reattach preserves the exact same headless Wayland session
	session_mgr_detach(&mgr, ms, gen1)
	ms2, gen2, ok2 := session_mgr_acquire(&mgr, "alice", 800, 600)
	testing.expect(t, ok2 && ms2 == ms)
	testing.expect_value(t, gen2, u64(2))
	session_mgr_detach(&mgr, ms2, gen2)

	// Destroy via control socket
	drep, dok := control_send_command(rt_dir, "DESTROY alice")
	defer delete(drep)
	testing.expect(t, dok)
	testing.expect(t, strings.contains(drep, "Destroyed 1 session"))
}

@(test)
test_wayland_long_running_memory_and_fd_bounds :: proc(t: ^testing.T) {
	// Verify that sustained input bursts, repeated frame/clipboard turnover, orphaned offers,
	// and stale in-flight send(mime, fd) events never leak memory, object IDs, or FDs.
	sv: [2]posix.FD
	testing.expect_value(t, posix.socketpair(.UNIX, .STREAM, .IP, &sv), posix.result.OK)

	wb: Wayland_Backend
	wb.conn = wl_conn_from_fd(sv[0], false)
	wb.conn.on_delete_id = wl_on_delete_id
	wb.conn.on_delete_data = &wb
	wb.clip.read_fd = -1
	wb.width = 1920
	wb.height = 1080
	wb.vp_id = wl_conn_alloc_id(&wb.conn)
	wb.vk_id = wl_conn_alloc_id(&wb.conn)
	wb.dc_mgr_id = wl_conn_alloc_id(&wb.conn)
	wb.seat_id = wl_conn_alloc_id(&wb.conn)
	wayland_xkb_init(&wb.xkb)
	wayland_xkb_release_keymap_text(&wb.xkb)
	testing.expect(t, wayland_clipboard_init(&wb.clip, &wb.conn, wb.dc_mgr_id, wb.seat_id, true, false))
	defer wayland_backend_close(&wb)

	peer := wl_conn_from_fd(sv[1], false)
	defer wl_conn_close(&peer)

	// 1. Pump 5,000 mouse + keyboard + scroll + unicode events while draining peer socket
	for i in 0 ..< 1000 {
		wayland_inject_mouse(&wb, pdu.PTRFLAGS_MOVE, u16(i % 1920), u16(i % 1080), false)
		wayland_inject_mouse(&wb, pdu.PTRFLAGS_WHEEL | pdu.PTRFLAGS_WHEEL_NEGATIVE, u16(i % 1920), u16(i % 1080), false)
		wayland_inject_key(&wb, 0x2A, false, false) // LeftShift down
		wayland_inject_key(&wb, 0x1E, false, false) // A down
		wayland_inject_key(&wb, 0x1E, false, true)  // A up
		wayland_inject_key(&wb, 0x2A, false, true)  // LeftShift up
		wayland_inject_unicode(&wb, 'Z', false)
		wayland_inject_unicode(&wb, 'Z', true)
		if (i & 7) == 7 {
			_ = wl_conn_read_nonblock(&peer)
			clear(&peer.rx_buf)
			peer.rx_pos = 0
		}
	}
	_ = wl_conn_read_nonblock(&peer)
	clear(&peer.rx_buf)
	peer.rx_pos = 0
	testing.expect(t, !wb.conn.closed)
	testing.expect(t, cap(wb.conn.tx_buf) <= 65536)
	testing.expect(t, cap(wb.conn.rx_buf) <= 65536)
	testing.expect_value(t, len(wb.conn.tx_buf), 0)

	// 2. Simulate 200 clipboard rotations + stale in-flight send(mime, fd) on retired sources
	id_before := wb.conn.next_id
	for i in 0 ..< 200 {
		wayland_clipboard_set_text(&wb.clip, &wb.conn, "clip-payload")
		old_src := wb.clip.src_id
		// Replace source before compositor's send(mime, fd) for old_src arrives
		wayland_clipboard_set_text(&wb.clip, &wb.conn, "clip-payload-2")
		new_src := wb.clip.src_id

		// Peer sends a stale send(mime, fd) referencing old_src + delete_id(old_src)
		pfds: [2]posix.FD
		testing.expect_value(t, posix.pipe(&pfds), posix.result.OK)
		ms := wl_msg_begin(&peer, old_src, WL_DC_SRC_EVT_SEND)
		wl_msg_string(&ms, "text/plain;charset=utf-8")
		wl_msg_fd(&ms, pfds[1])
		wl_msg_end(&ms)
		posix.close(pfds[1])

		mdel := wl_msg_begin(&peer, WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID)
		wl_msg_u32(&mdel, old_src)
		wl_msg_end(&mdel)
		testing.expect(t, wl_conn_flush(&peer))

		_, _, _ = wayland_poll_events(&wb)
		// Peer pipe read end must observe EOF immediately because stale send FD was closed!
		b: [1]u8
		testing.expect_value(t, int(posix.read(pfds[0], &b[0], 1)), 0)
		posix.close(pfds[0])

		// Also clear and recycle new_src
		testing.expect(t, wayland_clipboard_clear_if_owned(&wb.clip, &wb.conn))
		mdel2 := wl_msg_begin(&peer, WL_DISPLAY_ID, WL_DISPLAY_EVT_DELETE_ID)
		wl_msg_u32(&mdel2, new_src)
		wl_msg_end(&mdel2)
		testing.expect(t, wl_conn_flush(&peer))
		_, _, _ = wayland_poll_events(&wb)

		_ = wl_conn_read_nonblock(&peer)
		clear(&peer.rx_buf)
		peer.rx_pos = 0
	}
	// Object IDs must have recycled tightly instead of growing linearly across 400 sources
	testing.expect(t, wb.conn.next_id <= id_before + 8)
	testing.expect_value(t, len(wb.conn.rx_fds), 0)
	testing.expect_value(t, len(wb.clip.retired_srcs), 0)
	testing.expect_value(t, len(wb.clip.read_buf), 0)
	testing.expect_value(t, cap(wb.clip.read_buf), 0)

	// 3. Simulate 50 orphaned data_offer events (no matching selection): offers must stay bounded
	for i in 0 ..< 50 {
		mo := wl_msg_begin(&peer, wb.clip.dev_id, WL_DC_DEV_EVT_DATA_OFFER)
		wl_msg_u32(&mo, 0xFF000000 + u32(i))
		wl_msg_end(&mo)
	}
	testing.expect(t, wl_conn_flush(&peer))
	_, _, _ = wayland_poll_events(&wb)
	_ = wl_conn_read_nonblock(&peer)
	clear(&peer.rx_buf)
	peer.rx_pos = 0
	testing.expect(t, !wb.conn.closed)
	testing.expect(t, len(wb.clip.offers) <= WL_CLIP_MAX_PENDING_OFFERS)
}
