package ordp

import "core:fmt"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:thread"
import "core:time"
import "audio"
import "auth"
import "cliprdr"
import "config"
import "display"
import "dvc"
import "egfx"
import "pdu"
import "rdpsnd"
import "tls"
import "video"
import "wire"

// ============================================================================
// Handshake Blocking Helpers & Non-Blocking Stream Frame Reader
// ============================================================================

read_exact_cancellable :: proc(tr: ^tls.Transport, buf: []u8, cancel_flag: ^bool = nil) -> tls.Error {
	if cancel_flag == nil {
		return tls.transport_read_exact(tr, buf)
	}
	total := 0
	waited_ms := 0
	for total < len(buf) {
		if sync.atomic_load(cancel_flag) {
			return .IO_Error
		}
		ready, _ := tls.transport_poll_with_wake(tr, -1, 100)
		if !ready {
			waited_ms += 100
			if waited_ms >= 10000 {
				return .IO_Error
			}
			continue
		}
		waited_ms = 0
		n, err := tls.transport_read(tr, buf[total:])
		if err == .Would_Block {
			continue
		}
		if err != .None {
			return err
		}
		total += n
	}
	return .None
}

read_tpkt_blocking :: proc(tr: ^tls.Transport, allocator := context.allocator, cancel_flag: ^bool = nil) -> (body: []u8, ok: bool) {
	hdr: [4]u8
	if rerr := read_exact_cancellable(tr, hdr[:], cancel_flag); rerr != .None {
		if tr.verbose {
			fmt.eprintf("[tpkt] read header failed: %v\n", rerr)
		}
		return nil, false
	}
	if hdr[0] != pdu.TPKT_VERSION {
		if tr.verbose {
			fmt.eprintf("[tpkt] unexpected version byte 0x%02x (hdr=%02x %02x %02x %02x)\n", hdr[0], hdr[0], hdr[1], hdr[2], hdr[3])
		}
		return nil, false
	}
	total_len := (int(hdr[2]) << 8) | int(hdr[3])
	if total_len < 4 {
		return nil, false
	}
	body = make([]u8, total_len - 4, allocator)
	if rerr := read_exact_cancellable(tr, body, cancel_flag); rerr != .None {
		if tr.verbose {
			fmt.eprintf("[tpkt] read body (%d bytes) failed: %v\n", len(body), rerr)
		}
		delete(body, allocator)
		return nil, false
	}
	return body, true
}

read_der_pdu_blocking :: proc(tr: ^tls.Transport, allocator := context.allocator, cancel_flag: ^bool = nil) -> (raw: []u8, ok: bool) {
	prefix: [2]u8
	if rerr := read_exact_cancellable(tr, prefix[:], cancel_flag); rerr != .None {
		if tr.verbose {
			fmt.eprintf("[credssp] read DER header failed: %v (server may have closed connection)\n", rerr)
		}
		return nil, false
	}
	if prefix[0] != 0x30 {
		if tr.verbose {
			fmt.eprintf("[credssp] expected DER SEQUENCE (0x30), got 0x%02x 0x%02x\n", prefix[0], prefix[1])
		}
		return nil, false
	}

	buf := wire.write_buf_init(256, allocator)
	wire.write_bytes(&buf, prefix[:])

	body_len := 0
	if (prefix[1] & 0x80) == 0 {
		body_len = int(prefix[1])
	} else {
		nlen := int(prefix[1] & 0x7F)
		if nlen == 0 || nlen > 4 {
			wire.write_buf_destroy(&buf)
			return nil, false
		}
		lbytes: [4]u8
		if read_exact_cancellable(tr, lbytes[:nlen], cancel_flag) != .None {
			wire.write_buf_destroy(&buf)
			return nil, false
		}
		wire.write_bytes(&buf, lbytes[:nlen])
		for i in 0 ..< nlen {
			body_len = (body_len << 8) | int(lbytes[i])
		}
	}

	old_len := len(buf.data)
	resize(&buf.data, old_len + body_len)
	if read_exact_cancellable(tr, buf.data[old_len:], cancel_flag) != .None {
		wire.write_buf_destroy(&buf)
		return nil, false
	}
	return buf.data[:], true
}

Frame_Kind :: enum {
	None,
	TPKT,
	Fast_Path,
}

Frame_Reader :: struct {
	buf:      [dynamic]u8,
	read_pos: int,
}

frame_reader_compact :: proc(fr: ^Frame_Reader) {
	if fr.read_pos == 0 {
		return
	}
	if fr.read_pos >= len(fr.buf) {
		clear(&fr.buf)
		fr.read_pos = 0
		return
	}
	if fr.read_pos >= 65536 {
		rem := len(fr.buf) - fr.read_pos
		copy(fr.buf[0:rem], fr.buf[fr.read_pos:])
		resize(&fr.buf, rem)
		fr.read_pos = 0
	}
}

frame_reader_pump :: proc(fr: ^Frame_Reader, tr: ^tls.Transport) -> (ok: bool, got_bytes: int) {
	frame_reader_compact(fr)
	tmp: [32768]u8 = ---
	for got_bytes < 256 * 1024 {
		n, err := tls.transport_read(tr, tmp[:])
		if err == .Would_Block {
			return true, got_bytes
		}
		if err != .None {
			return false, got_bytes
		}
		if n > 0 {
			append(&fr.buf, ..tmp[:n])
			got_bytes += n
		}
	}
	return true, got_bytes
}

frame_reader_next :: proc(fr: ^Frame_Reader, out_copy: ^[dynamic]u8) -> Frame_Kind {
	avail := fr.buf[fr.read_pos:]
	if len(avail) < 2 {
		return .None
	}
	first := avail[0]
	if first == pdu.TPKT_VERSION {
		if len(avail) < 4 {
			return .None
		}
		total_len := (int(avail[2]) << 8) | int(avail[3])
		if total_len < 4 || len(avail) < total_len {
			return .None
		}
		clear(out_copy)
		append(out_copy, ..avail[4:total_len])
		fr.read_pos += total_len
		return .TPKT
	}

	hdr_len := 2
	total_len := 0
	if (avail[1] & 0x80) != 0 {
		if len(avail) < 3 {
			return .None
		}
		total_len = (int(avail[1] & 0x7F) << 8) | int(avail[2])
		hdr_len = 3
	} else {
		total_len = int(avail[1])
	}
	if total_len < hdr_len || len(avail) < total_len {
		return .None
	}
	clear(out_copy)
	append(out_copy, ..avail[hdr_len:total_len])
	fr.read_pos += total_len
	return .Fast_Path
}

// ============================================================================
// Per-Tab RDP Session, Client Window, and Multi-Window App State
// ============================================================================

Session :: struct {
	profile:          config.Profile,
	label:            string,
	disp:             display.Display,
	// Isolated worker-thread-owned connection, protocol, audio, and reconnect context
	tr:               tls.Transport,
	pq_tun:           ^tls.PQ_Tunnel,
	fr:               Frame_Reader,
	frame_payload:    [dynamic]u8,
	dvc_mgr:          dvc.Manager,
	clip:             cliprdr.Client,
	audio_client:     rdpsnd.Client,
	audio_svc:        dvc.SVC_Reassembler,
	audin_client:     rdpsnd.Audin_Client,
	rdpdr_stub:       rdpsnd.Rdpdr_Stub,
	rdpdr_svc:        dvc.SVC_Reassembler,
	zgfx:             egfx.ZGFX_Decompressor,
	audio_subsystem_ok: bool,
	audio_player:     audio.Player,
	audio_recorder:   audio.Recorder,
	user_id:          u16,
	io_channel_id:    u16,
	drdynvc_chan_id:  u16,
	cliprdr_chan_id:  u16,
	rdpsnd_chan_id:   u16,
	rdpdr_chan_id:    u16,
	egfx_dvc_id:      u32,
	has_egfx_dvc:     bool,
	disp_dvc_id:      u32,
	has_disp_dvc:     bool,
	disp_caps_ready:  bool,
	audio_dvc_id:     u32,
	has_audio_dvc:    bool,
	audin_dvc_id:     u32,
	has_audin_dvc:    bool,
	audin_negotiated: bool,
	audin_last_silence: time.Tick,
	no_audio:         bool,
	mic_attached:     bool, // Enabled in profile: attaches AUDIO_INPUT DVC (starts muted)
	audio_muted:      bool, // Client-side mute: drops PCM before SDL while still acknowledging RDPSND waves
	mic_enabled:      bool, // Client-side mic live toggle state (starts false/muted)
	audio_negotiated: bool,
	audio_via_dvc:    bool,
	audio_waves_rx:   u32,
	initial_rdp_w:    int,
	initial_rdp_h:    int,
	cur_disp_w:       int,
	cur_disp_h:       int,
	desktop_scale:    u32,
	pending_resize:   bool,
	pending_w:        int,
	pending_h:        int,
	pending_scale:    u32,
	pending_at:       time.Tick,
	lock_resolution:  bool, // Lock remote desktop resolution and aspect-fit scale locally on window resize
	resize_in_flight: bool, // Wait for server CMD_RESETGRAPHICS before sending another MonitorLayout
	resize_sent_at:   time.Tick,
	finalized:        bool,
	connected:        bool,
	verbose:          bool,
	has_h264_decoder: bool,
	worker_is_active: bool,
	worker_is_focused: bool,
	share_id:         u32,
	frames_decoded:   u32,
	rx_bytes_window:  int,
	frames_window:    u32,
	stat_window_start: time.Tick,
	diag_fps:         f64,
	diag_kbps:        f64,
	diag_last_tick_ms: f64,
	diag_last_refresh: time.Tick,
	fp_frag_buf:      [dynamic]u8,
	fp_frag_code:     u8,
	// Auto-Reconnect (ARC) & in-tab reconnect state (worker-owned)
	session_pw:         []u8, // Held in memory for ARC/CredSSP reconnect; zeroed in worker cleanup
	arc_cookie:         pdu.Arc_Cookie,
	graceful_close:     bool,
	reconnecting:       bool,
	reconnect_auto:     bool,
	reconnect_now:      bool,
	reconnect_in_flight: bool,
	reconnect_attempt:  int,
	reconnect_next_at:  time.Tick,
	connected_since:    time.Tick,
	banner_last_tick:   time.Tick,
	disconnect_reason:  string,
	// Isolated worker lifecycle & UI mailbox boundary
	alloc:            mem.Allocator,
	worker_th:        ^thread.Thread,
	worker_started:   bool,
	stop_flag:        bool,
	wake_fds:         [2]posix.FD,
	cmd_mu:           sync.Mutex,
	cmd_queue:        [dynamic]Session_Cmd,
	ui_mu:            sync.Mutex,
	ui_events:        [dynamic]Session_UI_Event,
	shared_snap:      Session_Snapshot,
	snap_dirty:       bool,
	ui_snap:          Session_Snapshot,
	ui_frames_applied: u32,
	ui_sent_active:     bool,
	ui_sent_focused:    bool,
	ui_sent_valid:      bool,
	clipboard_ttl:      time.Duration,
	injected_pb_change: int,
	injected_clip_text: string,
}

Client_Window :: struct {
	host:                display.Window_Host,
	tabs:                [dynamic]^Session,
	active_tab:          int,
	aspect_snap_pending: bool,
	aspect_snap_at:      time.Tick,
}

App :: struct {
	store:                config.Profile_Store,
	font:                 display.Dialog_Font,
	font_loaded:          bool,
	audio_subsystem_ok:   bool,
	audio_inited:         bool,
	clipboard_ttl:        time.Duration,
	last_pb_change_count: int,
	windows:              [dynamic]^Client_Window,
	focused_window:       ^Client_Window,
	verbose:              bool,
	running:              bool,
}

// ============================================================================
// Channel Senders & Handlers
// ============================================================================

send_dvc_payload :: proc(s: ^Session, dvc_id: u32, payload: []u8) {
	if s.drdynvc_chan_id == 0 {
		return
	}
	svc_chunks := dvc.encode_data_messages(dvc_id, payload, context.temp_allocator)
	for svc_chunk in svc_chunks {
		pkt := pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, svc_chunk, context.temp_allocator)
		_ = tls.transport_write_all(&s.tr, pkt)
	}
}

send_dvc_egfx :: proc(s: ^Session, egfx_pdu: []u8) {
	if !s.has_egfx_dvc {
		return
	}
	send_dvc_payload(s, s.egfx_dvc_id, egfx_pdu)
}

send_cliprdr_pdu :: proc(s: ^Session, clip_pdu: []u8) {
	if s.cliprdr_chan_id == 0 {
		return
	}
	chunks := dvc.encode_svc_chunks(clip_pdu, dvc.CHANNEL_FLAG_SHOW_PROTOCOL, context.temp_allocator)
	for ch in chunks {
		pkt := pdu.encode_mcs_send_data_request(s.user_id, s.cliprdr_chan_id, ch, context.temp_allocator)
		_ = tls.transport_write_all(&s.tr, pkt)
	}
}

session_sync_local_clipboard :: proc(s: ^Session, app: ^App) {
	if s == nil || !s.ui_snap.clip_ready || !s.ui_snap.clipboard_enabled {
		return
	}
	cc := display.display_get_clipboard_change_count()
	if cc != 0 && cc == app.last_pb_change_count {
		return
	}

	// 1. Files first (Finder puts filename as text too, so check file URLs before text!)
	if s.ui_snap.clip_supports_files {
		if files, ok := display.display_get_clipboard_files(context.temp_allocator); ok && len(files) > 0 {
			session_send_local_clip_files(s, files)
			app.last_pb_change_count = cc
			return
		}
	}

	// 2. PNG/TIFF image second
	if png, ok := display.display_get_clipboard_png(context.temp_allocator); ok && len(png) > 0 {
		session_send_local_clip_png(s, png)
		app.last_pb_change_count = cc
		return
	}

	// 3. Plain text fallback
	if local_text, ok := display.display_get_clipboard_text(context.temp_allocator); ok && len(local_text) > 0 {
		session_send_local_clip_text(s, local_text)
		app.last_pb_change_count = cc
	}
}

send_audio_pdu :: proc(s: ^Session, audio_pdu: []u8, via_dvc: bool) {
	if via_dvc {
		if s.has_audio_dvc {
			send_dvc_payload(s, s.audio_dvc_id, audio_pdu)
		}
	} else if s.rdpsnd_chan_id != 0 {
		chunks := dvc.encode_svc_chunks(audio_pdu, 0, context.temp_allocator)
		for ch in chunks {
			pkt := pdu.encode_mcs_send_data_request(s.user_id, s.rdpsnd_chan_id, ch, context.temp_allocator)
			_ = tls.transport_write_all(&s.tr, pkt)
		}
	}
}

handle_rdpdr_svc :: proc(s: ^Session, raw_svc: []u8) {
	payload, ready, err := dvc.svc_reassembler_feed(&s.rdpdr_svc, raw_svc)
	if err != .None || !ready || len(payload) == 0 {
		return
	}
	out_pdus, became_ready := rdpsnd.rdpdr_stub_process(&s.rdpdr_stub, payload, context.temp_allocator)
	for p in out_pdus {
		chunks := dvc.encode_svc_chunks(p, 0, context.temp_allocator)
		for ch in chunks {
			pkt := pdu.encode_mcs_send_data_request(s.user_id, s.rdpdr_chan_id, ch, context.temp_allocator)
			_ = tls.transport_write_all(&s.tr, pkt)
		}
	}
	if became_ready {
		if len(s.rdpdr_stub.drives) > 0 {
			fmt.printf("[rdpdr] (%s) drive redirection ready (%d shared folders)\n", s.label, len(s.rdpdr_stub.drives))
		} else if s.verbose {
			fmt.printf("[rdpdr] (%s) zero-device handshake complete\n", s.label)
		}
	}
}

// ============================================================================
// Session Lifecycle: Connect + Handshake + Display Attachment
// ============================================================================

wipe_password :: proc(pw_owned: ^[]u8, pw_str: ^string) {
	if len(pw_owned^) > 0 {
		mem.zero_slice(pw_owned^)
		delete(pw_owned^)
		pw_owned^ = nil
	}
	pw_str^ = ""
}

session_release_keys :: proc(s: ^Session) {
	if s == nil {
		return
	}
	pkts := display.display_release_all_keys(&s.disp, context.temp_allocator)
	if !s.ui_snap.finalized || !s.ui_snap.connected {
		return
	}
	for pkt in pkts {
		session_send_input(s, pkt)
	}
}

// Connect, perform TLS + CredSSP + MCS/GCC + Client Info + DemandActive/ConfirmActive handshake.
// Thread-safe: performs zero SDL or App.store mutations directly. Any interactive TLS certificate
// prompt is delegated through `cert_verify_cb`, and newly trusted fingerprints are returned in `new_pin_sha`.
session_connect :: proc(
	prof: config.Profile,
	password: string,
	verbose: bool,
	init_density: f32 = 1.0,
	arc_packet: []u8 = nil,
	override_w := 0,
	override_h := 0,
	override_scale: u32 = 0,
	existing_pin := "",
	cert_verify_cb: proc(userdata: rawptr, info: display.Cert_Prompt_Info) -> bool = nil,
	cert_verify_data: rawptr = nil,
	cancel_flag: ^bool = nil,
) -> (s: ^Session, ok: bool, auth_failed: bool, err_msg: string, new_pin_sha: string) {
	is_cancelled :: proc(cf: ^bool) -> bool {
		return cf != nil && sync.atomic_load(cf)
	}
	if is_cancelled(cancel_flag) {
		return nil, false, false, "Connection cancelled", ""
	}

	port := prof.port if prof.port != 0 else 3389
	width, height: int
	desktop_scale: u32
	if override_w >= 320 && override_h >= 200 {
		width = override_w
		height = override_h
		desktop_scale = override_scale if override_scale >= 100 else 100
	} else {
		base_w := prof.width if prof.width >= 320 else 1280
		base_h := prof.height if prof.height >= 200 else 720
		density := init_density if (!prof.no_hidpi && init_density > 1.05) else 1.0
		raw_w := int(f32(base_w) * density + 0.5)
		raw_h := int(f32(base_h) * density + 0.5)
		width, height, desktop_scale = display.clamp_rdp_dimensions(raw_w, raw_h, density)
	}

	pinned_sha256 := ""
	newly_pinned := false
	defer if len(pinned_sha256) > 0 { delete(pinned_sha256) }

	pq_tun: ^tls.PQ_Tunnel = nil
	keep_pq_tun := false
	defer {
		if !keep_pq_tun && pq_tun != nil {
			tls.pq_tunnel_stop(pq_tun)
		}
	}

	known_pin := existing_pin if len(existing_pin) > 0 else prof.cert_sha256
	has_pin := len(known_pin) > 0

	connect_host := prof.host
	connect_port := port
	if prof.pq_tunnel {
		fmt.printf("[ordp] opening outer PQ-TLS tunnel to %s:%d...\n", prof.host, port)
		tun, terr := tls.pq_tunnel_connect(prof.host, port, verbose, cancel_flag)
		if terr != .None {
			fmt.eprintf("[ordp] PQ-TLS tunnel failed: %v\n", terr)
			return nil, false, false, fmt.tprintf("Could not establish PQ-TLS tunnel to %s:%d (%v)", prof.host, port, terr), ""
		}
		pq_tun = tun

		grp := tun.tls_group if len(tun.tls_group) > 0 else "-"
		ckt := tun.cert_key_type if len(tun.cert_key_type) > 0 else "-"
		fmt.printf("[ordp] outer PQ-TLS established (%s / %s / group=%s / cert=%s)\n",
			tun.tls_version, tun.tls_cipher, grp, ckt)

		// Verify/pin the outer PQ-TLS certificate BEFORE relaying any RDP traffic or credentials.
		if tun.outer_tr.cert_ca_verified {
			if verbose {
				fmt.printf("[tls] (%s) PQ-tunnel certificate verified by system CA trust chain\n", prof.host)
			}
		} else {
			sha256_owned := config.format_sha256_colon(tun.outer_tr.peer_cert_sha256, context.allocator)
			defer delete(sha256_owned)

			if has_pin && config.fingerprints_equal(known_pin, sha256_owned) {
				if verbose {
					fmt.printf("[tls] (%s) PQ-tunnel certificate matches pinned SHA-256\n", prof.host)
				}
				pinned_sha256 = strings.clone(sha256_owned)
			} else if cert_verify_cb == nil {
				fmt.eprintf("[tls] (%s) PQ-tunnel certificate mismatch during background reconnect\n", prof.host)
				return nil, false, true, "PQ-TLS certificate changed — close tab and reconnect to verify", ""
			} else {
				cinfo := display.Cert_Prompt_Info {
					host          = prof.host,
					port          = port,
					subject       = tun.outer_tr.cert_subject,
					issuer        = tun.outer_tr.cert_issuer,
					verify_error  = tun.outer_tr.cert_verify_error,
					sha256_colon  = sha256_owned,
					pinned_sha256 = known_pin if has_pin else "",
				}
				accepted := cert_verify_cb(cert_verify_data, cinfo)
				if is_cancelled(cancel_flag) {
					return nil, false, false, "Connection cancelled", ""
				}
				if !accepted {
					fmt.eprintf("[tls] (%s) PQ-tunnel certificate rejected by user\n", prof.host)
					return nil, false, false, "PQ-TLS tunnel certificate rejected by user", ""
				}

				pinned_sha256 = strings.clone(sha256_owned)
				newly_pinned = true
			}
		}

		local_port, rerr := tls.pq_tunnel_begin_relay(tun)
		if rerr != .None {
			return nil, false, false, fmt.tprintf("Failed to start local PQ-TLS relay (%v)", rerr), ""
		}
		connect_host = "127.0.0.1"
		connect_port = local_port
	}

	fmt.printf("[ordp] connecting to %s:%d (%dx%d @ %d%%)...\n", prof.host, port, width, height, desktop_scale)
	tr, conn_err := tls.transport_connect(connect_host, connect_port, verbose, cancel_flag)
	if conn_err != .None {
		if is_cancelled(cancel_flag) {
			return nil, false, false, "Connection cancelled", ""
		}
		fmt.eprintf("[ordp] TCP connect failed: %v\n", conn_err)
		return nil, false, false, fmt.tprintf("Could not connect to %s:%d (%v)", prof.host, port, conn_err), ""
	}

	// Ensure transport is closed if handshake fails before ownership transfers to `s`.
	keep_tr := false
	defer {
		if !keep_tr {
			tls.transport_close(&tr)
		}
	}

	creds := auth.Credentials {
		username    = prof.username,
		password    = password,
		domain      = prof.domain,
		workstation = "ORDP",
	}

	// 1. X.224 Connection Request -> Connection Confirm
	if is_cancelled(cancel_flag) {
		return nil, false, false, "Connection cancelled", ""
	}
	req_protos := pdu.SEC_PROTOCOL_HYBRID | pdu.SEC_PROTOCOL_SSL
	if verbose {
		fmt.printf("[x224] -> Connection Request (protocols=0x%x, user='%s')\n", req_protos, creds.username)
	}
	nego_req := pdu.encode_x224_connection_request(req_protos, creds.username, context.temp_allocator)
	if tls.transport_write_all(&tr, nego_req) != .None {
		return nil, false, false, "Failed to send X.224 Connection Request", ""
	}
	cc_body, cc_ok := read_tpkt_blocking(&tr, context.temp_allocator, cancel_flag)
	if !cc_ok {
		if is_cancelled(cancel_flag) {
			return nil, false, false, "Connection cancelled", ""
		}
		return nil, false, false, "Failed to read X.224 Connection Confirm", ""
	}
	confirm, neg_err := pdu.decode_x224_connection_confirm(cc_body)
	if neg_err != .None {
		return nil, false, false, fmt.tprintf("Security negotiation failed (%v)", neg_err), ""
	}
	if verbose {
		fmt.printf("[x224] <- Connection Confirm (selected=0x%x, flags=0x%02x)\n", confirm.selected_protocol, confirm.flags)
	} else {
		fmt.printf("[ordp] selected security protocol: 0x%x\n", confirm.selected_protocol)
	}

	// 2. Upgrade TCP socket to TLS via OpenSSL + verify CA trust chain or pinned certificate.
	if (confirm.selected_protocol & (pdu.SEC_PROTOCOL_SSL | pdu.SEC_PROTOCOL_HYBRID)) != 0 {
		if is_cancelled(cancel_flag) {
			return nil, false, false, "Connection cancelled", ""
		}
		if tls_err := tls.transport_upgrade_tls(&tr); tls_err != .None {
			return nil, false, false, fmt.tprintf("TLS handshake failed (%v)", tls_err), ""
		}
		fmt.println("[ordp] TLS handshake complete")

		// Verify server certificate BEFORE sending any credentials (CredSSP / Client Info).
		// When --pq-tunnel is active, the outer PQ-TLS server certificate was already verified/pinned above.
		if prof.pq_tunnel {
			if verbose {
				fmt.printf("[tls] (%s) inner RDP TLS established inside PQ-TLS tunnel\n", prof.host)
			}
		} else if tr.cert_ca_verified {
			if verbose {
				fmt.printf("[tls] (%s) certificate verified by system CA trust chain\n", prof.host)
			}
		} else {
			sha256_owned := config.format_sha256_colon(tr.peer_cert_sha256, context.allocator)
			defer delete(sha256_owned)

			if has_pin && config.fingerprints_equal(known_pin, sha256_owned) {
				if verbose {
					fmt.printf("[tls] (%s) certificate matches pinned SHA-256\n", prof.host)
				}
				pinned_sha256 = strings.clone(sha256_owned)
			} else if cert_verify_cb == nil {
				fmt.eprintf("[tls] (%s) certificate mismatch during background reconnect\n", prof.host)
				return nil, false, true, "Server TLS certificate changed — close tab and reconnect to verify", ""
			} else {
				cinfo := display.Cert_Prompt_Info {
					host          = prof.host,
					port          = port,
					subject       = tr.cert_subject,
					issuer        = tr.cert_issuer,
					verify_error  = tr.cert_verify_error,
					sha256_colon  = sha256_owned,
					pinned_sha256 = known_pin if has_pin else "",
				}
				accepted := cert_verify_cb(cert_verify_data, cinfo)
				if is_cancelled(cancel_flag) {
					return nil, false, false, "Connection cancelled", ""
				}
				if !accepted {
					fmt.eprintf("[tls] (%s) certificate rejected by user\n", prof.host)
					return nil, false, false, "TLS certificate rejected by user", ""
				}

				pinned_sha256 = strings.clone(sha256_owned)
				newly_pinned = true
			}
		}
	}

	// 3. CredSSP / NLA
	if (confirm.selected_protocol & pdu.SEC_PROTOCOL_HYBRID) != 0 {
		if is_cancelled(cancel_flag) {
			return nil, false, false, "Connection cancelled", ""
		}
		provider := auth.ntlm_provider_create(creds, tr.peer_cert_sha256, tr.has_peer_cert, verbose)
		defer auth.provider_destroy(&provider)

		cssp := auth.credssp_init(provider, creds, tr.peer_pubkey, verbose)
		var_in: []u8 = nil
		for {
			if is_cancelled(cancel_flag) {
				return nil, false, false, "Connection cancelled", ""
			}
			out_pdu, done, cerr := auth.credssp_step(&cssp, var_in, context.temp_allocator)
			if cerr != .None {
				fmt.eprintf("[ordp] CredSSP failed: %v\n", cerr)
				return nil, false, true, "Authentication failed. Please try again.", ""
			}
			if len(out_pdu) > 0 {
				if tls.transport_write_all(&tr, out_pdu) != .None {
					return nil, false, true, "Authentication failed (write error).", ""
				}
			}
			if done {
				break
			}
			next_in, ok_in := read_der_pdu_blocking(&tr, context.temp_allocator, cancel_flag)
			if !ok_in {
				if is_cancelled(cancel_flag) {
					return nil, false, false, "Connection cancelled", ""
				}
				return nil, false, true, "Authentication failed (server rejected credentials).", ""
			}
			var_in = next_in
		}
		fmt.println("[ordp] CredSSP authentication complete")
	}

	// 4. MCS Connect-Initial -> Connect-Response
	if is_cancelled(cancel_flag) {
		return nil, false, false, "Connection cancelled", ""
	}
	static_channels := make([dynamic]string, 0, 4, context.temp_allocator)
	append(&static_channels, "drdynvc")
	append(&static_channels, cliprdr.CHANNEL_NAME)
	rdpsnd_idx := -1
	rdpdr_idx := -1
	if !prof.no_audio {
		rdpsnd_idx = len(static_channels)
		append(&static_channels, rdpsnd.SVC_CHANNEL_NAME)
	}
	if !prof.no_audio || len(prof.drives) > 0 {
		rdpdr_idx = len(static_channels)
		append(&static_channels, rdpsnd.RDPDR_CHANNEL_NAME)
	}
	if verbose {
		fmt.printf("[mcs] -> Connect-Initial (channels: %v)\n", static_channels[:])
	}
	ci := pdu.encode_mcs_connect_initial(
		pdu.Client_GCC_Config {
			desktop_width        = u16(width),
			desktop_height       = u16(height),
			desktop_scale_factor = desktop_scale,
			client_name          = "ordp",
			selected_protocol    = confirm.selected_protocol,
			channels             = static_channels[:],
		},
		context.temp_allocator,
	)
	_ = tls.transport_write_all(&tr, ci)

	cr_tpkt, cr_ok := read_tpkt_blocking(&tr, context.temp_allocator, cancel_flag)
	if !cr_ok {
		return nil, false, false, "Connection cancelled" if is_cancelled(cancel_flag) else "Failed to read MCS Connect-Response", ""
	}
	cr_x224, _ := pdu.x224_unwrap_data(cr_tpkt)
	gcc_info, gcc_err := pdu.decode_mcs_connect_response(cr_x224)
	if gcc_err != .None {
		return nil, false, false, fmt.tprintf("MCS/GCC Connect-Response error: %v", gcc_err), ""
	}
	defer pdu.server_gcc_info_destroy(&gcc_info)
	if verbose {
		fmt.printf("[mcs] <- Connect-Response (io_channel=%d, static_channels=%v)\n", gcc_info.io_channel_id, gcc_info.channel_ids)
	}

	// 5. ErectDomain + AttachUser + ChannelJoin
	_ = tls.transport_write_all(&tr, pdu.encode_mcs_erect_domain(context.temp_allocator))
	_ = tls.transport_write_all(&tr, pdu.encode_mcs_attach_user_request(context.temp_allocator))

	au_tpkt, au_ok := read_tpkt_blocking(&tr, context.temp_allocator, cancel_flag)
	if !au_ok {
		return nil, false, false, "Connection cancelled" if is_cancelled(cancel_flag) else "Failed to read AttachUserConfirm", ""
	}
	au_x224, _ := pdu.x224_unwrap_data(au_tpkt)
	user_id, au_err := pdu.decode_mcs_attach_user_confirm(au_x224)
	if au_err != .None {
		return nil, false, false, "Invalid AttachUserConfirm", ""
	}

	join_channels := make([dynamic]u16, 0, 6, context.temp_allocator)
	append(&join_channels, user_id)
	append(&join_channels, gcc_info.io_channel_id)
	drdynvc_chan_id: u16 = 0
	cliprdr_chan_id: u16 = 0
	rdpsnd_chan_id: u16 = 0
	rdpdr_chan_id: u16 = 0
	if len(gcc_info.channel_ids) > 0 {
		drdynvc_chan_id = gcc_info.channel_ids[0]
		append(&join_channels, drdynvc_chan_id)
	}
	if len(gcc_info.channel_ids) > 1 {
		cliprdr_chan_id = gcc_info.channel_ids[1]
		append(&join_channels, cliprdr_chan_id)
	}
	if rdpsnd_idx >= 0 && rdpsnd_idx < len(gcc_info.channel_ids) {
		rdpsnd_chan_id = gcc_info.channel_ids[rdpsnd_idx]
		append(&join_channels, rdpsnd_chan_id)
	}
	if rdpdr_idx >= 0 && rdpdr_idx < len(gcc_info.channel_ids) {
		rdpdr_chan_id = gcc_info.channel_ids[rdpdr_idx]
		append(&join_channels, rdpdr_chan_id)
	}
	for ch in join_channels {
		if is_cancelled(cancel_flag) {
			return nil, false, false, "Connection cancelled", ""
		}
		_ = tls.transport_write_all(&tr, pdu.encode_mcs_channel_join_request(user_id, ch, context.temp_allocator))
		cj_tpkt, cj_ok := read_tpkt_blocking(&tr, context.temp_allocator, cancel_flag)
		if !cj_ok {
			return nil, false, false, "Connection cancelled" if is_cancelled(cancel_flag) else "ChannelJoin failed", ""
		}
		cj_x224, _ := pdu.x224_unwrap_data(cj_tpkt)
		if _, cj_err := pdu.decode_mcs_channel_join_confirm(cj_x224); cj_err != .None {
			return nil, false, false, fmt.tprintf("ChannelJoinConfirm rejected channel %d", ch), ""
		}
	}

	// 6. Client Info PDU (wipe packet bytes immediately after write so password is gone from memory)
	if is_cancelled(cancel_flag) {
		return nil, false, false, "Connection cancelled", ""
	}
	if verbose {
		fmt.println("[rdp] -> Client Info PDU")
	}
	info_pkt := pdu.encode_client_info_pdu(
		user_id,
		gcc_info.io_channel_id,
		creds.domain,
		creds.username,
		creds.password,
		(confirm.selected_protocol & pdu.SEC_PROTOCOL_HYBRID) != 0,
		prof.no_audio,
		prof.enable_mic,
		arc_packet,
		context.temp_allocator,
	)
	_ = tls.transport_write_all(&tr, info_pkt)
	mem.zero_slice(info_pkt)

	// 7. Handle Server Licensing -> Demand Active -> Confirm Active + Finalization
	share_id: u32 = 0
	for {
		if is_cancelled(cancel_flag) {
			return nil, false, false, "Connection cancelled", ""
		}
		pkt_body, pkt_ok := read_tpkt_blocking(&tr, context.temp_allocator, cancel_flag)
		if !pkt_ok {
			return nil, false, false, "Connection cancelled" if is_cancelled(cancel_flag) else "Disconnected waiting for Demand Active", ""
		}
		x224_body, e0 := pdu.x224_unwrap_data(pkt_body)
		if e0 != .None {
			continue
		}
		ind, e1 := pdu.decode_mcs_send_data_indication(x224_body)
		if e1 != .None || ind.is_disconnect {
			return nil, false, false, "Server disconnected before Demand Active", ""
		}
		if sc, e2 := pdu.decode_share_control(ind.user_data); e2 == .None {
			if sc.pdu_type == pdu.PDUTYPE_DEMANDACTIVEPDU {
				if da, e3 := pdu.decode_demand_active(sc.payload); e3 == .None {
					share_id = da.share_id
					break
				}
			}
		} else if pdu.is_license_pdu(ind.user_data) {
			continue
		}
	}

	if verbose {
		fmt.println("[rdp] -> ConfirmActive + Synchronize + Control + FontList")
	}
	_ = tls.transport_write_all(&tr, pdu.encode_confirm_active_pdu(user_id, gcc_info.io_channel_id, share_id, u16(width), u16(height), context.temp_allocator))
	_ = tls.transport_write_all(&tr, pdu.encode_synchronize_pdu(user_id, gcc_info.io_channel_id, share_id, context.temp_allocator))
	_ = tls.transport_write_all(&tr, pdu.encode_control_pdu(user_id, gcc_info.io_channel_id, share_id, pdu.CTRLACTION_COOPERATE, context.temp_allocator))
	_ = tls.transport_write_all(&tr, pdu.encode_control_pdu(user_id, gcc_info.io_channel_id, share_id, pdu.CTRLACTION_REQUEST_CONTROL, context.temp_allocator))
	_ = tls.transport_write_all(&tr, pdu.encode_font_list_pdu(user_id, gcc_info.io_channel_id, share_id, context.temp_allocator))

	s = new(Session)
	s.profile = config.profile_clone(prof)
	if len(pinned_sha256) > 0 {
		delete(s.profile.cert_sha256)
		s.profile.cert_sha256 = strings.clone(pinned_sha256)
	}
	s.label = config.profile_display_label(s.profile, context.allocator)
	s.tr = tr
	keep_tr = true
	s.pq_tun = pq_tun
	keep_pq_tun = true
	s.fr = Frame_Reader{buf = make([dynamic]u8, 0, 65536)}
	s.frame_payload = make([dynamic]u8, 0, 65536)
	s.dvc_mgr = dvc.manager_init()
	s.clip = cliprdr.client_init()
	cliprdr.client_set_enabled(&s.clip, !prof.no_clipboard)
	s.audio_client = rdpsnd.client_init()
	s.audin_client = rdpsnd.audin_client_init()
	s.audio_svc = dvc.svc_reassembler_init()
	s.rdpdr_stub = rdpsnd.rdpdr_stub_init("ordp", verbose)
	for drv in s.profile.drives {
		rdpsnd.rdpdr_stub_add_drive(&s.rdpdr_stub, drv.name, drv.path)
	}
	s.rdpdr_svc = dvc.svc_reassembler_init()
	s.zgfx = egfx.zgfx_init()
	s.user_id = user_id
	s.io_channel_id = gcc_info.io_channel_id
	s.drdynvc_chan_id = drdynvc_chan_id
	s.cliprdr_chan_id = cliprdr_chan_id
	s.rdpsnd_chan_id = rdpsnd_chan_id
	s.rdpdr_chan_id = rdpdr_chan_id
	s.no_audio = prof.no_audio
	s.mic_attached = prof.enable_mic
	s.mic_enabled = false
	s.initial_rdp_w = width
	s.initial_rdp_h = height
	s.desktop_scale = desktop_scale
	s.stat_window_start = time.tick_now()
	s.diag_last_refresh = s.stat_window_start
	s.connected_since = s.stat_window_start
	s.connected = true
	s.verbose = verbose
	s.share_id = share_id
	s.fp_frag_buf = make([dynamic]u8, 0, 65536)
	if len(password) > 0 {
		s.session_pw = slice.clone(transmute([]u8)password)
	}

	tls.transport_set_blocking(&s.tr, false)
	out_pin := strings.clone(pinned_sha256) if (newly_pinned && len(pinned_sha256) > 0) else ""
	return s, true, false, "", out_pin
}

// Attach display surfaces & H.264 decoder to a connected Session using its host window's renderer.
session_init_display :: proc(s: ^Session, cw: ^Client_Window, is_active: bool) {
	dw := s.initial_rdp_w if s.initial_rdp_w >= 200 else s.profile.width
	dh := s.initial_rdp_h if s.initial_rdp_h >= 200 else s.profile.height
	s.disp = display.display_create(cw.host.renderer, dw, dh, is_active)
	vp_w, vp_h := display.window_host_viewport_pixels(&cw.host)
	display.display_set_viewport_pixels(&s.disp, vp_w, vp_h)
	if h264_dec, dec_ok := video.h264_decoder_create(s.profile.hwaccel, s.verbose); dec_ok {
		s.disp.video_decoder = h264_dec
	}
}

// ============================================================================
// Multi-Window & Multi-Tab Management
// ============================================================================

client_window_active_session :: proc(cw: ^Client_Window) -> ^Session {
	if cw == nil || cw.active_tab < 0 || cw.active_tab >= len(cw.tabs) {
		return nil
	}
	return cw.tabs[cw.active_tab]
}

client_window_update_title :: proc(cw: ^Client_Window) {
	if cw == nil {
		return
	}
	grab_tag := " [GRAB]" if cw.host.grabbed else ""
	s := client_window_active_session(cw)
	clip_tag := " [NO-CLIP]" if (s != nil && !s.ui_snap.clipboard_enabled) else ""
	title: string
	if s != nil {
		if len(cw.tabs) > 1 {
			title = fmt.tprintf("ordp - %s (%d/%d)%s%s", s.label, cw.active_tab + 1, len(cw.tabs), grab_tag, clip_tag)
		} else {
			title = fmt.tprintf("ordp - %s%s%s", s.label, grab_tag, clip_tag)
		}
	} else {
		title = fmt.tprintf("ordp%s", grab_tag)
	}
	display.window_host_set_title(&cw.host, title)
}

client_window_toggle_active_clipboard :: proc(cw: ^Client_Window) {
	s := client_window_active_session(cw)
	if s == nil {
		return
	}
	next := !s.ui_snap.clipboard_enabled
	session_set_clipboard_enabled(s, next)
	cw.host.tab_bar_dirty = true
	client_window_update_title(cw)
}

client_window_schedule_active_resize :: proc(cw: ^Client_Window) {
	s := client_window_active_session(cw)
	if s == nil || s.lock_resolution {
		return
	}
	rw, rh, dsf := display.window_host_rdp_metrics(&cw.host, !s.profile.no_hidpi)
	session_send_resize(s, rw, rh, dsf)
}

client_window_sync_aspect_lock :: proc(cw: ^Client_Window, snap_size: bool) {
	if cw == nil {
		return
	}
	s := client_window_active_session(cw)
	if s != nil && s.lock_resolution {
		display.window_host_sync_aspect_lock(&cw.host, s.disp.width, s.disp.height, true, snap_size)
	} else {
		display.window_host_sync_aspect_lock(&cw.host, 0, 0, false, false)
	}
}

app_sync_session_focus :: proc(app: ^App) {
	if app == nil {
		return
	}
	for cw in app.windows {
		win_focused := (app.focused_window == nil || app.focused_window == cw)
		for s, i in cw.tabs {
			is_act := (i == cw.active_tab)
			if !s.ui_sent_valid || s.ui_sent_active != is_act || s.ui_sent_focused != win_focused {
				s.ui_sent_valid = true
				s.ui_sent_active = is_act
				s.ui_sent_focused = win_focused
				session_set_active_state(s, is_act, win_focused)
			}
		}
	}
}

client_window_set_active_tab :: proc(app: ^App, cw: ^Client_Window, idx: int) {
	if cw == nil || idx < 0 || idx >= len(cw.tabs) {
		return
	}
	if old := client_window_active_session(cw); old != nil && idx != cw.active_tab {
		session_release_keys(old)
		old.disp.is_active = false
	}
	cw.active_tab = idx
	if cur := client_window_active_session(cw); cur != nil {
		cur.disp.is_active = true
		cur.disp.dirty = true
		display.display_restore_cursor(&cur.disp)
	}
	cw.host.tab_bar_dirty = true
	cw.host.diag_dirty = true
	cw.aspect_snap_pending = false
	client_window_sync_aspect_lock(cw, true)
	client_window_update_title(cw)
	client_window_schedule_active_resize(cw)
	app_sync_session_focus(app)
}

app_sync_menu :: proc(app: ^App) {
	cw := app.focused_window if app.focused_window != nil else (app.windows[0] if len(app.windows) > 0 else nil)
	if cw == nil {
		return
	}
	s := client_window_active_session(cw)
	clip_on := s.ui_snap.clipboard_enabled if s != nil else true
	display.app_menu_sync_state(cw.host.diag_visible, clip_on, cw.host.fullscreen, cw.host.grabbed)
}

app_ensure_audio_init :: proc(app: ^App, want_audio: bool) {
	if want_audio && !app.audio_inited {
		app.audio_subsystem_ok = audio.subsystem_init(app.verbose)
		app.audio_inited = true
	}
}

app_ensure_font :: proc(app: ^App) {
	if !app.font_loaded {
		app.font = display.dialog_font_load()
		app.font_loaded = true
	}
}

app_create_window :: proc(app: ^App, title: string, rdp_w, rdp_h: int, sw_render: bool) -> (^Client_Window, bool) {
	app_ensure_font(app)
	host, ok := display.window_host_create(title, rdp_w, rdp_h, sw_render, &app.font, app.verbose)
	if !ok {
		return nil, false
	}
	cw := new(Client_Window)
	cw.host = host
	cw.tabs = make([dynamic]^Session, 0, 4)
	cw.active_tab = -1
	append(&app.windows, cw)
	app.focused_window = cw
	display.app_menu_install()
	app_sync_menu(app)
	return cw, true
}

app_is_focused_session :: proc(app: ^App, s: ^Session) -> bool {
	if app == nil || s == nil || !s.disp.is_active {
		return false
	}
	if app.focused_window != nil {
		return client_window_active_session(app.focused_window) == s
	}
	return true
}

app_destroy_window :: proc(app: ^App, win_idx: int) {
	if win_idx < 0 || win_idx >= len(app.windows) {
		return
	}
	cw := app.windows[win_idx]
	for s in cw.tabs {
		session_stop_and_destroy(s)
	}
	delete(cw.tabs)
	display.window_host_destroy(&cw.host)
	if app.focused_window == cw {
		app.focused_window = nil
	}
	free(cw)
	ordered_remove(&app.windows, win_idx)
	if app.focused_window == nil && len(app.windows) > 0 {
		app.focused_window = app.windows[0]
	}
	app_sync_session_focus(app)
}

app_close_tab :: proc(app: ^App, cw: ^Client_Window, tab_idx: int) {
	if cw == nil || tab_idx < 0 || tab_idx >= len(cw.tabs) {
		return
	}
	was_active := tab_idx == cw.active_tab
	old_active := cw.active_tab
	s := cw.tabs[tab_idx]
	session_stop_and_destroy(s)
	ordered_remove(&cw.tabs, tab_idx)

	if len(cw.tabs) == 0 {
		for w, wi in app.windows {
			if w == cw {
				app_destroy_window(app, wi)
				break
			}
		}
		if len(app.windows) == 0 {
			app.running = false
		}
		return
	}

	if !was_active {
		// Background tab closed: keep the active tab untouched (no focus/resize/aspect disruption).
		if tab_idx < old_active {
			cw.active_tab = max(old_active - 1, 0)
		}
		cw.host.tab_bar_dirty = true
		client_window_update_title(cw)
		return
	}

	next_idx := min(old_active, len(cw.tabs) - 1)
	cw.active_tab = -1
	client_window_set_active_tab(app, cw, next_idx)
}

app_detach_active_tab :: proc(app: ^App, src_win: ^Client_Window) {
	if src_win == nil || len(src_win.tabs) <= 1 {
		return
	}
	idx := src_win.active_tab
	if idx < 0 || idx >= len(src_win.tabs) {
		return
	}
	tab := src_win.tabs[idx]
	session_release_keys(tab)

	new_win, ok := app_create_window(app, fmt.tprintf("ordp - %s", tab.label), tab.disp.width, tab.disp.height, tab.profile.sw_render)
	if !ok {
		return
	}

	ordered_remove(&src_win.tabs, idx)
	display.display_attach_renderer(&tab.disp, new_win.host.renderer)
	append(&new_win.tabs, tab)
	client_window_set_active_tab(app, new_win, 0)

	// Activate remaining tab in source window.
	src_win.active_tab = -1
	client_window_set_active_tab(app, src_win, min(idx, len(src_win.tabs) - 1))
}

app_find_window_by_id :: proc(app: ^App, id: u32) -> ^Client_Window {
	if id == 0 {
		return app.focused_window if app.focused_window != nil else (app.windows[0] if len(app.windows) > 0 else nil)
	}
	for cw in app.windows {
		if u32(cw.host.window_id) == id {
			return cw
		}
	}
	return nil
}

// Keep existing RDP tabs rendered while a Connection / Connecting / Cert / About dialog is open.
// Each session's dedicated worker thread continues pumping network, audio, and reconnects autonomously.
app_tick_background :: proc(userdata: rawptr) {
	app := cast(^App)userdata
	if app == nil {
		return
	}
	for wi := len(app.windows) - 1; wi >= 0; wi -= 1 {
		cw := app.windows[wi]
		for ti := len(cw.tabs) - 1; ti >= 0; ti -= 1 {
			s := cw.tabs[ti]
			_ = session_drain_ui_events(s, app, cw)
			if !s.ui_snap.connected && s.ui_snap.graceful_close {
				was_last_tab := len(cw.tabs) == 1
				app_close_tab(app, cw, ti)
				if was_last_tab {
					break
				}
			} else if ti == cw.active_tab && s.ui_snap.reconnecting && s.ui_snap.reconnect_auto && !s.ui_snap.reconnect_in_flight {
				if time.tick_since(s.banner_last_tick) >= time.Second {
					s.banner_last_tick = time.tick_now()
					cw.host.banner_dirty = true
				}
			}
		}
		if wi < len(app.windows) && app.windows[wi] == cw {
			_ = app_present_window(cw)
		}
	}
}

// Route SDL events targeting any existing RDP window (mouse, keyboard, resize, focus, clipboard, tab clicks)
// so all open windows remain smooth and interactive even while a dialog or outbound connect is active.
app_dispatch_window_event :: proc(app: ^App, raw_ev: ^display.Raw_Event, allow_dialogs := true) {
	wid := display.event_window_id(raw_ev)
	cw := app_find_window_by_id(app, u32(wid))
	active := client_window_active_session(cw)
	active_disp := &active.disp if active != nil else nil
	host_ptr := &cw.host if cw != nil else nil
	if cw != nil {
		if raw_ev.type == .MOUSE_MOTION {
			display.window_host_tab_bar_on_motion(&cw.host, int(raw_ev.motion.x), int(raw_ev.motion.y), len(cw.tabs))
			if cw.host.menu_open {
				_ = display.window_host_menu_on_motion(&cw.host, int(raw_ev.motion.x), int(raw_ev.motion.y), len(cw.tabs))
			}
		} else if raw_ev.type == .WINDOW_MOUSE_LEAVE {
			display.window_host_clear_bar_hover(&cw.host)
		}
	}

	aev := display.translate_window_event(raw_ev, host_ptr, active_disp)
	switch aev.kind {
	case .None:

	case .Quit_All:
		app.running = false

	case .Window_Close:
		if cw != nil {
			for w, wi in app.windows {
				if w == cw {
					app_destroy_window(app, wi)
					break
				}
			}
			if allow_dialogs && len(app.windows) == 0 {
				app.running = false
			}
		}

	case .Window_Resized:
		if cw != nil {
			display.window_host_close_menu(&cw.host, active_disp)
			display.window_host_on_resize(&cw.host, aev.new_w, aev.new_h)
			if active != nil {
				vp_w, vp_h := display.window_host_viewport_pixels(&cw.host)
				display.display_set_viewport_pixels(&active.disp, vp_w, vp_h)
				active.disp.dirty = true
				if active.lock_resolution && !cw.host.fullscreen {
					cw.aspect_snap_pending = true
					cw.aspect_snap_at = time.tick_now()
				}
			}
			client_window_schedule_active_resize(cw)
		}

	case .Window_Focus_Gained:
		if cw != nil {
			app.focused_window = cw
			app_sync_session_focus(app)
			app_sync_menu(app)
			if active != nil {
				display.display_restore_cursor(&active.disp)
				session_sync_local_clipboard(active, app)
			}
		}

	case .Window_Focus_Lost:
		if cw != nil {
			display.window_host_close_menu(&cw.host, active_disp)
			display.window_host_clear_bar_hover(&cw.host)
		}
		if active != nil {
			session_release_keys(active)
		}
		if cw != nil && cw.host.fullscreen && cw.host.fs_bar_visible && !cw.host.fs_bar_pinned {
			cw.host.fs_bar_visible = false
			cw.host.hover_in_bar = false
			cw.host.tab_bar_dirty = true
			if active != nil {
				active.disp.dirty = true
			}
		}

	case .Clipboard_Update:
		target_win := app.focused_window if app.focused_window != nil else cw
		if s := client_window_active_session(target_win); s != nil {
			session_sync_local_clipboard(s, app)
		}

	case .Shortcut:
		if cw != nil {
			if active != nil {
				session_release_keys(active)
			}
			switch aev.shortcut {
			case .None:
			case .Toggle_Fullscreen:
				_, _ = display.window_host_toggle_fullscreen(&cw.host)
				if active != nil {
					active.disp.dirty = true
				}
				cw.aspect_snap_pending = false
				client_window_sync_aspect_lock(cw, !cw.host.fullscreen)
				client_window_schedule_active_resize(cw)
				app_sync_menu(app)
			case .Toggle_Grab:
				_ = display.window_host_toggle_grab(&cw.host)
				client_window_update_title(cw)
				app_sync_menu(app)
			case .Toggle_Clipboard:
				client_window_toggle_active_clipboard(cw)
				cw.host.diag_dirty = true
				app_sync_menu(app)
			case .Toggle_Diag:
				_ = display.window_host_toggle_diag(&cw.host, active_disp)
				app_sync_menu(app)
			case .New_Tab:
				if allow_dialogs {
					_ = app_open_interactive_connection(app, cw, config.profile_default(), true, false)
					app_sync_menu(app)
				}
			case .New_Window:
				if allow_dialogs {
					_ = app_open_interactive_connection(app, cw, config.profile_default(), true, true)
					app_sync_menu(app)
				}
			case .Detach_Tab:
				app_detach_active_tab(app, cw)
				app_sync_menu(app)
			case .Close_Tab:
				app_close_tab(app, cw, cw.active_tab)
				if !allow_dialogs && len(app.windows) == 0 {
					app.running = true
				}
				app_sync_menu(app)
			case .Prev_Tab:
				if len(cw.tabs) > 1 {
					client_window_set_active_tab(app, cw, (cw.active_tab + len(cw.tabs) - 1) % len(cw.tabs))
					app_sync_menu(app)
				}
			case .Next_Tab:
				if len(cw.tabs) > 1 {
					client_window_set_active_tab(app, cw, (cw.active_tab + 1) % len(cw.tabs))
					app_sync_menu(app)
				}
			case .Select_Tab:
				if aev.tab_index >= 0 && aev.tab_index < len(cw.tabs) {
					client_window_set_active_tab(app, cw, aev.tab_index)
					app_sync_menu(app)
				}
			}
		}

	case .Tab_Bar_Click:
		if cw != nil {
			hit := display.window_host_hit_test_tab_bar(&cw.host, aev.mouse_x, aev.mouse_y, len(cw.tabs), active_disp)
			switch hit.kind {
			case .None:
			case .Select_Tab:
				client_window_set_active_tab(app, cw, hit.tab_index)
				app_sync_menu(app)
			case .Close_Tab:
				target_idx := hit.tab_index if hit.tab_index >= 0 else cw.active_tab
				app_close_tab(app, cw, target_idx)
				if !allow_dialogs && len(app.windows) == 0 {
					app.running = true
				}
				app_sync_menu(app)
			case .Reconnect_Tab:
				if active != nil && active.ui_snap.reconnecting {
					session_trigger_reconnect(active)
					cw.host.banner_dirty = true
				}
			case .New_Tab:
				if allow_dialogs {
					if active != nil {
						session_release_keys(active)
					}
					_ = app_open_interactive_connection(app, cw, config.profile_default(), true, false)
					app_sync_menu(app)
				}
			case .New_Window:
				if allow_dialogs {
					if active != nil {
						session_release_keys(active)
					}
					_ = app_open_interactive_connection(app, cw, config.profile_default(), true, true)
					app_sync_menu(app)
				}
			case .Detach_Tab:
				app_detach_active_tab(app, cw)
				app_sync_menu(app)
			case .Toggle_Audio_Mute:
				if active != nil && !active.ui_snap.no_audio {
					session_set_audio_muted(active, !active.ui_snap.audio_muted)
					cw.host.tab_bar_dirty = true
					cw.host.diag_dirty = true
				}
			case .Toggle_Mic:
				if active != nil && active.ui_snap.mic_attached {
					session_set_mic_enabled(active, !active.ui_snap.mic_enabled)
					cw.host.tab_bar_dirty = true
					cw.host.diag_dirty = true
				}
			case .Toggle_Grab:
				_ = display.window_host_toggle_grab(&cw.host)
				client_window_update_title(cw)
				app_sync_menu(app)
			case .Toggle_Diag:
				_ = display.window_host_toggle_diag(&cw.host, active_disp)
				app_sync_menu(app)
			case .Toggle_Pin:
				_ = display.window_host_toggle_pin(&cw.host)
			case .Toggle_Clipboard:
				client_window_toggle_active_clipboard(cw)
				cw.host.diag_dirty = true
				app_sync_menu(app)
			case .Toggle_Lock_Resolution:
				if active != nil {
					active.lock_resolution = !active.lock_resolution
					if !active.lock_resolution {
						client_window_schedule_active_resize(cw)
					}
					cw.aspect_snap_pending = false
					client_window_sync_aspect_lock(cw, true)
					active.disp.dirty = true
					cw.host.tab_bar_dirty = true
					cw.host.menu_dirty = true
					cw.host.diag_dirty = true
				}
			case .Toggle_Fullscreen:
				_, _ = display.window_host_toggle_fullscreen(&cw.host)
				if active != nil {
					active.disp.dirty = true
				}
				cw.aspect_snap_pending = false
				client_window_sync_aspect_lock(cw, !cw.host.fullscreen)
				client_window_schedule_active_resize(cw)
				app_sync_menu(app)
			case .Show_About:
				if allow_dialogs {
					if active != nil {
						session_release_keys(active)
					}
					display.show_about_dialog(&app.font, app_tick_background, app, app_handle_modal_bg_event)
				}
			}
		}

	case .RDP_Packet:
		if active != nil && active.ui_snap.finalized && active.ui_snap.connected && len(aev.packet) > 0 {
			session_send_input(active, aev.packet, raw_ev.type == .MOUSE_MOTION)
		}
	}
}

app_handle_modal_bg_event :: proc(userdata: rawptr, ev: ^display.Raw_Event) {
	app := cast(^App)userdata
	if app == nil || ev == nil || len(app.windows) == 0 {
		return
	}
	app_dispatch_window_event(app, ev, allow_dialogs = false)
}

app_build_diag_snapshot :: proc(cw: ^Client_Window, s: ^Session) -> display.Diag_Snapshot {
	snap := &s.ui_snap
	port := s.profile.port if s.profile.port != 0 else 3389
	host_port := fmt.tprintf("%s:%d", s.profile.host, port)
	tls_info := snap.tls_info if len(snap.tls_info) > 0 else "Standard RDP"

	rdp_scale := snap.desktop_scale if snap.desktop_scale >= 100 else 100
	rdp_res := fmt.tprintf("%dx%d @ %d%%", s.disp.width, s.disp.height, rdp_scale)

	density := display.window_host_pixel_density(&cw.host)
	lw, lh := display.window_host_rdp_size(&cw.host)
	px_w, px_h, _ := display.window_host_rdp_metrics(&cw.host, true)
	win_res: string
	when ODIN_OS == .Darwin {
		if density > 1.05 {
			win_res = fmt.tprintf("%dx%d → %dx%d (Retina %.1fx)", lw, lh, px_w, px_h, density)
		} else {
			win_res = fmt.tprintf("%dx%d → %dx%d (%.1fx)", lw, lh, px_w, px_h, density)
		}
	} else {
		win_res = fmt.tprintf("%dx%d → %dx%d (%.1fx)", lw, lh, px_w, px_h, density)
	}

	codec_base := s.disp.last_gfx_codec if len(s.disp.last_gfx_codec) > 0 else "FastPath"
	gfx_codec := codec_base
	if s.disp.has_video_frame {
		fmt_str := "NV12"
		switch s.disp.last_frame_format {
		case .NV12:    fmt_str = "NV12"
		case .YUV420P: fmt_str = "YUV420P"
		case .BGRA32:  fmt_str = "BGRA32"
		}
		gfx_codec = fmt.tprintf("%s (%s)", codec_base, fmt_str)
	}

	dec_name := s.disp.video_decoder.backend_name if len(s.disp.video_decoder.backend_name) > 0 else "Disabled"
	dec_is_hw := strings.contains(dec_name, "(HW)")

	bw_str := fmt.tprintf("%.1f KB/s", snap.diag_kbps)
	if snap.diag_kbps >= 1024.0 {
		bw_str = fmt.tprintf("%.2f MB/s", snap.diag_kbps / 1024.0)
	}
	perf_line := fmt.tprintf("%.1f fps | %s | %.1f ms", snap.diag_fps, bw_str, s.diag_last_tick_ms)

	audio_state := "Audio:OFF"
	audio_on := false
	if !snap.no_audio {
		if snap.audio_muted {
			audio_state = "Audio:MUTE"
		} else if snap.audio_negotiated {
			audio_state = "Audio:DVC" if snap.audio_via_dvc else "Audio:SVC"
			audio_on = true
		} else {
			audio_state = "Audio:WAIT"
		}
	}

	return display.Diag_Snapshot {
		host_port     = host_port,
		tls_info      = tls_info,
		renderer_name = cw.host.renderer_name,
		rdp_res       = rdp_res,
		win_res       = win_res,
		gfx_codec     = gfx_codec,
		decoder_name  = dec_name,
		decoder_is_hw = dec_is_hw,
		perf_line     = perf_line,
		frames_total  = snap.frames_decoded,
		audio_state   = audio_state,
		audio_on      = audio_on,
		clipboard_on  = snap.clipboard_enabled,
		hidpi_on      = !s.profile.no_hidpi,
		disp_ready    = snap.disp_caps_ready,
		grab_on       = cw.host.grabbed,
		fullscreen_on = cw.host.fullscreen,
	}
}

ARC_MAX_AUTO_RETRIES :: 5

app_present_window :: proc(cw: ^Client_Window) -> bool {
	tab_infos := make([]display.Tab_Info, len(cw.tabs), context.temp_allocator)
	for s, i in cw.tabs {
		snap := &s.ui_snap
		tab_infos[i] = display.Tab_Info {
			label             = s.label,
			connected         = snap.connected,
			clipboard_enabled = snap.clipboard_enabled,
			audio_muted       = snap.no_audio || snap.audio_muted,
			mic_available     = snap.mic_attached,
			mic_enabled       = snap.mic_attached && snap.mic_enabled,
			lock_resolution   = s.lock_resolution,
		}
	}
	active := client_window_active_session(cw)
	active_disp := &active.disp if active != nil else nil
	diag_ptr: ^display.Diag_Snapshot = nil
	diag_snap: display.Diag_Snapshot
	if cw.host.diag_visible && active != nil {
		if cw.host.diag_dirty || cw.host.diag_tex == nil || !cw.host.diag_has_hash || time.tick_since(active.diag_last_refresh) >= 500 * time.Millisecond {
			active.diag_last_refresh = time.tick_now()
			diag_snap = app_build_diag_snapshot(cw, active)
			h := display.diag_snapshot_hash(&diag_snap)
			if !cw.host.diag_has_hash || h != cw.host.diag_last_hash {
				cw.host.diag_last_hash = h
				cw.host.diag_has_hash = true
				cw.host.diag_dirty = true
			}
			diag_ptr = &diag_snap
		}
	}
	banner_ptr: ^display.Reconnect_Banner_Info = nil
	banner_info: display.Reconnect_Banner_Info
	if active != nil && active.ui_snap.reconnecting {
		snap := &active.ui_snap
		reason := snap.disconnect_reason if len(snap.disconnect_reason) > 0 else "Connection lost"
		msg: string
		if snap.reconnect_in_flight {
			msg = fmt.tprintf("%s — reconnecting (%d/%d)...", reason, snap.reconnect_attempt + 1, ARC_MAX_AUTO_RETRIES)
		} else if snap.reconnect_auto && snap.reconnect_attempt < ARC_MAX_AUTO_RETRIES {
			rem_s := int(time.duration_seconds(time.tick_diff(time.tick_now(), snap.reconnect_next_at))) + 1
			if rem_s < 1 {
				msg = fmt.tprintf("%s — reconnecting (%d/%d)...", reason, snap.reconnect_attempt + 1, ARC_MAX_AUTO_RETRIES)
			} else {
				msg = fmt.tprintf("%s — retrying in %ds (%d/%d)", reason, rem_s, snap.reconnect_attempt + 1, ARC_MAX_AUTO_RETRIES)
			}
		} else {
			msg = fmt.tprintf("%s — click Reconnect to try again", reason)
		}
		banner_info = display.Reconnect_Banner_Info{visible = true, message = msg}
		banner_ptr = &banner_info
	}
	return display.window_host_present(&cw.host, active_disp, tab_infos, cw.active_tab, diag_ptr, banner_ptr)
}

// Asynchronous outbound connection job so DNS, TCP connect, TLS, CredSSP, and RDP handshakes
// never block the main SDL UI loop or stutter mouse/keyboard events in other open RDP windows.
Cert_Approval_Slot :: struct {
	mu:       sync.Mutex,
	cond:     sync.Cond,
	pending:  bool,
	resolved: bool,
	accepted: bool,
	info:     display.Cert_Prompt_Info, // Heap-cloned strings owned while pending
}

Connect_Job :: struct {
	app:          ^App,
	alloc:        mem.Allocator,
	prof:         config.Profile,
	pw_copy:      []u8,
	existing_pin: string,
	init_density: f32,
	verbose:      bool,
	cancel_flag:  bool,
	done:         bool,
	cert_slot:    Cert_Approval_Slot,
	// Output fields written by worker before setting done = true
	session:      ^Session,
	ok:           bool,
	auth_failed:  bool,
	err_msg:      string,
	new_pin_sha:  string,
}

@(private)
cert_prompt_info_clone :: proc(info: display.Cert_Prompt_Info, allocator := context.allocator) -> display.Cert_Prompt_Info {
	return display.Cert_Prompt_Info {
		host          = strings.clone(info.host, allocator),
		port          = info.port,
		subject       = strings.clone(info.subject, allocator),
		issuer        = strings.clone(info.issuer, allocator),
		verify_error  = strings.clone(info.verify_error, allocator),
		sha256_colon  = strings.clone(info.sha256_colon, allocator),
		pinned_sha256 = strings.clone(info.pinned_sha256, allocator),
	}
}

@(private)
cert_prompt_info_destroy :: proc(info: ^display.Cert_Prompt_Info, allocator := context.allocator) {
	delete(info.host, allocator)
	delete(info.subject, allocator)
	delete(info.issuer, allocator)
	delete(info.verify_error, allocator)
	delete(info.sha256_colon, allocator)
	delete(info.pinned_sha256, allocator)
	info^ = {}
}

@(private)
connect_job_verify_cert_cb :: proc(userdata: rawptr, info: display.Cert_Prompt_Info) -> bool {
	job := cast(^Connect_Job)userdata
	if job == nil {
		return false
	}
	sync.mutex_lock(&job.cert_slot.mu)
	job.cert_slot.info = cert_prompt_info_clone(info, job.alloc)
	job.cert_slot.pending = true
	job.cert_slot.resolved = false
	job.cert_slot.accepted = false
	display.wake_ui_loop()

	for !job.cert_slot.resolved && !sync.atomic_load(&job.cancel_flag) {
		_ = sync.cond_wait_with_timeout(&job.cert_slot.cond, &job.cert_slot.mu, 50 * time.Millisecond)
	}
	accepted := job.cert_slot.accepted && !sync.atomic_load(&job.cancel_flag)
	job.cert_slot.pending = false
	job.cert_slot.resolved = false
	cert_prompt_info_destroy(&job.cert_slot.info, job.alloc)
	sync.mutex_unlock(&job.cert_slot.mu)
	return accepted
}

@(private)
connect_job_worker_proc :: proc(raw: rawptr) {
	job := cast(^Connect_Job)raw
	if job == nil {
		return
	}
	context.allocator = job.alloc if job.alloc.procedure != nil else context.allocator
	defer {
		if len(job.pw_copy) > 0 {
			mem.zero_slice(job.pw_copy)
			delete(job.pw_copy)
			job.pw_copy = nil
		}
		free_all(context.temp_allocator)
		sync.atomic_store(&job.done, true)
		display.wake_ui_loop()
	}

	pw_str := string(job.pw_copy)
	s, ok, auth_failed, err_msg, new_pin := session_connect(
		job.prof,
		pw_str,
		job.verbose,
		job.init_density,
		existing_pin = job.existing_pin,
		cert_verify_cb = connect_job_verify_cert_cb,
		cert_verify_data = rawptr(job),
		cancel_flag = &job.cancel_flag,
	)
	job.session = s
	job.ok = ok
	job.auth_failed = auth_failed
	if len(err_msg) > 0 {
		job.err_msg = strings.clone(err_msg)
	}
	job.new_pin_sha = new_pin
}

@(private)
connect_job_is_done :: proc(userdata: rawptr) -> bool {
	job := cast(^Connect_Job)userdata
	return job == nil || sync.atomic_load(&job.done)
}

@(private)
connect_job_on_tick :: proc(userdata: rawptr) {
	job := cast(^Connect_Job)userdata
	if job == nil {
		return
	}
	if job.app != nil && len(job.app.windows) > 0 {
		app_tick_background(rawptr(job.app))
	}

	// If the background handshake needs user TLS certificate trust approval, prompt on the main thread.
	need_prompt := false
	info_copy: display.Cert_Prompt_Info
	sync.mutex_lock(&job.cert_slot.mu)
	if job.cert_slot.pending && !job.cert_slot.resolved {
		info_copy = cert_prompt_info_clone(job.cert_slot.info, context.allocator)
		need_prompt = true
	}
	sync.mutex_unlock(&job.cert_slot.mu)

	if need_prompt {
		defer cert_prompt_info_destroy(&info_copy, context.allocator)
		app := job.app
		accepted := display.prompt_certificate_trust(
			info_copy,
			shared_font = &app.font if (app != nil && app.font_loaded) else nil,
			on_tick = app_tick_background if (app != nil && len(app.windows) > 0) else nil,
			on_tick_data = rawptr(app),
			on_other_event = app_handle_modal_bg_event if (app != nil && len(app.windows) > 0) else nil,
			verbose = job.verbose,
		)
		sync.mutex_lock(&job.cert_slot.mu)
		job.cert_slot.accepted = accepted
		job.cert_slot.resolved = true
		sync.cond_signal(&job.cert_slot.cond)
		sync.mutex_unlock(&job.cert_slot.mu)
	}
}

@(private)
connect_job_on_other_event :: proc(userdata: rawptr, ev: ^display.Raw_Event) {
	job := cast(^Connect_Job)userdata
	if job == nil || job.app == nil {
		return
	}
	app_handle_modal_bg_event(rawptr(job.app), ev)
}

@(private)
cli_verify_cert_cb :: proc(userdata: rawptr, info: display.Cert_Prompt_Info) -> bool {
	app := cast(^App)userdata
	return display.prompt_certificate_trust(
		info,
		shared_font = &app.font if (app != nil && app.font_loaded) else nil,
		verbose = app.verbose if app != nil else false,
	)
}

// Open a new connection interactively (with profile picker) and attach it as a tab or separate window.
// Outbound connection establishment runs on a background thread while existing RDP windows remain
// fully interactive (zero mouse/keyboard stutter).
app_open_interactive_connection :: proc(
	app: ^App,
	target_win: ^Client_Window,
	initial: config.Profile,
	show_profile_list: bool,
	default_new_win: bool,
) -> bool {
	seed := config.profile_clone(initial)
	defer config.profile_destroy(&seed)
	err_msg := ""
	defer if len(err_msg) > 0 { delete(err_msg) }

	window_still_alive :: proc(app: ^App, target: ^Client_Window) -> bool {
		if target == nil {
			return false
		}
		for w in app.windows {
			if w == target {
				return true
			}
		}
		return false
	}

	for {
		target_alive := window_still_alive(app, target_win)
		pr := display.prompt_connection(
			&app.store,
			seed,
			show_profile_list = show_profile_list,
			default_new_window = default_new_win,
			allow_new_window_btn = target_alive,
			error_msg = err_msg,
			shared_font = &app.font if app.font_loaded else nil,
			on_tick = app_tick_background if len(app.windows) > 0 else nil,
			on_tick_data = rawptr(app),
			on_other_event = app_handle_modal_bg_event if len(app.windows) > 0 else nil,
			verbose = app.verbose,
		)
		if !pr.accepted {
			return false
		}

		pw_owned := pr.password
		target_alive = window_still_alive(app, target_win)
		init_density: f32 = display.window_host_pixel_density(&target_win.host) if target_alive else (pr.display_density if pr.display_density > 0.5 else display.query_primary_display_density())

		port := pr.profile.port if pr.profile.port != 0 else 3389
		pin_str, has_pin := config.store_find_cert_pin(&app.store, pr.profile.host, port)

		job := Connect_Job {
			app          = app,
			alloc        = context.allocator,
			prof         = config.profile_clone(pr.profile),
			pw_copy      = slice.clone(pw_owned),
			existing_pin = strings.clone(pin_str) if has_pin else "",
			init_density = init_density,
			verbose      = app.verbose,
		}
		if len(pw_owned) > 0 {
			mem.zero_slice(pw_owned)
			delete(pw_owned)
		}

		th := thread.create_and_start_with_data(&job, connect_job_worker_proc)
		cancelled := false
		if th != nil {
			cancelled = display.show_connecting_dialog(
				job.prof.host,
				port,
				shared_font = &app.font if app.font_loaded else nil,
				is_done = connect_job_is_done,
				on_tick = connect_job_on_tick,
				on_tick_data = rawptr(&job),
				on_other_event = connect_job_on_other_event,
			)
			if cancelled {
				sync.atomic_store(&job.cancel_flag, true)
				sync.mutex_lock(&job.cert_slot.mu)
				sync.cond_signal(&job.cert_slot.cond)
				sync.mutex_unlock(&job.cert_slot.mu)
			}
			thread.join(th)
			thread.destroy(th)
		} else {
			// Fallback if thread creation failed
			connect_job_worker_proc(&job)
		}

		s := job.session
		ok := job.ok && !cancelled && s != nil
		conn_err := job.err_msg
		new_pin := job.new_pin_sha
		config.profile_destroy(&job.prof)
		if len(job.existing_pin) > 0 {
			delete(job.existing_pin)
		}
		if len(job.pw_copy) > 0 {
			mem.zero_slice(job.pw_copy)
			delete(job.pw_copy)
		}

		if len(new_pin) > 0 {
			if !cancelled {
				config.store_pin_cert(&app.store, pr.profile, new_pin)
				_ = config.store_save(&app.store)
				fmt.printf("[tls] (%s) certificate pinned to %s\n", pr.profile.host, app.store.path)
			}
			delete(new_pin)
		}

		if cancelled && s != nil {
			session_stop_and_destroy(s)
			s = nil
		}

		if !ok {
			if len(err_msg) > 0 {
				delete(err_msg)
			}
			if cancelled {
				err_msg = strings.clone("Connection cancelled.")
			} else {
				err_msg = strings.clone(conn_err if len(conn_err) > 0 else "Connection failed.")
			}
			if len(conn_err) > 0 {
				delete(conn_err)
			}
			free_all(context.temp_allocator)
			config.profile_destroy(&seed)
			seed = pr.profile
			continue
		}
		if len(conn_err) > 0 {
			delete(conn_err)
		}
		free_all(context.temp_allocator)

		// Save/update profile options + any pinned cert on successful login (password is never saved).
		config.store_upsert(&app.store, s.profile)
		_ = config.store_save(&app.store)
		config.profile_destroy(&pr.profile)

		app_ensure_audio_init(app, !s.no_audio || s.mic_attached)

		dest_win := target_win if window_still_alive(app, target_win) else nil
		if dest_win == nil || pr.open_in_new {
			new_win, win_ok := app_create_window(app, fmt.tprintf("ordp - %s", s.label), s.profile.width, s.profile.height, s.profile.sw_render)
			if !win_ok {
				session_stop_and_destroy(s)
				return false
			}
			dest_win = new_win
		}

		session_init_display(s, dest_win, true)
		session_start_worker(s, app.audio_subsystem_ok, true, app.focused_window == nil || app.focused_window == dest_win, app.clipboard_ttl)
		append(&dest_win.tabs, s)
		client_window_set_active_tab(app, dest_win, len(dest_win.tabs) - 1)
		return true
	}
}

// ============================================================================
// CLI Parsing & Entry Point
// ============================================================================

print_usage :: proc() {
	fmt.println("Usage: ordp [host[:port] | profile] [username] [options]")
	fmt.println("Options:")
	fmt.println("  -u, --username <user>         Username (overrides saved profile)")
	fmt.println("  -p, --password-file <path>    Read password from file (or set ORDP_PASSWD)")
	fmt.println("  -d, --domain <domain>         Windows domain")
	fmt.println("  -s, --size <WxH>              Initial desktop size (default 1280x720)")
	fmt.println("      --profile <name>          Load/save named profile in ~/.config/ordp/conns.conf")
	fmt.println("      --list-profiles           List saved connections from ~/.config/ordp/conns.conf and exit")
	fmt.println("      --hwaccel <mode>          H.264 decoder: auto|videotoolbox|cuvid|qsv|v4l2m2m|none")
	fmt.println("      --sw-render               Use SDL3 software renderer (lower RSS on Linux)")
	fmt.println("      --no-audio                Disable RDP audio playback redirection")
	fmt.println("      --mic                     Attach RDP microphone redirection (starts muted)")
	fmt.println("      --drive [name=]/path      Share a local folder as an RDP drive (repeatable, max 8)")
	fmt.println("      --no-clipboard            Start with shared clipboard blocked (toggle live with Ctrl+Alt+C)")
	fmt.println("      --clipboard-ttl <dur>     Auto-clear transferred clipboard after TTL (default: 10m; 0 disables)")
	fmt.println("      --no-hidpi                Disable Retina/HiDPI remote scaling (render 1x logical size)")
	fmt.println("      --hidpi                   Enable Retina/HiDPI remote scaling (overrides saved profile)")
	fmt.println("      --pq-tunnel               Wrap RDP inside an outer PQ-TLS 1.3 tunnel (for ordpd Windows proxy)")
	fmt.println("  -v, --verbose                 Verbose protocol & performance logging")
	fmt.println("Shortcuts: Ctrl+Alt+Enter/Cmd+Ctrl+F (fullscreen), Ctrl+Alt+G (grab), Ctrl+Alt+C (clipboard),")
	fmt.println("           Ctrl+Alt+I (diagnostics), Ctrl+Alt+T (new tab), Ctrl+Alt+N (new window),")
	fmt.println("           Ctrl+Alt+D (detach tab), Ctrl+Alt+W (close tab), Ctrl+Alt+1..9/Left/Right (tabs)")
}

try_load_password :: proc(password_file: string, allocator := context.allocator) -> (password: string, owned: []u8, found: bool, fatal: bool) {
	if len(password_file) > 0 {
		raw, err := os.read_entire_file(password_file, allocator)
		if err != nil {
			fmt.eprintf("[ordp] failed to read password file '%s': %v\n", password_file, err)
			return "", nil, false, true
		}
		trimmed := string(raw)
		if strings.has_suffix(trimmed, "\r\n") {
			trimmed = trimmed[:len(trimmed) - 2]
		} else if strings.has_suffix(trimmed, "\n") {
			trimmed = trimmed[:len(trimmed) - 1]
		}
		return trimmed, raw, true, false
	}

	env_pw, ok := os.lookup_env("ORDP_PASSWD", allocator)
	if !ok {
		return "", nil, false, false
	}
	return env_pw, transmute([]u8)env_pw, true, false
}

parse_cli_host_port :: proc(raw: string) -> (host: string, port: u16, has_port: bool) {
	host = raw
	port = 3389
	if strings.has_prefix(raw, "[") {
		if rb := strings.index_byte(raw, ']'); rb > 1 {
			host = raw[1:rb]
			rest := raw[rb + 1:]
			if strings.has_prefix(rest, ":") {
				if p, ok := strconv.parse_int(rest[1:]); ok && p > 0 && p <= 65535 {
					return host, u16(p), true
				}
			}
		}
		return host, port, false
	}
	if colon := strings.last_index_byte(raw, ':'); colon > 0 && strings.index_byte(raw, ':') == colon {
		if p, ok := strconv.parse_int(raw[colon + 1:]); ok && p > 0 && p <= 65535 {
			return raw[:colon], u16(p), true
		}
	}
	return host, port, false
}

main :: proc() {
	when ODIN_OS == .Darwin || ODIN_OS == .Linux {
		// Ignore SIGPIPE so closing or writing to a dropped TLS socket never terminates the client.
		_ = posix.signal(.SIGPIPE, cast(proc "c" (posix.Signal))posix.SIG_IGN)
	}
	positional := make([dynamic]string, 0, 4, context.temp_allocator)
	profile_flag := ""
	username_flag := ""
	password_file := ""
	domain_flag := ""
	size_flag := ""
	hwaccel_flag := ""
	sw_render_set := false
	sw_render_flag := false
	no_audio_set := false
	no_audio_flag := false
	enable_mic_set := false
	enable_mic_flag := false
	cli_drives := make([dynamic]config.Shared_Drive, 0, config.MAX_SHARED_DRIVES, context.temp_allocator)
	no_clipboard_set := false
	no_clipboard_flag := false
	clipboard_ttl := cliprdr.DEFAULT_CLIPBOARD_TTL
	no_hidpi_set := false
	no_hidpi_flag := false
	pq_tunnel_set := false
	pq_tunnel_flag := false
	list_profiles := false
	verbose := false

	for i := 1; i < len(os.args); i += 1 {
		arg := os.args[i]
		if arg == "-h" || arg == "--help" {
			print_usage()
			os.exit(0)
		} else if arg == "-v" || arg == "--verbose" {
			verbose = true
		} else if arg == "--list-profiles" {
			list_profiles = true
		} else if arg == "--sw-render" {
			sw_render_set = true
			sw_render_flag = true
		} else if arg == "--no-audio" {
			no_audio_set = true
			no_audio_flag = true
		} else if arg == "--mic" {
			enable_mic_set = true
			enable_mic_flag = true
		} else if arg == "--no-mic" {
			enable_mic_set = true
			enable_mic_flag = false
		} else if arg == "--drive" {
			if i + 1 >= len(os.args) {
				fmt.eprintln("[ordp] missing value after --drive")
				os.exit(1)
			}
			i += 1
			spec := os.args[i]
			if len(cli_drives) < config.MAX_SHARED_DRIVES && len(spec) > 0 {
				if eq := strings.index_byte(spec, '='); eq > 0 {
					append(&cli_drives, config.Shared_Drive{name = spec[:eq], path = spec[eq + 1:]})
				} else {
					append(&cli_drives, config.Shared_Drive{name = config.drive_name_from_path(spec, context.temp_allocator), path = spec})
				}
			}
		} else if arg == "--no-clipboard" {
			no_clipboard_set = true
			no_clipboard_flag = true
		} else if arg == "--clipboard-ttl" {
			if i + 1 >= len(os.args) {
				fmt.eprintln("[ordp] missing value after --clipboard-ttl")
				os.exit(1)
			}
			i += 1
			ttl, tok := cliprdr.parse_ttl_duration(os.args[i])
			if !tok {
				fmt.eprintf("[ordp] invalid --clipboard-ttl: %s (expected e.g. 10m, 300s, 0)\n", os.args[i])
				os.exit(1)
			}
			clipboard_ttl = ttl
		} else if strings.has_prefix(arg, "--clipboard-ttl=") {
			spec := arg[len("--clipboard-ttl="):]
			ttl, tok := cliprdr.parse_ttl_duration(spec)
			if !tok {
				fmt.eprintf("[ordp] invalid --clipboard-ttl: %s (expected e.g. 10m, 300s, 0)\n", spec)
				os.exit(1)
			}
			clipboard_ttl = ttl
		} else if arg == "--no-hidpi" {
			no_hidpi_set = true
			no_hidpi_flag = true
		} else if arg == "--hidpi" {
			no_hidpi_set = true
			no_hidpi_flag = false
		} else if arg == "--pq-tunnel" {
			pq_tunnel_set = true
			pq_tunnel_flag = true
		} else if arg == "--no-pq-tunnel" {
			pq_tunnel_set = true
			pq_tunnel_flag = false
		} else if arg == "--profile" || arg == "--name" {
			if i + 1 >= len(os.args) {
				fmt.eprintln("[ordp] missing value after --profile")
				os.exit(1)
			}
			i += 1
			profile_flag = os.args[i]
		} else if strings.has_prefix(arg, "--profile=") {
			profile_flag = arg[len("--profile="):]
		} else if strings.has_prefix(arg, "--name=") {
			profile_flag = arg[len("--name="):]
		} else if arg == "-u" || arg == "--username" {
			if i + 1 >= len(os.args) {
				fmt.eprintln("[ordp] missing value after --username")
				os.exit(1)
			}
			i += 1
			username_flag = os.args[i]
		} else if strings.has_prefix(arg, "--username=") {
			username_flag = arg[len("--username="):]
		} else if arg == "--hwaccel" {
			if i + 1 >= len(os.args) {
				fmt.eprintln("[ordp] missing value after --hwaccel")
				os.exit(1)
			}
			i += 1
			hwaccel_flag = os.args[i]
		} else if strings.has_prefix(arg, "--hwaccel=") {
			hwaccel_flag = arg[len("--hwaccel="):]
		} else if arg == "-p" || arg == "--password-file" {
			if i + 1 >= len(os.args) {
				fmt.eprintln("[ordp] missing path after --password-file")
				os.exit(1)
			}
			i += 1
			password_file = os.args[i]
		} else if strings.has_prefix(arg, "--password-file=") {
			password_file = arg[len("--password-file="):]
		} else if arg == "-d" || arg == "--domain" {
			if i + 1 >= len(os.args) {
				fmt.eprintln("[ordp] missing value after --domain")
				os.exit(1)
			}
			i += 1
			domain_flag = os.args[i]
		} else if strings.has_prefix(arg, "--domain=") {
			domain_flag = arg[len("--domain="):]
		} else if arg == "-s" || arg == "--size" {
			if i + 1 >= len(os.args) {
				fmt.eprintln("[ordp] missing value after --size")
				os.exit(1)
			}
			i += 1
			size_flag = os.args[i]
		} else if strings.has_prefix(arg, "--size=") {
			size_flag = arg[len("--size="):]
		} else if strings.has_prefix(arg, "-") {
			fmt.eprintf("[ordp] unknown option: %s\n", arg)
			print_usage()
			os.exit(1)
		} else {
			append(&positional, arg)
		}
	}

	app := App {
		store         = config.store_init(),
		windows       = make([dynamic]^Client_Window, 0, 4),
		clipboard_ttl = clipboard_ttl,
		verbose       = verbose,
		running       = true,
	}
	_ = config.store_load(&app.store)
	defer {
		for len(app.windows) > 0 {
			app_destroy_window(&app, len(app.windows) - 1)
		}
		delete(app.windows)
		if app.audio_inited && app.audio_subsystem_ok {
			audio.subsystem_quit()
		}
		if app.font_loaded {
			display.dialog_font_destroy(&app.font)
		}
		config.store_destroy(&app.store)
		display.sdl_video_shutdown()
	}

	if list_profiles {
		if len(app.store.profiles) == 0 {
			fmt.printf("No saved connections (%s)\n", app.store.path)
			os.exit(0)
		}
		fmt.printf("Saved connections (%s):\n", app.store.path)
		for p in app.store.profiles {
			pin_tag := "pinned" if len(p.cert_sha256) > 0 else "unpinned"
			fmt.printf("  %-18s %s:%d  user=%s  %dx%d  sw=%v  audio=%v  clip=%v  cert=%s\n",
				p.name, p.host, p.port, p.username, p.width, p.height, p.sw_render, !p.no_audio, !p.no_clipboard, pin_tag)
		}
		os.exit(0)
	}

	// Build initial connection profile from saved profile store + CLI overrides.
	prof := config.profile_default()
	lookup_key := profile_flag if len(profile_flag) > 0 else (positional[0] if len(positional) >= 1 else "")
	matched_saved := false
	if len(lookup_key) > 0 {
		if saved, _, ok := config.store_find(&app.store, lookup_key); ok {
			prof = config.profile_clone(saved, context.temp_allocator)
			matched_saved = true
		}
	}

	if len(positional) >= 1 && !matched_saved {
		h, p, _ := parse_cli_host_port(positional[0])
		prof.host = h
		prof.port = p
		prof.name = profile_flag if len(profile_flag) > 0 else h
	} else if len(profile_flag) > 0 {
		prof.name = profile_flag
	}
	if len(username_flag) > 0 {
		prof.username = username_flag
	} else if len(positional) >= 2 {
		prof.username = positional[1]
	}
	if len(domain_flag) > 0 {
		prof.domain = domain_flag
	} else if len(positional) >= 3 {
		prof.domain = positional[2]
	}
	if len(size_flag) == 0 && len(positional) >= 4 {
		size_flag = positional[3]
	}
	if len(size_flag) > 0 {
		if x_idx := strings.index_byte(size_flag, 'x'); x_idx > 0 {
			w, ok1 := strconv.parse_int(size_flag[:x_idx])
			h, ok2 := strconv.parse_int(size_flag[x_idx + 1:])
			if ok1 && ok2 && w >= 320 && h >= 200 {
				prof.width = w
				prof.height = h
			}
		}
	}
	if len(hwaccel_flag) > 0 {
		prof.hwaccel = hwaccel_flag
	}
	if sw_render_set {
		prof.sw_render = sw_render_flag
	}
	if no_audio_set {
		prof.no_audio = no_audio_flag
	}
	if enable_mic_set {
		prof.enable_mic = enable_mic_flag
	}
	if len(cli_drives) > 0 {
		for d in cli_drives {
			if len(prof.drives) >= config.MAX_SHARED_DRIVES {
				break
			}
			if prof.drives == nil {
				prof.drives = make([dynamic]config.Shared_Drive, 0, config.MAX_SHARED_DRIVES, context.temp_allocator)
			}
			append(&prof.drives, d)
		}
	}
	if no_clipboard_set {
		prof.no_clipboard = no_clipboard_flag
	}
	if no_hidpi_set {
		prof.no_hidpi = no_hidpi_flag
	}
	if pq_tunnel_set {
		prof.pq_tunnel = pq_tunnel_flag
	}

	password, pw_owned, has_pw, pw_fatal := try_load_password(password_file)
	if pw_fatal {
		os.exit(1)
	}
	defer wipe_password(&pw_owned, &password)

	// Own all profile strings on the heap so temp-allocator resets inside modal dialogs cannot invalidate them.
	prof_owned := config.profile_clone(prof)
	defer config.profile_destroy(&prof_owned)

	// Decide initial launch flow:
	// - No host given -> open Profile Picker / New Connection dialog.
	// - Host given, username or password missing -> open quick Sign-in dialog.
	// - Host + username + password supplied -> connect non-interactively straight away.
	if len(prof_owned.host) == 0 {
		if !app_open_interactive_connection(&app, nil, prof_owned, true, false) {
			os.exit(0)
		}
	} else if len(prof_owned.username) == 0 || !has_pw {
		if !app_open_interactive_connection(&app, nil, prof_owned, false, false) {
			os.exit(0)
		}
	} else {
		cli_port := prof_owned.port if prof_owned.port != 0 else 3389
		cli_pin, _ := config.store_find_cert_pin(&app.store, prof_owned.host, cli_port)
		s, ok, _, err_msg, new_pin := session_connect(
			prof_owned,
			password,
			app.verbose,
			display.query_primary_display_density(),
			existing_pin = cli_pin,
			cert_verify_cb = cli_verify_cert_cb,
			cert_verify_data = rawptr(&app),
		)
		wipe_password(&pw_owned, &password)
		if len(new_pin) > 0 {
			config.store_pin_cert(&app.store, prof_owned, new_pin)
			_ = config.store_save(&app.store)
			fmt.printf("[tls] (%s) certificate pinned to %s\n", prof_owned.host, app.store.path)
			delete(new_pin)
		}
		if !ok {
			fmt.eprintf("[ordp] %s\n", err_msg)
			free_all(context.temp_allocator)
			os.exit(1)
		}
		config.store_upsert(&app.store, s.profile)
		_ = config.store_save(&app.store)
		free_all(context.temp_allocator)

		cw, win_ok := app_create_window(&app, fmt.tprintf("ordp - %s", s.label), s.profile.width, s.profile.height, s.profile.sw_render)
		if !win_ok {
			session_stop_and_destroy(s)
			os.exit(1)
		}
		app_ensure_audio_init(&app, !s.no_audio || s.mic_attached)
		session_init_display(s, cw, true)
		session_start_worker(s, app.audio_subsystem_ok, true, true, app.clipboard_ttl)
		append(&cw.tabs, s)
		client_window_set_active_tab(&app, cw, 0)
	}

	// ========================================================================
	// Main Multi-Window, Multi-Tab UI Event Loop
	// (Each session runs network/TLS/audio/clipboard/reconnect on its own isolated thread)
	// ========================================================================

	has_pending_ev := false
	pending_ev: display.Raw_Event

	for app.running && len(app.windows) > 0 {
		free_all(context.temp_allocator)
		display.clear_ui_wake_pending()
		t0 := time.tick_now()

		// 1. Drain UI frame/cursor/clipboard streams & status snapshots from all isolated sessions.
		had_ui_activity := false
		for wi := len(app.windows) - 1; wi >= 0; wi -= 1 {
			cw := app.windows[wi]
			for ti := len(cw.tabs) - 1; ti >= 0; ti -= 1 {
				s := cw.tabs[ti]
				if session_drain_ui_events(s, &app, cw) {
					had_ui_activity = true
				}
				if !s.ui_snap.connected && s.ui_snap.graceful_close {
					was_last_tab := len(cw.tabs) == 1
					app_close_tab(&app, cw, ti)
					if was_last_tab {
						break
					}
				} else if ti == cw.active_tab && s.ui_snap.reconnecting && s.ui_snap.reconnect_auto && !s.ui_snap.reconnect_in_flight {
					if time.tick_since(s.banner_last_tick) >= time.Second {
						s.banner_last_tick = time.tick_now()
						cw.host.banner_dirty = true
					}
				}
			}
		}
		if !app.running || len(app.windows) == 0 {
			break
		}
		t1 := time.tick_now()

		// 2. Poll SDL3 events and route to the target window & active tab.
		had_sdl_activity := false
		for {
			raw_ev: display.Raw_Event
			has_ev: bool
			if has_pending_ev {
				raw_ev = pending_ev
				has_ev = true
				has_pending_ev = false
			} else {
				raw_ev, has_ev = display.poll_raw_event()
			}
			if !has_ev {
				break
			}
			if display.is_ui_wake_event(&raw_ev) {
				had_ui_activity = true
				continue
			}
			had_sdl_activity = true
			app_dispatch_window_event(&app, &raw_ev, allow_dialogs = true)
		}
		// 2b. Dispatch any native macOS menu bar actions (Session / View menus).
		for {
			menu_act, has_act := display.app_menu_poll_action()
			if !has_act {
				break
			}
			cw := app.focused_window if app.focused_window != nil else (app.windows[0] if len(app.windows) > 0 else nil)
			if cw == nil {
				continue
			}
			active := client_window_active_session(cw)
			active_disp := &active.disp if active != nil else nil
			if active != nil {
				session_release_keys(active)
			}
			switch menu_act {
			case .None:
			case .New_Tab:
				_ = app_open_interactive_connection(&app, cw, config.profile_default(), true, false)
			case .New_Window:
				_ = app_open_interactive_connection(&app, cw, config.profile_default(), true, true)
			case .Detach_Tab:
				app_detach_active_tab(&app, cw)
			case .Close_Tab:
				app_close_tab(&app, cw, cw.active_tab)
			case .Toggle_Clipboard:
				client_window_toggle_active_clipboard(cw)
				cw.host.diag_dirty = true
			case .Toggle_Diag:
				_ = display.window_host_toggle_diag(&cw.host, active_disp)
			case .Toggle_Fullscreen:
				_, _ = display.window_host_toggle_fullscreen(&cw.host)
				if active != nil {
					active.disp.dirty = true
				}
				cw.aspect_snap_pending = false
				client_window_sync_aspect_lock(cw, !cw.host.fullscreen)
				client_window_schedule_active_resize(cw)
			case .Toggle_Grab:
				_ = display.window_host_toggle_grab(&cw.host)
				client_window_update_title(cw)
			case .About:
				display.show_about_dialog(&app.font, app_tick_background, &app, app_handle_modal_bg_event)
			}
			app_sync_menu(&app)
		}
		t2 := time.tick_now()

		// 3. Present all dirty windows.
		had_present := false
		for cw in app.windows {
			if cw.aspect_snap_pending && time.tick_since(cw.aspect_snap_at) >= 120 * time.Millisecond {
				cw.aspect_snap_pending = false
				client_window_sync_aspect_lock(cw, true)
				if s := client_window_active_session(cw); s != nil {
					s.disp.dirty = true
				}
			}
			if app_present_window(cw) {
				had_present = true
			}
		}
		t3 := time.tick_now()

		total_ms := time.duration_milliseconds(time.tick_diff(t0, t3))
		if had_ui_activity || had_sdl_activity || had_present {
			for cw in app.windows {
				if active := client_window_active_session(cw); active != nil {
					active.diag_last_tick_ms = total_ms
				}
			}
		}
		if app.verbose && total_ms >= 150.0 {
			fmt.printf(
				"[perf] slow tick %.1fms (ui_drain=%.1fms, input=%.1fms, present=%.1fms)\n",
				total_ms,
				time.duration_milliseconds(time.tick_diff(t0, t1)),
				time.duration_milliseconds(time.tick_diff(t1, t2)),
				time.duration_milliseconds(time.tick_diff(t2, t3)),
			)
		}
		if !had_ui_activity && !has_pending_ev {
			wait_ms: i32 = 500
			for cw in app.windows {
				if cw.aspect_snap_pending {
					rem := 120 - int(time.duration_milliseconds(time.tick_since(cw.aspect_snap_at)))
					wait_ms = min(wait_ms, i32(clamp(rem, 5, 120)))
				}
				if active := client_window_active_session(cw); active != nil {
					if active.ui_snap.reconnecting && active.ui_snap.reconnect_auto && !active.ui_snap.reconnect_in_flight {
						wait_ms = min(wait_ms, 250)
					}
				}
			}
			if ev, got_ev := display.wait_raw_event(wait_ms); got_ev && !display.is_ui_wake_event(&ev) {
				pending_ev = ev
				has_pending_ev = true
			}
		}
	}
}
