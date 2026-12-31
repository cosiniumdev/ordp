package ordp

import "core:fmt"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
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

read_tpkt_blocking :: proc(tr: ^tls.Transport, allocator := context.allocator) -> (body: []u8, ok: bool) {
	hdr: [4]u8
	if rerr := tls.transport_read_exact(tr, hdr[:]); rerr != .None {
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
	if rerr := tls.transport_read_exact(tr, body); rerr != .None {
		if tr.verbose {
			fmt.eprintf("[tpkt] read body (%d bytes) failed: %v\n", len(body), rerr)
		}
		delete(body, allocator)
		return nil, false
	}
	return body, true
}

read_der_pdu_blocking :: proc(tr: ^tls.Transport, allocator := context.allocator) -> (raw: []u8, ok: bool) {
	prefix: [2]u8
	if rerr := tls.transport_read_exact(tr, prefix[:]); rerr != .None {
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
		if tls.transport_read_exact(tr, lbytes[:nlen]) != .None {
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
	if tls.transport_read_exact(tr, buf.data[old_len:]) != .None {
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
	tmp: [32768]u8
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
	tr:               tls.Transport,
	pq_tun:           ^tls.PQ_Tunnel,
	disp:             display.Display,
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
	audio_dvc_id:      u32,
	has_audio_dvc:     bool,
	audin_dvc_id:      u32,
	has_audin_dvc:     bool,
	audin_negotiated:  bool,
	audin_last_silence: time.Tick,
	no_audio:          bool,
	mic_attached:      bool, // Enabled in profile: attaches AUDIO_INPUT DVC (starts muted)
	audio_muted:       bool, // Client-side mute: drops PCM before SDL while still acknowledging RDPSND waves
	mic_enabled:       bool, // Client-side mic live toggle state (starts false/muted)
	audio_negotiated:  bool,
	audio_via_dvc:     bool,
	audio_waves_rx:    u32,
	initial_rdp_w:     int,
	initial_rdp_h:     int,
	desktop_scale:     u32,
	pending_resize:    bool,
	pending_w:         int,
	pending_h:         int,
	pending_scale:     u32,
	pending_at:        time.Tick,
	lock_resolution:   bool, // Lock remote desktop resolution and aspect-fit scale locally on window resize
	resize_in_flight:  bool, // Wait for server CMD_RESETGRAPHICS before sending another MonitorLayout
	resize_sent_at:    time.Tick,
	finalized:         bool,
	connected:         bool,
	verbose:           bool,
	share_id:          u32,
	frames_decoded:    u32,
	rx_bytes_window:   int,
	frames_window:     u32,
	stat_window_start: time.Tick,
	diag_fps:          f64,
	diag_kbps:         f64,
	diag_last_tick_ms: f64,
	diag_last_refresh: time.Tick,
	fp_frag_buf:       [dynamic]u8,
	fp_frag_code:      u8,
	// Auto-Reconnect (ARC) & in-tab reconnect state
	session_pw:         []u8, // Held in memory for ARC/CredSSP reconnect; zeroed in session_destroy
	arc_cookie:         pdu.Arc_Cookie,
	graceful_close:     bool,
	reconnecting:       bool,
	reconnect_auto:     bool,
	reconnect_now:      bool,
	reconnect_attempt:  int,
	reconnect_next_at:  time.Tick,
	banner_last_tick:   time.Tick,
	disconnect_reason:  string,
}

Client_Window :: struct {
	host:                display.Window_Host,
	tabs:                [dynamic]^Session,
	active_tab:          int,
	aspect_snap_pending: bool,
	aspect_snap_at:      time.Tick,
}

App :: struct {
	store:          config.Profile_Store,
	font:           display.Dialog_Font,
	font_loaded:    bool,
	audio_player:   audio.Player,
	audio_recorder: audio.Recorder,
	mic_owner:      ^Session,
	audio_inited:        bool,
	last_pb_change_count: int,
	windows:             [dynamic]^Client_Window,
	focused_window: ^Client_Window,
	verbose:        bool,
	running:        bool,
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
	if s == nil || !s.clip.ready || !s.clip.enabled {
		return
	}
	cc := display.display_get_clipboard_change_count()
	if cc != 0 && cc == app.last_pb_change_count {
		return
	}

	// 1. Files first (Finder puts filename as text too, so check file URLs before text!)
	if s.clip.server_supports_files {
		if files, ok := display.display_get_clipboard_files(context.temp_allocator); ok && len(files) > 0 {
			if fl_pdu, should_send := cliprdr.client_notify_local_files(&s.clip, files, context.temp_allocator); should_send {
				send_cliprdr_pdu(s, fl_pdu)
				app.last_pb_change_count = cc
				if s.verbose {
					fmt.printf("[cliprdr] (%s) -> announced %d local file(s)\n", s.label, len(s.clip.local_files))
				}
				return
			}
		}
	}

	// 2. PNG/TIFF image second
	if png, ok := display.display_get_clipboard_png(context.temp_allocator); ok && len(png) > 0 {
		if fl_pdu, should_send := cliprdr.client_notify_local_png(&s.clip, png, context.temp_allocator); should_send {
			send_cliprdr_pdu(s, fl_pdu)
			app.last_pb_change_count = cc
			if s.verbose {
				fmt.printf("[cliprdr] (%s) -> announced local image (%d bytes PNG)\n", s.label, len(png))
			}
			return
		}
	}

	// 3. Plain text fallback
	if local_text, ok := display.display_get_clipboard_text(context.temp_allocator); ok {
		if fl_pdu, should_send := cliprdr.client_notify_local_text(&s.clip, local_text, context.temp_allocator); should_send {
			send_cliprdr_pdu(s, fl_pdu)
			app.last_pb_change_count = cc
			if s.verbose {
				fmt.printf("[cliprdr] (%s) -> announced local text (%d bytes)\n", s.label, len(local_text))
			}
		}
	}
}

handle_cliprdr_svc :: proc(s: ^Session, app: ^App, raw_svc: []u8) {
	cur_local := ""
	if s.clip.enabled {
		cur_local, _ = display.display_get_clipboard_text(context.temp_allocator)
	}
	res, err := cliprdr.client_process_svc(&s.clip, raw_svc, cur_local, context.temp_allocator)
	if err != .None {
		if s.verbose {
			fmt.eprintf("[cliprdr] parse error: %v (%d bytes)\n", err, len(raw_svc))
		}
		return
	}
	for out_pdu in res.outgoing_pdus {
		send_cliprdr_pdu(s, out_pdu)
	}
	if res.became_ready {
		fmt.printf("[cliprdr] (%s) clipboard channel ready (long_names=%v, files=%v, enabled=%v)\n",
			s.label, s.clip.use_long_names, s.clip.server_supports_files, s.clip.enabled)
	}
	if s.clip.enabled && s.disp.is_active {
		if res.has_remote_files && len(res.remote_files) > 0 {
			display.display_set_clipboard_files(res.remote_files)
			app.last_pb_change_count = display.display_get_clipboard_change_count()
			fmt.printf("[cliprdr] (%s) <- synced %d remote file(s) to local clipboard\n", s.label, len(res.remote_files))
		} else if res.has_remote_png && len(res.remote_png) > 0 {
			display.display_set_clipboard_png(res.remote_png)
			app.last_pb_change_count = display.display_get_clipboard_change_count()
			if s.verbose {
				fmt.printf("[cliprdr] (%s) <- synced remote image (%d bytes PNG) to local clipboard\n", s.label, len(res.remote_png))
			}
		} else if res.has_remote_text {
			display.display_set_clipboard_text(res.remote_text)
			app.last_pb_change_count = display.display_get_clipboard_change_count()
			if s.verbose {
				fmt.printf("[cliprdr] (%s) <- synced remote text to local clipboard (%d bytes)\n", s.label, len(res.remote_text))
			}
		}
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

handle_audio_pdu :: proc(s: ^Session, app: ^App, payload: []u8, via_dvc: bool) {
	res, err := rdpsnd.client_process_pdu(&s.audio_client, payload, context.temp_allocator)
	if err != .None {
		if s.verbose {
			fmt.eprintf("[audio] RDPSND parse error: %v (%d bytes)\n", err, len(payload))
		}
		return
	}
	is_audibly_active := !s.no_audio && !s.audio_muted && s.disp.is_active && app.audio_inited
	if res.closed && is_audibly_active {
		audio.player_close_stream(&app.audio_player)
	}
	if res.negotiated {
		s.audio_negotiated = true
		s.audio_via_dvc = via_dvc
		transport_name := "DVC" if via_dvc else "SVC"
		fmt.printf("[audio] (%s) RDPSND negotiated (%s, v%d, %d PCM formats)\n",
			s.label, transport_name, res.server_version, res.format_count)
	}
	if res.has_volume && is_audibly_active {
		audio.player_set_volume(&app.audio_player, res.volume_left, res.volume_right)
		if s.verbose {
			fmt.printf("[audio] <- volume left=0x%04x right=0x%04x\n", res.volume_left, res.volume_right)
		}
	}
	for out_pdu in res.outgoing_pdus {
		send_audio_pdu(s, out_pdu, via_dvc)
	}
	if res.has_wave {
		s.audio_waves_rx += 1
		if s.verbose && (s.audio_waves_rx == 1 || s.audio_waves_rx % 50 == 0) {
			fmt.printf("[audio] (%s) <- wave #%d (block=%d, %dHz %dch %dbit, %d bytes, valid=%v)\n",
				s.label, s.audio_waves_rx, res.wave.block_no,
				res.wave.format.samples_per_sec, res.wave.format.channels, res.wave.format.bits_per_sample,
				len(res.wave.data), res.wave.valid_audio)
		}
		latency_ms: u16 = 0
		if res.wave.valid_audio && is_audibly_active {
			audio.player_play_pcm(&app.audio_player, res.wave.format, res.wave.data)
			latency_ms = audio.player_latency_ms(&app.audio_player)
		}
		confirm := rdpsnd.encode_wave_confirm(res.wave.timestamp + latency_ms, res.wave.block_no, context.temp_allocator)
		send_audio_pdu(s, confirm, via_dvc)
	}
}

handle_audio_svc :: proc(s: ^Session, app: ^App, raw_svc: []u8) {
	payload, ready, err := dvc.svc_reassembler_feed(&s.audio_svc, raw_svc)
	if err != .None {
		if s.verbose {
			fmt.eprintf("[audio] SVC reassembly error: %v (%d bytes)\n", err, len(raw_svc))
		}
		return
	}
	if !ready || len(payload) == 0 {
		return
	}
	handle_audio_pdu(s, app, payload, false)
}

handle_audin_pdu :: proc(s: ^Session, app: ^App, payload: []u8) {
	res, err := rdpsnd.audin_client_process_pdu(&s.audin_client, payload, context.temp_allocator)
	if err != .None {
		if s.verbose {
			fmt.eprintf("[audio] AUDIO_INPUT parse error: %v (%d bytes)\n", err, len(payload))
		}
		return
	}
	for out_pdu in res.outgoing_pdus {
		if s.has_audin_dvc {
			send_dvc_payload(s, s.audin_dvc_id, out_pdu)
		}
	}
	if res.negotiated {
		s.audin_negotiated = true
		fmt.printf("[audio] (%s) AUDIO_INPUT negotiated (%d PCM formats)\n", s.label, res.format_count)
	}
	if res.opened {
		s.audin_last_silence = time.tick_now()
		fmt.printf("[audio] (%s) AUDIO_INPUT opened (%dHz %dch %dbit, %d frames/pkt)\n",
			s.label, res.active_format.samples_per_sec, res.active_format.channels,
			res.active_format.bits_per_sample, res.frames_per_pkt)
		if s.mic_enabled && s.disp.is_active && app.audio_inited {
			if app.mic_owner != nil && app.mic_owner != s {
				audio.recorder_close(&app.audio_recorder)
			}
			app.mic_owner = s
			_ = audio.recorder_ensure_open(&app.audio_recorder, res.active_format)
		}
	}
	if res.format_changed {
		if s.verbose {
			fmt.printf("[audio] (%s) AUDIO_INPUT format changed (%dHz %dch %dbit)\n",
				s.label, res.active_format.samples_per_sec, res.active_format.channels,
				res.active_format.bits_per_sample)
		}
		if app.mic_owner == s && s.mic_enabled && s.disp.is_active && app.audio_inited {
			_ = audio.recorder_ensure_open(&app.audio_recorder, res.active_format)
		}
	}
}

session_pump_audin :: proc(s: ^Session, app: ^App) {
	if !s.connected || !s.mic_attached || !s.has_audin_dvc || !s.audin_client.is_open {
		return
	}
	pkt_bytes := rdpsnd.audin_client_packet_bytes(&s.audin_client)
	if pkt_bytes <= 0 {
		return
	}

	if s.mic_enabled && s.disp.is_active && app.audio_inited {
		if app.mic_owner != s {
			if app.mic_owner != nil {
				audio.recorder_close(&app.audio_recorder)
			}
			app.mic_owner = s
		}
		if audio.recorder_ensure_open(&app.audio_recorder, s.audin_client.active_format) {
			sent := 0
			for sent < 4 && audio.recorder_available(&app.audio_recorder) >= pkt_bytes {
				pcm := make([]u8, pkt_bytes, context.temp_allocator)
				n := audio.recorder_read_pcm(&app.audio_recorder, pcm)
				if n <= 0 {
					break
				}
				inc := rdpsnd.audin_encode_data_incoming(context.temp_allocator)
				dat := rdpsnd.audin_encode_data(pcm[:n], context.temp_allocator)
				send_dvc_payload(s, s.audin_dvc_id, inc)
				send_dvc_payload(s, s.audin_dvc_id, dat)
				sent += 1
			}
			s.audin_last_silence = time.tick_now()
			return
		}
	}

	// Mic is muted, tab is inactive, or capture device is unavailable: release local mic hardware
	// and feed periodic silence frames so remote Windows recording apps stay responsive.
	if app.mic_owner == s && app.audio_inited {
		audio.recorder_close(&app.audio_recorder)
		app.mic_owner = nil
	}

	fmt_info := s.audin_client.active_format
	bytes_per_sec := max(u64(fmt_info.samples_per_sec) * u64(max(fmt_info.channels, 1)) * u64(max(fmt_info.bits_per_sample / 8, 1)), 1)
	interval_ms := clamp(f64(pkt_bytes) * 1000.0 / f64(bytes_per_sec), 10.0, 100.0)
	elapsed_ms := time.duration_milliseconds(time.tick_since(s.audin_last_silence))
	if elapsed_ms >= interval_ms {
		s.audin_last_silence = time.tick_now()
		silence := make([]u8, pkt_bytes, context.temp_allocator)
		if fmt_info.bits_per_sample == 8 {
			for i in 0 ..< len(silence) {
				silence[i] = 0x80
			}
		}
		inc := rdpsnd.audin_encode_data_incoming(context.temp_allocator)
		dat := rdpsnd.audin_encode_data(silence, context.temp_allocator)
		send_dvc_payload(s, s.audin_dvc_id, inc)
		send_dvc_payload(s, s.audin_dvc_id, dat)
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

handle_egfx_stream :: proc(s: ^Session, raw_dvc: []u8) {
	decompressed := make([dynamic]u8, 0, len(raw_dvc) * 2, context.temp_allocator)
	if zerr := egfx.zgfx_decompress(&s.zgfx, raw_dvc, &decompressed); zerr != .None {
		if s.verbose {
			fmt.eprintf("[egfx] zgfx_decompress failed: %v (%d bytes)\n", zerr, len(raw_dvc))
		}
		return
	}

	s.finalized = true
	c := wire.read_cursor_init(decompressed[:])
	for wire.remaining(&c) >= 8 {
		hdr, err := egfx.read_next_pdu(&c)
		if err != .None {
			break
		}
		switch hdr.cmd_id {
		case egfx.CMD_CAPSCONFIRM:
			if cc, e := egfx.decode_caps_confirm(hdr.payload); e == .None {
				fmt.printf("[egfx] (%s) caps confirmed: version=0x%08x flags=0x%08x\n", s.label, cc.version, cc.flags)
			}

		case egfx.CMD_RESETGRAPHICS:
			s.resize_in_flight = false
			if rg, e := egfx.decode_reset_graphics(hdr.payload); e == .None {
				if s.verbose {
					fmt.printf("[egfx] (%s) reset graphics: %dx%d\n", s.label, rg.width, rg.height)
				}
				display.display_reset_graphics(&s.disp, int(rg.width), int(rg.height))
			}

		case egfx.CMD_CREATESURFACE:
			if cs, e := egfx.decode_create_surface(hdr.payload); e == .None {
				if s.verbose {
					fmt.printf("[egfx] create surface id=%d %dx%d fmt=0x%02x\n", cs.surface_id, cs.width, cs.height, cs.pixel_format)
				}
				display.display_create_surface(&s.disp, cs.surface_id, int(cs.width), int(cs.height))
			}

		case egfx.CMD_DELETESURFACE:
			if len(hdr.payload) >= 2 {
				pc := wire.read_cursor_init(hdr.payload)
				sid, _ := wire.read_u16_le(&pc)
				display.display_delete_surface(&s.disp, sid)
			}

		case egfx.CMD_MAPSURFACETOOUTPUT:
			if ms, e := egfx.decode_map_surface_to_output(hdr.payload); e == .None {
				if s.verbose {
					fmt.printf("[egfx] map surface id=%d -> (%d,%d)\n", ms.surface_id, ms.origin_x, ms.origin_y)
				}
				display.display_map_surface(&s.disp, ms.surface_id, int(ms.origin_x), int(ms.origin_y))
			}

		case egfx.CMD_MAPSURFACETOSCALEDOUTPUT:
			if ms, e := egfx.decode_map_surface_to_scaled_output(hdr.payload); e == .None {
				if s.verbose {
					fmt.printf("[egfx] map surface scaled id=%d -> (%d,%d) target=%dx%d\n",
						ms.surface_id, ms.origin_x, ms.origin_y, ms.target_width, ms.target_height)
				}
				display.display_map_surface(&s.disp, ms.surface_id, int(ms.origin_x), int(ms.origin_y), int(ms.target_width), int(ms.target_height))
			}

		case egfx.CMD_SOLIDFILL:
			if sf, e := egfx.decode_solid_fill(hdr.payload, context.temp_allocator); e == .None {
				for r in sf.rects {
					display.display_solid_fill(&s.disp, sf.surface_id, sf.b, sf.g, sf.r, r)
				}
			}

		case egfx.CMD_SURFACETOSURFACE:
			if s2s, e := egfx.decode_surface_to_surface(hdr.payload, context.temp_allocator); e == .None {
				display.display_surface_to_surface(&s.disp, s2s)
			}

		case egfx.CMD_WIRETOSURFACE_1:
			if w2s, e := egfx.decode_wire_to_surface_1(hdr.payload); e == .None {
				if s.verbose && s.frames_decoded < 20 {
					fmt.printf("[egfx] wire_to_surface1 id=%d codec=0x%04x rect=(%d,%d,%d,%d) len=%d\n",
						w2s.surface_id, w2s.codec_id,
						w2s.dest_rect.left, w2s.dest_rect.top, w2s.dest_rect.right, w2s.dest_rect.bottom,
						len(w2s.bitmap_data))
				}
				display.display_handle_wire_to_surface(&s.disp, w2s)
			}

		case egfx.CMD_STARTFRAME:
			s.disp.in_egfx_frame = true

		case egfx.CMD_ENDFRAME:
			s.disp.in_egfx_frame = false
			s.disp.dirty = true
			if fid, e := egfx.decode_end_frame(hdr.payload); e == .None {
				s.frames_decoded += 1
				s.frames_window += 1
				if s.verbose && s.frames_decoded <= 5 {
					fmt.printf("[egfx] end_frame id=%d (total=%d)\n", fid, s.frames_decoded)
				}
				ack := egfx.encode_frame_acknowledge(0, fid, s.frames_decoded, context.temp_allocator)
				send_dvc_egfx(s, ack)
			}
		}
	}
}

handle_fast_path_update :: proc(s: ^Session, update_code: u8, data: []u8) {
	switch update_code {
	case pdu.FASTPATH_UPDATETYPE_SURFCMDS:
		c := wire.read_cursor_init(data)
		for wire.remaining(&c) >= 2 {
			cmd_type, e0 := wire.read_u16_le(&c)
			if e0 != .None {
				break
			}
			switch cmd_type {
			case pdu.SURFCMD_SET_SURFACE_BITS, pdu.SURFCMD_STREAM_SURFACE_BITS:
				sb, e1 := pdu.decode_surface_bits_cmd(&c)
				if e1 != .None {
					return
				}
				if sb.codec_id == 0 && sb.bpp == 32 {
					display.display_update_rect_bgra(
						&s.disp,
						display.PRIMARY_FALLBACK_SURFACE_ID,
						int(sb.dest_left),
						int(sb.dest_top),
						int(sb.width),
						int(sb.height),
						sb.bitmap_data,
						int(sb.width) * 4,
						true,
					)
				}
			case pdu.SURFCMD_FRAME_MARKER:
				action, e1 := wire.read_u16_le(&c)
				if e1 != .None {
					return
				}
				if wire.remaining(&c) >= 4 {
					_ = wire.skip(&c, 4)
				}
				if action == 1 {
					s.frames_decoded += 1
					s.frames_window += 1
					s.disp.dirty = true
				}
			case:
				return
			}
		}

	case pdu.FASTPATH_UPDATETYPE_BITMAP:
		rects, err := pdu.decode_bitmap_update(data, context.temp_allocator)
		if err != .None {
			return
		}
		for r in rects {
			if (r.flags & pdu.BITMAP_FLAG_COMPRESSED) == 0 && r.bpp == 32 {
				display.display_update_rect_bgra(
					&s.disp,
					display.PRIMARY_FALLBACK_SURFACE_ID,
					int(r.dest_left),
					int(r.dest_top),
					int(r.width),
					int(r.height),
					r.data,
					int(r.width) * 4,
					true,
				)
			}
		}
		s.disp.dirty = true

	case pdu.FASTPATH_UPDATETYPE_PTR_NULL:
		display.display_set_cursor_null(&s.disp)

	case pdu.FASTPATH_UPDATETYPE_PTR_DEFAULT:
		display.display_set_cursor_default(&s.disp)

	case pdu.FASTPATH_UPDATETYPE_CACHED:
		if len(data) >= 2 {
			c := wire.read_cursor_init(data)
			if idx, e := wire.read_u16_le(&c); e == .None {
				display.display_set_cursor_cached(&s.disp, idx)
			}
		}

	case pdu.FASTPATH_UPDATETYPE_COLOR, pdu.FASTPATH_UPDATETYPE_POINTER, pdu.FASTPATH_UPDATETYPE_LARGE_POINTER:
		if ps, err := pdu.decode_pointer_shape(update_code, data); err == .None {
			display.display_set_cursor_shape(&s.disp, ps, s.desktop_scale)
		}
	}
}

// ============================================================================
// Session Lifecycle: Connect + Handshake + Non-Blocking Tick + Destroy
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
	if !s.finalized || !s.connected {
		clear(&s.disp.pressed_keys)
		return
	}
	pkts := display.display_release_all_keys(&s.disp, context.temp_allocator)
	for pkt in pkts {
		_ = tls.transport_write_all(&s.tr, pkt)
	}
}

session_destroy :: proc(s: ^Session) {
	if s == nil {
		return
	}
	tls.transport_close(&s.tr)
	if s.pq_tun != nil {
		tls.pq_tunnel_stop(s.pq_tun)
		s.pq_tun = nil
	}
	display.display_destroy(&s.disp)
	dvc.manager_destroy(&s.dvc_mgr)
	cliprdr.client_destroy(&s.clip)
	rdpsnd.client_destroy(&s.audio_client)
	rdpsnd.audin_client_destroy(&s.audin_client)
	rdpsnd.rdpdr_stub_destroy(&s.rdpdr_stub)
	dvc.svc_reassembler_destroy(&s.audio_svc)
	dvc.svc_reassembler_destroy(&s.rdpdr_svc)
	egfx.zgfx_destroy(&s.zgfx)
	delete(s.fr.buf)
	delete(s.frame_payload)
	delete(s.fp_frag_buf)
	delete(s.label)
	if len(s.session_pw) > 0 {
		mem.zero_slice(s.session_pw)
		delete(s.session_pw)
	}
	if len(s.disconnect_reason) > 0 {
		delete(s.disconnect_reason)
	}
	config.profile_destroy(&s.profile)
	free(s)
}

// Connect, perform TLS + CredSSP + MCS/GCC + Client Info + DemandActive/ConfirmActive handshake.
session_connect :: proc(
	app: ^App,
	prof: config.Profile,
	password: string,
	verbose: bool,
	init_density: f32 = 1.0,
	arc_packet: []u8 = nil,
	override_w := 0,
	override_h := 0,
	override_scale: u32 = 0,
) -> (s: ^Session, ok: bool, auth_failed: bool, err_msg: string) {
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
	defer if len(pinned_sha256) > 0 { delete(pinned_sha256) }

	pq_tun: ^tls.PQ_Tunnel = nil
	keep_pq_tun := false
	defer {
		if !keep_pq_tun && pq_tun != nil {
			tls.pq_tunnel_stop(pq_tun)
		}
	}

	connect_host := prof.host
	connect_port := port
	if prof.pq_tunnel {
		fmt.printf("[ordp] opening outer PQ-TLS tunnel to %s:%d...\n", prof.host, port)
		tun, terr := tls.pq_tunnel_connect(prof.host, port, verbose)
		if terr != .None {
			fmt.eprintf("[ordp] PQ-TLS tunnel failed: %v\n", terr)
			return nil, false, false, fmt.tprintf("Could not establish PQ-TLS tunnel to %s:%d (%v)", prof.host, port, terr)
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

			existing_pin, has_pin := config.store_find_cert_pin(&app.store, prof.host, port)
			if !has_pin && len(prof.cert_sha256) > 0 {
				existing_pin = prof.cert_sha256
				has_pin = true
			}

			if has_pin && config.fingerprints_equal(existing_pin, sha256_owned) {
				if verbose {
					fmt.printf("[tls] (%s) PQ-tunnel certificate matches pinned SHA-256 in %s\n", prof.host, app.store.path)
				}
				pinned_sha256 = strings.clone(sha256_owned)
			} else {
				pinned_copy := strings.clone(existing_pin) if has_pin else ""
				defer if len(pinned_copy) > 0 { delete(pinned_copy) }

				cinfo := display.Cert_Prompt_Info {
					host          = prof.host,
					port          = port,
					subject       = tun.outer_tr.cert_subject,
					issuer        = tun.outer_tr.cert_issuer,
					verify_error  = tun.outer_tr.cert_verify_error,
					sha256_colon  = sha256_owned,
					pinned_sha256 = pinned_copy,
				}
				accepted := display.prompt_certificate_trust(
					cinfo,
					shared_font = &app.font if app.font_loaded else nil,
					on_tick = app_tick_background if len(app.windows) > 0 else nil,
					on_tick_data = rawptr(app),
					verbose = verbose,
				)
				if !accepted {
					fmt.eprintf("[tls] (%s) PQ-tunnel certificate rejected by user\n", prof.host)
					return nil, false, false, "PQ-TLS tunnel certificate rejected by user"
				}

				pinned_sha256 = strings.clone(sha256_owned)
				config.store_pin_cert(&app.store, prof, pinned_sha256)
				_ = config.store_save(&app.store)
				fmt.printf("[tls] (%s) PQ-tunnel certificate pinned to %s\n", prof.host, app.store.path)
			}
		}

		local_port, rerr := tls.pq_tunnel_begin_relay(tun)
		if rerr != .None {
			return nil, false, false, fmt.tprintf("Failed to start local PQ-TLS relay (%v)", rerr)
		}
		connect_host = "127.0.0.1"
		connect_port = local_port
	}

	fmt.printf("[ordp] connecting to %s:%d (%dx%d @ %d%%)...\n", prof.host, port, width, height, desktop_scale)
	tr, conn_err := tls.transport_connect(connect_host, connect_port, verbose)
	if conn_err != .None {
		fmt.eprintf("[ordp] TCP connect failed: %v\n", conn_err)
		return nil, false, false, fmt.tprintf("Could not connect to %s:%d (%v)", prof.host, port, conn_err)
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
	req_protos := pdu.SEC_PROTOCOL_HYBRID | pdu.SEC_PROTOCOL_SSL
	if verbose {
		fmt.printf("[x224] -> Connection Request (protocols=0x%x, user='%s')\n", req_protos, creds.username)
	}
	nego_req := pdu.encode_x224_connection_request(req_protos, creds.username, context.temp_allocator)
	if tls.transport_write_all(&tr, nego_req) != .None {
		return nil, false, false, "Failed to send X.224 Connection Request"
	}
	cc_body, cc_ok := read_tpkt_blocking(&tr, context.temp_allocator)
	if !cc_ok {
		return nil, false, false, "Failed to read X.224 Connection Confirm"
	}
	confirm, neg_err := pdu.decode_x224_connection_confirm(cc_body)
	if neg_err != .None {
		return nil, false, false, fmt.tprintf("Security negotiation failed (%v)", neg_err)
	}
	if verbose {
		fmt.printf("[x224] <- Connection Confirm (selected=0x%x, flags=0x%02x)\n", confirm.selected_protocol, confirm.flags)
	} else {
		fmt.printf("[ordp] selected security protocol: 0x%x\n", confirm.selected_protocol)
	}

	// 2. Upgrade TCP socket to TLS via OpenSSL + verify CA trust chain or pinned certificate.
	if (confirm.selected_protocol & (pdu.SEC_PROTOCOL_SSL | pdu.SEC_PROTOCOL_HYBRID)) != 0 {
		if tls_err := tls.transport_upgrade_tls(&tr); tls_err != .None {
			return nil, false, false, fmt.tprintf("TLS handshake failed (%v)", tls_err)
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

			existing_pin, has_pin := config.store_find_cert_pin(&app.store, prof.host, port)
			if !has_pin && len(prof.cert_sha256) > 0 {
				existing_pin = prof.cert_sha256
				has_pin = true
			}

			if has_pin && config.fingerprints_equal(existing_pin, sha256_owned) {
				if verbose {
					fmt.printf("[tls] (%s) certificate matches pinned SHA-256 in %s\n", prof.host, app.store.path)
				}
				pinned_sha256 = strings.clone(sha256_owned)
			} else {
				pinned_copy := strings.clone(existing_pin) if has_pin else ""
				defer if len(pinned_copy) > 0 { delete(pinned_copy) }

				cinfo := display.Cert_Prompt_Info {
					host          = prof.host,
					port          = port,
					subject       = tr.cert_subject,
					issuer        = tr.cert_issuer,
					verify_error  = tr.cert_verify_error,
					sha256_colon  = sha256_owned,
					pinned_sha256 = pinned_copy,
				}
				accepted := display.prompt_certificate_trust(
					cinfo,
					shared_font = &app.font if app.font_loaded else nil,
					on_tick = app_tick_background if len(app.windows) > 0 else nil,
					on_tick_data = rawptr(app),
					verbose = verbose,
				)
				if !accepted {
					fmt.eprintf("[tls] (%s) certificate rejected by user\n", prof.host)
					return nil, false, false, "TLS certificate rejected by user"
				}

				// User explicitly trusted this certificate -> pin in ~/.config/ordp/conns.conf immediately.
				pinned_sha256 = strings.clone(sha256_owned)
				config.store_pin_cert(&app.store, prof, pinned_sha256)
				_ = config.store_save(&app.store)
				fmt.printf("[tls] (%s) certificate pinned to %s\n", prof.host, app.store.path)
			}
		}
	}

	// 3. CredSSP / NLA
	if (confirm.selected_protocol & pdu.SEC_PROTOCOL_HYBRID) != 0 {
		provider := auth.ntlm_provider_create(creds, tr.peer_cert_sha256, tr.has_peer_cert, verbose)
		defer auth.provider_destroy(&provider)

		cssp := auth.credssp_init(provider, creds, tr.peer_pubkey, verbose)
		var_in: []u8 = nil
		for {
			out_pdu, done, cerr := auth.credssp_step(&cssp, var_in, context.temp_allocator)
			if cerr != .None {
				fmt.eprintf("[ordp] CredSSP failed: %v\n", cerr)
				return nil, false, true, "Authentication failed. Please try again."
			}
			if len(out_pdu) > 0 {
				if tls.transport_write_all(&tr, out_pdu) != .None {
					return nil, false, true, "Authentication failed (write error)."
				}
			}
			if done {
				break
			}
			next_in, ok_in := read_der_pdu_blocking(&tr, context.temp_allocator)
			if !ok_in {
				return nil, false, true, "Authentication failed (server rejected credentials)."
			}
			var_in = next_in
		}
		fmt.println("[ordp] CredSSP authentication complete")
	}

	// 4. MCS Connect-Initial -> Connect-Response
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

	cr_tpkt, cr_ok := read_tpkt_blocking(&tr, context.temp_allocator)
	if !cr_ok {
		return nil, false, false, "Failed to read MCS Connect-Response"
	}
	cr_x224, _ := pdu.x224_unwrap_data(cr_tpkt)
	gcc_info, gcc_err := pdu.decode_mcs_connect_response(cr_x224)
	if gcc_err != .None {
		return nil, false, false, fmt.tprintf("MCS/GCC Connect-Response error: %v", gcc_err)
	}
	defer pdu.server_gcc_info_destroy(&gcc_info)
	if verbose {
		fmt.printf("[mcs] <- Connect-Response (io_channel=%d, static_channels=%v)\n", gcc_info.io_channel_id, gcc_info.channel_ids)
	}

	// 5. ErectDomain + AttachUser + ChannelJoin
	_ = tls.transport_write_all(&tr, pdu.encode_mcs_erect_domain(context.temp_allocator))
	_ = tls.transport_write_all(&tr, pdu.encode_mcs_attach_user_request(context.temp_allocator))

	au_tpkt, au_ok := read_tpkt_blocking(&tr, context.temp_allocator)
	if !au_ok {
		return nil, false, false, "Failed to read AttachUserConfirm"
	}
	au_x224, _ := pdu.x224_unwrap_data(au_tpkt)
	user_id, au_err := pdu.decode_mcs_attach_user_confirm(au_x224)
	if au_err != .None {
		return nil, false, false, "Invalid AttachUserConfirm"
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
		_ = tls.transport_write_all(&tr, pdu.encode_mcs_channel_join_request(user_id, ch, context.temp_allocator))
		cj_tpkt, cj_ok := read_tpkt_blocking(&tr, context.temp_allocator)
		if !cj_ok {
			return nil, false, false, "ChannelJoin failed"
		}
		cj_x224, _ := pdu.x224_unwrap_data(cj_tpkt)
		if _, cj_err := pdu.decode_mcs_channel_join_confirm(cj_x224); cj_err != .None {
			return nil, false, false, fmt.tprintf("ChannelJoinConfirm rejected channel %d", ch)
		}
	}

	// 6. Client Info PDU (wipe packet bytes immediately after write so password is gone from memory)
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
		pkt_body, pkt_ok := read_tpkt_blocking(&tr, context.temp_allocator)
		if !pkt_ok {
			return nil, false, false, "Disconnected waiting for Demand Active"
		}
		x224_body, e0 := pdu.x224_unwrap_data(pkt_body)
		if e0 != .None {
			continue
		}
		ind, e1 := pdu.decode_mcs_send_data_indication(x224_body)
		if e1 != .None || ind.is_disconnect {
			return nil, false, false, "Server disconnected before Demand Active"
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
	s.connected = true
	s.verbose = verbose
	s.share_id = share_id
	s.fp_frag_buf = make([dynamic]u8, 0, 65536)
	if len(password) > 0 {
		s.session_pw = slice.clone(transmute([]u8)password)
	}

	tls.transport_set_blocking(&s.tr, false)
	return s, true, false, ""
}

// Attach display surfaces & H.264 decoder to a connected Session using its host window's renderer.
session_init_display :: proc(s: ^Session, cw: ^Client_Window, is_active: bool) {
	dw := s.initial_rdp_w if s.initial_rdp_w >= 200 else s.profile.width
	dh := s.initial_rdp_h if s.initial_rdp_h >= 200 else s.profile.height
	s.disp = display.display_create(cw.host.renderer, dw, dh, is_active)
	if h264_dec, dec_ok := video.h264_decoder_create(s.profile.hwaccel, s.verbose); dec_ok {
		s.disp.video_decoder = h264_dec
	}
}

session_pump_and_dispatch :: proc(s: ^Session, app: ^App) -> (alive: bool, got_bytes: int) {
	if !s.connected {
		return false, 0
	}
	pump_ok: bool
	pump_ok, got_bytes = frame_reader_pump(&s.fr, &s.tr)
	s.rx_bytes_window += got_bytes
	if !pump_ok {
		fmt.printf("[ordp] (%s) connection closed\n", s.label)
		s.connected = false
		return false, got_bytes
	}

	packets_this_tick := 0
	for packets_this_tick < 64 || (s.disp.in_egfx_frame && packets_this_tick < 256) {
		kind := frame_reader_next(&s.fr, &s.frame_payload)
		if kind == .None {
			break
		}
		packets_this_tick += 1
		switch kind {
		case .TPKT:
			x224_body, e0 := pdu.x224_unwrap_data(s.frame_payload[:])
			if e0 != .None {
				continue
			}
			ind, e1 := pdu.decode_mcs_send_data_indication(x224_body)
			if e1 != .None {
				continue
			}
			if ind.is_disconnect {
				if s.verbose {
					fmt.printf("[mcs] (%s) <- DisconnectProviderUltimatum\n", s.label)
				}
				s.connected = false
				return false, got_bytes
			}
			if ind.channel_id == s.drdynvc_chan_id && s.drdynvc_chan_id != 0 {
				ev, dvc_err := dvc.manager_process_svc(&s.dvc_mgr, ind.user_data)
				if dvc_err != .None {
					continue
				}
				switch ev.kind {
				case .Caps_Request:
					rsp := dvc.encode_caps_response(ev.version, context.temp_allocator)
					pkt := pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator)
					_ = tls.transport_write_all(&s.tr, pkt)
				case .Channel_Created:
					if ev.channel_name == dvc.EGFX_CHANNEL_NAME {
						s.egfx_dvc_id = ev.channel_id
						s.has_egfx_dvc = true
						rsp := dvc.encode_create_response(ev.channel_id, 0, context.temp_allocator)
						pkt := pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator)
						_ = tls.transport_write_all(&s.tr, pkt)
						has_h264 := s.disp.video_decoder.vtable != nil
						caps := egfx.encode_caps_advertise(has_h264, context.temp_allocator)
						send_dvc_egfx(s, caps)
						fmt.printf("[dvc] (%s) opened EGFX channel (id=%d, avc420=%v)\n", s.label, ev.channel_id, has_h264)
					} else if ev.channel_name == dvc.DISP_CHANNEL_NAME {
						s.disp_dvc_id = ev.channel_id
						s.has_disp_dvc = true
						rsp := dvc.encode_create_response(ev.channel_id, 0, context.temp_allocator)
						pkt := pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator)
						_ = tls.transport_write_all(&s.tr, pkt)
					} else if !s.no_audio && ev.channel_name == rdpsnd.DVC_CHANNEL_NAME {
						s.audio_dvc_id = ev.channel_id
						s.has_audio_dvc = true
						rdpsnd.client_reset(&s.audio_client)
						rsp := dvc.encode_create_response(ev.channel_id, 0, context.temp_allocator)
						pkt := pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator)
						_ = tls.transport_write_all(&s.tr, pkt)
					} else if s.mic_attached && ev.channel_name == rdpsnd.AUDIN_DVC_CHANNEL_NAME {
						s.audin_dvc_id = ev.channel_id
						s.has_audin_dvc = true
						rdpsnd.audin_client_reset(&s.audin_client)
						rsp := dvc.encode_create_response(ev.channel_id, 0, context.temp_allocator)
						pkt := pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator)
						_ = tls.transport_write_all(&s.tr, pkt)
						if s.verbose {
							fmt.printf("[dvc] (%s) opened AUDIO_INPUT channel (id=%d)\n", s.label, ev.channel_id)
						}
					} else {
						rsp := dvc.encode_create_response(ev.channel_id, 0xC0000001, context.temp_allocator)
						pkt := pdu.encode_mcs_send_data_request(s.user_id, s.drdynvc_chan_id, rsp, context.temp_allocator)
						_ = tls.transport_write_all(&s.tr, pkt)
					}
				case .Channel_Data:
					if s.has_egfx_dvc && ev.channel_id == s.egfx_dvc_id {
						handle_egfx_stream(s, ev.data)
					} else if s.has_disp_dvc && ev.channel_id == s.disp_dvc_id {
						if _, ok := dvc.decode_display_control_caps(ev.data); ok {
							s.disp_caps_ready = true
						}
					} else if s.has_audio_dvc && ev.channel_id == s.audio_dvc_id {
						handle_audio_pdu(s, app, ev.data, true)
					} else if s.has_audin_dvc && ev.channel_id == s.audin_dvc_id {
						handle_audin_pdu(s, app, ev.data)
					}
				case .Channel_Closed:
					if s.has_egfx_dvc && ev.channel_id == s.egfx_dvc_id {
						s.has_egfx_dvc = false
					}
					if s.has_disp_dvc && ev.channel_id == s.disp_dvc_id {
						s.has_disp_dvc = false
						s.disp_caps_ready = false
					}
					if s.has_audio_dvc && ev.channel_id == s.audio_dvc_id {
						s.has_audio_dvc = false
						if s.disp.is_active && app.audio_inited {
							audio.player_close_stream(&app.audio_player)
						}
					}
					if s.has_audin_dvc && ev.channel_id == s.audin_dvc_id {
						s.has_audin_dvc = false
						s.audin_client.is_open = false
						if app.mic_owner == s && app.audio_inited {
							audio.recorder_close(&app.audio_recorder)
							app.mic_owner = nil
						}
					}
				case .None:
				}
			} else if ind.channel_id == s.cliprdr_chan_id && s.cliprdr_chan_id != 0 {
				handle_cliprdr_svc(s, app, ind.user_data)
			} else if ind.channel_id == s.rdpsnd_chan_id && s.rdpsnd_chan_id != 0 {
				handle_audio_svc(s, app, ind.user_data)
			} else if ind.channel_id == s.rdpdr_chan_id && s.rdpdr_chan_id != 0 {
				handle_rdpdr_svc(s, ind.user_data)
			} else if ind.channel_id == s.io_channel_id {
				sc, e2 := pdu.decode_share_control(ind.user_data)
				if e2 == .None {
					switch sc.pdu_type {
					case pdu.PDUTYPE_DEMANDACTIVEPDU:
						if da, e3 := pdu.decode_demand_active(sc.payload); e3 == .None {
							s.share_id = da.share_id
							s.finalized = false
							s.resize_in_flight = false
							if da.desktop_width >= 200 && da.desktop_height >= 200 &&
							   (int(da.desktop_width) != s.disp.width || int(da.desktop_height) != s.disp.height) {
								if s.verbose {
									fmt.printf("[rdp] (%s) <- DemandActive resize: %dx%d\n", s.label, da.desktop_width, da.desktop_height)
								}
								display.display_reset_graphics(&s.disp, int(da.desktop_width), int(da.desktop_height))
							}
							_ = tls.transport_write_all(&s.tr, pdu.encode_confirm_active_pdu(s.user_id, s.io_channel_id, s.share_id, u16(s.disp.width), u16(s.disp.height), context.temp_allocator))
							_ = tls.transport_write_all(&s.tr, pdu.encode_synchronize_pdu(s.user_id, s.io_channel_id, s.share_id, context.temp_allocator))
							_ = tls.transport_write_all(&s.tr, pdu.encode_control_pdu(s.user_id, s.io_channel_id, s.share_id, pdu.CTRLACTION_COOPERATE, context.temp_allocator))
							_ = tls.transport_write_all(&s.tr, pdu.encode_control_pdu(s.user_id, s.io_channel_id, s.share_id, pdu.CTRLACTION_REQUEST_CONTROL, context.temp_allocator))
							_ = tls.transport_write_all(&s.tr, pdu.encode_font_list_pdu(s.user_id, s.io_channel_id, s.share_id, context.temp_allocator))
						}
					case pdu.PDUTYPE_DEACTIVATEALLPDU:
						s.finalized = false
					case pdu.PDUTYPE_DATAPDU:
						if sd, e3 := pdu.decode_share_data(sc.payload); e3 == .None {
							switch sd.pdu_type2 {
							case pdu.PDUTYPE2_SAVE_SESSION_INFO:
								if cookie, ok := pdu.decode_save_session_info_arc(sd.payload); ok {
									s.arc_cookie = cookie
									if s.verbose {
										fmt.printf("[arc] (%s) saved auto-reconnect cookie (logon_id=%d)\n", s.label, cookie.logon_id)
									}
								}
							case pdu.PDUTYPE2_SET_ERROR_INFO_PDU:
								if len(sd.payload) >= 4 {
									ec := wire.read_cursor_init(sd.payload)
									err_code, _ := wire.read_u32_le(&ec)
									fmt.printf("[rdp] (%s) <- SetErrorInfo (code=0x%08x)\n", s.label, err_code)
									if err_code != 0 {
										s.connected = false
										if pdu.is_graceful_disconnect_error(err_code) {
											s.graceful_close = true
										} else {
											s.graceful_close = false
											s.reconnect_auto = err_code != pdu.ERRINFO_DISCONNECTED_BY_OTHERCONNECTION &&
											                   err_code != pdu.ERRINFO_SERVER_FRESH_CRED_REQUIRED
											if err_code == pdu.ERRINFO_DISCONNECTED_BY_OTHERCONNECTION ||
											   err_code == pdu.ERRINFO_SERVER_FRESH_CRED_REQUIRED ||
											   err_code >= 0x1000 {
												s.arc_cookie.valid = false
											}
											if len(s.disconnect_reason) > 0 {
												delete(s.disconnect_reason)
											}
											s.disconnect_reason = strings.clone(pdu.error_info_description(err_code))
										}
										return false, got_bytes
									}
								}
							case pdu.PDUTYPE2_FONTMAP:
								s.finalized = true
							}
						}
					}
				}
			}

		case .Fast_Path:
			s.finalized = true
			c := wire.read_cursor_init(s.frame_payload[:])
			for wire.remaining(&c) > 0 {
				upd, uerr := pdu.decode_fast_path_update(&c)
				if uerr != .None {
					break
				}
				switch upd.fragmentation {
				case pdu.FASTPATH_FRAGMENT_SINGLE:
					handle_fast_path_update(s, upd.update_code, upd.data)
				case pdu.FASTPATH_FRAGMENT_FIRST:
					clear(&s.fp_frag_buf)
					s.fp_frag_code = upd.update_code
					append(&s.fp_frag_buf, ..upd.data)
				case pdu.FASTPATH_FRAGMENT_NEXT:
					append(&s.fp_frag_buf, ..upd.data)
				case pdu.FASTPATH_FRAGMENT_LAST:
					append(&s.fp_frag_buf, ..upd.data)
					handle_fast_path_update(s, s.fp_frag_code, s.fp_frag_buf[:])
					clear(&s.fp_frag_buf)
				}
			}
		case .None:
		}
	}

	// Debounce & serialize dynamic display resize / HiDPI scale switch (MS-RDPEDISP).
	// Never send overlapping MonitorLayout PDUs before Windows finishes CMD_RESETGRAPHICS,
	// as overlapping mode switches can crash the remote display driver (SetErrorInfo 0x11).
	if s.resize_in_flight && time.tick_since(s.resize_sent_at) >= 1200 * time.Millisecond {
		s.resize_in_flight = false
	}
	if s.pending_resize && !s.resize_in_flight && s.has_disp_dvc && s.disp_caps_ready {
		if time.tick_since(s.pending_at) >= 250 * time.Millisecond {
			s.pending_resize = false
			req_scale := s.pending_scale if s.pending_scale >= 100 else 100
			if s.pending_w != s.disp.width || s.pending_h != s.disp.height || req_scale != s.desktop_scale {
				if s.verbose {
					fmt.printf("[disp] (%s) -> MonitorLayout (%dx%d @ %d%%)\n", s.label, s.pending_w, s.pending_h, req_scale)
				}
				s.desktop_scale = req_scale
				s.resize_in_flight = true
				s.resize_sent_at = time.tick_now()
				layout := dvc.encode_display_monitor_layout(s.pending_w, s.pending_h, req_scale, 0, context.temp_allocator)
				send_dvc_payload(s, s.disp_dvc_id, layout)
			}
		}
	}
	// Roll over rolling 1-second FPS & RX throughput counters for the diagnostics HUD.
	stat_elapsed := time.duration_seconds(time.tick_since(s.stat_window_start))
	if stat_elapsed >= 0.5 {
		s.diag_fps = f64(s.frames_window) / stat_elapsed
		s.diag_kbps = (f64(s.rx_bytes_window) / 1024.0) / stat_elapsed
		s.frames_window = 0
		s.rx_bytes_window = 0
		s.stat_window_start = time.tick_now()
	}

	return true, got_bytes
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
	clip_tag := " [NO-CLIP]" if (s != nil && !s.clip.enabled) else ""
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
	next := !s.clip.enabled
	cliprdr.client_set_enabled(&s.clip, next)
	cw.host.tab_bar_dirty = true
	client_window_update_title(cw)
	fmt.printf("[cliprdr] (%s) shared clipboard %s\n", s.label, "enabled" if next else "blocked")
}

client_window_schedule_active_resize :: proc(cw: ^Client_Window) {
	s := client_window_active_session(cw)
	if s == nil {
		return
	}
	if s.lock_resolution {
		s.pending_resize = false
		return
	}
	rw, rh, dsf := display.window_host_rdp_metrics(&cw.host, !s.profile.no_hidpi)
	s.pending_w = rw
	s.pending_h = rh
	s.pending_scale = dsf
	s.pending_at = time.tick_now()
	s.pending_resize = (rw != s.disp.width || rh != s.disp.height || dsf != s.desktop_scale)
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

client_window_set_active_tab :: proc(cw: ^Client_Window, idx: int) {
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
}

app_sync_menu :: proc(app: ^App) {
	cw := app.focused_window if app.focused_window != nil else (app.windows[0] if len(app.windows) > 0 else nil)
	if cw == nil {
		return
	}
	s := client_window_active_session(cw)
	clip_on := s.clip.enabled if s != nil else true
	display.app_menu_sync_state(cw.host.diag_visible, clip_on, cw.host.fullscreen, cw.host.grabbed)
}

app_ensure_audio_init :: proc(app: ^App, want_audio: bool) {
	if want_audio && !app.audio_inited {
		app.audio_player = audio.player_init(app.verbose)
		app.audio_recorder = audio.recorder_init(app.audio_player.subsystem_ok, app.verbose)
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

app_destroy_window :: proc(app: ^App, win_idx: int) {
	if win_idx < 0 || win_idx >= len(app.windows) {
		return
	}
	cw := app.windows[win_idx]
	for s in cw.tabs {
		if app.mic_owner == s && app.audio_inited {
			audio.recorder_close(&app.audio_recorder)
			app.mic_owner = nil
		}
		session_destroy(s)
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
}

app_close_tab :: proc(app: ^App, cw: ^Client_Window, tab_idx: int) {
	if cw == nil || tab_idx < 0 || tab_idx >= len(cw.tabs) {
		return
	}
	s := cw.tabs[tab_idx]
	if app.mic_owner == s && app.audio_inited {
		audio.recorder_close(&app.audio_recorder)
		app.mic_owner = nil
	}
	session_destroy(s)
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

	next_idx := min(cw.active_tab, len(cw.tabs) - 1)
	if tab_idx < cw.active_tab {
		next_idx = max(cw.active_tab - 1, 0)
	}
	cw.active_tab = -1
	client_window_set_active_tab(cw, next_idx)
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
	client_window_set_active_tab(new_win, 0)

	// Activate remaining tab in source window.
	src_win.active_tab = -1
	client_window_set_active_tab(src_win, min(idx, len(src_win.tabs) - 1))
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

// Keep existing RDP tabs alive & rendered while a modal New Tab / New Window dialog is open.
app_tick_background :: proc(userdata: rawptr) {
	app := cast(^App)userdata
	if app == nil {
		return
	}
	for wi := len(app.windows) - 1; wi >= 0; wi -= 1 {
		cw := app.windows[wi]
		for ti := len(cw.tabs) - 1; ti >= 0; ti -= 1 {
			alive, _ := session_pump_and_dispatch(cw.tabs[ti], app)
			if !alive {
				cw.host.tab_bar_dirty = true
			}
		}
		app_present_window(cw)
	}
}

app_build_diag_snapshot :: proc(cw: ^Client_Window, s: ^Session) -> display.Diag_Snapshot {
	port := s.profile.port if s.profile.port != 0 else 3389
	host_port := fmt.tprintf("%s:%d", s.profile.host, port)

	tls_info: string
	if s.pq_tun != nil {
		ver := s.pq_tun.tls_version if len(s.pq_tun.tls_version) > 0 else "TLS"
		trust := "CA verified" if s.pq_tun.cert_ca_verified else "Pinned"
		if len(s.pq_tun.tls_group) > 0 && len(s.pq_tun.cert_key_type) > 0 {
			tls_info = fmt.tprintf("PQ-Tunnel %s %s (%s, %s)", ver, s.pq_tun.tls_group, s.pq_tun.cert_key_type, trust)
		} else if len(s.pq_tun.tls_group) > 0 {
			tls_info = fmt.tprintf("PQ-Tunnel %s %s (%s)", ver, s.pq_tun.tls_group, trust)
		} else {
			tls_info = fmt.tprintf("PQ-Tunnel %s (%s)", ver, trust)
		}
	} else if s.tr.tls_active {
		ver := s.tr.tls_version if len(s.tr.tls_version) > 0 else "TLS"
		trust := "CA verified" if s.tr.cert_ca_verified else "Pinned"
		if len(s.tr.tls_group) > 0 && len(s.tr.cert_key_type) > 0 {
			tls_info = fmt.tprintf("%s %s (%s, %s)", ver, s.tr.tls_group, s.tr.cert_key_type, trust)
		} else if len(s.tr.tls_group) > 0 {
			tls_info = fmt.tprintf("%s %s (%s)", ver, s.tr.tls_group, trust)
		} else {
			tls_info = fmt.tprintf("%s (%s)", ver, trust)
		}
	} else {
		tls_info = "Standard RDP"
	}

	rdp_scale := s.desktop_scale if s.desktop_scale >= 100 else 100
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

	bw_str := fmt.tprintf("%.1f KB/s", s.diag_kbps)
	if s.diag_kbps >= 1024.0 {
		bw_str = fmt.tprintf("%.2f MB/s", s.diag_kbps / 1024.0)
	}
	perf_line := fmt.tprintf("%.1f fps | %s | %.1f ms", s.diag_fps, bw_str, s.diag_last_tick_ms)

	audio_state := "Audio:OFF"
	audio_on := false
	if !s.no_audio {
		if s.audio_muted {
			audio_state = "Audio:MUTE"
		} else if s.audio_negotiated {
			audio_state = "Audio:DVC" if s.audio_via_dvc else "Audio:SVC"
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
		frames_total  = s.frames_decoded,
		audio_state   = audio_state,
		audio_on      = audio_on,
		clipboard_on  = s.clip.enabled,
		hidpi_on      = !s.profile.no_hidpi,
		disp_ready    = s.disp_caps_ready,
		grab_on       = cw.host.grabbed,
		fullscreen_on = cw.host.fullscreen,
	}
}

ARC_MAX_AUTO_RETRIES :: 5

session_enter_reconnect :: proc(s: ^Session, app: ^App, cw: ^Client_Window) {
	// Clear local pressed-key tracking without writing to the already-closed socket.
	_ = display.display_release_all_keys(&s.disp, context.temp_allocator)
	tls.transport_close(&s.tr)
	if s.pq_tun != nil {
		tls.pq_tunnel_stop(s.pq_tun)
		s.pq_tun = nil
	}
	if app.mic_owner == s && app.audio_inited {
		audio.recorder_close(&app.audio_recorder)
		app.mic_owner = nil
	}
	if s.disp.is_active && app.audio_inited {
		audio.player_close_stream(&app.audio_player)
	}
	s.connected = false
	s.finalized = false
	s.reconnecting = true
	s.reconnect_now = false
	s.reconnect_attempt = 0
	if len(s.disconnect_reason) == 0 {
		s.disconnect_reason = strings.clone("Connection lost")
		s.reconnect_auto = true
	}
	s.reconnect_next_at = time.tick_add(time.tick_now(), 2 * time.Second)
	s.banner_last_tick = time.tick_now()
	cw.host.tab_bar_dirty = true
	cw.host.banner_dirty = true
	s.disp.dirty = true
	fmt.printf("[arc] (%s) %s (auto_retry=%v, has_cookie=%v)\n",
		s.label, s.disconnect_reason, s.reconnect_auto, s.arc_cookie.valid)
}

session_attempt_reconnect :: proc(s: ^Session, app: ^App, cw: ^Client_Window) -> bool {
	use_arc := s.arc_cookie.valid
	// Consume the cookie so a server-side post-handshake rejection (e.g. SetErrorInfo 0x112f)
	// never loops with a stale cookie; Windows issues a fresh cookie once the session is active.
	s.arc_cookie.valid = false
	arc_cs_pkt: []u8 = nil
	if use_arc {
		zero_rand: [16]u8
		verifier := auth.hmac_md5(s.arc_cookie.random_bits[:], zero_rand[:])
		arc_cs_pkt = pdu.encode_arc_cs_packet(s.arc_cookie, verifier, context.temp_allocator)
	}

	attempt_num := s.reconnect_attempt + 1
	fmt.printf("[arc] (%s) reconnecting (attempt %d, arc_cookie=%v)...\n",
		s.label, attempt_num, use_arc)

	pw_str := string(s.session_pw)
	fresh, ok, auth_failed, err_msg := session_connect(
		app, s.profile, pw_str, s.verbose, 1.0,
		arc_cs_pkt, s.disp.width, s.disp.height, s.desktop_scale,
	)
	// If ARC cookie was rejected/expired, retry once with a fresh CredSSP logon (no ARC cookie).
	if !ok && auth_failed && use_arc {
		fresh, ok, auth_failed, err_msg = session_connect(
			app, s.profile, pw_str, s.verbose, 1.0,
			nil, s.disp.width, s.disp.height, s.desktop_scale,
		)
	}

	if ok && fresh != nil {
		// Swap live transport & channel IDs into existing Session while keeping its Display & tab intact.
		tls.transport_close(&s.tr)
		if s.pq_tun != nil {
			tls.pq_tunnel_stop(s.pq_tun)
		}
		s.tr = fresh.tr
		fresh.tr = {}
		s.pq_tun = fresh.pq_tun
		fresh.pq_tun = nil

		s.user_id = fresh.user_id
		s.io_channel_id = fresh.io_channel_id
		s.drdynvc_chan_id = fresh.drdynvc_chan_id
		s.cliprdr_chan_id = fresh.cliprdr_chan_id
		s.rdpsnd_chan_id = fresh.rdpsnd_chan_id
		s.rdpdr_chan_id = fresh.rdpdr_chan_id
		s.share_id = fresh.share_id

		session_destroy(fresh)

		// Reset protocol state machines while preserving user toggles (clipboard, audio mute, mic).
		clip_enabled := s.clip.enabled
		clear(&s.fr.buf)
		clear(&s.frame_payload)
		clear(&s.fp_frag_buf)
		dvc.manager_destroy(&s.dvc_mgr)
		s.dvc_mgr = dvc.manager_init()
		cliprdr.client_destroy(&s.clip)
		s.clip = cliprdr.client_init()
		cliprdr.client_set_enabled(&s.clip, clip_enabled)
		rdpsnd.client_reset(&s.audio_client)
		rdpsnd.audin_client_reset(&s.audin_client)
		dvc.svc_reassembler_destroy(&s.audio_svc)
		s.audio_svc = dvc.svc_reassembler_init()
		rdpsnd.rdpdr_stub_destroy(&s.rdpdr_stub)
		s.rdpdr_stub = rdpsnd.rdpdr_stub_init("ordp", s.verbose)
		for drv in s.profile.drives {
			rdpsnd.rdpdr_stub_add_drive(&s.rdpdr_stub, drv.name, drv.path)
		}
		dvc.svc_reassembler_destroy(&s.rdpdr_svc)
		s.rdpdr_svc = dvc.svc_reassembler_init()
		egfx.zgfx_destroy(&s.zgfx)
		s.zgfx = egfx.zgfx_init()
		s.disp.in_egfx_frame = false
		display.display_reset_graphics(&s.disp, s.disp.width, s.disp.height)

		s.has_egfx_dvc = false
		s.has_disp_dvc = false
		s.disp_caps_ready = false
		s.has_audio_dvc = false
		s.has_audin_dvc = false
		s.finalized = false
		s.resize_in_flight = false
		s.pending_resize = false
		s.graceful_close = false
		s.connected = true
		s.reconnecting = false
		s.reconnect_now = false
		s.reconnect_attempt = 0
		if len(s.disconnect_reason) > 0 {
			delete(s.disconnect_reason)
			s.disconnect_reason = ""
		}

		s.disp.dirty = true
		cw.host.tab_bar_dirty = true
		cw.host.banner_dirty = true
		cw.host.diag_dirty = true
		fmt.printf("[arc] (%s) reconnected successfully\n", s.label)
		return true
	}

	s.reconnect_attempt += 1
	if len(s.disconnect_reason) > 0 {
		delete(s.disconnect_reason)
	}
	s.disconnect_reason = strings.clone(err_msg if len(err_msg) > 0 else "Reconnect failed")
	if auth_failed || s.reconnect_attempt >= ARC_MAX_AUTO_RETRIES {
		s.reconnect_auto = false
	} else {
		backoffs := [5]time.Duration{
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			15 * time.Second,
			30 * time.Second,
		}
		delay := backoffs[min(s.reconnect_attempt - 1, len(backoffs) - 1)]
		s.reconnect_next_at = time.tick_add(time.tick_now(), delay)
	}
	s.banner_last_tick = time.tick_now()
	cw.host.banner_dirty = true
	return false
}

app_present_window :: proc(cw: ^Client_Window) {
	tab_infos := make([]display.Tab_Info, len(cw.tabs), context.temp_allocator)
	for s, i in cw.tabs {
		tab_infos[i] = display.Tab_Info {
			label             = s.label,
			connected         = s.connected,
			clipboard_enabled = s.clip.enabled,
			audio_muted       = s.no_audio || s.audio_muted,
			mic_available     = s.mic_attached,
			mic_enabled       = s.mic_attached && s.mic_enabled,
			lock_resolution   = s.lock_resolution,
		}
	}
	active := client_window_active_session(cw)
	active_disp := &active.disp if active != nil else nil
	diag_ptr: ^display.Diag_Snapshot = nil
	diag_snap: display.Diag_Snapshot
	if cw.host.diag_visible && active != nil {
		if time.tick_since(active.diag_last_refresh) >= 250 * time.Millisecond {
			active.diag_last_refresh = time.tick_now()
			cw.host.diag_dirty = true
		}
		diag_snap = app_build_diag_snapshot(cw, active)
		diag_ptr = &diag_snap
	}
	banner_ptr: ^display.Reconnect_Banner_Info = nil
	banner_info: display.Reconnect_Banner_Info
	if active != nil && active.reconnecting {
		reason := active.disconnect_reason if len(active.disconnect_reason) > 0 else "Connection lost"
		msg: string
		if active.reconnect_auto && active.reconnect_attempt < ARC_MAX_AUTO_RETRIES {
			rem_s := int(time.duration_seconds(time.tick_diff(time.tick_now(), active.reconnect_next_at))) + 1
			if rem_s < 1 {
				msg = fmt.tprintf("%s — reconnecting (%d/%d)...", reason, active.reconnect_attempt + 1, ARC_MAX_AUTO_RETRIES)
			} else {
				msg = fmt.tprintf("%s — retrying in %ds (%d/%d)", reason, rem_s, active.reconnect_attempt + 1, ARC_MAX_AUTO_RETRIES)
			}
		} else {
			msg = fmt.tprintf("%s — click Reconnect to try again", reason)
		}
		banner_info = display.Reconnect_Banner_Info{visible = true, message = msg}
		banner_ptr = &banner_info
	}
	display.window_host_present(&cw.host, active_disp, tab_infos, cw.active_tab, diag_ptr, banner_ptr)
}

// Open a new connection interactively (with profile picker) and attach it as a tab or separate window.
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

	for {
		pr := display.prompt_connection(
			&app.store,
			seed,
			show_profile_list = show_profile_list,
			default_new_window = default_new_win,
			allow_new_window_btn = target_win != nil,
			error_msg = err_msg,
			shared_font = &app.font if app.font_loaded else nil,
			on_tick = app_tick_background if len(app.windows) > 0 else nil,
			on_tick_data = rawptr(app),
			verbose = app.verbose,
		)
		if !pr.accepted {
			return false
		}

		pw_owned := pr.password
		pw_str := string(pw_owned)
		init_density: f32 = display.window_host_pixel_density(&target_win.host) if target_win != nil else (pr.display_density if pr.display_density > 0.5 else display.query_primary_display_density())
		s, ok, _, conn_err := session_connect(app, pr.profile, pw_str, app.verbose, init_density)
		wipe_password(&pw_owned, &pw_str)

		if !ok {
			if len(err_msg) > 0 {
				delete(err_msg)
			}
			err_msg = strings.clone(conn_err)
			free_all(context.temp_allocator)
			config.profile_destroy(&seed)
			seed = pr.profile
			continue
		}
		free_all(context.temp_allocator)

		// Save/update profile options + any pinned cert on successful login (password is never saved).
		config.store_upsert(&app.store, s.profile)
		_ = config.store_save(&app.store)
		config.profile_destroy(&pr.profile)

		app_ensure_audio_init(app, !s.no_audio || s.mic_attached)

		dest_win := target_win
		if dest_win == nil || pr.open_in_new {
			new_win, win_ok := app_create_window(app, fmt.tprintf("ordp - %s", s.label), s.profile.width, s.profile.height, s.profile.sw_render)
			if !win_ok {
				session_destroy(s)
				return false
			}
			dest_win = new_win
		}

		session_init_display(s, dest_win, true)
		append(&dest_win.tabs, s)
		client_window_set_active_tab(dest_win, len(dest_win.tabs) - 1)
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
		store   = config.store_init(),
		windows = make([dynamic]^Client_Window, 0, 4),
		verbose = verbose,
		running = true,
	}
	_ = config.store_load(&app.store)
	defer {
		for len(app.windows) > 0 {
			app_destroy_window(&app, len(app.windows) - 1)
		}
		delete(app.windows)
		if app.audio_inited {
			audio.recorder_destroy(&app.audio_recorder)
			audio.player_destroy(&app.audio_player)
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
		s, ok, _, err_msg := session_connect(&app, prof_owned, password, app.verbose, display.query_primary_display_density())
		wipe_password(&pw_owned, &password)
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
			session_destroy(s)
			os.exit(1)
		}
		app_ensure_audio_init(&app, !s.no_audio || s.mic_attached)
		session_init_display(s, cw, true)
		append(&cw.tabs, s)
		client_window_set_active_tab(cw, 0)
	}

	// ========================================================================
	// Main Multi-Window, Multi-Tab Session Event Loop
	// ========================================================================

	for app.running && len(app.windows) > 0 {
		free_all(context.temp_allocator)
		t0 := time.tick_now()

		// 1. Pump network traffic for ALL tabs in ALL open windows so background tabs never time out.
		// Automatically close any tab whose remote session disconnected (Windows Disconnect/Logoff/EOF).
		total_bytes := 0
		for wi := len(app.windows) - 1; wi >= 0; wi -= 1 {
			cw := app.windows[wi]
			for ti := len(cw.tabs) - 1; ti >= 0; ti -= 1 {
				s := cw.tabs[ti]
				if s.connected {
					alive, nbytes := session_pump_and_dispatch(s, &app)
					total_bytes += nbytes
					if alive {
						session_pump_audin(s, &app)
					} else if s.graceful_close {
						was_last_tab := len(cw.tabs) == 1
						app_close_tab(&app, cw, ti)
						if was_last_tab {
							break
						}
					} else {
						session_enter_reconnect(s, &app, cw)
					}
				} else if s.reconnecting {
					should_try := s.reconnect_now ||
						(s.reconnect_auto && s.reconnect_attempt < ARC_MAX_AUTO_RETRIES &&
						 time.tick_diff(s.reconnect_next_at, time.tick_now()) >= 0)
					if should_try {
						s.reconnect_now = false
						_ = session_attempt_reconnect(s, &app, cw)
					} else if s.reconnect_auto && time.tick_since(s.banner_last_tick) >= 500 * time.Millisecond {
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
		for {
			raw_ev, has_ev := display.poll_raw_event()
			if !has_ev {
				break
			}
			wid := display.event_window_id(&raw_ev)
			cw := app_find_window_by_id(&app, u32(wid))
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

			aev := display.translate_window_event(&raw_ev, host_ptr, active_disp)
			switch aev.kind {
			case .None:

			case .Quit_All:
				app.running = false

			case .Window_Close:
				if cw != nil {
					for w, wi in app.windows {
						if w == cw {
							app_destroy_window(&app, wi)
							break
						}
					}
					if len(app.windows) == 0 {
						app.running = false
					}
				}

			case .Window_Resized:
				if cw != nil {
					display.window_host_close_menu(&cw.host, active_disp)
					display.window_host_on_resize(&cw.host, aev.new_w, aev.new_h)
					if active != nil {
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
					app_sync_menu(&app)
					if active != nil {
						display.display_restore_cursor(&active.disp)
						session_sync_local_clipboard(active, &app)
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
					session_sync_local_clipboard(s, &app)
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
						app_sync_menu(&app)
					case .Toggle_Grab:
						_ = display.window_host_toggle_grab(&cw.host)
						client_window_update_title(cw)
						app_sync_menu(&app)
					case .Toggle_Clipboard:
						client_window_toggle_active_clipboard(cw)
						cw.host.diag_dirty = true
						app_sync_menu(&app)
					case .Toggle_Diag:
						_ = display.window_host_toggle_diag(&cw.host, active_disp)
						app_sync_menu(&app)
					case .New_Tab:
						_ = app_open_interactive_connection(&app, cw, config.profile_default(), true, false)
						app_sync_menu(&app)
					case .New_Window:
						_ = app_open_interactive_connection(&app, cw, config.profile_default(), true, true)
						app_sync_menu(&app)
					case .Detach_Tab:
						app_detach_active_tab(&app, cw)
						app_sync_menu(&app)
					case .Close_Tab:
						app_close_tab(&app, cw, cw.active_tab)
						app_sync_menu(&app)
					case .Prev_Tab:
						if len(cw.tabs) > 1 {
							client_window_set_active_tab(cw, (cw.active_tab + len(cw.tabs) - 1) % len(cw.tabs))
							app_sync_menu(&app)
						}
					case .Next_Tab:
						if len(cw.tabs) > 1 {
							client_window_set_active_tab(cw, (cw.active_tab + 1) % len(cw.tabs))
							app_sync_menu(&app)
						}
					case .Select_Tab:
						if aev.tab_index >= 0 && aev.tab_index < len(cw.tabs) {
							client_window_set_active_tab(cw, aev.tab_index)
							app_sync_menu(&app)
						}
					}
				}

			case .Tab_Bar_Click:
				if cw != nil {
					hit := display.window_host_hit_test_tab_bar(&cw.host, aev.mouse_x, aev.mouse_y, len(cw.tabs), active_disp)
					switch hit.kind {
					case .None:
					case .Select_Tab:
						client_window_set_active_tab(cw, hit.tab_index)
						app_sync_menu(&app)
					case .Close_Tab:
						target_idx := hit.tab_index if hit.tab_index >= 0 else cw.active_tab
						app_close_tab(&app, cw, target_idx)
						app_sync_menu(&app)
					case .Reconnect_Tab:
						if active != nil && active.reconnecting {
							active.reconnect_attempt = 0
							active.reconnect_auto = true
							active.reconnect_now = true
							cw.host.banner_dirty = true
						}
					case .New_Tab:
						if active != nil {
							session_release_keys(active)
						}
						_ = app_open_interactive_connection(&app, cw, config.profile_default(), true, false)
						app_sync_menu(&app)
					case .New_Window:
						if active != nil {
							session_release_keys(active)
						}
						_ = app_open_interactive_connection(&app, cw, config.profile_default(), true, true)
						app_sync_menu(&app)
					case .Detach_Tab:
						app_detach_active_tab(&app, cw)
						app_sync_menu(&app)
					case .Toggle_Audio_Mute:
						if active != nil && !active.no_audio {
							active.audio_muted = !active.audio_muted
							if active.audio_muted && app.audio_inited {
								audio.player_close_stream(&app.audio_player)
							}
							cw.host.tab_bar_dirty = true
							cw.host.diag_dirty = true
						}
					case .Toggle_Mic:
						if active != nil && active.mic_attached {
							active.mic_enabled = !active.mic_enabled
							if active.mic_enabled && app.audio_inited {
								audio.recorder_reset_failure(&app.audio_recorder)
							} else if !active.mic_enabled && app.mic_owner == active && app.audio_inited {
								audio.recorder_close(&app.audio_recorder)
								app.mic_owner = nil
							}
							cw.host.tab_bar_dirty = true
							cw.host.diag_dirty = true
						}
					case .Toggle_Grab:
						_ = display.window_host_toggle_grab(&cw.host)
						client_window_update_title(cw)
						app_sync_menu(&app)
					case .Toggle_Diag:
						_ = display.window_host_toggle_diag(&cw.host, active_disp)
						app_sync_menu(&app)
					case .Toggle_Pin:
						_ = display.window_host_toggle_pin(&cw.host)
					case .Toggle_Clipboard:
						client_window_toggle_active_clipboard(cw)
						cw.host.diag_dirty = true
						app_sync_menu(&app)
					case .Toggle_Lock_Resolution:
						if active != nil {
							active.lock_resolution = !active.lock_resolution
							if active.lock_resolution {
								active.pending_resize = false
							} else {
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
						app_sync_menu(&app)
					case .Show_About:
						if active != nil {
							session_release_keys(active)
						}
						display.show_about_dialog(&app.font, app_tick_background, &app)
					}
				}

			case .RDP_Packet:
				if active != nil && active.finalized && active.connected && len(aev.packet) > 0 {
					_ = tls.transport_write_all(&active.tr, aev.packet)
				}
			}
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
				display.show_about_dialog(&app.font, app_tick_background, &app)
			}
			app_sync_menu(&app)
		}
		t2 := time.tick_now()

		// 3. Present all dirty windows.
		for cw in app.windows {
			if cw.aspect_snap_pending && time.tick_since(cw.aspect_snap_at) >= 120 * time.Millisecond {
				cw.aspect_snap_pending = false
				client_window_sync_aspect_lock(cw, true)
				if s := client_window_active_session(cw); s != nil {
					s.disp.dirty = true
				}
			}
			app_present_window(cw)
		}
		t3 := time.tick_now()

		total_ms := time.duration_milliseconds(time.tick_diff(t0, t3))
		for cw in app.windows {
			if active := client_window_active_session(cw); active != nil {
				active.diag_last_tick_ms = total_ms
			}
		}
		if app.verbose && total_ms >= 150.0 {
			fmt.printf(
				"[perf] slow tick %.1fms (net=%.1fms/%dB, input=%.1fms, present=%.1fms)\n",
				total_ms,
				time.duration_milliseconds(time.tick_diff(t0, t1)),
				total_bytes,
				time.duration_milliseconds(time.tick_diff(t1, t2)),
				time.duration_milliseconds(time.tick_diff(t2, t3)),
			)
		}
		if total_bytes == 0 {
			time.sleep(2 * time.Millisecond)
		}
	}
}
