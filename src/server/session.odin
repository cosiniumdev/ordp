#+build !windows
package server

import "base:intrinsics"
import "core:encoding/endian"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:simd"
import "core:slice"
import "core:strings"
import "core:sys/posix"
import "core:time"
import "../auth"
import "../cliprdr"
import "../dvc"
import "../egfx"
import "../pdu"
import "../rdpsnd"
import "../tls"
import "../wire"

// Stage-1 RDP server session state machine:
// X.224 -> TLS -> CredSSP/NTLMv2 or SSL+PAM -> MCS/GCC -> Licensing -> Demand Active ->
// Finalization -> DRDYNVC (EGFX + DisplayControl) -> interactive test-pattern framebuffer + Fast-Path input.

SERVER_CHANNEL_ID :: u16(1002)
IO_CHANNEL_ID     :: u16(1003)
FIRST_STATIC_CHAN :: u16(1004)
SERVER_SHARE_ID   :: u32(0x000103EA)

EGFX_DVC_ID   :: u32(1)
DISP_DVC_ID   :: u32(2)
RDPSND_DVC_ID :: u32(3)

TILE_SIZE :: 64

Auth_Mode :: enum {
	Both,
	CredSSP,
	SSL,
}

Server_Config :: struct {
	listen_addr:  string,
	listen_port:  u16,
	cert_path:    string,
	key_path:     string,
	cert_type:    string,
	ntlm_db_path: string,
	pam_service:  string,
	use_pam:      bool,
	auth_mode:    Auth_Mode,
	backend:      Backend_Kind,
	encoder_mode: Encoder_Mode,
	vaapi_device: string,
	crf:          int,
	no_clipboard:    bool,
	clipboard_ttl:   time.Duration,
	no_audio:        bool,
	audio_device: string,
	session_cmd:        string,
	wayland_compositor: string,
	runtime_dir:        string,
	virtual_display: bool,
	virtual_w:       int,
	virtual_h:       int,
	once:            bool,
	verbose:         bool,
}

when ODIN_OS == .Darwin {
	Session_Manager_Arg :: struct {}
} else {
	Session_Manager_Arg :: Session_Manager
}

Session :: struct {
	cfg:                ^Server_Config,
	srv_tls:            ^tls.Server_TLS,
	ntlm_store:         ^auth.NTLM_User_Store,
	session_mgr:        ^Session_Manager_Arg,
	attach_gen:         u64,
	avc420_enabled:     bool,
	h264:               H264_Encoder,
	annexb_buf:         [dynamic]u8,
	tr:                 tls.Transport,
	peer_ip:            string,
	username:           string,
	selected_protocol:  u32,
	width:              int,
	height:             int,
	desktop_scale:      u32,
	client_user_id:     u16,
	client_no_audio:    bool,
	drdynvc_channel_id: u16,
	cliprdr_channel_id: u16,
	rdpsnd_channel_id:  u16,
	dvc_mgr:            dvc.Server_Manager,
	clip_svc:           dvc.SVC_Reassembler,
	clip_srv:           cliprdr.Server,
	rdpsnd_svc:         dvc.SVC_Reassembler,
	rdpsnd_srv:         rdpsnd.Server,
	rdpsnd_use_dvc:     bool,
	audio_backend_ok:   bool,
	egfx_open:          bool,
	egfx_ready:         bool,
	disp_open:          bool,
	frame_id:           u32,
	frames_in_flight:   int,
	total_frames_acked: u32,
	cursor_x:           int,
	cursor_y:           int,
	cursor_buttons:     u16,
	last_scancode:      u8,
	last_key_time:      time.Time,
	fb:                 []u8,
	prev_fb:            []u8,
	full_redraw:        bool,
	rx_buf:             [dynamic]u8,
	running:            bool,
	// Platform-specific desktop backend state
	using plat:         Session_Platform,
	use_mac:            bool,
	mac_dirty:          bool,
	use_x11:            bool,
	x11_dirty:          bool,
	use_wl:             bool,
	wl_dirty:           bool,
}

when ODIN_OS == .Darwin {
	Session_Platform :: struct {
		mac: MacOS_Backend,
	}
} else {
	Session_Platform :: struct {
		managed:   ^Managed_Session,
		x11:       X11_Backend,
		xclip:     X11_Clipboard,
		wl:        Wayland_Backend,
		audio_cap: Audio_Capture,
	}
}

@(private)
session_autorelease_push :: proc() -> rawptr {
	when ODIN_OS == .Darwin {
		return macos_autorelease_push()
	} else {
		return nil
	}
}

@(private)
session_autorelease_pop :: proc(pool: rawptr) {
	when ODIN_OS == .Darwin {
		macos_autorelease_pop(pool)
	} else {
		_ = pool
	}
}

// ============================================================================
// Framing helpers (blocking for handshake, non-blocking buffered for main loop)
// ============================================================================

@(private)
read_tpkt_blocking :: proc(tr: ^tls.Transport, out: ^[dynamic]u8) -> tls.Error {
	clear(out)
	hdr: [4]u8
	err := tls.transport_read_exact(tr, hdr[:])
	if err != .None {
		return err
	}
	if hdr[0] != pdu.TPKT_VERSION {
		return .IO_Error
	}
	total_len, _ := endian.get_u16(hdr[2:4], .Big)
	if total_len < 4 {
		return .IO_Error
	}
	body_len := int(total_len) - 4
	resize(out, body_len)
	if body_len > 0 {
		return tls.transport_read_exact(tr, out[:])
	}
	return .None
}

@(private)
read_der_pdu_blocking :: proc(tr: ^tls.Transport, out: ^[dynamic]u8) -> tls.Error {
	clear(out)
	hdr: [2]u8
	err := tls.transport_read_exact(tr, hdr[:])
	if err != .None {
		return err
	}
	if hdr[0] != 0x30 {
		return .IO_Error
	}
	append(out, hdr[0], hdr[1])

	body_len := 0
	if (hdr[1] & 0x80) == 0 {
		body_len = int(hdr[1])
	} else {
		nlen := int(hdr[1] & 0x7F)
		if nlen == 0 || nlen > 4 {
			return .IO_Error
		}
		lbuf: [4]u8
		lerr := tls.transport_read_exact(tr, lbuf[:nlen])
		if lerr != .None {
			return lerr
		}
		for i in 0 ..< nlen {
			append(out, lbuf[i])
			body_len = (body_len << 8) | int(lbuf[i])
		}
	}
	if body_len > 65536 {
		return .IO_Error
	}
	old := len(out)
	resize(out, old + body_len)
	if body_len > 0 {
		return tls.transport_read_exact(tr, out[old:])
	}
	return .None
}

// Extract one complete TPKT (is_fastpath=false, returns body without 4-byte TPKT header)
// or Fast-Path Input PDU (is_fastpath=true, returns full Fast-Path packet) from rx_buf.
@(private)
try_pop_packet :: proc(rx: ^[dynamic]u8, pkt_out: ^[dynamic]u8) -> (is_fastpath: bool, ok: bool, bad: bool) {
	if len(rx) < 2 {
		return false, false, false
	}
	b0 := rx[0]
	if b0 == pdu.TPKT_VERSION {
		if len(rx) < 4 {
			return false, false, false
		}
		total_u16, _ := endian.get_u16(rx[2:4], .Big)
		total := int(total_u16)
		if total < 4 {
			return false, false, true
		}
		if len(rx) < total {
			return false, false, false
		}
		clear(pkt_out)
		append(pkt_out, ..rx[4:total])
		rem := len(rx) - total
		if rem > 0 {
			copy(rx[:rem], rx[total:])
		}
		resize(rx, rem)
		return false, true, false
	}

	// Fast-Path Input PDU: header(1) + length1(1) [+ length2(1) if len1 & 0x80]
	len1 := rx[1]
	total := 0
	if (len1 & 0x80) != 0 {
		if len(rx) < 3 {
			return true, false, false
		}
		total = (int(len1 & 0x7F) << 8) | int(rx[2])
		if total < 3 {
			return true, false, true
		}
	} else {
		total = int(len1)
		if total < 2 {
			return true, false, true
		}
	}
	if len(rx) < total {
		return true, false, false
	}
	clear(pkt_out)
	append(pkt_out, ..rx[:total])
	rem := len(rx) - total
	if rem > 0 {
		copy(rx[:rem], rx[total:])
	}
	resize(rx, rem)
	return true, true, false
}

// ============================================================================
// Outbound Channel Helpers
// ============================================================================

@(private)
send_dvc_chunks :: proc(s: ^Session, dvc_channel_id: u32, payload: []u8) -> tls.Error {
	if s.drdynvc_channel_id == 0 {
		return .None
	}
	chunks := dvc.encode_data_messages(dvc_channel_id, payload, context.temp_allocator)
	for ch in chunks {
		pkt := pdu.encode_mcs_send_data_indication(SERVER_CHANNEL_ID, s.drdynvc_channel_id, ch, context.temp_allocator)
		if err := tls.transport_write_all(&s.tr, pkt); err != .None {
			return err
		}
	}
	return .None
}

@(private)
send_egfx_batch :: proc(s: ^Session, raw_egfx: []u8, compress := false) -> tls.Error {
	wrapped := egfx.zgfx_compress(raw_egfx, context.temp_allocator) if compress else egfx.zgfx_wrap_uncompressed(raw_egfx, context.temp_allocator)
	return send_dvc_chunks(s, EGFX_DVC_ID, wrapped)
}

@(private)
send_drdynvc_control :: proc(s: ^Session, svc_chunk: []u8) -> tls.Error {
	if s.drdynvc_channel_id == 0 {
		return .None
	}
	pkt := pdu.encode_mcs_send_data_indication(SERVER_CHANNEL_ID, s.drdynvc_channel_id, svc_chunk, context.temp_allocator)
	return tls.transport_write_all(&s.tr, pkt)
}

@(private)
send_svc_payload :: proc(s: ^Session, channel_id: u16, payload: []u8, extra_flags: u32 = 0) -> tls.Error {
	if channel_id == 0 {
		return .None
	}
	chunks := dvc.encode_svc_chunks(payload, extra_flags, context.temp_allocator)
	for ch in chunks {
		pkt := pdu.encode_mcs_send_data_indication(SERVER_CHANNEL_ID, channel_id, ch, context.temp_allocator)
		if err := tls.transport_write_all(&s.tr, pkt); err != .None {
			return err
		}
	}
	return .None
}

@(private)
send_rdpsnd_pdu :: proc(s: ^Session, payload: []u8) -> tls.Error {
	if s.rdpsnd_use_dvc {
		return send_dvc_chunks(s, RDPSND_DVC_ID, payload)
	}
	return send_svc_payload(s, s.rdpsnd_channel_id, payload, 0)
}

@(private)
handle_rdpsnd_client_pdu :: proc(s: ^Session, payload: []u8) -> tls.Error {
	ev, err := rdpsnd.server_process_pdu(&s.rdpsnd_srv, payload, context.temp_allocator)
	if err != .None {
		return .None
	}
	for out_p in ev.outgoing_pdus {
		if werr := send_rdpsnd_pdu(s, out_p); werr != .None {
			return werr
		}
	}
	when ODIN_OS == .Darwin {
		if ev.ready_changed && s.audio_backend_ok && s.use_mac {
			fmt_sel := s.rdpsnd_srv.selected_format
			if !macos_audio_configure(&s.mac, fmt_sel.samples_per_sec, fmt_sel.channels) {
				s.audio_backend_ok = false
				_ = send_rdpsnd_pdu(s, rdpsnd.encode_server_close(context.temp_allocator))
			}
		}
	} else {
		if ev.ready_changed && s.audio_backend_ok && !s.audio_cap.active && !s.audio_cap.failed {
			fmt_sel := s.rdpsnd_srv.selected_format
			audio_priv: Child_Priv_Spec
			user_rt := ""
			if s.managed != nil {
				if posix.getuid() == 0 && s.managed.owner_uid != 0 {
					if uid_id, uok := lookup_user_identity(s.managed.username, context.temp_allocator); uok {
						audio_priv = prepare_child_priv_spec(&uid_id, context.temp_allocator)
					}
				}
				cand_rt := fmt.tprintf("/run/user/%d", u32(s.managed.owner_uid))
				if os.exists(cand_rt) {
					user_rt = cand_rt
				}
			}
			if !audio_capture_start(&s.audio_cap, fmt_sel.samples_per_sec, fmt_sel.channels, s.cfg.audio_device, s.cfg.verbose, audio_priv, user_rt) {
				s.audio_backend_ok = false
				s.audio_cap.failed = true
				_ = send_rdpsnd_pdu(s, rdpsnd.encode_server_close(context.temp_allocator))
			}
		}
	}
	return .None
}

@(private)
handle_cliprdr_svc :: proc(s: ^Session, raw_svc: []u8) -> tls.Error {
	if s.cfg.no_clipboard || s.cliprdr_channel_id == 0 {
		return .None
	}
	payload, ready, rerr := dvc.svc_reassembler_feed(&s.clip_svc, raw_svc)
	if rerr != .None || !ready || len(payload) == 0 {
		return .None
	}
	res, cerr := cliprdr.server_process_pdu(&s.clip_srv, payload, context.temp_allocator)
	if cerr != .None {
		return .None
	}
	for out_p in res.outgoing_pdus {
		if werr := send_svc_payload(s, s.cliprdr_channel_id, out_p, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); werr != .None {
			return werr
		}
	}
	if res.has_remote_files && len(res.remote_files) > 0 {
		when ODIN_OS == .Darwin {
			if s.use_mac {
				macos_clipboard_set_files(&s.mac, res.remote_files)
			}
			fmt.printf("[ordpd] %s: clipboard received %d file(s) -> macOS pasteboard\n", s.peer_ip, len(res.remote_files))
		} else {
			if s.use_wl && s.wl.clip.active {
				wayland_clipboard_set_files(&s.wl.clip, &s.wl.conn, res.remote_files)
				fmt.printf("[ordpd] %s: clipboard received %d file(s) -> Wayland\n", s.peer_ip, len(res.remote_files))
			}
		}
	} else if res.has_remote_png && len(res.remote_png) > 0 {
		when ODIN_OS == .Darwin {
			if s.use_mac {
				macos_clipboard_set_png(&s.mac, res.remote_png)
			}
			if s.cfg.verbose {
				fmt.printf("[ordpd] clipboard client -> macOS (%d bytes PNG)\n", len(res.remote_png))
			}
		} else {
			if s.use_wl && s.wl.clip.active {
				wayland_clipboard_set_png(&s.wl.clip, &s.wl.conn, res.remote_png)
				if s.cfg.verbose {
					fmt.printf("[ordpd] clipboard client -> Wayland (%d bytes PNG)\n", len(res.remote_png))
				}
			}
		}
	} else if res.has_remote_text {
		when ODIN_OS == .Darwin {
			if s.use_mac {
				macos_clipboard_set_text(&s.mac, res.remote_text)
			}
			if s.cfg.verbose {
				fmt.printf("[ordpd] clipboard client -> macOS (%d bytes)\n", len(res.remote_text))
			}
		} else {
			if s.use_wl && s.wl.clip.active {
				wayland_clipboard_set_text(&s.wl.clip, &s.wl.conn, res.remote_text)
				if s.cfg.verbose {
					fmt.printf("[ordpd] clipboard client -> Wayland (%d bytes)\n", len(res.remote_text))
				}
			} else if s.use_x11 && s.xclip.active {
				x11_clipboard_set_text(&s.xclip, res.remote_text)
				if s.cfg.verbose {
					fmt.printf("[ordpd] clipboard client -> X11 (%d bytes)\n", len(res.remote_text))
				}
			}
		}
	}
	return .None
}

// ============================================================================
// Framebuffer & Interactive Test Pattern Renderer
// ============================================================================

@(private)
session_set_dimensions :: proc(s: ^Session, w, h: int, alloc_fb := true, alloc_prev := true) {
	cw := clamp(w, 200, 8192) & ~int(1)
	ch := clamp(h, 200, 8192)
	s.width = cw
	s.height = ch
	delete(s.fb)
	delete(s.prev_fb)
	s.fb = nil
	s.prev_fb = nil
	n := cw * ch * 4
	if alloc_fb {
		s.fb = make([]u8, n)
	}
	if alloc_prev {
		s.prev_fb = make([]u8, n)
	}
	s.cursor_x = clamp(s.cursor_x, 0, cw - 1)
	s.cursor_y = clamp(s.cursor_y, 0, ch - 1)
	s.full_redraw = true
}

@(private)
session_alloc_framebuffer :: proc(s: ^Session, w, h: int) {
	session_set_dimensions(s, w, h, true, true)
}

@(private)
put_pixel_bgrx :: #force_inline proc(fb: []u8, w, h, x, y: int, r, g, b: u8) {
	if x < 0 || y < 0 || x >= w || y >= h {
		return
	}
	off := (y * w + x) * 4
	fb[off + 0] = b
	fb[off + 1] = g
	fb[off + 2] = r
	fb[off + 3] = 0xFF
}

@(private)
fill_rect_bgrx :: proc(fb: []u8, w, h, rx, ry, rw, rh: int, r, g, b: u8) {
	x0 := max(rx, 0)
	y0 := max(ry, 0)
	x1 := min(rx + rw, w)
	y1 := min(ry + rh, h)
	for y in y0 ..< y1 {
		row := y * w * 4
		for x in x0 ..< x1 {
			off := row + x * 4
			fb[off + 0] = b
			fb[off + 1] = g
			fb[off + 2] = r
			fb[off + 3] = 0xFF
		}
	}
}

@(private)
render_test_pattern :: proc(s: ^Session, tick_ms: u64) {
	w := s.width
	h := s.height
	if w <= 0 || h <= 0 || len(s.fb) != w * h * 4 {
		return
	}

	// Clean dark-slate gradient desktop with subtle 64px tile grid
	for y in 0 ..< h {
		row := y * w * 4
		gy := (y & 63) == 0
		base_r := u8(18 + (y * 18) / h)
		base_g := u8(24 + (y * 24) / h)
		base_b := u8(36 + (y * 36) / h)
		for x in 0 ..< w {
			off := row + x * 4
			if gy || (x & 63) == 0 {
				s.fb[off + 0] = base_b + 14
				s.fb[off + 1] = base_g + 10
				s.fb[off + 2] = base_r + 8
			} else {
				s.fb[off + 0] = base_b
				s.fb[off + 1] = base_g
				s.fb[off + 2] = base_r
			}
			s.fb[off + 3] = 0xFF
		}
	}

	// Animated accent ribbon along the top bar
	bar_h := 6
	phase := int((tick_ms / 16) % u64(max(w, 1)))
	for x in 0 ..< w {
		dist := abs(((x - phase + w) % w) - w / 2)
		glow := u8(max(0, 180 - (dist * 360) / max(w, 1)))
		for y in 0 ..< bar_h {
			put_pixel_bgrx(s.fb, w, h, x, y, 40 + glow / 2, 130 + glow / 2, 220)
		}
	}

	// Center card frame
	cw := min(420, w - 40)
	ch := min(180, h - 40)
	cx := (w - cw) / 2
	cy := (h - ch) / 2
	fill_rect_bgrx(s.fb, w, h, cx, cy, cw, ch, 26, 33, 46)
	// Border
	fill_rect_bgrx(s.fb, w, h, cx, cy, cw, 2, 72, 148, 232)
	fill_rect_bgrx(s.fb, w, h, cx, cy + ch - 2, cw, 2, 54, 72, 98)
	fill_rect_bgrx(s.fb, w, h, cx, cy, 2, ch, 54, 72, 98)
	fill_rect_bgrx(s.fb, w, h, cx + cw - 2, cy, 2, ch, 54, 72, 98)

	// Color swatch strip inside card (proves clean 32-bit BGRX color accuracy)
	swatch_y := cy + ch - 38
	swatch_w := (cw - 32) / 6
	colors := [6][3]u8{
		{220, 68, 68},
		{235, 165, 52},
		{72, 196, 112},
		{56, 178, 220},
		{108, 124, 235},
		{220, 224, 232},
	}
	for i in 0 ..< 6 {
		fill_rect_bgrx(s.fb, w, h, cx + 16 + i * swatch_w, swatch_y, swatch_w - 6, 18, colors[i][0], colors[i][1], colors[i][2])
	}

	// Activity pulse box when a key was pressed within the last 500ms
	if s.last_scancode != 0 && time.since(s.last_key_time) < 500 * time.Millisecond {
		fill_rect_bgrx(s.fb, w, h, cx + 16, cy + 20, 18, 18, 86, 224, 136)
	} else {
		fill_rect_bgrx(s.fb, w, h, cx + 16, cy + 20, 18, 18, 52, 68, 92)
	}

	// Interactive mouse crosshair tracking client Fast-Path pointer events
	cr, cg, cb := u8(245), u8(215), u8(75)
	if (s.cursor_buttons & 0x7000) != 0 {
		cr, cg, cb = 245, 92, 92
	}
	fill_rect_bgrx(s.fb, w, h, s.cursor_x - 14, s.cursor_y - 1, 29, 3, cr, cg, cb)
	fill_rect_bgrx(s.fb, w, h, s.cursor_x - 1, s.cursor_y - 14, 3, 29, cr, cg, cb)
}

@(private)
tile_changed :: proc(cur, prev: []u8, w, x0, y0, tw, th: int) -> bool {
	row_bytes := tw * 4
	for y in y0 ..< y0 + th {
		off := (y * w + x0) * 4
		k := 0
		for ; k + 32 <= row_bytes; k += 32 {
			va := intrinsics.unaligned_load(cast(^#simd[32]u8)&cur[off + k])
			vb := intrinsics.unaligned_load(cast(^#simd[32]u8)&prev[off + k])
			if simd.reduce_or(va ~ vb) != 0 {
				return true
			}
		}
		if k < row_bytes && !slice.equal(cur[off + k:off + row_bytes], prev[off + k:off + row_bytes]) {
			return true
		}
	}
	return false
}

@(private)
send_dirty_frame :: proc(s: ^Session, tick_ms: u64) -> tls.Error {
	if !s.egfx_ready || s.frames_in_flight >= 2 || s.width <= 0 || s.height <= 0 {
		return .None
	}

	cur_fb: []u8
	when ODIN_OS == .Darwin {
		if s.use_mac {
			if !s.full_redraw && !s.mac_dirty {
				return .None
			}
			// Zero-copy 420v IOSurface -> VideoToolbox fast path (zero CPU pixel copy / tile diffing).
			if s.mac.zero_copy_nv12 && s.avc420_enabled && s.h264.ready {
				dirty_zc := make([dynamic]egfx.Rect16, 0, 32, context.temp_allocator)
				pb, pb_ok := macos_capture_take_pixel_buffer(&s.mac, &dirty_zc, s.full_redraw)
				if !pb_ok {
					return .None
				}
				defer CVPixelBufferRelease(pb)
				s.mac_dirty = false
				if len(dirty_zc) == 0 {
					return .None
				}
				if !h264_encoder_encode_pixel_buffer(&s.h264, pb, &s.annexb_buf, s.full_redraw) {
					return .None
				}
				s.frame_id += 1
				fid := s.frame_id
				s.frames_in_flight += 1

				qp_val := u8(clamp(s.cfg.crf if s.cfg.crf > 0 else 24, 16, 40))
				avc_stream := egfx.encode_avc420_stream(dirty_zc[:], s.annexb_buf[:], qp_val, 100, context.temp_allocator)
				batch := wire.write_buf_init(64 + len(avc_stream), context.temp_allocator)
				wire.write_bytes(&batch, egfx.encode_start_frame(fid, u32(tick_ms & 0xFFFFFFFF), context.temp_allocator))
				wire.write_bytes(&batch, egfx.encode_wire_to_surface_1(
					0,
					egfx.CODEC_AVC420,
					egfx.PIXEL_FORMAT_XRGB_8888,
					egfx.Rect16{0, 0, u16(s.width), u16(s.height)},
					avc_stream,
					context.temp_allocator,
				))
				wire.write_bytes(&batch, egfx.encode_end_frame(fid, context.temp_allocator))
				if err := send_egfx_batch(s, wire.write_buf_bytes(&batch), compress = false); err != .None {
					return err
				}
				s.full_redraw = false
				return .None
			}
			if !macos_capture_copy(&s.mac, s.fb, s.width, s.height) {
				return .None
			}
			cur_fb = s.fb
			s.mac_dirty = false
		} else {
			render_test_pattern(s, tick_ms)
			cur_fb = s.fb
		}
	} else {
		if s.use_wl {
			if !s.full_redraw && !s.wl_dirty {
				return .None
			}
			view, ok := wayland_capture_view(&s.wl, &s.fb, s.width, s.height)
			if !ok {
				return .None
			}
			cur_fb = view
			s.wl_dirty = false
		} else if s.use_x11 {
			if !s.full_redraw && !s.x11_dirty {
				return .None
			}
			view, ok := x11_capture_view(&s.x11, s.fb, s.width, s.height)
			if !ok {
				return .None
			}
			cur_fb = view
			s.x11_dirty = false
		} else {
			render_test_pattern(s, tick_ms)
			cur_fb = s.fb
		}
	}
	when ODIN_OS != .Darwin {
		defer if s.use_wl {
			wayland_frame_consumed(&s.wl)
		}
	}

	dirty := make([dynamic]egfx.Rect16, 0, 64, context.temp_allocator)
	for ty := 0; ty < s.height; ty += TILE_SIZE {
		th := min(TILE_SIZE, s.height - ty)
		for tx := 0; tx < s.width; tx += TILE_SIZE {
			tw := min(TILE_SIZE, s.width - tx)
			if s.full_redraw || tile_changed(cur_fb, s.prev_fb, s.width, tx, ty, tw, th) {
				append(&dirty, egfx.Rect16{
					left   = u16(tx),
					top    = u16(ty),
					right  = u16(tx + tw),
					bottom = u16(ty + th),
				})
			}
		}
	}

	if len(dirty) == 0 {
		return .None
	}

	s.frame_id += 1
	fid := s.frame_id
	s.frames_in_flight += 1

	// Fast path: H.264 AVC420 over EGFX (only dirty 64x64 tiles are YUV-converted; GPU-decoded on client).
	if s.avc420_enabled && s.h264.ready {
		if h264_encoder_encode_dirty(&s.h264, cur_fb, s.width, s.height, dirty[:], &s.annexb_buf) {
			if s.full_redraw {
				copy(s.prev_fb, cur_fb)
			} else {
				for r in dirty {
					tw := int(r.right - r.left)
					th := int(r.bottom - r.top)
					row_bytes := tw * 4
					for row in 0 ..< th {
						off := ((int(r.top) + row) * s.width + int(r.left)) * 4
						copy(s.prev_fb[off:off + row_bytes], cur_fb[off:off + row_bytes])
					}
				}
			}

			qp_val := u8(clamp(s.cfg.crf if s.cfg.crf > 0 else 24, 16, 40))
			avc_stream := egfx.encode_avc420_stream(dirty[:], s.annexb_buf[:], qp_val, 100, context.temp_allocator)
			batch := wire.write_buf_init(64 + len(avc_stream), context.temp_allocator)
			wire.write_bytes(&batch, egfx.encode_start_frame(fid, u32(tick_ms & 0xFFFFFFFF), context.temp_allocator))
			wire.write_bytes(&batch, egfx.encode_wire_to_surface_1(
				0,
				egfx.CODEC_AVC420,
				egfx.PIXEL_FORMAT_XRGB_8888,
				egfx.Rect16{0, 0, u16(s.width), u16(s.height)},
				avc_stream,
				context.temp_allocator,
			))
			wire.write_bytes(&batch, egfx.encode_end_frame(fid, context.temp_allocator))
			if err := send_egfx_batch(s, wire.write_buf_bytes(&batch), compress = false); err != .None {
				return err
			}
			s.full_redraw = false
			return .None
		}
	}

	// Fallback path: dirty 64x64 uncompressed tiles compressed with pure-Odin ZGFX LZ77.
	batch := wire.write_buf_init(256 * 1024, context.temp_allocator)
	tile_buf := make([]u8, TILE_SIZE * TILE_SIZE * 4, context.temp_allocator)

	wire.write_bytes(&batch, egfx.encode_start_frame(fid, u32(tick_ms & 0xFFFFFFFF), context.temp_allocator))

	tiles_in_batch := 0
	for r in dirty {
		tw := int(r.right - r.left)
		th := int(r.bottom - r.top)
		row_bytes := tw * 4
		tile_slice := tile_buf[:row_bytes * th]
		for row in 0 ..< th {
			src_off := ((int(r.top) + row) * s.width + int(r.left)) * 4
			dst_off := row * row_bytes
			copy(tile_slice[dst_off:dst_off + row_bytes], cur_fb[src_off:src_off + row_bytes])
			copy(s.prev_fb[src_off:src_off + row_bytes], cur_fb[src_off:src_off + row_bytes])
		}
		w2s := egfx.encode_wire_to_surface_1(
			0,
			egfx.CODEC_UNCOMPRESSED,
			egfx.PIXEL_FORMAT_XRGB_8888,
			r,
			tile_slice,
			context.temp_allocator,
		)
		wire.write_bytes(&batch, w2s)
		tiles_in_batch += 1

		if tiles_in_batch >= 16 {
			if err := send_egfx_batch(s, wire.write_buf_bytes(&batch), compress = true); err != .None {
				return err
			}
			wire.write_buf_clear(&batch)
			tiles_in_batch = 0
		}
	}

	wire.write_bytes(&batch, egfx.encode_end_frame(fid, context.temp_allocator))
	if err := send_egfx_batch(s, wire.write_buf_bytes(&batch), compress = true); err != .None {
		return err
	}

	s.full_redraw = false
	return .None
}

// ============================================================================
// EGFX & DisplayControl Event Handling
// ============================================================================

@(private)
send_egfx_surface_setup :: proc(s: ^Session, delete_existing: bool) -> tls.Error {
	batch := wire.write_buf_init(512, context.temp_allocator)
	if delete_existing {
		wire.write_bytes(&batch, egfx.encode_delete_surface(0, context.temp_allocator))
	}
	wire.write_bytes(&batch, egfx.encode_reset_graphics(u32(s.width), u32(s.height), context.temp_allocator))
	wire.write_bytes(&batch, egfx.encode_create_surface(0, u16(s.width), u16(s.height), egfx.PIXEL_FORMAT_XRGB_8888, context.temp_allocator))
	wire.write_bytes(&batch, egfx.encode_map_surface_to_output(0, 0, 0, context.temp_allocator))
	return send_egfx_batch(s, wire.write_buf_bytes(&batch))
}

@(private)
handle_egfx_client_pdu :: proc(s: ^Session, data: []u8) -> tls.Error {
	c := wire.read_cursor_init(data)
	for wire.remaining(&c) >= 8 {
		hdr, err := egfx.read_next_pdu(&c)
		if err != .None {
			break
		}
		switch hdr.cmd_id {
		case egfx.CMD_CAPSADVERTISE:
			caps, cerr := egfx.decode_caps_advertise(hdr.payload, context.temp_allocator)
			if cerr != .None {
				continue
			}
			can_avc := h264_encoder_available(s.cfg.encoder_mode)
			ver, flags, avc_ok := egfx.select_caps_confirm_ex(caps, can_avc)
			s.avc420_enabled = false
			if avc_ok {
				crf := s.cfg.crf if s.cfg.crf > 0 else 24
				if h264_encoder_init(&s.h264, s.width, s.height, s.cfg.encoder_mode, crf, s.cfg.verbose, s.cfg.vaapi_device) {
					s.avc420_enabled = true
				} else {
					ver, flags, _ = egfx.select_caps_confirm_ex(caps, false)
				}
			}
			// If a client does not support H.264 AVC420 while macOS opened in 420v zero-copy mode,
			// fall back cleanly to BGRA capture for ZGFX tiles and allocate CPU framebuffers.
			when ODIN_OS == .Darwin {
				if s.use_mac && s.mac.zero_copy_nv12 && !s.avc420_enabled {
					s.mac.zero_copy_nv12 = false
					s.mac.last_reopen_try = {}
					_, _ = macos_backend_reopen(&s.mac)
					session_alloc_framebuffer(s, s.width, s.height)
				}
			}
			if s.cfg.verbose {
				fmt.printf("[ordpd] EGFX CapsAdvertise (%d sets) -> CapsConfirm v=0x%08x flags=0x%08x avc420=%v (%s)\n",
					len(caps), ver, flags, s.avc420_enabled, s.h264.backend_name if s.avc420_enabled else "zgfx-tiles")
			}
			batch := wire.write_buf_init(512, context.temp_allocator)
			wire.write_bytes(&batch, egfx.encode_caps_confirm(ver, flags, context.temp_allocator))
			wire.write_bytes(&batch, egfx.encode_reset_graphics(u32(s.width), u32(s.height), context.temp_allocator))
			wire.write_bytes(&batch, egfx.encode_create_surface(0, u16(s.width), u16(s.height), egfx.PIXEL_FORMAT_XRGB_8888, context.temp_allocator))
			wire.write_bytes(&batch, egfx.encode_map_surface_to_output(0, 0, 0, context.temp_allocator))
			if werr := send_egfx_batch(s, wire.write_buf_bytes(&batch), compress = false); werr != .None {
				return werr
			}
			s.egfx_ready = true
			s.full_redraw = true

		case egfx.CMD_FRAMEACKNOWLEDGE:
			ack, aerr := egfx.decode_frame_acknowledge(hdr.payload)
			if aerr == .None {
				if s.frames_in_flight > 0 {
					s.frames_in_flight -= 1
				}
				s.total_frames_acked = ack.total_frames_decoded
			}
		}
	}
	return .None
}

@(private)
handle_drdynvc_payload :: proc(s: ^Session, raw_svc: []u8) -> tls.Error {
	ev, err := dvc.server_manager_process_svc(&s.dvc_mgr, raw_svc)
	if err != .None {
		return .None
	}
	switch ev.kind {
	case .None:
		return .None

	case .Caps_Response:
		if s.cfg.verbose {
			fmt.printf("[ordpd] DRDYNVC CapsResponse v=%d -> opening EGFX & DisplayControl\n", ev.version)
		}
		if werr := send_drdynvc_control(s, dvc.encode_create_request(EGFX_DVC_ID, dvc.EGFX_CHANNEL_NAME, context.temp_allocator)); werr != .None {
			return werr
		}
		open_disp := true
		when ODIN_OS == .Darwin {
			open_disp = !s.use_mac
		} else {
			if s.use_wl {
				open_disp = s.wl.om_id != 0
			}
		}
		if open_disp {
			if werr := send_drdynvc_control(s, dvc.encode_create_request(DISP_DVC_ID, dvc.DISP_CHANNEL_NAME, context.temp_allocator)); werr != .None {
				return werr
			}
		}
		if s.audio_backend_ok {
			if werr := send_drdynvc_control(s, dvc.encode_create_request(RDPSND_DVC_ID, rdpsnd.DVC_CHANNEL_NAME, context.temp_allocator)); werr != .None {
				return werr
			}
		}

	case .Create_Response:
		if s.cfg.verbose {
			fmt.printf("[ordpd] DRDYNVC CreateResponse id=%d status=0x%08x\n", ev.channel_id, ev.creation_status)
		}
		if ev.creation_status == 0 {
			if ev.channel_id == EGFX_DVC_ID {
				s.egfx_open = true
			} else if ev.channel_id == DISP_DVC_ID {
				s.disp_open = true
				dcaps := dvc.encode_display_control_caps(1, 8192, 8192, context.temp_allocator)
				if werr := send_dvc_chunks(s, DISP_DVC_ID, dcaps); werr != .None {
					return werr
				}
			} else if ev.channel_id == RDPSND_DVC_ID && s.audio_backend_ok {
				s.rdpsnd_use_dvc = true
				sf := rdpsnd.server_start_pdu(&s.rdpsnd_srv, context.temp_allocator)
				if werr := send_rdpsnd_pdu(s, sf); werr != .None {
					return werr
				}
			}
		} else if ev.channel_id == RDPSND_DVC_ID && s.audio_backend_ok && s.rdpsnd_channel_id != 0 {
			// Client rejected AUDIO_PLAYBACK_DVC -> fall back cleanly to static `rdpsnd` channel.
			s.rdpsnd_use_dvc = false
			sf := rdpsnd.server_start_pdu(&s.rdpsnd_srv, context.temp_allocator)
			if werr := send_rdpsnd_pdu(s, sf); werr != .None {
				return werr
			}
		}

	case .Channel_Data:
		if ev.channel_id == EGFX_DVC_ID {
			return handle_egfx_client_pdu(s, ev.data)
		} else if ev.channel_id == RDPSND_DVC_ID && s.rdpsnd_use_dvc {
			return handle_rdpsnd_client_pdu(s, ev.data)
		} else if ev.channel_id == DISP_DVC_ID {
			if layout, ok := dvc.decode_display_monitor_layout(ev.data); ok {
				if int(layout.width) != s.width || int(layout.height) != s.height {
					when ODIN_OS == .Darwin {
						if !s.use_mac {
							session_alloc_framebuffer(s, int(layout.width), int(layout.height))
							if s.avc420_enabled {
								crf := s.cfg.crf if s.cfg.crf > 0 else 24
								s.avc420_enabled = h264_encoder_init(&s.h264, s.width, s.height, s.cfg.encoder_mode, crf, s.cfg.verbose, s.cfg.vaapi_device)
							}
							if s.egfx_ready {
								return send_egfx_surface_setup(s, delete_existing = true)
							}
						}
					} else {
						if s.use_wl {
							if wayland_resize(&s.wl, int(layout.width), int(layout.height), layout.desktop_scale) {
								if s.managed != nil {
									s.managed.width = s.wl.width
									s.managed.height = s.wl.height
								}
								s.desktop_scale = s.wl.scale
								session_set_dimensions(s, s.wl.width, s.wl.height, alloc_fb = false, alloc_prev = true)
								if s.avc420_enabled {
									crf := s.cfg.crf if s.cfg.crf > 0 else 24
									s.avc420_enabled = h264_encoder_init(&s.h264, s.width, s.height, s.cfg.encoder_mode, crf, s.cfg.verbose, s.cfg.vaapi_device)
								}
								s.wl_dirty = true
								if s.egfx_ready {
									return send_egfx_surface_setup(s, delete_existing = true)
								}
							}
						} else if s.use_x11 {
							if x11_resize(&s.x11, int(layout.width), int(layout.height)) {
								if s.managed != nil {
									s.managed.width = s.x11.width
									s.managed.height = s.x11.height
								}
								session_alloc_framebuffer(s, s.x11.width, s.x11.height)
								if s.avc420_enabled {
									crf := s.cfg.crf if s.cfg.crf > 0 else 24
									s.avc420_enabled = h264_encoder_init(&s.h264, s.width, s.height, s.cfg.encoder_mode, crf, s.cfg.verbose, s.cfg.vaapi_device)
								}
								s.x11_dirty = true
								if s.egfx_ready {
									return send_egfx_surface_setup(s, delete_existing = true)
								}
							}
						} else {
							if s.cfg.verbose {
								fmt.printf("[ordpd] DisplayControl resize -> %dx%d (scale=%d%%)\n", layout.width, layout.height, layout.desktop_scale)
							}
							session_alloc_framebuffer(s, int(layout.width), int(layout.height))
							if s.avc420_enabled {
								crf := s.cfg.crf if s.cfg.crf > 0 else 24
								s.avc420_enabled = h264_encoder_init(&s.h264, s.width, s.height, s.cfg.encoder_mode, crf, s.cfg.verbose, s.cfg.vaapi_device)
							}
							if s.egfx_ready {
								return send_egfx_surface_setup(s, delete_existing = true)
							}
						}
					}
				}
			}
		}

	case .Channel_Closed:
		if ev.channel_id == EGFX_DVC_ID {
			s.egfx_open = false
			s.egfx_ready = false
		} else if ev.channel_id == DISP_DVC_ID {
			s.disp_open = false
		}
	}
	return .None
}

// ============================================================================
// Authentication Verification Helper
// ============================================================================

@(private)
verify_user_credentials :: proc(cfg: ^Server_Config, store: ^auth.NTLM_User_Store, username, domain, password: string, credssp_verified: bool) -> bool {
	if len(username) == 0 {
		return false
	}
	if cfg.use_pam {
		ok, available := auth.pam_authenticate_user(cfg.pam_service, username, password)
		if available {
			if cfg.verbose {
				fmt.printf("[ordpd] PAM(%s) auth for '%s': %v\n", cfg.pam_service, username, ok)
			}
			return ok
		}
		if cfg.verbose {
			fmt.println("[ordpd] libpam unavailable; falling back to NTLM store")
		}
	}
	if credssp_verified {
		return true
	}
	return auth.ntlm_store_verify_password(store, username, domain, password)
}

// ============================================================================
// Main Connection Lifecycle
// ============================================================================

handle_client_connection :: proc(
	tr_in: tls.Transport,
	peer_ip: string,
	cfg: ^Server_Config,
	srv_tls: ^tls.Server_TLS,
	ntlm_store: ^auth.NTLM_User_Store,
	session_mgr: ^Session_Manager_Arg = nil,
) {
	s := Session {
		cfg           = cfg,
		srv_tls       = srv_tls,
		ntlm_store    = ntlm_store,
		session_mgr   = session_mgr,
		tr            = tr_in,
		peer_ip       = strings.clone(peer_ip),
		width         = 1280,
		height        = 720,
		desktop_scale = 100,
		dvc_mgr       = dvc.server_manager_init(),
		clip_svc      = dvc.svc_reassembler_init(),
		clip_srv      = cliprdr.server_init(),
		rdpsnd_svc    = dvc.svc_reassembler_init(),
		rdpsnd_srv    = rdpsnd.server_init(),
		rx_buf        = make([dynamic]u8, 0, 8192),
		running       = true,
	}
	when ODIN_OS != .Darwin {
		s.audio_cap = Audio_Capture{fd = -1}
	}
	defer {
		when ODIN_OS == .Darwin {
			h264_encoder_destroy(&s.h264)
			delete(s.annexb_buf)
			if s.use_mac {
				macos_audio_log_diag(&s.mac, on_close = true)
				macos_backend_close(&s.mac)
			}
		} else {
			audio_capture_stop(&s.audio_cap)
			h264_encoder_destroy(&s.h264)
			delete(s.annexb_buf)
			x11_clipboard_destroy(&s.xclip)
			if s.use_x11 {
				x11_backend_close(&s.x11)
			}
			if s.use_wl {
				wayland_backend_close(&s.wl)
			}
			if s.managed != nil && s.session_mgr != nil {
				session_mgr_detach(s.session_mgr, s.managed, s.attach_gen)
			}
		}
		tls.transport_close(&s.tr)
		dvc.server_manager_destroy(&s.dvc_mgr)
		dvc.svc_reassembler_destroy(&s.clip_svc)
		cliprdr.server_destroy(&s.clip_srv)
		dvc.svc_reassembler_destroy(&s.rdpsnd_svc)
		rdpsnd.server_destroy(&s.rdpsnd_srv)
		delete(s.peer_ip)
		delete(s.username)
		delete(s.fb)
		delete(s.prev_fb)
		delete(s.rx_buf)
		free_all(context.temp_allocator)
	}

	fmt.printf("[ordpd] client connected from %s\n", s.peer_ip)

	pkt := make([dynamic]u8, 0, 4096)
	defer delete(pkt)

	// 1. X.224 Connection Request
	if err := read_tpkt_blocking(&s.tr, &pkt); err != .None {
		fmt.eprintf("[ordpd] %s: failed reading X.224 Connection Request (%v)\n", peer_ip, err)
		return
	}
	neg_req, xerr := pdu.decode_x224_connection_request(pkt[:], context.temp_allocator)
	if xerr != .None {
		fmt.eprintf("[ordpd] %s: invalid X.224 Connection Request (%v)\n", peer_ip, xerr)
		return
	}

	can_hybrid := (cfg.auth_mode == .Both || cfg.auth_mode == .CredSSP) && ntlm_store != nil && len(ntlm_store.entries) > 0
	can_ssl := cfg.auth_mode == .Both || cfg.auth_mode == .SSL
	wants_hybrid := (neg_req.requested_protocols & pdu.SEC_PROTOCOL_HYBRID) != 0
	wants_ssl := (neg_req.requested_protocols & pdu.SEC_PROTOCOL_SSL) != 0

	if can_hybrid && wants_hybrid {
		s.selected_protocol = pdu.SEC_PROTOCOL_HYBRID
	} else if can_ssl && wants_ssl {
		s.selected_protocol = pdu.SEC_PROTOCOL_SSL
	} else {
		// MS-RDPBCGR 2.2.1.2.2: 0x00000001 = SSL_REQUIRED_BY_SERVER, 0x00000005 = HYBRID_REQUIRED_BY_SERVER
		fail_code := u32(0x00000005) if cfg.auth_mode == .CredSSP else u32(0x00000001)
		fail_pkt := pdu.encode_x224_negotiation_failure(fail_code, context.temp_allocator)
		_ = tls.transport_write_all(&s.tr, fail_pkt)
		fmt.eprintf("[ordpd] %s: rejected requested protocols 0x%x (auth_mode=%v)\n", peer_ip, neg_req.requested_protocols, cfg.auth_mode)
		return
	}

	if cfg.verbose {
		fmt.printf("[ordpd] %s: X.224 requested=0x%x -> selected=0x%x\n", peer_ip, neg_req.requested_protocols, s.selected_protocol)
	}
	cc_pkt := pdu.encode_x224_connection_confirm(s.selected_protocol, 0x01, context.temp_allocator)
	if err := tls.transport_write_all(&s.tr, cc_pkt); err != .None {
		return
	}

	// 2. TLS Handshake
	if err := tls.transport_accept_tls(&s.tr, srv_tls); err != .None {
		fmt.eprintf("[ordpd] %s: TLS handshake failed (%v)\n", peer_ip, err)
		return
	}
	if cfg.verbose {
		grp := s.tr.tls_group if len(s.tr.tls_group) > 0 else "-"
		ckt := s.tr.cert_key_type if len(s.tr.cert_key_type) > 0 else "-"
		fmt.printf("[ordpd] %s: TLS established (%s / %s / group=%s / cert=%s)\n", s.peer_ip, s.tr.tls_version, s.tr.tls_cipher, grp, ckt)
	}

	// 3. Optional CredSSP/NLA Authentication
	if s.selected_protocol == pdu.SEC_PROTOCOL_HYBRID {
		cs := auth.credssp_server_init(ntlm_store, srv_tls.pubkey, srv_tls.cert_sha256, "ORDPD", cfg.verbose)
		defer auth.credssp_server_destroy(&cs)

		for {
			if err := read_der_pdu_blocking(&s.tr, &pkt); err != .None {
				fmt.eprintf("[ordpd] %s: CredSSP read failed (%v)\n", peer_ip, err)
				return
			}
			out_pdu, done, cerr := auth.credssp_server_step(&cs, pkt[:], context.temp_allocator)
			if len(out_pdu) > 0 {
				if werr := tls.transport_write_all(&s.tr, out_pdu); werr != .None {
					return
				}
			}
			if cerr != .None {
				fmt.eprintf("[ordpd] %s: CredSSP authentication failed (%v)\n", peer_ip, cerr)
				return
			}
			if done {
				break
			}
		}

		if !verify_user_credentials(cfg, ntlm_store, cs.creds.username, cs.creds.domain, cs.creds.password, credssp_verified = true) {
			fmt.eprintf("[ordpd] %s: PAM rejected CredSSP user '%s'\n", peer_ip, cs.creds.username)
			return
		}
		s.username = strings.clone(cs.creds.username)
		auth.wipe_string(cs.creds.password)
		fmt.printf("[ordpd] %s: authenticated '%s' via CredSSP\n", peer_ip, s.username)
	}

	// 4. MCS Connect-Initial -> Connect-Response
	if err := read_tpkt_blocking(&s.tr, &pkt); err != .None {
		return
	}
	x224_data, derr := pdu.x224_unwrap_data(pkt[:])
	if derr != .None {
		fmt.eprintf("[ordpd] %s: expected X.224 Data for MCS Connect-Initial\n", peer_ip)
		return
	}
	gcc, gerr := pdu.decode_mcs_connect_initial(x224_data)
	if gerr != .None {
		fmt.eprintf("[ordpd] %s: invalid MCS Connect-Initial (%v)\n", peer_ip, gerr)
		return
	}
	defer pdu.client_gcc_parsed_destroy(&gcc)

	s.desktop_scale = gcc.desktop_scale_factor
	when ODIN_OS == .Darwin {
		// Defer allocating 66 MB 4K CPU framebuffers until we know whether macOS zero-copy 420v is active.
		want_fb := (cfg.backend == .Test || cfg.encoder_mode == .None)
		session_set_dimensions(&s, int(gcc.desktop_width), int(gcc.desktop_height), alloc_fb = want_fb, alloc_prev = want_fb)
	} else {
		// Defer allocating CPU framebuffers until desktop backend (Wayland zero-copy SHM / X11 / Test) opens.
		want_fb := (cfg.backend == .Test || session_mgr == nil)
		session_set_dimensions(&s, int(gcc.desktop_width), int(gcc.desktop_height), alloc_fb = want_fb, alloc_prev = want_fb)
	}
	s.cursor_x = s.width / 2
	s.cursor_y = s.height / 2

	chan_ids := make([]u16, len(gcc.channels), context.temp_allocator)
	for ch, i in gcc.channels {
		cid := FIRST_STATIC_CHAN + u16(i)
		chan_ids[i] = cid
		if strings.equal_fold(ch, "drdynvc") {
			s.drdynvc_channel_id = cid
		} else if strings.equal_fold(ch, cliprdr.CHANNEL_NAME) {
			s.cliprdr_channel_id = cid
		} else if strings.equal_fold(ch, rdpsnd.SVC_CHANNEL_NAME) {
			s.rdpsnd_channel_id = cid
		}
	}
	s.client_user_id = FIRST_STATIC_CHAN + u16(len(chan_ids))

	if cfg.verbose {
		fmt.printf("[ordpd] %s: desktop=%dx%d scale=%d%% channels=%d drdynvc=%d cliprdr=%d rdpsnd=%d\n",
			peer_ip, s.width, s.height, s.desktop_scale, len(chan_ids), s.drdynvc_channel_id, s.cliprdr_channel_id, s.rdpsnd_channel_id)
	}

	mcs_resp := pdu.encode_mcs_connect_response(IO_CHANNEL_ID, chan_ids, neg_req.requested_protocols, context.temp_allocator)
	if err := tls.transport_write_all(&s.tr, mcs_resp); err != .None {
		return
	}

	// 5. MCS ErectDomain / AttachUser / ChannelJoin -> Client Info PDU
	got_client_info := false
	for !got_client_info {
		if err := read_tpkt_blocking(&s.tr, &pkt); err != .None {
			return
		}
		xdata, x_err := pdu.x224_unwrap_data(pkt[:])
		if x_err != .None {
			return
		}
		mcs, merr := pdu.decode_mcs_client_pdu(xdata)
		if merr != .None {
			return
		}
		switch mcs.kind {
		case .Erect_Domain:
			// No reply required
		case .Attach_User_Request:
			auc := pdu.encode_mcs_attach_user_confirm(s.client_user_id, context.temp_allocator)
			if err := tls.transport_write_all(&s.tr, auc); err != .None {
				return
			}
		case .Channel_Join_Request:
			cjc := pdu.encode_mcs_channel_join_confirm(s.client_user_id, mcs.channel_id, context.temp_allocator)
			if err := tls.transport_write_all(&s.tr, cjc); err != .None {
				return
			}
		case .Disconnect_Provider:
			return
		case .Send_Data_Request:
			if mcs.channel_id == IO_CHANNEL_ID {
				info, ierr := pdu.decode_client_info_pdu(mcs.user_data, context.temp_allocator)
				if ierr != .None {
					fmt.eprintf("[ordpd] %s: invalid Client Info PDU (%v)\n", peer_ip, ierr)
					return
				}
				defer auth.wipe_string(info.password)

				if s.selected_protocol == pdu.SEC_PROTOCOL_SSL {
					if !verify_user_credentials(cfg, ntlm_store, info.username, info.domain, info.password, credssp_verified = false) {
						fmt.eprintf("[ordpd] %s: TLS auth rejected for user '%s'\n", peer_ip, info.username)
						disc := pdu.encode_mcs_disconnect_provider(context.temp_allocator)
						_ = tls.transport_write_all(&s.tr, disc)
						return
					}
					s.username = strings.clone(info.username)
					fmt.printf("[ordpd] %s: authenticated '%s' via TLS\n", peer_ip, s.username)
				} else if len(s.username) == 0 && len(info.username) > 0 {
					s.username = strings.clone(info.username)
				}
				s.client_no_audio = info.no_audio
				got_client_info = true
			}
		}
	}

	// 5b. Acquire or attach to desktop backend (macOS single-user ScreenCaptureKit or Linux/FreeBSD headless X11)
	when ODIN_OS == .Darwin {
		if cfg.backend != .Test {
			// Single-user macOS guard: when running unprivileged, allow only the current logged-in user.
			if posix.getuid() != 0 {
				cur_user := os.get_env("USER", context.temp_allocator)
				if len(cur_user) > 0 && len(s.username) > 0 && !strings.equal_fold(cur_user, s.username) {
					fmt.eprintf("[ordpd] %s: rejected user '%s' (macOS single-user mode only allows current user '%s')\n",
						s.peer_ip, s.username, cur_user)
					disc := pdu.encode_mcs_disconnect_provider(context.temp_allocator)
					_ = tls.transport_write_all(&s.tr, disc)
					return
				}
			}
			want_audio := !cfg.no_audio && !s.client_no_audio && (s.drdynvc_channel_id != 0 || s.rdpsnd_channel_id != 0)
			want_zc_nv12 := (cfg.encoder_mode != .None)
			if macos_backend_open(&s.mac, s.width, s.height, s.desktop_scale, want_audio, want_zc_nv12, cfg.verbose) {
				s.use_mac = true
				s.mac_dirty = true
				s.attach_gen = s.mac.attach_gen
				need_cpu_fb := !s.mac.zero_copy_nv12
				session_set_dimensions(&s, s.mac.width, s.mac.height, alloc_fb = need_cpu_fb, alloc_prev = need_cpu_fb)
			} else if cfg.backend == .MacOS {
				fmt.eprintf("[ordpd] %s: failed to open macOS ScreenCaptureKit desktop backend\n", s.peer_ip)
				return
			} else {
				fmt.eprintf("[ordpd] %s: ScreenCaptureKit unavailable; falling back to test-pattern backend\n", s.peer_ip)
				if len(s.fb) < s.width * s.height * 4 {
					session_alloc_framebuffer(&s, s.width, s.height)
				}
			}
		}
	} else {
		if cfg.backend != .Test && session_mgr != nil {
			user_key := s.username if len(s.username) > 0 else "anonymous"
			ms, gen, acq_ok := session_mgr_acquire(session_mgr, user_key, s.width, s.height)
			if acq_ok {
				if ms.is_wayland {
					want_clip := !cfg.no_clipboard && s.cliprdr_channel_id != 0
					if wayland_backend_open(&s.wl, ms.wayland_runtime_dir, ms.wayland_display, s.width, s.height, s.desktop_scale, want_clip, cfg.verbose) {
						s.managed = ms
						s.attach_gen = gen
						s.use_wl = true
						s.wl_dirty = true
						ms.width = s.wl.width
						ms.height = s.wl.height
						// Wayland capture returns a zero-copy wl_shm view; s.fb is allocated lazily only on Y-flip/conversion.
						session_set_dimensions(&s, s.wl.width, s.wl.height, alloc_fb = false, alloc_prev = true)
					} else {
						fmt.eprintf("[ordpd] %s: failed to open Wayland display %s/%s\n", s.peer_ip, ms.wayland_runtime_dir, ms.wayland_display)
						session_mgr_detach(session_mgr, ms, gen)
						return
					}
				} else {
					xb, xok := x11_backend_open(ms.display_str, ms.xauth_path, cfg.verbose, ms.owner_uid, ms.owner_gid)
					if xok {
						s.managed = ms
						s.attach_gen = gen
						s.x11 = xb
						s.use_x11 = true
						s.x11_dirty = true
						// If reattaching with a new client resolution, try XRandR resize; otherwise match live X11 screen.
						if xb.width != s.width || xb.height != s.height {
							_ = x11_resize(&s.x11, s.width, s.height)
						}
						ms.width = s.x11.width
						ms.height = s.x11.height
						session_alloc_framebuffer(&s, s.x11.width, s.x11.height)
						if !cfg.no_clipboard && s.cliprdr_channel_id != 0 {
							_ = x11_clipboard_init(&s.xclip, &s.x11, cfg.verbose)
						}
					} else {
						fmt.eprintf("[ordpd] %s: failed to open X11 display %s\n", s.peer_ip, ms.display_str)
						session_mgr_detach(session_mgr, ms, gen)
						return
					}
				}
			} else if cfg.backend == .Xorg || cfg.backend == .Xvfb || cfg.backend == .Wayland {
				fmt.eprintf("[ordpd] %s: failed to start headless %v session\n", s.peer_ip, cfg.backend)
				return
			} else {
				fmt.eprintf("[ordpd] %s: no Xorg/Xvfb/Wayland compositor available; falling back to test-pattern backend\n", s.peer_ip)
				if len(s.fb) < s.width * s.height * 4 {
					session_alloc_framebuffer(&s, s.width, s.height)
				}
			}
		}
	}

	// 6. License Valid Client + Demand Active
	lic := pdu.encode_license_valid_client_pdu(SERVER_CHANNEL_ID, IO_CHANNEL_ID, context.temp_allocator)
	if err := tls.transport_write_all(&s.tr, lic); err != .None {
		return
	}
	da := pdu.encode_demand_active_pdu(SERVER_CHANNEL_ID, IO_CHANNEL_ID, SERVER_SHARE_ID, u16(s.width), u16(s.height), context.temp_allocator)
	if err := tls.transport_write_all(&s.tr, da); err != .None {
		return
	}

	// 7. Capabilities Exchange & Connection Finalization (wait for ConfirmActive + FontList)
	finalized := false
	for !finalized {
		if err := read_tpkt_blocking(&s.tr, &pkt); err != .None {
			return
		}
		xdata, x_err := pdu.x224_unwrap_data(pkt[:])
		if x_err != .None {
			return
		}
		mcs, merr := pdu.decode_mcs_client_pdu(xdata)
		if merr != .None {
			return
		}
		if mcs.kind == .Disconnect_Provider {
			return
		}
		if mcs.kind != .Send_Data_Request {
			continue
		}
		if mcs.channel_id == IO_CHANNEL_ID && len(mcs.user_data) >= 6 {
			c := wire.read_cursor_init(mcs.user_data)
			_, _ = wire.read_u16_le(&c) // totalLength
			pdu_type, _ := wire.read_u16_le(&c)
			_, _ = wire.read_u16_le(&c) // pduSource
			ptype := pdu_type & 0x000F
			if ptype == pdu.PDUTYPE_CONFIRMACTIVEPDU {
				if cfg.verbose {
					fmt.printf("[ordpd] %s: <- ConfirmActive (%dB)\n", peer_ip, len(mcs.user_data))
				}
			} else if ptype == pdu.PDUTYPE_DATAPDU && wire.remaining(&c) >= 12 {
				_ = wire.skip(&c, 8) // shareId(4), pad1(1), streamId(1), uncompressedLength(2)
				ptype2, _ := wire.read_u8(&c)
				if ptype2 == pdu.PDUTYPE2_FONTLIST {
					finalized = true
				}
			}
		} else if s.drdynvc_channel_id != 0 && mcs.channel_id == s.drdynvc_channel_id {
			if derr2 := handle_drdynvc_payload(&s, mcs.user_data); derr2 != .None {
				return
			}
		}
	}

	// Send Server Finalization: Synchronize + Control(Cooperate) + Control(GrantedControl) + FontMap
	if err := tls.transport_write_all(&s.tr, pdu.encode_server_synchronize_pdu(SERVER_CHANNEL_ID, IO_CHANNEL_ID, SERVER_SHARE_ID, s.client_user_id, context.temp_allocator)); err != .None {
		return
	}
	if err := tls.transport_write_all(&s.tr, pdu.encode_server_control_pdu(SERVER_CHANNEL_ID, IO_CHANNEL_ID, SERVER_SHARE_ID, pdu.CTRLACTION_COOPERATE, 0, 0, context.temp_allocator)); err != .None {
		return
	}
	if err := tls.transport_write_all(&s.tr, pdu.encode_server_control_pdu(SERVER_CHANNEL_ID, IO_CHANNEL_ID, SERVER_SHARE_ID, pdu.CTRLACTION_GRANTED_CONTROL, s.client_user_id, 0x000003EA, context.temp_allocator)); err != .None {
		return
	}
	if err := tls.transport_write_all(&s.tr, pdu.encode_server_font_map_pdu(SERVER_CHANNEL_ID, IO_CHANNEL_ID, SERVER_SHARE_ID, context.temp_allocator)); err != .None {
		return
	}

	// Probe host sound backend once before advertising RDPSND (fail-soft: never hangs or spams).
	when ODIN_OS == .Darwin {
		if !cfg.no_audio && !s.client_no_audio && s.use_mac && s.mac.audio_active && (s.drdynvc_channel_id != 0 || s.rdpsnd_channel_id != 0) {
			s.audio_backend_ok = true
		}
	} else {
		if !cfg.no_audio && !s.client_no_audio && (s.drdynvc_channel_id != 0 || s.rdpsnd_channel_id != 0) {
			audio_priv: Child_Priv_Spec
			user_rt := ""
			if s.managed != nil {
				if posix.getuid() == 0 && s.managed.owner_uid != 0 {
					if uid_id, uok := lookup_user_identity(s.managed.username, context.temp_allocator); uok {
						audio_priv = prepare_child_priv_spec(&uid_id, context.temp_allocator)
					}
				}
				cand_rt := fmt.tprintf("/run/user/%d", u32(s.managed.owner_uid))
				if os.exists(cand_rt) {
					user_rt = cand_rt
				}
			}
			_, s.audio_backend_ok = audio_probe_monitor_source(cfg.audio_device, cfg.verbose, context.temp_allocator, audio_priv, user_rt)
		}
	}

	// Kick off DRDYNVC capabilities negotiation -> opens EGFX, DisplayControl, and optional AUDIO_PLAYBACK_DVC
	if s.drdynvc_channel_id != 0 {
		if err := send_drdynvc_control(&s, dvc.encode_caps_request(2, context.temp_allocator)); err != .None {
			return
		}
	} else if s.audio_backend_ok && s.rdpsnd_channel_id != 0 {
		// No DRDYNVC: negotiate audio directly over static `rdpsnd` channel.
		sf := rdpsnd.server_start_pdu(&s.rdpsnd_srv, context.temp_allocator)
		if err := send_rdpsnd_pdu(&s, sf); err != .None {
			return
		}
	}

	// Kick off CLIPRDR clipboard handshake if client joined `cliprdr`
	if !cfg.no_clipboard && s.cliprdr_channel_id != 0 {
		clip_init := cliprdr.server_start_pdus(&s.clip_srv, context.temp_allocator)
		for cp in clip_init {
			if err := send_svc_payload(&s, s.cliprdr_channel_id, cp, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); err != .None {
				return
			}
		}
	}
	fmt.printf("[ordpd] %s: session active for '%s' (%dx%d)\n", s.peer_ip, s.username, s.width, s.height)

	// 8. Main non-blocking event, render, clipboard & audio loop
	tls.transport_set_blocking(&s.tr, false)
	start_time := time.now()
	last_frame_time := start_time
	last_clip_ttl_check := time.tick_now()
	read_scratch: [8192]u8
	pcm_chunk := make([dynamic]u8, 0, 4096)
	defer delete(pcm_chunk)

	for s.running {
		free_all(context.temp_allocator)
		tick_pool := session_autorelease_push()
		defer session_autorelease_pop(tick_pool)

		// Detect WM logout, `--destroy-session`, or another client reattaching to this session.
		when ODIN_OS == .Darwin {
			if s.use_mac && !macos_desktop_is_owner(s.attach_gen) {
				disc := pdu.encode_mcs_disconnect_provider(context.temp_allocator)
				_ = tls.transport_write_all(&s.tr, disc)
				s.running = false
				break
			}
		} else {
			if s.managed != nil && !session_mgr_is_attached_and_alive(s.session_mgr, s.managed, s.attach_gen) {
				disc := pdu.encode_mcs_disconnect_provider(context.temp_allocator)
				_ = tls.transport_write_all(&s.tr, disc)
				s.running = false
				break
			}
		}

		// Poll client TLS socket, desktop wake/event FD, clipboard pipe FD, and audio capture pipe together.
		if !tls.transport_has_buffered_data(&s.tr) {
			pfds: [4]posix.pollfd
			pfds[0] = posix.pollfd{fd = posix.FD(s.tr.sock), events = {.IN}}
			nfds := posix.nfds_t(1)
			when ODIN_OS == .Darwin {
				if s.use_mac && s.mac.wake_fds[0] >= 0 {
					pfds[nfds] = posix.pollfd{fd = s.mac.wake_fds[0], events = {.IN}}
					nfds += 1
				}
			} else {
				if s.use_wl && s.wl.conn.fd >= 0 {
					pfds[nfds] = posix.pollfd{fd = s.wl.conn.fd, events = {.IN}}
					nfds += 1
					if s.wl.clip.active && s.wl.clip.read_fd >= 0 {
						pfds[nfds] = posix.pollfd{fd = s.wl.clip.read_fd, events = {.IN}}
						nfds += 1
					}
				} else if s.use_x11 && s.x11.conn_fd >= 0 {
					pfds[nfds] = posix.pollfd{fd = s.x11.conn_fd, events = {.IN}}
					nfds += 1
				}
				if s.audio_cap.active && s.audio_cap.fd >= 0 {
					pfds[nfds] = posix.pollfd{fd = s.audio_cap.fd, events = {.IN}}
					nfds += 1
				}
			}
			poll_ms := i32(16)
			when ODIN_OS == .Darwin {
				if s.use_mac && !s.mac_dirty && !s.full_redraw {
					// wake_fds wakes poll() immediately on video frames, audio chunks, or stream stop.
					poll_ms = 100
				}
			}
			_ = posix.poll(&pfds[0], nfds, poll_ms)
		}

		// Drain desktop events (ScreenCaptureKit + NSPasteboard on macOS, XDamage + X11 Clipboard on Linux/FreeBSD)
		when ODIN_OS == .Darwin {
			if s.use_mac {
				dmg, needs_reopen, mac_clip := macos_poll_events(&s.mac, context.temp_allocator)
				if needs_reopen {
					reopen_ok, resized := macos_backend_reopen(&s.mac)
					if reopen_ok {
						if resized {
							fmt.printf("[ordpd] %s: macOS display reconfigured -> %dx%d\n", s.peer_ip, s.mac.width, s.mac.height)
							session_set_dimensions(&s, s.mac.width, s.mac.height, alloc_fb = !s.mac.zero_copy_nv12, alloc_prev = !s.mac.zero_copy_nv12)
							if s.avc420_enabled {
								crf := s.cfg.crf if s.cfg.crf > 0 else 24
								s.avc420_enabled = h264_encoder_init(&s.h264, s.width, s.height, s.cfg.encoder_mode, crf, s.cfg.verbose, s.cfg.vaapi_device)
							}
							if s.egfx_ready {
								s.frames_in_flight = 0
								if werr := send_egfx_surface_setup(&s, delete_existing = true); werr != .None {
									s.running = false
									break
								}
							}
						}
						s.mac_dirty = true
						s.full_redraw = true
					}
				}
				if dmg {
					s.mac_dirty = true
				}
				if mac_clip.kind != .None && !cfg.no_clipboard && s.cliprdr_channel_id != 0 {
					switch mac_clip.kind {
					case .Files:
						if fl, ok := cliprdr.server_announce_local_files(&s.clip_srv, mac_clip.files, context.temp_allocator); ok {
							if werr := send_svc_payload(&s, s.cliprdr_channel_id, fl, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); werr != .None {
								s.running = false
								break
							}
							fmt.printf("[ordpd] %s: clipboard offering %d macOS file(s) -> client\n", s.peer_ip, len(s.clip_srv.local_files))
						}
					case .PNG:
						if fl, ok := cliprdr.server_announce_local_png(&s.clip_srv, mac_clip.png, context.temp_allocator); ok {
							if werr := send_svc_payload(&s, s.cliprdr_channel_id, fl, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); werr != .None {
								s.running = false
								break
							}
							if cfg.verbose {
								fmt.printf("[ordpd] clipboard macOS -> client (%d bytes PNG)\n", len(mac_clip.png))
							}
						}
					case .Text:
						fl := cliprdr.server_announce_local_text(&s.clip_srv, mac_clip.text, context.temp_allocator)
						if werr := send_svc_payload(&s, s.cliprdr_channel_id, fl, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); werr != .None {
							s.running = false
							break
						}
						if cfg.verbose {
							fmt.printf("[ordpd] clipboard macOS -> client (%d bytes)\n", len(mac_clip.text))
						}
					case .None:
					}
					if !s.running {
						break
					}
				}
			}
		} else {
			if s.use_wl {
				dmg, resized, wl_clip := wayland_poll_events(&s.wl, context.temp_allocator)
				if s.wl.conn.closed {
					disc := pdu.encode_mcs_disconnect_provider(context.temp_allocator)
					_ = tls.transport_write_all(&s.tr, disc)
					s.running = false
					break
				}
				if resized && (s.wl.width != s.width || s.wl.height != s.height) {
					if s.managed != nil {
						s.managed.width = s.wl.width
						s.managed.height = s.wl.height
					}
					session_set_dimensions(&s, s.wl.width, s.wl.height, alloc_fb = false, alloc_prev = true)
					if s.avc420_enabled {
						crf := s.cfg.crf if s.cfg.crf > 0 else 24
						s.avc420_enabled = h264_encoder_init(&s.h264, s.width, s.height, s.cfg.encoder_mode, crf, s.cfg.verbose, s.cfg.vaapi_device)
					}
					if s.egfx_ready {
						s.frames_in_flight = 0
						if werr := send_egfx_surface_setup(&s, delete_existing = true); werr != .None {
							s.running = false
							break
						}
					}
					s.wl_dirty = true
					s.full_redraw = true
				}
				if dmg {
					s.wl_dirty = true
				}
				if wl_clip.kind != .None && !cfg.no_clipboard && s.cliprdr_channel_id != 0 {
					switch wl_clip.kind {
					case .Files:
						if fl, ok := cliprdr.server_announce_local_files(&s.clip_srv, wl_clip.files, context.temp_allocator); ok {
							if werr := send_svc_payload(&s, s.cliprdr_channel_id, fl, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); werr != .None {
								s.running = false
								break
							}
							fmt.printf("[ordpd] %s: clipboard offering %d Wayland file(s) -> client\n", s.peer_ip, len(s.clip_srv.local_files))
						}
					case .PNG:
						if fl, ok := cliprdr.server_announce_local_png(&s.clip_srv, wl_clip.png, context.temp_allocator); ok {
							if werr := send_svc_payload(&s, s.cliprdr_channel_id, fl, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); werr != .None {
								s.running = false
								break
							}
							if cfg.verbose {
								fmt.printf("[ordpd] clipboard Wayland -> client (%d bytes PNG)\n", len(wl_clip.png))
							}
						}
					case .Text:
						fl := cliprdr.server_announce_local_text(&s.clip_srv, wl_clip.text, context.temp_allocator)
						if werr := send_svc_payload(&s, s.cliprdr_channel_id, fl, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); werr != .None {
							s.running = false
							break
						}
						if cfg.verbose {
							fmt.printf("[ordpd] clipboard Wayland -> client (%d bytes)\n", len(wl_clip.text))
						}
					case .None:
					}
					if !s.running {
						break
					}
				}
			} else if s.use_x11 {
				dmg, new_x11_text, has_new_text := x11_poll_events(&s.x11, &s.xclip, context.temp_allocator)
				if dmg {
					s.x11_dirty = true
				}
				if has_new_text && !cfg.no_clipboard && s.cliprdr_channel_id != 0 {
					fl := cliprdr.server_announce_local_text(&s.clip_srv, new_x11_text, context.temp_allocator)
					if werr := send_svc_payload(&s, s.cliprdr_channel_id, fl, dvc.CHANNEL_FLAG_SHOW_PROTOCOL); werr != .None {
						s.running = false
						break
					}
					if cfg.verbose {
						fmt.printf("[ordpd] clipboard X11 -> client (%d bytes)\n", len(new_x11_text))
					}
				}
			}
		}

		// Expire transferred clipboard memory, staged temp files, and untouched OS pasteboard copy after TTL.
		if !cfg.no_clipboard && cfg.clipboard_ttl > 0 && time.tick_since(last_clip_ttl_check) >= time.Second {
			last_clip_ttl_check = time.tick_now()
			clr_loc, clr_rem := cliprdr.server_expire_if_needed(&s.clip_srv, cfg.clipboard_ttl)
			if clr_rem {
				os_cleared := false
				when ODIN_OS == .Darwin {
					if s.use_mac {
						os_cleared = macos_clipboard_clear_if_injected(&s.mac)
					}
				} else {
					if s.use_wl && s.wl.clip.active {
						os_cleared = wayland_clipboard_clear_if_owned(&s.wl.clip, &s.wl.conn)
					} else if s.use_x11 && s.xclip.active {
						os_cleared = x11_clipboard_clear_if_owned(&s.xclip)
					}
				}
				fmt.printf("[ordpd] %s: clipboard TTL expired; cleared staged remote copy (pasteboard_cleared=%v)\n", s.peer_ip, os_cleared)
			} else if clr_loc && cfg.verbose {
				fmt.printf("[ordpd] %s: clipboard TTL expired; wiped cached local clipboard buffer\n", s.peer_ip)
			}
		}

		// Drain all immediately available bytes from TLS transport
		for {
			n, rerr := tls.transport_read(&s.tr, read_scratch[:])
			if n > 0 {
				append(&s.rx_buf, ..read_scratch[:n])
			}
			if rerr == .Would_Block {
				break
			}
			if rerr == .EOF || rerr == .IO_Error {
				s.running = false
				break
			}
		}

		// Dispatch all complete TPKT / Fast-Path packets
		for s.running {
			is_fp, ok, bad := try_pop_packet(&s.rx_buf, &pkt)
			if bad {
				s.running = false
				break
			}
			if !ok {
				break
			}

			if is_fp {
				events, ferr := pdu.decode_fast_path_input_pdu(pkt[:], context.temp_allocator)
				if ferr == .None {
					for ev in events {
						switch ev.kind {
						case .Mouse:
							when ODIN_OS == .Darwin {
								if s.use_mac {
									macos_inject_mouse(&s.mac, ev.ptr_flags, ev.x, ev.y, false)
								} else {
									s.cursor_x = clamp(int(ev.x), 0, max(s.width - 1, 0))
									s.cursor_y = clamp(int(ev.y), 0, max(s.height - 1, 0))
									if (ev.ptr_flags & pdu.PTRFLAGS_DOWN) != 0 {
										s.cursor_buttons |= ev.ptr_flags & 0x7000
									} else if (ev.ptr_flags & 0x7000) != 0 {
										s.cursor_buttons &= ~(ev.ptr_flags & 0x7000)
									}
								}
							} else {
								if s.use_wl {
									wayland_inject_mouse(&s.wl, ev.ptr_flags, ev.x, ev.y, false)
								} else if s.use_x11 {
									x11_inject_mouse(&s.x11, ev.ptr_flags, ev.x, ev.y, false)
								} else {
									s.cursor_x = clamp(int(ev.x), 0, max(s.width - 1, 0))
									s.cursor_y = clamp(int(ev.y), 0, max(s.height - 1, 0))
									if (ev.ptr_flags & pdu.PTRFLAGS_DOWN) != 0 {
										s.cursor_buttons |= ev.ptr_flags & 0x7000
									} else if (ev.ptr_flags & 0x7000) != 0 {
										s.cursor_buttons &= ~(ev.ptr_flags & 0x7000)
									}
								}
							}
						case .Mouse_Ex:
							when ODIN_OS == .Darwin {
								if s.use_mac {
									macos_inject_mouse(&s.mac, ev.ptr_flags, ev.x, ev.y, true)
								} else {
									s.cursor_x = clamp(int(ev.x), 0, max(s.width - 1, 0))
									s.cursor_y = clamp(int(ev.y), 0, max(s.height - 1, 0))
								}
							} else {
								if s.use_wl {
									wayland_inject_mouse(&s.wl, ev.ptr_flags, ev.x, ev.y, true)
								} else if s.use_x11 {
									x11_inject_mouse(&s.x11, ev.ptr_flags, ev.x, ev.y, true)
								} else {
									s.cursor_x = clamp(int(ev.x), 0, max(s.width - 1, 0))
									s.cursor_y = clamp(int(ev.y), 0, max(s.height - 1, 0))
								}
							}
						case .Scancode:
							when ODIN_OS == .Darwin {
								if s.use_mac {
									macos_inject_key(&s.mac, ev.scancode, ev.extended, ev.release)
								} else if !ev.release {
									s.last_scancode = ev.scancode
									s.last_key_time = time.now()
								}
							} else {
								if s.use_wl {
									wayland_inject_key(&s.wl, ev.scancode, ev.extended, ev.release)
								} else if s.use_x11 {
									x11_inject_key(&s.x11, ev.scancode, ev.extended, ev.release)
								} else if !ev.release {
									s.last_scancode = ev.scancode
									s.last_key_time = time.now()
								}
							}
							if cfg.verbose {
								fmt.printf("[ordpd] key scancode=0x%02x ext=%v release=%v\n", ev.scancode, ev.extended, ev.release)
							}
						case .Unicode:
							when ODIN_OS == .Darwin {
								if s.use_mac {
									macos_inject_unicode(&s.mac, ev.unicode, ev.release)
								} else if !ev.release {
									s.last_scancode = u8(ev.unicode & 0xFF)
									s.last_key_time = time.now()
								}
							} else {
								if s.use_wl {
									wayland_inject_unicode(&s.wl, ev.unicode, ev.release)
								} else if s.use_x11 {
									x11_inject_unicode(&s.x11, ev.unicode, ev.release)
								} else if !ev.release {
									s.last_scancode = u8(ev.unicode & 0xFF)
									s.last_key_time = time.now()
								}
							}
						case .Sync:
							when ODIN_OS != .Darwin {
								if s.use_wl {
									wayland_sync_locks(&s.wl, ev.sync_flags)
								}
							}
						}
					}
				}
			} else {
				xdata, x_err := pdu.x224_unwrap_data(pkt[:])
				if x_err != .None {
					continue
				}
				mcs, merr := pdu.decode_mcs_client_pdu(xdata)
				if merr != .None {
					continue
				}
				switch mcs.kind {
				case .Disconnect_Provider:
					s.running = false
				case .Send_Data_Request:
					if s.drdynvc_channel_id != 0 && mcs.channel_id == s.drdynvc_channel_id {
						if derr2 := handle_drdynvc_payload(&s, mcs.user_data); derr2 != .None {
							s.running = false
						}
					} else if s.cliprdr_channel_id != 0 && mcs.channel_id == s.cliprdr_channel_id {
						if cerr2 := handle_cliprdr_svc(&s, mcs.user_data); cerr2 != .None {
							s.running = false
						}
					} else if s.rdpsnd_channel_id != 0 && mcs.channel_id == s.rdpsnd_channel_id && !s.rdpsnd_use_dvc {
						if rpayload, rready, rerr := dvc.svc_reassembler_feed(&s.rdpsnd_svc, mcs.user_data); rerr == .None && rready && len(rpayload) > 0 {
							if aerr := handle_rdpsnd_client_pdu(&s, rpayload); aerr != .None {
								s.running = false
							}
						}
					} else if mcs.channel_id == IO_CHANNEL_ID && len(mcs.user_data) >= 15 {
						c := wire.read_cursor_init(mcs.user_data)
						_, _ = wire.read_u16_le(&c)
						pdu_type, _ := wire.read_u16_le(&c)
						_, _ = wire.read_u16_le(&c)
						if (pdu_type & 0x000F) == pdu.PDUTYPE_DATAPDU {
							_ = wire.skip(&c, 8)
							ptype2, _ := wire.read_u8(&c)
							if ptype2 == pdu.PDUTYPE2_SHUTDOWN_REQUEST {
								disc := pdu.encode_mcs_disconnect_provider(context.temp_allocator)
								_ = tls.transport_write_all(&s.tr, disc)
								s.running = false
							} else if ptype2 == pdu.PDUTYPE2_REFRESH_RECT {
								s.full_redraw = true
							}
						}
					}
				case .Erect_Domain, .Attach_User_Request, .Channel_Join_Request:
				}
			}
		}

		// Stream captured audio chunks when RDPSND is active (fail-soft with silence suppression)
		when ODIN_OS == .Darwin {
			if s.running && s.use_mac && s.mac.audio_ready && s.rdpsnd_srv.state == .Ready {
				macos_audio_log_diag(&s.mac)
				for _ in 0 ..< 4 {
					if !macos_audio_pop_chunk(&s.mac, &pcm_chunk) {
						break
					}
					ts_ms := u32(time.duration_milliseconds(time.diff(start_time, time.now())))
					apdus := rdpsnd.server_encode_audio_chunk(&s.rdpsnd_srv, pcm_chunk[:], ts_ms, context.temp_allocator)
					if cfg.verbose && (s.mac.audio_chunks_sent == 1 || s.mac.audio_chunks_sent % 100 == 0) {
						fmt.printf("[audio-macos] -> rdpsnd wave #%d (%dB, in_flight=%d, pdus=%d)\n",
							s.mac.audio_chunks_sent, len(pcm_chunk), s.rdpsnd_srv.blocks_in_flight, len(apdus))
					}
					for ap in apdus {
						if werr := send_rdpsnd_pdu(&s, ap); werr != .None {
							s.running = false
							break
						}
					}
					if !s.running {
						break
					}
				}
			}
		} else {
			if s.running && s.audio_cap.active && s.rdpsnd_srv.state == .Ready {
				for _ in 0 ..< 4 {
					has_pcm, just_failed := audio_capture_pop_chunk(&s.audio_cap, &pcm_chunk)
					if just_failed {
						_ = send_rdpsnd_pdu(&s, rdpsnd.encode_server_close(context.temp_allocator))
						break
					}
					if !has_pcm {
						break
					}
					ts_ms := u32(time.duration_milliseconds(time.diff(start_time, time.now())))
					apdus := rdpsnd.server_encode_audio_chunk(&s.rdpsnd_srv, pcm_chunk[:], ts_ms, context.temp_allocator)
					for ap in apdus {
						if werr := send_rdpsnd_pdu(&s, ap); werr != .None {
							s.running = false
							break
						}
					}
					if !s.running {
						break
					}
				}
			}
		}

		// Render and push dirty EGFX frames (up to 60 Hz for H.264 AVC420, 30 Hz for ZGFX tiles, paced by FrameAcknowledge)
		if s.running && s.egfx_ready {
			now := time.now()
			min_interval := (16 * time.Millisecond) if s.avc420_enabled else (33 * time.Millisecond)
			if s.full_redraw || time.diff(last_frame_time, now) >= min_interval {
				tick_ms := u64(time.duration_milliseconds(time.diff(start_time, now)))
				if werr := send_dirty_frame(&s, tick_ms); werr != .None {
					s.running = false
				}
				last_frame_time = now
			}
		}
	}

	fmt.printf("[ordpd] %s: disconnected (frames_acked=%d)\n", s.peer_ip, s.total_frames_acked)
}
