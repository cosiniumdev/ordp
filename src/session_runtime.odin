package ordp

import "core:fmt"
import "core:mem"
import "core:slice"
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
import "wire"

// ============================================================================
// Per-Session Isolated Runtime (One Dedicated OS Thread + Context per Session)
// ============================================================================
// Each RDP connection runs as an isolated actor ("mini-process"):
// - Exclusively owns its TCP/TLS transport, OpenSSL per-thread error queue, PQ tunnel,
//   protocol state machines (DVC, ZGFX, CLIPRDR, RDPSND, AUDIN, RDPDR), per-session
//   SDL3 audio streams, and auto-reconnect loop on its own dedicated OS thread.
// - Communicates with the thin main-thread SDL UI shell strictly via two mutex-guarded
//   mailboxes:
//     1) Main -> Worker: Session_Cmd queue + wake pipe (input, resize, clipboard, mute/mic, stop)
//     2) Worker -> Main: Session_UI_Event queue + Session_Snapshot (EGFX/FastPath frames,
//        cursors, remote clipboard, connection/reconnect/diagnostics status)
// - Teardown (`session_stop_and_destroy`) deterministically cancels any in-flight I/O or
//   reconnect within <=100ms, joins the worker so it cleans up all connection resources,
//   and then destroys the main-thread SDL Display resources.

Session_Cmd_Kind :: enum {
	Input_Packet,
	Egfx_Frame_Ack,
	Resize,
	Set_Active,
	Set_Audio_Muted,
	Set_Mic_Enabled,
	Set_Clipboard_Enabled,
	Local_Clip_Text,
	Local_Clip_PNG,
	Local_Clip_Files,
	Reconnect_Now,
	Stop,
}

Session_Cmd :: struct {
	kind:         Session_Cmd_Kind,
	data:         []u8,     // Input_Packet or Local_Clip_PNG (heap-owned)
	text:         string,   // Local_Clip_Text (heap-owned)
	files:        []string, // Local_Clip_Files (heap-owned slice & strings)
	w, h:         int,      // Resize
	scale:        u32,      // Resize
	frame_id:     u32,      // Egfx_Frame_Ack
	total_frames: u32,      // Egfx_Frame_Ack
	flag_a:       bool,     // Set_Active (is_active) / Mute / Mic / Clipboard
	flag_b:       bool,     // Set_Active (is_focused)
	is_mouse_mv:  bool,     // Allows coalescing queued mouse moves under backpressure
}

Session_UI_Event_Kind :: enum {
	Egfx_Decompressed, // ZGFX-decompressed EGFX PDU stream ready for Display
	FastPath_Update,   // Complete reassembled Fast-Path update (code + data)
	Reset_Graphics,    // DemandActive / reconnect display reset (w, h)
	Clear_Keys,        // Disconnect -> clear main-thread pressed_keys tracking
	Remote_Clip_Text,
	Remote_Clip_PNG,
	Remote_Clip_Files,
	Clipboard_Ready,          // CLIPRDR handshake finished -> main thread may sync local clipboard
	Clear_Injected_Clipboard, // Remote clipboard TTL expired -> clear OS pasteboard only if unchanged
}

Session_UI_Event :: struct {
	kind:    Session_UI_Event_Kind,
	code:    u8,       // FastPath_Update update_code
	w, h:    int,      // Reset_Graphics
	scale:   u32,      // Pointer scale hint for FastPath_Update
	data:    []u8,     // Egfx_Decompressed / FastPath_Update / Remote_Clip_PNG (heap-owned)
	text:    string,   // Remote_Clip_Text (heap-owned)
	files:   []string, // Remote_Clip_Files (heap-owned slice & strings)
}

// Immutable-style status snapshot published by the worker thread for the UI thread.
Session_Snapshot :: struct {
	connected:           bool,
	finalized:           bool,
	graceful_close:      bool,
	reconnecting:        bool,
	reconnect_auto:      bool,
	reconnect_in_flight: bool,
	reconnect_attempt:   int,
	reconnect_next_at:   time.Tick,
	disconnect_reason:   string,

	desktop_scale:       u32,
	disp_caps_ready:     bool,
	clipboard_enabled:   bool,
	clip_ready:          bool,
	clip_supports_files: bool,
	no_audio:            bool,
	audio_muted:         bool,
	audio_negotiated:    bool,
	audio_via_dvc:       bool,
	mic_attached:        bool,
	mic_enabled:         bool,

	tls_info:            string,
	diag_fps:            f64,
	diag_kbps:           f64,
	frames_decoded:      u32,
}

@(private)
session_cmd_free :: proc(cmd: ^Session_Cmd) {
	if len(cmd.data) > 0 {
		delete(cmd.data)
		cmd.data = nil
	}
	if len(cmd.text) > 0 {
		delete(cmd.text)
		cmd.text = ""
	}
	if len(cmd.files) > 0 {
		for f in cmd.files {
			delete(f)
		}
		delete(cmd.files)
		cmd.files = nil
	}
}

@(private)
session_ui_event_free :: proc(ev: ^Session_UI_Event) {
	if len(ev.data) > 0 {
		delete(ev.data)
		ev.data = nil
	}
	if len(ev.text) > 0 {
		delete(ev.text)
		ev.text = ""
	}
	if len(ev.files) > 0 {
		for f in ev.files {
			delete(f)
		}
		delete(ev.files)
		ev.files = nil
	}
}

@(private)
session_snapshot_destroy :: proc(snap: ^Session_Snapshot) {
	if len(snap.disconnect_reason) > 0 {
		delete(snap.disconnect_reason)
		snap.disconnect_reason = ""
	}
	if len(snap.tls_info) > 0 {
		delete(snap.tls_info)
		snap.tls_info = ""
	}
}

@(private)
session_wake_worker :: proc(s: ^Session) {
	when ODIN_OS != .Windows {
		if s != nil && s.wake_fds[1] >= 0 {
			b: u8 = 1
			_ = posix.write(s.wake_fds[1], &b, 1)
		}
	}
}

@(private)
session_drain_wake_pipe :: proc(s: ^Session) {
	when ODIN_OS != .Windows {
		if s != nil && s.wake_fds[0] >= 0 {
			buf: [64]u8
			for posix.read(s.wake_fds[0], &buf[0], len(buf)) > 0 {}
		}
	}
}

@(private)
session_push_cmd :: proc(s: ^Session, cmd: Session_Cmd) {
	if s == nil {
		c := cmd
		session_cmd_free(&c)
		return
	}
	sync.mutex_lock(&s.cmd_mu)
	// Coalesce consecutive mouse-move packets if the queue has multiple pending moves.
	if cmd.is_mouse_mv && len(s.cmd_queue) > 0 {
		last := &s.cmd_queue[len(s.cmd_queue) - 1]
		if last.is_mouse_mv {
			delete(last.data)
			last.data = cmd.data
			sync.mutex_unlock(&s.cmd_mu)
			session_wake_worker(s)
			return
		}
	}
	append(&s.cmd_queue, cmd)
	sync.mutex_unlock(&s.cmd_mu)
	session_wake_worker(s)
}

@(private)
session_push_ui_event :: proc(s: ^Session, ev: Session_UI_Event) {
	sync.mutex_lock(&s.ui_mu)
	append(&s.ui_events, ev)
	sync.mutex_unlock(&s.ui_mu)
	display.wake_ui_loop()
}

@(private)
session_format_tls_info :: proc(s: ^Session, allocator := context.allocator) -> string {
	if s.pq_tun != nil {
		ver := s.pq_tun.tls_version if len(s.pq_tun.tls_version) > 0 else "TLS"
		trust := "CA verified" if s.pq_tun.cert_ca_verified else "Pinned"
		if len(s.pq_tun.tls_group) > 0 && len(s.pq_tun.cert_key_type) > 0 {
			return fmt.aprintf("PQ-Tunnel %s %s (%s, %s)", ver, s.pq_tun.tls_group, s.pq_tun.cert_key_type, trust, allocator = allocator)
		} else if len(s.pq_tun.tls_group) > 0 {
			return fmt.aprintf("PQ-Tunnel %s %s (%s)", ver, s.pq_tun.tls_group, trust, allocator = allocator)
		}
		return fmt.aprintf("PQ-Tunnel %s (%s)", ver, trust, allocator = allocator)
	} else if s.tr.tls_active {
		ver := s.tr.tls_version if len(s.tr.tls_version) > 0 else "TLS"
		trust := "CA verified" if s.tr.cert_ca_verified else "Pinned"
		if len(s.tr.tls_group) > 0 && len(s.tr.cert_key_type) > 0 {
			return fmt.aprintf("%s %s (%s, %s)", ver, s.tr.tls_group, s.tr.cert_key_type, trust, allocator = allocator)
		} else if len(s.tr.tls_group) > 0 {
			return fmt.aprintf("%s %s (%s)", ver, s.tr.tls_group, trust, allocator = allocator)
		}
		return fmt.aprintf("%s (%s)", ver, trust, allocator = allocator)
	}
	return strings.clone("Standard RDP", allocator)
}

@(private)
session_publish_snapshot :: proc(s: ^Session) {
	tls_str := session_format_tls_info(s)
	reason_str := strings.clone(s.disconnect_reason) if len(s.disconnect_reason) > 0 else ""

	sync.mutex_lock(&s.ui_mu)
	session_snapshot_destroy(&s.shared_snap)
	s.shared_snap = Session_Snapshot {
		connected           = s.connected,
		finalized           = s.finalized,
		graceful_close      = s.graceful_close,
		reconnecting        = s.reconnecting,
		reconnect_auto      = s.reconnect_auto,
		reconnect_in_flight = s.reconnect_in_flight,
		reconnect_attempt   = s.reconnect_attempt,
		reconnect_next_at   = s.reconnect_next_at,
		disconnect_reason   = reason_str,
		desktop_scale       = s.desktop_scale,
		disp_caps_ready     = s.disp_caps_ready,
		clipboard_enabled   = s.clip.enabled,
		clip_ready          = s.clip.ready,
		clip_supports_files = s.clip.server_supports_files,
		no_audio            = s.no_audio,
		audio_muted         = s.audio_muted,
		audio_negotiated    = s.audio_negotiated,
		audio_via_dvc       = s.audio_via_dvc,
		mic_attached        = s.mic_attached,
		mic_enabled         = s.mic_enabled,
		tls_info            = tls_str,
		diag_fps            = s.diag_fps,
		diag_kbps           = s.diag_kbps,
		frames_decoded      = s.frames_decoded,
	}
	s.snap_dirty = true
	sync.mutex_unlock(&s.ui_mu)
	display.wake_ui_loop()
}

// ============================================================================
// Public Main-Thread -> Session Worker Mailbox API
// ============================================================================

session_send_input :: proc(s: ^Session, pkt: []u8, is_mouse_move := false) {
	if s == nil || len(pkt) == 0 {
		return
	}
	session_push_cmd(s, Session_Cmd{
		kind        = .Input_Packet,
		data        = slice.clone(pkt),
		is_mouse_mv = is_mouse_move,
	})
}

session_send_egfx_ack :: proc(s: ^Session, frame_id, total_frames: u32) {
	if s == nil {
		return
	}
	session_push_cmd(s, Session_Cmd{
		kind         = .Egfx_Frame_Ack,
		frame_id     = frame_id,
		total_frames = total_frames,
	})
}

session_send_resize :: proc(s: ^Session, w, h: int, scale: u32) {
	if s == nil {
		return
	}
	session_push_cmd(s, Session_Cmd{
		kind  = .Resize,
		w     = w,
		h     = h,
		scale = scale,
	})
}

session_set_active_state :: proc(s: ^Session, is_active, is_focused: bool) {
	if s == nil {
		return
	}
	session_push_cmd(s, Session_Cmd{
		kind   = .Set_Active,
		flag_a = is_active,
		flag_b = is_focused,
	})
}

session_set_audio_muted :: proc(s: ^Session, muted: bool) {
	if s == nil {
		return
	}
	s.ui_snap.audio_muted = muted
	session_push_cmd(s, Session_Cmd{
		kind   = .Set_Audio_Muted,
		flag_a = muted,
	})
}

session_set_mic_enabled :: proc(s: ^Session, enabled: bool) {
	if s == nil {
		return
	}
	s.ui_snap.mic_enabled = enabled
	session_push_cmd(s, Session_Cmd{
		kind   = .Set_Mic_Enabled,
		flag_a = enabled,
	})
}

session_set_clipboard_enabled :: proc(s: ^Session, enabled: bool) {
	if s == nil {
		return
	}
	s.ui_snap.clipboard_enabled = enabled
	session_push_cmd(s, Session_Cmd{
		kind   = .Set_Clipboard_Enabled,
		flag_a = enabled,
	})
}

session_send_local_clip_text :: proc(s: ^Session, text: string) {
	if s == nil || len(text) == 0 {
		return
	}
	session_push_cmd(s, Session_Cmd{
		kind = .Local_Clip_Text,
		text = strings.clone(text),
	})
}

session_send_local_clip_png :: proc(s: ^Session, png: []u8) {
	if s == nil || len(png) == 0 {
		return
	}
	session_push_cmd(s, Session_Cmd{
		kind = .Local_Clip_PNG,
		data = slice.clone(png),
	})
}

session_send_local_clip_files :: proc(s: ^Session, files: []string) {
	if s == nil || len(files) == 0 {
		return
	}
	cloned := make([]string, len(files))
	for f, i in files {
		cloned[i] = strings.clone(f)
	}
	session_push_cmd(s, Session_Cmd{
		kind  = .Local_Clip_Files,
		files = cloned,
	})
}

session_trigger_reconnect :: proc(s: ^Session) {
	if s == nil {
		return
	}
	session_push_cmd(s, Session_Cmd{kind = .Reconnect_Now})
}

// Start the session's dedicated isolated OS thread.
// Call once right after `session_init_display`.
session_start_worker :: proc(s: ^Session, audio_subsystem_ok: bool, is_active, is_focused: bool, clipboard_ttl := cliprdr.DEFAULT_CLIPBOARD_TTL) {
	if s == nil || s.worker_started {
		return
	}
	s.alloc = context.allocator
	s.clipboard_ttl = clipboard_ttl
	s.has_h264_decoder = s.disp.video_decoder.vtable != nil
	s.worker_is_active = is_active
	s.worker_is_focused = is_focused
	s.cur_disp_w = s.disp.width
	s.cur_disp_h = s.disp.height
	s.audio_subsystem_ok = audio_subsystem_ok
	s.audio_player = audio.player_create(audio_subsystem_ok, s.verbose)
	s.audio_recorder = audio.recorder_init(audio_subsystem_ok, s.verbose)
	s.cmd_queue = make([dynamic]Session_Cmd, 0, 32)
	s.ui_events = make([dynamic]Session_UI_Event, 0, 16)
	when ODIN_OS != .Windows {
		s.wake_fds = {-1, -1}
		if posix.pipe(&s.wake_fds) == .OK {
			_ = posix.fcntl(s.wake_fds[0], .SETFL, posix.fcntl(s.wake_fds[0], .GETFL) | i32(posix.O_NONBLOCK))
			_ = posix.fcntl(s.wake_fds[1], .SETFL, posix.fcntl(s.wake_fds[1], .GETFL) | i32(posix.O_NONBLOCK))
		}
	}
	session_publish_snapshot(s)
	session_refresh_ui_snapshot(s)

	th := thread.create_and_start_with_data(s, session_worker_main)
	if th != nil {
		s.worker_th = th
		s.worker_started = true
	}
}

// Stop the worker thread deterministically, join it so all connection/TLS/audio/protocol
// state is cleanly torn down on its own thread, then destroy Display & free Session.
session_stop_and_destroy :: proc(s: ^Session) {
	if s == nil {
		return
	}
	if s.worker_started && s.worker_th != nil {
		sync.atomic_store(&s.stop_flag, true)
		session_push_cmd(s, Session_Cmd{kind = .Stop})
		thread.join(s.worker_th)
		thread.destroy(s.worker_th)
		s.worker_th = nil
		s.worker_started = false
	} else {
		// Session was never started (e.g. failed before window attachment); clean up inline.
		session_worker_cleanup(s)
	}

	when ODIN_OS != .Windows {
		if s.wake_fds[0] >= 0 {
			_ = posix.close(s.wake_fds[0])
			s.wake_fds[0] = -1
		}
		if s.wake_fds[1] >= 0 {
			_ = posix.close(s.wake_fds[1])
			s.wake_fds[1] = -1
		}
	}

	for &c in s.cmd_queue {
		session_cmd_free(&c)
	}
	delete(s.cmd_queue)
	for &ev in s.ui_events {
		session_ui_event_free(&ev)
	}
	delete(s.ui_events)

	session_snapshot_destroy(&s.shared_snap)
	session_snapshot_destroy(&s.ui_snap)
	if len(s.injected_clip_text) > 0 {
		mem.zero_slice(transmute([]u8)s.injected_clip_text)
		delete(s.injected_clip_text)
		s.injected_clip_text = ""
	}
	display.display_destroy(&s.disp)
	delete(s.label)
	config.profile_destroy(&s.profile)
	free(s)
}

// Copy latest worker snapshot into main-thread `s.ui_snap`.
session_refresh_ui_snapshot :: proc(s: ^Session) -> (changed: bool) {
	if s == nil {
		return false
	}
	sync.mutex_lock(&s.ui_mu)
	if !s.snap_dirty {
		sync.mutex_unlock(&s.ui_mu)
		return false
	}
	s.snap_dirty = false
	snap_copy := s.shared_snap
	snap_copy.disconnect_reason = strings.clone(s.shared_snap.disconnect_reason) if len(s.shared_snap.disconnect_reason) > 0 else ""
	snap_copy.tls_info = strings.clone(s.shared_snap.tls_info) if len(s.shared_snap.tls_info) > 0 else ""
	sync.mutex_unlock(&s.ui_mu)

	session_snapshot_destroy(&s.ui_snap)
	s.ui_snap = snap_copy
	return true
}

// Drain worker-produced graphics, cursor, and clipboard events on the main thread.
session_drain_ui_events :: proc(s: ^Session, app: ^App, cw: ^Client_Window) -> (had_events: bool) {
	if s == nil {
		return false
	}
	prev_conn := s.ui_snap.connected
	prev_reconn := s.ui_snap.reconnecting
	prev_in_flight := s.ui_snap.reconnect_in_flight
	prev_attempt := s.ui_snap.reconnect_attempt
	prev_clip_en := s.ui_snap.clipboard_enabled
	prev_audio_neg := s.ui_snap.audio_negotiated
	prev_fps := s.ui_snap.diag_fps
	prev_kbps := s.ui_snap.diag_kbps
	prev_frames := s.ui_snap.frames_decoded
	if session_refresh_ui_snapshot(s) {
		if prev_conn != s.ui_snap.connected || prev_reconn != s.ui_snap.reconnecting ||
		   prev_clip_en != s.ui_snap.clipboard_enabled || prev_audio_neg != s.ui_snap.audio_negotiated {
			cw.host.tab_bar_dirty = true
			cw.host.diag_dirty = true
		}
		if cw.host.diag_visible && (prev_fps != s.ui_snap.diag_fps || prev_kbps != s.ui_snap.diag_kbps || prev_frames != s.ui_snap.frames_decoded) {
			cw.host.diag_dirty = true
		}
		if prev_reconn != s.ui_snap.reconnecting || prev_in_flight != s.ui_snap.reconnect_in_flight ||
		   prev_attempt != s.ui_snap.reconnect_attempt {
			cw.host.banner_dirty = true
		}
	}

	local_evs := make([dynamic]Session_UI_Event, 0, 16, context.temp_allocator)
	sync.mutex_lock(&s.ui_mu)
	if len(s.ui_events) > 0 {
		for ev in s.ui_events {
			append(&local_evs, ev)
		}
		clear(&s.ui_events)
	}
	sync.mutex_unlock(&s.ui_mu)

	if len(local_evs) == 0 {
		return false
	}
	had_events = true

	for &ev in local_evs {
		defer session_ui_event_free(&ev)
		switch ev.kind {
		case .Reset_Graphics:
			display.display_reset_graphics(&s.disp, ev.w, ev.h)
			s.disp.dirty = true
			cw.host.tab_bar_dirty = true
			cw.host.diag_dirty = true

		case .Clear_Keys:
			clear(&s.disp.pressed_keys)

		case .Egfx_Decompressed:
			session_apply_egfx_on_ui(s, ev.data)

		case .FastPath_Update:
			session_apply_fastpath_on_ui(s, ev.code, ev.data, ev.scale)

		case .Clipboard_Ready:
			if app_is_focused_session(app, s) {
				app.last_pb_change_count = -1
				session_sync_local_clipboard(s, app)
			}

		case .Remote_Clip_Files:
			if s.ui_snap.clipboard_enabled && s.disp.is_active && len(ev.files) > 0 {
				display.display_set_clipboard_files(ev.files)
				cc := display.display_get_clipboard_change_count()
				app.last_pb_change_count = cc
				s.injected_pb_change = cc
				if len(s.injected_clip_text) > 0 {
					mem.zero_slice(transmute([]u8)s.injected_clip_text)
					delete(s.injected_clip_text)
					s.injected_clip_text = ""
				}
				fmt.printf("[cliprdr] (%s) <- synced %d remote file(s) to local clipboard\n", s.label, len(ev.files))
			}

		case .Remote_Clip_PNG:
			if s.ui_snap.clipboard_enabled && s.disp.is_active && len(ev.data) > 0 {
				display.display_set_clipboard_png(ev.data)
				cc := display.display_get_clipboard_change_count()
				app.last_pb_change_count = cc
				s.injected_pb_change = cc
				if len(s.injected_clip_text) > 0 {
					mem.zero_slice(transmute([]u8)s.injected_clip_text)
					delete(s.injected_clip_text)
					s.injected_clip_text = ""
				}
				if s.verbose {
					fmt.printf("[cliprdr] (%s) <- synced remote image (%d bytes PNG) to local clipboard\n", s.label, len(ev.data))
				}
			}

		case .Remote_Clip_Text:
			if s.ui_snap.clipboard_enabled && s.disp.is_active {
				display.display_set_clipboard_text(ev.text)
				cc := display.display_get_clipboard_change_count()
				app.last_pb_change_count = cc
				s.injected_pb_change = cc
				if len(s.injected_clip_text) > 0 {
					mem.zero_slice(transmute([]u8)s.injected_clip_text)
					delete(s.injected_clip_text)
				}
				s.injected_clip_text = strings.clone(ev.text)
				if s.verbose {
					fmt.printf("[cliprdr] (%s) <- synced remote text to local clipboard (%d bytes)\n", s.label, len(ev.text))
				}
			}

		case .Clear_Injected_Clipboard:
			os_cleared, new_cc := display.display_clear_clipboard_if_unchanged(s.injected_pb_change, s.injected_clip_text)
			if os_cleared {
				app.last_pb_change_count = new_cc
			}
			s.injected_pb_change = 0
			if len(s.injected_clip_text) > 0 {
				mem.zero_slice(transmute([]u8)s.injected_clip_text)
				delete(s.injected_clip_text)
				s.injected_clip_text = ""
			}
			fmt.printf("[cliprdr] (%s) clipboard TTL expired; cleared transferred copy (pasteboard_cleared=%v)\n", s.label, os_cleared)
		}
	}
	return had_events
}

@(private)
session_apply_egfx_on_ui :: proc(s: ^Session, decompressed: []u8) {
	c := wire.read_cursor_init(decompressed)
	for wire.remaining(&c) >= 8 {
		hdr, err := egfx.read_next_pdu(&c)
		if err != .None {
			break
		}
		switch hdr.cmd_id {
		case egfx.CMD_RESETGRAPHICS:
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
				if s.verbose && s.ui_frames_applied < 20 {
					fmt.printf("[egfx] wire_to_surface1 id=%d codec=0x%04x rect=(%d,%d,%d,%d) len=%d\n",
						w2s.surface_id, w2s.codec_id,
						w2s.dest_rect.left, w2s.dest_rect.top, w2s.dest_rect.right, w2s.dest_rect.bottom,
						len(w2s.bitmap_data))
				}
				display.display_handle_wire_to_surface(&s.disp, w2s)
			}

		case egfx.CMD_WIRETOSURFACE_2:
			if w2s, e := egfx.decode_wire_to_surface_2(hdr.payload); e == .None {
				if s.verbose && s.ui_frames_applied < 20 {
					fmt.printf("[egfx] wire_to_surface2 id=%d codec=0x%04x ctx=%d fmt=0x%02x len=%d\n",
						w2s.surface_id, w2s.codec_id, w2s.codec_context_id, w2s.pixel_format, len(w2s.bitmap_data))
				}
				display.display_handle_wire_to_surface_2(&s.disp, w2s)
			} else if s.verbose {
				fmt.eprintf("[egfx] decode_wire_to_surface_2 failed: %v (payload=%dB)\n", e, len(hdr.payload))
			}

		case egfx.CMD_DELETEENCODINGCONTEXT:
			if dec, e := egfx.decode_delete_encoding_context(hdr.payload); e == .None {
				if s.verbose {
					fmt.printf("[egfx] delete_encoding_context surface=%d ctx=%d\n", dec.surface_id, dec.codec_context_id)
				}
				display.display_delete_encoding_context(&s.disp, dec)
			}

		case egfx.CMD_STARTFRAME:
			s.disp.in_egfx_frame = true

		case egfx.CMD_ENDFRAME:
			s.disp.in_egfx_frame = false
			s.disp.dirty = true
			if fid, e := egfx.decode_end_frame(hdr.payload); e == .None {
				s.ui_frames_applied += 1
				if s.verbose && s.ui_frames_applied <= 5 {
					fmt.printf("[egfx] end_frame id=%d (total=%d)\n", fid, s.ui_frames_applied)
				}
				session_send_egfx_ack(s, fid, s.ui_frames_applied)
			}
		}
	}
}

@(private)
session_apply_fastpath_on_ui :: proc(s: ^Session, update_code: u8, data: []u8, scale: u32) {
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
					s.ui_frames_applied += 1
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
			display.display_set_cursor_shape(&s.disp, ps, scale)
		}
	}
}

// ============================================================================
// Dedicated Per-Session Worker Thread (100% Isolated Connection Context)
// ============================================================================

@(private)
session_worker_cleanup :: proc(s: ^Session) {
	tls.transport_close(&s.tr)
	if s.pq_tun != nil {
		tls.pq_tunnel_stop(s.pq_tun)
		s.pq_tun = nil
	}
	audio.recorder_destroy(&s.audio_recorder)
	audio.player_destroy(&s.audio_player)
	dvc.manager_destroy(&s.dvc_mgr)
	cliprdr.client_destroy(&s.clip)
	rdpsnd.client_destroy(&s.audio_client)
	rdpsnd.audin_client_destroy(&s.audin_client)
	rdpsnd.rdpdr_stub_destroy(&s.rdpdr_stub)
	dvc.svc_reassembler_destroy(&s.audio_svc)
	dvc.svc_reassembler_destroy(&s.rdpdr_svc)
	egfx.zgfx_destroy(&s.zgfx)
	delete(s.fr.buf)
	s.fr.buf = nil
	delete(s.frame_payload)
	s.frame_payload = nil
	delete(s.fp_frag_buf)
	s.fp_frag_buf = nil
	if len(s.session_pw) > 0 {
		mem.zero_slice(s.session_pw)
		delete(s.session_pw)
		s.session_pw = nil
	}
	if len(s.disconnect_reason) > 0 {
		delete(s.disconnect_reason)
		s.disconnect_reason = ""
	}
}

@(private)
session_worker_handle_cliprdr :: proc(s: ^Session, raw_svc: []u8) {
	res, err := cliprdr.client_process_svc(&s.clip, raw_svc, "", context.temp_allocator)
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
		session_publish_snapshot(s)
		session_push_ui_event(s, Session_UI_Event{kind = .Clipboard_Ready})
	}
	if s.clip.enabled && s.worker_is_active {
		if res.has_remote_files && len(res.remote_files) > 0 {
			files := make([]string, len(res.remote_files))
			for f, i in res.remote_files {
				files[i] = strings.clone(f)
			}
			session_push_ui_event(s, Session_UI_Event{kind = .Remote_Clip_Files, files = files})
		} else if res.has_remote_png && len(res.remote_png) > 0 {
			session_push_ui_event(s, Session_UI_Event{kind = .Remote_Clip_PNG, data = slice.clone(res.remote_png)})
		} else if res.has_remote_text {
			session_push_ui_event(s, Session_UI_Event{kind = .Remote_Clip_Text, text = strings.clone(res.remote_text)})
		}
	}
}

@(private)
session_worker_handle_audio :: proc(s: ^Session, payload: []u8, via_dvc: bool) {
	res, err := rdpsnd.client_process_pdu(&s.audio_client, payload, context.temp_allocator)
	if err != .None {
		if s.verbose {
			fmt.eprintf("[audio] RDPSND parse error: %v (%d bytes)\n", err, len(payload))
		}
		return
	}
	is_audibly_active := !s.no_audio && !s.audio_muted && s.worker_is_active && s.worker_is_focused && s.audio_subsystem_ok
	if res.closed {
		audio.player_close_stream(&s.audio_player)
	}
	if res.negotiated {
		s.audio_negotiated = true
		s.audio_via_dvc = via_dvc
		transport_name := "DVC" if via_dvc else "SVC"
		fmt.printf("[audio] (%s) RDPSND negotiated (%s, v%d, %d PCM formats)\n",
			s.label, transport_name, res.server_version, res.format_count)
		session_publish_snapshot(s)
	}
	if res.has_volume && is_audibly_active {
		audio.player_set_volume(&s.audio_player, res.volume_left, res.volume_right)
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
			audio.player_play_pcm(&s.audio_player, res.wave.format, res.wave.data)
			latency_ms = audio.player_latency_ms(&s.audio_player)
		}
		confirm := rdpsnd.encode_wave_confirm(res.wave.timestamp + latency_ms, res.wave.block_no, context.temp_allocator)
		send_audio_pdu(s, confirm, via_dvc)
	}
}

@(private)
session_worker_handle_audio_svc :: proc(s: ^Session, raw_svc: []u8) {
	payload, ready, err := dvc.svc_reassembler_feed(&s.audio_svc, raw_svc)
	if err != .None || !ready || len(payload) == 0 {
		return
	}
	session_worker_handle_audio(s, payload, false)
}

@(private)
session_worker_handle_audin :: proc(s: ^Session, payload: []u8) {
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
		if s.mic_enabled && s.worker_is_active && s.worker_is_focused && s.audio_subsystem_ok {
			_ = audio.recorder_ensure_open(&s.audio_recorder, res.active_format)
		}
	}
	if res.format_changed {
		if s.mic_enabled && s.worker_is_active && s.worker_is_focused && s.audio_subsystem_ok {
			_ = audio.recorder_ensure_open(&s.audio_recorder, res.active_format)
		}
	}
}

@(private)
session_worker_pump_audin :: proc(s: ^Session) {
	if !s.connected || !s.mic_attached || !s.has_audin_dvc || !s.audin_client.is_open {
		return
	}
	pkt_bytes := rdpsnd.audin_client_packet_bytes(&s.audin_client)
	if pkt_bytes <= 0 {
		return
	}

	if s.mic_enabled && s.worker_is_active && s.worker_is_focused && s.audio_subsystem_ok {
		if audio.recorder_ensure_open(&s.audio_recorder, s.audin_client.active_format) {
			sent := 0
			for sent < 4 && audio.recorder_available(&s.audio_recorder) >= pkt_bytes {
				pcm := make([]u8, pkt_bytes, context.temp_allocator)
				n := audio.recorder_read_pcm(&s.audio_recorder, pcm)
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

	audio.recorder_close(&s.audio_recorder)
	fmt_info := s.audin_client.active_format
	bytes_per_sec := max(u64(fmt_info.samples_per_sec) * u64(max(fmt_info.channels, 1)) * u64(max(fmt_info.bits_per_sample / 8, 1)), 1)
	interval_ms := clamp(f64(pkt_bytes) * 1000.0 / f64(bytes_per_sec), 10.0, 100.0)
	if time.duration_milliseconds(time.tick_since(s.audin_last_silence)) >= interval_ms {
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

@(private)
session_worker_handle_egfx :: proc(s: ^Session, raw_dvc: []u8) {
	decompressed := make([dynamic]u8, 0, len(raw_dvc) * 2, context.temp_allocator)
	if zerr := egfx.zgfx_decompress(&s.zgfx, raw_dvc, &decompressed); zerr != .None {
		if s.verbose {
			fmt.eprintf("[egfx] zgfx_decompress failed: %v (%d bytes)\n", zerr, len(raw_dvc))
		}
		return
	}

	was_finalized := s.finalized
	s.finalized = true
	if !was_finalized {
		session_publish_snapshot(s)
	}

	// Inspect lightweight control commands on worker thread (CapsConfirm, ResetGraphics dimensions, frame counts)
	// while forwarding the decompressed EGFX stream to the main-thread SDL Display presenter.
	c := wire.read_cursor_init(decompressed[:])
	has_ui_cmds := false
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
				s.cur_disp_w = int(rg.width)
				s.cur_disp_h = int(rg.height)
			}
			has_ui_cmds = true
		case egfx.CMD_ENDFRAME:
			s.frames_decoded += 1
			s.frames_window += 1
			has_ui_cmds = true
		case egfx.CMD_CREATESURFACE, egfx.CMD_DELETESURFACE, egfx.CMD_MAPSURFACETOOUTPUT,
		     egfx.CMD_MAPSURFACETOSCALEDOUTPUT, egfx.CMD_SOLIDFILL, egfx.CMD_SURFACETOSURFACE,
		     egfx.CMD_WIRETOSURFACE_1, egfx.CMD_WIRETOSURFACE_2, egfx.CMD_DELETEENCODINGCONTEXT,
		     egfx.CMD_STARTFRAME:
			has_ui_cmds = true
		case:
			if s.verbose {
				fmt.printf("[egfx] unhandled cmd=0x%04x len=%d\n", hdr.cmd_id, hdr.length)
			}
		}
	}
	if has_ui_cmds && len(decompressed) > 0 {
		session_push_ui_event(s, Session_UI_Event{
			kind = .Egfx_Decompressed,
			data = slice.clone(decompressed[:]),
		})
	}
}

@(private)
session_worker_pump_network :: proc(s: ^Session, read_socket: bool) -> (alive: bool) {
	if !s.connected {
		return false
	}
	got_bytes := 0
	if read_socket {
		pump_ok: bool
		pump_ok, got_bytes = frame_reader_pump(&s.fr, &s.tr)
		s.rx_bytes_window += got_bytes
		if !pump_ok {
			fmt.printf("[ordp] (%s) connection closed\n", s.label)
			s.connected = false
			return false
		}
	}

	packets_this_tick := 0
	for packets_this_tick < 128 && s.fr.read_pos < len(s.fr.buf) {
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
				return false
			}
			if ind.channel_id == s.drdynvc_chan_id && s.drdynvc_chan_id != 0 {
				ev, dvc_err := dvc.manager_process_svc(&s.dvc_mgr, ind.user_data)
				if dvc_err != .None {
					if s.verbose {
						fmt.eprintf("[dvc] manager_process_svc error: %v (%dB)\n", dvc_err, len(ind.user_data))
					}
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
						caps := egfx.encode_caps_advertise(s.has_h264_decoder, context.temp_allocator)
						send_dvc_egfx(s, caps)
						fmt.printf("[dvc] (%s) opened EGFX channel (id=%d, avc420=%v)\n", s.label, ev.channel_id, s.has_h264_decoder)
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
						session_worker_handle_egfx(s, ev.data)
					} else if s.has_disp_dvc && ev.channel_id == s.disp_dvc_id {
						if _, ok := dvc.decode_display_control_caps(ev.data); ok {
							s.disp_caps_ready = true
							session_publish_snapshot(s)
						}
					} else if s.has_audio_dvc && ev.channel_id == s.audio_dvc_id {
						session_worker_handle_audio(s, ev.data, true)
					} else if s.has_audin_dvc && ev.channel_id == s.audin_dvc_id {
						session_worker_handle_audin(s, ev.data)
					}
				case .Channel_Closed:
					if s.has_egfx_dvc && ev.channel_id == s.egfx_dvc_id {
						s.has_egfx_dvc = false
					}
					if s.has_disp_dvc && ev.channel_id == s.disp_dvc_id {
						s.has_disp_dvc = false
						s.disp_caps_ready = false
						session_publish_snapshot(s)
					}
					if s.has_audio_dvc && ev.channel_id == s.audio_dvc_id {
						s.has_audio_dvc = false
						audio.player_close_stream(&s.audio_player)
					}
					if s.has_audin_dvc && ev.channel_id == s.audin_dvc_id {
						s.has_audin_dvc = false
						s.audin_client.is_open = false
						audio.recorder_close(&s.audio_recorder)
					}
				case .None:
				}
			} else if ind.channel_id == s.cliprdr_chan_id && s.cliprdr_chan_id != 0 {
				session_worker_handle_cliprdr(s, ind.user_data)
			} else if ind.channel_id == s.rdpsnd_chan_id && s.rdpsnd_chan_id != 0 {
				session_worker_handle_audio_svc(s, ind.user_data)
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
							   (int(da.desktop_width) != s.cur_disp_w || int(da.desktop_height) != s.cur_disp_h) {
								if s.verbose {
									fmt.printf("[rdp] (%s) <- DemandActive resize: %dx%d\n", s.label, da.desktop_width, da.desktop_height)
								}
								s.cur_disp_w = int(da.desktop_width)
								s.cur_disp_h = int(da.desktop_height)
								session_push_ui_event(s, Session_UI_Event{
									kind = .Reset_Graphics,
									w    = s.cur_disp_w,
									h    = s.cur_disp_h,
								})
							}
							_ = tls.transport_write_all(&s.tr, pdu.encode_confirm_active_pdu(s.user_id, s.io_channel_id, s.share_id, u16(s.cur_disp_w), u16(s.cur_disp_h), context.temp_allocator))
							_ = tls.transport_write_all(&s.tr, pdu.encode_synchronize_pdu(s.user_id, s.io_channel_id, s.share_id, context.temp_allocator))
							_ = tls.transport_write_all(&s.tr, pdu.encode_control_pdu(s.user_id, s.io_channel_id, s.share_id, pdu.CTRLACTION_COOPERATE, context.temp_allocator))
							_ = tls.transport_write_all(&s.tr, pdu.encode_control_pdu(s.user_id, s.io_channel_id, s.share_id, pdu.CTRLACTION_REQUEST_CONTROL, context.temp_allocator))
							_ = tls.transport_write_all(&s.tr, pdu.encode_font_list_pdu(s.user_id, s.io_channel_id, s.share_id, context.temp_allocator))
							session_publish_snapshot(s)
						}
					case pdu.PDUTYPE_DEACTIVATEALLPDU:
						s.finalized = false
						session_publish_snapshot(s)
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
										return false
									}
								}
							case pdu.PDUTYPE2_FONTMAP:
								if !s.finalized {
									s.finalized = true
									session_publish_snapshot(s)
								}
							}
						}
					}
				}
			}

		case .Fast_Path:
			if !s.finalized {
				s.finalized = true
				session_publish_snapshot(s)
			}
			c := wire.read_cursor_init(s.frame_payload[:])
			for wire.remaining(&c) > 0 {
				upd, uerr := pdu.decode_fast_path_update(&c)
				if uerr != .None {
					break
				}
				switch upd.fragmentation {
				case pdu.FASTPATH_FRAGMENT_SINGLE:
					if upd.update_code == pdu.FASTPATH_UPDATETYPE_SURFCMDS {
						s.frames_decoded += 1
						s.frames_window += 1
					}
					session_push_ui_event(s, Session_UI_Event{
						kind  = .FastPath_Update,
						code  = upd.update_code,
						scale = s.desktop_scale,
						data  = slice.clone(upd.data),
					})
				case pdu.FASTPATH_FRAGMENT_FIRST:
					clear(&s.fp_frag_buf)
					s.fp_frag_code = upd.update_code
					append(&s.fp_frag_buf, ..upd.data)
				case pdu.FASTPATH_FRAGMENT_NEXT:
					append(&s.fp_frag_buf, ..upd.data)
				case pdu.FASTPATH_FRAGMENT_LAST:
					append(&s.fp_frag_buf, ..upd.data)
					session_push_ui_event(s, Session_UI_Event{
						kind  = .FastPath_Update,
						code  = s.fp_frag_code,
						scale = s.desktop_scale,
						data  = slice.clone(s.fp_frag_buf[:]),
					})
					clear(&s.fp_frag_buf)
				}
			}
		case .None:
		}
	}

	// Debounce & serialize dynamic display resize / HiDPI scale switch (MS-RDPEDISP).
	if s.resize_in_flight && time.tick_since(s.resize_sent_at) >= 1200 * time.Millisecond {
		s.resize_in_flight = false
	}
	if s.pending_resize && !s.resize_in_flight && s.has_disp_dvc && s.disp_caps_ready {
		if time.tick_since(s.pending_at) >= 250 * time.Millisecond {
			s.pending_resize = false
			req_scale := s.pending_scale if s.pending_scale >= 100 else 100
			if s.pending_w != s.cur_disp_w || s.pending_h != s.cur_disp_h || req_scale != s.desktop_scale {
				if s.verbose {
					fmt.printf("[disp] (%s) -> MonitorLayout (%dx%d @ %d%%)\n", s.label, s.pending_w, s.pending_h, req_scale)
				}
				s.desktop_scale = req_scale
				s.resize_in_flight = true
				s.resize_sent_at = time.tick_now()
				layout := dvc.encode_display_monitor_layout(s.pending_w, s.pending_h, req_scale, 0, context.temp_allocator)
				send_dvc_payload(s, s.disp_dvc_id, layout)
				session_publish_snapshot(s)
			}
		}
	}

	stat_elapsed := time.duration_seconds(time.tick_since(s.stat_window_start))
	if stat_elapsed >= 0.5 {
		new_fps := f64(s.frames_window) / stat_elapsed
		new_kbps := (f64(s.rx_bytes_window) / 1024.0) / stat_elapsed
		changed := s.frames_window > 0 || s.rx_bytes_window > 0 ||
		           s.diag_fps != new_fps || s.diag_kbps != new_kbps
		s.diag_fps = new_fps
		s.diag_kbps = new_kbps
		s.frames_window = 0
		s.rx_bytes_window = 0
		s.stat_window_start = time.tick_now()
		if changed {
			session_publish_snapshot(s)
		}
	}

	return true
}

@(private)
session_worker_enter_reconnect :: proc(s: ^Session) {
	tls.transport_close(&s.tr)
	if s.pq_tun != nil {
		tls.pq_tunnel_stop(s.pq_tun)
		s.pq_tun = nil
	}
	audio.recorder_close(&s.audio_recorder)
	audio.player_close_stream(&s.audio_player)
	session_push_ui_event(s, Session_UI_Event{kind = .Clear_Keys})

	// If the session only stayed connected briefly (e.g. server dropped immediately after DemandActive),
	// preserve the retry counter and exponential backoff instead of resetting to a tight 2s loop.
	was_healthy := s.finalized && time.tick_since(s.connected_since) >= 10 * time.Second
	s.connected = false
	s.finalized = false
	s.reconnecting = true
	s.reconnect_now = false
	s.reconnect_in_flight = false
	if was_healthy {
		s.reconnect_attempt = 0
	}
	if len(s.disconnect_reason) == 0 {
		s.disconnect_reason = strings.clone("Connection lost")
		s.reconnect_auto = true
	}
	if s.reconnect_attempt >= ARC_MAX_AUTO_RETRIES {
		s.reconnect_auto = false
	} else {
		backoffs := [5]time.Duration{
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			15 * time.Second,
			30 * time.Second,
		}
		delay := backoffs[min(s.reconnect_attempt, len(backoffs) - 1)]
		s.reconnect_next_at = time.tick_add(time.tick_now(), delay)
	}
	session_publish_snapshot(s)
	fmt.printf("[arc] (%s) %s (auto_retry=%v, has_cookie=%v)\n",
		s.label, s.disconnect_reason, s.reconnect_auto, s.arc_cookie.valid)
}

@(private)
session_worker_attempt_reconnect :: proc(s: ^Session) {
	use_arc := s.arc_cookie.valid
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
	s.reconnect_in_flight = true
	session_publish_snapshot(s)

	pw_str := string(s.session_pw)
	fresh, ok, auth_failed, err_msg, _ := session_connect(
		s.profile, pw_str, s.verbose, 1.0,
		arc_cs_pkt, s.cur_disp_w, s.cur_disp_h, s.desktop_scale,
		existing_pin = s.profile.cert_sha256,
		cancel_flag = &s.stop_flag,
	)
	if !ok && auth_failed && use_arc && !sync.atomic_load(&s.stop_flag) {
		fresh, ok, auth_failed, err_msg, _ = session_connect(
			s.profile, pw_str, s.verbose, 1.0,
			nil, s.cur_disp_w, s.cur_disp_h, s.desktop_scale,
			existing_pin = s.profile.cert_sha256,
			cancel_flag = &s.stop_flag,
		)
	}
	s.reconnect_in_flight = false

	if sync.atomic_load(&s.stop_flag) {
		if fresh != nil {
			session_worker_cleanup(fresh)
			delete(fresh.label)
			config.profile_destroy(&fresh.profile)
			free(fresh)
		}
		return
	}

	if ok && fresh != nil {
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

		session_worker_cleanup(fresh)
		delete(fresh.label)
		config.profile_destroy(&fresh.profile)
		free(fresh)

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

		s.has_egfx_dvc = false
		s.has_disp_dvc = false
		s.disp_caps_ready = false
		s.has_audio_dvc = false
		s.has_audin_dvc = false
		s.audio_negotiated = false
		s.finalized = false
		s.resize_in_flight = false
		s.pending_resize = false
		s.graceful_close = false
		s.connected = true
		s.connected_since = time.tick_now()
		s.reconnecting = false
		s.reconnect_now = false
		s.reconnect_attempt += 1
		if len(s.disconnect_reason) > 0 {
			delete(s.disconnect_reason)
			s.disconnect_reason = ""
		}

		session_push_ui_event(s, Session_UI_Event{
			kind = .Reset_Graphics,
			w    = s.cur_disp_w,
			h    = s.cur_disp_h,
		})
		session_publish_snapshot(s)
		fmt.printf("[arc] (%s) reconnected successfully\n", s.label)
		return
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
	session_publish_snapshot(s)
}

@(private)
session_worker_drain_cmds :: proc(s: ^Session) -> (should_stop: bool) {
	cmds := make([dynamic]Session_Cmd, 0, 16, context.temp_allocator)
	sync.mutex_lock(&s.cmd_mu)
	if len(s.cmd_queue) > 0 {
		for c in s.cmd_queue {
			append(&cmds, c)
		}
		clear(&s.cmd_queue)
	}
	sync.mutex_unlock(&s.cmd_mu)

	for &cmd in cmds {
		defer session_cmd_free(&cmd)
		switch cmd.kind {
		case .Stop:
			return true

		case .Input_Packet:
			if s.connected && s.finalized && len(cmd.data) > 0 {
				if werr := tls.transport_write_all(&s.tr, cmd.data); werr != .None {
					fmt.printf("[ordp] (%s) write error on input (%v)\n", s.label, werr)
					session_worker_enter_reconnect(s)
				}
			}

		case .Egfx_Frame_Ack:
			if s.connected && s.has_egfx_dvc {
				ack := egfx.encode_frame_acknowledge(0, cmd.frame_id, cmd.total_frames, context.temp_allocator)
				send_dvc_egfx(s, ack)
			}

		case .Resize:
			s.pending_w = cmd.w
			s.pending_h = cmd.h
			s.pending_scale = cmd.scale
			s.pending_at = time.tick_now()
			s.pending_resize = (cmd.w != s.cur_disp_w || cmd.h != s.cur_disp_h || cmd.scale != s.desktop_scale)

		case .Set_Active:
			s.worker_is_active = cmd.flag_a
			s.worker_is_focused = cmd.flag_b
			if !s.worker_is_active || !s.worker_is_focused {
				audio.player_close_stream(&s.audio_player)
				audio.recorder_close(&s.audio_recorder)
			}

		case .Set_Audio_Muted:
			s.audio_muted = cmd.flag_a
			if s.audio_muted {
				audio.player_close_stream(&s.audio_player)
			}
			session_publish_snapshot(s)

		case .Set_Mic_Enabled:
			s.mic_enabled = cmd.flag_a
			if s.mic_enabled {
				audio.recorder_reset_failure(&s.audio_recorder)
			} else {
				audio.recorder_close(&s.audio_recorder)
			}
			session_publish_snapshot(s)

		case .Set_Clipboard_Enabled:
			cliprdr.client_set_enabled(&s.clip, cmd.flag_a)
			session_publish_snapshot(s)
			fmt.printf("[cliprdr] (%s) shared clipboard %s\n", s.label, "enabled" if cmd.flag_a else "blocked")

		case .Local_Clip_Text:
			if s.connected && s.clip.ready && s.clip.enabled {
				if fl, ok := cliprdr.client_notify_local_text(&s.clip, cmd.text, context.temp_allocator); ok {
					send_cliprdr_pdu(s, fl)
					if s.verbose {
						fmt.printf("[cliprdr] (%s) -> announced local text (%d bytes)\n", s.label, len(cmd.text))
					}
				}
			}

		case .Local_Clip_PNG:
			if s.connected && s.clip.ready && s.clip.enabled {
				if fl, ok := cliprdr.client_notify_local_png(&s.clip, cmd.data, context.temp_allocator); ok {
					send_cliprdr_pdu(s, fl)
					if s.verbose {
						fmt.printf("[cliprdr] (%s) -> announced local image (%d bytes PNG)\n", s.label, len(cmd.data))
					}
				}
			}

		case .Local_Clip_Files:
			if s.connected && s.clip.ready && s.clip.enabled && s.clip.server_supports_files {
				if fl, ok := cliprdr.client_notify_local_files(&s.clip, cmd.files, context.temp_allocator); ok {
					send_cliprdr_pdu(s, fl)
					fmt.printf("[cliprdr] (%s) -> announced %d local file(s)\n", s.label, len(s.clip.local_files))
				}
			}

		case .Reconnect_Now:
			if s.reconnecting {
				s.reconnect_attempt = 0
				s.reconnect_auto = true
				s.reconnect_now = true
				session_publish_snapshot(s)
			}
		}
	}
	return false
}

@(private)
session_worker_main :: proc(raw: rawptr) {
	s := cast(^Session)raw
	if s == nil {
		return
	}
	// Share the session's heap allocator at function scope (Odin's `context` is block-scoped!)
	// while keeping this thread's own fresh temp_allocator.
	context.allocator = s.alloc if s.alloc.procedure != nil else context.allocator
	defer {
		session_worker_cleanup(s)
		free_all(context.temp_allocator)
	}

	wake_rd := -1
	when ODIN_OS != .Windows {
		wake_rd = int(s.wake_fds[0])
	}
	last_clip_ttl_check := time.tick_now()
	net_ready := true
	wake_only := false

	for !sync.atomic_load(&s.stop_flag) {
		free_all(context.temp_allocator)

		if session_worker_drain_cmds(s) {
			break
		}

		if !wake_only && s.clipboard_ttl > 0 && time.tick_since(last_clip_ttl_check) >= time.Second {
			last_clip_ttl_check = time.tick_now()
			clr_loc, clr_rem := cliprdr.client_expire_if_needed(&s.clip, s.clipboard_ttl)
			if clr_rem {
				session_push_ui_event(s, Session_UI_Event{kind = .Clear_Injected_Clipboard})
			} else if clr_loc && s.verbose {
				fmt.printf("[cliprdr] (%s) clipboard TTL expired; wiped cached local clipboard buffer\n", s.label)
			}
		}

		if s.connected {
			need_pump := net_ready || !wake_only || s.fr.read_pos < len(s.fr.buf) || s.pending_resize || s.resize_in_flight
			if need_pump {
				if !session_worker_pump_network(s, net_ready) {
					net_ready = false
					wake_only = false
					if sync.atomic_load(&s.stop_flag) {
						break
					}
					if s.graceful_close {
						session_publish_snapshot(s)
						// Stay parked cleanly until the UI shell closes this tab and signals Stop.
						_, _ = tls.transport_poll_with_wake(nil, wake_rd, 250)
						session_drain_wake_pipe(s)
						continue
					}
					session_worker_enter_reconnect(s)
					continue
				}
			}

			if !wake_only {
				session_worker_pump_audin(s)
				audio.player_pause_if_idle(&s.audio_player)
			}

			// Sleep efficiently until network data arrives, UI sends a command, or a timer needs ticking.
			timeout_ms := 500
			if s.pending_resize || (s.mic_attached && s.has_audin_dvc && s.audin_client.is_open) {
				timeout_ms = 10
			} else if s.resize_in_flight || audio.player_is_active(&s.audio_player) ||
			          s.diag_fps > 0 || s.diag_kbps > 0 || s.frames_window > 0 || s.rx_bytes_window > 0 {
				timeout_ms = 200
			}
			wake_ready: bool
			net_ready, wake_ready = tls.transport_poll_with_wake(&s.tr, wake_rd, timeout_ms)
			if wake_ready {
				session_drain_wake_pipe(s)
			}
			wake_only = wake_ready && !net_ready
		} else if s.reconnecting {
			wake_only = false
			should_try := s.reconnect_now ||
				(s.reconnect_auto && s.reconnect_attempt < ARC_MAX_AUTO_RETRIES &&
				 time.tick_diff(s.reconnect_next_at, time.tick_now()) >= 0)
			if should_try {
				s.reconnect_now = false
				session_worker_attempt_reconnect(s)
				net_ready = s.connected
			} else {
				_, wake_ready := tls.transport_poll_with_wake(nil, wake_rd, 250)
				if wake_ready {
					session_drain_wake_pipe(s)
				}
			}
		} else {
			_, wake_ready := tls.transport_poll_with_wake(nil, wake_rd, 250)
			if wake_ready {
				session_drain_wake_pipe(s)
			}
		}
	}
}
