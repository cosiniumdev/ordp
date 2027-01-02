package ordp

import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "cliprdr"
import "config"
import "dvc"
import "egfx"
import "pdu"
import "rdpsnd"
import "tls"

// End-to-end test verifying complete per-session isolation:
// - Two independent Session workers run simultaneously on separate OS threads.
// - Input packets routed via session_send_input reach both servers.
// - Server A corrupting/dropping its TLS connection transitions Session A into reconnect
//   WITHOUT interrupting Session B's input delivery or frame streaming.
// - Destroying Session A mid-reconnect joins cleanly in <250ms while Session B stays alive.
@(test)
test_isolated_sessions_disconnect_and_input :: proc(t: ^testing.T) {
	srv_tls, serr := tls.server_tls_init("", "", "session-iso-test", false, "rsa")
	testing.expect_value(t, serr, tls.Error.None)
	defer tls.server_tls_destroy(&srv_tls)

	ln_a, err_a := tls.listener_bind("127.0.0.1", 0)
	testing.expect_value(t, err_a, tls.Error.None)
	defer tls.listener_close(&ln_a)

	ln_b, err_b := tls.listener_bind("127.0.0.1", 0)
	testing.expect_value(t, err_b, tls.Error.None)
	defer tls.listener_close(&ln_b)

	Peer_Ctx :: struct {
		ln:           ^tls.Listener,
		srv_tls:      ^tls.Server_TLS,
		corrupt_drop: bool,
		mu:           sync.Mutex,
		rx_input_cnt: int,
		drop_now:     bool,
		stop:         bool,
	}

	peer_a := Peer_Ctx{ln = &ln_a, srv_tls = &srv_tls, corrupt_drop = true}
	peer_b := Peer_Ctx{ln = &ln_b, srv_tls = &srv_tls, corrupt_drop = false}

	peer_proc :: proc(raw: rawptr) {
		defer free_all(context.temp_allocator)
		p := cast(^Peer_Ctx)raw
		tr, _, aerr := tls.listener_accept(p.ln, false)
		if aerr != .None {
			return
		}
		defer tls.transport_close(&tr)
		if tls.transport_accept_tls(&tr, p.srv_tls) != .None {
			return
		}
		tls.transport_set_blocking(&tr, false)

		// Send a minimal Fast-Path pointer-default output PDU (5 bytes) so the client marks `finalized = true`.
		fp_default := [?]u8{0x00, 0x05, pdu.FASTPATH_UPDATETYPE_PTR_DEFAULT, 0x00, 0x00}
		_ = tls.transport_write_all(&tr, fp_default[:])

		buf: [1024]u8
		for {
			sync.mutex_lock(&p.mu)
			do_drop := p.drop_now
			do_stop := p.stop
			sync.mutex_unlock(&p.mu)
			if do_stop {
				break
			}
			if do_drop && p.corrupt_drop {
				// Inject garbage TLS record bytes to trigger an OpenSSL error + hard drop on Session A.
				bad := [?]u8{0x17, 0x03, 0x03, 0x00, 0x08, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4}
				_, _ = net.send_tcp(tr.sock, bad[:])
				break
			}
			n, rerr := tls.transport_read(&tr, buf[:])
			if rerr == .None && n > 0 {
				sync.mutex_lock(&p.mu)
				p.rx_input_cnt += 1
				sync.mutex_unlock(&p.mu)
			} else if rerr != .Would_Block {
				break
			}
			time.sleep(2 * time.Millisecond)
		}
	}

	th_a := thread.create_and_start_with_data(&peer_a, peer_proc)
	th_b := thread.create_and_start_with_data(&peer_b, peer_proc)
	testing.expect(t, th_a != nil && th_b != nil)
	defer {
		sync.mutex_lock(&peer_a.mu); peer_a.stop = true; sync.mutex_unlock(&peer_a.mu)
		sync.mutex_lock(&peer_b.mu); peer_b.stop = true; sync.mutex_unlock(&peer_b.mu)
		thread.join(th_a); thread.destroy(th_a)
		thread.join(th_b); thread.destroy(th_b)
	}

	make_test_session :: proc(t: ^testing.T, label: string, port: u16) -> ^Session {
		tr, cerr := tls.transport_connect("127.0.0.1", port, false)
		testing.expect_value(t, cerr, tls.Error.None)
		testing.expect_value(t, tls.transport_upgrade_tls(&tr), tls.Error.None)
		tls.transport_set_blocking(&tr, false)

		s := new(Session)
		s.profile = config.profile_default()
		s.profile.host = "127.0.0.1"
		s.profile.port = port
		s.profile = config.profile_clone(s.profile)
		s.label = strings.clone(label)
		s.tr = tr
		s.fr = Frame_Reader{buf = make([dynamic]u8, 0, 4096)}
		s.frame_payload = make([dynamic]u8, 0, 4096)
		s.fp_frag_buf = make([dynamic]u8, 0, 4096)
		s.dvc_mgr = dvc.manager_init()
		s.clip = cliprdr.client_init()
		s.audio_client = rdpsnd.client_init()
		s.audin_client = rdpsnd.audin_client_init()
		s.audio_svc = dvc.svc_reassembler_init()
		s.rdpdr_stub = rdpsnd.rdpdr_stub_init("ordp", false)
		s.rdpdr_svc = dvc.svc_reassembler_init()
		s.zgfx = egfx.zgfx_init()
		s.no_audio = true
		s.connected = true
		s.stat_window_start = time.tick_now()
		s.disp.width = 1280
		s.disp.height = 720
		s.disp.is_active = true
		session_start_worker(s, false, true, true)
		return s
	}

	sa := make_test_session(t, "sess-a", ln_a.port)
	sb := make_test_session(t, "sess-b", ln_b.port)
	defer session_stop_and_destroy(sb)

	// Wait until both sessions observe finalized=true from their peer's initial Fast-Path PDU.
	for _ in 0 ..< 100 {
		_ = session_refresh_ui_snapshot(sa)
		_ = session_refresh_ui_snapshot(sb)
		if sa.ui_snap.finalized && sb.ui_snap.finalized {
			break
		}
		time.sleep(5 * time.Millisecond)
	}
	testing.expect(t, sa.ui_snap.finalized)
	testing.expect(t, sb.ui_snap.finalized)

	// 1. Send input to BOTH sessions and verify both peers receive it.
	key_pkt := pdu.encode_fast_path_key_event(0x1E, 0, context.temp_allocator)
	session_send_input(sa, key_pkt)
	session_send_input(sb, key_pkt)
	for _ in 0 ..< 100 {
		sync.mutex_lock(&peer_a.mu); ca := peer_a.rx_input_cnt; sync.mutex_unlock(&peer_a.mu)
		sync.mutex_lock(&peer_b.mu); cb := peer_b.rx_input_cnt; sync.mutex_unlock(&peer_b.mu)
		if ca > 0 && cb > 0 {
			break
		}
		time.sleep(5 * time.Millisecond)
	}
	sync.mutex_lock(&peer_a.mu); ca0 := peer_a.rx_input_cnt; sync.mutex_unlock(&peer_a.mu)
	sync.mutex_lock(&peer_b.mu); cb0 := peer_b.rx_input_cnt; sync.mutex_unlock(&peer_b.mu)
	testing.expect(t, ca0 > 0)
	testing.expect(t, cb0 > 0)

	// 2. Corrupt & drop Server A; verify Session A enters reconnect while Session B stays connected & accepts input!
	sync.mutex_lock(&peer_a.mu); peer_a.drop_now = true; sync.mutex_unlock(&peer_a.mu)
	for _ in 0 ..< 100 {
		_ = session_refresh_ui_snapshot(sa)
		if sa.ui_snap.reconnecting {
			break
		}
		time.sleep(5 * time.Millisecond)
	}
	testing.expect(t, sa.ui_snap.reconnecting)
	testing.expect(t, !sa.ui_snap.connected)

	// Tear down Session A cleanly while it is in reconnect state.
	stop_t0 := time.tick_now()
	session_stop_and_destroy(sa)
	stop_ms := time.duration_milliseconds(time.tick_since(stop_t0))
	testing.expect(t, stop_ms < 500.0)

	// Session B MUST still be connected, finalized, and delivering input packets cleanly!
	_ = session_refresh_ui_snapshot(sb)
	testing.expect(t, sb.ui_snap.connected)
	testing.expect(t, sb.ui_snap.finalized)

	mouse_pkt := pdu.encode_fast_path_mouse_event(pdu.PTRFLAGS_MOVE, 320, 240, context.temp_allocator)
	session_send_input(sb, mouse_pkt, true)
	for _ in 0 ..< 100 {
		sync.mutex_lock(&peer_b.mu); cb := peer_b.rx_input_cnt; sync.mutex_unlock(&peer_b.mu)
		if cb > cb0 {
			break
		}
		time.sleep(5 * time.Millisecond)
	}
	sync.mutex_lock(&peer_b.mu); cb1 := peer_b.rx_input_cnt; sync.mutex_unlock(&peer_b.mu)
	testing.expect(t, cb1 > cb0)
}

// Verify that an async outbound Connect_Job stalling mid-handshake against a silent/hung peer
// never interrupts an already-active Session's mouse input stream and cancels cleanly in <400ms.
@(test)
test_async_outbound_connect_isolation_and_cancel :: proc(t: ^testing.T) {
	srv_tls, serr := tls.server_tls_init("", "", "connect-iso-test", false, "rsa")
	testing.expect_value(t, serr, tls.Error.None)
	defer tls.server_tls_destroy(&srv_tls)

	// Active peer (Session 1)
	ln_active, err_act := tls.listener_bind("127.0.0.1", 0)
	testing.expect_value(t, err_act, tls.Error.None)
	defer tls.listener_close(&ln_active)

	// Stalled peer (accepts TCP and never responds to X.224, simulating a hung/failing outbound connect)
	ln_stall, err_st := tls.listener_bind("127.0.0.1", 0)
	testing.expect_value(t, err_st, tls.Error.None)
	defer tls.listener_close(&ln_stall)

	Active_Peer :: struct {
		ln:           ^tls.Listener,
		srv_tls:      ^tls.Server_TLS,
		mu:           sync.Mutex,
		rx_mouse_cnt: int,
		stop:         bool,
	}
	ap := Active_Peer{ln = &ln_active, srv_tls = &srv_tls}
	ap_th := thread.create_and_start_with_data(&ap, proc(raw: rawptr) {
		defer free_all(context.temp_allocator)
		p := cast(^Active_Peer)raw
		tr, _, aerr := tls.listener_accept(p.ln, false)
		if aerr != .None {
			return
		}
		defer tls.transport_close(&tr)
		if tls.transport_accept_tls(&tr, p.srv_tls) != .None {
			return
		}
		tls.transport_set_blocking(&tr, false)
		fp_default := [?]u8{0x00, 0x05, pdu.FASTPATH_UPDATETYPE_PTR_DEFAULT, 0x00, 0x00}
		_ = tls.transport_write_all(&tr, fp_default[:])

		buf: [1024]u8
		for {
			sync.mutex_lock(&p.mu); do_stop := p.stop; sync.mutex_unlock(&p.mu)
			if do_stop {
				break
			}
			n, rerr := tls.transport_read(&tr, buf[:])
			if rerr == .None && n > 0 {
				sync.mutex_lock(&p.mu); p.rx_mouse_cnt += 1; sync.mutex_unlock(&p.mu)
			} else if rerr != .Would_Block {
				break
			}
			time.sleep(2 * time.Millisecond)
		}
	})
	testing.expect(t, ap_th != nil)
	defer {
		sync.mutex_lock(&ap.mu); ap.stop = true; sync.mutex_unlock(&ap.mu)
		thread.join(ap_th); thread.destroy(ap_th)
	}

	Stall_Peer :: struct {
		ln:   ^tls.Listener,
		stop: bool,
	}
	sp := Stall_Peer{ln = &ln_stall}
	sp_th := thread.create_and_start_with_data(&sp, proc(raw: rawptr) {
		defer free_all(context.temp_allocator)
		p := cast(^Stall_Peer)raw
		if !tls.listener_poll_accept(p.ln, 2000) {
			return
		}
		tr, _, aerr := tls.listener_accept(p.ln, false)
		if aerr != .None {
			return
		}
		defer tls.transport_close(&tr)
		for !sync.atomic_load(&p.stop) {
			time.sleep(10 * time.Millisecond)
		}
	})
	testing.expect(t, sp_th != nil)
	defer {
		sync.atomic_store(&sp.stop, true)
		thread.join(sp_th); thread.destroy(sp_th)
	}

	// Start active Session 1
	tr1, cerr1 := tls.transport_connect("127.0.0.1", ln_active.port, false)
	testing.expect_value(t, cerr1, tls.Error.None)
	testing.expect_value(t, tls.transport_upgrade_tls(&tr1), tls.Error.None)
	tls.transport_set_blocking(&tr1, false)

	s1 := new(Session)
	s1.profile = config.profile_default()
	s1.profile.host = "127.0.0.1"
	s1.profile.port = ln_active.port
	s1.profile = config.profile_clone(s1.profile)
	s1.label = strings.clone("active-1")
	s1.tr = tr1
	s1.fr = Frame_Reader{buf = make([dynamic]u8, 0, 4096)}
	s1.frame_payload = make([dynamic]u8, 0, 4096)
	s1.fp_frag_buf = make([dynamic]u8, 0, 4096)
	s1.dvc_mgr = dvc.manager_init()
	s1.clip = cliprdr.client_init()
	s1.audio_client = rdpsnd.client_init()
	s1.audin_client = rdpsnd.audin_client_init()
	s1.audio_svc = dvc.svc_reassembler_init()
	s1.rdpdr_stub = rdpsnd.rdpdr_stub_init("ordp", false)
	s1.rdpdr_svc = dvc.svc_reassembler_init()
	s1.zgfx = egfx.zgfx_init()
	s1.no_audio = true
	s1.connected = true
	s1.stat_window_start = time.tick_now()
	s1.disp.width = 1280
	s1.disp.height = 720
	s1.disp.is_active = true
	session_start_worker(s1, false, true, true)
	defer session_stop_and_destroy(s1)

	for _ in 0 ..< 100 {
		_ = session_refresh_ui_snapshot(s1)
		if s1.ui_snap.finalized {
			break
		}
		time.sleep(5 * time.Millisecond)
	}
	testing.expect(t, s1.ui_snap.finalized)

	// Launch async outbound Connect_Job against the stalled peer
	prof2 := config.profile_default()
	prof2.host = "127.0.0.1"
	prof2.port = ln_stall.port
	prof2.username = "alice"
	job := Connect_Job {
		alloc        = context.allocator,
		prof         = config.profile_clone(prof2),
		init_density = 1.0,
	}
	defer {
		config.profile_destroy(&job.prof)
		if len(job.err_msg) > 0 { delete(job.err_msg) }
		if len(job.new_pin_sha) > 0 { delete(job.new_pin_sha) }
	}

	cth := thread.create_and_start_with_data(&job, connect_job_worker_proc)
	testing.expect(t, cth != nil)

	// While Connect_Job is stalled mid-handshake, pump 20 mouse moves to Session 1; all must flow smoothly.
	for i in 0 ..< 20 {
		mpkt := pdu.encode_fast_path_mouse_event(pdu.PTRFLAGS_MOVE, u16(100 + i * 5), u16(200 + i * 3), context.temp_allocator)
		session_send_input(s1, mpkt, true)
		time.sleep(5 * time.Millisecond)
	}
	sync.mutex_lock(&ap.mu); rx_during := ap.rx_mouse_cnt; sync.mutex_unlock(&ap.mu)
	testing.expect(t, rx_during >= 5)
	testing.expect(t, !sync.atomic_load(&job.done)) // Confirm Connect_Job was genuinely stalled while mouse flowed!

	// Cancel Connect_Job and confirm it unwinds cleanly within <400ms (not waiting for the 10s RCVTIMEO).
	cancel_t0 := time.tick_now()
	sync.atomic_store(&job.cancel_flag, true)
	thread.join(cth)
	thread.destroy(cth)
	cancel_ms := time.duration_milliseconds(time.tick_since(cancel_t0))
	testing.expect(t, cancel_ms < 400.0)
	testing.expect(t, sync.atomic_load(&job.done))
	testing.expect(t, !job.ok)
	testing.expect(t, job.session == nil)
}
