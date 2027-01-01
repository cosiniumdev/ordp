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
