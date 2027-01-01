package tls

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(test)
test_multiconn_error_queue_isolation :: proc(t: ^testing.T) {
	// Regression test: when two non-blocking TLS sessions share one thread (ordp multi-tab/window),
	// a TLS protocol error + SSL_shutdown on Session A MUST NOT pollute OpenSSL's per-thread
	// error queue and cause Session B's idle non-blocking SSL_read (WANT_READ) to fail with IO_Error.
	srv_tls, serr := server_tls_init("", "", "tls-isolation-test", false, "rsa")
	testing.expect_value(t, serr, Error.None)
	defer server_tls_destroy(&srv_tls)

	ln, berr := listener_bind("127.0.0.1", 0)
	testing.expect_value(t, berr, Error.None)
	defer listener_close(&ln)

	Srv_State :: struct {
		ln:      ^Listener,
		srv_tls: ^Server_TLS,
		send_b:  bool,
		done:    bool,
		mu:      sync.Mutex,
	}
	st := Srv_State{ln = &ln, srv_tls = &srv_tls}

	srv_proc :: proc(raw: rawptr) {
		defer free_all(context.temp_allocator)
		st := cast(^Srv_State)raw

		// Accept Session A, upgrade TLS, then corrupt the raw TCP stream so client A hits SSL_ERROR_SSL.
		tr_a, _, ea := listener_accept(st.ln, false)
		if ea != .None {
			return
		}
		defer transport_close(&tr_a)
		if transport_accept_tls(&tr_a, st.srv_tls) != .None {
			return
		}

		// Accept Session B and keep it healthy.
		tr_b, _, eb := listener_accept(st.ln, false)
		if eb != .None {
			return
		}
		defer transport_close(&tr_b)
		if transport_accept_tls(&tr_b, st.srv_tls) != .None {
			return
		}

		// Send invalid TLS record bytes directly over Session A's raw socket to trigger an OpenSSL SSL_read error.
		bad_record := [?]u8{0x17, 0x03, 0x03, 0x00, 0x10, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C}
		_, _ = net.send_tcp(tr_a.sock, bad_record[:])
		transport_close(&tr_a)

		// Wait until test signals us to write a healthy message on Session B.
		for _ in 0 ..< 200 {
			sync.mutex_lock(&st.mu)
			go := st.send_b
			sync.mutex_unlock(&st.mu)
			if go {
				break
			}
			time.sleep(5 * time.Millisecond)
		}
		msg := transmute([]u8)string("session-b-alive")
		_ = transport_write_all(&tr_b, msg)
		time.sleep(50 * time.Millisecond)
	}

	th := thread.create_and_start_with_data(&st, srv_proc)
	testing.expect(t, th != nil)
	defer thread.destroy(th)

	// Connect both Client A and Client B on THIS thread (verbose=false, matching default ordp behavior).
	cli_a, ca_err := transport_connect("127.0.0.1", ln.port, false)
	testing.expect_value(t, ca_err, Error.None)
	defer transport_close(&cli_a)
	testing.expect_value(t, transport_upgrade_tls(&cli_a), Error.None)
	transport_set_blocking(&cli_a, false)

	cli_b, cb_err := transport_connect("127.0.0.1", ln.port, false)
	testing.expect_value(t, cb_err, Error.None)
	defer transport_close(&cli_b)
	testing.expect_value(t, transport_upgrade_tls(&cli_b), Error.None)
	transport_set_blocking(&cli_b, false)

	// Pump Client A until it hits the TLS error from the corrupted record.
	buf: [64]u8
	got_a_err := false
	for _ in 0 ..< 100 {
		_, rerr := transport_read(&cli_a, buf[:])
		if rerr == .IO_Error || rerr == .EOF {
			got_a_err = true
			break
		}
		time.sleep(5 * time.Millisecond)
	}
	testing.expect(t, got_a_err)

	// Immediately close Client A (invokes SSL_shutdown on broken socket) and read idle Client B on the SAME thread.
	transport_close(&cli_a)
	n_b, rerr_b := transport_read(&cli_b, buf[:])
	testing.expect_value(t, n_b, 0)
	testing.expect_value(t, rerr_b, Error.Would_Block)

	// Verify Client B continues receiving healthy TLS data unaffected.
	sync.mutex_lock(&st.mu)
	st.send_b = true
	sync.mutex_unlock(&st.mu)

	got_msg := false
	for _ in 0 ..< 100 {
		n, err := transport_read(&cli_b, buf[:])
		if err == .None && n > 0 {
			testing.expect_value(t, string(buf[:n]), "session-b-alive")
			got_msg = true
			break
		}
		testing.expect_value(t, err, Error.Would_Block)
		time.sleep(5 * time.Millisecond)
	}
	testing.expect(t, got_msg)
	thread.join(th)
}
