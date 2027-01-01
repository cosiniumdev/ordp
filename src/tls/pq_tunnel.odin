package tls

import "core:fmt"
import "core:strings"
import "core:sync"
import "core:thread"

// Client-side outer Post-Quantum TLS 1.3 tunnel for ordp (`--pq-tunnel`).
// Connects to an `ordpd` PQ-TLS proxy (e.g. on Windows), completes the outer OpenSSL 3.5
// TLS 1.3 handshake (X25519MLKEM768 + optional ML-DSA-65) so the caller can verify/pin the
// peer certificate first, and then relays a local loopback TCP listener (127.0.0.1:<ephemeral>)
// through the outer PQ-TLS transport. Inner Windows RDP TLS/CredSSP/NLA remains untouched.

PQ_Tunnel :: struct {
	ln:               Listener,
	local_port:       u16,
	outer_tr:         Transport,
	stop_flag:        bool,
	relay_started:    bool,
	th:               ^thread.Thread,
	tls_version:      string,
	tls_cipher:       string,
	tls_group:        string,
	cert_key_type:    string,
	cert_ca_verified: bool,
	verbose:          bool,
}

pq_tunnel_connect :: proc(remote_host: string, remote_port: u16, verbose := false, cancel_flag: ^bool = nil) -> (tun: ^PQ_Tunnel, err: Error) {
	tr, cerr := transport_connect(remote_host, remote_port, verbose, cancel_flag)
	if cerr != .None {
		return nil, cerr
	}
	if uerr := transport_upgrade_tls(&tr); uerr != .None {
		transport_close(&tr)
		return nil, uerr
	}

	tun = new(PQ_Tunnel)
	tun.outer_tr = tr
	tun.tls_version = strings.clone(tr.tls_version)
	tun.tls_cipher = strings.clone(tr.tls_cipher)
	tun.tls_group = strings.clone(tr.tls_group)
	tun.cert_key_type = strings.clone(tr.cert_key_type)
	tun.cert_ca_verified = tr.cert_ca_verified
	tun.verbose = verbose

	if verbose {
		grp := tun.tls_group if len(tun.tls_group) > 0 else "-"
		ckt := tun.cert_key_type if len(tun.cert_key_type) > 0 else "-"
		fmt.printf("[pq-tunnel] outer PQ-TLS established to %s:%d (%s / %s / group=%s / cert=%s)\n",
			remote_host, remote_port, tun.tls_version, tun.tls_cipher, grp, ckt)
	}
	return tun, .None
}

@(private)
pq_tunnel_relay_thread :: proc(t: ^thread.Thread) {
	tun := cast(^PQ_Tunnel)t.data
	defer free_all(context.temp_allocator)

	// Wait for the local RDP client connector to dial 127.0.0.1:<local_port>.
	accepted := false
	local_tr: Transport
	for _ in 0 ..< 200 {
		if sync.atomic_load(&tun.stop_flag) {
			return
		}
		if !listener_poll_accept(&tun.ln, 50) {
			continue
		}
		tr, _, aerr := listener_accept(&tun.ln, tun.verbose)
		if aerr == .None {
			local_tr = tr
			accepted = true
			break
		}
	}
	if !accepted {
		return
	}
	defer transport_close(&local_tr)

	transport_set_blocking(&local_tr, false)
	transport_set_blocking(&tun.outer_tr, false)

	buf: [32768]u8
	for !sync.atomic_load(&tun.stop_flag) {
		a_ready, b_ready := transport_poll_pair(&local_tr, &tun.outer_tr, 50)
		if !a_ready && !b_ready {
			continue
		}

		if a_ready {
			for {
				n, rerr := transport_read(&local_tr, buf[:])
				if n > 0 {
					if werr := transport_write_all(&tun.outer_tr, buf[:n]); werr != .None {
						return
					}
				}
				if rerr == .Would_Block {
					break
				}
				if rerr != .None {
					return
				}
			}
		}

		if b_ready {
			for {
				n, rerr := transport_read(&tun.outer_tr, buf[:])
				if n > 0 {
					if werr := transport_write_all(&local_tr, buf[:n]); werr != .None {
						return
					}
				}
				if rerr == .Would_Block {
					break
				}
				if rerr != .None {
					return
				}
			}
		}
	}
}

pq_tunnel_begin_relay :: proc(tun: ^PQ_Tunnel) -> (local_port: u16, err: Error) {
	if tun == nil {
		return 0, .IO_Error
	}
	ln, berr := listener_bind("127.0.0.1", 0)
	if berr != .None {
		return 0, berr
	}
	tun.ln = ln
	tun.local_port = ln.port

	th := thread.create(pq_tunnel_relay_thread)
	if th == nil {
		listener_close(&tun.ln)
		return 0, .IO_Error
	}
	th.data = tun
	th.init_context = context
	tun.th = th
	tun.relay_started = true
	thread.start(th)
	return tun.local_port, .None
}

pq_tunnel_stop :: proc(tun: ^PQ_Tunnel) {
	if tun == nil {
		return
	}
	sync.atomic_store(&tun.stop_flag, true)
	if tun.th != nil {
		thread.join(tun.th)
		thread.destroy(tun.th)
		tun.th = nil
	}
	listener_close(&tun.ln)
	transport_close(&tun.outer_tr)
	delete(tun.tls_version)
	delete(tun.tls_cipher)
	delete(tun.tls_group)
	delete(tun.cert_key_type)
	free(tun)
}
